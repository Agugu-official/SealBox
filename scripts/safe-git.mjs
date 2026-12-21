#!/usr/bin/env node
/**
 * Safe multi-agent Git helpers for SealBox's shared working tree (Windows + POSIX, GitHub):
 *  - `submit`: commits ONLY explicit `--file` paths from a disposable detached worktree
 *    pinned to `origin/<target>` (zero `git stash`, zero cross-agent file leakage,
 *    refuses silent overwrite when a target file changed in `<expected-base>..origin/<target>`).
 *    * Direct mode (default when `--branch` is omitted): atomic fast-forward push directly
 *      to `origin/<target>` (no `gh` token required, zero dangling branches).
 *    * PR mode (when `--branch <name>` is given): pushes temp branch, creates/merges GitHub PR
 *      via `gh` with transient retry and deletes source branch.
 *    Automatically runs locked `sync-main` afterwards to keep the shared working tree in sync.
 *  - `sync-main`: fast-forwards local `main` to `origin/main` under a `.git/` mutex lock
 *    without global `git stash`. Uses `git hash-object` (respecting Windows CRLF/autocrlf
 *    and `core.filemode=false`) for lossless `reset --mixed` when overlapping files already
 *    match `origin/main`, and stops cleanly on genuine live content conflicts.
 *  - `install-hook` / `uninstall-hook`: optional local `pre-commit` guard blocking bare
 *    `git commit` in the primary shared working tree while allowing `safe-git submit`,
 *    linked worktrees, and explicit opt-out (`SEALBOX_ALLOW_MAIN_TREE_COMMIT=1`).
 */
import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const FORBIDDEN_PREFIXES = [
  '.local/',
  '.secrets/',
  '.cache/',
  '.artifacts/',
  'target/',
  'build/',
  'dist/',
  'out/',
  'vendor/',
  'node_modules/',
];
const FORBIDDEN_EXTENSIONS = ['.sbvault', '.keystore', '.jks'];
const DEFAULT_MERGE_RETRY_DELAYS_MS = [2000, 3000, 5000, 8000];
const DEFAULT_LOCK_TIMEOUT_MS = 15000;
const DEFAULT_LOCK_POLL_MS = 100;
const HOOK_MARKER = '# sealbox-safe-git-main-tree-guard/v1';

function usage() {
  return [
    'Usage:',
    '  node scripts/safe-git.mjs submit --message <title> [--body <text>] --file <path> [--file <path> ...] [options]',
    '  node scripts/safe-git.mjs sync-main [options]',
    '  node scripts/safe-git.mjs install-hook [--force] [--workspace <dir>] [--json]',
    '  node scripts/safe-git.mjs uninstall-hook [--workspace <dir>] [--json]',
    '',
    'Multi-agent safe Git submit (isolated disposable worktree, direct FF push or GitHub PR + auto lossless sync),',
    'locked lossless local main sync (Windows CRLF & filemode aware), and optional primary-tree pre-commit guard.',
    '',
    'submit options:',
    '  --message <title>         Commit subject line (required)',
    '  --body <text>             Optional commit body',
    '  --file <path>             Repo-relative file to include (repeatable, required)',
    '  --branch <name>           Optional remote branch name (enables PR mode unless --no-pr)',
    '  --base <ref>              Base ref for disposable worktree (default: <remote>/<target>)',
    '  --expected-base <ref>     Commit edits started from for remote-conflict guard (default: HEAD)',
    '  --force-overwrite-base    Bypass remote-file-conflict guard after manual merge',
    '  --remote <name>           Git remote name (default: origin)',
    '  --target <branch>         Target branch (default: main)',
    '  --merge-method <method>   GitHub PR merge method: squash | merge | rebase (default: squash)',
    '  --no-fetch                Skip `git fetch --prune <remote>`',
    '  --no-pr                   With --branch: push plain branch without creating a GitHub PR',
    '  --no-merge                With --branch: create GitHub PR without running `gh pr merge`',
    '  --no-sync                 Skip automatic `sync-main` after push/merge',
    '  --dry-run                 Create commit in temp worktree and preview diff without pushing',
    '  --workspace <dir>         Repository directory (default: cwd)',
    '  --json                    Print machine-readable JSON result',
    '',
    'sync-main options:',
    '  --remote <name>           Git remote name (default: origin)',
    '  --branch <name>           Local & remote branch name (default: main)',
    '  --no-fetch                Skip `git fetch --prune <remote>`',
    '  --dry-run                 Inspect sync plan without mutating HEAD or files',
    '  --workspace <dir>         Repository directory (default: cwd)',
    '  --json                    Print machine-readable JSON result',
    '',
    'install-hook / uninstall-hook options:',
    '  --force                   Overwrite an existing non-safe-git pre-commit hook',
    '  --workspace <dir>         Repository directory (default: cwd)',
    '  --json                    Print machine-readable JSON result',
    '  -h, --help                Print this help and exit 0',
  ].join('\n');
}

function sleepSync(ms) {
  const wait = Math.trunc(ms);
  if (wait <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, wait);
}

function isPidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err.code !== 'ESRCH';
  }
}

function readLockOwner(lockPath) {
  try {
    return JSON.parse(readFileSync(lockPath, 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    return { corrupt: true, message: err.message };
  }
}

function acquireLockFileAtomic(lockPath, owner) {
  mkdirSync(dirname(lockPath), { recursive: true });
  writeFileSync(lockPath, JSON.stringify(owner), { flag: 'wx', mode: 0o600 });
}

function git(cwd, args, { allowFailure = false, encoding = 'utf8', env = process.env, input = undefined } = {}) {
  try {
    return {
      ok: true,
      stdout: execFileSync('git', args, {
        cwd,
        encoding,
        env,
        input,
        maxBuffer: 32 * 1024 * 1024,
        stdio: [input !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
      }),
      stderr: '',
    };
  } catch (err) {
    if (allowFailure) {
      return {
        ok: false,
        status: err.status ?? 1,
        stdout: err.stdout ?? '',
        stderr: typeof err.stderr === 'string' ? err.stderr : (err.stderr?.toString('utf8') ?? err.message),
      };
    }
    const detail = typeof err.stderr === 'string' ? err.stderr.trim() : (err.stderr?.toString('utf8')?.trim() ?? err.message);
    throw new Error(`git ${args.join(' ')} failed: ${detail || err.message}`);
  }
}

function resolveGitCommonDir(cwd) {
  return resolve(cwd, git(cwd, ['rev-parse', '--git-common-dir']).stdout.trim());
}

function withSyncLock(workspace, operation, {
  lockTimeoutMs = DEFAULT_LOCK_TIMEOUT_MS,
  lockPollMs = DEFAULT_LOCK_POLL_MS,
  sleep = sleepSync,
} = {}) {
  const realWorkspace = realpathSync(workspace);
  const commonDir = resolveGitCommonDir(realWorkspace);
  const lockPath = join(commonDir, 'sealbox-safe-git-sync.lock.json');
  const owner = {
    version: 1,
    workspace: realWorkspace,
    pid: process.pid,
    token: randomUUID(),
    startedAt: new Date().toISOString(),
  };
  let waitedMs = 0;

  while (true) {
    try {
      acquireLockFileAtomic(lockPath, owner);
      break;
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      const current = readLockOwner(lockPath);
      if (!current) continue;
      if (current.corrupt || !isPidAlive(current.pid)) {
        const recoveryPath = `${lockPath}.recovery`;
        const recoveryOwner = {
          version: 1,
          workspace: realWorkspace,
          pid: process.pid,
          token: randomUUID(),
          startedAt: new Date().toISOString(),
        };
        let recoveryAcquired = false;
        try {
          acquireLockFileAtomic(recoveryPath, recoveryOwner);
          recoveryAcquired = true;
        } catch (recErr) {
          if (recErr.code !== 'EEXIST') throw recErr;
          const recCurrent = readLockOwner(recoveryPath);
          if (recCurrent && (recCurrent.corrupt || !isPidAlive(recCurrent.pid))) {
            try { unlinkSync(recoveryPath); } catch { /* another waiter cleared it */ }
          }
        }
        if (recoveryAcquired) {
          try {
            const rechecked = readLockOwner(lockPath);
            if (rechecked && (rechecked.corrupt || (!isPidAlive(rechecked.pid) && rechecked.token === current.token))) {
              try { unlinkSync(lockPath); } catch { /* already cleared */ }
            }
          } finally {
            const recNow = readLockOwner(recoveryPath);
            if (recNow?.token === recoveryOwner.token) {
              try { unlinkSync(recoveryPath); } catch { /* ignore */ }
            }
          }
        }
        continue;
      }
      if (waitedMs >= lockTimeoutMs) {
        return {
          ok: false,
          exitCode: 2,
          status: 'blocked-by-sync-lock',
          lockPath,
          lockOwner: current,
          message: `另一同步进程（PID ${current.pid}）正持有锁 ${lockPath}，等待 ${lockTimeoutMs}ms 超时；请稍后重试。`,
        };
      }
      const step = Math.min(lockPollMs, Math.max(1, lockTimeoutMs - waitedMs));
      sleep(step);
      waitedMs += step;
    }
  }

  try {
    return operation();
  } finally {
    const current = readLockOwner(lockPath);
    if (current?.token === owner.token) {
      try { unlinkSync(lockPath); } catch { /* ignore */ }
    }
  }
}

export function isAlreadyMergedError(text) {
  return /already\s+(?:been\s+)?merged|pull request .* is already merged/i.test(String(text ?? ''));
}

export function isRetryableMergeError(text) {
  const message = String(text ?? '');
  if (!message) return false;
  if (/merge\s+conflict|not\s+mergeable.*conflict|\b401\b|\b403\b|bad credentials|unauthorized|forbidden|checks?\s+(?:failed|pending)|review.*required/i.test(message)) {
    return false;
  }
  return /\b(404|405|406|409|422|502|503|504)\b|not ready|mergeable.*unknown|still being computed|try again|temporar|etimedout|econnreset|socket hang up/i.test(message);
}

function extractExecErrorText(err) {
  const parts = [];
  if (err?.stderr) parts.push(Buffer.isBuffer(err.stderr) ? err.stderr.toString('utf8') : String(err.stderr));
  if (err?.stdout) parts.push(Buffer.isBuffer(err.stdout) ? err.stdout.toString('utf8') : String(err.stdout));
  if (err?.message) parts.push(String(err.message));
  return parts.join('\n').trim();
}

function defaultPrCreator({ branch, target, title, body, cwd }) {
  return execFileSync(
    'gh',
    ['pr', 'create', '--head', branch, '--base', target, '--title', title, '--body', body || title],
    { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  ).trim();
}

function defaultPrMerger({ branch, mergeMethod, cwd }) {
  const methodFlag = mergeMethod === 'merge' ? '--merge' : (mergeMethod === 'rebase' ? '--rebase' : '--squash');
  return execFileSync(
    'gh',
    ['pr', 'merge', branch, methodFlag, '--delete-branch'],
    { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
  ).trim();
}

function mergePrWithRetry({
  branch,
  mergeMethod,
  cwd,
  commitSha,
  retryDelaysMs = DEFAULT_MERGE_RETRY_DELAYS_MS,
  mergeRunner = defaultPrMerger,
  sleep = sleepSync,
}) {
  const totalAttempts = retryDelaysMs.length + 1;
  let lastErrorText = '';
  for (let attempt = 1; attempt <= totalAttempts; attempt += 1) {
    try {
      mergeRunner({ branch, mergeMethod, cwd, attempt });
      return { merged: true, attempts: attempt };
    } catch (err) {
      lastErrorText = extractExecErrorText(err);
      if (isAlreadyMergedError(lastErrorText)) {
        return { merged: true, attempts: attempt, alreadyMerged: true };
      }
      const canRetry = attempt < totalAttempts && isRetryableMergeError(lastErrorText);
      if (!canRetry) {
        throw new Error(
          `PR 分支 ${branch}（${commitSha.slice(0, 8)}）已推送，但自动合入失败（尝试 ${attempt}/${totalAttempts} 次）：${lastErrorText}`
        );
      }
      sleep(retryDelaysMs[attempt - 1]);
    }
  }
  throw new Error(
    `PR 分支 ${branch}（${commitSha.slice(0, 8)}）已推送，但自动合入重试耗尽：${lastErrorText}`
  );
}

function renderMainTreeGuardHook() {
  return [
    '#!/bin/sh',
    HOOK_MARKER,
    '# Blocks bare `git commit` in the primary shared working tree to prevent multi-agent divergence.',
    '# Allows `safe-git.mjs submit` (SEALBOX_SAFE_GIT_WORKTREE=1), linked git worktrees, or explicit opt-out.',
    'if [ "${SEALBOX_SAFE_GIT_WORKTREE:-0}" = "1" ] || [ "${SEALBOX_ALLOW_MAIN_TREE_COMMIT:-0}" = "1" ]; then',
    '  exit 0',
    'fi',
    'git_dir=$(git rev-parse --git-dir 2>/dev/null)',
    'common_dir=$(git rev-parse --git-common-dir 2>/dev/null)',
    'if [ -n "$git_dir" ] && [ -n "$common_dir" ]; then',
    '  abs_git=$(cd "$git_dir" && pwd -P)',
    '  abs_common=$(cd "$common_dir" && pwd -P)',
    '  if [ "$abs_git" != "$abs_common" ]; then',
    '    exit 0',
    '  fi',
    'fi',
    'branch=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo HEAD)',
    'echo "[safe-git pre-commit guard] 禁止在主共享工作树直接执行 git commit（当前分支：${branch}），以免引发多 Agent 分叉或串文件。" >&2',
    'echo "请改用隔离提交命令：" >&2',
    'echo "  node scripts/safe-git.mjs submit --message \\"<English title>\\" --body \\"<中文正文>\\" --file <path> [...]" >&2',
    'echo "若确需在主工作树手工提交，请使用 SEALBOX_ALLOW_MAIN_TREE_COMMIT=1 或 git commit --no-verify。" >&2',
    'exit 1',
    '',
  ].join('\n');
}

export function installHook({ workspace = process.cwd(), force = false } = {}) {
  const cwd = resolve(workspace);
  const commonDir = resolveGitCommonDir(cwd);
  const hookPath = join(commonDir, 'hooks', 'pre-commit');
  if (existsSync(hookPath)) {
    const existing = readFileSync(hookPath, 'utf8');
    if (!existing.includes(HOOK_MARKER) && !force) {
      return {
        ok: false,
        exitCode: 2,
        status: 'existing-foreign-hook',
        hookPath,
        message: `检测到非 safe-git 管理的既有 pre-commit hook：${hookPath}；为避免覆写，请核对后显式传 --force。`,
      };
    }
  }
  mkdirSync(dirname(hookPath), { recursive: true });
  writeFileSync(hookPath, renderMainTreeGuardHook(), { mode: 0o755 });
  try { chmodSync(hookPath, 0o755); } catch { /* ignore on Windows */ }
  return {
    ok: true,
    exitCode: 0,
    status: 'installed',
    hookPath,
  };
}

export function uninstallHook({ workspace = process.cwd() } = {}) {
  const cwd = resolve(workspace);
  const commonDir = resolveGitCommonDir(cwd);
  const hookPath = join(commonDir, 'hooks', 'pre-commit');
  if (!existsSync(hookPath)) {
    return {
      ok: true,
      exitCode: 0,
      status: 'not-installed',
      hookPath,
    };
  }
  const existing = readFileSync(hookPath, 'utf8');
  if (!existing.includes(HOOK_MARKER)) {
    return {
      ok: false,
      exitCode: 2,
      status: 'existing-foreign-hook',
      hookPath,
      message: `拒绝删除非 safe-git 管理的 pre-commit hook：${hookPath}。`,
    };
  }
  unlinkSync(hookPath);
  return {
    ok: true,
    exitCode: 0,
    status: 'uninstalled',
    hookPath,
  };
}

export function normalizeRepoRelativePath(rawPath) {
  if (typeof rawPath !== 'string' || !rawPath.trim()) {
    throw new Error('文件路径不能为空');
  }
  const unified = rawPath.trim().replaceAll('\\', '/');
  if (isAbsolute(unified) || unified.startsWith('/') || /^[A-Za-z]:/.test(unified)) {
    throw new Error(`--file 必须使用仓库相对路径：${rawPath}`);
  }
  const normalized = posix.normalize(unified);
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    throw new Error(`--file 路径越出仓库边界：${rawPath}`);
  }
  if (FORBIDDEN_PREFIXES.some(prefix => normalized === prefix.slice(0, -1) || normalized.startsWith(prefix))) {
    throw new Error(`禁止通过 --file 提交私有/缓存/构建路径：${normalized}`);
  }
  const name = basename(normalized).toLowerCase();
  if (name === '.env' || name.startsWith('.env.') || FORBIDDEN_EXTENSIONS.some(ext => name.endsWith(ext))) {
    throw new Error(`禁止通过 --file 提交私有凭据或密码库文件：${normalized}`);
  }
  return normalized;
}

function listChangedPaths(cwd, range) {
  const res = git(cwd, ['diff', '--name-only', '--no-renames', '--no-ext-diff', '--no-textconv', '-z', range]);
  return res.stdout.split('\0').filter(Boolean);
}

function listDirtyPaths(cwd) {
  const res = git(cwd, ['status', '--porcelain=v1', '-z', '-uall']);
  const tokens = res.stdout.split('\0');
  const dirty = new Set();
  for (let i = 0; i < tokens.length; i += 1) {
    const entry = tokens[i];
    if (!entry) continue;
    const status = entry.slice(0, 2);
    const path = entry.slice(3);
    if (path) dirty.add(path);
    if (status[0] === 'R' || status[0] === 'C' || status[1] === 'R' || status[1] === 'C') {
      const origPath = tokens[i + 1];
      if (origPath) dirty.add(origPath);
      i += 1;
    }
  }
  return dirty;
}

function readGitTreeEntry(cwd, ref, relPath) {
  const res = git(cwd, ['ls-tree', '-z', ref, '--', relPath]);
  const raw = res.stdout.split('\0').find(Boolean);
  if (!raw) return null;
  const tabIdx = raw.indexOf('\t');
  if (tabIdx < 0) return null;
  const [mode, type, oid] = raw.slice(0, tabIdx).split(' ');
  return { mode, type, oid };
}

function isFileModeTracked(cwd) {
  const res = git(cwd, ['config', '--bool', '--get', 'core.filemode'], { allowFailure: true });
  if (!res.ok) return process.platform !== 'win32';
  return res.stdout.trim() === 'true';
}

/**
 * Checks whether the on-disk file at `relPath` matches `targetEntry` using Git's own
 * clean filters (`git hash-object --stdin --path=<relPath>`), so Windows CRLF (`core.autocrlf=true`)
 * and `core.filemode=false` never produce false-positive overlap conflicts.
 */
function diskMatchesTargetEntry(cwd, relPath, targetEntry, trackFileMode) {
  const fullPath = join(cwd, relPath);
  let stat = null;
  try {
    stat = lstatSync(fullPath);
  } catch (err) {
    if (err.code !== 'ENOENT') return false;
  }

  if (!targetEntry) {
    return stat === null;
  }
  if (!stat) return false;
  if (targetEntry.type !== 'blob') return false;

  if (targetEntry.mode === '120000') {
    if (!stat.isSymbolicLink()) return false;
    const expectedBlob = git(cwd, ['cat-file', 'blob', targetEntry.oid], { encoding: null }).stdout;
    return Buffer.compare(Buffer.from(readlinkSync(fullPath), 'utf8'), expectedBlob) === 0;
  }
  if (targetEntry.mode === '100644' || targetEntry.mode === '100755') {
    if (!stat.isFile()) return false;
    if (trackFileMode) {
      const expectedExec = targetEntry.mode === '100755';
      const actualExec = (stat.mode & 0o111) !== 0;
      if (expectedExec !== actualExec) return false;
    }
    const rawBytes = readFileSync(fullPath);
    const hashed = git(cwd, ['hash-object', '--stdin', '--path', relPath], {
      encoding: 'utf8',
      input: rawBytes,
    }).stdout.trim();
    return hashed === targetEntry.oid;
  }
  return false;
}

function inProgressOperation(cwd) {
  const gitDir = resolve(cwd, git(cwd, ['rev-parse', '--git-dir']).stdout.trim());
  for (const marker of ['MERGE_HEAD', 'REBASE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply']) {
    if (existsSync(join(gitDir, marker))) return marker;
  }
  return null;
}

export function syncMain({
  workspace = process.cwd(),
  remote = 'origin',
  branch = 'main',
  fetch = true,
  dryRun = false,
  lockTimeoutMs = DEFAULT_LOCK_TIMEOUT_MS,
  lockPollMs = DEFAULT_LOCK_POLL_MS,
  sleep = sleepSync,
} = {}) {
  const cwd = resolve(workspace);
  const runSync = () => {
    const activeOp = inProgressOperation(cwd);
    if (activeOp) {
      return {
        ok: false,
        exitCode: 2,
        status: 'blocked-by-git-operation',
        message: `工作区存在进行中的 Git 操作（${activeOp}），请先处理完毕后再同步。`,
      };
    }

    const currentBranch = git(cwd, ['rev-parse', '--abbrev-ref', 'HEAD']).stdout.trim();
    if (currentBranch !== branch) {
      return {
        ok: false,
        exitCode: 2,
        status: 'wrong-branch',
        branch: currentBranch,
        expectedBranch: branch,
        message: `当前分支为 ${currentBranch}，而非 ${branch}；已停止同步。`,
      };
    }

    if (fetch) {
      git(cwd, ['fetch', '--prune', remote]);
    }

    const targetRef = `${remote}/${branch}`;
    const headSha = git(cwd, ['rev-parse', 'HEAD']).stdout.trim();
    const targetSha = git(cwd, ['rev-parse', targetRef]).stdout.trim();

    if (headSha === targetSha) {
      return {
        ok: true,
        exitCode: 0,
        status: 'up-to-date',
        head: headSha,
        target: targetSha,
        incomingCount: 0,
      };
    }

    const isAncestor = git(cwd, ['merge-base', '--is-ancestor', headSha, targetSha], { allowFailure: true }).ok;
    if (!isAncestor) {
      return {
        ok: false,
        exitCode: 2,
        status: 'local-ahead-or-diverged',
        head: headSha,
        target: targetSha,
        message: `本地 ${branch}（${headSha.slice(0, 8)}）领先于或分叉自 ${targetRef}（${targetSha.slice(0, 8)}），无法快进追平。`,
      };
    }

    const incoming = listChangedPaths(cwd, `${headSha}..${targetSha}`);
    const dirty = listDirtyPaths(cwd);
    const overlapping = incoming.filter(p => dirty.has(p));
    const cleanIncoming = incoming.filter(p => !dirty.has(p));

    if (overlapping.length === 0) {
      if (!dryRun) {
        git(cwd, ['merge', '--ff-only', targetSha]);
      }
      return {
        ok: true,
        exitCode: 0,
        status: dryRun ? 'would-fast-forward' : 'fast-forwarded',
        previousHead: headSha,
        head: dryRun ? headSha : targetSha,
        target: targetSha,
        incomingCount: incoming.length,
        preservedDirtyCount: dirty.size,
      };
    }

    // Case B: overlapping paths exist; never run global `git stash`.
    const staged = git(cwd, ['diff', '--cached', '--name-only', '-z']).stdout.split('\0').filter(Boolean);
    if (staged.length > 0) {
      return {
        ok: false,
        exitCode: 2,
        status: 'blocked-by-staged-changes',
        head: headSha,
        target: targetSha,
        stagedPaths: staged,
        overlappingPaths: overlapping,
        message: `暂存区存在 ${staged.length} 个已暂存文件且存在路径重叠；为避免取消暂存他人改动，已停止同步。`,
      };
    }

    const trackFileMode = isFileModeTracked(cwd);
    const conflictingPaths = [];
    for (const relPath of overlapping) {
      const entry = readGitTreeEntry(cwd, targetSha, relPath);
      if (!diskMatchesTargetEntry(cwd, relPath, entry, trackFileMode)) {
        conflictingPaths.push(relPath);
      }
    }

    if (conflictingPaths.length > 0) {
      return {
        ok: false,
        exitCode: 2,
        status: 'blocked-by-live-overlap',
        head: headSha,
        target: targetSha,
        conflictingPaths,
        message: `${conflictingPaths.length} 个未提交文件与 ${targetRef} 存在实质差异，禁止全局 stash；请待对应任务收尾或仅对本任务路径处理。`,
      };
    }

    // Every overlapping dirty/untracked file already matches targetSha under Git's clean filters.
    // Update only clean incoming files, then advance HEAD+index losslessly via `reset --mixed`.
    if (!dryRun) {
      const toCheckout = [];
      const toRemove = [];
      for (const relPath of cleanIncoming) {
        const entry = readGitTreeEntry(cwd, targetSha, relPath);
        if (entry) toCheckout.push(relPath);
        else toRemove.push(relPath);
      }
      for (let i = 0; i < toCheckout.length; i += 100) {
        git(cwd, ['checkout', targetSha, '--', ...toCheckout.slice(i, i + 100)]);
      }
      for (const relPath of toRemove) {
        rmSync(join(cwd, relPath), { force: true });
      }
      git(cwd, ['reset', '--mixed', targetSha]);
    }

    return {
      ok: true,
      exitCode: 0,
      status: dryRun ? 'would-lossless-sync' : 'lossless-synced',
      previousHead: headSha,
      head: dryRun ? headSha : targetSha,
      target: targetSha,
      incomingCount: incoming.length,
      byteIdenticalOverlapCount: overlapping.length,
      cleanUpdatedCount: cleanIncoming.length,
      preservedDirtyCount: dirty.size - overlapping.length,
    };
  };

  if (dryRun) return runSync();
  return withSyncLock(cwd, runSync, { lockTimeoutMs, lockPollMs, sleep });
}

export function submitFiles({
  workspace = process.cwd(),
  branch = null,
  message,
  body = '',
  files = [],
  remote = 'origin',
  target = 'main',
  base = null,
  expectedBase = 'HEAD',
  forceOverwriteBase = false,
  fetch = true,
  createPr = true,
  mergePr = true,
  mergeMethod = 'squash',
  autoSync = true,
  dryRun = false,
  mergeRetryDelaysMs = DEFAULT_MERGE_RETRY_DELAYS_MS,
  prCreator = defaultPrCreator,
  mergeRunner = defaultPrMerger,
  lockTimeoutMs = DEFAULT_LOCK_TIMEOUT_MS,
  lockPollMs = DEFAULT_LOCK_POLL_MS,
  sleep = sleepSync,
} = {}) {
  const cwd = resolve(workspace);
  if (!message || !message.trim()) throw new Error('请指定 --message <英文提交标题>');
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error('请至少指定一个 --file <仓库相对路径>');
  }

  const branchName = branch && branch.trim() ? branch.trim() : null;
  const uniqueFiles = [...new Set(files.map(normalizeRepoRelativePath))];
  const baseRef = base || `${remote}/${target}`;

  if (fetch && !base) {
    git(cwd, ['fetch', '--prune', remote]);
  }

  const baseSha = git(cwd, ['rev-parse', baseRef]).stdout.trim();
  const expectedSha = git(cwd, ['rev-parse', expectedBase]).stdout.trim();

  if (!forceOverwriteBase && expectedSha !== baseSha) {
    const remoteChanged = new Set(listChangedPaths(cwd, `${expectedSha}..${baseSha}`));
    const conflicts = uniqueFiles.filter(f => remoteChanged.has(f));
    if (conflicts.length > 0) {
      return {
        ok: false,
        exitCode: 2,
        status: 'remote-file-conflict',
        base: baseSha,
        expectedBase: expectedSha,
        conflictingPaths: conflicts,
        message: `以下待提交文件在 ${expectedBase}..${baseRef} 期间已被远端更新，已中止以避免静默覆盖；请先在隔离 worktree 合并冲突或核对后显式传入 --force-overwrite-base：${conflicts.join(', ')}`,
      };
    }
  }

  const worktreeDir = mkdtempSync(join(tmpdir(), 'sb-submit-'));
  let worktreeAdded = false;
  let submitResult = null;
  try {
    git(cwd, ['worktree', 'add', '--detach', worktreeDir, baseSha]);
    worktreeAdded = true;

    for (const relPath of uniqueFiles) {
      const src = join(cwd, relPath);
      const dst = join(worktreeDir, relPath);
      let stat = null;
      try {
        stat = lstatSync(src);
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
      }

      if (!stat) {
        if (existsSync(dst)) {
          rmSync(dst, { force: true });
        } else if (!readGitTreeEntry(cwd, baseSha, relPath)) {
          throw new Error(`指定文件在工作区和基线 ${baseRef} 中均不存在：${relPath}`);
        }
      } else if (stat.isSymbolicLink()) {
        mkdirSync(dirname(dst), { recursive: true });
        rmSync(dst, { force: true });
        symlinkSync(readlinkSync(src), dst);
      } else if (stat.isFile()) {
        mkdirSync(dirname(dst), { recursive: true });
        rmSync(dst, { force: true });
        copyFileSync(src, dst);
        if (process.platform !== 'win32') {
          chmodSync(dst, stat.mode & 0o777);
        }
      } else {
        throw new Error(`--file 仅支持普通文件或符号链接（不支持目录）：${relPath}`);
      }
    }

    git(worktreeDir, ['add', '-A', '--', ...uniqueFiles]);
    const hasDiff = !git(worktreeDir, ['diff', '--cached', '--quiet'], { allowFailure: true }).ok;
    if (!hasDiff) {
      return {
        ok: false,
        exitCode: 1,
        status: 'no-changes',
        base: baseSha,
        files: uniqueFiles,
        message: '指定文件相对基线无任何实际变更，未创建提交。',
      };
    }

    const diffStat = git(worktreeDir, ['diff', '--cached', '--stat']).stdout.trim();
    const commitArgs = ['commit', '-m', message.trim()];
    if (body && body.trim()) commitArgs.push('-m', body.trim());
    git(worktreeDir, commitArgs, {
      env: { ...process.env, SEALBOX_SAFE_GIT_WORKTREE: '1' },
    });
    const commitSha = git(worktreeDir, ['rev-parse', 'HEAD']).stdout.trim();

    if (dryRun) {
      return {
        ok: true,
        exitCode: 0,
        status: 'dry-run',
        mode: branchName ? 'pr' : 'direct',
        branch: branchName || target,
        base: baseSha,
        commitSha,
        files: uniqueFiles,
        diffStat,
      };
    }

    if (!branchName) {
      // Direct atomic fast-forward push onto remote/<target> (no gh token, no temp branch).
      git(worktreeDir, ['push', remote, `HEAD:refs/heads/${target}`]);
      submitResult = {
        ok: true,
        exitCode: 0,
        status: 'pushed-direct',
        mode: 'direct',
        branch: target,
        base: baseSha,
        commitSha,
        files: uniqueFiles,
        diffStat,
        merged: true,
      };
    } else {
      git(worktreeDir, ['push', remote, `HEAD:refs/heads/${branchName}`]);
      let prUrl = null;
      let merged = false;
      let mergeAttempts = 0;
      if (createPr) {
        prUrl = prCreator({
          branch: branchName,
          target,
          title: message.trim(),
          body: body.trim(),
          cwd: worktreeDir,
        });
        if (mergePr) {
          const mergeOutcome = mergePrWithRetry({
            branch: branchName,
            mergeMethod,
            cwd: worktreeDir,
            commitSha,
            retryDelaysMs: mergeRetryDelaysMs,
            mergeRunner,
            sleep,
          });
          merged = mergeOutcome.merged;
          mergeAttempts = mergeOutcome.attempts;
        }
      }
      submitResult = {
        ok: true,
        exitCode: 0,
        status: merged ? 'merged' : 'pushed-branch',
        mode: createPr ? 'pr' : 'branch',
        branch: branchName,
        base: baseSha,
        commitSha,
        files: uniqueFiles,
        diffStat,
        merged,
        ...(prUrl ? { prUrl } : {}),
        ...(merged ? { mergeAttempts } : {}),
      };
    }
  } finally {
    if (worktreeAdded) {
      git(cwd, ['worktree', 'remove', '--force', worktreeDir], { allowFailure: true });
      git(cwd, ['worktree', 'prune'], { allowFailure: true });
    }
    rmSync(worktreeDir, { recursive: true, force: true });
  }

  if (submitResult.merged && autoSync) {
    try {
      submitResult.sync = syncMain({
        workspace: cwd,
        remote,
        branch: target,
        fetch: true,
        dryRun: false,
        lockTimeoutMs,
        lockPollMs,
        sleep,
      });
    } catch (err) {
      submitResult.sync = {
        ok: false,
        exitCode: 1,
        status: 'auto-sync-error',
        message: err.message,
      };
    }
  }

  return submitResult;
}

function formatTextResult(result) {
  if (result.status === 'dry-run') {
    return `[safe-git submit --dry-run] mode=${result.mode} target=${result.branch} base=${result.base.slice(0, 8)} files=${result.files.length}\n${result.diffStat}`;
  }
  if (result.ok) {
    const parts = [`[safe-git] status=${result.status}`];
    if (result.commitSha) parts.push(`commit=${result.commitSha.slice(0, 8)}`);
    if (result.mergeAttempts && result.mergeAttempts > 1) parts.push(`mergeAttempts=${result.mergeAttempts}`);
    if (result.head) parts.push(`head=${result.head.slice(0, 8)}`);
    if (result.byteIdenticalOverlapCount) parts.push(`overlapSynced=${result.byteIdenticalOverlapCount}`);
    if (result.preservedDirtyCount !== undefined) parts.push(`preservedDirty=${result.preservedDirtyCount}`);
    if (result.hookPath) parts.push(`hook=${result.hookPath}`);
    if (result.sync) {
      parts.push(
        result.sync.ok
          ? `sync=${result.sync.status}(${result.sync.head?.slice(0, 8) ?? ''})`
          : `sync=skipped(${result.sync.status})`
      );
    }
    return parts.join(' ');
  }
  return result.message || `[safe-git] failed (${result.status})`;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  try {
    const rawArgs = process.argv.slice(2);
    if (rawArgs.length === 0 || rawArgs[0] === '--help' || rawArgs[0] === '-h') {
      console.log(usage());
      process.exit(0);
    }
    const command = rawArgs[0];
    const args = rawArgs.slice(1);
    if (args.includes('--help') || args.includes('-h')) {
      console.log(usage());
      process.exit(0);
    }

    if (command === 'sync-main') {
      const { values } = parseArgs({
        args,
        options: {
          remote: { type: 'string', default: 'origin' },
          branch: { type: 'string', default: 'main' },
          'no-fetch': { type: 'boolean', default: false },
          'dry-run': { type: 'boolean', default: false },
          workspace: { type: 'string', default: process.cwd() },
          json: { type: 'boolean', default: false },
        },
      });
      const result = syncMain({
        workspace: values.workspace,
        remote: values.remote,
        branch: values.branch,
        fetch: !values['no-fetch'],
        dryRun: values['dry-run'],
      });
      console.log(values.json ? JSON.stringify(result, null, 2) : formatTextResult(result));
      process.exitCode = result.exitCode;
    } else if (command === 'submit') {
      const { values } = parseArgs({
        args,
        options: {
          branch: { type: 'string' },
          message: { type: 'string' },
          body: { type: 'string', default: '' },
          file: { type: 'string', multiple: true, default: [] },
          remote: { type: 'string', default: 'origin' },
          target: { type: 'string', default: 'main' },
          base: { type: 'string' },
          'expected-base': { type: 'string', default: 'HEAD' },
          'force-overwrite-base': { type: 'boolean', default: false },
          'merge-method': { type: 'string', default: 'squash' },
          'no-fetch': { type: 'boolean', default: false },
          'no-merge': { type: 'boolean', default: false },
          'no-pr': { type: 'boolean', default: false },
          'no-sync': { type: 'boolean', default: false },
          'dry-run': { type: 'boolean', default: false },
          workspace: { type: 'string', default: process.cwd() },
          json: { type: 'boolean', default: false },
        },
      });
      const result = submitFiles({
        workspace: values.workspace,
        branch: values.branch ?? null,
        message: values.message,
        body: values.body,
        files: values.file,
        remote: values.remote,
        target: values.target,
        base: values.base ?? null,
        expectedBase: values['expected-base'],
        forceOverwriteBase: values['force-overwrite-base'],
        mergeMethod: values['merge-method'],
        fetch: !values['no-fetch'],
        createPr: !values['no-pr'],
        mergePr: !values['no-merge'],
        autoSync: !values['no-sync'],
        dryRun: values['dry-run'],
      });
      console.log(values.json ? JSON.stringify(result, null, 2) : formatTextResult(result));
      process.exitCode = result.exitCode;
    } else if (command === 'install-hook' || command === 'uninstall-hook') {
      const { values } = parseArgs({
        args,
        options: {
          force: { type: 'boolean', default: false },
          workspace: { type: 'string', default: process.cwd() },
          json: { type: 'boolean', default: false },
        },
      });
      const result = command === 'install-hook'
        ? installHook({ workspace: values.workspace, force: values.force })
        : uninstallHook({ workspace: values.workspace });
      console.log(values.json ? JSON.stringify(result, null, 2) : formatTextResult(result));
      process.exitCode = result.exitCode;
    } else {
      throw new Error(`未知子命令：${command}（支持 submit | sync-main | install-hook | uninstall-hook）`);
    }
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  }
}
