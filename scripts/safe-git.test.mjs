import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  installHook,
  normalizeRepoRelativePath,
  submitFiles,
  syncMain,
  uninstallHook,
} from './safe-git.mjs';

function runGit(cwd, args) {
  return execFileSync('git', args, { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
}

function createFixtureRepos({ autocrlf = 'true' } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'sb-safe-git-test-'));
  const remoteDir = join(root, 'remote.git');
  const mainWork = join(root, 'main');
  const peerWork = join(root, 'peer');

  runGit(root, ['init', '--bare', remoteDir]);
  runGit(remoteDir, ['symbolic-ref', 'HEAD', 'refs/heads/main']);

  runGit(root, ['clone', remoteDir, mainWork]);
  runGit(mainWork, ['checkout', '-b', 'main']);
  runGit(mainWork, ['config', 'user.name', 'Test User']);
  runGit(mainWork, ['config', 'user.email', 'test@example.com']);
  runGit(mainWork, ['config', 'core.autocrlf', autocrlf]);
  writeFileSync(join(mainWork, 'README.md'), 'hello\n', 'utf8');
  writeFileSync(join(mainWork, 'shared.txt'), 'v1\n', 'utf8');
  runGit(mainWork, ['add', '-A']);
  runGit(mainWork, ['commit', '-m', 'chore: initial']);
  runGit(mainWork, ['push', '-u', 'origin', 'main']);

  runGit(root, ['clone', remoteDir, peerWork]);
  runGit(peerWork, ['config', 'user.name', 'Peer User']);
  runGit(peerWork, ['config', 'user.email', 'peer@example.com']);
  runGit(peerWork, ['config', 'core.autocrlf', autocrlf]);

  return {
    root,
    remoteDir,
    mainWork,
    peerWork,
    cleanup() {
      rmSync(root, { recursive: true, force: true });
    },
  };
}

test('normalizeRepoRelativePath rejects forbidden, traversal, and credential paths', () => {
  assert.equal(normalizeRepoRelativePath('crates\\sealbox-core\\src\\lib.rs'), 'crates/sealbox-core/src/lib.rs');
  assert.throws(() => normalizeRepoRelativePath('../outside.rs'), /越出仓库边界/);
  assert.throws(() => normalizeRepoRelativePath('C:/Windows/win.ini'), /相对路径/);
  assert.throws(() => normalizeRepoRelativePath('target/debug/sealbox.exe'), /私有\/缓存\/构建路径/);
  assert.throws(() => normalizeRepoRelativePath('build/native/win-x64/7z.dll'), /私有\/缓存\/构建路径/);
  assert.throws(() => normalizeRepoRelativePath('dist/SealBox-win-x64-full-portable.zip'), /私有\/缓存\/构建路径/);
  assert.throws(() => normalizeRepoRelativePath('dist\\SealBox-win-x64-foss-portable\\7z.dll'), /私有\/缓存\/构建路径/);
  assert.throws(() => normalizeRepoRelativePath('out/debug/sealbox-desktop.exe'), /私有\/缓存\/构建路径/);
  assert.throws(() => normalizeRepoRelativePath('out/release-foss/7z.dll'), /私有\/缓存\/构建路径/);
  assert.throws(() => normalizeRepoRelativePath('out'), /私有\/缓存\/构建路径/);
  assert.equal(normalizeRepoRelativePath('scripts/stage-app.ps1'), 'scripts/stage-app.ps1');
  assert.equal(normalizeRepoRelativePath('docs/outline.md'), 'docs/outline.md');
  assert.equal(normalizeRepoRelativePath('crates/sealbox-core/src/out/mod.rs'), 'crates/sealbox-core/src/out/mod.rs');
  assert.throws(() => normalizeRepoRelativePath('my.sbvault'), /私有凭据或密码库/);
  assert.throws(() => normalizeRepoRelativePath('.env.local'), /私有凭据或密码库/);
});

test('syncMain fast-forwards cleanly while preserving unrelated dirty and untracked files', () => {
  const fx = createFixtureRepos();
  try {
    writeFileSync(join(fx.peerWork, 'remote-new.txt'), 'from peer\n', 'utf8');
    runGit(fx.peerWork, ['add', 'remote-new.txt']);
    runGit(fx.peerWork, ['commit', '-m', 'feat: add remote file']);
    runGit(fx.peerWork, ['push', 'origin', 'main']);

    // Live parallel edits in mainWork
    writeFileSync(join(fx.mainWork, 'README.md'), 'dirty local readme\n', 'utf8');
    writeFileSync(join(fx.mainWork, 'untracked.txt'), 'wip\n', 'utf8');

    const res = syncMain({ workspace: fx.mainWork });
    assert.equal(res.ok, true);
    assert.equal(res.status, 'fast-forwarded');
    assert.equal(res.preservedDirtyCount, 2);
    assert.equal(readFileSync(join(fx.mainWork, 'remote-new.txt'), 'utf8').replaceAll('\r\n', '\n'), 'from peer\n');
    assert.equal(readFileSync(join(fx.mainWork, 'README.md'), 'utf8'), 'dirty local readme\n');
    assert.equal(readFileSync(join(fx.mainWork, 'untracked.txt'), 'utf8'), 'wip\n');
  } finally {
    fx.cleanup();
  }
});

test('syncMain performs lossless sync on CRLF-identical overlapping files without git stash', () => {
  const fx = createFixtureRepos({ autocrlf: 'true' });
  try {
    // Peer updates shared.txt and adds clean-incoming.txt
    writeFileSync(join(fx.peerWork, 'shared.txt'), 'line1\nline2\n', 'utf8');
    writeFileSync(join(fx.peerWork, 'clean-incoming.txt'), 'incoming\n', 'utf8');
    runGit(fx.peerWork, ['add', '-A']);
    runGit(fx.peerWork, ['commit', '-m', 'feat: update shared']);
    runGit(fx.peerWork, ['push', 'origin', 'main']);

    // Local working tree has CRLF version of shared.txt (matching Git clean blob) + unrelated parallel edit
    writeFileSync(join(fx.mainWork, 'shared.txt'), 'line1\r\nline2\r\n', 'utf8');
    writeFileSync(join(fx.mainWork, 'parallel-wip.txt'), 'keep me\n', 'utf8');

    const res = syncMain({ workspace: fx.mainWork });
    assert.equal(res.ok, true, `unexpected sync failure: ${JSON.stringify(res)}`);
    assert.equal(res.status, 'lossless-synced');
    assert.equal(res.byteIdenticalOverlapCount, 1);
    assert.equal(res.preservedDirtyCount, 1);
    assert.equal(readFileSync(join(fx.mainWork, 'clean-incoming.txt'), 'utf8').replaceAll('\r\n', '\n'), 'incoming\n');
    assert.equal(readFileSync(join(fx.mainWork, 'parallel-wip.txt'), 'utf8'), 'keep me\n');
    assert.equal(runGit(fx.mainWork, ['rev-parse', 'HEAD']), runGit(fx.mainWork, ['rev-parse', 'origin/main']));
  } finally {
    fx.cleanup();
  }
});

test('syncMain blocks safely on live content conflict or staged overlap without mutating files', () => {
  const fx = createFixtureRepos();
  try {
    writeFileSync(join(fx.peerWork, 'shared.txt'), 'remote version\n', 'utf8');
    runGit(fx.peerWork, ['add', 'shared.txt']);
    runGit(fx.peerWork, ['commit', '-m', 'feat: remote shared']);
    runGit(fx.peerWork, ['push', 'origin', 'main']);

    writeFileSync(join(fx.mainWork, 'shared.txt'), 'conflicting local edit\n', 'utf8');
    const conflictRes = syncMain({ workspace: fx.mainWork });
    assert.equal(conflictRes.ok, false);
    assert.equal(conflictRes.status, 'blocked-by-live-overlap');
    assert.deepEqual(conflictRes.conflictingPaths, ['shared.txt']);
    assert.equal(readFileSync(join(fx.mainWork, 'shared.txt'), 'utf8'), 'conflicting local edit\n');

    // Staged change check
    writeFileSync(join(fx.mainWork, 'shared.txt'), 'remote version\n', 'utf8');
    writeFileSync(join(fx.mainWork, 'staged-other.txt'), 'staged\n', 'utf8');
    runGit(fx.mainWork, ['add', 'staged-other.txt']);
    const stagedRes = syncMain({ workspace: fx.mainWork });
    assert.equal(stagedRes.ok, false);
    assert.equal(stagedRes.status, 'blocked-by-staged-changes');
  } finally {
    fx.cleanup();
  }
});

test('submitFiles commits only explicit files in disposable worktree, pushes direct, and auto-syncs losslessly', () => {
  const fx = createFixtureRepos();
  try {
    mkdirSync(join(fx.mainWork, 'crates'), { recursive: true });
    writeFileSync(join(fx.mainWork, 'crates', 'task_a.rs'), 'pub fn a() {}\n', 'utf8');
    writeFileSync(join(fx.mainWork, 'crates', 'parallel_b.rs'), 'pub fn wip_b() {}\n', 'utf8');

    const res = submitFiles({
      workspace: fx.mainWork,
      message: 'feat: add task_a module',
      body: '仅提交 task_a，不影响并行改动。',
      files: ['crates/task_a.rs'],
    });

    assert.equal(res.ok, true, `unexpected submit failure: ${JSON.stringify(res)}`);
    assert.equal(res.status, 'pushed-direct');
    assert.equal(res.sync.ok, true);
    assert.equal(res.sync.status, 'lossless-synced');
    assert.equal(runGit(fx.mainWork, ['rev-parse', 'HEAD']), runGit(fx.mainWork, ['rev-parse', 'origin/main']));

    // Verify remote only got task_a.rs and parallel_b.rs stayed untouched in working tree
    const remoteFiles = runGit(fx.mainWork, ['ls-tree', '-r', '--name-only', 'origin/main']).split('\n');
    assert.ok(remoteFiles.includes('crates/task_a.rs'));
    assert.ok(!remoteFiles.includes('crates/parallel_b.rs'));
    assert.equal(readFileSync(join(fx.mainWork, 'crates', 'parallel_b.rs'), 'utf8'), 'pub fn wip_b() {}\n');

    // No lock file left in working tree
    assert.equal(existsSync(join(fx.mainWork, '.cache')), false);
  } finally {
    fx.cleanup();
  }
});

test('submitFiles blocks silent overwrite when remote changed a target file since expectedBase', () => {
  const fx = createFixtureRepos();
  try {
    const startSha = runGit(fx.mainWork, ['rev-parse', 'HEAD']);
    writeFileSync(join(fx.peerWork, 'shared.txt'), 'peer changed first\n', 'utf8');
    runGit(fx.peerWork, ['add', 'shared.txt']);
    runGit(fx.peerWork, ['commit', '-m', 'fix: peer edit']);
    runGit(fx.peerWork, ['push', 'origin', 'main']);

    writeFileSync(join(fx.mainWork, 'shared.txt'), 'local stale edit\n', 'utf8');
    const res = submitFiles({
      workspace: fx.mainWork,
      message: 'fix: local edit',
      files: ['shared.txt'],
      expectedBase: startSha,
    });
    assert.equal(res.ok, false);
    assert.equal(res.status, 'remote-file-conflict');
    assert.deepEqual(res.conflictingPaths, ['shared.txt']);
  } finally {
    fx.cleanup();
  }
});

test('installHook and uninstallHook manage marker-guarded pre-commit hook cleanly', () => {
  const fx = createFixtureRepos();
  try {
    const inst = installHook({ workspace: fx.mainWork });
    assert.equal(inst.ok, true);
    assert.equal(inst.status, 'installed');
    assert.equal(existsSync(inst.hookPath), true);

    const uninst = uninstallHook({ workspace: fx.mainWork });
    assert.equal(uninst.ok, true);
    assert.equal(uninst.status, 'uninstalled');
    assert.equal(existsSync(inst.hookPath), false);
  } finally {
    fx.cleanup();
  }
});
