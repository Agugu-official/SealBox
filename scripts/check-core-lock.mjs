// CI and release builds must use the same upstream as the native package.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../", import.meta.url);
const read = (name) => readFileSync(new URL(name, root), "utf8");
for (const file of [".cargo/config.toml", ".cargo/config"]) {
  assert(!existsSync(new URL(file, root)), "Disable local Cargo overrides before checking a release");
}
const lock = read("Cargo.lock").replaceAll("\r\n", "\n");
assert(!/path\+file:\/\/|\[\[\s*patch\.unused\s*\]\]/i.test(lock), "Local path or unused patch in Cargo.lock");
const { tag, commit, checksumsSha256 } = JSON.parse(read("scripts/core-release.json"));
assert.match(tag, /^v\d+\.\d+\.\d+$/);
assert.match(commit, /^[0-9a-f]{40}$/);
assert.match(checksumsSha256, /^[0-9a-f]{64}$/);
const source = "git+https://github.com/Agugu-official/sealbox-core.git?tag=" + tag;

// Patched path dependencies can have NO source field at all in Cargo.lock.
const packages = lock.split(/^\[\[package\]\]$/m).slice(1);
for (const name of ["sealbox-sdk", "sealbox-core", "sealbox-7z-sys"]) {
  const entries = packages.filter((block) => block.startsWith('\nname = "' + name + '"\n'));
  assert.equal(entries.length, 1, "Expected a single locked " + name);
  const origin = entries[0].match(/^source = "([^"]+)"$/m)?.[1];
  assert.equal(origin, source + "#" + commit, name + " must use the pinned Core revision");
}

const metadata = JSON.parse(execFileSync("cargo", [
  "metadata", "--locked", "--no-deps", "--format-version", "1",
], { cwd: fileURLToPath(root), encoding: "utf8" }));
assert.deepEqual(metadata.packages.map((pkg) => pkg.name), ["sealbox-desktop"]);
const [desktop] = metadata.packages;
const own = desktop.dependencies.filter((dep) => dep.name.startsWith("sealbox-"));
assert.deepEqual(own.map((dep) => dep.name), ["sealbox-sdk"]);
assert.equal(own[0].source, source);
assert.deepEqual(desktop.features.foss, ["sealbox-sdk/foss"]);
console.log("Desktop uses Core %s at %s through sealbox-sdk", tag, commit);
