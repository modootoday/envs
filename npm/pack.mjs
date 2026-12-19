#!/usr/bin/env node
// Builds the installer and per-platform npm packages from release binaries and packs them.
// Usage: node npm/pack.mjs <version> <binaries-dir> <out-dir>
// <binaries-dir>/<platform-key>/<binary> must exist for every platform in platforms.json.
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const [version, binariesDir, outDir] = process.argv.slice(2);
if (!version || !binariesDir || !outDir) {
  process.stderr.write("usage: node npm/pack.mjs <version> <binaries-dir> <out-dir>\n");
  process.exit(2);
}
if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
  process.stderr.write(`invalid semver version: ${version}\n`);
  process.exit(2);
}

const npmDir = dirname(fileURLToPath(import.meta.url));
const repoDir = resolve(npmDir, "..");
const { platforms } = JSON.parse(readFileSync(join(npmDir, "platforms.json"), "utf8"));
const stage = resolve(outDir, "stage");
const tarballs = resolve(outDir, "tarballs");
mkdirSync(tarballs, { recursive: true });

const legal = ["LICENSE", "NOTICE"];

function pack(dir) {
  const name = execFileSync("npm", ["pack", "--pack-destination", tarballs], {
    cwd: dir,
    encoding: "utf8",
  });
  process.stdout.write(`packed ${name.trim()}\n`);
}

for (const [key, platform] of Object.entries(platforms)) {
  const source = resolve(binariesDir, key, platform.binary);
  if (!existsSync(source)) {
    process.stderr.write(`missing binary for ${key}: ${source}\n`);
    process.exit(1);
  }
  const dir = join(stage, key);
  mkdirSync(join(dir, "bin"), { recursive: true });
  copyFileSync(source, join(dir, "bin", platform.binary));
  chmodSync(join(dir, "bin", platform.binary), 0o755);
  for (const file of legal) copyFileSync(join(repoDir, file), join(dir, file));
  const manifest = {
    name: platform.package,
    version,
    description: `The envs binary for ${key}.`,
    license: "Apache-2.0",
    repository: { type: "git", url: "git+https://github.com/modootoday/envs.git" },
    os: [platform.os],
    cpu: [platform.cpu],
    files: [`bin/${platform.binary}`, ...legal],
    preferUnplugged: true,
  };
  writeFileSync(join(dir, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
  pack(dir);
}

const installer = join(stage, "envs");
mkdirSync(join(installer, "bin"), { recursive: true });
copyFileSync(join(npmDir, "envs", "bin", "envs.js"), join(installer, "bin", "envs.js"));
copyFileSync(join(npmDir, "platforms.json"), join(installer, "bin", "platforms.json"));
for (const file of [...legal, "README.md"]) copyFileSync(join(repoDir, file), join(installer, file));
const manifest = JSON.parse(readFileSync(join(npmDir, "envs", "package.json"), "utf8"));
manifest.version = version;
manifest.files = ["bin/envs.js", "bin/platforms.json", ...legal, "README.md"];
manifest.optionalDependencies = Object.fromEntries(
  Object.values(platforms).map((platform) => [platform.package, version]),
);
writeFileSync(join(installer, "package.json"), `${JSON.stringify(manifest, null, 2)}\n`);
pack(installer);
