import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { UsageError, generateFormula, parseChecksums } from "./generate-formula.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "..", "..");
const { platforms } = JSON.parse(readFileSync(join(repoRoot, "npm", "platforms.json"), "utf8"));

const SAMPLE_SUMS = [
  "1111111111111111111111111111111111111111111111111111111111111111  envs-1.0.0-rc.1-aarch64-apple-darwin.tar.gz",
  "2222222222222222222222222222222222222222222222222222222222222222  envs-1.0.0-rc.1-x86_64-apple-darwin.tar.gz",
  "3333333333333333333333333333333333333333333333333333333333333333  envs-1.0.0-rc.1-aarch64-unknown-linux-gnu.tar.gz",
  "4444444444444444444444444444444444444444444444444444444444444444  envs-1.0.0-rc.1-x86_64-unknown-linux-gnu.tar.gz",
  "5555555555555555555555555555555555555555555555555555555555555555  envs-1.0.0-rc.1-x86_64-pc-windows-msvc.zip",
].join("\n");

test("generateFormula renders expected URLs and digests for 1.0.0-rc.1", () => {
  const rb = generateFormula({
    version: "1.0.0-rc.1",
    repo: "modootoday/envs",
    platforms,
    checksumsText: SAMPLE_SUMS,
  });
  assert.match(rb, /class Envs < Formula/);
  assert.match(rb, /version "1\.0\.0-rc\.1"/);
  assert.match(
    rb,
    /https:\/\/github\.com\/modootoday\/envs\/releases\/download\/v1\.0\.0-rc\.1\/envs-1\.0\.0-rc\.1-aarch64-apple-darwin\.tar\.gz/,
  );
  assert.match(rb, /sha256 "1111111111111111111111111111111111111111111111111111111111111111"/);
  assert.match(rb, /sha256 "4444444444444444444444444444444444444444444444444444444444444444"/);
  assert.match(rb, /assert_match "envs #\{version\}"/);
});

test("CLI writes formula cleanly from disk inputs", () => {
  const dir = mkdtempSync(join(tmpdir(), "envs-brew-test-"));
  try {
    const sumsPath = join(dir, "SHA256SUMS");
    const outPath = join(dir, "homebrew", "envs.rb");
    writeFileSync(sumsPath, `${SAMPLE_SUMS}\n`, "utf8");
    const out = execFileSync(
      process.execPath,
      [join(here, "generate-formula.mjs"), "1.0.0-rc.1", sumsPath, outPath],
      { encoding: "utf8" },
    );
    assert.match(out, /envs 1\.0\.0-rc\.1/);
    const rb = readFileSync(outPath, "utf8");
    assert.match(rb, /sha256 "2222222222222222222222222222222222222222222222222222222222222222"/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("refuses malformed version, repo, digest, duplicates, and missing platforms", () => {
  assert.throws(
    () =>
      generateFormula({
        version: '1.0.0"\nsystem("id")',
        platforms,
        checksumsText: SAMPLE_SUMS,
      }),
    UsageError,
  );
  assert.throws(
    () =>
      generateFormula({
        version: "1.0.0-rc.1",
        repo: "modootoday/envs/evil",
        platforms,
        checksumsText: SAMPLE_SUMS,
      }),
    UsageError,
  );
  assert.throws(() => parseChecksums("AAAA  bad.tar.gz\n"), UsageError);
  assert.throws(
    () => parseChecksums(`${SAMPLE_SUMS}\n${SAMPLE_SUMS}\n`),
    UsageError,
  );
  assert.throws(
    () =>
      generateFormula({
        version: "1.0.0-rc.1",
        platforms,
        checksumsText: SAMPLE_SUMS.split("\n").slice(1).join("\n"),
      }),
    UsageError,
  );
});
