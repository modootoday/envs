#!/usr/bin/env node
// Generates packaging/homebrew/envs.rb strictly from release SHA256SUMS and npm/platforms.json.
// Usage: node packaging/homebrew/generate-formula.mjs <version> <sha256sums> <out-formula> [--repo <owner/repo>]
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const CHECKSUM_RE = /^([0-9a-f]{64})  ([A-Za-z0-9._-]+)$/;
const UNIX_KEYS = ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64"];

export class UsageError extends Error {}

export function validateVersion(version) {
  if (typeof version !== "string" || !SEMVER_RE.test(version)) {
    throw new UsageError(`invalid semver version: ${String(version)}`);
  }
}

export function validateRepo(repo) {
  if (typeof repo !== "string" || !REPO_RE.test(repo)) {
    throw new UsageError(`invalid GitHub repository slug: ${String(repo)}`);
  }
}

export function parseChecksums(text) {
  if (typeof text !== "string") {
    throw new UsageError("checksums content must be a string");
  }
  const map = new Map();
  for (const rawLine of text.split(/\r?\n/)) {
    if (rawLine.trim() === "") continue;
    const match = CHECKSUM_RE.exec(rawLine);
    if (!match) {
      throw new UsageError(`malformed SHA256SUMS line: ${rawLine}`);
    }
    const [, digest, filename] = match;
    if (map.has(filename)) {
      throw new UsageError(`duplicate checksum entry for ${filename}`);
    }
    map.set(filename, digest);
  }
  return map;
}

export function generateFormula({ version, repo = "modootoday/envs", platforms, checksumsText }) {
  validateVersion(version);
  validateRepo(repo);
  if (!platforms || typeof platforms !== "object") {
    throw new UsageError("platforms object is required");
  }
  const checksums = parseChecksums(checksumsText);
  const resolved = {};
  for (const key of UNIX_KEYS) {
    const entry = platforms[key];
    if (!entry || typeof entry.target !== "string" || !/^[A-Za-z0-9_.-]+$/.test(entry.target)) {
      throw new UsageError(`missing or invalid platform target for ${key}`);
    }
    const archive = `envs-${version}-${entry.target}.tar.gz`;
    const sha256 = checksums.get(archive);
    if (!sha256) {
      throw new UsageError(`missing SHA256SUMS entry for ${archive}`);
    }
    resolved[key] = { archive, sha256 };
  }

  return `class Envs < Formula
  desc "One end-to-end encrypted catalog for every env file"
  homepage "https://github.com/${repo}"
  version "${version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/${repo}/releases/download/v${version}/${resolved["darwin-arm64"].archive}"
      sha256 "${resolved["darwin-arm64"].sha256}"
    end
    on_intel do
      url "https://github.com/${repo}/releases/download/v${version}/${resolved["darwin-x64"].archive}"
      sha256 "${resolved["darwin-x64"].sha256}"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/${repo}/releases/download/v${version}/${resolved["linux-arm64"].archive}"
      sha256 "${resolved["linux-arm64"].sha256}"
    end
    on_intel do
      url "https://github.com/${repo}/releases/download/v${version}/${resolved["linux-x64"].archive}"
      sha256 "${resolved["linux-x64"].sha256}"
    end
  end

  def install
    bin.install "envs"
  end

  test do
    assert_match "envs #{version}", shell_output("#{bin}/envs --version")
  end
end
`;
}

function parseCliArgs(argv) {
  const positionals = [];
  let repo = "modootoday/envs";
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--repo") {
      i += 1;
      if (i >= argv.length) {
        throw new UsageError("--repo requires <owner/repo>");
      }
      repo = argv[i];
    } else if (arg.startsWith("-")) {
      throw new UsageError(`unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  if (positionals.length !== 3) {
    throw new UsageError(
      "usage: node packaging/homebrew/generate-formula.mjs <version> <sha256sums> <out-formula> [--repo <owner/repo>]",
    );
  }
  return {
    version: positionals[0],
    checksumsPath: positionals[1],
    outPath: positionals[2],
    repo,
  };
}

function runCli() {
  const { version, checksumsPath, outPath, repo } = parseCliArgs(process.argv.slice(2));
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const platformsPath = resolve(scriptDir, "..", "..", "npm", "platforms.json");
  const { platforms } = JSON.parse(readFileSync(platformsPath, "utf8"));
  const checksumsText = readFileSync(checksumsPath, "utf8");
  const formula = generateFormula({ version, repo, platforms, checksumsText });
  mkdirSync(dirname(resolve(outPath)), { recursive: true });
  writeFileSync(outPath, formula, "utf8");
  process.stdout.write(`generated ${outPath} for envs ${version}\n`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    runCli();
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`generate-formula: ${message}\n`);
    process.exit(err instanceof UsageError ? 2 : 1);
  }
}
