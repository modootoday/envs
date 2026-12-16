#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const { platforms } = require("./platforms.json");

const key = `${process.platform}-${process.arch}`;
const target = platforms[key];
if (target === undefined) {
  process.stderr.write(`envs: no prebuilt binary for ${key}\n`);
  process.exit(1);
}

let binary;
try {
  binary = require.resolve(`${target.package}/bin/${target.binary}`);
} catch {
  process.stderr.write(
    `envs: the package ${target.package} is missing; reinstall without --no-optional\n`,
  );
  process.exit(1);
}

const result = spawnSync(binary, process.argv.slice(2), { stdio: "inherit" });
if (result.error !== undefined) {
  process.stderr.write(`envs: ${result.error.message}\n`);
  process.exit(1);
}
if (result.signal !== null) {
  process.kill(process.pid, result.signal);
}
process.exit(result.status ?? 1);
