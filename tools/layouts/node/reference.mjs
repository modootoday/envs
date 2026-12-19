// Reference harness for the JavaScript readers. Reads JSON lines on stdin and prints one JSON
// line per case; file contents are hex so any byte survives. argv[2] is the work directory
// that setup filled with the pinned packages (npm/<name>-<version>/package) and the Dev
// Containers CLI substitution module (dc/). Test tooling only; every value it sees is fake.
//
// {mode: "jsonc", file}                          jsonc-parser 3.3.1 as the CLI 0.93.0 reads it
// {mode: "e10" | "e12" | "e13", files, env}      dotenv-expand 10.0.0, 12.0.2 or 13.0.0
// {mode: "devcontainer", file, env, host, idLabels}   variableSubstitution.ts of CLI 0.93.0
//
// dotenv-expand runs in a vm context with a timeout, so a reference that never stops is
// reported as {ok: false, error: "timeout"}.
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { createInterface } from 'node:readline';
import { pathToFileURL } from 'node:url';
import vm from 'node:vm';

const work = process.argv[2];
const require = createRequire(import.meta.url);
const pkg = (name) => `${work}/npm/${name}/package`;
const dotenv = require(`${pkg('dotenv-16.3.1')}/lib/main.js`);
const jsonc = require(`${pkg('jsonc-parser-3.3.1')}/lib/umd/main.js`);
const sources = {
  e10: readFileSync(`${pkg('dotenv-expand-10.0.0')}/lib/main.js`, 'utf8'),
  e12: readFileSync(`${pkg('dotenv-expand-12.0.2')}/lib/main.js`, 'utf8'),
  e13: readFileSync(`${pkg('dotenv-expand-13.0.0')}/lib/main.js`, 'utf8'),
};
const initScripts = Object.fromEntries(
  Object.entries(sources).map(([mode, code]) => [
    mode,
    new vm.Script(
      `var process = { env: {} }; var module = { exports: {} }; var exports = module.exports;
       (function () { ${code}\n })();
       var __expand = module.exports.expand;
       for (const k of Object.keys(__env)) process.env[k] = __env[k];
       var __processEnv = process.env;`,
    ),
  ]),
);
const expandScripts = {
  e10: new vm.Script(
    `(function () {
       const o = {};
       for (const [k, v] of __pairs) o[k] = v;
       __expand({ parsed: o });
       return JSON.stringify(Object.entries(o));
     })()`,
  ),
  other: new vm.Script(
    `(function () {
       const o = {};
       for (const [k, v] of __pairs) o[k] = v;
       __expand({ parsed: o, processEnv: __processEnv });
       return JSON.stringify(Object.entries(o));
     })()`,
  ),
};
const dc = await import(pathToFileURL(`${work}/dc/variableSubstitution.ts`).href);

const text = (hex) => Buffer.from(hex, 'hex').toString();

function lineOf(s, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 10) line++;
    else if (c === 13) {
      if (s.charCodeAt(i + 1) === 10) i++;
      line++;
    }
  }
  return line;
}

function hasLone(s) {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (d >= 0xdc00 && d <= 0xdfff) {
        i++;
        continue;
      }
      return true;
    }
    if (c >= 0xdc00 && c <= 0xdfff) return true;
  }
  return false;
}

// editableFiles.ts reads the file and calls buffer.toString(); configContainer.ts parses it
// with default options, and the strict pass (allowTrailingComma) reports the errors.
function runJsonc(c) {
  const s = text(c.file);
  const errors = [];
  jsonc.parse(s, errors, { allowTrailingComma: true });
  const result = {};
  if (errors.length) result.errors = errors.map((e) => [lineOf(s, e.offset), e.error]);
  let raw;
  try {
    raw = jsonc.parse(s);
  } catch (e) {
    result.crash = String(e);
  }
  result.object = !!raw && typeof raw === 'object' && !Array.isArray(raw);
  result.protoOwn = !!raw && typeof raw === 'object' && Object.getPrototypeOf(raw) !== Object.prototype;
  // Every member of the section that wins, duplicates included, as the parse tree holds them.
  const tree = jsonc.parseTree(s);
  const members = {};
  if (!errors.length && tree && tree.type === 'object') {
    for (const prop of tree.children || []) {
      const name = prop.children[0].value;
      if (name === 'containerEnv' || name === 'remoteEnv') members[name] = prop.children[1];
    }
  }
  const env = {};
  for (const scope of ['containerEnv', 'remoteEnv']) {
    const v = raw && typeof raw === 'object' ? raw[scope] : undefined;
    if (v === undefined) continue;
    if (!v || typeof v !== 'object' || Array.isArray(v)) {
      env[scope] = { bad: v === null ? 'null' : typeof v };
      continue;
    }
    const pairs = [];
    const bad = [];
    for (const key of Object.keys(v)) {
      const val = v[key];
      if (typeof val !== 'string') bad.push([key, val === null ? 'null' : typeof val]);
      else pairs.push([key, val, hasLone(key) || hasLone(val)]);
    }
    const all = [];
    const node = members[scope];
    if (!errors.length && node && node.type === 'object') {
      for (const prop of node.children || []) {
        const k = prop.children[0].value;
        const val = prop.children[1];
        const str = val.type === 'string';
        all.push([k, hasLone(k), val.type, str && (hasLone(val.value) || val.value.includes('\u0000'))]);
      }
    }
    env[scope] = { pairs, bad, proto: Object.getPrototypeOf(v) !== Object.prototype, members: all };
  }
  result.env = env;
  return result;
}

function runExpand(c) {
  const env = c.env || {};
  const ctx = vm.createContext({ __env: env });
  // A fresh module per case, with process.env a plain object of this realm.
  initScripts[c.mode].runInContext(ctx);
  const script = c.mode === 'e10' ? expandScripts.e10 : expandScripts.other;
  const units = [];
  for (const f of c.files) {
    ctx.__pairs = Object.entries(dotenv.parse(text(f)));
    try {
      const out = script.runInContext(ctx, { timeout: c.timeout || 250 });
      units.push(Object.fromEntries(JSON.parse(out)));
    } catch (e) {
      const timeout = e && e.code === 'ERR_SCRIPT_EXECUTION_TIMEOUT';
      return { ok: false, error: timeout ? 'timeout' : 'throw' };
    }
  }
  return { ok: true, units };
}

function runDevcontainer(c) {
  const config = jsonc.parse(text(c.file));
  const host = c.host || {};
  const picked = {};
  if (config && typeof config === 'object') {
    for (const k of ['containerEnv', 'remoteEnv']) if (k in config) picked[k] = config[k];
  }
  try {
    let v = dc.substitute(
      {
        platform: host.windows ? 'win32' : 'linux',
        localWorkspaceFolder: host.localWorkspaceFolder,
        containerWorkspaceFolder: host.containerWorkspaceFolder,
        env: c.env || {},
      },
      picked,
    );
    v = dc.beforeContainerSubstitute(c.idLabels || undefined, v);
    const before = JSON.parse(JSON.stringify(v));
    // The container pass only decides whether the CLI fails; envs keeps its text literal.
    dc.containerSubstitute('linux', undefined, {}, v);
    return { ok: true, units: [before.containerEnv || {}, before.remoteEnv || {}] };
  } catch {
    return { ok: false, error: 'throw' };
  }
}

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  if (!line.trim()) continue;
  const c = JSON.parse(line);
  let r;
  if (c.mode === 'jsonc') r = runJsonc(c);
  else if (c.mode === 'devcontainer') r = runDevcontainer(c);
  else if (c.mode in sources) r = runExpand(c);
  else throw new Error(`unknown mode ${c.mode}`);
  process.stdout.write(`${JSON.stringify(r)}\n`);
}
