// Writes the conformance corpus under tests/layouts/<dialect>/ from the reference readers.
// Run only on request, with references installed outside the repository:
//   npm install --prefix <scratch> dotenv@16.3.1
//   node tools/layouts/generate.mjs --dotenv <scratch>/node_modules/dotenv \
//     --envs0 <path to @modootoday/envs 0.6.0>/dist/index.js --out tests/layouts [--random N]
// Every value in the corpus is fake.

import { existsSync, readFileSync, writeFileSync, mkdirSync, readdirSync, rmSync, statSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseEnv as nodeParseEnv } from 'node:util';

import { CASES } from './cases.mjs';
import { nodeScan } from './node-scan.mjs';
import { randomInputs } from './random.mjs';

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  if (i === -1 || i + 1 >= process.argv.length) throw new Error(`missing --${name}`);
  return process.argv[i + 1];
}

const dotenvDir = resolve(arg('dotenv'));
const envs0Entry = resolve(arg('envs0'));
const out = resolve(arg('out'));

const dotenvPkg = JSON.parse(readFileSync(join(dotenvDir, 'package.json'), 'utf8'));
if (dotenvPkg.version !== '16.3.1') throw new Error(`dotenv ${dotenvPkg.version}, want 16.3.1`);
const dotenv = createRequire(import.meta.url)(dotenvDir);
const lineSource = readFileSync(join(dotenvDir, 'lib', 'main.js'), 'utf8').match(/^const LINE = \/(.*)\/(\w*)$/m);
const LINE = new RegExp(lineSource[1], `${lineSource[2]}d`);

const envsPkg = JSON.parse(readFileSync(join(dirname(envs0Entry), '..', 'package.json'), 'utf8'));
const { parseEnv: envs0ParseEnv } = await import(pathToFileURL(envs0Entry).href);

const JS_SPACE = /\s/;
const JS_TERMINATOR = /[\n\r\u2028\u2029]/;

// The one key a plain object assignment drops; every reference loses it.
const RESERVED = '__proto__';

function sortedValues(obj) {
  return Object.entries(obj).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

// Where the value would start when the optional value group did not take part.
function separatorEnd(folded, keyEnd) {
  let j = keyEnd;
  while (j < folded.length && JS_SPACE.test(folded[j])) j += 1;
  return folded[j] === '=' ? j + 1 : keyEnd + 2;
}

// Lines the regex never touches that hold more than whitespace or a comment, and each
// assignment it matched whose key the parsed object does not hold.
function dotenvFindings(text, values) {
  const folded = text.replace(/\r\n?/g, '\n');
  const covered = [];
  const reserved = [];
  LINE.lastIndex = 0;
  let m;
  while ((m = LINE.exec(folded)) !== null) {
    let first = m.index;
    while (JS_SPACE.test(folded[first])) first += 1;
    covered.push([first, m.indices[2] ? m.indices[2][1] : separatorEnd(folded, m.indices[1][1])]);
    if (m[1] === RESERVED && !Object.hasOwn(values, RESERVED)) {
      reserved.push([folded.slice(0, first).split('\n').length, 'reserved-key']);
    }
  }
  const findings = new Set();
  let line = 1;
  let start = 0;
  for (let i = 0; i <= folded.length; i += 1) {
    if (i < folded.length && !JS_TERMINATOR.test(folded[i])) continue;
    const solid = [...folded.slice(start, i)].find((ch) => !JS_SPACE.test(ch));
    const touched = covered.some(([a, b]) => a < i && b > start);
    if (solid !== undefined && solid !== '#' && !touched) findings.add(line);
    if (i < folded.length && folded[i] === '\n') line += 1;
    start = i + 1;
  }
  return [...[...findings].map((l) => [l, 'skipped-line']), ...reserved];
}

function nodeFindings(text, reference) {
  const stripped = text.replace(/\r/g, '');
  const { values, spans } = nodeScan(stripped);
  // The port stores into a null-prototype object, so it keeps what util.parseEnv drops.
  const dropped = !Object.hasOwn(reference, RESERVED);
  if (dropped) delete values[RESERVED];
  const mine = JSON.stringify(sortedValues(values));
  const theirs = JSON.stringify(sortedValues(reference));
  if (mine !== theirs) throw new Error(`node port disagrees with util.parseEnv on ${JSON.stringify(text)}`);
  const lines = stripped.split('\n');
  const findings = [];
  for (const [first, , key] of spans) {
    const seen = findings.some(([l]) => l === first);
    if (dropped && key === RESERVED && !seen) findings.push([first, 'reserved-key']);
  }
  lines.forEach((body, i) => {
    const n = i + 1;
    if (spans.some(([a, b]) => n >= a && n <= b)) return;
    const solid = [...body].find((ch) => ch !== ' ' && ch !== '\t');
    if (solid !== undefined && solid !== '#') findings.push([n, 'skipped-line']);
  });
  return findings;
}

const QUOTE = { null: 'bare', '"': 'double', "'": 'single', '`': 'backtick' };
const CODE = {
  NOT_ENV_LINE: 'not-env-line',
  EMPTY_KEY: 'empty-key',
  INVALID_KEY: 'invalid-key',
  UNTERMINATED_QUOTE: 'unterminated-quote',
  TRAILING_CONTENT: 'trailing-content',
};

const DIALECTS = {
  dotenv16: {
    reference: `dotenv@${dotenvPkg.version}`,
    run(bytes) {
      const values = dotenv.parse(bytes);
      return { values: sortedValues(values), findings: dotenvFindings(bytes.toString('utf8'), values) };
    },
  },
  'node-parseenv': {
    reference: 'node:util.parseEnv',
    run(bytes) {
      const text = bytes.toString('utf8');
      const values = nodeParseEnv(text);
      return { values: sortedValues(values), findings: nodeFindings(text, values) };
    },
  },
  envs0: {
    reference: `${envsPkg.name}@${envsPkg.version}`,
    run(bytes) {
      const result = envs0ParseEnv(bytes.toString('utf8'));
      const record = {};
      const entries = [];
      const findings = result.findings.map((f) => [f.line, CODE[f.code]]);
      for (const e of result.entries) {
        if (e.kind !== 'assignment') continue;
        record[e.key] = e.value;
        if (e.key === RESERVED && !Object.hasOwn(record, RESERVED)) {
          findings.push([e.line, 'reserved-key']);
          continue;
        }
        entries.push([e.key, e.line, e.endLine, QUOTE[e.quote], e.exported]);
      }
      return { ok: result.ok, values: sortedValues(record), findings, entries };
    },
  },
};

// One top-level field per line and one array item per line, so diffs stay readable.
function layout(obj) {
  const fields = Object.entries(obj).map(([k, v]) => {
    if (!Array.isArray(v) || v.length === 0) return `${JSON.stringify(k)}: ${JSON.stringify(v)}`;
    return `${JSON.stringify(k)}: [\n${v.map((item) => `  ${JSON.stringify(item)}`).join(',\n')}\n ]`;
  });
  return `{\n ${fields.join(',\n ')}\n}\n`;
}

// --random N widens the differential run; the committed corpus uses the default.
const randomCount = process.argv.includes('--random') ? Number(arg('random')) : 400;
const random = randomInputs(0x5eed, randomCount);

for (const [dialect, spec] of Object.entries(DIALECTS)) {
  const dir = join(out, dialect);
  mkdirSync(dir, { recursive: true });
  for (const name of readdirSync(dir)) {
    if (!statSync(join(dir, name)).isDirectory()) rmSync(join(dir, name));
  }
  const header = { dialect, reference: spec.reference, node: process.version };
  for (const [name, input] of Object.entries(CASES)) {
    const bytes = Buffer.from(input, 'utf8');
    writeFileSync(join(dir, `${name}.env`), bytes);
    const expected = { ...header, ...spec.run(bytes) };
    writeFileSync(join(dir, `${name}.json`), layout(expected));
  }
  const cases = random.map((input) => ({ input, ...spec.run(Buffer.from(input, 'utf8')) }));
  writeFileSync(join(dir, 'random.json'), layout({ ...header, cases }));
  // edits/*.env come from the Rust edits (ENVS_WRITE_EDITS=1 cargo test --test reference_edits);
  // only how the reference reads each of them is recorded here.
  const edits = join(dir, 'edits');
  const edited = existsSync(edits) ? readdirSync(edits).filter((n) => n.endsWith('.env')) : [];
  for (const name of edited) {
    const bytes = readFileSync(join(edits, name));
    const expected = { ...header, ...spec.run(bytes) };
    writeFileSync(join(edits, name.replace(/\.env$/, '.json')), layout(expected));
  }
  console.log(`${dialect}: ${Object.keys(CASES).length} cases, ${cases.length} random inputs, ${edited.length} edits`);
}
