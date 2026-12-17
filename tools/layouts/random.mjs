// Seeded random inputs over the alphabet the grammars care about, for differential checks.

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const KEYS = ['A', 'B', 'k.v', 'X-1', '1N', 'export', '\u00e9', 'A B', ''];
const SEPS = ['=', ' = ', '= ', ': ', ':', '=\n', ' ='];
const VALUES = [
  'v', 'a b', ' x ', 'a#b', 'a #b', '"q"', "'q'", '`q`', '"a\\nb"', "'a\\nb'", '"un', "'un", '"x"y',
  '"a\\"b"', "'a\\'b'", '"l1\nl2"', "'l1\nl2'", '', '$V', '\\', '"\\\\"', '\u00fc\u2713', '"a" # c', 'a\u2028b',
];
const ATOMS = [
  'A', 'b', '_', '.', '-', '1', '=', '=', ':', ' ', '\t', '#', '"', "'", '`', '\\', '\\n', 'n', '\n', '\n',
  '\r\n', '\r', 'export ', '\u00e9', '\ufeff', '\u000b', '\u2028', '\u00a0',
];
const EOLS = ['\n', '\n', '\n', '\r\n', '\r', ''];

export function randomInputs(seed, count) {
  const next = mulberry32(seed);
  const pick = (list) => list[Math.floor(next() * list.length)];
  const out = [];
  for (let n = 0; n < count; n += 1) {
    const lines = 1 + Math.floor(next() * 6);
    let text = next() < 0.05 ? '\ufeff' : '';
    for (let l = 0; l < lines; l += 1) {
      const r = next();
      if (r < 0.55) {
        const lead = next() < 0.2 ? pick([' ', '\t', 'export ', 'export\t']) : '';
        text += `${lead}${pick(KEYS)}${pick(SEPS)}${pick(VALUES)}`;
        if (next() < 0.15) text += pick([' # c', '#c', ' x', '  ']);
      } else if (r < 0.65) {
        text += pick(['# c', '  # c', '', '   ']);
      } else {
        const len = 1 + Math.floor(next() * 10);
        for (let i = 0; i < len; i += 1) text += pick(ATOMS);
      }
      text += pick(EOLS);
    }
    out.push(text);
  }
  return out;
}
