// A port of Dotenv::ParseContent (node src/node_dotenv.cc, v22.23.4) that also records the
// lines each stored entry occupies. The generator checks its values against util.parseEnv
// on every input before it trusts the line spans.

const TRIM = new Set([' ', '\t', '\n']);

function trim(s, a, e) {
  while (a < e && TRIM.has(s[a])) a += 1;
  while (e > a && TRIM.has(s[e - 1])) e -= 1;
  return [a, e];
}

function find(s, from, to, ch) {
  const i = s.indexOf(ch, from);
  return i === -1 || i >= to ? -1 : i;
}

function lineOf(s, at) {
  let n = 1;
  for (let i = 0; i < at && i < s.length; i += 1) if (s[i] === '\n') n += 1;
  return n;
}

// Input must already have every CR removed.
export function nodeScan(s) {
  const values = Object.create(null);
  const spans = [];
  const store = (key, value, first, last) => {
    values[key] = value;
    spans.push([lineOf(s, first), lineOf(s, last), key]);
  };
  let [cs, ce] = trim(s, 0, s.length);
  while (cs < ce) {
    if (s[cs] === '\n' || s[cs] === '#') {
      const nl = find(s, cs, ce, '\n');
      cs = nl === -1 ? ce : nl + 1;
      continue;
    }
    const first = cs;
    let sep = -1;
    for (let i = cs; i < ce; i += 1) {
      if (s[i] === '=' || s[i] === '\n') {
        sep = i;
        break;
      }
    }
    if (sep === -1) break;
    if (s[sep] === '\n') {
      [cs, ce] = trim(s, sep + 1, ce);
      continue;
    }
    let [ks, ke] = trim(s, cs, sep);
    cs = sep + 1;
    if (cs === ce || s[cs] === '\n') {
      store(s.slice(ks, ke), '', first, sep);
      continue;
    }
    [cs, ce] = trim(s, cs, ce);
    if (ks === ke) continue;
    if (s.slice(ks, ke).startsWith('export ')) [ks, ke] = trim(s, ks + 7, ke);
    const key = s.slice(ks, ke);
    if (cs === ce) {
      store(key, '', first, sep);
      break;
    }
    const front = s[cs];
    if (front === '"') {
      const close = find(s, cs + 1, ce, '"');
      if (close !== -1) {
        store(key, s.slice(cs + 1, close).replaceAll('\\n', '\n'), first, close);
        const nl = find(s, close + 1, ce, '\n');
        cs = nl === -1 ? ce : nl + 1;
        continue;
      }
    }
    if (front === "'" || front === '"' || front === '`') {
      const close = find(s, cs + 1, ce, front);
      if (close === -1) {
        const nl = find(s, cs, ce, '\n');
        if (nl !== -1) {
          store(key, s.slice(cs, nl), first, cs);
          cs = nl + 1;
        } else {
          store(key, s.slice(cs, ce), first, cs);
          break;
        }
      } else {
        store(key, s.slice(cs + 1, close), first, close);
        const nl = find(s, close + 1, ce, '\n');
        cs = nl === -1 ? ce : nl + 1;
        continue;
      }
    } else {
      const nl = find(s, cs, ce, '\n');
      const lineTo = nl === -1 ? ce : nl;
      const hash = find(s, cs, lineTo, '#');
      const [vs, ve] = trim(s, cs, hash === -1 ? lineTo : hash);
      store(key, s.slice(vs, ve), first, cs);
      cs = nl === -1 ? ce : nl + 1;
    }
    [cs, ce] = trim(s, cs, ce);
  }
  return { values, spans };
}
