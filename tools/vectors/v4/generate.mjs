#!/usr/bin/env node
// Version 4 test vectors, made and checked by the 0.x TypeScript implementation.
//   node generate.mjs make  <out.json>   write vectors with fixed test keys
//   node generate.mjs check <in.json>    open vectors another implementation wrote
// Every key here is fixed test material. None of it protects anything.
import { readFileSync, writeFileSync } from "node:fs";

import {
  createKeyring,
  hashKeyName,
  itemContext,
  openEnvelope,
  seal,
  unlockDek,
} from "@modootoday/envs";

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const unhex = (text) => new Uint8Array(Buffer.from(text, "hex"));
const utf8 = (text) => new TextEncoder().encode(text);
const fill = (length, start) => Uint8Array.from({ length }, (_, i) => (start + i) & 0xff);

const KEK = fill(32, 0x00);
const DEK = fill(32, 0x40);
const RECOVERY_CODE = "0123456789ABCDEFGHJKMNPQRS";

function make() {
  const envelopes = [
    { plaintext: "API_TOKEN=test-value", context: "envs:item:v1:src-1:00:rev-1", iv: fill(12, 0x80) },
    { plaintext: "", context: "", iv: fill(12, 0x90) },
    { plaintext: "MULTI=line one\nline two", context: "ctx", iv: fill(12, 0xa0) },
  ].map((v) => ({
    kek: hex(KEK),
    kek_version: 1,
    iv: hex(v.iv),
    plaintext: hex(utf8(v.plaintext)),
    context: hex(utf8(v.context)),
    blob: hex(seal({ kek: KEK, kekVersion: 1, plaintext: utf8(v.plaintext), context: utf8(v.context), iv: v.iv })),
  }));

  let id = 0;
  const keyring = createKeyring({
    kek: KEK,
    dek: DEK,
    recoveryCodes: 1,
    newId: () => `wrap-${++id}`,
    newCode: () => RECOVERY_CODE,
  });
  const wraps = keyring.wraps.map((w) => ({
    wrap_id: w.wrapId,
    method: w.method,
    salt: hex(w.salt),
    n: w.n,
    r: w.r,
    p: w.p,
    envelope: hex(w.envelope),
  }));

  const names = ["API_TOKEN", "DATABASE_URL", ""].map((name) => ({
    name,
    mac: hex(hashKeyName(DEK, name)),
  }));

  const keyHash = hashKeyName(DEK, "API_TOKEN");
  const contexts = [{ source_id: "src-1", key_hash: hex(keyHash), revision_id: "rev-1", context: hex(itemContext("src-1", keyHash, "rev-1")) }];
  const items = [
    { name: "API_TOKEN", value: "test-value", iv: fill(12, 0xb0) },
    { name: "DATABASE_URL", value: "postgres://u@h/db?a=b=c", iv: fill(12, 0xc0) },
  ].map((item) => {
    const hash = hashKeyName(DEK, item.name);
    return {
      source_id: "src-1",
      revision_id: "rev-2",
      key_hash: hex(hash),
      name: item.name,
      value: hex(utf8(item.value)),
      blob: hex(seal({ kek: DEK, kekVersion: 1, plaintext: utf8(`${item.name}=${item.value}`), context: itemContext("src-1", hash, "rev-2"), iv: item.iv })),
    };
  });
  const recovery_code_variants = ["01234-56789-abcde-fghjk-mnpqr-s", "o1234 56789 ABCDE FGHJK MNPQR S", "0i234-56789-ABCDE-FGHJK-MNPQR-S"];

  return {
    note: "envs 0.x (catalog schema v4) test vectors; fixed test keys, no real secret",
    made_by: "@modootoday/envs@0.6.0",
    kek: hex(KEK),
    dek: hex(DEK),
    recovery_code: RECOVERY_CODE,
    envelopes,
    wraps,
    names,
    contexts,
    items,
    recovery_code_variants,
  };
}

function check(vectors) {
  let checked = 0;
  for (const v of vectors.envelopes) {
    const plain = openEnvelope({ kek: unhex(v.kek), blob: unhex(v.blob), context: unhex(v.context) });
    if (hex(plain) !== v.plaintext) throw new Error(`envelope ${checked} opened to other bytes`);
    checked += 1;
  }
  const wraps = vectors.wraps.map((w) => ({
    wrapId: w.wrap_id,
    method: w.method,
    salt: unhex(w.salt),
    n: w.n,
    r: w.r,
    p: w.p,
    envelope: unhex(w.envelope),
  }));
  const byKek = unlockDek(wraps, { kek: unhex(vectors.kek) });
  const byCode = unlockDek(wraps, { recoveryCode: vectors.recovery_code });
  if (hex(byKek) !== vectors.dek || hex(byCode) !== vectors.dek) throw new Error("wraps opened to another DEK");
  checked += 2;
  for (const n of vectors.names) {
    if (hex(hashKeyName(unhex(vectors.dek), n.name)) !== n.mac) throw new Error(`name mac for "${n.name}" differs`);
    checked += 1;
  }
  for (const c of vectors.contexts) {
    if (hex(itemContext(c.source_id, unhex(c.key_hash), c.revision_id)) !== c.context) throw new Error("item context differs");
    checked += 1;
  }
  for (const item of vectors.items) {
    const context = itemContext(item.source_id, unhex(item.key_hash), item.revision_id);
    const plain = openEnvelope({ kek: unhex(vectors.dek), blob: unhex(item.blob), context });
    if (hex(plain) !== hex(utf8(item.name + "=")) + item.value) throw new Error("item opened to other bytes");
    if (hex(hashKeyName(unhex(vectors.dek), item.name)) !== item.key_hash) throw new Error("item key hash differs");
    checked += 1;
  }
  for (const code of vectors.recovery_code_variants) {
    if (hex(unlockDek(wraps, { recoveryCode: code })) !== vectors.dek) throw new Error("code variant did not open");
    checked += 1;
  }
  return checked;
}

const [mode, file] = process.argv.slice(2);
if (mode === "make" && file) {
  writeFileSync(file, `${JSON.stringify(make(), null, 2)}\n`);
  process.stdout.write(`wrote ${file}\n`);
} else if (mode === "check" && file) {
  const count = check(JSON.parse(readFileSync(file, "utf8")));
  process.stdout.write(`0.x opened ${count} vectors from ${file}\n`);
} else {
  process.stderr.write("usage: node generate.mjs make|check <file.json>\n");
  process.exit(2);
}
