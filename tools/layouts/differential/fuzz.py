# SPDX-License-Identifier: Apache-2.0
"""Seeded differential fuzz: random inputs read by envs (the probe) and by the pinned reference.
Upper-case categories fail the run; lower-case ones are tallied. A seed replays a run exactly."""

import collections
import json
import random

import gen
import judge
import probe
import refs
from common import BASHES, report

FILE_DIALECTS = ["compose", "compose-raw", "direnv-dotenv", "systemd"]
STAGES = ["dotenv-expand-10", "dotenv-expand-13", "compose", "direnv", "devcontainer"]


def _show(data):
    return json.dumps(data.decode("utf-8", "surrogateescape"), ensure_ascii=True) if isinstance(data, bytes) \
        else json.dumps(data, ensure_ascii=True)


class Tally:
    def __init__(self):
        self.counts = collections.Counter()
        self.shown = []

    def add(self, category, detail=None):
        self.counts[category] += 1
        if category.isupper() and detail and len(self.shown) < 12:
            self.shown.append("%s %s" % (category, detail))

    def failures(self):
        return sum(n for k, n in self.counts.items() if k.isupper())

    def report(self, name):
        return report(name, self.counts, self.failures(), self.shown)


def _values(reply):
    return {k: v for k, v in reply["values"]}


def dialect(name, count, seed):
    """Reads and one edit per input. A refusal must be unconfirmed or matched by a reference
    failure; an edit must read back with the target set and every other key unchanged."""
    rng = random.Random(seed)
    inputs = [gen.env_file(rng, i) for i in range(count)]
    ours = probe.read(name, inputs)
    theirs = refs.read(name, inputs)
    t = Tally()
    edits = []
    for data, o, (status, got) in zip(inputs, ours, theirs):
        if o["ok"] and not o["roundtrip"]:
            t.add("ROUNDTRIP", _show(data))
        if o["ok"] and status == "ok":
            mine = _values(o)
            if mine == got:
                t.add("match")
                edits.append((data, got, rng.choice(gen.EDIT_KEYS), rng.choice(gen.EDIT_VALUES)))
            else:
                t.add("VALUE_DIFF", "%s envs %s reference %s" % (_show(data), _show(mine), _show(got)))
        elif not o["ok"] and status != "ok":
            t.add("both_refuse")
        elif not o["ok"]:
            code = o["error"][1]
            if code == "unconfirmed":
                t.add("envs_unconfirmed")
            else:
                t.add("ENVS_REFUSES_REFERENCE_READS", "%s envs %s reference %s" % (_show(data), o["error"], _show(got)))
        else:
            t.add("ENVS_READS_REFERENCE_REFUSES", "%s reference: %s" % (_show(data), got))
    replies = probe.edit(name, [(d, k, v) for d, _, k, v in edits])
    written = [(e, r) for e, r in zip(edits, replies) if r["ok"]]
    t.counts["edit_refused"] += len(edits) - len(written)
    reread = refs.read(name, [bytes.fromhex(r["output"]) for _, r in written])
    for ((data, before, key, value), r), (status, after) in zip(written, reread):
        what = "%s set %s=%s -> %s" % (_show(data), key, _show(value), _show(bytes.fromhex(r["output"])))
        if status != "ok":
            t.add("EDIT_REFERENCE_REFUSES", "%s: %s" % (what, after))
        elif after.get(key) != value:
            t.add("EDIT_TARGET_WRONG", "%s reads %s" % (what, _show(after.get(key))))
        elif {k: v for k, v in after.items() if k != key} != {k: v for k, v in before.items() if k != key}:
            t.add("EDIT_OTHERS_CHANGED", what)
        else:
            t.add("edit_ok")
    return t.report("fuzz dialect-%s seed %d" % (name, seed))


def _template_kind(r):
    if r["ok"]:
        return "ok"
    if "Invalid template" in r["error"]:
        return "inv"
    return "req" if "required variable" in r["error"] else "other"


def compose_template(count, seed):
    """Template lines read alone under three lookups and after nine definitions of A and B.
    envs accepts a line only where no environment makes compose-go call it invalid, and calls it
    invalid only where some environment does."""
    rng = random.Random(seed)
    lines = [gen.template_line(rng) for _ in range(count)]
    ours = probe.read("compose", [l.encode() for l in lines])
    reqs = []
    for l in lines:
        for mode in ("compose", "compose-lookup-set", "compose-lookup-empty"):
            reqs.append({"mode": mode, "files": [l.encode()]})
        for prefix in gen.TEMPLATE_PREFIXES:
            reqs.append({"mode": "compose", "files": [(prefix + l).encode()]})
    replies = refs.go(reqs)
    per = 3 + len(gen.TEMPLATE_PREFIXES)
    t = Tally()
    for i, (line, o) in enumerate(zip(lines, ours)):
        kinds = [_template_kind(r) for r in replies[i * per:(i + 1) * per]]
        e = "ok" if o["ok"] else o["error"][1]
        what = "%s reference %s" % (_show(line), kinds)
        if e == "ok":
            if "inv" in kinds:
                t.add("ACCEPTS_INVALID_TEMPLATE", what)
            elif "other" in kinds[:3]:
                t.add("ACCEPTS_REFERENCE_ERROR", what)
            else:
                t.add("ok_valid")
        elif e == "invalid-template":
            if all(k == "inv" for k in kinds):
                t.add("ok_invalid")
            elif "inv" in kinds:
                t.add("invalid_environment_dependent")
            else:
                t.add("INVALID_NEVER_IN_REFERENCE", what)
        else:
            t.add("refused_" + e)
    return t.report("fuzz compose-template seed %d" % seed)


def envrc(count, seed):
    """envs must never take a line bash does not run as envs reads it."""
    rng = random.Random(seed)
    inputs = [gen.envrc(rng) for _ in range(count)]
    ours = probe.read("envrc-literal", inputs)
    t = Tally()
    picked = []
    for data, o in zip(inputs, ours):
        if not o["ok"]:
            t.add("refused")
        elif not o["roundtrip"]:
            t.add("ROUNDTRIP", _show(data))
        else:
            picked.append((data, o))
    runs = refs.envrc([(d, gen.ENVRC_EXTRAS) for d, _ in picked])
    keys = gen.ENVRC_KEYS + ["Z%d" % n for n in range(1, 10)]
    for i, (data, o) in enumerate(picked):
        for label in BASHES:
            ref = runs[label][i]
            if ref is None:
                t.add("timeout")
                continue
            if ref["status"] != 0:
                # direnv loads nothing then; only a file envs read in full is a miss.
                t.add("nonzero_status_flagged" if o["findings"] else "STATUS",
                      "%s %s exits %d" % (_show(data), label, ref["status"]))
                continue
            src = data.split(b"\n")
            touched = {k for ln in {f[0] for f in o["findings"]} for k in keys
                       if ln - 1 < len(src) and (k + "=").encode() in src[ln - 1]}
            bad = False
            for k, v in o["values"]:
                if k in touched:
                    t.counts["key_touched_by_skipped_line"] += 1
                elif ref["env"].get(k) != v:
                    bad = True
                    t.add("VALUE_DIFF", "%s %s: %s envs %s bash %s" % (
                        _show(data), label, k, _show(v), _show(ref["env"].get(k))))
            inc = [x[1] for x in o["includes"]]
            got = [(c[0] if c and c[0] != "" else None) for c in ref["dotenv"]]
            it = iter(got)
            if not all(any(x == y for y in it) for x in inc):
                bad = True
                t.add("INCLUDES", "%s %s envs %s bash %s" % (_show(data), label, inc, got))
            if not bad:
                t.add("checked")
    return t.report("fuzz envrc seed %d" % seed)


def devcontainer(count, seed):
    rng = random.Random(seed)
    inputs = [gen.devcontainer(rng) for _ in range(count)]
    ours = probe.read("devcontainer-json", inputs)
    theirs = refs.node([{"mode": "jsonc", "file": b} for b in inputs])
    t = Tally()
    for data, o, r in zip(inputs, ours, theirs):
        verdict, why = judge.devcontainer_verdict(o, r)
        if verdict == "agree":
            verdict = "agree_took" if o["ok"] else "agree_refused"
        t.add("DISAGREE" if verdict == "disagree" else verdict.replace("-", "_"), "%s %s" % (_show(data), why))
    return t.report("fuzz devcontainer seed %d" % seed)


def expansion(stage, count, seed):
    rng = random.Random(seed)
    cases = [gen.expansion_case(stage, rng) for _ in range(count)]
    for c in cases:
        if c.get("idLabels"):
            c["host"] = dict(c["host"], devcontainerId=judge.devcontainer_id(c["idLabels"]))
    ours = probe.expand(cases)
    retry_mask = [o["ok"] for o in ours]
    theirs = refs.expansion(stage, cases, retry_mask=retry_mask)
    t = Tally()
    for c, o, r in zip(cases, ours, theirs):
        if o["ok"]:
            mine = {"ok": True, "units": o["units"]}
            inherited = any(f[3] == "inherited-key" for f in o["findings"])
        else:
            mine = {"ok": False, "code": o.get("error") or o["parse"][1]}
            inherited = False
        v = judge.expansion_verdict(stage, mine, r, inherited)
        if v == "conservative":
            t.counts["conservative_" + mine["code"]] += 1
        else:
            t.add("MISMATCH" if v == "mismatch" else v.replace("-", "_"),
                  "%s envs %s reference %s" % (json.dumps(c, ensure_ascii=True), json.dumps(o, ensure_ascii=True),
                                              json.dumps(r, ensure_ascii=True)))
    return t.report("fuzz expansion-%s seed %d" % (stage, seed))


TARGETS = {}
for _d in FILE_DIALECTS:
    TARGETS["dialect-" + _d] = (lambda d: lambda n, s: dialect(d, n, s))(_d)
TARGETS["compose-template"] = compose_template
TARGETS["envrc"] = envrc
TARGETS["devcontainer"] = devcontainer
for _s in STAGES:
    TARGETS["expansion-" + _s] = (lambda st: lambda n, s: expansion(st, n, s))(_s)
GROUPS = {
    "dialects": ["dialect-" + d for d in FILE_DIALECTS] + ["compose-template"],
    "expansion": ["expansion-" + s for s in STAGES],
    "envrc": ["envrc"],
    "devcontainer": ["devcontainer"],
}


def main(names, count, seed):
    chosen = []
    for n in names or list(GROUPS):
        if n in GROUPS:
            chosen += GROUPS[n]
        elif n in TARGETS:
            chosen.append(n)
        else:
            raise SystemExit("unknown fuzz target %s; choose from %s or %s" % (n, sorted(GROUPS), sorted(TARGETS)))
    ok = True
    for n in chosen:
        ok = TARGETS[n](count, seed) and ok
    return ok
