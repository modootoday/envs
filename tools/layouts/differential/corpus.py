# SPDX-License-Identifier: Apache-2.0
"""Holds every committed corpus case that claims a reference reading against the pinned
reference: dialect cases marked "verified", every reference-harness edit, and every verified
expansion case. cargo test already holds envs to the same files, so a pass here closes the loop
envs == corpus == reference. The node-generated dialects (dotenv16, node-parseenv, envs0) are
checked by regenerating them (layouts.py node-corpus) instead."""

import json
import os

import judge
import refs
from common import BASHES, CORPUS, report

FILE_DIALECTS = ["compose", "compose-raw", "direnv-dotenv", "systemd"]
EXTENSION = {"envrc-literal": ".envrc", "devcontainer-json": ".jsonc"}
EXPANSION_STAGES = ["dotenv-expand-10", "dotenv-expand-13", "compose", "direnv", "devcontainer"]


def _cases(directory, extension, edits):
    """(name, input bytes, expected JSON) of every case in a directory that the reference read."""
    if not os.path.isdir(directory):
        return []
    out = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(extension):
            continue
        stem = name[: -len(extension)]
        with open(os.path.join(directory, stem + ".json"), encoding="utf-8") as f:
            expected = json.load(f)
        claimed = expected.get("derived") == "reference-harness" if edits else "verified" in expected
        if not claimed:
            continue
        with open(os.path.join(directory, name), "rb") as f:
            out.append((stem, f.read(), expected))
    return out


def _both(dialect, extension):
    base = os.path.join(CORPUS, dialect)
    cases = [(n, b, e) for n, b, e in _cases(base, extension, False)]
    cases += [("edits/" + n, b, e) for n, b, e in _cases(os.path.join(base, "edits"), extension, True)]
    return cases


def check_file_dialect(dialect):
    cases = _both(dialect, ".env")
    results = refs.read(dialect, [b for _, b, _ in cases])
    failures = []
    for (name, _, expected), (status, got) in zip(cases, results):
        if "error" in expected:
            # unconfirmed is a refusal where envs cannot confirm the reading
            # (docs/layouts): the reference may read the file either way.
            if status != "err" and expected["error"][1] != "unconfirmed":
                failures.append("%s: envs refuses (%s), reference reads %r" % (name, expected["error"], got))
        elif status != "ok":
            failures.append("%s: reference fails: %s" % (name, got))
        elif dict(map(tuple, expected["values"])) != got:
            failures.append("%s: values %r, reference %r" % (name, expected["values"], got))
    counts = {"checked": len(cases), "failed": len(failures)}
    return report("corpus " + dialect, counts, len(failures), failures[:20])


def check_envrc():
    cases = _both("envrc-literal", ".envrc")
    runs = []
    for name, data, expected in cases:
        # The files a case names exist, as when the corpus was verified; a refused case and an
        # edit get the default .env.
        if "error" in expected or name.startswith("edits/"):
            extras = [".env"]
        else:
            extras = [i[1] or ".env" for i in expected.get("includes", [])]
        runs.append((data, extras))
    results = refs.envrc(runs)
    failures = []
    for i, (name, _, expected) in enumerate(cases):
        for label in BASHES:
            ref = results[label][i]
            if ref is None:
                failures.append("%s: %s timed out" % (name, label))
            elif "error" in expected:
                if ref["status"] == 0 and expected["error"][1] != "unconfirmed":
                    failures.append("%s: envs refuses (%s), %s exits 0" % (name, expected["error"], label))
            else:
                failures += ["%s: %s: %s" % (name, label, p) for p in judge.envrc_problems(expected, ref)]
    counts = {"checked": len(cases), "failed": len({f.split(":")[0] for f in failures})}
    return report("corpus envrc-literal", counts, len(failures), failures[:20])


def check_devcontainer():
    cases = _both("devcontainer-json", ".jsonc")
    results = refs.node([{"mode": "jsonc", "file": b} for _, b, _ in cases])
    failures = []
    for (name, _, expected), ref in zip(cases, results):
        ours = {"ok": "error" not in expected, "error": expected.get("error"), "values": expected["values"]}
        verdict, why = judge.devcontainer_verdict(ours, ref)
        if verdict != "agree":
            failures.append("%s: %s %s" % (name, verdict, why or ""))
    counts = {"checked": len(cases), "failed": len(failures)}
    return report("corpus devcontainer-json", counts, len(failures), failures[:20])


def check_expansion(stage):
    directory = os.path.join(CORPUS, "expansion", stage)
    names = sorted(n for n in os.listdir(directory) if n.endswith(".json"))
    cases = []
    for n in names:
        with open(os.path.join(directory, n), encoding="utf-8") as f:
            expected = json.load(f)
        if "verified" not in expected:
            continue
        host = expected.get("host") or {}
        case = {"stage": stage, "inputs": expected["inputs"], "env": expected.get("env") or {}, "host": host,
                "idLabels": judge.labels_for(host.get("devcontainerId"))}
        cases.append((n[:-5], case, expected))
    results = refs.expansion(stage, [c for _, c, _ in cases])
    failures = []
    for (name, _, expected), ref in zip(cases, results):
        if "error" in expected:
            ours = {"ok": False, "code": expected["error"][3]}
        else:
            ours = {"ok": True, "units": expected["units"]}
        inherited = any(f[3] == "inherited-key" for f in expected.get("findings", []))
        verdict = judge.expansion_verdict(stage, ours, ref, inherited)
        if verdict not in ("agree", "agree-refused"):
            failures.append("%s: %s; reference %s" % (name, verdict, json.dumps(ref, ensure_ascii=True)[:300]))
    counts = {"checked": len(cases), "failed": len(failures)}
    return report("corpus expansion/" + stage, counts, len(failures), failures[:20])


GROUPS = {"dialects": lambda: [check_file_dialect(d) for d in FILE_DIALECTS],
          "envrc": lambda: [check_envrc()],
          "devcontainer": lambda: [check_devcontainer()],
          "expansion": lambda: [check_expansion(s) for s in EXPANSION_STAGES]}


def main(groups):
    unknown = [g for g in groups if g not in GROUPS]
    if unknown:
        raise SystemExit("unknown corpus groups %s; choose from %s" % (unknown, sorted(GROUPS)))
    ok = True
    for g in groups or list(GROUPS):
        ok = all(GROUPS[g]()) and ok
    return ok
