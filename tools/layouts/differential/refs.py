# SPDX-License-Identifier: Apache-2.0
"""Clients of the pinned reference readers that setup builds or pulls."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
import shutil
import subprocess
import sys

import judge
from common import BIN, PINS, REF, WORK, chunks, hx, node_cmd, run_lines, unhx, user

# Dialect read modes of the Go harness.
GO_DIALECTS = {"compose": "compose", "compose-raw": "compose-raw", "direnv-dotenv": "direnv-dotenv"}


def _need(path):
    if not os.path.exists(path):
        sys.exit("%s missing; run: python3 -I tools/layouts/differential/layouts.py setup" % path)
    return path


def go(requests):
    """requests: {mode, files: [bytes], env}; replies {ok, error, units: [{key: value}]}."""
    lines = [json.dumps({"mode": r["mode"], "files": [hx(f) for f in r.get("files", [])],
                         "env": r.get("env") or {}}) for r in requests]
    return [json.loads(l) for l in run_lines([_need(os.path.join(BIN, "layouts-go"))], lines, "layouts-go")]


def read(dialect, inputs, mode=None):
    """What the reference makes of each input: ("ok", {key: value}) or ("err", why)."""
    if dialect == "systemd":
        return systemd(inputs)
    replies = go([{"mode": mode or GO_DIALECTS[dialect], "files": [b]} for b in inputs])
    return [("ok", r["units"][0] if r.get("units") else {}) if r["ok"] else ("err", r["error"]) for r in replies]


def systemd(inputs):
    out = []
    for line in run_lines([_need(os.path.join(BIN, "layouts-systemd"))], [hx(b) for b in inputs], "layouts-systemd"):
        status, _, rest = line.partition("\t")
        if status != "OK":
            out.append(("err", "errno %s" % rest))
            continue
        values = {}
        for pair in filter(None, rest.split(",")):
            k, v = pair.split(":")
            values[unhx(k).decode("utf-8", "replace")] = unhx(v).decode("utf-8", "replace")
        out.append(("ok", values))
    return out


def node(requests, retry_timeouts=False, retry_mask=None, heap_mb=768):
    """requests for tools/layouts/node/reference.mjs; file fields are given as bytes."""
    def enc(r):
        r = dict(r)
        if "file" in r:
            r["file"] = hx(r["file"])
        if "files" in r:
            r["files"] = [hx(f) for f in r["files"]]
        return json.dumps(r)

    lines = [enc(r) for r in requests]
    res = _node_batch(lines, heap_mb=heap_mb)
    if retry_timeouts:
        # A loaded runner can push a finite run past the short vm timeout: give those cases
        # 1.5 s each in a second batch (skipping cases envs already refused).
        again = [
            i
            for i, r in enumerate(res)
            if r.get("error") == "timeout" and (retry_mask is None or retry_mask[i])
        ]
        if again:
            retried = _node_batch(
                [json.dumps(dict(json.loads(lines[i]), timeout=1500)) for i in again],
                heap_mb=heap_mb,
            )
            for i, r in zip(again, retried):
                res[i] = r
    return res


def _run_node_chunk(lines, heap_mb=768):
    """Runs requests through one node process at a time. dotenv-expand can grow a string
    past the heap cap before the vm timeout fires (a $& replacement doubles the value each
    pass); node then dies, so the case it was on is recorded as not finishing (error oom)
    and the batch resumes after it."""
    res = []
    pending = list(lines)
    while pending:
        part = pending[:2000]
        p = subprocess.run(node_cmd(heap_mb=heap_mb), input="".join(l + "\n" for l in part), capture_output=True, text=True,
                           encoding="utf-8", errors="surrogateescape", timeout=7200)
        out = [json.loads(l) for l in p.stdout.split("\n") if l.strip()]
        if p.returncode == 0 and len(out) == len(part):
            res += out
            pending = pending[len(part):]
            continue
        if len(out) >= len(part):
            sys.exit("node reference: exit %d with every reply\n%s" % (p.returncode, p.stderr[-2000:]))
        if "heap out of memory" not in p.stderr and p.returncode not in (134, 137, 139):
            sys.exit("node reference: exit %d, %d replies for %d requests\n%s" % (
                p.returncode, len(out), len(part), p.stderr[-2000:]))
        res += out + [{"ok": False, "error": "oom"}]
        pending = pending[len(out) + 1:]
    return res


def _node_batch(lines, heap_mb=768):
    batches = list(chunks(list(lines), 500))
    if not batches:
        return []
    if len(batches) == 1:
        return _run_node_chunk(batches[0], heap_mb=heap_mb)
    workers = min(4, max(1, os.cpu_count() or 1), len(batches))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda b: _run_node_chunk(b, heap_mb=heap_mb), batches))
    return [item for sub in results for item in sub]


# env_diff.go IgnoredKeys and prefixes, plus what rc.go Load overwrites afterwards.
ENVRC_IGNORED = {
    "DIRENV_CONFIG", "DIRENV_BASH", "DIRENV_IN_ENVRC", "COMP_WORDBREAKS", "PS1", "OLDPWD", "PWD", "SHELL",
    "SHELLOPTS", "SHLVL", "_", "DIRENV_WATCHES", "DIRENV_DIR", "DIRENV_FILE", "DIRENV_DIFF", "ENVS_HARNESS_LOG",
}
ENVRC_BASE = {"PATH", "HOME", "LANG"}
TIMEOUT_STATUS = {124, 143}


def _nul(data):
    parts = data.split(b"\0")
    if parts and parts[-1] == b"":
        parts.pop()
    return parts


def _envrc_result(case_dir, label):
    with open(os.path.join(case_dir, "status." + label), encoding="utf-8") as f:
        status = int(f.read().strip() or "-1")
    if status in TIMEOUT_STATUS:
        return None
    env = {}
    with open(os.path.join(case_dir, "env." + label), "rb") as f:
        for entry in _nul(f.read()):
            k, _, v = entry.decode("utf-8", "surrogateescape").partition("=")
            if k in ENVRC_IGNORED or k in ENVRC_BASE or k.startswith("__fish") or k.startswith("BASH_FUNC_"):
                continue
            env[k] = v
    with open(os.path.join(case_dir, "dotenv." + label), "rb") as f:
        raw = _nul(f.read())
    calls = []
    i = 0
    while i < len(raw):
        n = int(raw[i])
        calls.append([a.decode("utf-8", "surrogateescape") for a in raw[i + 1:i + 1 + n]])
        i += 1 + n
    return {"env": env, "dotenv": calls, "status": status}


def envrc(cases, jobs=None):
    """cases: (envrc bytes, extra file names). Runs each under every pinned bash with the direnv
    stdlib; returns {bash label: [result or None on timeout]} with result {env, dotenv, status}."""
    _need(os.path.join(REF, "stdlib.sh"))
    root = os.path.join(WORK, "envrc-run")
    shutil.rmtree(root, ignore_errors=True)
    os.makedirs(root)
    ids = []
    for i, (data, extras) in enumerate(cases):
        cid = "c%05d" % i
        proj = os.path.join(root, cid, "proj")
        os.makedirs(proj)
        with open(os.path.join(proj, ".envrc"), "wb") as f:
            f.write(data)
        for name in extras:
            target = os.path.join(proj, name)
            if os.path.dirname(os.path.abspath(target)) != proj or os.path.exists(target):
                continue
            with open(target, "wb"):
                pass
        ids.append(cid)
    jobs = jobs or max(1, os.cpu_count() or 1)
    out = {}
    for label in ("bash-5.1", "bash-5.2", "bash-5.3"):
        shards = [ids[k::jobs] for k in range(jobs) if ids[k::jobs]]
        procs = []
        for k, shard in enumerate(shards):
            listing = "list.%s.%d" % (label, k)
            with open(os.path.join(root, listing), "w", encoding="utf-8") as f:
                f.write("".join(c + "\n" for c in shard))
            cmd = ["docker", "run", "--rm", "--network", "none", "--user", user(), "-v", root + ":/w",
                   "-v", REF + ":/ref:ro", PINS["images"][label], "bash", "/ref/run-batch.sh", "/w",
                   "/w/" + listing, label]
            procs.append(subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE))
        for p in procs:
            _, err = p.communicate()
            if p.returncode != 0:
                sys.exit("%s runner: exit %d\n%s" % (label, p.returncode, err.decode(errors="replace")[-2000:]))
        out[label] = [_envrc_result(os.path.join(root, c), label) for c in ids]
    return out


def expansion(stage, cases, retry_mask=None):
    """Reference results for expansion cases ({stage, inputs, env, host, idLabels}); None where
    the stage has no reference."""
    reqs = judge.expansion_requests(stage, cases)
    heap_mb = 256 if stage in judge.JS_MODE else 768
    res = [None] * len(cases)
    for kind, call in (
        ("go", lambda r, _m: go(r)),
        ("node", lambda r, m: node(r, retry_timeouts=True, retry_mask=m, heap_mb=heap_mb)),
    ):
        idx = [i for i, (k, _) in enumerate(reqs) if k == kind]
        if idx:
            sub_mask = [retry_mask[i] for i in idx] if retry_mask is not None else None
            for i, r in zip(idx, call([reqs[i][1] for i in idx], sub_mask)):
                res[i] = r
    if stage == "dotenv-expand-13":
        # 12.0.2 ships the same lib/main.js; run it too so the alias is measured, not assumed.
        twelve = node([dict(r, mode="e12") for _, r in reqs], retry_timeouts=True, retry_mask=retry_mask, heap_mb=heap_mb)
        res = [r if r == r12 else {"ok": False, "error": "12-differs"} for r, r12 in zip(res, twelve)]
    return res
