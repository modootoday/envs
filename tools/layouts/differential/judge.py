# SPDX-License-Identifier: Apache-2.0
"""How a reading by envs is held against a reference result, per dialect and per stage.
`ours` is either a probe reply or the expected JSON of a committed corpus case; both carry
ok, values, findings and includes in the same shape."""

import hashlib
import json

UNREAD = {"not-readable", "special-variable"}
CONSERVATIVE = {"unconfirmed", "expansion-limit", "reserved-name"}


# ----------------------------------------------------------------------------- envrc-literal

def _subsequence(small, big):
    it = iter(big)
    return all(any(x == y for y in it) for x in small)


def envrc_problems(ours, ref):
    """Problems between envs' reading and one bash run (ref: {env, dotenv, status})."""
    problems = []
    env = dict(ref["env"])
    unread = any(f[1] in UNREAD for f in ours.get("findings", []))
    # A failing status makes direnv load nothing (rc.go cmd.Wait), whatever bash exported.
    if ref["status"] != 0:
        if ours["values"]:
            problems.append("status %s: direnv loads nothing, envs took %d values" % (
                ref["status"], len(ours["values"])))
        env = {}
    for k, v in ours["values"]:
        if env.get(k) != v:
            problems.append("value %s: envs %r, bash %r" % (k, v, env.get(k)))
    if not unread and set(env) != {k for k, _ in ours["values"]}:
        problems.append("keys: envs %s, bash %s" % (sorted(k for k, _ in ours["values"]), sorted(env)))
    if "includes" in ours:
        inc = [i[1] for i in ours["includes"]]
        got = [(c[0] if c and c[0] != "" else None) for c in ref["dotenv"]]
        if (inc != got) if not unread else not _subsequence(inc, got):
            problems.append("includes: envs %r, bash %r" % (inc, got))
    return problems


# ----------------------------------------------------------------------------- devcontainer-json

def devcontainer_expect(ref):
    """What envs must do with a file: ("error", line or None, codes) or ("ok", values). With
    several problems envs may report any of them; unconfirmed stands for what the reference
    leaves open."""
    if "crash" in ref:
        return ("error", None, {"unconfirmed"})
    if "errors" in ref:
        return ("error", ref["errors"][0][0], {"invalid-json"})
    if not ref["object"]:
        return ("error", None, {"invalid-value"})
    if ref["protoOwn"]:
        return ("error", None, {"unconfirmed"})
    values = {}
    codes = set()
    for scope in ["containerEnv", "remoteEnv"]:
        sec = ref["env"].get(scope)
        if sec is None:
            continue
        if "bad" in sec and not isinstance(sec["bad"], list):
            codes.add("invalid-value")
            continue
        if sec["proto"]:
            codes.add("unconfirmed")
        for key, key_lone, kind, val_odd in sec["members"]:
            if key_lone:
                codes.add("unconfirmed")
            elif key == "":
                codes.add("empty-key")
            elif "=" in key or "\x00" in key:
                codes.add("invalid-key")
            if kind == "string":
                if val_odd:
                    codes.add("unconfirmed")
            elif key == "__proto__" or (kind == "null" and scope == "remoteEnv"):
                codes.add("unconfirmed")
            else:
                codes.add("invalid-value")
        for key, val, _ in sec["pairs"]:
            values[key] = val
    if codes:
        return ("error", None, codes)
    return ("ok", values)


def devcontainer_verdict(ours, ref):
    """agree | unsettled | not-utf8 | disagree, and why."""
    want = devcontainer_expect(ref)
    if not ours["ok"]:
        line, code = ours["error"]
        if code == "not-utf8":
            return "not-utf8", None
        if want[0] != "error":
            if code == "unconfirmed":
                return "unsettled", None
            return "disagree", "envs %r, reference %r" % (ours["error"], want)
        if code not in want[2]:
            return "disagree", "envs %r, reference %r" % (ours["error"], want)
        if want[1] is not None and want[1] != line:
            return "disagree", "error line: envs %r, reference %r" % (ours["error"], want)
        return ("unsettled", None) if code == "unconfirmed" else ("agree", None)
    if want[0] != "ok":
        return "disagree", "envs took it; reference %r" % (want,)
    if not ours.get("roundtrip", True):
        return "disagree", "print(parse(b)) != b"
    if dict(ours["values"]) != want[1] or len(ours["values"]) != len(want[1]):
        return "disagree", "values: envs %r, reference %r" % (ours["values"], want[1])
    return "agree", None


# ----------------------------------------------------------------------------- expansion

JS_MODE = {"dotenv-expand-10": "e10", "dotenv-expand-13": "e13"}
GO_MODE = {"compose": "expand-compose", "direnv": "expand-direnv"}
# Label sets whose devcontainerId the committed expansion corpus uses; the folder is a made-up
# fixture value, not a host path.
KNOWN_LABELS = [{"devcontainer.local_folder": "/work/app"}]


def devcontainer_id(labels):
    """devcontainerIdForLabels of the Dev Containers CLI: base-32 of the SHA-256 of the sorted labels."""
    text = json.dumps({k: labels[k] for k in sorted(labels)}, separators=(",", ":"), ensure_ascii=False)
    n = int(hashlib.sha256(text.encode("utf-8")).hexdigest(), 16)
    digits = "0123456789abcdefghijklmnopqrstuv"
    out = ""
    while n:
        out = digits[n % 32] + out
        n //= 32
    return out.rjust(52, "0")


def labels_for(devcontainer_id_value):
    if devcontainer_id_value is None:
        return None
    for labels in KNOWN_LABELS:
        if devcontainer_id(labels) == devcontainer_id_value:
            return labels
    raise SystemExit("no known label set hashes to devcontainerId %s; add it to KNOWN_LABELS" % devcontainer_id_value)


def collapse(stage, units):
    """envs units ([key, value, ...] rows) in the shape the reference reports them."""
    if stage == "compose":
        merged = {}
        for u in units:
            for row in u:
                merged[row[0]] = row[1]
        return [merged]
    if stage == "devcontainer":
        scopes = {"containerEnv": {}, "remoteEnv": {}}
        for row in units[0]:
            scopes[row[-1]][row[0]] = row[1]
        return [scopes["containerEnv"], scopes["remoteEnv"]]
    out = []
    for u in units:
        m = {}
        for row in u:
            if row[1] is not None:
                m[row[0]] = row[1]
        out.append(m)
    return out


def expansion_verdict(stage, ours, ref, inherited):
    """agree | agree-refused | conservative | skip | mismatch. `ours` is {ok, units} with units
    in collapse() row shape, or {ok: false, code}; `inherited` says an inherited key was flagged."""
    if ref is None:
        return "skip"
    if not ours["ok"]:
        if not ref["ok"]:
            return "agree-refused"
        return "conservative" if ours["code"] in CONSERVATIVE else "mismatch"
    if inherited:
        return "skip"
    if not ref["ok"]:
        return "mismatch"
    return "agree" if collapse(stage, ours["units"]) == ref["units"] else "mismatch"


def expansion_requests(stage, cases):
    """Reference requests for expansion cases ({stage, inputs, env, host, idLabels})."""
    reqs = []
    for c in cases:
        if stage in GO_MODE:
            reqs.append(("go", {"mode": GO_MODE[stage], "files": [f.encode("utf-8") for f in c["inputs"]],
                                "env": c.get("env") or {}}))
        elif stage == "devcontainer":
            reqs.append(("node", {"mode": "devcontainer", "file": c["inputs"][0].encode("utf-8"),
                                  "env": c.get("env") or {}, "host": c.get("host") or {},
                                  "idLabels": c.get("idLabels")}))
        elif stage in JS_MODE:
            reqs.append(("node", {"mode": JS_MODE[stage], "files": [f.encode("utf-8") for f in c["inputs"]],
                                  "env": c.get("env") or {}}))
        else:
            reqs.append((None, None))
    return reqs
