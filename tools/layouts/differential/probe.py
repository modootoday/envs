# SPDX-License-Identifier: Apache-2.0
"""Client of the envs probe (crates/envs-ingest/examples/layouts-probe.rs)."""

import json
import os
import sys

from common import PROBE, hx, run_lines


def _run(lines):
    if not os.path.exists(PROBE):
        sys.exit("envs probe missing at %s; build it with: cargo build --release --locked "
                 "-p envs-ingest --example layouts-probe" % PROBE)
    return [json.loads(l) for l in run_lines([PROBE], lines, "layouts-probe")]


def read(dialect, inputs):
    """{ok, roundtrip, values, findings, includes, entries} or {ok: false, error: [line, code]}."""
    return _run(["read\t%s\t%s" % (dialect, hx(b)) for b in inputs])


def edit(dialect, requests):
    """requests: (input bytes, key, value); replies {ok, output hex} or {ok: false, error|edit}."""
    return _run(["edit\t%s\t%s\t%s\t%s" % (dialect, hx(b), hx(k), hx(v)) for b, k, v in requests])


def expand_line(case):
    host = case.get("host") or {}
    env = ",".join("%s:%s" % (hx(k), hx(v)) for k, v in (case.get("env") or {}).items())

    def opt(v):
        return "-" if v is None else hx(v)

    return "\t".join([
        "expand", case["stage"], case["dialect"], ",".join(hx(f) for f in case["inputs"]), env,
        opt(host.get("localWorkspaceFolder")), opt(host.get("containerWorkspaceFolder")),
        opt(host.get("devcontainerId")), "1" if host.get("windows") else "0",
    ])


def expand(cases):
    """{ok, units: [[key, value|null, line, scope|null]...], findings} or a refusal."""
    return _run([expand_line(c) for c in cases])
