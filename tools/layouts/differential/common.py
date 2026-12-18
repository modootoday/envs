# SPDX-License-Identifier: Apache-2.0
"""Paths, pins and process helpers shared by the differential drivers. Standard library only."""

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
LAYOUTS = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(LAYOUTS))
CORPUS = os.path.join(REPO, "tests", "layouts")
WORK = os.path.abspath(os.environ.get("LAYOUTS_WORK") or os.path.join(REPO, "target", "layouts-differential"))
PROBE = os.environ.get("LAYOUTS_PROBE") or os.path.join(REPO, "target", "release", "examples", "layouts-probe")
BIN = os.path.join(WORK, "bin")
REF = os.path.join(WORK, "ref")

with open(os.path.join(LAYOUTS, "pins.json"), encoding="utf-8") as _f:
    PINS = json.load(_f)

BASHES = ["bash-5.1", "bash-5.2", "bash-5.3"]


def hx(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return data.hex()


def unhx(text):
    return bytes.fromhex(text)


def user():
    return "%d:%d" % (os.getuid(), os.getgid())


def run_lines(cmd, lines, label, timeout=7200):
    """Feeds one request per line and returns one reply line per request."""
    if not lines:
        return []
    p = subprocess.run(cmd, input="".join(l + "\n" for l in lines), capture_output=True, text=True,
                       encoding="utf-8", errors="surrogateescape", timeout=timeout)
    out = [l for l in p.stdout.split("\n") if l.strip()]
    if p.returncode != 0 or len(out) != len(lines):
        sys.exit("%s: exit %d, %d replies for %d requests\n%s" % (
            label, p.returncode, len(out), len(lines), p.stderr[-2000:]))
    return out


def chunks(items, size):
    for i in range(0, len(items), size):
        yield items[i:i + size]


def node_cmd(heap_mb=768):
    """The pinned node image, or LAYOUTS_NODE (a local node 22) when set."""
    args = ["--max-old-space-size=%d" % heap_mb, "--experimental-strip-types", "--no-warnings",
            os.path.join(LAYOUTS, "node", "reference.mjs"), WORK]
    local = os.environ.get("LAYOUTS_NODE")
    if local:
        return [local] + args
    mounts = ["-v", "%s:%s:ro" % (REPO, REPO)]
    if not WORK.startswith(REPO + os.sep):
        mounts += ["-v", "%s:%s:ro" % (WORK, WORK)]
    return ["docker", "run", "--rm", "-i", "--network", "none", "--user", user(),
            "--memory", "%dm" % (heap_mb + 512)] + mounts + ["-w", REPO, PINS["images"]["node"], "node"] + args


def report(name, counts, failures, shown):
    """Prints one summary line and the first failing cases; returns True when clean."""
    print(json.dumps({"target": name, "counts": dict(sorted(counts.items()))}, ensure_ascii=True))
    for line in shown:
        print("  " + line)
    if failures:
        print("FAIL %s: %d failing cases" % (name, failures))
    return failures == 0
