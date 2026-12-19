# SPDX-License-Identifier: Apache-2.0
"""Differential checks of envs-ingest against pinned reference readers.

  python3 -I tools/layouts/differential/layouts.py setup [go systemd envrc node]
  python3 -I tools/layouts/differential/layouts.py corpus [dialects envrc devcontainer expansion]
  python3 -I tools/layouts/differential/layouts.py node-corpus
  python3 -I tools/layouts/differential/layouts.py fuzz [targets or groups] --count N --seed S

Exit status 1 means a mismatch; see tools/layouts/README.md."""

import argparse
import filecmp
import os
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import corpus  # noqa: E402
import fuzz  # noqa: E402
import setup  # noqa: E402
from common import CORPUS, LAYOUTS, PINS, REPO, WORK, user  # noqa: E402

NODE_DIALECTS = ["dotenv16", "node-parseenv", "envs0"]


def node_corpus():
    """Regenerates the node-read dialects with generate.mjs in the pinned node image and
    requires the result to equal the committed files byte for byte."""
    setup.npm("dotenv-16.3.1")
    setup.npm("envs-0.6.0")
    out = os.path.join(WORK, "generated")
    shutil.rmtree(out, ignore_errors=True)
    for d in NODE_DIALECTS:
        shutil.copytree(os.path.join(CORPUS, d), os.path.join(out, d))
    args = ["tools/layouts/generate.mjs", "--dotenv", os.path.join(WORK, "npm", "dotenv-16.3.1", "package"),
            "--envs0", os.path.join(WORK, "npm", "envs-0.6.0", "package", "dist", "index.js"), "--out", out]
    local = os.environ.get("LAYOUTS_NODE")
    if local:
        cmd = [local] + args
    else:
        mounts = ["-v", "%s:%s:ro" % (REPO, REPO)]
        if not WORK.startswith(REPO + os.sep):
            mounts += ["-v", "%s:%s:ro" % (WORK, WORK)]
        mounts += ["-v", "%s:%s" % (out, out)]
        cmd = ["docker", "run", "--rm", "--network", "none", "--user", user()] + mounts + [
            "-w", REPO, PINS["images"]["node"], "node"] + args
    subprocess.run(cmd, check=True, cwd=REPO)
    drift = []
    for d in NODE_DIALECTS:
        drift += _diff(os.path.join(CORPUS, d), os.path.join(out, d), d)
    for line in drift[:40]:
        print("  " + line)
    if drift:
        print("FAIL node-corpus: %d files differ from what generate.mjs writes; rerun it (see %s/README.md)"
              % (len(drift), os.path.relpath(LAYOUTS, REPO)))
        return False
    print("node-corpus: %s regenerate byte for byte" % ", ".join(NODE_DIALECTS))
    return True


def _diff(a, b, rel):
    c = filecmp.dircmp(a, b)
    out = ["%s/%s only in the committed corpus" % (rel, n) for n in c.left_only]
    out += ["%s/%s only in the regenerated corpus" % (rel, n) for n in c.right_only]
    for n in c.common_files:
        if not filecmp.cmp(os.path.join(a, n), os.path.join(b, n), shallow=False):
            out.append("%s/%s differs" % (rel, n))
    for n in c.common_dirs:
        out += _diff(os.path.join(a, n), os.path.join(b, n), rel + "/" + n)
    return out


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    s = sub.add_parser("setup", help="fetch the pinned references and build the harnesses")
    s.add_argument("parts", nargs="*")
    c = sub.add_parser("corpus", help="hold committed reference-verified cases against the references")
    c.add_argument("groups", nargs="*")
    sub.add_parser("node-corpus", help="regenerate the node-read dialects and compare")
    f = sub.add_parser("fuzz", help="seeded differential fuzz")
    f.add_argument("targets", nargs="*")
    f.add_argument("--count", type=int, default=int(os.environ.get("LAYOUTS_COUNT") or 5000),
                   help="inputs per target (default 5000)")
    f.add_argument("--seed", type=int, default=int(os.environ.get("LAYOUTS_SEED") or 1))
    a = p.parse_args()
    if a.command == "setup":
        setup.main(a.parts)
        return 0
    if a.command == "corpus":
        ok = corpus.main(a.groups)
    elif a.command == "node-corpus":
        ok = node_corpus()
    else:
        print("fuzz seed %d count %d" % (a.seed, a.count), flush=True)
        ok = fuzz.main(a.targets, a.count, a.seed)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
