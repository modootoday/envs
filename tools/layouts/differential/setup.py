# SPDX-License-Identifier: Apache-2.0
"""Fetches the pinned reference sources, checks their digests and builds the reference harnesses
under the work directory. Nothing fetched here is committed to the repository."""

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request

from common import BIN, LAYOUTS, PINS, REF, WORK, user

PARTS = ["go", "systemd", "envrc", "node"]


def fetch(url, check):
    """Downloads url and returns its bytes once check(bytes) passes."""
    req = urllib.request.Request(url, headers={"User-Agent": "envs-layouts-differential"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = r.read()
    problem = check(data)
    if problem:
        sys.exit("%s: %s" % (url, problem))
    return data


def sha256_is(want):
    def check(data):
        got = hashlib.sha256(data).hexdigest()
        return None if got == want else "sha256 %s, pinned %s" % (got, want)
    return check


def integrity_is(want):
    algo, _, digest = want.partition("-")
    if algo != "sha512":
        sys.exit("only sha512 integrity is accepted: %s" % want)

    def check(data):
        got = base64.b64encode(hashlib.sha512(data).digest()).decode()
        return None if got == digest else "sha512 %s, pinned %s" % (got, digest)
    return check


def source(name):
    pin = PINS["sources"][name]
    path = os.path.join(WORK, "src", name)
    if os.path.exists(path):
        with open(path, "rb") as f:
            data = f.read()
        if sha256_is(pin["sha256"])(data) is None:
            return data
    data = fetch(pin["url"], sha256_is(pin["sha256"]))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    return data


def npm(name):
    pin = PINS["npm"][name]
    dest = os.path.join(WORK, "npm", name)
    stamp = os.path.join(dest, ".integrity")
    if os.path.exists(stamp):
        with open(stamp, encoding="utf-8") as f:
            if f.read() == pin["integrity"]:
                return
    shutil.rmtree(dest, ignore_errors=True)
    os.makedirs(dest)
    tgz = os.path.join(WORK, "npm", name + ".tgz")
    with open(tgz, "wb") as f:
        f.write(fetch(pin["url"], integrity_is(pin["integrity"])))
    with tarfile.open(tgz) as t:
        for m in t.getmembers():
            parts = m.name.split("/")
            if m.name.startswith("/") or ".." in parts or not (m.isfile() or m.isdir()):
                sys.exit("%s: unexpected member %s" % (name, m.name))
        if hasattr(tarfile, "data_filter"):
            t.extractall(dest, filter="data")
        else:
            t.extractall(dest)
    os.unlink(tgz)
    with open(stamp, "w", encoding="utf-8") as f:
        f.write(pin["integrity"])


def run(cmd, **kw):
    print("+ " + " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, **kw)


def pull(image):
    run(["docker", "pull", "--quiet", image])


def setup_go():
    gomod = os.path.join(WORK, "gomod")
    os.makedirs(gomod, exist_ok=True)
    os.makedirs(BIN, exist_ok=True)
    image = PINS["images"]["golang"]
    pull(image)
    # Every module download is checked against go.sum; GOTOOLCHAIN=local refuses a toolchain download.
    run(["docker", "run", "--rm", "--user", user(),
         "-v", os.path.join(LAYOUTS, "go") + ":/src:ro", "-v", BIN + ":/out", "-v", gomod + ":/gomod",
         "-e", "HOME=/tmp", "-e", "GOTOOLCHAIN=local", "-e", "GOFLAGS=-mod=readonly", "-e", "CGO_ENABLED=0",
         "-e", "GOMODCACHE=/gomod/mod", "-e", "GOCACHE=/gomod/cache", "-w", "/src", image,
         "sh", "-c", "go build -trimpath -o /out/layouts-go . && go vet ."])


def extract_function(text, signature):
    """The definition that starts at signature and ends at the first closing brace in column 0."""
    lines = text.split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith(signature))
    end = next(i for i in range(start, len(lines)) if lines[i] == "}")
    return "\n".join(lines[start:end + 1]) + "\n"


def setup_systemd():
    text = source("systemd-env-file.c").decode("utf-8")
    body = extract_function(text, "static int parse_env_file_internal(")
    build = os.path.join(WORK, "systemd")
    os.makedirs(build, exist_ok=True)
    os.makedirs(BIN, exist_ok=True)
    header = "/* Extracted from systemd v262.2 src/basic/env-file.c (LGPL-2.1-or-later) at setup. */\n"
    with open(os.path.join(build, "env-file-internal.c"), "w", encoding="utf-8") as f:
        f.write(header + body)
    run(["cc", "-std=gnu11", "-O2", "-Wall", "-Wno-unused-function", "-I", os.path.join(LAYOUTS, "systemd"),
         "-I", build, "-o", os.path.join(BIN, "layouts-systemd"), os.path.join(LAYOUTS, "systemd", "driver.c")])


def setup_envrc():
    os.makedirs(REF, exist_ok=True)
    stdlib = source("direnv-stdlib.sh").decode("utf-8")
    needle = 'direnv="$(command -v direnv)"'
    if stdlib.count(needle) != 1:
        sys.exit("direnv stdlib: the direnv lookup line moved")
    with open(os.path.join(REF, "stdlib.sh"), "w", encoding="utf-8") as f:
        f.write(stdlib.replace(needle, "direnv='/ref/fake-direnv'"))
    # Static, so the glibc build runs inside the musl bash images.
    run(["cc", "-O2", "-static", "-o", os.path.join(REF, "fake-direnv"),
         os.path.join(LAYOUTS, "envrc", "fake-direnv.c")])
    shutil.copy(os.path.join(LAYOUTS, "envrc", "run-batch.sh"), os.path.join(REF, "run-batch.sh"))
    for b in ["bash-5.1", "bash-5.2", "bash-5.3"]:
        pull(PINS["images"][b])


def setup_node():
    for name in PINS["npm"]:
        npm(name)
    dc = os.path.join(WORK, "dc")
    os.makedirs(dc, exist_ok=True)
    ts = source("devcontainers-variableSubstitution.ts").decode("utf-8")
    for old, new in [("from './errors';", "from './errors.ts';"), ("from 'vscode-uri';", "from './vscode-uri.ts';")]:
        if ts.count(old) != 1:
            sys.exit("variableSubstitution.ts: import %s moved" % old)
        ts = ts.replace(old, new)
    with open(os.path.join(dc, "variableSubstitution.ts"), "w", encoding="utf-8") as f:
        f.write(ts)
    for stub in ["errors.ts", "vscode-uri.ts"]:
        shutil.copy(os.path.join(LAYOUTS, "node", "dc-stubs", stub), os.path.join(dc, stub))
    with open(os.path.join(dc, "package.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps({"type": "module"}) + "\n")
    if not os.environ.get("LAYOUTS_NODE"):
        pull(PINS["images"]["node"])


def main(parts):
    unknown = [p for p in parts if p not in PARTS]
    if unknown:
        sys.exit("unknown setup parts %s; choose from %s" % (unknown, PARTS))
    for p in parts or PARTS:
        globals()["setup_" + p]()
