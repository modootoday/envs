# SPDX-License-Identifier: Apache-2.0
"""Random inputs for the fuzz targets. Every generator takes a random.Random, so a seed replays
a run exactly. Every value is fake."""

import json

# ----------------------------------------------------------------------------- env-file dialects

ATOMS = [b"A", b"B", b"k", b"_", b".", b"-", b"1", b"=", b"=", b"=", b":", b" ", b" ", b"\t", b"#", b"\"", b"\"",
         b"'", b"'", b"`", b"\\", b"\\n", b"\\r", b"n", b"\n", b"\n", b"\r\n", b"\r", b"export ", b"export\t",
         b"\xc3\xa9", b"\xef\xbb\xbf", b"\x0b", b"\xe2\x80\xa8", b"\xc2\xa0", b"x y", b"=\"", b"='", b"A=",
         b"\nB=", b"\\0", b"7", b";", b"[", b"\x0c"]


def atoms(rng):
    """A run of tokens with no structure: separators, quotes and line breaks in any order."""
    return b"".join(rng.choice(ATOMS) for _ in range(rng.randrange(1, 30)))


KEYS = [b"A", b"B", b"k_1", b"a.b", b"a-b", b"A B", b"A\tB", b"\xc3\xa9", b"9X", b"", b"export", b"#A", b"x[0]"]
LEAD = [b"", b"", b" ", b"\t", b"export ", b"export\t", b"\xef\xbb\xbf", b"\xc2\xa0"]
SEP = [b"=", b"=", b"=", b" = ", b"\t=", b": ", b":", b"= ", b"=\t"]
VAL = [b"x", b"v w", b"\"q\"", b"'s'", b"\"a\\\"b\"", b"'a\\'b'", b"\"", b"'", b"\"m\nn\"", b"'m\nn'", b"#",
       b" #c", b"\t#c", b"\\", b"\\n", b"\\\\", b"\\0101", b"\\c", b"`b`", b"\"\"", b"''", b" ", b"  ",
       b"\xc2\xa0", b"\xe2\x80\xa8", b";c", b"y\"z", b"\"x\" # \"y\"", b"\"x\"y", b"'x'\"y\"", b"\\\n",
       b"\"a\\\nb\""]
EOL = [b"\n", b"\n", b"\n", b"\r\n", b"\r", b"", b"\n\n", b" \n", b"\\\n"]


def structured(rng):
    """Lines shaped like assignments, with the edge cases of each part mixed in."""
    out = b""
    for _ in range(rng.randrange(1, 5)):
        if rng.random() < 0.1:
            out += rng.choice([b"# c", b"#\"x", b"; c", b"# c\\", b"", b"  "]) + rng.choice(EOL)
            continue
        out += rng.choice(LEAD) + rng.choice(KEYS)
        if rng.random() < 0.9:
            out += rng.choice(SEP)
        for _ in range(rng.randrange(0, 3)):
            out += rng.choice(VAL)
        out += rng.choice(EOL)
    return out


def env_file(rng, i):
    return atoms(rng) if i % 2 == 0 else structured(rng)


# Values an edit writes; expansion is a later stage, so no dollar signs.
EDIT_KEYS = ["A", "B", "NEW", "k_1"]
EDIT_VALUES = ["v", "", "a b", "#x", "x #y", "it's", "say \"hi\"", "a\\b", "x\ny", " lead", "trail ", "\t",
               "\u00e9", "=", "`b`", "'q'", "\"q\"", ";c", "a\\nb", "\\", "x\r\ny"]

# ----------------------------------------------------------------------------- compose templates

TEMPLATE = ["$", "$", "$", "{", "{", "}", "}", "A", "b", "_", "1", ":", "-", "+", "?", "x", "$$", "${", "${A",
            "${A:-", "${A-", "${A:+", "${A+", "${A?", "${A:?", "}", "\\\\"]


def template_line(rng):
    v = "".join(rng.choice(TEMPLATE) for _ in range(rng.randrange(1, 14)))
    q = rng.choice(["", "\"", "'"])
    return "K=" + q + v + q + "\n"


# Environments a template line is read under: A and B unset, empty or set, defined before it.
TEMPLATE_PREFIXES = [a + b for a in ["", "A=\n", "A=1\n"] for b in ["", "B=\n", "B=1\n"]]

# ----------------------------------------------------------------------------- envrc-literal

ENVRC_KEYS = ["K1", "K2", "K3", "K4"]
PLAIN = "abcxyz0189_-.,:/=+%@^]!#" + "\u00e9\uac12 "
INSIDE = PLAIN + " \t\n\"$\\`*?[{}~;&|()<>"
STRUCTURE = [
    "if false; then", "if true; then", "else", "fi", "{", "}", "(", ")", "for x in 1; do",
    "while false; do", "done", "cat <<EOF >/dev/null", "EOF", "f() {", "echo \"", "\"",
    ": '", "'", "true &&", "echo x \\", "# comment", "", "   ", "[[ -n x ]] &&", "case x in",
    "esac", "X=$(echo a", "echo `true", "`", "export -n Z1", "unset Z2", "dotenv",
    "dotenv_if_exists x.env", "dotenv 'y.env'", "dotenv_if_exists", ":", "true", "Z3=4",
    "echo x | cat >/dev/null", "{ :; }", "if :; then :; fi", "done; :", "export Z4=$HOME",
    "export Z5=\"q\"", "set -u", "set -n", "exit 0", "eval :", "source_up_if_exists",
]
ENVRC_EXTRAS = [".env", "x.env", "y.env"]


def _literal(rng):
    parts = []
    for _ in range(rng.randint(0, 3)):
        k = rng.random()
        if k < 0.45:
            parts.append("".join(rng.choice(PLAIN) for _ in range(rng.randint(1, 5))))
        elif k < 0.85:
            parts.append("'" + "".join(rng.choice(INSIDE) for _ in range(rng.randint(0, 5))) + "'")
        else:
            parts.append("\\'")
    return "".join(parts)


def _noise(rng):
    pool = INSIDE + "'"
    return "".join(rng.choice(pool) for _ in range(rng.randint(0, 6))).replace("\n", "")


def envrc(rng):
    """Literal exports of a few keys mixed with structure that bash runs, skips or stops at."""
    lines = []
    for _ in range(rng.randint(1, 12)):
        k = rng.random()
        if k < 0.45:
            lines.append("%sexport%s%s=%s%s" % (
                rng.choice(["", " ", "\t"]), rng.choice([" ", "\t", "  "]), rng.choice(ENVRC_KEYS),
                _literal(rng), rng.choice(["", "", " # c", "\t"])))
        elif k < 0.55:
            lines.append("export Z%d=%s" % (rng.randint(6, 9), _noise(rng)))
        else:
            lines.append(rng.choice(STRUCTURE))
    text = "\n".join(lines)
    if rng.random() < 0.8:
        text += "\n"
    return text.encode("utf-8")


# ----------------------------------------------------------------------------- devcontainer-json

DC_KEYS = ["A", "B", "PATH", "__proto__", "", "x=y", "\\u0041", "\\uD800", "\u00e9", "c d"]
DC_STRS = ["", "1", "a b", "${localEnv:HOME}", "\\n\\t\\\"", "\\u00e9", "\\uD83D\\uDE00", "\\uDC00", "\\u0000",
           "\uac12", "/*x*/", "//", "\\/", "\\x", "\t", "null"]


def _ws(rng):
    return rng.choice(["", " ", "\n", "\r\n", "\t", " // c\n", "/* c */", "\r", "\n  "])


def _string(rng, pool):
    return '"' + rng.choice(pool) + '"'


def _value(rng, depth):
    k = rng.random()
    if depth > 2 or k < 0.4:
        return rng.choice([_string(rng, DC_STRS), "1", "-2.5e3", "true", "false", "null"])
    if k < 0.7:
        items = [_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
        trail = rng.choice(["", ","]) if items else ""
        return "[" + _ws(rng) + ("," + _ws(rng)).join(items) + trail + _ws(rng) + "]"
    return _object(rng, depth + 1, DC_KEYS + ["containerEnv", "remoteEnv"])


def _object(rng, depth, keys):
    members = [_ws(rng) + _string(rng, keys) + _ws(rng) + ":" + _ws(rng) + _value(rng, depth)
               for _ in range(rng.randint(0, 4))]
    trail = rng.choice(["", ","]) if members else ""
    return "{" + ",".join(members) + trail + _ws(rng) + "}"


def _section(rng):
    members = []
    for _ in range(rng.randint(0, 5)):
        v = _string(rng, DC_STRS) if rng.random() < 0.85 else rng.choice(["null", "1", "{}"])
        members.append(_ws(rng) + _string(rng, DC_KEYS) + _ws(rng) + ":" + _ws(rng) + v)
    trail = rng.choice(["", ","]) if members else ""
    return "{" + ",".join(members) + trail + _ws(rng) + "}"


def devcontainer(rng):
    """devcontainer.json files, half of them then mutated byte by byte."""
    parts = []
    for _ in range(rng.randint(0, 5)):
        if rng.random() < 0.5:
            name = rng.choice(["containerEnv", "remoteEnv"])
            parts.append(_ws(rng) + '"' + name + '"' + _ws(rng) + ":" + _ws(rng) + _section(rng))
        else:
            parts.append(_ws(rng) + _string(rng, ["image", "name", "build", "customizations"]) + ":" + _ws(rng)
                         + _value(rng, 1))
    trail = rng.choice(["", ","]) if parts else ""
    data = (_ws(rng) + "{" + ",".join(parts) + trail + _ws(rng) + "}" + _ws(rng)).encode("utf-8")
    if rng.random() < 0.5:
        b = bytearray(data)
        for _ in range(rng.randint(1, 3)):
            op = rng.random()
            pos = rng.randint(0, len(b))
            if op < 0.4 and len(b) > 0:
                del b[min(pos, len(b) - 1)]
            elif op < 0.8:
                b[pos:pos] = bytes([rng.choice(b'{}[],:"/*\\ \n\r\tax0')])
            elif len(b) > 0:
                b[min(pos, len(b) - 1)] = rng.randrange(256)
        data = bytes(b)
    return data


# ----------------------------------------------------------------------------- expansion

TOK_COMMON = ["$A", "${A}", "$B", "${B}", "$C", "$", "\\$", "\\", "{", "}", ":-", "-", ":+", "+",
              "x", "y", " ", "$A$B", "${A:-d}", "${B:-${A}}", "${A-}", "${A:+p}", "${A+q}", "$1",
              "$(", "`", "${}", ":", "_", "0", "$$", "${D}", "$D", "${ A}"]
TOK_JS = ["null", "${nullable}", "$nullX", "$&", "$`", "$'", "\\${A}", "${A:-x\\y}", "$A}", "${A:-",
          "${A", "$_", "${A B}", "${A-${B-z}}", "${{A}}", "$0"]
TOK_COMPOSE = ["${A:?m}", "${A?m}", "${A:?}", "${Z?}", "${A:-${B:-${C}}}", "${A:-x}y}", "$$A", "${a}",
               "${A_1}", "${A:+${B}}", "$a"]
TOK_DIRENV = ["${A:-x}", "${#}", "${@}", "$@", "$*", "${x", "${}x", "$-", "${1}", "${A:-${B}}", "$a1"]
TOK_DC = ["${localEnv:A}", "${localEnv:A:d}", "${env:B}", "${localEnv:Z:d:e}", "${localEnv:Z}",
          "${containerEnv:A}", "${localWorkspaceFolder}", "${localWorkspaceFolderBasename}",
          "${containerWorkspaceFolder}", "${containerWorkspaceFolderBasename}", "${devcontainerId}",
          "${foo}", "${", "}", "${localEnv:}", "${env}", "${containerEnv}", "${localEnv:A}${localEnv:B}",
          "\n", "${localEnv:N\nX}", "$", "${devcontainerId:x}", "${localEnv:a}"]
ENV_VALUES = ["", "v", "w", "$A", "${B}", "x$C", "\\$A", "$&", "${A:-q}", "a b", "1", "${devcontainerId}",
              "${containerEnv:Q}", "${localEnv:A}"]
EXPANSION_KEYS = ["A", "B", "C", "D", "A", "B", "_x", "1", "0", "10", "a"]
STAGE_DIALECT = {"dotenv-expand-10": "dotenv16", "dotenv-expand-13": "dotenv16", "compose": "compose",
                 "direnv": "direnv-dotenv", "devcontainer": "devcontainer-json"}
LABELS = [{"devcontainer.local_folder": "/a"}, {"devcontainer.local_folder": "/b"}]


def _tokens(rng, toks, n):
    return "".join(rng.choice(toks) for _ in range(rng.randint(0, n)))


def _env(rng, js):
    env = {}
    for k in ["A", "B", "C", "D", "E", "a", "N"]:
        if rng.random() < 0.45:
            env[k] = rng.choice(ENV_VALUES)
    if js and rng.random() < 0.02:
        env["constructor"] = "c"
    return env


def _dotenv_file(rng, toks, styles):
    lines = []
    for _ in range(rng.randint(1, 5)):
        k = rng.choice(EXPANSION_KEYS)
        v = _tokens(rng, toks, 6)
        style = rng.choice(styles)
        if style == "bare":
            v = v.replace("#", "").replace("\n", "").replace('"', "").replace("'", "").strip()
            lines.append("%s=%s" % (k, v))
        elif style == "double":
            lines.append('%s="%s"' % (k, v.replace('"', "")))
        else:
            lines.append("%s='%s'" % (k, v.replace("'", "")))
    return "\n".join(lines) + "\n"


def expansion_case(stage, rng):
    """{stage, dialect, inputs, env[, host, idLabels]} for one expansion stage."""
    case = {"stage": stage, "dialect": STAGE_DIALECT[stage]}
    if stage in ("dotenv-expand-10", "dotenv-expand-13"):
        toks = TOK_COMMON + TOK_JS
        if rng.random() < 0.01:
            toks = toks + ["$constructor", "${toString}"]
        case["inputs"] = [_dotenv_file(rng, toks, ["bare", "double", "single"]) for _ in range(rng.randint(1, 3))]
        case["env"] = _env(rng, True)
    elif stage == "compose":
        case["inputs"] = [_dotenv_file(rng, TOK_COMMON + TOK_COMPOSE, ["bare", "double", "single"])
                          for _ in range(rng.randint(1, 3))]
        case["env"] = _env(rng, False)
    elif stage == "direnv":
        toks = [t for t in TOK_COMMON + TOK_DIRENV if " " not in t]
        case["inputs"] = [_dotenv_file(rng, toks, ["bare", "double", "double", "single"])
                          for _ in range(rng.randint(1, 3))]
        case["env"] = _env(rng, False)
    elif stage == "devcontainer":
        toks = TOK_DC + ["x", "/", ":", "$A", "{", " "]
        obj = {}
        for scope in ["containerEnv", "remoteEnv"]:
            if rng.random() < 0.85:
                obj[scope] = {"K%d" % i: _tokens(rng, toks, 5) for i in range(rng.randint(0, 4))}
        host = {}
        if rng.random() < 0.8:
            host["localWorkspaceFolder"] = rng.choice(["/u/app", "/w/", "/", "", "C:\\src\\app"])
        if rng.random() < 0.8:
            host["containerWorkspaceFolder"] = rng.choice(
                ["/workspaces/app", "/workspaces/${localWorkspaceFolderBasename}", "", "/x/${localEnv:A}",
                 "${containerWorkspaceFolder}/y"])
        case["inputs"] = [json.dumps(obj)]
        case["env"] = _env(rng, False)
        if rng.random() < 0.6:
            case["idLabels"] = rng.choice(LABELS)
        case["host"] = host
    else:
        raise SystemExit("no generator for stage %s" % stage)
    return case
