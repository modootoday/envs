# Layout dialect `devcontainer-json`

Reference: the Dev Containers CLI v0.93.0, which reads `devcontainer.json` with
`jsonc.parse` from jsonc-parser 3.3.1 (`src/spec-node/configContainer.ts`). The CLI hands
`containerEnv` to the container in one of three ways. For a single container it passes each
pair as `-e KEY=VALUE` to `docker run`, which keeps the value as it is
(`src/spec-node/singleContainer.ts`). For Docker Compose it writes the pairs into a generated
Compose file, where a line break in a value becomes the two characters `\n`
(`src/spec-node/dockerCompose.ts`). When features are installed it also writes them as
Dockerfile `ENV` lines, which a line break or another control character breaks
(`src/spec-node/containerFeaturesConfiguration.ts`). `remoteEnv` is applied by the CLI to
the processes it starts, on top of `containerEnv`. The properties follow the Dev Container
metadata reference (`_implementors/json_reference.md` in devcontainers/containers.dev)
and the schema `devContainer.base.schema.json` in
devcontainers/spec. The conformance cases are in `tests/layouts/devcontainer-json/`.

The expected values of these cases are typed by hand, then checked by a harness. The harness
reads each case with jsonc-parser 3.3.1 under Node.js, the way the CLI reads it. A case
carries `verified` with that tag when the harness agrees with envs. The harness also compared
20000 generated and mutated files without a disagreement.

## Grammar

The file is JSON with comments, as jsonc-parser reads it:

- Whitespace is space and tab. CR and LF are line breaks, so CRLF, a lone CR and LF all end
  lines. Any other character outside a token, a byte order mark or a no-break space
  included, is an error.
- `//` comments run to the end of the line. `/* */` comments may span lines; one left open
  at the end of the file is an error.
- Trailing commas in objects and arrays are allowed.
- Strings are double-quoted. A raw control character (U+0000 to U+001F, tab and line breaks
  included) is an error, and the only escapes are `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`,
  `\t` and `\u` with four hex digits. `\u` escapes are UTF-16 units, so a surrogate pair
  makes one character.
- Numbers are `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`. Keywords are `true`,
  `false` and `null`.

envs accepts only a file that jsonc-parser reads without an error. The CLI ignores errors
and uses whatever value the parser recovered; envs refuses instead. Every byte, comments
and whitespace included, is kept and printed back as it was.

## Values

The environment is in two top-level properties:

- `containerEnv`: set on the container itself.
- `remoteEnv`: set for the processes the tool starts in it.

Each must be an object whose values are strings. A key that appears twice keeps its last
value, as in JavaScript. When `containerEnv` or `remoteEnv` itself appears twice, the last
one wins; envs keeps the earlier one as text and records `skipped-line`. A key set in both
objects reads as its `remoteEnv` value, because that is what the processes see. Each entry
records which object it came from.

A `containerEnv` value with a control character (U+0000 to U+001F or U+007F, written as an
escape) is read as written and reported with `altered-by-tool`, because the Compose and
feature paths above may not hand it to the container unchanged. A tab survives some of
those paths; it is reported all the same, since which path runs is not known here.

`customizations` holds settings for particular tools, not the environment, and is not read.
Properties nested anywhere else are not read either.

Values are the decoded strings before variable substitution. `${localEnv:VAR}`,
`${localEnv:VAR:default}`, `${containerEnv:VAR}` and the other variables stay as written,
with no finding. Such a value is not yet what the container sees: it stays the text before
substitution until the expansion stage resolves it.

## Refusals

- `invalid-json`: anything jsonc-parser reports as an error, at the line of the first one.
- `invalid-value`: a root that is not an object, an environment property that is not an
  object, or a value in one that is not a string.
- `empty-key` and `invalid-key`: an empty key, or a key with `=` or a NUL character, which
  `-e KEY=VALUE` cannot carry.
- `unconfirmed`, where the reference does not settle what the variable is:
  - `null` in `remoteEnv`: the schema means unset, but the CLI passes the text `null`.
  - A top-level `__proto__` property, or a `__proto__` key in an environment object with a
    value that is not a string. JavaScript makes either one the object's prototype.
  - A key or value with a lone surrogate escape, which has no UTF-8 form, or a value with
    `\u0000`.
  - Nesting deeper than 512 levels, where the parser's limit is the JavaScript stack.
- A file that is not UTF-8 is refused. The CLI would decode it with replacement characters.

A `__proto__` key with a string value is ignored by JavaScript. envs keeps the member as text
and records `reserved-key`.

## Writing

An edit rewrites only string literals. Setting a key rewrites its winning value in each
object that holds it, so a key in both `containerEnv` and `remoteEnv` gets the new value in
both; otherwise the container would keep the old value. The new value is written as a JSON
string with `"` and `\` escaped, `\n`, `\r`, `\t`, `\b` and `\f` for those characters, and
`\u00XX` for other control characters. Other characters are written as they are. A value
with a control character written into `containerEnv` records `altered-by-tool`, as on
reading. A value containing `${` cannot be written, because the CLI would substitute it.

Removing a key removes its member in both objects, with any comments and line breaks between
the value and its comma, the comma and the blanks after it. When the member is alone on its
lines, its lines go too. A comma left before a closing brace is a trailing comma, which the
grammar allows.

envs does not add keys to a `devcontainer.json` (`Unsupported`): where a new member belongs
is a choice for the person editing the file.
