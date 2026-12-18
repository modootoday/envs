# Expansion stages

A dialect reads a file into values exactly as the tool's parser hands them on. Many tools then
resolve variable references such as `$NAME` or `${NAME:-default}` in those values. envs does
that in a separate stage, named by the profile. A stage never changes the parsed document; it
returns new values, and the document still prints back byte for byte.

The caller supplies the environment the stage reads, as a lookup function. envs never reads its
own process environment inside the library. envs never runs command substitution (`$(...)` or
backticks, which dotenvx evaluates) and never decrypts `encrypted:` values. Such a value is
kept as literal text, and the stage records `command-substitution` or `encrypted-value` for
it. The `command-substitution` check is lexical: it reports a `$(` or a backtick in a value
that is not single-quoted, except a `$(` right after a backslash or another `$`.

Every point a stage cannot resolve, and every reason it refuses, is reported as a finding with
a unit, an entry index, a line and a code. No finding, error or Debug output holds a value.
Values stay in zeroizing buffers; a buffer that grows is copied into a new one and the old one
is zeroed.

The conformance cases are in `tests/layouts/expansion/<stage>/`. Their expected values were
produced by envs and compared with the reference at its pinned version, run by a harness; a case
carries `verified` with the reference tag when they agree. For a case that envs refuses,
`verified` means only that the reference fails on it too (it throws, reports an error or does
not stop); the refusal code is envs' own. Findings are envs' own in every case: the references
report nothing comparable. A case marked `derived` was written from the source cited for it,
and a case marked `reference` is one where envs refuses and the reference reads values.

## Units

`Expansion::expand` takes an ordered list of units. A unit is what one call of the reference
reads: one parsed object for dotenv-expand, one file for compose-go and direnv, one
configuration for the Dev Containers CLI. State the reference carries from one call to the
next is carried:

- dotenv-expand writes every key of a unit into the process environment, which later units
  read. Next.js calls dotenv-expand once per file in this way. On Windows Node.js reads
  `process.env` without regard to case; envs compares names exactly, so a caller on Windows
  should give names in one case.
- compose-go shares the map of values read so far across the files of one `GetEnvFromFile`
  call.
- direnv exports every key of a `dotenv` call, which later calls see in their environment.
  Each call also sets `PWD` to the directory of its file (`internal/cmd/cmd_dotenv.go`), which
  the caller gives as `HostContext::unit_directories`.

`Expansion::expand_documents` makes one unit of each document, with its entries in file order.
Which files form a unit, and which value wins across units, is the profile's choice.

## Stages

| Stage | Reference | Pin |
| ----- | --------- | --- |
| `none` | systemd `EnvironmentFile=`, and every layout that does not expand | - |
| `dotenv-expand-10` | motdotla/dotenv-expand `lib/main.js`, bundled by Next.js `@next/env` | 10.0.0 |
| `dotenv-expand-13` | motdotla/dotenv-expand `lib/main.js` | 13.0.0 (also 12.0.2, 12.0.3) |
| `compose` | compose-spec/compose-go `template/template.go`, `dotenv/godotenv.go`, `dotenv/env.go` | v2.18.0 |
| `direnv` | direnv/direnv `pkg/dotenv/parse.go` | v2.38.2 |
| `devcontainer` | devcontainers/cli `src/spec-common/variableSubstitution.ts` | v0.93.0 |

Line numbers below refer to these files at these pins.

### `none`

Values are returned as the dialect read them, with no findings. systemd does not expand
`EnvironmentFile=`: `exec_context_load_environment` reads it with `load_env_file`
(`src/core/execute.c` L1015 at v262.2), which stores each value as parsed. Expansion with
`replace_env` happens only in `merge_env_file` (`src/basic/env-file.c` L560-608), which serves
environment generators, not `EnvironmentFile=`.

### `dotenv-expand-13`

`lib/main.js` of 12.0.2, 12.0.3 and 13.0.0 is the same file (SHA-256
`64fdc611ea529ebc566910b2791cf5f059c3a08ac23005884a8c095dbffffc4d` in each npm tarball), so
`dotenv-expand-12` names this stage. Vite expands with 13.x.

- Keys are processed in JavaScript `for...in` order: canonical array indices such as `0` and
  `10` first, in numeric order, then the other keys in order of first appearance. A key that
  appears twice holds its last value at its first position (L75).
- If the process environment holds the key with a non-empty value that differs from the file
  value, the process value is taken unexpanded (L79-80).
- Otherwise the value is expanded (L7-62). The lookup is `{ ...runningParsed, ...processEnv }`,
  so the process environment wins even with an empty value, and only keys already processed
  are visible: forward references do not resolve (L8).
- The reference regex is `(?<!\\)\${([^{}]+)}|(?<!\\)\$([A-Za-z_][A-Za-z0-9_]*)` (L10). After
  each replacement the search starts again at the start of the value.
- The expression is split at its first `:+`, `+`, `:-` or `-` (L23-28). `:-` and `-` both give
  the default when the variable is unset or empty; `:+` and `+` both give the alternative when
  it is set and non-empty, else empty text (L35-41). With no operator the reference calls
  `split(null)`, which splits at the text `null`: `${nullable}` reads the variable with the
  empty name and defaults to `able`. envs does the same.
- The replacement is `String.prototype.replace` with a string pattern: it replaces the first
  occurrence of the template text, which may be an escaped one earlier in the value, and
  expands `$$`, `$&`, `` $` `` and `$'` in the replacement.
- A value the expansion has already passed through is not substituted again; the default is
  used instead (L44-48). envs records `cyclic-reference`.
- The loop stops when the result equals the processed value of the key just read (L55-57).
- `\$` becomes `$` at the end (L3-5, L85). Every key is then written to the process
  environment (L91-93). There is no override option in this version.
- A reference with no default to a variable that is unset or empty becomes empty text, with
  `unset-variable`.

### `dotenv-expand-10`

- Keys in `for...in` order, as above (L62). If the process environment has the key as an own
  property, even empty, its value is the template; else the file value (L63-65).
- Each step takes the right-most `$` without a backslash before it (L4-7, L12). At that `$` it
  reads `/((?!(?<=\\))\${?([\w]+)(?::-([^}\\]*))?}?)/` (L32); if that does not match, the value
  is final, even when earlier references remain. A `}` with no opening brace and a `${` with no
  closing one are both part of the group.
- The replacement is `environment[name] || default || parsed[name] || ''` (L41-44): process
  environment, then the `:-` default, then the unit's keys, where a key not yet processed holds
  its file value. Forward references therefore resolve. Empty counts as unset.
- The group's text is replaced at its first occurrence, with the replacement patterns above,
  and the next step starts on the result (L38-48). `\$` becomes `$` at the end (L54-56), and
  every key is written to the process environment (L72-74).
- The reference recurses once per step. A reference to itself never stops and overflows the
  stack (Node.js 22 overflows near 9000 steps). envs refuses a value past 1000 steps with
  `expansion-limit`.

### `compose`

compose-go substitutes while it parses (`dotenv/parser.go` L170, L207). Unquoted and
double-quoted values are substituted; single-quoted values are final. The `compose` dialect
hands over the text compose-go substitutes, with `\$` in double quotes already turned into
`$$` (`parser.go` L226-233).

- Lookup (`godotenv.go` L170-180, `env.go` L59-66): the environment first, then the values read
  so far in this file and earlier files of the same read.
- Syntax (`template.go` L29-49): `$$` is a literal `$`; `$NAME` and `${NAME}`, the name matching
  `[_a-z][_a-z0-9]*` without regard to case; `${NAME:-d}` (unset or empty), `${NAME-d}`
  (unset), `${NAME:+a}` (set and non-empty), `${NAME+a}` (set), `${NAME:?msg}` (unset or
  empty) and `${NAME?msg}` (unset), L308-390. A default, an alternative and a message are
  substituted in turn, so defaults nest.
- A braced match with an operator runs to the last `}` on its line; it ends at the first
  balanced closing brace, and the text after it is substituted as the rest of the value
  (`DefaultReplacementAppliedFunc`, L188-243; `getFirstBraceClosingIndex`, L285-300).
- A variable that is not set becomes empty text and compose-go warns (L237-240); envs records
  `unset-variable`.
- A required variable that is missing fails the whole read. envs refuses the unit with
  `required-variable` at the entry's line, and returns no values. A template no environment
  can satisfy, such as `${` or `${1}`, fails with `invalid-template`; the dialect already
  refuses those. Defaults nested deeper than 16 levels are refused as `unconfirmed`.
- Inherited keys (a key with no value) are not entries; the profile resolves them from the
  environment.

### `direnv`

direnv expands as it parses (`parse.go` L149-171, L186-237).

- Single-quoted values, and values of one byte or none, are final (L150-160). Unquoted and double-quoted values are expanded;
  in double quotes `\n` and `\r` are expanded first and a backslash before any character but
  `$` is dropped (L162-184), which the `direnv-dotenv` dialect already did.
- The value is split at every `\$`, which becomes `$`; each piece goes through Go `os.Expand`
  (L186-212). `$NAME` takes letters, digits and `_`; `${...}` runs to the next `}`; `$1`, `$#`,
  `$@`, `$*`, `$!`, `$?`, `$-` and `$$` name one character. `${}` and an unclosed `${` are
  dropped; a `$` followed by anything else stays.
- A name is split at the first `:-` into a key and a default (L216-223). The key is looked up in
  the keys read so far in the file, then in the environment, where an empty or unset value
  takes the default (L225-237). A key found in the file is used even when empty. The default is
  not expanded.
- An empty result with no default records `unset-variable`. Go keeps no environment name with
  `=` or NUL, so such a name reads as unset.
- `direnv dotenv` sets `PWD` to the directory of the file before it parses
  (`internal/cmd/cmd_dotenv.go`), so `$PWD` that the file does not set reads that directory,
  taken from `HostContext::unit_directories`. When the caller gives no directory for the unit,
  envs reads the caller's `PWD` and records `unresolved-variable`.

### `devcontainer`

The Dev Containers CLI substitutes `${...}` in the configuration in three passes, and envs
runs the same passes over each value of `containerEnv` and `remoteEnv`.

- A variable is the text between `${` and the next `}` on the same line (L63, L76-79); CR, LF,
  U+2028 and U+2029 end a line. It is split at every `:` into a name and arguments (L81-92).
- First pass (L20-34, L94-115): `${localEnv:VAR}` and `${env:VAR}` read the caller's lookup; a
  missing variable takes the second argument as its default, else empty text
  (`unset-variable`); a set but empty variable stays empty (L137-159). `${localEnv}` with no
  name fails the CLI, and envs refuses with `invalid-template`. `${localWorkspaceFolder}`,
  `${localWorkspaceFolderBasename}`, `${containerWorkspaceFolder}` and
  `${containerWorkspaceFolderBasename}` come from the caller's `HostContext`; the container
  folder is itself substituted once first (L30-32).
- Second pass (L36-39, L127-135): `${devcontainerId}` comes from the `HostContext`.
- Third pass (L41-44, L117-125): `${containerEnv:VAR}` is resolved inside the container, which
  envs cannot see from the host. envs keeps it as literal text and records
  `container-variable`. `${containerEnv}` with no name fails the CLI and is refused.
- A variable the CLI does not know stays as written (L112-113), and so does one whose value the
  caller did not give in the `HostContext`; both record `unresolved-variable`.
- On Windows (`HostContext::windows`) the name is lower-cased before lookup (L140-142), and the
  lookup must ignore case as the CLI's lower-cased copy of the environment does.

## Refusals

A stage refuses a unit, and returns no values, when the reference fails on it, never stops, or
reads it in a way envs does not follow:

| Code | When |
| ---- | ---- |
| `required-variable` | compose: `?` or `:?` on a missing variable |
| `invalid-template` | compose: a template no environment satisfies; devcontainer: `${localEnv}` or `${containerEnv}` with no name |
| `expansion-limit` | dotenv-expand, compose, direnv: the work passes a budget linear in the input, 64 bytes per byte of the units' values and of each caller variable read (once per name), plus 1 MiB, shared by all units of one call; or a 10.x value passes 1000 steps. The references loop forever on inputs such as a replacement holding `$&`, overflow the stack, or grow a chain of keys each holding copies of the one before without end |
| `reserved-name` | dotenv-expand: a key or a reference named after a member of `Object.prototype`, such as `constructor`, which the reference reads as a function or an object |
| `unconfirmed` | compose: defaults nested deeper than envs follows |

The dotenv-expand, compose and direnv stages run in time linear in their input and the caller
variables they read: past the budget they refuse. The devcontainer stage substitutes each value
once and never rescans what it inserted, so its output is bounded by the input times the
longest value it reads. envs caches the next closing brace where a reference scans for one.

## Verification

The harness ran each reference at its pin on the corpus and on generated inputs: 5000 per seed
for two seeds for `dotenv-expand-13`, 500 for one seed for the other stages. It ran
dotenv 16.3.1 `parse` then dotenv-expand 10.0.0, 12.0.2 or 13.0.0 in a
Node.js 22 `vm` context with a timeout; compose-go v2.18.0 `GetEnvFromFile` and direnv v2.38.2
`Parse` built with Go 1.26; and `variableSubstitution.ts` of the CLI v0.93.0 under Node.js type
stripping, with its two imports (`ContainerError` and `URI.isUri`) replaced by stubs.
