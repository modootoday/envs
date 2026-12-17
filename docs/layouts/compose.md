# Layout dialect `compose`

Reference: the dotenv parser of compose-go v2.18.0 (`dotenv/parser.go`, `dotenv/godotenv.go`),
which Docker Compose uses for `.env` files and for `env_file` entries in the default format.
The conformance cases are in `tests/layouts/compose/`.

The expected values of these cases are typed by hand from the cited reference lines, then
read by a harness that runs the reference at its pinned tag; a case carries `verified` with
that tag when the harness agrees. A generator for these dialects, like the one for the
JavaScript dialects, arrives in a later release.

envs reads a file the way that parser does, up to the point where compose-go hands a value to
interpolation. A value envs reports is that text: `$VAR`, `${VAR:-default}` and `$$` are kept
as written. Interpolation is a separate, later stage, but its syntax is checked here (see
Templates), because compose-go interpolates while it parses.

## Statements

- A UTF-8 byte order mark at the start of the file is ignored.
- Whitespace (Unicode `White_Space`) between statements is skipped. A statement that starts with
  `#` is a comment to the end of its line.
- `export` followed by a space, tab, form feed, CR or LF is dropped, and so are the spaces and
  tabs after it (not a line break). `export\nA=1` and `export =1` therefore fail with an empty
  key. `export` followed by anything else is part of the key.
- The key runs to the first `=`, `:` or line break. Spaces, tabs, VT, FF, CR, U+0085 and U+00A0
  inside it are skipped while scanning but stay in the key, except that trailing whitespace is
  trimmed. A key with a space in it fails; a key with a tab in it does not.
- Key characters are ASCII letters and digits, `_`, `.`, `-`, `[` and `]`. Any other ASCII
  character fails the file (`invalid-key`), and so does a non-ASCII character that is neither
  a letter nor a number, such as U+FEFF. A non-ASCII letter or number is refused by envs
  (`unconfirmed`): the reference accepts them by Go's Unicode tables, which envs does not
  carry.
- A key followed by a line break, or by the end of the file, takes its value from the
  environment. envs records `inherited-key` and keeps the line.

## Values

After the separator, spaces and tabs (not line breaks) are skipped.

- **Unquoted**: up to the line break. The first ` #` (space, hash) starts a comment; a `#`
  with no space before it is part of the value, so `A= #c` is `#c`. Trailing Unicode
  whitespace is trimmed. A lone CR is not a line break here and stays in the value.
- **Single quotes**: up to the next `'` not preceded by a backslash. A backslash before the
  quote is dropped; every other backslash is kept with the character after it. The value is
  final: no escapes, no interpolation.
- **Double quotes**: the same scan for `"`, then these escapes are expanded: `\a \b \f \n \r
  \t \v \\ \"`, `\$` (becomes `$$`, a literal dollar for interpolation) and `\0` followed by up
  to three digits. Exactly three octal digits of value 255 or less give that code point; any
  other `\0` sequence loses its `0` and keeps the rest. `\c` and every other backslash are kept.
- A quoted value may span lines. Parsing resumes right after the closing quote, so
  `A="x"B=1` assigns two keys and `A="x" y` makes `y` an inherited key.
- A quote that never closes fails the file.

A later assignment of the same key wins.

## Templates

compose-go substitutes unquoted and double-quoted values (after escapes) as it reads them;
single-quoted values are not substituted. A substitution whose syntax no environment can
satisfy fails the file, and envs refuses it as `invalid-template`. compose-go always reads
the value itself and, in a match, the text after its first closing brace:

- `$$` is a literal `$`; `$` followed by a name (`_` or an ASCII letter, then those or
  digits) is a variable; `$` followed by anything else, such as `$1` or `$ `, stays as text.
- `${` must be followed by a name and then `}`, or by a name, one of `:-`, `-`, `:+`, `+`,
  `:?`, `?`, and text up to the last `}` on the line. `${B`, `${}` and `${A:x}` fail.
- The text after the operator is itself a template, but compose-go reads it only when the
  variable is unset or empty (`:-`, `-`, `:?`, `?`) or set (`:+`, `+`). An invalid
  substitution there fails in some environments and not in others: `A=1` then
  `B=${A:-${}}` reads `B` as `1`. envs refuses it as `unconfirmed`, and so it does
  operators nested more than 16 deep.

A required variable (`${B:?message}`) fails only when the environment lacks it; envs reads
it as text, and checks it with expansion.

## Refusals

envs refuses the file where compose-go fails (empty key, key with a space, bad key character,
unterminated quote, template syntax) and where envs cannot confirm the reading (`unconfirmed`:
a non-ASCII letter or number in a key, an invalid substitution after an operator, or
operators nested too deep). A file that is not UTF-8 is refused, though compose-go reads
some such files.

## Writing

A value with a `$` is only written in single quotes, where it stays literal. Single quotes
escape `'` as `\'` and cannot hold a value that ends with a backslash; double quotes escape
backslash, `"`, LF, CR and tab.
