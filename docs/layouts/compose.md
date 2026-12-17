# Layout dialect `compose`

Reference: the dotenv parser of compose-go v2.18.0 (`dotenv/parser.go`, `dotenv/godotenv.go`),
which Docker Compose uses for `.env` files and for `env_file` entries in the default format.
The conformance cases are in `tests/layouts/compose/`.

envs reads a file the way that parser does, up to the point where compose-go hands a value to
interpolation. A value envs reports is that text: `$VAR`, `${VAR:-default}` and `$$` are kept
as written. Interpolation is a separate, later stage.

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
  character fails the file. A non-ASCII character is refused by envs (`unconfirmed`): the
  reference accepts Unicode letters and numbers, and envs does not carry those tables.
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

## Refusals

envs refuses the file where compose-go fails (empty key, key with a space, bad key character,
unterminated quote) and where envs cannot confirm the reading (`unconfirmed`: a non-ASCII key
character). A file that is not UTF-8 is refused, though compose-go reads some such files.

## Writing

A value with a `$` is only written in single quotes, where it stays literal. Single quotes
escape `'` as `\'` and cannot hold a value that ends with a backslash; double quotes escape
backslash, `"`, LF, CR and tab.
