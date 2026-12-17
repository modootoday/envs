# Layout dialect `compose-raw`

Reference: `parseKeyValueFile` in docker/cli v29.10.2 (`pkg/kvfile/kvfile.go`), the reader of
`docker run --env-file`, which Docker Compose v5.8.1 registers as the `raw` format of
`env_file` (`cmd/compose/compose.go`). The conformance cases are in
`tests/layouts/compose-raw/`.

## Lines

- The file is split on LF. One CR right before the LF, or at the end of the file, is dropped;
  any other CR is part of the line.
- A UTF-8 byte order mark is removed from line 1 only.
- Leading Unicode whitespace is removed. An empty line, or one that then starts with `#`, is
  skipped.
- The key is everything before the first `=`. An empty key fails the file, and so does a key
  holding a space or a tab, which is why `export A=1` fails.
- A line with no `=` names a key taken from the environment, and is omitted when unset. envs
  records `inherited-key` and keeps the line. Without `=`, the whole line is the key, so
  trailing spaces make it fail.
- The value is everything after the first `=`, verbatim: quotes, `#`, backslashes, `$` and
  trailing whitespace are all part of it. No interpolation happens.
- A line of 64 KiB or more fails the read (the scanner's token limit); envs reports
  `line-too-long`.

A later assignment of the same key wins.

## Refusals

envs refuses exactly where the reference fails: empty key, whitespace in the key, an
over-long line, and bytes that are not UTF-8.

## Writing

Values are written bare and verbatim. A value with a line break cannot be written.
