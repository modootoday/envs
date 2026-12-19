# tools/layouts

Tooling for the layout corpus in `tests/layouts` and for holding `envs-ingest` against the
readers it follows.

- `generate.mjs`, `cases.mjs`, `node-scan.mjs`, `random.mjs` write the Node.js-read dialects
  (`dotenv16`, `node-parseenv`, `envs0`); usage is at the top of `generate.mjs`.
- `differential/` runs the differential checks below, locally or in the
  `layouts-differential` workflow.

## What is checked

| Command | Holds |
| --- | --- |
| `corpus` | every case in `tests/layouts` marked `verified`, every edit marked `derived: reference-harness`, and every verified expansion case, against the reference at its pin. `cargo test` holds envs to the same files, so a pass closes envs == corpus == reference. |
| `node-corpus` | `generate.mjs` in the pinned Node.js image rewrites `dotenv16`, `node-parseenv` and `envs0` byte for byte. |
| `fuzz` | seeded random inputs read by envs and by the reference. Targets: `dialect-compose`, `dialect-compose-raw`, `dialect-direnv-dotenv`, `dialect-systemd` (read, then one edit read back), `compose-template`, `envrc`, `devcontainer`, `expansion-dotenv-expand-10`, `expansion-dotenv-expand-13` (12.0.2 run beside it), `expansion-compose`, `expansion-direnv`, `expansion-devcontainer`. Groups: `dialects`, `expansion`, `envrc`, `devcontainer`. |

Upper-case categories in a fuzz report fail the run (a value envs reads differently, an input
envs takes that the reference refuses, an edit that changes another key). Lower-case ones are
tallied only: a refusal with the `unconfirmed` code, or a conservative expansion refusal, is
allowed by design.

## References and pins

Every pin is in `pins.json`: container images by digest, single source files by SHA-256 and
npm tarballs by their registry `integrity`. Setup refuses anything that does not match.

| Reference | How it runs | License |
| --- | --- | --- |
| compose-go v2.18.0, docker/cli v29.10.2 `pkg/kvfile`, direnv v2.38.2 `pkg/dotenv` | `go/`, built in `golang:1.26.12`; modules checked against `go/go.sum` | Apache-2.0, MIT |
| systemd v262.2 `parse_env_file_internal` | `systemd/`, see below | LGPL-2.1-or-later |
| direnv v2.38.2 `stdlib.sh` under bash 5.1.16, 5.2.37, 5.3.20 | `envrc/`, in the `bash` images | MIT |
| jsonc-parser 3.3.1, dotenv-expand 10.0.0, 12.0.2, 13.0.0, Dev Containers CLI v0.93.0 `variableSubstitution.ts` | `node/reference.mjs` in `node:22.23.4` | MIT, BSD-2-Clause |
| dotenv 16.3.1, `@modootoday/envs` 0.6.0 | `generate.mjs` | BSD-2-Clause, Apache-2.0 |

No reference code is committed here. Setup downloads it into the work directory
(`target/layouts-differential` by default).

**systemd and the LGPL.** systemd's env-file parser is LGPL-2.1-or-later. Committing it, or a
port of it, would put LGPL code in this Apache-2.0 tree. Setup instead downloads
`src/basic/env-file.c` at the v262.2 tag (SHA-256 pinned), cuts out
`parse_env_file_internal` unchanged, and compiles it with `systemd/prelude.h` and
`systemd/driver.c`. Those two files are ours, under Apache-2.0: the prelude supplies the
macros and helpers the function calls, and the driver applies what `execute.c` does after
loading (`load_env_file_push`: UTF-8 check; `strv_env_clean`: valid names only). The binary
is built in the work directory, only for the test, and is never distributed. We did not use
an installed systemd for two reasons. Runners ship an older systemd (255 on Ubuntu 24.04).
And no systemd command prints an `EnvironmentFile=` reading without expanding it.

The Go harness, the envrc runner, `fake-direnv.c` (stands in for the `direnv` binary that
`dotenv` calls) and the Node.js harness are ours, under Apache-2.0. The two `node/dc-stubs`
files replace the CLI's `./errors` and `vscode-uri` imports, which the substitution code
does not reach with the inputs used here.

## Running it

Requires Linux, Docker, a C compiler with static glibc (`libc6-dev`), Python 3.9 or later
(standard library only) and the Rust toolchain in `rust-toolchain.toml`.

```sh
cargo build --release --locked -p envs-ingest --example layouts-probe
python3 -I tools/layouts/differential/layouts.py setup            # or: setup go systemd
python3 -I tools/layouts/differential/layouts.py corpus           # or: corpus envrc
python3 -I tools/layouts/differential/layouts.py node-corpus
python3 -I tools/layouts/differential/layouts.py fuzz dialects --count 5000 --seed 7
python3 -I tools/layouts/differential/layouts.py fuzz expansion-compose --count 200 --seed 3
```

Setup and `node-corpus` download from the URLs in `pins.json`, the Go module proxy and
Docker Hub. The checks then run in containers with `--network none`. Environment:
`LAYOUTS_WORK` (work directory), `LAYOUTS_PROBE` (probe binary), `LAYOUTS_NODE` (a local
Node.js 22 to use instead of the image), `LAYOUTS_COUNT`, `LAYOUTS_SEED`.

A failing fuzz case prints its input. The same `--seed` and `--count` replay the run exactly.
A case worth keeping goes into `tests/layouts` with the reference reading it was checked
against.

## In CI

`.github/workflows/layouts-differential.yml` runs on pull requests that touch
`crates/envs-ingest`, `tests/layouts` or `tools/layouts`, on `ubuntu-24.04`. One job runs
`corpus` and `node-corpus`, and four parallel jobs run the fuzz groups. Each pull request
gets a fixed seed (`number * 1000 + 7`), so a rerun replays the same inputs. To widen a run,
start the workflow by hand (`workflow_dispatch`) with a different `count` and `seed`.

## Updating a pin

Change the version in `pins.json` (or `go/go.mod` and `go/go.sum`, taken from
`sum.golang.org`) together with its digest. Then run `corpus` and the fuzz targets that read
it. Update the `verified` strings of the cases they confirm, and the reference named in
`docs/layouts`.
