# Profiles

A dialect says how one file reads. A profile says which files a tool reads, from which
directory, in which order, with which dialect and expansion stage, and who wins: a later file,
an earlier file, or the process environment. envs ships eleven profiles as data
(`envs_ingest::profile::BUILTIN`); the same shape will carry profiles a project supplies.

The library opens no file and reads no process variable of its own. The caller implements
`Tree` (what a path names, the names in a directory, the bytes of a file) and passes the
process environment as a `Lookup`. Facts that live in a tool's configuration, such as a
Compose service's `env_file` list or a systemd unit's `EnvironmentFile=` lines, are caller
inputs too: envs has no YAML, TOML or unit-file reader here.

## Using a profile

```rust
let profile = Profile::builtin("vite").unwrap();
let plan = profile.plan(&tree, &inputs, &env);   // which files, in what order; reads none
let merged = plan.merge(&tree, &inputs, &env);   // reads, parses, expands, ranks
for value in &merged.target("env").unwrap().values {
    // value.key, value.origin (file with path, dialect and lines; process; overlay; target)
}
```

- `Inputs::values` sets parameters such as `mode`, `command`, `env` or `cwd`; a parameter the
  caller does not set comes from the tool's own environment variable when it has one, else
  from its default.
- `Inputs::lists` and `Inputs::files` give lists: a path list such as dotenv's `path`, or typed
  file references (`FileRef`: path, `required`, Compose `format: raw`).
- `Inputs::overlays` gives values read from configuration: Compose `environment:`, systemd
  `Environment=`, Wrangler `vars`, Dev Container image and feature metadata. An entry with no
  value is a name without a value.
- `Inputs::process_names` lists the process variables the caller is willing to show, for the
  targets that copy process variables into their result.
- `detect(&tree)` names the profiles a project uses, each with the file names that say so.

Every result value carries its origin. Values live in zeroizing buffers; no finding, error or
Debug output holds a value. Findings carry the target, the path or parameter, a line and a
code; a refused target holds no values and names its reason.

## Data shape

A `Profile` has a name, a reference pin (tool, version, publication date), parameters, list
parameters, detection signals, refusals, and one or more targets. A target is one environment
the tool builds; Compose, Wrangler and Dev Containers build two that do not share a precedence
list.

- `Param`: a name, the tool's environment variables for it (with accepted values, case folding
  and aliases), and a fallback: unset, a value, an assumed value (reported), another parameter,
  or a map over another parameter (Vite's mode from the command).
- `ListParam`: a name, environment variables (optionally split), a fallback list, whether the
  fallback is assumed, and forbidden items.
- `Stage`: `Files` (named files, missing ones skipped, warned or fatal), `FirstExisting` (one
  of several), `Fallback` (only when no earlier stage found a file), `List` (caller paths, as
  plain paths or systemd items), `Scopes` (the envs-config layout), `Script` (direnv's rc
  file), `Config` (a Dev Container configuration and one of its scopes). Paths are templates
  over parameters, such as `.env.{mode}.local`; a template with an unset parameter is skipped.
- A target sets the merge rule (`First` or `Last`, possibly switched by a parameter), the rank
  of the process environment (`Above`, `AboveIfNonEmpty`, `Below`, `Ignored`), whether each
  file is its own expansion unit or the files merge into one unit first, the lookup an
  expansion reads (process, an earlier target, an overlay), the overlays ranked above or below
  the files, an exposure prefix list and tag, and filters (keep only listed keys, keys only,
  all or nothing).

The resolver turns this into a `Plan`: per target, the ordered files with dialect, expansion,
required flag and stage, the merge rule, the process rank and the expansion lookup. `merge`
applies the plan with the expansion stages of `docs/layouts/expansion.md`.

## The built-in profiles

Order is load order, lowest first, unless a profile says "first wins".

| Profile | Pin | Files | Dialect, expansion | Winner | Process environment |
| ------- | --- | ----- | ------------------ | ------ | ------------------- |
| `dotenv` | dotenv 18.0.10 | `.env`, or the `path` list in order | dotenv16, none (parameter `expand`) | first; last with `override` | above, even empty; below with `override` |
| `dotenv-flow` | 4.1.0 | `.env.defaults`, `.env`, `.env.local` (not in test), `.env.<node_env>`, `.env.<node_env>.local`; or the `files` list | dotenv16, none | last | above, even empty |
| `vite` | 8.4.1 | `.env`, `.env.local`, `.env.<mode>`, `.env.<mode>.local` in `envDir` | node-parseenv, dotenv-expand-13 over the merged object | last | above when not empty; every prefixed process variable overlays, even empty |
| `nextjs` | @next/env 16.5.0 | first wins: `.env.<mode>.local`, `.env.local` (not in test), `.env.<mode>`, `.env` | dotenv16, dotenv-expand-10 per file, cumulative | first | above, even empty |
| `compose` project | docker compose 5.8.1 | `--env-file` list (or `COMPOSE_ENV_FILES`), else `<workdir>/.env` then `<cwd>/.env` | compose, compose | last | above, even empty |
| `compose` service | same | `env_file` list in order; `environment:` above all | compose or compose-raw, compose or none | last | through interpolation only |
| `wrangler` worker-vars | wrangler 4.171.0 | `.dev.vars.<env>` else `.dev.vars`; else `--env-file`, else `.env`, `.env.local`, `.env.<env>`, `.env.<env>.local` | dotenv16; none for `.dev.vars`, dotenv-expand-13 for `.env*` | last; config `vars` below | ignored unless `CLOUDFLARE_INCLUDE_PROCESS_ENV`, then above when not empty |
| `wrangler` cli-process | same | `--env-file` or the four `.env*` files, from cwd | dotenv16, dotenv-expand-13 | last | above when not empty |
| `envs-scopes` | @modootoday/envs-config 0.13.3 | first wins: root `.env`, then `.env.d` layers by descending rank | envs0, none | first; last with `override` | above, even empty; below with `override` |
| `direnv` | 2.38.2 | the nearest `.envrc` (or `.env` with `load_dotenv`); inside it, statement order | envrc-literal; `dotenv` files direnv-dotenv, direnv | last | below |
| `systemd` | 262.2 | `EnvironmentFile=` items in order, globs sorted; `Environment=` below | systemd, none | last | below |
| `devcontainer` container and remote | @devcontainers/cli 0.91.0 | `.devcontainer/devcontainer.json`, else `.devcontainer.json`; image and feature metadata below; remote over container | devcontainer-json, devcontainer | last | source of `${localEnv:...}` only |
| `example` | dotenv-safe 9.1.0 | `.env.example` (parameter `file`) | dotenv16, none | keys only | not consulted |

### Rules worth knowing

- dotenv: `DOTENV_PATH`/`DOTENV_CONFIG_PATH` and `DOTENV_OVERRIDE`/`DOTENV_CONFIG_OVERRIDE`
  are read when the caller sets no parameter; `false`, `0`, `no`, `off` and the empty string
  are false. A missing path is reported and the other paths still load
  (lib/main.js and lib/config-options.js at v18.0.10).
- dotenv-flow: node_env is the parameter, else `NODE_ENV`, else `default_node_env`. No file at
  all fails the read (`no-files`). A pattern other than the default is refused as
  unconfirmed (lib/dotenv-flow.js at v4.1.0).
- vite: mode `local` is refused. `.env.local` is read in every mode, `test` included. Only
  regular files and FIFOs count. The prefix list (`envPrefix`, default `VITE_`, the empty
  prefix refused) tags keys `client`; it does not filter them. The default is reported as
  assumed, because the real list lives in `vite.config.*` (packages/vite/src/node/env.ts at
  v8.4.1).
- nextjs: the mode is `test` when `NODE_ENV` is `test`, else `development` for `next dev`
  (parameter `command = dev`), else `production`; `NODE_ENV=staging` does not pick
  `.env.staging`. Expansion runs per file and writes into the process environment, so a lower
  file sees a higher one and not the reverse (packages/next-env/index.ts at v16.5.0).
- compose: an explicit `--env-file` that is missing fails; the implicit `.env` does not.
  `COMPOSE_DISABLE_ENV_FILE` skips it. A service `env_file` with `required: false` is skipped
  when missing; `format: raw` reads the line as the docker CLI does, with no interpolation.
  Interpolation inside an `env_file` reads the process, then the project values, then
  `environment:`, then the keys read so far; a bare `KEY` line takes its value from the first
  two or is left out (compose-go v2.17.0 cli/options.go, types/project.go, dotenv/).
- wrangler: one `.dev.vars*` file, never merged; `--env-file` disables `.dev.vars*`;
  `CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV=false` disables the `.env*` group. `.dev.vars` is
  not expanded; `.env*` expands against an empty environment unless the process is included.
  File values rank above config `vars`; with `secrets.required` given (list
  `secrets_required`), only listed keys and config vars are kept
  (packages/dev-helpers/src/dev-vars.ts and dot-env.ts at wrangler@4.171.0). A default
  `.env*` file that does not read is skipped with a finding; a `.dev.vars` one fails. The
  caller sets `include_process` when the config defines `secrets`.
- envs-scopes: names after `.env.` are dot-separated segments: one of `development`,
  `production`, `staging`, one domain from `envs.domains.toml` at the
  root (the reference also reads one fixed project-specific location, which envs does not
  model), and a trailing `local`; rank is local 8 + domain 4 +
  environment 2. A name with any other segment is skipped and reported (`unknown-layer`);
  `example`, `README`, `README.md`, `.env.backups` and `bak*` names are ignored. The
  environment comes from `NODE_ENV` (`dev` means development); with none, only
  environment-less layers apply. The reference appends the root `.env` and then reverses the
  list, so under first-wins the **root `.env` ranks above every scope file**. envs follows the
  code exactly and reports nothing for it; whether it is intended is pending (P-SCOPE-1). A
  file with any parse finding refuses the whole read. The registry is read by its
  `[domains.<id>]` headers only; any other way of writing it is refused as unconfirmed.
- direnv: one rc file, the nearest from `cwd` up; ancestors join only through `source_up`,
  which is not read. `dotenv` reports a missing file, `dotenv_if_exists` does not. A dotenv
  file expands against its own keys so far, then the rc's earlier exports, then the process.
- systemd: an item must be absolute (a relative one fails, or is skipped with `-`); `-` makes
  a missing file a finding; an empty item resets the list; a glob reads its matches in byte
  order. Specifiers (`%`) are not resolved and are refused as unconfirmed.
- devcontainer: `${localEnv:NAME:default}` uses the default only when the variable is unset.
  `${containerEnv:NAME}` in `remoteEnv` is kept as written with a `container-variable`
  finding: its value exists only inside the running container. A second default location
  is reported as ignored.
- example: keys only; values are never kept. A bare `KEY` line is not a declaration under
  dotenv's grammar and is reported (`not-declaration`); a repeated key is reported
  (`duplicate-key`).

## Detection

`detect` reads the root listing, one level of `.devcontainer`, and the root `package.json`
(a quoted dependency name followed by a colon is evidence, not proof). Signals: dotenv and
dotenv-flow by package name (and `.env.defaults`), Vite and Next.js by config file or package,
Compose by its four file names, Wrangler by its config names and `.dev.vars*`, envs-scopes by
`.env.d`, the registry or an `envs.config.*` file, direnv by `.envrc`, systemd by `*.service`,
Dev Containers by their configuration paths, example by `.env.example`, `.env.sample`,
`.env.template` or `.env.dist`. A lone `.env` with no other signal falls back to `dotenv`.

## Pending probes

Each rule below comes from reading the reference source at its pin. Where the source leaves
the behavior open, envs refuses the case or reports `unconfirmed` instead of guessing. A
probe against the real tool will settle each.

| Probe | Question | What envs does now |
| ----- | -------- | ------------------ |
| P-FLOW-1 | dotenv-flow with a directory named like an env file | refuses the read (`unconfirmed`) |
| P-FLOW-2 | a non-default `pattern` | refuses the read (`unconfirmed`) |
| P-VITE-1 | empty process values and the prefix overlay | follows the source; tested in V4 |
| P-VITE-2 | `.env.local` in test mode | follows the source; tested in V2 |
| P-VITE-3 | the docs say reverse-order expansion works, the code says not | follows the code; tested in V5 |
| P-VITE-4 | the real `envPrefix` in `vite.config.*` | assumes `VITE_`, reported `assumed-default` |
| P-NEXT-1 | a process value holding `$` used as an expansion template | reports `unconfirmed` for the key |
| P-NEXT-2 | the cross-file reference direction | follows the source; tested in N5 and N6 |
| P-COMPOSE-1 | the second `.env` pass from the working directory | plans it after the project `.env`, reports `unconfirmed` |
| P-COMPOSE-2 | `environment:` naming a key with no value | drops the key, reports `unconfirmed` |
| P-COMPOSE-3 | `~` and globs in `env_file` paths | skips a `~` item with `unconfirmed`; a glob is a literal name |
| P-WR-1 | dev vars resolution end to end | follows the source; tested in W1 to W9 |
| P-WR-2 | the CLI's `.env` reaching the worker with the process included | not modelled across targets |
| P-WR-3 | which config file wins when several exist up the tree | caller passes `config_dir` |
| P-SCOPE-1 | the root `.env` ranking above every scope file | follows the code; tested in S3 |
| P-DIR-1 | `dotenv <directory>` | reports `unconfirmed`, reads nothing |
| P-DIR-2 | BOM and repeated quotes in a direnv dotenv file | dialect rules (direnv-dotenv) |
| P-SD-1 | drop-in accumulation against an empty reset | resets within the caller's list |
| P-SD-2 | `%` specifiers and `[` in paths | refuses the item (`unconfirmed`) |
| P-SD-3 | glob order | byte order, reports `unconfirmed` |
| P-DC-1 | `dockerComposeFile` and `runArgs --env-file` | not modelled; use the compose profile |
| P-DC-2 | a literal `${` in a value | dialect and stage rules |

## Precedence cases

`tests/layouts/profiles/<profile>/<case>.json` holds 82 cases, at least five per profile. A case
is a tree in memory (`files`, `dirs`), a process environment (`env`), caller inputs (`values`,
`lists`, `file_refs`, `overlays`, `process_names`), and what the tool ends up with: per target,
each key's value and origin (`expect`), refused targets, exposed keys, findings that must or
must not appear, the planned file order, and the detected profiles. `runs` repeats a case
with fields replaced. Every case is marked `"derived": "source-reading"`: its expectation
comes from the reference source at the pin, not from a run of the tool. The test
`crates/envs-ingest/tests/profiles.rs` runs them all.
