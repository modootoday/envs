# envs

envs turns the env files a project already has into one end-to-end encrypted catalog, and
delivers secrets from it to wherever they are needed: local processes, CI, edge workers and
containers. The server that stores a shared catalog only ever holds ciphertext.

> **Status: 1.0 is being rewritten here.** This repository holds the new Rust engine. It has no
> release yet. The 0.x line on npm (`@modootoday/envs` 0.1.0 to 0.6.0) is frozen and stays
> available under its original license.

## What 1.0 is for

- **Every standard env layout in.** `.env` and its mode and local variants, `.env.d/` directories,
  compose `env_file` lists, `.dev.vars`, direnv `.envrc` exports, devcontainer env and systemd
  `EnvironmentFile`. envs reads them with their own precedence rules, keeps where each value came
  from, and can write each layout back unchanged.
- **One catalog, sealed on your machine.** Values are encrypted before they leave the client.
  People, CI jobs and workers each hold their own key, and each sees only the sets granted to it.
- **Delivery by configuration.** Targets such as GitHub Actions secrets, Cloudflare Workers and
  Containers are connectors written in Lua and selected in a project file; adding one needs no new
  engine release.
- **Self-hostable.** The sync server and its protocol will live in this repository too.

## Install

Not yet. 1.0 will ship as signed binaries through npm (`@modootoday/envs`), GitHub Releases and
Homebrew, with no runtime to install.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). The name "envs" is covered by
[TRADEMARKS.md](TRADEMARKS.md).
