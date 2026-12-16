# Contributing to envs

Thank you for helping. A few rules keep the project open and its history clean.

## Developer Certificate of Origin

Every commit is signed off under the [Developer Certificate of Origin 1.1](https://developercertificate.org/):
add `Signed-off-by: Your Name <you@example.com>` with `git commit -s`. By signing off you state
that you have the right to submit the change under the Apache License 2.0. There is no separate
contributor agreement.

## Before a pull request

- Open an issue first for anything larger than a fix, so the design can be agreed.
- Keep a pull request to one change. It is merged by squash.
- Never put a real secret, token or private key in code, tests, fixtures or issues. Use obviously
  fake values.
- Cryptography uses reviewed libraries only. Pull requests that implement primitives by hand are
  declined.

## Reporting a vulnerability

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
