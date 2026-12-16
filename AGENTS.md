# envs contributor rules

Constraints for changes to this repository; each says what breaks without it. How to contribute is
in CONTRIBUTING.md, how to report a vulnerability in SECURITY.md.

- Secret values never leave the client in plain text. The server stores and relays ciphertext only;
  a change that lets it read, log or derive a value is declined.
- Never print, log or put a secret value in an error, a test snapshot, a fixture or a commit. Tests
  use obviously fake values; output names a key and its digest, never its value.
- Cryptography comes from reviewed crates only (no hand-written primitives). A format change keeps
  test vectors for every version it still reads.
- The engine stays generic. A target such as a CI system, an edge platform or a container runtime
  is a connector selected by configuration, not a code path in the engine.
- Reading an env layout keeps its own precedence rules and records where each value came from, so
  it can be written back unchanged.
- Every commit carries a DCO sign-off. `main` changes only through a squash-merged pull request
  that passes CI.
- Releases: nothing is released from this repository yet; 1.0 will ship signed binaries through
  npm, GitHub Releases and Homebrew, never crates.io. Record user-visible changes in CHANGELOG.md.
