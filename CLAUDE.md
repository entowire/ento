# ento

A WireGuard network that governs itself: one binary, `ento`, in Rust, its Android app (`android/`), and the protocol they implement.

- **The protocol is frozen.** `protocol/protocol.md` is the specification and does not change. What an
  implementation decides for itself (names, key storage, packaging, command line) stays out of it.
  After any change to `protocol/render.py`: `python3 protocol/render.py > protocol/protocol.html`.
- **No legacy.** ento 0.8 and earlier were another protocol, in Go; they are in the git history. Nothing
  of their state, formats or messages is read or migrated.
- Simple over complex, security first. No member device opens a public TCP port. Help and error
  messages are informative and general.
- Tests: `cargo test`, then the lab tests in `check/` for whatever a change touches. Only throwaway
  namespaces and containers, never a real network. The app is tried in the emulator (`android/build.sh OUT --debug`).
- Every change updates the README in the same commit. `NOTICES` comes from `packaging/notices.py`, to
  run after a dependency changes; dependencies must be compatible with GPLv3.
- A release: raise the middle version number in `Cargo.toml`, commit, `packaging/release.sh`, then
  `packaging/publish.sh VERSION`. It is signed with a release key (`src/release.rs`), which takes a
  person's touch; the app is signed by `android/build.sh` with the key named in `android/signing.sha256`,
  which comes from the environment and must stay the same forever. A release may replace the other
  release key pair, never its own. No release file is ever replaced under the same version.
- Everything in English. No AI attribution in commits or files.
- Nothing personal in the repository: no one's machines, networks, addresses, paths or accounts.
  Examples use documentation addresses and invented names. No secrets, encrypted or not.
- The code is GPL-3.0-or-later, the protocol CC BY 4.0, its vectors and model CC0.
