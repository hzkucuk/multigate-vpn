# Contributing

Thanks for helping. Bug reports, protocol backends and platform ports are all welcome.

## Setup

```bash
brew install openfortivpn openconnect wireguard-tools   # engines you need
cargo install tauri-cli --version "^2"
cargo build --release -p multigate-helper
cd src-tauri && cargo tauri dev
```

The UI is plain HTML, CSS and JS in `ui/`, with no bundler. Reload the window to see changes.

## Before opening a pull request

- `cargo fmt --all` and `cargo clippy --workspace`
- `cargo test --workspace`
- Changes to `helper/` are security-sensitive. Keep the helper small, validate every new argument, and explain the change in the PR description.
- Never commit real gateway addresses, usernames or certificate digests, including in tests or screenshots.

## Bug reports

Please include your macOS version, the openfortivpn version (`openfortivpn --version`) and the profile's log from the window, with addresses and usernames removed.
