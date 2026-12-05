# Architecture

MultiGate VPN is a Cargo workspace with two Rust binaries and a static web UI.

```
multigate-vpn/
├── src-tauri/            the app (Tauri 2): menu bar, window, connection manager
│   └── src/
│       ├── main.rs       tray menu, window, Tauri commands, helper installer
│       ├── vpn.rs        one supervised tunnel process per profile, log parsing, state
│       ├── routes.rs     reads the routing table, finds overlapping networks
│       └── profiles.rs   profile store (JSON), Keychain, FortiClient import
├── helper/               multigate-helper: the only code that runs as root
├── ui/                   window UI (plain HTML/CSS/JS, no build step)
└── tools/icons.swift     draws the app and menu bar icons from SF Symbols
```

## Components

### The app (`multigate-vpn`)
- Runs as a menu bar app with no Dock icon. Closing the window hides it, and only **Quit** exits. Quitting first disconnects every tunnel.
- Profiles are kept in `~/Library/Application Support/com.hzkucuk.multigatevpn/profiles.json`. Passwords are **not** stored there; they live in the macOS Keychain under the service `MultiGate VPN`.
- For each connection the app runs `sudo -n multigate-helper connect …`, writes the password to the helper's stdin, and reads the merged output line by line:

  | Log line | Meaning |
  |---|---|
  | `Tunnel is up and running.` | connected |
  | `Interface pppN is UP.` | the interface that belongs to this profile |
  | `Got addresses: [a.b.c.d] …` | tunnel IP |
  | `--trusted-cert <sha256>` | unknown certificate; ask the user |
  | `ERROR: …` / `MULTIGATE-ERROR: …` | the first meaningful error is shown |

- After a tunnel comes up, and whenever one goes down, `routes.rs` parses `netstat -rn -f inet`. It groups the routes by `ppp` interface and checks them against each other and against directly connected LAN routes. It reports overlapping subnets and full tunnels (`0/0`, `0/1`).
- **Tunnels never outlive the app.** For each tunnel the app keeps the helper's stdin pipe open. Closing it, whether by **Disconnect** or because the app process ended for any reason, makes the helper bring the tunnel down. macOS closes the pipe even on a crash or a force quit. Engines never write to the app's pipe directly. The helper relays their output and ignores write errors, so a closed pipe cannot kill the helper or an engine (SIGPIPE) in the middle of tearing a tunnel down.
- At startup, `multigate-helper status` lists tunnels that are still running anyway (for example, ones started by an older version), and the app shows them as connected so you can close them.

### The helper (`multigate-helper`)
A small Rust binary installed at `/usr/local/libexec/multigate-helper`, owned by root. A single sudoers rule lets the logged-in user run it without a password. It has four subcommands: `version`, `status`, `connect`, `disconnect`. See [SECURITY.md](SECURITY.md) for how it validates its input.

### The tunnel engine (`openfortivpn`)
[openfortivpn](https://github.com/adrienverge/openfortivpn) implements the Fortinet SSL VPN protocol: PPP over TLS, then `pppd` brings up a `pppN` interface. Each profile gets its own openfortivpn process, so tunnels are fully independent. They are always started with `set-dns = 0` and `pppd-use-peerdns = 0`, so that two tunnels never fight over the system resolver.

## Engines

Each profile has a `kind`. The connection manager builds the helper call and parses the output differently for each one:

| `kind` | Helper command | Lifetime | Up when | Interface |
|---|---|---|---|---|
| `fortinet` | `connect` → openfortivpn | process stays up | `Tunnel is up and running.` | `pppN` (from `Interface pppN is UP.`) |
| `openconnect` | `oc-connect` → openconnect | process stays up | `Configured as <ip>…` | `utunN` (from the log, or found by IP) |
| `wireguard` | `wg-up` → wg-quick | the helper stays up as a watchdog; wireguard-go carries the tunnel | `MULTIGATE-WG-UP: utunN` | `utunN` |

In every case the helper process lives exactly as long as the tunnel does, so the app simply waits for it to exit. Only tunnels left over from an earlier session are polled, through `multigate-helper status` every 15 seconds.

Secrets per kind: Fortinet and OpenConnect keep a password in the Keychain. WireGuard keeps the whole config, private key included.

## Adding another engine

1. Add a variant to `Kind` in `profiles.rs`, with validation in `validate`.
2. Add a validated subcommand to `helper/src/main.rs`. Use allow-lists only, and add tests.
3. Build the arguments and stdin in `Manager::connect`, and parse the output in `handle_line`.
4. Add form fields in `ui/index.html` using `data-kinds="<kind>"`.

Route analysis and the UI work on interfaces and subnets, not on protocol details, so they need no changes.
