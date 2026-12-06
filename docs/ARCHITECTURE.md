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
│   └── src/
│       ├── main.rs       subcommands, input validation, openfortivpn/openconnect/wg-quick
│       └── ipsec.rs      Fortinet IPsec: starts strongSwan's charon, talks to it over vici
├── ui/                   window UI (plain HTML/CSS/JS, no build step)
└── tools/icons.swift     draws the app and menu bar icons from SF Symbols
```

## Components

### The app (`multigate-vpn`)
- Runs as a menu bar app with no Dock icon. Closing the window hides it, and only **Quit** exits. Quitting first disconnects every tunnel.
- Profiles are kept in `~/Library/Application Support/com.hzkucuk.multigatevpn/profiles.json`. Passwords, IPsec pre-shared keys and WireGuard configs are **not** stored there; they live in the macOS Keychain under the service `MultiGate VPN`.
- For each connection the app runs `sudo -n multigate-helper connect …`, writes the password to the helper's stdin, and reads the merged output line by line:

  | Log line | Meaning |
  |---|---|
  | `Tunnel is up and running.` | connected |
  | `MULTIGATE-IFACE: pppN` | the interface that belongs to this profile, as the helper worked it out |
  | `Interface pppN is UP.` | openfortivpn's own guess, used only if the helper sent no `MULTIGATE-IFACE` line |
  | `Got addresses: [a.b.c.d] …` | tunnel IP |
  | `--trusted-cert <sha256>` | unknown certificate; ask the user |
  | `ERROR: …` / `MULTIGATE-ERROR: …` | the first meaningful error is shown |

- After a tunnel comes up, and whenever one goes down, `routes.rs` parses `netstat -rn -f inet`. It groups the routes by `pppN` and `utunN` interface and checks them against each other and against directly connected LAN routes. It reports overlapping subnets and full tunnels (`0/0`, `0/1`).
- **Tunnels never outlive the app.** For each tunnel the app keeps the helper's stdin pipe open. Closing it, whether by **Disconnect** or because the app process ended for any reason, makes the helper bring the tunnel down. macOS closes the pipe even on a crash or a force quit. Engines never write to the app's pipe directly. The helper relays their output and ignores write errors, so a closed pipe cannot kill the helper or an engine (SIGPIPE) in the middle of tearing a tunnel down.
- At startup, `multigate-helper status` lists tunnels that are still running anyway (for example, ones started by an older version), and the app shows them as connected so you can close them.

### The helper (`multigate-helper`)
A small Rust binary installed at `/usr/local/libexec/multigate-helper`, owned by root. A single sudoers rule lets the logged-in user run it without a password. Its subcommands are `version`, `status`, `connect` (Fortinet SSL), `oc-connect` (OpenConnect), `wg-up` (WireGuard), `ipsec-up` (Fortinet IPsec) and `disconnect`. See [SECURITY.md](SECURITY.md) for how it validates its input.

### The tunnel engine (`openfortivpn`)
[openfortivpn](https://github.com/adrienverge/openfortivpn) implements the Fortinet SSL VPN protocol: PPP over TLS, then `pppd` brings up a `pppN` interface. Each profile gets its own openfortivpn process, so tunnels are fully independent. They are always started with `set-dns = 0` and `pppd-use-peerdns = 0`, so that two tunnels never fight over the system resolver.

Two FortiGates often hand out the same tunnel IP (the first address of the default pool). openfortivpn finds its own `ppp` interface by that IP, so the second tunnel believes it is on the first tunnel's interface: it logs `Interface ppp0 is UP.` and adds its split routes there. The helper therefore works the interface out itself. It notes the `ppp` interfaces that exist before it starts openfortivpn, and once `Tunnel is up and running.` appears, the one new `ppp` interface with an address is this tunnel's. It reports it to the app as `MULTIGATE-IFACE: pppN`, which the app trusts over openfortivpn's line, and moves every route added since the start that sits on another interface with the same IP to `pppN`. The `route` tool cannot do that move (it does not turn an `-ifp` name into an interface index, so the kernel picks the first interface with the address again), so the helper sends `RTM_CHANGE` on the routing socket itself, with the interface index and address, and checks each route afterwards with `route get`. A lock shared by all Fortinet tunnels, held from the snapshot until the tunnel is up or its engine has exited, keeps two tunnels that start close together from mixing up their snapshots.

### The IPsec engine (strongSwan `charon`)
New in 0.3. IKEv1 with XAuth (aggressive mode, PSK) has been tested against real FortiGates, with split tunnelling and with two IPsec tunnels to different gateways up at the same time through the shared charon; IKEv2 with the pre-shared key alone has been tested against a FortiGate on FortiOS 7.4, with split tunnelling; IKEv2 with a gateway certificate and EAP (new in 0.4) has been tested against two FortiGates on FortiOS 7.4 up at the same time, with split tunnelling; **IKEv2 with PSK + EAP is not yet tested**. The code follows strongSwan's documented vici protocol, and the message encoding is checked in unit tests against the bytes `swanctl` sends.

- **One shared daemon.** Only one process can listen on UDP 500 and 4500, so all IPsec profiles share one `charon`. The first `ipsec-up` starts it. When a tunnel goes down and no connection is left loaded, the helper stops it. A global lock keeps start, load and stop from racing. charon's files (lock, configuration, PID, socket) live in their own root-only directory, `/var/run/multigate-vpn/ipsec/`, so they cannot collide with per-profile files.
- **Its own configuration.** charon is started with an empty environment and `STRONGSWAN_CONF=/var/run/multigate-vpn/ipsec/strongswan.conf`, a fixed file the helper writes (`0600`, root-only directory). Homebrew's `strongswan.conf` and `swanctl.conf`, which your user can edit, are not read. Plugins are listed explicitly (`load_modular = no`) and limited to what PSK with XAuth or EAP-MSCHAPv2 needs, plus `x509 pubkey pkcs1 pem constraints` for checking the gateway's certificate (`pem` decodes the certificate data the helper passes over vici; it reads no files on its own). `updown` (runs a shell script), `osx-attr` (changes the DNS of the whole system), `revocation` and `curl` (network fetches), `pkcs8` (reads private keys) and EAP methods that send the password in clear text are deliberately left out.
- **Everything goes through vici.** The control socket is `/var/run/multigate-vpn/ipsec/charon.vici`, inside the root-only directory. The helper speaks the vici protocol itself (`helper/src/ipsec.rs`) and loads the connection, the pre-shared key and the XAuth/EAP password as structured messages, from memory. No connection file or secrets file is written. Because one charon holds the secrets of every IPsec profile, each secret's only owner is its gateway's identity: the gateway's IP address in the PSK modes (the gateway's identity is pinned to that address), or `CN=<server name>` in certificate mode (which no username or local ID can equal, since they may not contain `=`). A second connection to a gateway address that already has one loaded is refused, and so is a connection whose username or local ID equals a loaded connection's gateway identity, or the other way round. A secret can therefore only be offered to the gateway it belongs to.
- **Connection.** IKEv1 by default, aggressive mode (main mode optional), authenticated with the pre-shared key and then XAuth. IKEv2 uses EAP-MSCHAPv2 instead of XAuth, or, in a "PSK only" profile, the pre-shared key alone. In a "certificate + EAP" profile (`--auth cert`, new in 0.4) there is no pre-shared key: the gateway authenticates with a certificate (`auth = pubkey`) that must chain to one of the two Let's Encrypt roots built into the helper (ISRG Root X1 and X2), and the user then signs in with EAP-MSCHAPv2. The expected gateway identity is the certificate's subject DN, `CN=<server name>` (lowercased): FortiGate sends that DN as its IKE identity when its `localid` is empty, and vici offers no looser matching against the subjectAltName, so a gateway that sends a domain name as its identity is refused. The profile's server must be a domain name, not an IP address. Revocation is not checked. The profile's DH group is used for phase 1 and, when PFS is on, for phase 2. IKEv1 proposals are AES-128/256 with SHA-1/SHA-256. IKEv2 offers AES-GCM first for IKE and AES-128/256 with SHA-256 or SHA-1 for ESP (GCM for ESP is not offered until it is confirmed to work with the macOS kernel). With IKEv2 the client always rekeys first (IKE after about 18 hours, ESP after about 8, each with up to an hour of jitter), before FortiGate's default lifetimes run out, and never reauthenticates; ESP is always UDP-encapsulated. charon asks for a virtual IP through mode-config and has Cisco Unity enabled, so the split-tunnel networks the gateway sends decide what goes through the tunnel. That works for IKEv1. With IKEv2, FortiGate sends its split networks as `INTERNAL_IP4_SUBNET` attributes, which charon does not act on, so the client asks for `0.0.0.0/0` and only gets a split tunnel if the gateway narrows the traffic selectors (its phase 2 local selector set to the split networks). A profile can instead list its networks (`--net`), which then become the traffic selectors the client asks for. DNS servers sent by the gateway are ignored.
- **Lifetime.** `ipsec-up` loads the connection, starts it with `initiate` and passes charon's control log to the app line by line. When the SA is up it prints `MULTIGATE-IPSEC-UP: <virtual IP> <utunN>`. Then it stays up as a watchdog: it checks the SA every 3 seconds and watches its stdin. When stdin closes, the helper receives SIGTERM, SIGHUP or SIGINT, or the gateway drops the SA, it terminates the SA and unloads the connection and both secrets. A connection whose watchdog is gone (it no longer holds its profile lock) is unloaded the next time any IPsec tunnel starts or stops.
- **Logs.** charon writes to syslog with the identifier `multigate-charon`.

## Engines

Each profile has a `kind`. The connection manager builds the helper call and parses the output differently for each one:

| `kind` | Helper command | Lifetime | Up when | Interface |
|---|---|---|---|---|
| `fortinet` | `connect` → openfortivpn | process stays up | `Tunnel is up and running.` | `pppN` (from `MULTIGATE-IFACE: pppN`) |
| `openconnect` | `oc-connect` → openconnect | process stays up | `Configured as <ip>…` | `utunN` (from the log, or found by IP) |
| `wireguard` | `wg-up` → wg-quick | the helper stays up as a watchdog; wireguard-go carries the tunnel | `MULTIGATE-WG-UP: utunN` | `utunN` |
| `ipsec` | `ipsec-up` → charon (vici) | the helper stays up as a watchdog; the shared charon carries the tunnel | `MULTIGATE-IPSEC-UP: <ip> <iface>` | `utunN` (found by the virtual IP) |

In every case the helper process lives exactly as long as the tunnel does, so the app simply waits for it to exit. Only tunnels left over from an earlier session are polled, through `multigate-helper status` every 15 seconds.

Secrets per kind: Fortinet and OpenConnect keep a password in the Keychain. WireGuard keeps the whole config, private key included. IPsec keeps the pre-shared key and the password together in one Keychain item, so macOS asks for access only once (in "certificate + EAP" profiles the item holds only the password).

## Adding another engine

1. Add a variant to `Kind` in `profiles.rs`, with validation in `validate`.
2. Add a validated subcommand to the helper (`helper/src/main.rs`, or its own module like `ipsec.rs`). Use allow-lists only, and add tests.
3. Build the arguments and stdin in `Manager::connect`, and parse the output in `handle_line`.
4. Add form fields in `ui/index.html` using `data-kinds="<kind>"`.

Route analysis and the UI work on interfaces and subnets, not on protocol details, so they need no changes.
