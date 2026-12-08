# Architecture

MultiGate VPN is a Cargo workspace with two Rust binaries and a static web UI.

```
multigate-vpn/
├── src-tauri/            the app (Tauri 2): menu bar, window, connection manager
│   └── src/
│       ├── main.rs       tray menu, window, Tauri commands, helper installer
│       ├── vpn.rs        one supervised tunnel process per profile, log parsing, state
│       ├── routes.rs     reads the routing table, finds overlapping networks
│       ├── profiles.rs   profile store (JSON), Keychain, FortiClient import
│       └── ras.rs        Windows only (in development): tunnels through Windows' IKEv2 client
├── helper/               multigate-helper: the only code that runs as root
│   └── src/
│       ├── main.rs       subcommands, input validation, openfortivpn/openconnect/wg-quick/openvpn
│       ├── ipsec.rs      Fortinet IPsec: starts strongSwan's charon, talks to it over vici
│       └── ovpn.rs       OpenVPN config allow-list (also compiled into the app)
├── ui/                   window UI (plain HTML/CSS/JS, no build step)
└── tools/icons.swift     draws the app and menu bar icons from SF Symbols
```

## Components

### The app (`multigate-vpn`)
- Runs as a menu bar app with no Dock icon. Closing the window hides it, and only **Quit** exits. Quitting first disconnects every tunnel.
- Profiles are kept in `~/Library/Application Support/com.hzkucuk.multigatevpn/profiles.json`. Passwords, IPsec pre-shared keys, WireGuard configs and OpenVPN configs are **not** stored there; they live in the macOS Keychain under the service `MultiGate VPN`.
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
A small Rust binary installed at `/usr/local/libexec/multigate-helper`, owned by root. A single sudoers rule lets the logged-in user run it without a password. Its subcommands are `version`, `status`, `connect` (Fortinet SSL), `oc-connect` (OpenConnect), `wg-up` (WireGuard), `ovpn-up` (OpenVPN), `ipsec-up` (Fortinet IPsec) and `disconnect`. See [SECURITY.md](SECURITY.md) for how it validates its input.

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

### The OpenVPN engine (`openvpn`)
New in 0.6.0, macOS only, and **not yet tested against a real OpenVPN server**. The log formats the app parses were taken from the format strings in the OpenVPN 2.7.10 binary and are covered by unit tests, not by a live connection.

- **Engine.** Homebrew's OpenVPN 2.7 (`brew install openvpn`). The helper looks for `openvpn` in `/opt/homebrew/sbin`, `/usr/local/sbin`, `/opt/homebrew/opt/openvpn/sbin` and `/usr/local/opt/openvpn/sbin`. Each profile gets its own `openvpn` process and its own `utunN` interface.
- **One filter, two places.** `helper/src/ovpn.rs` is an allow-list filter for client configs. The helper runs it on every config before OpenVPN sees it, and the app compiles the same file (`#[path]`) to check a config when the profile is saved, so the user sees the same error early. The filter rebuilds the config line by line: only known client options with values in a narrow format, inline certificate and key blocks reduced to their PEM sections, no comments. It also reports whether the config contains `auth-user-pass` and which `remote` comes first; the app shows that `remote` as the profile's server.
- **Starting.** The app sends `ovpn-up <id> [--user U]` with a password line, the config's length and then the config on stdin. The helper writes the filtered config and, if needed, a `username\npassword` file to `/var/run/multigate-vpn/` (root-only directory, files `0600`), checks that `openvpn --version` is 2.7 or later, and starts `openvpn --pull-filter ignore verb --pull-filter ignore mute --config <file>` followed by options that override anything in the config: `--client --dev tun --script-security 1 --dns-updown disable --auth-retry none --verb 3 --suppress-timestamps`, plus `--auth-user-pass <file>` when the config asked for credentials. Both files are deleted 3 seconds later, or when OpenVPN exits.
- **Why `--script-security 1`.** On macOS OpenVPN configures the `utun` interface and its routes by running `ifconfig` and `route`. Level 1 allows those built-in commands and nothing else; user scripts would need level 2.
- **DNS.** `--dns-updown disable` turns off OpenVPN 2.7's DNS script. When that script cannot set up split DNS, it overwrites the resolvers of the primary network service, which would break other tunnels. DNS settings pushed by the server are therefore not applied, as with the other engines.
- **Up and interface.** The tunnel counts as up on `Initialization Sequence Completed` (also `… With Errors`). The interface comes from `Opened utun device utunN`, and the tunnel IP from the `/sbin/ifconfig utunN <ip> …` line OpenVPN logs. These lines are matched only at the start of a line, so text the server pushes (which appears in the middle of `PUSH: Received control message: …`) cannot fake a state change. `AUTH_FAILED` is shown as a rejected username or password.

## Engines

Each profile has a `kind`. The connection manager builds the helper call and parses the output differently for each one:

| `kind` | Helper command | Lifetime | Up when | Interface |
|---|---|---|---|---|
| `fortinet` | `connect` → openfortivpn | process stays up | `Tunnel is up and running.` | `pppN` (from `MULTIGATE-IFACE: pppN`) |
| `openconnect` | `oc-connect` → openconnect | process stays up | `Configured as <ip>…` | `utunN` (from the log, or found by IP) |
| `wireguard` | `wg-up` → wg-quick | the helper stays up as a watchdog; wireguard-go carries the tunnel | `MULTIGATE-WG-UP: utunN` | `utunN` |
| `ipsec` | `ipsec-up` → charon (vici) | the helper stays up as a watchdog; the shared charon carries the tunnel | `MULTIGATE-IPSEC-UP: <ip> <iface>` | `utunN` (found by the virtual IP) |
| `openvpn` | `ovpn-up` → openvpn | process stays up | `Initialization Sequence Completed` | `utunN` (from `Opened utun device utunN` or the logged `ifconfig` line) |

In every case the helper process lives exactly as long as the tunnel does, so the app simply waits for it to exit. Only tunnels left over from an earlier session are polled, through `multigate-helper status` every 15 seconds.

Secrets per kind: Fortinet and OpenConnect keep a password in the Keychain. WireGuard keeps the whole config, private key included. IPsec keeps the pre-shared key and the password together in one Keychain item, so macOS asks for access only once (in "certificate + EAP" profiles the item holds only the password). OpenVPN keeps the password and the whole config, private key included, in one item; the password part is empty when the config has no `auth-user-pass` or the password is not saved.

## Windows (in development)

The Windows version is not released yet. Everything above describes macOS. On Windows the same app (`src-tauri`) runs as a notification area app, but there is no root helper, no sudoers rule and no third-party engine. The tunnel is set up by Windows' built-in IKEv2 client through the RAS API (`src-tauri/src/ras.rs`).

Status: two tunnels to two different real FortiGates were up at the same time in a Windows 11 ARM virtual machine, with correct split routes and traffic passing. The app's Windows interface (window and notification area icon) has not been tried by hand yet, and no installer has been published.

**Supported profiles.** Only Fortinet IPsec with IKEv2, gateway certificate and EAP-MSCHAPv2 (the "certificate + EAP" template in [FORTIGATE.md](FORTIGATE.md)). Any other profile is refused before a process is started. Fortinet SSL VPN is not planned for Windows. OpenConnect, WireGuard, IKEv1 and IKEv2 PSK only may follow later. OpenVPN is planned; it needs a privileged service, which the Windows version does not have yet.

**One tunnel process per profile.** For each connection the app starts its own executable, without a console window:

```
multigate-vpn.exe --ras-tunnel <id> --server <host> --user <user>
```

The password arrives on the first line of stdin. The tunnel process:

1. Takes a named mutex for the profile (`Local\MultiGateVPN-tunnel-<id>`). If the mutex already exists, the profile is already connected and the process stops. The same profile cannot be opened twice.
2. Hangs up a RAS connection named `MultiGate-<id>` if one is still up. Since this process now holds the mutex, such a connection has no owner.
3. Writes the VPN entry `MultiGate-<id>` into the user's own phone book, `%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk`, with `RasSetEntryPropertiesW`: IKEv2 only, EAP-MSCHAPv2, no default route through the tunnel. It then sets the keys the RAS API does not expose, inside that entry's section only: `PlumbIKEv2TSAsRoutes=1` (the gateway's traffic selectors become routes), `DisableClassBasedDefaultRoute=1`, and one custom IPsec policy: AES-GCM 128, SHA-256, DH group 14, PFS group 14. The file is written to a temporary file and renamed, and a second mutex (`Local\MultiGateVPN-pbk`) keeps two tunnels that start together from overwriting each other's changes.
4. Dials with `RasDialW`, with Windows' connect and reconnect dialogs turned off.
5. Prints the same `MULTIGATE-` lines as the macOS helper, so the connection manager (`vpn.rs`) parses both the same way: `MULTIGATE-IPSEC-UP: <virtual IP> MultiGate-<id>` when the tunnel is up, `MULTIGATE-AUTH-FAILED` for a rejected username or password, and `MULTIGATE-ERROR: …` / `MULTIGATE-INFO: …`. Text from Windows (RAS error messages) is reduced to one line and cannot start with `MULTIGATE-`.
6. Waits. Windows' RAS disconnect notification (`RasConnectionNotificationW`) ends the wait, and the connection status is also checked every 3 seconds in case the notification is missed.

Exit codes: 0 when the user disconnected, 1 when the connection dropped, 2 when it could not connect.

**Tunnels never outlive the app.** As on macOS, the app keeps the tunnel process's stdin open. When it closes (Disconnect, Quit, a crash, the process killed), the tunnel process hangs up the connection and exits. If both processes die at once, the connection is left without an owner: at startup the app hangs up every `MultiGate-` connection whose mutex no longer exists. Connections whose owner is still alive are shown as connected.

**Errors.** Some RAS error codes get a plain explanation: 645 and 691 (username or password rejected; 645 was seen against a FortiGate with a wrong EAP password), 868 (server name not resolved), 809 (no answer, wrong address or UDP 500/4500 blocked), 13801 (gateway certificate not accepted) and 13868 (no matching proposals). A rejected password stops the automatic reconnect.

**Split tunnel.** The routes come from the traffic selectors the gateway sends, so the FortiGate's phase 2 `src-subnet` must be set to the split networks. The profile's network list (`--net` on macOS) is not used on Windows; the app writes a note to the log when a profile has one.

**Other differences from macOS:**

- Secrets are kept in Windows Credential Manager (service `MultiGate VPN`) instead of the Keychain.
- Profiles are kept in the app's configuration directory (`%APPDATA%\com.hzkucuk.multigatevpn\profiles.json`).
- Logs are written to `%LOCALAPPDATA%\MultiGate VPN\Logs\<profile>.log`.
- Route-conflict analysis (`routes.rs`) parses macOS `netstat` output and does not run on Windows.
- FortiClient import reads FortiClient's macOS settings file and has no Windows counterpart.
- Deleting a profile also deletes its phone-book entry.

## Adding another engine

1. Add a variant to `Kind` in `profiles.rs`, with validation in `validate`.
2. Add a validated subcommand to the helper (`helper/src/main.rs`, or its own module like `ipsec.rs`). Use allow-lists only, and add tests.
3. Build the arguments and stdin in `Manager::connect`, and parse the output in `handle_line`.
4. Add form fields in `ui/index.html` using `data-kinds="<kind>"`.

Route analysis and the UI work on interfaces and subnets, not on protocol details, so they need no changes.
