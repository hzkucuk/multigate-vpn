# Architecture

MultiGate VPN is a Cargo workspace with two Rust binaries and a static web UI.

```
multigate-vpn/
├── src-tauri/            the app (Tauri 2): menu bar, window, connection manager
│   └── src/
│   ├── launchd/          the helper service's launchd plist (copied into the bundle)
│   └── src/
│       ├── main.rs       tray menu, window, Tauri commands, helper setup
│       ├── helper.rs     runs the root helper: through the launchd service, or through sudo
│       ├── service.rs    SMAppService registration, status and repair (macOS 13+)
│       ├── vpn.rs        one supervised tunnel process per profile, log parsing, state
│       ├── routes.rs     reads the routing table, finds overlapping networks
│       ├── dnsprobe.rs   macOS: DNS queries to each tunnel DNS server (0.8.1; retries and recheck since 0.8.8)
│       ├── update.rs     updater: signature, then the version inside the download (0.8.2)
│       ├── resume.rs     which profiles to reconnect after an update (0.8.22)
│       ├── profiles.rs   profile store (JSON), Keychain, FortiClient import
│       ├── ras.rs        Windows only (in development): tunnels through Windows' IKEv2 client
│       └── ovpn_win.rs   Windows only (in development): OpenVPN through OpenVPN's Interactive Service
├── helper/               multigate-helper: the only code that runs as root
│   └── src/
│       ├── main.rs       subcommands, input validation, openfortivpn/openconnect/wg-quick/openvpn, 0.7.x cleanup
│       ├── daemon.rs     `daemon` mode: the launchd service (socket, peer check, fork per request)
│       ├── ipsec.rs      Fortinet IPsec: starts strongSwan's charon, talks to it over vici
│       ├── dns.rs        tunnel DNS: /etc/resolver files for IPsec profiles
│       ├── peers.rs      other tunnels' gateway addresses (lsof, OpenVPN log, WireGuard sockets)
│       └── ovpn.rs       OpenVPN config allow-list (also compiled into the app)
├── ui/                   window UI (plain HTML/CSS/JS, no build step)
└── tools/icons.swift     draws the app and menu bar icons from SF Symbols
```

## Components

### The app (`multigate-vpn`)
- Runs as a menu bar app with no Dock icon. Closing the window hides it, and only **Quit** exits. Quitting first disconnects every tunnel.
- Profiles are kept in `~/Library/Application Support/com.hzkucuk.multigatevpn/profiles.json`. Passwords, IPsec pre-shared keys, WireGuard configs and OpenVPN configs are **not** stored there; they live in the macOS Keychain under the service `MultiGate VPN`.
- **The profile file is never silently replaced (0.8.20).** It is written to a temporary file first and then renamed over the old one. If the app cannot read it at startup, it loads the entries it can, keeps the original next to it as `profiles.bozuk-<hash>.json` and says so in the window. If even that copy cannot be made, nothing is saved over the file.
- **Reconnecting after an update (0.8.22).** Just before the app closes its tunnels to install an update, it writes the IDs of the open profiles (no secrets) to `resume.json` next to the profile file. The restarted app reads the file once, deletes it and connects those profiles. A list older than 15 minutes is ignored, and a failed installation deletes it.
- For each connection the app starts `multigate-helper connect …` (see [How the helper is started](#how-the-helper-is-started)), writes the password to the helper's stdin, and reads the merged output line by line:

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
- At startup, `multigate-helper status` lists tunnels that are still running anyway (for example, ones started by an older version), and the app shows them as connected so you can close them. Since 0.8.2 the app gives `status` at most 20 seconds, and `status` lists only the caller's own tunnels and tunnels without an owner record (see below).

### The helper (`multigate-helper`)
A small Rust binary that ships inside the app bundle at `Contents/MacOS/multigate-helper`, signed with the hardened runtime. Its subcommands are `version`, `status`, `connect` (Fortinet SSL), `oc-connect` (OpenConnect), `wg-up` (WireGuard), `ovpn-up` (OpenVPN), `ipsec-up` (Fortinet IPsec) and `disconnect`, plus `daemon`, which only launchd uses. See [SECURITY.md](SECURITY.md) for how it validates its input.

**User scoping (new in 0.8.2).** When a tunnel comes up, the helper writes the caller's uid to `/var/run/multigate-vpn/<id>.owner`. The uid comes from the audit token on the service path and from `SUDO_UID` on the sudo path; root is not scoped. `status` shows only the caller's tunnels and tunnels without an owner; `connect`, the other `*-up` commands and `disconnect` refuse a profile id whose live tunnel belongs to another user. When it is unclear whether such a tunnel is still up (charon does not answer), the helper treats it as up. This keeps users from closing each other's tunnels by mistake; it is not a security boundary (see [SECURITY.md](SECURITY.md#the-helper-service-macos-13-new-in-080)).

### How the helper is started

New in 0.8.0. `src-tauri/src/helper.rs` has two ways to run the helper as root. Both give it the same arguments and the same three pipes (stdin, stdout, stderr), so the connection manager, the line parser and the watchdogs do not know which one is in use.

| | Service | sudo |
|---|---|---|
| Used on | macOS 13 and later, release builds | macOS 12, and every debug build |
| Binary | `Contents/MacOS/multigate-helper` in the app | a copy in `/usr/local/libexec/multigate-helper` |
| Set up by | `SMAppService` registration, one approval in System Settings | **Yardımcıyı kur**: one administrator password prompt, one `sudoers` rule |
| Updated | with the app | by reinstalling, when the app sees a different version or digest |

**The service.** The bundle carries a launchd plist at `Contents/Library/LaunchDaemons/com.hzkucuk.multigatevpn.helper.plist` (`BundleProgram` = `Contents/MacOS/multigate-helper`, arguments `daemon`, `AssociatedBundleIdentifiers` = the app). `tauri.conf.json` copies both files into the bundle (`bundle.macOS.files`). The plist declares one socket, `/var/run/multigate-vpn-helper.sock`, group `admin` (80), mode `0660`, so only root and administrators can connect at all; launchd owns it and starts the daemon on the first connection. It also sets `AbandonProcessGroup`, so launchd does not kill the children (the tunnels) when the main process exits or crashes.

- **Registration** (`service.rs`). The app reads `SMAppService` status at startup and shows it in the window: `service-off` (**Yardımcıyı etkinleştir**), `service-approval` (**Sistem Ayarları'nı aç**, which opens Login Items), `service-broken` (registered and allowed, but `version` gets no answer: **Onar**, which unregisters and registers again) and `not-in-applications` (the app must run from `/Applications/…`; registration from a disk image or a translocated path is refused by the app).
- **Handshake.** One connection per helper call:
  1. The app connects and checks that the socket file is a socket owned by root and that the peer (`LOCAL_PEERCRED`) is root. It sends nothing yet.
  2. The daemon's child checks the caller (admin group membership, then its code signature, see [SECURITY.md](SECURITY.md)). If any data is already queued on the connection (`FIONREAD`), the request was sent before the check and is refused. Otherwise the child writes `?` (ready).
  3. Only then does the app create three pipes and send, in one `sendmsg`, a frame (4-byte big-endian length, then the arguments separated by NUL) together with exactly three file descriptors over `SCM_RIGHTS`: the read end of the stdin pipe and the write ends of the stdout and stderr pipes.
  4. The child reads the request, checks the command against an allow-list (`version status connect oc-connect wg-up ovpn-up ipsec-up disconnect`), takes the caller's audit token again and compares it with the first one (all 32 bytes, pid version included). If they differ, it refuses. Otherwise it writes `+`, `dup2`s the three pipes onto 0, 1 and 2 and runs the same command dispatcher that `sudo multigate-helper …` runs.
  5. When the command ends, the child writes the exit code as one byte on the connection.

  The order matters because `LOCAL_PEERTOKEN` is not the identity of whoever connected, but of the process that last used the socket, as it is now. Without the `?` step a client could send its request and then `exec` the signed app, and the check would see the app. The app waits up to 8 seconds for `?` and again for `+`. `!` means the service is busy (32 children); the app says so. A refused caller gets no reply: the connection is closed, and the app says that an administrator account and the signed app are required. If launchd cannot start the daemon at all (approval withdrawn, binary modified), the socket still accepts the connection but nothing arrives, so the app reports the timeout and the window offers Repair.
- **Daemon main process** (`daemon.rs`). It only accepts, forks (no `exec`) and reaps children with `waitpid`. It does not touch Security.framework or CoreFoundation, because code-signing checks start XPC and libdispatch threads, and forking a multi-threaded process without `exec` is undefined. Before each fork it reads its own thread count; if it is more than 1, it does not fork but exits, and launchd starts a clean process on the next connection. At most 32 children run at once; beyond that a connection gets `!`. With no children it exits after 30 idle seconds; launchd starts it again, from the current bundle, on the next connection. Children keep running when the main process exits (`AbandonProcessGroup`); each one writes its own exit code, and each tunnel still depends on the app's stdin pipe.
- **Daemon child.** From the `+` on, it behaves exactly like the sudo-started helper: secrets on stdin, `MULTIGATE-` lines on stdout, and the tunnel goes down when stdin closes.
- **Versions.** 0.8.2 changes the helper; after the update the service runs the new helper from the updated bundle. After an update, a daemon started from the old bundle can still be running for up to 30 idle seconds; the app accepts its answer and the next start runs the new binary. The window shows both versions (`Sürüm X · yardımcı Y`).
- **Log.** The daemon writes its own log to `/var/run/multigate-vpn/daemon.log` (root, `0600`, rotated at 512 KiB): starts, refused callers with their pid and uid, and each request's command name, never its arguments.
- **Migration from 0.7.x.** On start, the daemon removes `/etc/sudoers.d/multigate-vpn` if it is a root-owned regular file whose content is exactly the line the 0.7.x app wrote (`<user> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper`). Then, if that file is gone, `/usr/local/libexec` is a root-owned directory and `/usr/local/libexec/multigate-helper` is a root-owned regular file, it removes the old helper. Files from 0.1.0 (`fortimenu`) are not touched.
- **`devtest`.** A Cargo feature of the helper, used only for local end-to-end tests: the daemon then accepts a separate test app identifier and skips the migration. `scripts/release-macos.sh` refuses a bundle whose helper is a `devtest` build.

**sudo.** As in 0.7.x: `sudo -n /usr/local/libexec/multigate-helper <command>`, with one NOPASSWD rule for the user. The installer and its checks are described in [SECURITY.md](SECURITY.md). Planned to be removed in 0.9.0, together with macOS 12 support.

### The tunnel engine (`openfortivpn`)
[openfortivpn](https://github.com/adrienverge/openfortivpn) implements the Fortinet SSL VPN protocol: PPP over TLS, then `pppd` brings up a `pppN` interface. Each profile gets its own openfortivpn process, so tunnels are fully independent. They are always started with `set-dns = 0` and `pppd-use-peerdns = 0`, so that two tunnels never fight over the system resolver.

Two FortiGates often hand out the same tunnel IP (the first address of the default pool). openfortivpn finds its own `ppp` interface by that IP, so the second tunnel believes it is on the first tunnel's interface: it logs `Interface ppp0 is UP.` and adds its split routes there. The helper therefore works the interface out itself. It notes the `ppp` interfaces that exist before it starts openfortivpn, and once `Tunnel is up and running.` appears, the one new `ppp` interface with an address is this tunnel's. It reports it to the app as `MULTIGATE-IFACE: pppN`, which the app trusts over openfortivpn's line, and moves every route added since the start that sits on another interface with the same IP to `pppN`. The `route` tool cannot do that move (it does not turn an `-ifp` name into an interface index, so the kernel picks the first interface with the address again), so the helper sends `RTM_CHANGE` on the routing socket itself, with the interface index and address, and checks each route afterwards with `route get`. A lock shared by all Fortinet tunnels, held from the snapshot until the tunnel is up or its engine has exited, keeps two tunnels that start close together from mixing up their snapshots.

### The IPsec engine (strongSwan `charon`)
New in 0.3. IKEv1 with XAuth (aggressive mode, PSK) has been tested against real FortiGates, with split tunnelling and with two IPsec tunnels to different gateways up at the same time through the shared charon; IKEv2 with the pre-shared key alone has been tested against a FortiGate on FortiOS 7.4, with split tunnelling; IKEv2 with a gateway certificate and EAP (new in 0.4) has been tested against two FortiGates on FortiOS 7.4 up at the same time, with split tunnelling; **IKEv2 with PSK + EAP is not yet tested**. The code follows strongSwan's documented vici protocol, and the message encoding is checked in unit tests against the bytes `swanctl` sends.

- **One shared daemon.** Only one process can listen on UDP 500 and 4500, so all IPsec profiles share one `charon`. The first `ipsec-up` starts it. When a tunnel goes down and no connection is left loaded, the helper stops it. A global lock keeps start, load and stop from racing. charon's files (lock, configuration, PID, socket) live in their own root-only directory, `/var/run/multigate-vpn/ipsec/`, so they cannot collide with per-profile files.
- **Its own configuration.** charon is started with an empty environment and `STRONGSWAN_CONF=/var/run/multigate-vpn/ipsec/strongswan.conf`, a fixed file the helper writes (`0600`, root-only directory). Homebrew's `strongswan.conf` and `swanctl.conf`, which your user can edit, are not read. Plugins are listed explicitly (`load_modular = no`) and limited to what PSK with XAuth or EAP-MSCHAPv2 needs, plus `x509 pubkey pkcs1 pem constraints` for checking the gateway's certificate (`pem` decodes the certificate data the helper passes over vici; it reads no files on its own). `updown` (runs a shell script), `osx-attr` (changes the DNS of the whole system), `revocation` and `curl` (network fetches), `pkcs8` (reads private keys) and EAP methods that send the password in clear text are deliberately left out.
- **Everything goes through vici.** The control socket is `/var/run/multigate-vpn/ipsec/charon.vici`, inside the root-only directory. The helper speaks the vici protocol itself (`helper/src/ipsec.rs`) and loads the connection, the pre-shared key and the XAuth/EAP password as structured messages, from memory. No connection file or secrets file is written. Because one charon holds the secrets of every IPsec profile, each secret's only owner is its gateway's identity: the gateway's IP address in the PSK modes (the gateway's identity is pinned to that address, or, with `--peer-id any`, to the identity learned from a first attempt; see SECURITY.md), or `CN=<server name>` in certificate mode (which no username or local ID can equal, since they may not contain `=`). A second connection to a gateway address that already has one loaded is refused, and so is a connection whose username or local ID equals a loaded connection's gateway identity, or the other way round. A secret can therefore only be offered to the gateway it belongs to (with IKEv2 EAP this needs strongSwan 6.2.0 or later, see SECURITY.md).
- **Connection.** IKEv1 by default, aggressive mode (main mode optional), authenticated with the pre-shared key and then XAuth. IKEv2 uses EAP-MSCHAPv2 instead of XAuth. A "PSK only" profile uses the pre-shared key alone (with IKEv1 since 0.8.14). In a "certificate + EAP" profile (`--auth cert`, new in 0.4) there is no pre-shared key: the gateway authenticates with a certificate (`auth = pubkey`) that must chain to one of the two Let's Encrypt roots built into the helper (ISRG Root X1 and X2), and the user then signs in with EAP-MSCHAPv2. The expected gateway identity is the certificate's subject DN, `CN=<server name>` (lowercased): FortiGate sends that DN as its IKE identity when its `localid` is empty, and vici offers no looser matching against the subjectAltName, so a gateway that sends a domain name as its identity is refused. The profile's server must be a domain name, not an IP address. Revocation is not checked. The profile's DH group is used for phase 1 and, when PFS is on, for phase 2, unless the profile sets another phase 2 group (`--dh2`). IKEv1 proposals are AES-128/256 with SHA-1/SHA-256; `--ciphers wide` or `legacy` appends AES-192 and SHA-384/512, or 3DES and MD5, after them. IKEv2 offers AES-GCM first for IKE and AES-128/256 with SHA-256 or SHA-1 for ESP (GCM for ESP is not offered until it is confirmed to work with the macOS kernel). With IKEv2 the client always rekeys first (IKE after about 18 hours, ESP after about 8, each with up to an hour of jitter), before FortiGate's default lifetimes run out, and never reauthenticates; ESP is always UDP-encapsulated. charon asks for a virtual IP through mode-config and has Cisco Unity enabled, so the split-tunnel networks the gateway sends decide what goes through the tunnel. That works for IKEv1. With IKEv2, FortiGate sends its split networks as `INTERNAL_IP4_SUBNET` attributes, which charon does not act on, so the client asks for `0.0.0.0/0` and only gets a split tunnel if the gateway narrows the traffic selectors (its phase 2 local selector set to the split networks). A profile can instead list its networks (`--net`), which then become the traffic selectors the client asks for. DNS servers sent by the gateway are ignored; a profile can set its own (see Tunnel DNS below).
- **Lifetime.** `ipsec-up` loads the connection, starts it with `initiate` and passes charon's control log to the app line by line. When the SA is up it prints `MULTIGATE-IPSEC-UP: <virtual IP> <utunN>`. Before that it reads the SA's state, virtual IP and traffic selectors from charon. A freshly started charon may not answer the short read-only query in time; since 0.8.3 the helper asks again for up to 15 seconds, and if it still gets no answer it takes the tunnel down and reports an error. Before 0.8.3 an unanswered query was taken as "no virtual IP", and the tunnel was reported up with no routes (`MULTIGATE-IPSEC-UP: - -`). Then it stays up as a watchdog: it checks the SA every 3 seconds and watches its stdin. When stdin closes, the helper receives SIGTERM, SIGHUP or SIGINT, or the gateway drops the SA, it terminates the SA and unloads the connection and both secrets. Since 0.8.9 an IKEv2 connection is loaded (since 0.8.12 only with `--pin-local on`, which the app sends when the profile reconnects by itself: auto-reconnect on, no one-time code) with `local_addrs` set to the source address the kernel picks for the gateway (found by connecting a UDP socket; nothing is sent). With MOBIKE off and a static local address, charon ignores roam events: before, any new interface, such as another VPN app's `utun`, made charon reauthenticate every IKEv2 SA, the virtual IP moved to a new `utun` and the watchdog took the tunnel down. Because charon no longer follows a network change, the watchdog takes the tunnel down when that local address has been missing from every interface for two route rounds (about 20 seconds), and the app reconnects with the new address. Without `--pin-local on` charon follows network changes as before 0.8.9. IKEv1 SAs already ignore roam events. A connection whose watchdog is gone (it no longer holds its profile lock) is unloaded the next time any IPsec tunnel starts or stops.
- **Routes (new in 0.7.0).** charon is told not to install routes (`install_routes = no`); the helper installs them itself. Before 0.7.0, a reconnect could leave a tunnel's network routed through the physical interface: charon sends the route to the kernel without checking where it ends up, the kernel first attaches it to the interface of the next hop and only then moves it to the `utun` device, and if that move fails the route stays on `en0`. Because charon then thinks the route exists, it is never fixed, the tunnel shows as connected and traffic does not go through it. Now, when the CHILD_SA is up, the helper reads the remote traffic selectors from charon and, for each one, adds `route -n add -net <net> -interface <utunN>` and checks the result with `route -n get`. A route left on the wrong interface (no gateway, not a local network) is replaced; another tunnel's route, a static route with a gateway or the LAN's own route is left alone and only reported. `0.0.0.0/0` is split into two `/1` routes, and if a selector covers the gateway's own address, a host route to the gateway through the current next hop is added first. `MULTIGATE-IPSEC-UP` is printed only after the routes are checked; if they cannot be installed, the tunnel is taken down. The watchdog checks the routes every 10 seconds, repairs them, and takes the tunnel down after two rounds it cannot repair, so the app reconnects. On the way down, the helper removes a route only if the `utun` device still carries its own virtual IP, so a new tunnel that reused the same `utunN` name keeps its routes.
  - **Other tunnels (new in 0.8.2).** Before installing, the helper takes `_ipsec_routes.lock` (shared by IPsec tunnels, up to 20 seconds; without it, it goes on and logs that) and collects the other tunnels: their routes from `netstat` (routes on other `ppp`/`utun` interfaces of /8 or narrower) and their gateway addresses (`peers.rs`: other connections in charon through vici; the connected sockets of engine processes with a PID file, through `/usr/sbin/lsof` with a 2-second limit; OpenVPN's `link remote` line, kept in `<id>.peer`; wireguard-go's control sockets in `/var/run/wireguard`). `route_plan` then refuses a selector inside another tunnel's route of /16 or narrower and a selector equal to another tunnel's gateway, installs a selector inside a /8 to /15 route with a warning, and installs public (non-RFC 1918, non-`100.64/10`) selectors with a warning. For other tunnels' gateways that an installed selector covers, `place_foreign` adds `/32` exception routes through the current router or the default router, before the tunnel routes, and records them in `ipsec/<id>.excl`; an existing host route to that address is left alone. On a rekey the checks apply only to new networks, and the other tunnels are not asked again for the same new networks within 60 seconds. The results go to the app as one `MULTIGATE-WARN: …` line, or `MULTIGATE-WARN-CLEAR` when nothing is left to report; the app shows it in the profile window. Gateways of NetworkExtension VPNs (official WireGuard app, FortiClient) are not seen.
  - **vici time limit.** Read-only vici queries give up after 3 seconds.
- **Tunnel DNS (new in 0.8.0).** A profile can list up to 8 domains and up to 2 IPv4 DNS servers; the app passes them as `--dns-domain` and `--dns-server`. Both are needed, or neither. Domains are lowercase DNS names with at least two labels, a letter in the last label and nothing under `arpa`; none may cover the gateway's own name, with or without a trailing dot (`example.com` is refused for `vpn.example.com` and for `vpn.example.com.`), because reconnecting would then ask a server reachable only through the tunnel. After the routes are installed, the helper checks that every server lies inside a network this tunnel installed a route for (since 0.8.2; before, the remote traffic selectors were used, which included networks left to another tunnel); if one does not, nothing is written and a warning is logged. Otherwise it first records the domains in `/var/run/multigate-vpn/<id>.dns` (if the record cannot be written, tunnel DNS is not set up), then writes `/etc/resolver/<domain>` (`0644`, `O_CREAT|O_EXCL|O_NOFOLLOW`) with a first line `# multigate-vpn <profile id>` and one `nameserver` line per server, and flushes the resolver cache (`dscacheutil -flushcache`, `killall -HUP mDNSResponder`). A file that exists without this profile's marker (the user's, another program's or another profile's) is left alone and reported. When the tunnel goes down, only files that still carry the marker are removed; if one cannot be removed, the record stays so that a later cleanup tries again.
  - **Cleanup of leftovers.** `dns::reap` runs when the helper service starts and when an IPsec tunnel starts or stops. It uses the records in `/var/run/multigate-vpn/` as hints, but also scans `/etc/resolver` itself for regular files with a `# multigate-vpn <id>` marker and removes those whose profile has no running tunnel. `/var/run` is emptied at boot, so this is what removes files left by a crash or a power cut. On the sudo path (macOS 12, debug builds) there is no service start, so only the IPsec start and stop runs apply.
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

The Windows version is not released yet. Everything above describes macOS. On Windows the same app (`src-tauri`) runs as a notification area app, with no root helper, no service of its own and no sudoers rule. Tunnel DNS for IPsec profiles is new in 0.8.2 and works through NRPT rules (see below); it has not been tried through a real tunnel yet. IPsec tunnels are set up by Windows' built-in IKEv2 client through the RAS API (`src-tauri/src/ras.rs`). OpenVPN tunnels (new in 0.7.0) are set up by the Interactive Service of the official OpenVPN Community client, which the user installs (`src-tauri/src/ovpn_win.rs`, see [OpenVPN on Windows](#openvpn-on-windows)).

Status: two IPsec tunnels to two different real FortiGates were up at the same time in a Windows 11 ARM virtual machine, with correct split routes and traffic passing. OpenVPN was tried in the same virtual machine against a test server only. The app's Windows interface (window and notification area icon) has not been tried by hand yet, and no installer has been published.

**Supported profiles.** Fortinet IPsec with IKEv2, gateway certificate and EAP-MSCHAPv2 (the "certificate + EAP" template in [FORTIGATE.md](FORTIGATE.md)), and OpenVPN. Any other profile is refused before a process is started. Fortinet SSL VPN is not planned for Windows. OpenConnect, WireGuard, IKEv1 and IKEv2 PSK only may follow later.

### IPsec on Windows

**One tunnel process per profile.** For each connection the app starts its own executable, without a console window:

```
multigate-vpn.exe --ras-tunnel <id> --server <host> --user <user> [--dns-server <ip> … --dns-domain <domain> …]
```

The password arrives on the first line of stdin. The tunnel process:

1. Takes a named mutex for the profile (`Local\MultiGateVPN-tunnel-<id>`). If the mutex already exists, the profile is already connected and the process stops. The same profile cannot be opened twice.
2. Hangs up a RAS connection named `MultiGate-<id>` if one is still up. Since this process now holds the mutex, such a connection has no owner.
3. Writes the VPN entry `MultiGate-<id>` into the user's own phone book, `%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk`, with `RasSetEntryPropertiesW`: IKEv2 only, EAP-MSCHAPv2, no default route through the tunnel. It then sets the keys the RAS API does not expose, inside that entry's section only: `PlumbIKEv2TSAsRoutes=1` (the gateway's traffic selectors become routes), `DisableClassBasedDefaultRoute=1`, and one custom IPsec policy: AES-GCM 128, SHA-256, DH group 14, PFS group 14. The file is written to a temporary file and renamed, and a second mutex (`Local\MultiGateVPN-pbk`) keeps two tunnels that start together from overwriting each other's changes. Since 0.8.2 the same step writes the profile's tunnel DNS as NRPT rules in that section (`NumNrptRules`, `NrptRules`: one rule per domain, with the profile's servers), in the format PowerShell's `Add-VpnConnectionTriggerDnsConfiguration` writes; with no tunnel DNS the rule count is set to 0. Windows applies these rules while the connection is up. The app passes `--dns-server` and `--dns-domain` to the tunnel process only for domains that no other open tunnel of the app uses; for the others the profile shows a warning. Status: in a Windows 11 virtual machine, `Get-VpnConnectionTrigger` read the written rules back; it has not been tried through a real tunnel. There is no DNS server probe on Windows.
4. Dials with `RasDialW`, with Windows' connect and reconnect dialogs turned off.
5. Prints the same `MULTIGATE-` lines as the macOS helper, so the connection manager (`vpn.rs`) parses both the same way: `MULTIGATE-IPSEC-UP: <virtual IP> MultiGate-<id>` when the tunnel is up, `MULTIGATE-AUTH-FAILED` for a rejected username or password, and `MULTIGATE-ERROR: …` / `MULTIGATE-INFO: …`. Text from Windows (RAS error messages) is reduced to one line and cannot start with `MULTIGATE-`.
6. Waits. Windows' RAS disconnect notification (`RasConnectionNotificationW`) ends the wait, and the connection status is also checked every 3 seconds in case the notification is missed.

Exit codes: 0 when the user disconnected, 1 when the connection dropped, 2 when it could not connect.

**Tunnels never outlive the app.** As on macOS, the app keeps the tunnel process's stdin open. When it closes (Disconnect, Quit, a crash, the process killed), the tunnel process hangs up the connection and exits. If both processes die at once, the connection is left without an owner: at startup the app hangs up every `MultiGate-` connection whose mutex no longer exists. Connections whose owner is still alive are shown as connected.

**Errors.** Some RAS error codes get a plain explanation: 645 and 691 (username or password rejected; 645 was seen against a FortiGate with a wrong EAP password), 868 (server name not resolved), 809 (no answer, wrong address or UDP 500/4500 blocked), 13801 (gateway certificate not accepted) and 13868 (no matching proposals). A rejected password stops the automatic reconnect.

**Split tunnel.** The routes come from the traffic selectors the gateway sends, so the FortiGate's phase 2 `src-subnet` must be set to the split networks. The profile's network list (`--net` on macOS) is not used on Windows; the app writes a note to the log when a profile has one.

### OpenVPN on Windows

New in 0.7.0. Tested in a Windows 11 ARM virtual machine against a test server (connect, disconnect, wrong password, two tunnels at once), not through the app's window and not against a production server. The management message formats were taken from OpenVPN 2.7.10's source and are covered by unit tests.

- **Engine.** The official OpenVPN Community client, 2.7 or later, with its Interactive Service (`OpenVPNServiceInteractive`, runs as SYSTEM). The app finds `openvpn.exe` through OpenVPN's registry key (`HKLM\SOFTWARE\OpenVPN`) and reads its file version. If it is missing or older than 2.7, the profile shows a note and a button that opens <https://openvpn.net/community-downloads/>. The app does not download or install anything.
- **Authorization.** The service starts a config from outside its own config folder only for members of Administrators or "OpenVPN Administrators" (the group name can be changed in OpenVPN's registry key). The app checks this the same way the service does. If the user is in neither group, the window offers **OpenVPN için yetki ver**: after a second confirming click, the app runs System32's `powershell.exe` once, elevated through UAC, with a fixed script (`-EncodedCommand`) that creates the group if needed and adds the user's SID. The app's own executable is never elevated.
- **One tunnel process per profile.** As with IPsec, the app starts its own executable, without a console window:

  ```
  multigate-vpn.exe --ovpn-tunnel <id> [--user <user>]
  ```

  The password line, the config's length and the config arrive on stdin, in the same framing as the macOS helper's `ovpn-up`. The tunnel process:

  1. Runs the config through the same allow-list (`helper/src/ovpn.rs`), and appends `client`, `dev tun` and, when needed, `auth-user-pass` without a file.
  2. Takes a named mutex for the profile (`Local\MultiGateVPN-ovpn-<id>`), so the same profile cannot be opened twice, and ends any ownerless OpenVPN session left from an earlier run.
  3. Writes the config to `%LOCALAPPDATA%\MultiGate VPN\ovpn\<id>.ovpn` (protected ACL: SYSTEM and the user only), and a `<id>.run` file with the name of a per-start exit event and, once known, OpenVPN's PID.
  4. Sends the start request to the service over `\\.\pipe\openvpn\service`, after checking that the pipe's server is the service process. The options put `--pull-filter ignore` for `verb`, `mute`, `block-outside-dns`, `dns` and `route-method` before the config, and `--service <event> 0`, `--auth-retry none`, `--script-security 1`, `--verb 3`, `--management 127.0.0.1 <port> stdin`, `--management-query-passwords` and `--management-hold` after it. The management password is random and goes to OpenVPN through the service's stdin field.
  5. Connects to the management port, checks that the process on the other end is the PID the service reported, then logs in, releases the hold and answers the username/password request. The config file is deleted at the first hold, once OpenVPN has read it.
  6. Prints the same kind of `MULTIGATE-` lines as the macOS helper: `MULTIGATE-OVPN-UP: <ip> <adapter>` on `>STATE:…,CONNECTED`, `MULTIGATE-OVPN-RECONNECTING`, `MULTIGATE-AUTH-FAILED` and `MULTIGATE-ERROR: …` / `MULTIGATE-INFO: …`. The adapter name comes from OpenVPN's `… device [<name>] opened` log line. Text from OpenVPN and the server is reduced to one line and cannot start with `MULTIGATE-`.

  Exit codes: 0 when the user disconnected, 1 when the connection dropped, 2 when it could not connect.
- **Several tunnels.** Each OpenVPN process gets its own adapter (Data Channel Offload by default), so tunnels do not share an interface.
- **DNS.** Pushed `block-outside-dns` and `dns` options are filtered out, because the service would turn them into rules that send every name lookup to one tunnel. A pushed `dhcp-option DNS` is applied by the service to that tunnel's adapter only. Split DNS through `dns … resolve-domains` is therefore not available.
- **Lifetime.** When the tunnel process's stdin closes, it signals the exit event and OpenVPN shuts down; after a few seconds it is terminated. If the tunnel process is killed, OpenVPN keeps running without an owner. The app ends such sessions, using the event name in `<id>.run`, when a tunnel process exits, at startup and when the next OpenVPN tunnel starts. OpenVPN sessions whose tunnel process is still alive are shown as connected at startup.

### Other differences from macOS

- Secrets are kept in Windows Credential Manager (service `MultiGate VPN`) instead of the Keychain. One entry holds at most 2560 bytes, so a longer secret (an OpenVPN config with inline certificates) is split into numbered entries (`<id>#1`, `<id>#2`, …), and the main entry only records how many there are.
- Profiles are kept in the app's configuration directory (`%APPDATA%\com.hzkucuk.multigatevpn\profiles.json`).
- Logs are written to `%LOCALAPPDATA%\MultiGate VPN\Logs\<profile>.log`.
- Route-conflict analysis (`routes.rs`) parses macOS `netstat` output and does not run on Windows.
- FortiClient import reads FortiClient's macOS settings file and has no Windows counterpart.
- Deleting an IPsec profile also deletes its phone-book entry.

## Adding another engine

1. Add a variant to `Kind` in `profiles.rs`, with validation in `validate`.
2. Add a validated subcommand to the helper (`helper/src/main.rs`, or its own module like `ipsec.rs`). Use allow-lists only, and add tests.
3. Build the arguments and stdin in `Manager::connect`, and parse the output in `handle_line`.
4. Add form fields in `ui/index.html` using `data-kinds="<kind>"`.

Route analysis and the UI work on interfaces and subnets, not on protocol details, so they need no changes.
