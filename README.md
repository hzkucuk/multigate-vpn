<p align="center">
  <img src="src-tauri/icons/128x128@2x.png" width="128" alt="MultiGate VPN icon">
</p>

<h1 align="center">MultiGate VPN</h1>

<p align="center">
  <b>Connect to several VPN gateways at the same time, from your menu bar.</b><br>
  Open source · Written in Rust · Built with Tauri · MIT licensed
</p>

<p align="center">
  <a href="README.tr.md">Türkçe</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/SECURITY.md">Security</a> ·
  <a href="docs/FORTIGATE.md">FortiGate setup</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a>
</p>

---

## Why

If you support several companies, each behind its own FortiGate, the official client lets you keep **one tunnel open at a time**. To work on a second customer's network you disconnect from the first one, then reconnect when you go back.

MultiGate VPN removes that limit. Each profile gets its own tunnel and its own network interface, so you can RDP into one customer while an SSH session to another stays up. You click a customer's name in the menu bar to connect, and click it again to disconnect.

## Features

- **Several tunnels at once, mixed protocols.** Fortinet SSL VPN, Fortinet IPsec, OpenConnect (Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti/Pulse, F5, Array), WireGuard and OpenVPN profiles can be up side by side. Each runs on its own interface.
- **Menu bar first.** Connect and disconnect from the menu bar. A checkmark shows which tunnels are up, and the number next to the icon shows how many. While at least one tunnel is up, a green light keeps rising through the three arrows; while one is connecting, a ring spins in place of the number. The menu opens with the app name and what it does, then your profiles.
- **Launch at login** (new in 0.8.10, macOS and Windows). The menu has a **Girişte başlat** (Launch at login) checkbox. It is on after the first start of 0.8.10; turn it off there if you do not want it. The app starts hidden, with only the menu bar (tray) icon. On macOS it is listed under **System Settings › General › Login Items & Extensions** and works only when the app runs from `/Applications`; on Windows it is a per-user entry under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. Profiles with **Uygulama açılınca bağlan** (Connect when the app opens) then connect at login too.
- **Network conflict detection.** The app reads the routing table and warns you when:
  - two tunnels route the same subnet (for example, both customers use `192.168.1.0/24`),
  - a tunnel overlaps your local LAN (if you allowed this in the profile, it is shown as information, not as a warning),
  - a gateway pushes a *full tunnel* (default route) that would take over all of your traffic,
  - an IPsec gateway announces a network that another tunnel already carries, another tunnel's gateway address, or a public network (new in 0.8.2, macOS). Depending on the case, the network is left out of the tunnel or installed with a warning; see [IPsec route protection](#ipsec-route-protection).
- **FortiClient profile import.** The first launch imports your existing SSL VPN profiles (name, gateway, port, user) and IPsec profiles that use a pre-shared key (name, gateway, user, IKE version, DH group, PFS, mode, local ID). FortiClient stores the pre-shared key encrypted, so you type it in once yourself.
- **Fortinet IPsec through strongSwan.** IKEv1 aggressive mode (main mode optional) with a pre-shared key and XAuth, a virtual IP through mode-config, and the split-tunnel networks the gateway sends. IKEv2 is available as an option, with a pre-shared key and EAP, with the pre-shared key alone (0.3.1), or with a gateway certificate and EAP (0.4.0): the gateway proves itself with a Let's Encrypt certificate for its domain name, users sign in with a username and password, and there is no pre-shared key. You can set the DH group (2, 5, 14, 15, 16, 19, 20, 21), PFS, the local ID and, if needed, the networks that go through the tunnel. New in 0.3. IKEv1 with XAuth, IKEv2 with the pre-shared key alone and IKEv2 with certificate + EAP have been tested against real FortiGates; IKEv2 with PSK + EAP has not yet.
- **FortiGate setup guide.** Click **FortiGate kurulum rehberi** (FortiGate setup guide) in the sidebar of the profile window. Pick one of four dial-up IPsec templates (IKEv2 certificate + EAP, IKEv2 PSK only, IKEv2 PSK + EAP, IKEv1 PSK + XAuth) and enter your values. The page generates the FortiGate CLI commands and the matching client profile settings, and shows which platforms each template has been tested on. The commands are built locally and are not sent anywhere. See [docs/FORTIGATE.md](docs/FORTIGATE.md).
- **Secrets stay in the macOS Keychain** (Windows Credential Manager on Windows). Passwords, IPsec pre-shared keys, and WireGuard and OpenVPN configs are never written to the profile file.
- **Certificate trust on first use** (SSL VPN and OpenConnect). An unknown gateway certificate is shown with its SHA-256 digest, and you approve it with one click.
- **FortiToken / OTP support** for SSL VPN and OpenConnect profiles. Turn it on per profile and the app asks for the code before connecting. IPsec profiles do not support it yet.
- **WireGuard configs stay safe.** Paste a config or open a `.conf` file. It is stored in the Keychain, and `PreUp`/`PostUp`-style hooks, which would run shell commands as root, are refused.
- **OpenVPN profiles** (macOS since 0.6.0, Windows new in 0.7.0; not yet tested against a production server). Paste a `.ovpn` config or open the file. It is stored in the Keychain and checked against an allow-list of client options: options that run scripts, load plugins or read files are refused, and certificates and keys must be inline (`<ca>…</ca>`). The app asks for a username and password only if the config contains `auth-user-pass`. The server certificate is checked by OpenVPN against the config's own `<ca>` (or `peer-fingerprint`), not through the trust-on-first-use prompt. See [OpenVPN limits](#openvpn-limits) below.
- **Tunnel DNS (split DNS) for IPsec profiles** (macOS since 0.8.0; Windows new in 0.8.2, not yet tried through a real tunnel). List the company's internal domains (for example `corp.example.local`) and its DNS server (for example `10.0.0.10`) in the profile. While the tunnel is up, only names under those domains are sent to that server through the tunnel; every other name resolves as usual. See [Tunnel DNS](#tunnel-dns).
- **Live log and tunnel details** for each profile: tunnel IP, interface, uptime and routed networks. The log is also written to `~/Library/Logs/MultiGate VPN/<profile>.log` (kept to about 1 MiB plus one older file), together with route-analysis results and warnings.
- **No orphaned tunnels.** However the app ends (Quit, a crash, Force Quit, logging out), its tunnels go down with it.
- **Right-click menu in the profile list** (new in 0.8.1). Right-click a profile (or press Shift+F10) for **Bağlan** / **Bağlantıyı kes** (Connect / Disconnect), **Düzenle** (Edit), **Kopya oluştur** (Duplicate, new in 0.8.21), **Yeni profil** (New profile) and **Profili sil** (Delete profile). Deleting asks for a second click inside the menu. A duplicate keeps all settings and the saved password or configuration, except that it does not connect at launch.
- **Automatic updates from GitHub Releases** (new in 0.5.1). The app checks for a new version 20 seconds after it starts and every 6 hours after that (15 minutes after a failed check). When one is found, the menu and the window show it; nothing is installed until you click **Yükle ve yeniden başlat** (Install and restart). Installing restarts the app, so your open tunnels are closed first. When the update is installed from 0.8.22 or later, the restarted app connects the profiles that were open again; if one needs a password or a verification code each time, the window opens on that profile instead. Every update is signed, and the app installs it only if the signature matches the public key built into it. From 0.8.2 the app also reads the version from inside the downloaded update and installs it only if it matches the announced version and is newer than the installed one; otherwise nothing is installed and your tunnels stay up. From 0.8.0 the menu also has **Güncellemeleri denetle** (Check for updates), and the bottom of the profile window's sidebar shows the app's version and the running helper's version (`Sürüm 0.8.0 · yardımcı 0.8.0`).

## How it works

MultiGate VPN is written in **Rust** on top of **[Tauri 2](https://tauri.app)**. It does not implement VPN protocols itself. It drives proven open-source engines, one per profile, and shows their state in a native menu:

- **[openfortivpn](https://github.com/adrienverge/openfortivpn)** for the **Fortinet FortiGate SSL VPN protocol**
- **[strongSwan](https://www.strongswan.org/)** (`charon`) for **Fortinet FortiGate IPsec** (dial-up, IKEv1 XAuth, IKEv2 PSK + EAP, IKEv2 certificate + EAP or IKEv2 PSK only)
- **[OpenConnect](https://www.infradead.org/openconnect/)** for Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5 and Array
- **[WireGuard](https://www.wireguard.com/)** (`wg-quick` and `wireguard-go`)
- **[OpenVPN](https://openvpn.net/community/)** 2.7 for `.ovpn` profiles (Homebrew on macOS, the official OpenVPN Community installer on Windows)

```
 menu bar / window (Tauri, HTML)
            │
   multigate-vpn (Rust)  ── Keychain, profiles, route analysis
            │ launchd service socket (macOS 13+), or sudo (macOS 12, development builds)
   multigate-helper (Rust, root, inside the app bundle)  ── validates every argument
            │
   openfortivpn / openconnect / wg-quick / charon / openvpn  ──  ppp0, utun4, utun5 …  ──  gateway A, B, C …
```

From 0.8.0 the root helper ships inside the app (`Contents/MacOS/multigate-helper`). On macOS 13 and later, release builds register it as a launchd service through `SMAppService`: launchd starts it when the app connects to its socket, it checks that the caller is the signed MultiGate VPN app, and it exits after 30 idle seconds. It is updated together with the app. On macOS 12, and in development builds, the app uses the 0.7.x path instead: a copy in `/usr/local/libexec` and one `sudoers` rule.

All IPsec profiles share one `charon` process, because only one process can listen on UDP 500 and 4500. The helper starts it for the first IPsec connection and stops it when the last one closes.

This is the macOS design. The Windows version, still in development, has no root helper: IPsec uses Windows' built-in IKEv2 client, and OpenVPN uses the Interactive Service that comes with the official OpenVPN installer (see [below](#windows-in-development)).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the details.

## Platform support

| Platform | Status |
|---|---|
| macOS 12+ (Apple Silicon, Intel) | ✅ Available. On macOS 12 the helper is installed with `sudo` as in 0.7.x; 0.9.0 is planned to require macOS 13. |
| Linux | 🛠 Planned, after Windows. openfortivpn, strongSwan, OpenConnect, OpenVPN and WireGuard already run there, so most of the work is packaging. |
| Windows | 🧪 Preview since 0.7.0. Two profile types: Fortinet **IPsec** IKEv2 (certificate + EAP), through Windows' built-in IKEv2 client, and **OpenVPN** (new in 0.7.0), through the official OpenVPN Community client, which you install yourself. Preview installers (x64 and ARM64) are on the Releases page; since 0.8.11 the x64 installer also works on ARM64 Windows (see below); they are not code-signed, so SmartScreen warns. See [Windows (in development)](#windows-in-development). Fortinet SSL VPN is not planned for Windows (see the [roadmap](docs/ROADMAP.md)). |
| Android | Under consideration. No work has started. |

All platforms will share one version number.

| VPN protocol | Status |
|---|---|
| Fortinet FortiGate **SSL VPN** | ✅ via openfortivpn, tested against real gateways |
| Fortinet FortiGate **IPsec** (IKEv1 XAuth, IKEv2 PSK + EAP, IKEv2 certificate + EAP, IKEv2 PSK only) | ✅ via strongSwan, new in 0.3. IKEv1 XAuth, IKEv2 PSK only and IKEv2 certificate + EAP (new in 0.4) tested against real FortiGates; 🧪 IKEv2 PSK + EAP not yet tested, field reports welcome. |
| Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti (Pulse), Juniper, F5, Array | 🧪 via OpenConnect. New in 0.2, not yet tested against real servers; field reports welcome. |
| WireGuard | 🧪 via wg-quick. New in 0.2, not yet tested against real servers; field reports welcome. |
| OpenVPN | 🧪 via OpenVPN 2.7. macOS (Homebrew) new in 0.6.0, not yet tested against real servers. Windows (OpenVPN Community 2.7+) new in 0.7.0, tested only against a test server in a virtual machine (also through the app's window, driven remotely), not yet against a production server. Field reports welcome. Linux: 🛠 planned. |

✅ tested against real gateways · 🧪 implemented, not yet tested against real gateways · 🛠 planned

## Install (from source)

Requirements: macOS 12+, [Homebrew](https://brew.sh), [Rust](https://rustup.rs), and the Tauri CLI.

```bash
brew install openfortivpn                    # Fortinet SSL VPN
brew install openconnect wireguard-tools     # optional: OpenConnect and WireGuard profiles
brew install strongswan                      # optional: Fortinet IPsec profiles
brew install openvpn                         # optional: OpenVPN profiles
cargo install tauri-cli --version "^2"

git clone https://github.com/hzkucuk/multigate-vpn.git
cd multigate-vpn
cargo build --release -p multigate-helper   # the root helper is bundled into the app
cd src-tauri && cargo tauri build --debug
open ../target/debug/bundle/macos/"MultiGate VPN.app"
```

Build with `--debug` when you build from source. The helper service accepts only the app signed with the project's Developer ID, so a release build that you compile and sign yourself cannot use it on macOS 13 and later. A debug build always uses the `sudo` path (see [First run](#first-run)). If you maintain a fork with your own Developer ID, change the identifier and team in `helper/src/daemon.rs`.

Move the app to `/Applications` if you want to keep it.

## First run

1. Move the app to `/Applications` and open it from there. Opening it from the disk image or another folder is not enough for the helper service.
2. Click the MultiGate icon in the menu bar (three branches joining into one) and choose **Manage profiles…**.
3. Set up the helper. The window shows what is needed:
   - **macOS 13 and later (release builds):** click **Yardımcıyı etkinleştir** (Enable helper). macOS may then ask you to allow it: open **System Settings › General › Login Items & Extensions** (on macOS 13 and 14: **Login Items**) and turn on **MultiGate VPN** under **Allow in the Background**. The **Sistem Ayarları'nı aç** button opens that page. No password is asked and no `sudoers` rule is written. Your account must be an administrator.
   - **macOS 12 and development builds:** click **Yardımcıyı kur** (Install helper). macOS asks for your administrator password **once**. This copies the helper to `/usr/local/libexec` and adds a single `sudoers` rule.

   [Here is exactly what each path does.](docs/SECURITY.md)
4. Enter each profile's password and click **Save**. IPsec profiles also need the pre-shared key, except "certificate + EAP" profiles, which have none. OpenVPN profiles need the `.ovpn` config, and a username and password only if the config contains `auth-user-pass`.
5. Connect. On the first SSL VPN or OpenConnect connection to a gateway you are shown its certificate digest. Check it, then trust it.

### The helper service (new in 0.8.0)

- **Upgrading from 0.7.x.** The first time the service runs, it removes the 0.7.x `sudoers` rule (`/etc/sudoers.d/multigate-vpn`), but only if the file is exactly what the app wrote, and then the old helper (`/usr/local/libexec/multigate-helper`). No password is needed. Files from 0.1.0 (`fortimenu`) are not touched.
- **Updates.** The helper is part of the app, so an update replaces both. macOS keeps your approval, and there is no separate **Update** step or password prompt for the helper.
- **Onar (Repair).** If the service is registered but does not answer, for example because the approval was turned off in System Settings or the helper inside the app was modified, the window shows **Onar**. It unregisters and registers the service again. If macOS withdrew the approval, allow it again in System Settings first.
- **Several users on one Mac** (new in 0.8.2). Every administrator account on the Mac can use the service. The helper records who opened each tunnel: the app lists only your own tunnels, and it cannot close another user's tunnel. Profile names are not kept apart per user, though: while another user has a tunnel open under the same profile id, yours does not connect, and the window says "Bu profil adıyla başka bir kullanıcının tüneli açık" (another user's tunnel is open under this profile name). This prevents mistakes; it is not a security boundary between administrators. Tunnels opened by an older helper have no owner and are visible to everyone. See [SECURITY.md](docs/SECURITY.md).

## Good to know

- **Ask for split tunnelling.** Two tunnels can only coexist if neither gateway pushes a default route. MultiGate VPN warns you when one does.
- **IPsec after a reconnect (fixed in 0.7.0).** In earlier versions, after a FortiGate dropped and the app reconnected, an IPsec tunnel could show as connected while its network was routed past the tunnel, so nothing behind it was reachable. Disconnecting every IPsec profile at once and connecting again fixes it there. From 0.7.0 the helper installs and checks these routes itself and repairs them while the tunnel is up.
- **Overlapping customer networks** cannot be reached through two tunnels at once. The app shows which subnets clash, and only one tunnel can carry traffic to them.
- **Updating to 0.8.2.** 0.8.2 changes the root helper. With the helper service, the update brings the new helper with it, but a service started by 0.8.0 or 0.8.1 keeps running the old helper while tunnels keep it busy. **Once after the update, disconnect every tunnel and wait 40 seconds**, then connect again. From 0.8.2 on, the service restarts with the new helper by itself after an update. On macOS 12 the window shows **Güncelle** (Update) and asks for your password once.
- **FortiOS 7.6.3 and later** are dropping SSL VPN tunnel mode in favour of IPsec. For gateways on those releases, use a **Fortinet IPsec** profile. IPsec support is new in 0.3. IKEv1 with XAuth, IKEv2 with the pre-shared key alone and IKEv2 with certificate + EAP have been tested against real FortiGates; IKEv2 with PSK + EAP has not yet. Please report what works and what does not.
- **Update strongSwan to 6.2.0 or later** (`brew upgrade strongswan`, with every IPsec tunnel disconnected). Earlier versions have a published flaw (CVE-2026-132811): in the IKEv2 modes with a username (EAP), someone who can intercept the connection can obtain a hash of your password and try to crack it offline. The app does not check the strongSwan version.
- **IPsec limits in 0.4:**
  - no FortiToken / OTP yet,
  - no client certificates. The client signs in with a pre-shared key plus XAuth (IKEv1) or EAP-MSCHAPv2 (IKEv2), with the pre-shared key alone (IKEv2, "PSK only"), or with EAP-MSCHAPv2 against a gateway that proves itself with a certificate (IKEv2, "certificate + EAP", new in 0.4). PSK only means everyone who has the key can connect, with no per-user login; use it only where the gateway is set up that way,
  - "certificate + EAP" accepts only a Let's Encrypt gateway certificate: it must chain to ISRG Root X1 or X2, which are built into the helper (the system keychain and other CAs are not used), and its subject must be exactly `CN=<server name>` (a wildcard such as `CN=*.example.com` does not match). The gateway must also send that subject DN as its IKE identity, which is what FortiGate does when its local ID is left empty (the default); if the FortiGate sends a domain name as its identity (`localid` set), the connection fails. The profile's server must be that domain name, not an IP address, and the username or local ID may not be the same as the server name. Revocation (CRL/OCSP) is not checked,
  - in the PSK modes the gateway must identify itself with the IP address you connect to. A gateway behind a modem or another router may send its inside address instead (`IDir '192.168.x.x' does not match to …` in the log). Since 0.8.14 the profile option **Ağ geçidinin kimliği farklı olabilir** (The gateway's identity may differ) accepts that identity; the pre-shared key is still checked. It is off by default and macOS only. IKEv1 has been tested against a strongSwan gateway and a real FortiGate; with IKEv2 it has not been tried yet,
  - older and stricter gateways (since 0.8.14, macOS only): IKEv1 with the pre-shared key alone (no XAuth), a separate phase 2 DH group, DH groups 17, 18 and 28 to 31, the local ID as a domain name, group name (Key ID) or e-mail address, and two extra cipher lists: **Geniş** (Wide: AES-192, SHA-384/512) and **Eski cihaz** (Old device: 3DES, MD5). 3DES, MD5 and DH group 2 are weak; use them only when the gateway offers nothing better. Single DES and DH group 1 are not supported. These were tested against a strongSwan gateway on Linux, not yet through the macOS kernel or a real gateway,
  - if the remote network is the same as the network your Mac is on (both `192.168.1.0/24`, for example), the tunnel is refused by default. Since 0.8.15 the profile option **Yerel ağımla çakışsa da tünele al** (Use the tunnel even if it overlaps my local network) sends those addresses to the remote side. While the tunnel is up you cannot reach devices on your own network (printer, NAS, a local DNS server); your router and the internet are meant to keep working, and the tunnel is taken down if the router's traffic would enter it. A remote device that has the same address as your router or your Mac (often `192.168.1.1`) cannot be reached. macOS only; tried with IKEv1 against a real FortiGate,
  - if FortiClient's own IPsec connection is up at the same time, both want UDP 500 and 4500 and the connection fails. Disconnect it in FortiClient first,
  - an IKEv2 tunnel is tied to the Mac's local address at connect time (since 0.8.9). Before, when another VPN app (WireGuard, FortiClient) opened its tunnel, strongSwan rebuilt every IKEv2 tunnel and they dropped for about 10 seconds. If you move to another network (the local address goes away), the tunnel is taken down within about 20 seconds and the app reconnects it. Since 0.8.12 this applies only to profiles with auto-reconnect on (and no one-time code); other IKEv2 profiles are not tied to the address and strongSwan follows the network change as before 0.8.9,
  - DNS servers pushed by the gateway are not applied (the same as the other engines). From 0.8.0 you can set them in the profile instead, see [Tunnel DNS](#tunnel-dns),
  - the gateway is reached over IPv4 only,
  - with a pre-shared key, the gateway must identify itself with the address you connect to. A FortiGate behind NAT, or one with its own local ID set, is not supported yet. With "certificate + EAP" the gateway identifies itself with its certificate's subject (`CN=<server name>`) instead,
  - one IPsec connection per gateway at a time. A profile is also refused while another IPsec profile is up whose server name equals this profile's username or local ID (or the other way round),
  - with IKEv2, FortiGate sends its split-tunnel networks in a way strongSwan does not read, so the tunnel becomes a full tunnel unless either the gateway's phase 2 local selector is set to those networks (`set src-subnet …` in `phase2-interface`) or you list them in the profile under **Networks through the tunnel** (with IKEv1 only one network can be listed there).
- SAML / SSO login is not supported yet, and neither are OpenConnect logins that need more than a password and one code.
- `wg-quick` applies a WireGuard config's `DNS =` line to every network service. Leave it out if you run other tunnels at the same time.
- **Automatic updates start with 0.7.0.** 0.7.0 is the first published release with the updater, so versions before it must be updated by hand once. With the helper service (macOS 13+, from 0.8.0) an update never asks for the administrator password. On the `sudo` path (macOS 12), an update that changes the root helper shows **Güncelle** (Update) in the profile window again and asks for the password once.
- **One copy at a time** (new in 0.7.1). Opening the app again brings the running copy's window to the front. If the running copy does not answer within a few seconds (it is frozen), it is closed and the new one takes its place.

### IPsec route protection

New in 0.8.2, macOS only. The networks of an IPsec tunnel come from the gateway. Before installing them, the helper compares them with the other tunnels that are up:

- **Left out:** a network that lies inside a /16 or narrower network another tunnel already carries, and a network that is exactly another tunnel's gateway address.
- **Installed, with a warning:** a network inside a wider (/8 to /15) network of another tunnel (the narrower route wins, whichever tunnel connected first), and a public network outside private address space.
- **Other gateways protected:** when this tunnel's networks cover another tunnel's gateway (for example, a full tunnel), the helper adds a route to that gateway through your router, so the other tunnel keeps working.
- **Installed networks stay:** a tunnel that connects later cannot take networks away from a tunnel that is already up.

These cases appear together as one warning in the profile window. The helper finds other tunnels' gateways in strongSwan, in the connections of the engines it started, in OpenVPN's log and in WireGuard (wireguard-go) interfaces. It cannot see the gateways of VPN apps built on Apple's NetworkExtension, such as the official WireGuard app or FortiClient. If a tunnel comes up later and its gateway lies under networks this tunnel already installed, that gateway gets no protection route. See [SECURITY.md](docs/SECURITY.md#known-trade-offs).

### Tunnel DNS

New in 0.8.0 on macOS, and in 0.8.2 on Windows (see [Tunnel DNS on Windows](#tunnel-dns-on-windows)). Only for **IPsec** profiles; the other engines are on the [roadmap](docs/ROADMAP.md).

The app does not apply DNS servers that a gateway sends (and FortiGate IKEv2 setups often send none), so names under the company's domain are resolved by your normal DNS. They may resolve to a public address or not at all. Tunnel DNS sends just those names to the company's DNS server, through the tunnel.

- **Fields.** In the profile window: **Tünel DNS'i: alan adları** (up to 8 domains, for example `corp.example.local`) and **DNS sunucusu** (one or two IPv4 addresses, for example `10.0.0.10`). Both are needed, or neither. Single-label domains (`corp`, `lan`) and internationalized (non-ASCII) domain names are not supported.
- **How it works.** When the tunnel is up, the helper writes one `/etc/resolver/<domain>` file per domain, with `nameserver` lines. macOS then asks that server for names ending in that domain; every other name is resolved as usual. When the tunnel goes down, the files are removed. Files left behind by a crash or a power cut are removed when the helper service next starts, or when an IPsec tunnel starts or stops.
- **Gateway name.** A domain may not cover the profile's own gateway name: with the gateway `vpn.example.com` you cannot add `example.com`, because reconnecting after a drop would ask a DNS server that is only reachable through the tunnel. `corp.example.local` is fine.
- **Server inside the tunnel.** If a DNS server is not inside the networks the tunnel carries, tunnel DNS is not set up and the log shows a warning. The tunnel itself stays up. From 0.8.2 this counts only networks the tunnel actually installed, not networks left to another tunnel.
- **Server check** (new in 0.8.1). Once the tunnel is up, the app sends one DNS query to each listed server, only if the route to it goes through the tunnel. If a server does not answer, or is not reached through the tunnel, the profile window shows a warning (a common cause: the address of a web server was entered instead of the DNS server). Since 0.8.8 the warning appears only after three failed tries a few seconds apart, and while it is shown the check runs again every 30 seconds; once the server answers, the warning goes away by itself.
- **Changes apply on the next connect.** Saving a connected profile does not rebuild its tunnel; disconnect and connect again. From 0.8.1 the window says so when you save.
- **Other files are left alone.** Each file starts with a marker line (`# multigate-vpn <profile>`). A file in `/etc/resolver` without this profile's marker, written by you, another program or another profile, is not changed; the log shows a warning instead.
- **Checking.** `scutil --dns` lists the active resolvers. `dig` and `nslookup` do not use `/etc/resolver`, so test with `dscacheutil -q host -a name <name>` or `ping`.

#### Tunnel DNS on Windows

New in 0.8.2. **Not yet tried through a real tunnel**: in a virtual machine it was only checked that Windows reads the rules back (`Get-VpnConnectionTrigger -ConnectionName MultiGate-<profile id>`).

- **Same fields** as on macOS, for IPsec profiles.
- **How it works.** The app writes the domains and servers into the profile's VPN entry in your own phone book, as NRPT rules. Windows applies them while the tunnel is up and removes them when it goes down. No administrator rights are needed.
- **Same domain in two profiles.** The profile that connects first uses it; the other profile shows a warning.
- **Server inside the tunnel.** Once connected, the app checks that the route to every DNS server goes through the tunnel. If one does not, it clears the rules and **disconnects** with an error, so that internal names are never sent outside the tunnel. Correct the server, or remove the tunnel DNS settings. The DNS query probe from 0.8.1 runs only on macOS.
- **Checking.** `Get-DnsClientNrptPolicy` in PowerShell lists the active NRPT rules while the tunnel is up.

### OpenVPN limits

OpenVPN support is new in 0.6.0 on macOS and in 0.7.0 on Windows. It has **not been tested against a production OpenVPN server yet**. On macOS it needs Homebrew's OpenVPN 2.7 or later (`brew install openvpn`; the helper looks for `openvpn` in `/opt/homebrew/sbin` and `/opt/homebrew/opt/openvpn/sbin`, or the `/usr/local` equivalents on Intel Macs). On Windows it needs the official OpenVPN Community client, see [OpenVPN on Windows](#openvpn-on-windows). The config is checked when you save the profile, so a refused line is reported right away.

The rules below apply on both platforms unless a bullet says otherwise.

- **Client options only.** Every line must be on an allow-list of client options. Options that run commands, load plugins or take a file path are refused: `up`, `down`, `route-up`, `script-security`, `plugin`, `config`, `log`, `status`, `management`, `http-proxy` and others. `cipher none` and `auth none` are refused as well. Unknown options are refused too.
- **Inline certificates and keys.** `ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `tls-crypt-v2` and `extra-certs` are accepted only as inline blocks (`<ca>` … `</ca>`), not as file names. If your config says `ca ca.crt`, paste the file's content into a `<ca>` block instead.
- **No passphrase-protected private keys.** Use a config with an unencrypted key.
- **`dev tun` only.** TAP (`dev tap`) is not supported.
- **No compression.** Only `compress stub`, `compress stub-v2`, `comp-lzo no` and `allow-compression no` are accepted.
- **Username and password** go into the profile, not the config: `auth-user-pass` must stand alone (no file name), and inline `<auth-user-pass>` blocks are refused. A wrong password ends the attempt instead of retrying. One-time codes (`static-challenge`) are not supported.
- **Generated profiles.** Common extra lines from OpenVPN Access Server and install scripts (`setenv opt …`, `setenv FORWARD_COMPATIBLE 1`, `block-outside-dns`, `auth-retry interact`, `user nobody`, `group nogroup`) are accepted and ignored. Other `setenv` lines and `<connection>` blocks are refused; delete them before saving (a `<connection>` block can be replaced with plain `remote host port proto` lines).
- **DNS on macOS: pushed DNS is not applied.** The helper starts OpenVPN with `--dns-updown disable`, because OpenVPN's macOS DNS script can overwrite the DNS of your primary network service when it cannot set up split DNS, which would break other tunnels.
- **DNS on Windows: only the old form is applied.** A DNS server pushed as `dhcp-option DNS …` is set on that tunnel's own adapter only. Pushed `block-outside-dns` and the newer `dns …` options are ignored, because they would send all name lookups to one tunnel and break the others. The cost: split DNS through `dns … resolve-domains` does not work either.
- **Full tunnel.** If the server pushes `redirect-gateway`, all your traffic goes through that tunnel. On macOS the app shows its full-tunnel warning; on Windows there is no route analysis yet, so there is no warning.

## Windows (in development)

The Windows version is a preview. The installers on the Releases page are not code-signed, so SmartScreen warns before installing. This is what it does today:

- **Two profile types.** Fortinet IPsec profiles with **IKEv2 certificate + EAP** (EAP-MSCHAPv2), the first template in the [FortiGate setup guide](docs/FORTIGATE.md), and **OpenVPN** profiles (new in 0.7.0, see [below](#openvpn-on-windows)). The profile window lists only these types on Windows. Fortinet SSL VPN is not planned for Windows. OpenConnect, WireGuard, IKEv1 and IKEv2 "PSK only" are not available on Windows yet; they may come later.

### Fortinet IPsec on Windows

- **Windows' own IKEv2 client.** The tunnel is set up by the IKEv2 client built into Windows (the RAS API), not by strongSwan. No administrator rights, no root helper and no sudoers rule are involved.
- **One process per tunnel.** The app starts its own `.exe` once per tunnel, in a `--ras-tunnel` mode. That process hangs up the connection when its stdin closes, so tunnels do not outlive the app, the same as on macOS. The same profile cannot be connected twice.
- **x64 installer on ARM64 Windows** (new in 0.8.11). When the x64 build runs under emulation on ARM64 Windows, Windows rejects the EAP login (RAS error 691), although the same code built for ARM64 connects. So the x64 installer carries a native ARM64 copy of the app (`arm64\multigate-vpn-arm64.exe`), and on ARM64 Windows the x64 app starts that copy as the tunnel process. One installer then works on both Intel/AMD and ARM PCs. The ARM64 installer is still published. Tried in a Windows 11 ARM virtual machine; the x64 installer has not been tried on an Intel/AMD PC yet.
- **Fixed encryption:** AES-GCM 128, SHA-256, DH group 14, PFS group 14. The profile's DH group and PFS settings are not used. The FortiGate template accepts these values.
- **Split tunnel from the gateway.** The traffic selectors the gateway sends become routes. The profile's **Networks through the tunnel** list is not used on Windows, so the gateway's phase 2 `src-subnet` must be set (the template does this).
- **VPN entries.** Each profile gets an entry named `MultiGate-<profile id>` in your own phone book (`%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk`). It shows up in Windows' VPN settings. Deleting the profile in the app deletes the entry.
- **Password** is kept in Windows Credential Manager and handed to the tunnel process on stdin, never as an argument.
- **Disconnects** are detected through Windows' RAS disconnect notification, with a status check every 3 seconds as a fallback. A wrong password (RAS error 645) stops the automatic retries.
- **Tunnel DNS** (new in 0.8.2, not yet tried through a real tunnel) through NRPT rules in the VPN entry; see [Tunnel DNS on Windows](#tunnel-dns-on-windows).

**Tested:** in a Windows 11 ARM virtual machine, connected to two real FortiGates (two different gateways) at the same time. The split routes were correct and traffic passed.

### OpenVPN on Windows

New in 0.7.0. The same config rules apply as on macOS (see [OpenVPN limits](#openvpn-limits)).

- **Install OpenVPN yourself.** The app needs the official OpenVPN Community client, version 2.7 or later, from <https://openvpn.net/community-downloads/>. Keep **OpenVPN Interactive Service** selected in the installer. The app does not download or install OpenVPN. If it is missing or too old, the profile shows a note and a button that opens the download page.
- **No administrator rights for the app.** OpenVPN's Interactive Service, which runs as SYSTEM, sets up the adapter, routes and DNS. `openvpn.exe` itself runs under your account. The service only accepts a config from outside its own config folder if your account is in the **Administrators** or **OpenVPN Administrators** group. If it is not, the window shows **OpenVPN için yetki ver** (Authorize OpenVPN): after you confirm a short explanation, one administrator prompt (UAC) adds your account to "OpenVPN Administrators" and creates the group if needed. After that no prompt is needed. Every program running under your account can then start OpenVPN tunnels without a prompt, and the membership stays if you uninstall the app; see [SECURITY.md](docs/SECURITY.md) for how to undo it. If Windows does not see the new membership, sign out and back in.
- **Several tunnels at once.** Each tunnel gets its own adapter (OpenVPN's Data Channel Offload adapter by default), so several OpenVPN tunnels, and IPsec tunnels next to them, can be up at the same time.
- **Secrets.** The config (private key included) and the password are kept in Windows Credential Manager. A long config is split into several entries, because one entry holds about 2.5 KB. The password is never written to disk: the app gives it to OpenVPN through OpenVPN's local management connection.
- **Config file.** OpenVPN needs the config as a file. The app writes the filtered config to `%LOCALAPPDATA%\MultiGate VPN\ovpn\`, accessible only to your account and SYSTEM, and deletes it as soon as OpenVPN has read it, normally within a few seconds.
- **Tunnels do not outlive the app.** When the app quits or crashes, its tunnels go down, as on macOS. If only a tunnel's own process is killed, `openvpn.exe` can stay up for a moment; the app closes it when it notices, at its next start, or when the next OpenVPN tunnel starts.
- **A wrong password** ends the attempt instead of retrying.

**Tested:** in a Windows 11 ARM virtual machine against a test OpenVPN server: connect, disconnect, a wrong password, and two OpenVPN tunnels at the same time. These tests did not go through the app's window.

### Not done or not tested yet on Windows

- the app's Windows interface has been tried only in a virtual machine, driven remotely, not by hand on a real PC,
- OpenVPN on Windows has not been tried against a production OpenVPN server,
- the one-time group setup for an account that is not an administrator has not been tried,
- tunnel DNS (NRPT rules) has not been tried through a real tunnel, and Windows has no DNS query probe (only the route check),
- there is no route-conflict analysis on Windows, so there is no full-tunnel or overlap warning,
- FortiClient profile import is macOS-only,
- the installers are not code-signed, and the x64 installer has not been tried yet.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE). openfortivpn (GPLv3), strongSwan (GPLv2 or later) and OpenVPN (GPLv2) are separate programs. They are installed by the user, not bundled, and MultiGate VPN only runs them as external processes.

## Disclaimer

MultiGate VPN is an independent open-source project. It is **not affiliated with, endorsed by, or supported by Fortinet, Inc.** Fortinet, FortiGate, FortiClient and FortiToken are trademarks of Fortinet, Inc. They are used here only to describe compatibility. OpenVPN is a registered trademark of OpenVPN Inc., and the other product names mentioned (Cisco AnyConnect, Palo Alto GlobalProtect and others) belong to their owners; MultiGate VPN is not affiliated with any of them.
