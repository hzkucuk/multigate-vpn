# Roadmap

## Near term
- [ ] Field testing: Fortinet IPsec with IKEv2 PSK + EAP, OpenConnect and WireGuard (0.2) and OpenVPN (0.6.0 on macOS, 0.7.0 on Windows) have not been tried against real gateways yet. On Windows, OpenVPN has only been tried against a test server in a virtual machine. Reports are welcome.
- [x] Signed and notarized `.dmg` release (0.7.0)
- [ ] Homebrew cask
- [x] Privileged helper through `SMAppService` instead of a sudoers rule (0.8.0, macOS 13+; see the [design note](design/0.8.0-privileged-daemon.md))
- [ ] Helper service: per-user scoping. Today every administrator account can use the service, and `status` and `disconnect` see every user's tunnels. Record the caller's uid with each tunnel and limit both commands to it.
- [ ] Helper service: field test on macOS 13 and 14 and on an Intel Mac (the tests so far ran on macOS 27.2, Apple Silicon), and an update from 0.8.0 to a later version through the updater
- [ ] IPsec routes: refuse gateway selectors that fall inside another tunnel's routes or cover another tunnel's gateway (see SECURITY.md, "Routes announced by an IPsec gateway")
- [ ] Updater: check the installed bundle's version against `latest.json`, so an older signed release cannot be installed as a newer one
- [ ] 0.9.0: drop the `sudo` path and require macOS 13. First check that the updater does not offer 0.9.0 to macOS 12.
- [ ] SAML / SSO login (openfortivpn `--saml-login`)
- [ ] Per-profile options: extra routes, a custom `pppd` interface name (DNS servers and domains: done for IPsec on macOS in 0.8.0, see below)
- [ ] Launch at login, and auto-reconnect
- [ ] OpenConnect: multi-step logins and SAML (`--external-browser`)
- [ ] WireGuard: show the latest handshake, and import QR codes
- [ ] Fortinet IPsec: FortiToken / OTP, client certificates, and gateways that identify themselves with a domain name (FortiGate `localid` set) in certificate + EAP mode
- [x] Tunnel DNS (split DNS through `/etc/resolver`) for IPsec profiles on macOS (0.8.0)
- [ ] Tunnel DNS for OpenVPN, WireGuard (instead of `wg-quick`'s global DNS) and OpenConnect on macOS
- [ ] Tunnel DNS on Windows, through NRPT rules
- [ ] Apply the DNS servers and domains that gateways send, through the same mechanism

## More VPN protocols
The connection manager will become a pluggable backend (see [ARCHITECTURE.md](ARCHITECTURE.md#adding-another-engine)).

| Backend | Covers | Engine | Status |
|---|---|---|---|
| Fortinet SSL VPN | FortiGate SSL VPN | openfortivpn | tested against real gateways |
| Fortinet IPsec | FortiGate dial-up IPsec (IKEv1 with PSK + XAuth, IKEv2 with PSK + EAP, certificate + EAP or PSK only) | strongSwan (`charon`) | implemented in 0.3 (certificate + EAP in 0.4); IKEv1 XAuth, IKEv2 PSK only and IKEv2 certificate + EAP tested against real FortiGates, IKEv2 PSK + EAP not yet tested |
| OpenConnect | Cisco AnyConnect / ASA / FTD, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5, Array | [OpenConnect](https://www.infradead.org/openconnect/) | implemented in 0.2, not yet tested against real servers |
| WireGuard | `.conf` profiles | `wg-quick` + `wireguard-go` | implemented in 0.2, not yet tested against real servers |
| OpenVPN | `.ovpn` profiles (inline certificates, client options from an allow-list) | OpenVPN 2.7 (Homebrew on macOS, OpenVPN Community with its Interactive Service on Windows) | implemented in 0.6.0 on macOS, not yet tested against real servers; implemented in 0.7.0 on Windows, tested only against a test server in a virtual machine; Linux next |

Every backend gets what the app already does for Fortinet SSL VPN: several simultaneous tunnels, menu bar control, Keychain secrets, and route-conflict detection (macOS only for now).

## Platforms
macOS is available today. The other platforms come in this order, and all of them will share one version number.

1. **Windows** (in development, first release coming soon). The Tauri UI and the Rust core run on Windows, one tunnel process per profile, and the app itself needs no administrator rights (see [ARCHITECTURE.md](ARCHITECTURE.md#windows-in-development)). Two profile types connect today:
   - Fortinet IPsec **IKEv2 certificate + EAP**, the template from the [FortiGate setup guide](FORTIGATE.md), through Windows' built-in IKEv2 client (RAS API). Two tunnels to two different real FortiGates have been up at the same time in a Windows 11 ARM virtual machine, with correct split routes.
   - **OpenVPN** (new in 0.7.0), through the Interactive Service of the official OpenVPN Community client (2.7 or later), which the user installs. Tested in a Windows 11 ARM virtual machine against a test server: connect, disconnect, wrong password, two tunnels at once.

   - [x] OpenVPN on Windows (0.7.0, limited testing so far)
   - [ ] Try the Windows interface (window, notification area icon) by hand, including OpenVPN profiles
   - [ ] OpenVPN on Windows against a production server, and the one-time group setup on an account that is not an administrator
   - [ ] Route-conflict analysis on Windows
   - [ ] Signed NSIS installer and the first release
   - [ ] Later: IKEv2 PSK only and IKEv1, OpenConnect and WireGuard (both have Windows builds)

   Fortinet is retiring SSL VPN tunnel mode (FortiOS 7.6.3 and later), and openfortivpn does not run on Windows, so Fortinet SSL VPN is **not planned** for Windows; FortiGate connections there use IPsec.
2. **Android and iPhone** (under consideration). No work has started. Both systems allow only one active VPN at a time, so the main feature, several tunnels at once, cannot work there; a mobile version would be a companion app that manages the same IPsec profiles and connects one at a time.
3. **Linux** (planned, last). openfortivpn, strongSwan, OpenConnect, OpenVPN and WireGuard all run there natively. The work is replacing `netstat`/`ifconfig` parsing with netlink, storing secrets in the Secret Service API, and handling privilege with polkit.

- **Mac App Store.** App Store rules require the sandbox and the Network Extension framework for VPN apps. That would mean a Rust packet-tunnel provider.
