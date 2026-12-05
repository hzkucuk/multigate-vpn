# Roadmap

## Near term
- [ ] Signed and notarized `.dmg` release, and a Homebrew cask
- [ ] Privileged helper through `SMAppService` instead of a sudoers rule
- [ ] SAML / SSO login (openfortivpn `--saml-login`)
- [ ] Per-profile options: DNS servers and search domains, extra routes, a custom `pppd` interface name
- [ ] Launch at login, and auto-reconnect

## More VPN protocols
The connection manager will become a pluggable backend (see [ARCHITECTURE.md](ARCHITECTURE.md#adding-other-vpn-protocols)).

| Backend | Covers | Engine |
|---|---|---|
| Fortinet SSL VPN | FortiGate SSL VPN | openfortivpn ✅ |
| Fortinet IPsec | FortiGate dial-up IPsec (IKEv1/IKEv2 with XAuth) | strongSwan (`charon`) |
| OpenConnect | Cisco AnyConnect / ASA / FTD, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5, Array, and Fortinet as an alternative engine | [OpenConnect](https://www.infradead.org/openconnect/) |
| OpenVPN | `.ovpn` profiles | OpenVPN 2.6 |
| WireGuard | `.conf` profiles | `wireguard-go` + `wg` |

Every backend inherits what the app already does: several simultaneous tunnels, menu bar control, Keychain passwords, and route-conflict detection.

## Platforms
- **Linux.** openfortivpn, OpenConnect, OpenVPN and WireGuard all run there natively. The work is replacing `netstat`/`ifconfig` parsing with netlink, storing secrets in the Secret Service API, and handling privilege with polkit.
- **Windows.** The Tauri UI and the Rust core port as they are. openfortivpn does not support Windows, so the Fortinet SSL backend needs a native Rust implementation of the protocol (HTTPS login, then PPP over TLS) on top of the [Wintun](https://www.wintun.net/) driver. OpenConnect, OpenVPN and WireGuard already have Windows builds and can be supervised the same way as on macOS.
- **Mac App Store.** App Store rules require the sandbox and the Network Extension framework for VPN apps. That would mean a Rust packet-tunnel provider. It shares the protocol work with the Windows port.
