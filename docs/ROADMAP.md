# Roadmap

## Near term
- [ ] Signed and notarized `.dmg` release, and a Homebrew cask
- [ ] Privileged helper through `SMAppService` instead of a sudoers rule
- [ ] SAML / SSO login (openfortivpn `--saml-login`)
- [ ] Per-profile options: DNS servers and search domains, extra routes, a custom `pppd` interface name
- [ ] Launch at login, and auto-reconnect
- [ ] OpenConnect: multi-step logins and SAML (`--external-browser`)
- [ ] WireGuard: show the latest handshake, and import QR codes
- [ ] Per-tunnel DNS (scoped resolvers) instead of `wg-quick`'s global DNS

## More VPN protocols
The connection manager will become a pluggable backend (see [ARCHITECTURE.md](ARCHITECTURE.md#adding-other-vpn-protocols)).

| Backend | Covers | Engine |
|---|---|---|
| Fortinet SSL VPN | FortiGate SSL VPN | openfortivpn ✅ |
| OpenConnect | Cisco AnyConnect / ASA / FTD, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5, Array | [OpenConnect](https://www.infradead.org/openconnect/) ✅ (0.2) |
| WireGuard | `.conf` profiles | `wg-quick` + `wireguard-go` ✅ (0.2) |
| Fortinet IPsec | FortiGate dial-up IPsec (IKEv1/IKEv2 with XAuth) | strongSwan (`charon`) |
| OpenVPN | `.ovpn` profiles | OpenVPN 2.6 |

Every backend gets what the app already does for Fortinet: several simultaneous tunnels, menu bar control, Keychain passwords, and route-conflict detection.

## Platforms
- **Linux.** openfortivpn, OpenConnect, OpenVPN and WireGuard all run there natively. The work is replacing `netstat`/`ifconfig` parsing with netlink, storing secrets in the Secret Service API, and handling privilege with polkit.
- **Windows.** The Tauri UI and the Rust core port as they are. openfortivpn does not support Windows, so the Fortinet SSL backend needs a native Rust implementation of the protocol (HTTPS login, then PPP over TLS) on top of the [Wintun](https://www.wintun.net/) driver. OpenConnect, OpenVPN and WireGuard already have Windows builds and can be supervised the same way as on macOS.
- **Mac App Store.** App Store rules require the sandbox and the Network Extension framework for VPN apps. That would mean a Rust packet-tunnel provider. It shares the protocol work with the Windows port.
