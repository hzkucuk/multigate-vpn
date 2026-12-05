# Roadmap

## Near term
- [ ] Field testing: Fortinet IPsec (0.3), OpenConnect and WireGuard (0.2) have not been tried against real gateways yet. Reports are welcome.
- [ ] Signed and notarized `.dmg` release, and a Homebrew cask
- [ ] Privileged helper through `SMAppService` instead of a sudoers rule
- [ ] SAML / SSO login (openfortivpn `--saml-login`)
- [ ] Per-profile options: DNS servers and search domains, extra routes, a custom `pppd` interface name
- [ ] Launch at login, and auto-reconnect
- [ ] OpenConnect: multi-step logins and SAML (`--external-browser`)
- [ ] WireGuard: show the latest handshake, and import QR codes
- [ ] Fortinet IPsec: FortiToken / OTP, and certificate authentication
- [ ] Per-tunnel DNS (scoped resolvers) instead of `wg-quick`'s global DNS, also used for the DNS servers IPsec gateways send

## More VPN protocols
The connection manager will become a pluggable backend (see [ARCHITECTURE.md](ARCHITECTURE.md#adding-another-engine)).

| Backend | Covers | Engine | Status |
|---|---|---|---|
| Fortinet SSL VPN | FortiGate SSL VPN | openfortivpn | tested against real gateways |
| Fortinet IPsec | FortiGate dial-up IPsec (IKEv1 with PSK + XAuth, IKEv2 with PSK + EAP) | strongSwan (`charon`) | implemented in 0.3; IKEv1 XAuth tested against a real FortiGate, IKEv2 EAP not yet tested |
| OpenConnect | Cisco AnyConnect / ASA / FTD, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5, Array | [OpenConnect](https://www.infradead.org/openconnect/) | implemented in 0.2, not yet tested against real servers |
| WireGuard | `.conf` profiles | `wg-quick` + `wireguard-go` | implemented in 0.2, not yet tested against real servers |
| OpenVPN | `.ovpn` profiles | OpenVPN 2.6 | planned |

Every backend gets what the app already does for Fortinet SSL VPN: several simultaneous tunnels, menu bar control, Keychain secrets, and route-conflict detection.

## Platforms
macOS is available today. The other platforms come in this order, and all of them will share one version number.

1. **Linux** (planned, next). openfortivpn, strongSwan, OpenConnect, OpenVPN and WireGuard all run there natively. The work is replacing `netstat`/`ifconfig` parsing with netlink, storing secrets in the Secret Service API, and handling privilege with polkit.
2. **Windows** (planned, after Linux). The Tauri UI and the Rust core port as they are. openfortivpn does not support Windows, so the Fortinet SSL backend needs a native Rust implementation of the protocol (HTTPS login, then PPP over TLS) on top of the [Wintun](https://www.wintun.net/) driver. OpenConnect, OpenVPN and WireGuard already have Windows builds and can be supervised the same way as on macOS. How IPsec will work on Windows is still open.
3. **Android** (under consideration). No work has started.

- **Mac App Store.** App Store rules require the sandbox and the Network Extension framework for VPN apps. That would mean a Rust packet-tunnel provider. It shares the protocol work with the Windows port.
