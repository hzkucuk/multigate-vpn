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
| Fortinet IPsec | FortiGate dial-up IPsec (IKEv1 with PSK + XAuth, IKEv2 with PSK + EAP or PSK only) | strongSwan (`charon`) | implemented in 0.3; IKEv1 XAuth and IKEv2 PSK only tested against real FortiGates, IKEv2 EAP not yet tested |
| OpenConnect | Cisco AnyConnect / ASA / FTD, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5, Array | [OpenConnect](https://www.infradead.org/openconnect/) | implemented in 0.2, not yet tested against real servers |
| WireGuard | `.conf` profiles | `wg-quick` + `wireguard-go` | implemented in 0.2, not yet tested against real servers |
| OpenVPN | `.ovpn` profiles | OpenVPN 2.6 | planned |

Every backend gets what the app already does for Fortinet SSL VPN: several simultaneous tunnels, menu bar control, Keychain secrets, and route-conflict detection.

## Platforms
macOS is available today. The other platforms come in this order, and all of them will share one version number.

1. **Windows** (planned, next), **IPsec first**. The Tauri UI and the Rust core port as they are. Fortinet is retiring SSL VPN tunnel mode (FortiOS 7.6.3 and later), and openfortivpn does not run on Windows, so Fortinet SSL VPN is **not planned** for Windows; FortiGate connections there will use IPsec. Whether that goes through Windows' built-in IKEv2 client or a strongSwan build is still open and needs a prototype against a real FortiGate. WireGuard and OpenConnect already have Windows builds and can be supervised the same way as on macOS.
2. **Android and iPhone** (under consideration). No work has started. Both systems allow only one active VPN at a time, so the main feature, several tunnels at once, cannot work there; a mobile version would be a companion app that manages the same IPsec profiles and connects one at a time.
3. **Linux** (planned, last). openfortivpn, strongSwan, OpenConnect, OpenVPN and WireGuard all run there natively. The work is replacing `netstat`/`ifconfig` parsing with netlink, storing secrets in the Secret Service API, and handling privilege with polkit.

- **Mac App Store.** App Store rules require the sandbox and the Network Extension framework for VPN apps. That would mean a Rust packet-tunnel provider. It shares the protocol work with the Windows port.
