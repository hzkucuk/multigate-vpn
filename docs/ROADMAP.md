# Roadmap

## Near term
- [ ] Field testing: Fortinet IPsec with IKEv2 PSK + EAP, OpenConnect and WireGuard (0.2) and OpenVPN (0.6.0) have not been tried against real gateways yet. Reports are welcome.
- [ ] Signed and notarized `.dmg` release, and a Homebrew cask
- [ ] Privileged helper through `SMAppService` instead of a sudoers rule
- [ ] SAML / SSO login (openfortivpn `--saml-login`)
- [ ] Per-profile options: DNS servers and search domains, extra routes, a custom `pppd` interface name
- [ ] Launch at login, and auto-reconnect
- [ ] OpenConnect: multi-step logins and SAML (`--external-browser`)
- [ ] WireGuard: show the latest handshake, and import QR codes
- [ ] Fortinet IPsec: FortiToken / OTP, client certificates, and gateways that identify themselves with a domain name (FortiGate `localid` set) in certificate + EAP mode
- [ ] Per-tunnel DNS (scoped resolvers) instead of `wg-quick`'s global DNS, also used for the DNS servers IPsec gateways send

## More VPN protocols
The connection manager will become a pluggable backend (see [ARCHITECTURE.md](ARCHITECTURE.md#adding-another-engine)).

| Backend | Covers | Engine | Status |
|---|---|---|---|
| Fortinet SSL VPN | FortiGate SSL VPN | openfortivpn | tested against real gateways |
| Fortinet IPsec | FortiGate dial-up IPsec (IKEv1 with PSK + XAuth, IKEv2 with PSK + EAP, certificate + EAP or PSK only) | strongSwan (`charon`) | implemented in 0.3 (certificate + EAP in 0.4); IKEv1 XAuth, IKEv2 PSK only and IKEv2 certificate + EAP tested against real FortiGates, IKEv2 PSK + EAP not yet tested |
| OpenConnect | Cisco AnyConnect / ASA / FTD, Palo Alto GlobalProtect, Ivanti (Pulse) Connect Secure, Juniper, F5, Array | [OpenConnect](https://www.infradead.org/openconnect/) | implemented in 0.2, not yet tested against real servers |
| WireGuard | `.conf` profiles | `wg-quick` + `wireguard-go` | implemented in 0.2, not yet tested against real servers |
| OpenVPN | `.ovpn` profiles (inline certificates, client options from an allow-list) | OpenVPN 2.7 (Homebrew) | implemented in 0.6.0 on macOS, not yet tested against real servers; Windows and Linux planned |

Every backend gets what the app already does for Fortinet SSL VPN: several simultaneous tunnels, menu bar control, Keychain secrets, and route-conflict detection.

## Platforms
macOS is available today. The other platforms come in this order, and all of them will share one version number.

1. **Windows** (in development, first release coming soon), **IPsec first**. The Tauri UI and the Rust core run on Windows. The tunnel is set up by Windows' built-in IKEv2 client (RAS API), one tunnel process per profile, with no administrator rights (see [ARCHITECTURE.md](ARCHITECTURE.md#windows-in-development)). Today only Fortinet IPsec **IKEv2 certificate + EAP** profiles connect, the template from the [FortiGate setup guide](FORTIGATE.md). Two tunnels to two different real FortiGates have been up at the same time in a Windows 11 ARM virtual machine, with correct split routes.
   - [ ] Try the Windows interface (window, notification area icon) by hand
   - [ ] Route-conflict analysis on Windows
   - [ ] Signed NSIS installer and the first release
   - [ ] Later: IKEv2 PSK only and IKEv1, OpenConnect and WireGuard (both have Windows builds)
   - [ ] OpenVPN on Windows. Unlike the built-in IKEv2 client, OpenVPN needs administrator rights to set up its interface and routes, so this needs a privileged service first.

   Fortinet is retiring SSL VPN tunnel mode (FortiOS 7.6.3 and later), and openfortivpn does not run on Windows, so Fortinet SSL VPN is **not planned** for Windows; FortiGate connections there use IPsec.
2. **Android and iPhone** (under consideration). No work has started. Both systems allow only one active VPN at a time, so the main feature, several tunnels at once, cannot work there; a mobile version would be a companion app that manages the same IPsec profiles and connects one at a time.
3. **Linux** (planned, last). openfortivpn, strongSwan, OpenConnect, OpenVPN and WireGuard all run there natively. The work is replacing `netstat`/`ifconfig` parsing with netlink, storing secrets in the Secret Service API, and handling privilege with polkit.

- **Mac App Store.** App Store rules require the sandbox and the Network Extension framework for VPN apps. That would mean a Rust packet-tunnel provider.
