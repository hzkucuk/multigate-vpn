# FortiGate setup guide

MultiGate VPN includes a page that helps you set up a FortiGate for dial-up IPsec. You pick a template and enter your own values. The page then generates two things:

- the FortiGate CLI commands to paste into the CLI Console or an SSH session,
- the profile settings to choose on the client side.

The page is in the profile window: click **FortiGate kurulum rehberi** (FortiGate setup guide) at the bottom of the sidebar. Like the rest of the interface, the page is in Turkish. The commands are generated locally in the page and are not sent anywhere.

The generated settings are based on configurations tried on FortiGates running FortiOS 7.4. Back up the FortiGate configuration before you apply them.

## Templates

| Template | Who signs in | Choose it when |
|---|---|---|
| **IKEv2 · certificate + EAP** (recommended) | Each user with their own username and password. The gateway proves itself with a Let's Encrypt certificate. | You can give the gateway a public DNS name and a certificate. This is the template for Windows' built-in IKEv2 client, and MultiGate VPN on macOS supports it from 0.4. |
| **IKEv2 · PSK only** | No username. Everyone uses one shared, long key. | You cannot give the gateway a public DNS name and certificate, and can accept that there are no personal accounts and no way to revoke a single user. |
| **IKEv2 · PSK + EAP** | The gateway with the shared key, each user with their own username and password. | You want per-user logins without a certificate. Windows' built-in client does not support this combination. |
| **IKEv1 · PSK + XAuth** (legacy) | Shared key plus each user's username and password. | You need to match an existing FortiClient setup. For new setups, choose one of the IKEv2 templates. |

Several templates can run side by side on one FortiGate, as long as the tunnels have different names. For example, "certificate + EAP" for Windows and macOS users and "PSK only" for a group that has no personal accounts. Each template has its own default tunnel name and address pool for this reason (see below).

### Platform status

These are the values the guide shows for each template.

| Template | macOS | Windows | iPhone | Android |
|---|---|---|---|---|
| IKEv2 · certificate + EAP | tested | tested | under consideration | under consideration |
| IKEv2 · PSK only | tested | not supported by the platform's client | under consideration | under consideration |
| IKEv2 · PSK + EAP | coded, not yet tested | not supported by the platform's client | under consideration | under consideration |
| IKEv1 · PSK + XAuth | tested | not supported by the platform's client | under consideration | under consideration |

- **tested**: tried against a real FortiGate.
- **coded, not yet tested**: MultiGate VPN supports the settings, but they have not been tried against a real FortiGate. Field reports are welcome.
- **planned**: not available yet.
- **under consideration**: no work has started; see the [roadmap](ROADMAP.md).
- **not supported by the platform's client**: the VPN client built into that operating system cannot do it.

About Windows: "tested" means the FortiGate side of the certificate + EAP template has been tested with **Windows' own IKEv2 client**. The Windows version of MultiGate VPN is in development and not released yet. It drives that same built-in client and supports only this template. In a Windows 11 ARM virtual machine it has been connected to two FortiGates at the same time, with split tunnelling. It uses fixed proposals (AES-GCM 128, SHA-256, DH group 14, PFS group 14), which the commands below accept, and takes the split networks from the phase 2 `src-subnet`; the profile's network list is not used there. See [ARCHITECTURE.md](ARCHITECTURE.md#windows-in-development) and the [roadmap](ROADMAP.md).

About macOS: MultiGate VPN 0.4 supports the certificate + EAP template, so the same FortiGate tunnel can serve both Windows and macOS. It has been tested with two FortiGates on FortiOS 7.4 (Let's Encrypt certificates, EAP-MSCHAPv2, local users) connected at the same time, with split tunnelling. The gateway's certificate must be a Let's Encrypt certificate whose subject is exactly `CN=<the domain name you connect to>`, and the FortiGate's phase 1 `localid` must be left empty (see [Let's Encrypt certificate](#lets-encrypt-certificate)).

## Values

| Field | Example | Notes |
|---|---|---|
| Tunnel name | `mg-eap` | At most 15 characters (a FortiGate limit). Letters, digits, `_`, `.`, `-`. |
| WAN interface | `wan1` | The interface the tunnel listens on. |
| LAN interface | `internal` | Destination interface of the firewall policy. |
| Domain name | `vpn.example.com` | Its A record must point to the WAN IP. Clients connect with this name. Required for certificate + EAP, optional for the others. |
| Certificate name | `vpn-letsencrypt` | Certificate + EAP only. |
| Let's Encrypt e-mail | `it@example.com` | Certificate + EAP only. |
| User group | `VPN-Users` | Not used by "PSK only". |
| Address pool, start and end | `10.250.10.1` – `10.250.10.50` | At most 1000 addresses. Must not overlap the company network or the pools of other VPNs, and must not lie inside the network that goes through the tunnel. |
| Network through the tunnel | `10.10.0.0/24` | Only this network goes into the tunnel (split tunnel). Host bits must be zero. |
| Destination address object | `all` | The destination of the firewall policy. Where possible, use a group of only the servers that are needed. |
| Services | `"HTTPS" "RDP" "PING"` | In double quotes, separated by spaces. |

Default tunnel names and address pools per template. When you switch templates, the page swaps these in unless you have changed them:

| Template | Tunnel name | Address pool |
|---|---|---|
| certificate + EAP | `mg-eap` | `10.250.10.1` – `10.250.10.50` |
| PSK only | `mg-psk` | `10.250.11.1` – `10.250.11.50` |
| PSK + EAP | `mg-pskeap` | `10.250.12.1` – `10.250.12.50` |
| IKEv1 XAuth | `mg-xauth` | `10.250.13.1` – `10.250.13.50` |

The PSK templates use a 40-character pre-shared key generated in the page with the browser's cryptographic random number generator. It contains only letters and digits, so it is safe to paste into the CLI. **Yenisini üret** (Generate a new one) replaces it.

The page refuses quotes, spaces and line breaks in names, because the output is pasted straight into the FortiGate CLI.

## Generated commands

The commands only add new objects with the names you chose. They do not change existing tunnels. Two things to know:

- `config system acme` (certificate + EAP only) sets the interface FortiGate uses for ACME. This is a global setting.
- The firewall policy is created with `edit 0`, so FortiGate gives it the next free ID.

The user group is created empty. Add users afterwards (User & Authentication → User Groups). If the group already exists, the command leaves its members alone. Local usernames on FortiGate are case-sensitive.

The outputs below use the example values above. The pre-shared key is shown as `<40-character random key>`.

### IKEv2 · certificate + EAP

```
config system acme
set interface "wan1"
end
config vpn certificate local
edit "vpn-letsencrypt"
set enroll-protocol acme2
set acme-domain "vpn.example.com"
set acme-email "it@example.com"
next
end

config user group
edit "VPN-Users"
next
end

config firewall address
edit "mg-eap_range"
set type iprange
set start-ip 10.250.10.1
set end-ip 10.250.10.50
next
edit "mg-eap_split"
set subnet 10.10.0.0 255.255.255.0
next
end

config vpn ipsec phase1-interface
edit "mg-eap"
set type dynamic
set interface "wan1"
set ike-version 2
set authmethod signature
set certificate "vpn-letsencrypt"
set peertype any
set net-device disable
set mode-cfg enable
set proposal aes128gcm-prfsha256 aes256gcm-prfsha384 aes128-sha256 aes256-sha256
set eap enable
set eap-identity send-request
set authusrgrp "VPN-Users"
set reauth disable
set ipv4-start-ip 10.250.10.1
set ipv4-end-ip 10.250.10.50
set ipv4-netmask 255.255.255.255
set ipv4-split-include "mg-eap_split"
set dhgrp 14
set keylife 86400
set dpd on-idle
set dpd-retryinterval 20
set nattraversal enable
set fragmentation enable
set keepalive 10
set idle-timeout disable
set comments "MultiGate eap"
next
end

config vpn ipsec phase2-interface
edit "mg-eap"
set phase1name "mg-eap"
set proposal aes128gcm aes256gcm aes128-sha256 aes256-sha256
set pfs enable
set dhgrp 14
set keylifeseconds 43200
set src-subnet 10.10.0.0 255.255.255.0
set dst-subnet 0.0.0.0 0.0.0.0
next
end

config firewall policy
edit 0
set name "mg-eap_remote"
set srcintf "mg-eap"
set dstintf "internal"
set action accept
set srcaddr "mg-eap_range"
set dstaddr "all"
set schedule "always"
set service "HTTPS" "RDP" "PING"
set logtraffic all
set tcp-mss-sender 1320
set tcp-mss-receiver 1320
set comments "MultiGate eap"
next
end
```

The certificate arrives within a few minutes. To check it:

```
get vpn certificate local details "vpn-letsencrypt"
diagnose sys acme status-full vpn.example.com
```

**Client settings**

- **Windows** (Windows' own VPN settings): server `vpn.example.com`, not the IP address; it must match the name in the certificate. Type IKEv2, authentication EAP (MSCHAPv2). Split tunnelling on. The Windows version of MultiGate VPN will set this up itself (in development, not released yet); until then, connect with Windows' own VPN settings. In the Windows version, create an IPsec profile with IKE version **IKEv2 (sertifika + EAP)**, server `vpn.example.com`, username and password; the DH group, PFS and networks fields are not used on Windows.
- **macOS** (MultiGate VPN 0.4 or later, new profile): type IPsec, IKE version **IKEv2 (sertifika + EAP)** (IKEv2, certificate + EAP), server `vpn.example.com`, not the IP address; it must match the certificate's subject (`CN=vpn.example.com`) exactly. Username and password; there is no pre-shared key field. DH group 14, PFS on, networks through the tunnel (**Tünelden geçecek ağlar**): `10.10.0.0/24`. The username and the local ID may not be the same as the server name. On the FortiGate, leave `localid` unset in this phase 1 (the commands above do not set it); if the gateway sends a domain name as its identity, the connection fails.

### IKEv2 · PSK only

```
config firewall address
edit "mg-psk_range"
set type iprange
set start-ip 10.250.11.1
set end-ip 10.250.11.50
next
edit "mg-psk_split"
set subnet 10.10.0.0 255.255.255.0
next
end

config vpn ipsec phase1-interface
edit "mg-psk"
set type dynamic
set interface "wan1"
set ike-version 2
set authmethod psk
set peertype any
set net-device disable
set mode-cfg enable
set proposal aes128gcm-prfsha256 aes256gcm-prfsha384 aes128-sha256 aes256-sha256
set psksecret <40-character random key>
set reauth disable
set ipv4-start-ip 10.250.11.1
set ipv4-end-ip 10.250.11.50
set ipv4-netmask 255.255.255.255
set ipv4-split-include "mg-psk_split"
set dhgrp 14
set keylife 86400
set dpd on-idle
set dpd-retryinterval 20
set nattraversal enable
set fragmentation enable
set keepalive 10
set idle-timeout disable
set comments "MultiGate psk"
next
end

config vpn ipsec phase2-interface
edit "mg-psk"
set phase1name "mg-psk"
set proposal aes128gcm aes256gcm aes128-sha256 aes256-sha256
set pfs enable
set dhgrp 14
set keylifeseconds 43200
set src-subnet 10.10.0.0 255.255.255.0
set dst-subnet 0.0.0.0 0.0.0.0
next
end

config firewall policy
edit 0
set name "mg-psk_remote"
set srcintf "mg-psk"
set dstintf "internal"
set action accept
set srcaddr "mg-psk_range"
set dstaddr "all"
set schedule "always"
set service "HTTPS" "RDP" "PING"
set logtraffic all
set tcp-mss-sender 1320
set tcp-mss-receiver 1320
set comments "MultiGate psk"
next
end
```

**Client settings**

- **macOS** (MultiGate VPN, new profile): type IPsec, IKE version **IKEv2 (yalnız PSK)** (IKEv2, PSK only), server `vpn.example.com`, pre-shared key: the key from the guide, DH group 14, PFS on, networks through the tunnel (**Tünelden geçecek ağlar**): `10.10.0.0/24`.
- **Windows**: Windows' IKEv2 client does not accept a PSK. For Windows users, set up the "certificate + EAP" template.

### IKEv2 · PSK + EAP

```
config user group
edit "VPN-Users"
next
end

config firewall address
edit "mg-pskeap_range"
set type iprange
set start-ip 10.250.12.1
set end-ip 10.250.12.50
next
edit "mg-pskeap_split"
set subnet 10.10.0.0 255.255.255.0
next
end

config vpn ipsec phase1-interface
edit "mg-pskeap"
set type dynamic
set interface "wan1"
set ike-version 2
set authmethod psk
set peertype any
set net-device disable
set mode-cfg enable
set proposal aes128gcm-prfsha256 aes256gcm-prfsha384 aes128-sha256 aes256-sha256
set eap enable
set eap-identity send-request
set authusrgrp "VPN-Users"
set psksecret <40-character random key>
set reauth disable
set ipv4-start-ip 10.250.12.1
set ipv4-end-ip 10.250.12.50
set ipv4-netmask 255.255.255.255
set ipv4-split-include "mg-pskeap_split"
set dhgrp 14
set keylife 86400
set dpd on-idle
set dpd-retryinterval 20
set nattraversal enable
set fragmentation enable
set keepalive 10
set idle-timeout disable
set comments "MultiGate pskeap"
next
end

config vpn ipsec phase2-interface
edit "mg-pskeap"
set phase1name "mg-pskeap"
set proposal aes128gcm aes256gcm aes128-sha256 aes256-sha256
set pfs enable
set dhgrp 14
set keylifeseconds 43200
set src-subnet 10.10.0.0 255.255.255.0
set dst-subnet 0.0.0.0 0.0.0.0
next
end

config firewall policy
edit 0
set name "mg-pskeap_remote"
set srcintf "mg-pskeap"
set dstintf "internal"
set action accept
set srcaddr "mg-pskeap_range"
set dstaddr "all"
set schedule "always"
set service "HTTPS" "RDP" "PING"
set logtraffic all
set tcp-mss-sender 1320
set tcp-mss-receiver 1320
set comments "MultiGate pskeap"
next
end
```

**Client settings**

- **macOS** (MultiGate VPN, new profile): type IPsec, IKE version IKEv2, server `vpn.example.com`, username and password, pre-shared key: the key from the guide, DH group 14, PFS on, networks through the tunnel: `10.10.0.0/24`. This combination is coded but has not been tested against a real gateway yet.
- **Windows**: with EAP, Windows' IKEv2 client requires a gateway certificate. For Windows users, set up the "certificate + EAP" template.

### IKEv1 · PSK + XAuth (legacy)

```
config user group
edit "VPN-Users"
next
end

config firewall address
edit "mg-xauth_range"
set type iprange
set start-ip 10.250.13.1
set end-ip 10.250.13.50
next
edit "mg-xauth_split"
set subnet 10.10.0.0 255.255.255.0
next
end

config vpn ipsec phase1-interface
edit "mg-xauth"
set type dynamic
set interface "wan1"
set ike-version 1
set mode aggressive
set authmethod psk
set peertype any
set net-device disable
set mode-cfg enable
set proposal aes128-sha256 aes256-sha256
set xauthtype auto
set authusrgrp "VPN-Users"
set psksecret <40-character random key>
set ipv4-start-ip 10.250.13.1
set ipv4-end-ip 10.250.13.50
set ipv4-netmask 255.255.255.255
set ipv4-split-include "mg-xauth_split"
set dhgrp 14
set keylife 86400
set dpd on-idle
set dpd-retryinterval 20
set nattraversal enable
set fragmentation enable
set keepalive 10
set idle-timeout disable
set comments "MultiGate xauth"
next
end

config vpn ipsec phase2-interface
edit "mg-xauth"
set phase1name "mg-xauth"
set proposal aes128-sha256 aes256-sha256
set pfs enable
set dhgrp 14
set keylifeseconds 43200
set src-subnet 10.10.0.0 255.255.255.0
set dst-subnet 0.0.0.0 0.0.0.0
next
end

config firewall policy
edit 0
set name "mg-xauth_remote"
set srcintf "mg-xauth"
set dstintf "internal"
set action accept
set srcaddr "mg-xauth_range"
set dstaddr "all"
set schedule "always"
set service "HTTPS" "RDP" "PING"
set logtraffic all
set tcp-mss-sender 1320
set tcp-mss-receiver 1320
set comments "MultiGate xauth"
next
end
```

**Client settings**

- **macOS** (MultiGate VPN, new profile): type IPsec, IKE version IKEv1, aggressive mode on, server `vpn.example.com`, username and password, pre-shared key: the key from the guide, DH group 14, PFS on.
- **Windows**: Windows' own client does not support IKEv1 with XAuth.

### Why `src-subnet` is set in phase 2

IKEv2 clients do not always apply the split-network list a FortiGate sends (`INTERNAL_IP4_SUBNET`). The phase 2 traffic selector decides what goes through the tunnel, so every template sets `src-subnet` to the network through the tunnel.

## Let's Encrypt certificate

This applies to the certificate + EAP template.

- The domain's A record must point to the public IP of the WAN interface the tunnel runs on.
- FortiGate answers the validation on port 443 (TLS-ALPN) or port 80 (HTTP).
- **If the same public IP has a port forward (VIP) for 80 and 443**, the validation request goes to that server instead of the FortiGate, and the certificate is not renewed. FortiGate only reports this in its log, so renewal stops silently. Ways around it:
  - on the internal reverse proxy, forward only the `/.well-known/acme-challenge/` path to the FortiGate,
  - use a second public IP for ACME,
  - or turn the VIP off during a short maintenance window and renew.
- Check the renewal status with:

  ```
  diagnose sys acme status-full vpn.example.com
  ```

- Let's Encrypt no longer sends expiry reminder e-mails. Watch the expiry date yourself.
- Clients must connect with the domain name in the certificate, not the IP address. Windows checks the name. MultiGate VPN on macOS checks it too: the certificate's subject must be exactly `CN=<server name>` and the FortiGate must send that subject as its IKE identity, which it does when `localid` is empty (the default). A wildcard certificate (`CN=*.example.com`) is not accepted, and neither is a gateway that sends a domain name as its identity. MultiGate VPN also accepts only certificates that chain to Let's Encrypt's roots (ISRG Root X1 or X2), and does not check revocation.

## Security and performance notes

- **Encryption:** AES-GCM first, DH group 14, PFS on. No template uses SHA-1 or DH groups 2 or 5.
- **Stability:** phase 1 lifetime 24 hours, phase 2 lifetime 12 hours, re-authentication off, DPD on idle, NAT traversal and IKE fragmentation on. With IKEv2, the macOS client renews the keys itself before the gateway's lifetimes run out.
- **MTU:** the firewall policy sets the TCP MSS to 1320, so large packets are not fragmented.
- **Split tunnel:** only the "network through the tunnel" goes into the tunnel. A full tunnel breaks the other VPNs open at the same time, and your internet connection.
- **PSK:** at least 32 random characters, different on every FortiGate. With "PSK only", anyone who has the key can connect; for per-user revocation, choose a template with EAP. "Certificate + EAP" has no PSK at all.
- **Users:** local usernames on FortiGate are case-sensitive.
- **Access:** do not leave the destination as `all`; open only the servers and services that are needed. Keep traffic logging on.

---

MultiGate VPN is not affiliated with, endorsed by, or supported by Fortinet, Inc. Fortinet, FortiGate and FortiClient are trademarks of Fortinet, Inc., used here only to describe compatibility.
