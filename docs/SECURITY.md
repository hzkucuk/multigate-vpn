# Security model

Creating a tunnel requires root: it brings up a network interface and changes the routing table. MultiGate VPN keeps everything that runs as root in **one small Rust binary** with a narrow interface.

## What the installer changes

**Install helper** runs these steps with administrator rights, after one macOS password prompt:

1. Copies `multigate-helper` from the app bundle to `/usr/local/libexec/multigate-helper` (`root:wheel`, `0755`). Then it checks the root-owned copy against the SHA-256 digest compiled into the app. If the two differ, for example because the file in the bundle was swapped after the password prompt, the copy is deleted and no sudoers rule is written. The check uses `/sbin/sha256`, a compiled binary. `shasum` is avoided because it is a Perl script, and inherited variables such as `PERL5OPT` could make it load code as root. The digest only protects against changes made *after* the app starts: someone who replaces both the app and the helper beforehand defeats it, and only code signing (see the roadmap) can catch that. At startup the app also hashes the installed helper (it is world-readable) and asks you to update it when the digest differs, even if the version number is the same.
2. Writes `/etc/sudoers.d/multigate-vpn` (`root:wheel`, `0440`), after checking it with `visudo -c`. The draft is written to `/var/root`, which only root can write, not to your `$TMPDIR`, so it cannot be swapped between the check and the install. The installer script also clears `PERL5*` and `TMPDIR` and calls every command by its full path.
   ```
   <your-user> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper
   ```

To uninstall:

```bash
sudo rm /usr/local/libexec/multigate-helper /etc/sudoers.d/multigate-vpn
```

## What the helper accepts

Subcommands: `version`, `status`, `connect` (Fortinet SSL), `oc-connect` (OpenConnect), `wg-up` (WireGuard), `ovpn-up` (OpenVPN), `ipsec-up` (Fortinet IPsec), `disconnect`.

- Profile id: `[a-z0-9-]{1,48}`. Host: letters, digits, `.`, `-`, `:`. Port: 1–65535. Certificate digest: exactly 64 hex characters. Realm: `[A-Za-z0-9._-]`. OTP: digits only.
- Username and password: no control characters (so no newlines), and no leading or trailing whitespace.
- Any other option is rejected. The helper builds the openfortivpn configuration itself, so callers **cannot** pass arbitrary openfortivpn or pppd options such as `pppd-plugin`.
- OpenConnect: the protocol must be one of `anyconnect gp pulse nc f5 fortinet array`. The server may be a host, `host:port/path` or an `https://` URL, and may not start with `-` or `/`. It is passed after `--`, so it can never be read as an option. Every other value is passed as a single `--option=value` argument. `--script` and other options cannot be set: openconnect always uses its default `vpnc-script`. Certificate pins must look like `pin-sha256:<base64>`, `sha256:<hex>` or `sha1:<hex>`.
- WireGuard: the configuration is read from stdin (32 KiB maximum) and rebuilt line by line from an allow-list: `PrivateKey`, `Address`, `DNS`, `MTU`, `ListenPort`, `Table` in `[Interface]`, and `PublicKey`, `PresharedKey`, `AllowedIPs`, `Endpoint`, `PersistentKeepalive` in `[Peer]`. **`PreUp`, `PostUp`, `PreDown`, `PostDown` and `SaveConfig` are rejected**, because `wg-quick` would run them as root shell commands. Each value must match the strict format for its key:
  - keys are 44-character base64,
  - `Address` and `AllowedIPs` are IP/CIDR lists,
  - `DNS` is IPs or host names,
  - `MTU` and `ListenPort` are numbers,
  - `Table` is `auto`, `main` or `off`,
  - `Endpoint` is `host:port` or `[v6]:port`.

  This matters because `wg-quick` expands some values unquoted, so glob characters such as `[`, `*` and `/` could otherwise make it list file names in directories only root can read.
- OpenVPN (`ovpn-up`, new in 0.6.0, not yet tested against a real server): the only option is `--user`. The config is read from stdin (64 KiB maximum) and rebuilt line by line from an allow-list of client options (`helper/src/ovpn.rs`); unknown options are rejected.
  - Options that run commands, take a file path or load a library are rejected: `up`, `down`, `route-up`, `script-security`, `plugin`, `config`, `log`, `status`, `management`, `setenv`, `dev-node`, `auth-user-pass` with a file, `providers`, `engine`, the `pkcs11-*` options and others.
  - A few lines that generated profiles often contain are accepted but left out of the config OpenVPN sees: `setenv opt …`, `setenv FORWARD_COMPATIBLE 1`, `setenv PUSH_PEER_INFO`, `setenv CLIENT_CERT 0`, `ignore-unknown-option block-outside-dns`, `block-outside-dns`, `auth-retry interact`, `user nobody` and `group nobody`/`nogroup`. Any other `setenv`, `user` or `group` line is rejected.
  - `none` is rejected for `cipher`, `auth`, `data-ciphers` and `data-ciphers-fallback`. Other weak settings (`tls-version-min 1.0`, `tls-cert-profile legacy`, old ciphers such as `BF-CBC`) are still accepted, and a config that does not check the server's identity beyond `<ca>` (no `remote-cert-tls`, `verify-x509-name` or `peer-fingerprint`) gets no warning yet.
  - Lines longer than 254 bytes are rejected, because OpenVPN would stop at its own 256-byte limit.
  - Certificates and keys (`ca`, `cert`, `key`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`, `extra-certs`) are accepted only as inline blocks. Only the PEM sections of a block are kept. Encrypted private keys are rejected.
  - Each value must match a narrow format (host names, ports, numbers, cipher names). Quoted values may not contain quotes or backslashes. Only `dev tun` is accepted, and compression cannot be turned on.
  - The helper puts `--pull-filter ignore verb --pull-filter ignore mute` before the config, so a server cannot raise the log level (the first matching filter wins). Options the helper adds after the config override it: `--client --dev tun --script-security 1 --dns-updown disable --auth-retry none --verb 3 --suppress-timestamps`. OpenVPN runs with an empty environment except `OPENSSL_CONF=/dev/null`, so Homebrew's `openssl.cnf` cannot make the root process load an OpenSSL provider. Before starting it, the helper checks `openvpn --version` and refuses anything older than 2.7. Script security level 1 lets OpenVPN run only its built-in `ifconfig` and `route` calls, which it needs on macOS to set up the interface. `--dns-updown disable` means DNS settings pushed by the server are not applied.
- IPsec (`ipsec-up`): the accepted options are `--server`, `--user`, `--ike 1|2`, `--auth eap|psk|cert`, `--dh` (one of 2, 5, 14, 15, 16, 19, 20, 21), `--pfs on|off`, `--mode aggressive|main`, `--localid` and `--net` (repeatable). Anything else is rejected.
  - `--net` is an IPv4 network in CIDR form with a prefix of 1 to 32 and no host bits set, at most 16 of them, and only one with IKEv1 (strongSwan uses only the first selector there). Networks that touch `0.0.0.0/8`, loopback, link-local, multicast or reserved space are rejected, and so is a network that contains the gateway's own address. The helper rebuilds the text from the parsed numbers before it reaches charon. These become the remote traffic selectors; without any, the client asks for `0.0.0.0/0` and the gateway narrows it.
  - `--auth psk` (pre-shared key only) is accepted only with `--ike 2` and without `--user`; the password line on stdin must then be empty, and no XAuth/EAP secret is loaded.
  - `--auth cert` (gateway certificate + EAP-MSCHAPv2, new in 0.4) is accepted only with `--ike 2` and with `--user`. The server must be a DNS name, not an IP address: dot-separated non-empty labels, no trailing dot, and at least one letter in the last label, which also rules out spellings that resolve to an IP such as `3405803783`. The username and the local ID may not equal the server name (compared case-insensitively). The pre-shared-key line on stdin must be empty, and no pre-shared key is loaded. The gateway must authenticate with a certificate (`auth = pubkey`) under the identity `CN=<server name>` (lowercased): the IKE identity it sends and its certificate's subject DN must both be exactly that. FortiGate sends its certificate's subject as its identity when its local ID is empty, which is the default. The vici interface has no looser matching against the certificate's subjectAltName, so the SAN is not checked separately; in Let's Encrypt certificates the CN is one of the SANs anyway. The server name contains only `[a-z0-9.-]`, so it cannot add other fields to the DN. The only trust anchors given to charon are ISRG Root X1 and X2 (Let's Encrypt's roots), compiled into the helper and checked against their published SHA-256 fingerprints in a unit test. The system keychain and other CAs are not used. `send_certreq` is on only in this mode.
  - The server is a host name or IPv4 address, without a port, and may not start with `-`.
  - The username may not start with `%` or `@`, may not contain `= , * : #` and may not be an IP address. It is passed to charon with an explicit `fqdn:` type, so strongSwan cannot read it as a wildcard, a type prefix, binary data or a certificate DN.
  - The local ID is letters, digits and `. @ _ -`, at most 128 characters, may not start with `-`, `%` or `@`, and may not be an IP address. It is passed to charon with an explicit `fqdn:` type.
  - The gateway address is resolved to IPv4 and must be a concrete unicast address: unspecified, loopback, multicast, broadcast and link-local addresses are rejected, because charon would read some of them as "any".
  - The values reach charon as structured vici messages, never as text in a configuration file, so they cannot add options of their own.
  - One charon serves every IPsec profile, and strongSwan binds secrets to identities, not to connections. So each secret has exactly one owner, the gateway's identity: in the PSK modes that is the gateway's IP address, to which the gateway's identity is pinned; in certificate mode it is `CN=<server name>`, the subject the certificate must carry. The username and local ID are never owners. Before loading, `ipsec-up` refuses:
    - a second connection to a gateway address that already has one loaded;
    - a connection whose local identities (username, local ID) equal the gateway identity of a loaded connection, or whose gateway identity equals a local identity of a loaded connection. Identities are compared without the `fqdn:` prefix and case-insensitively.

    Without these rules, another process could load a connection to a server of its own choosing and have charon offer it a different profile's password. A certificate-mode owner (`CN=…`) contains `=`, which usernames and local IDs may not contain, so no local identity can equal it; the second check is kept as a general guard against identities being mixed between connections.
- Fortinet SSL: after the tunnel comes up, the helper moves the routes openfortivpn just added to the tunnel's own `pppN` (needed when two gateways hand out the same tunnel IP). The engine's output can contain text from the server, so this step is narrow:
  - it reacts only to openfortivpn's own `Tunnel is up and running.` line, matched exactly, once, and within 90 seconds of the engine starting;
  - the interface is not taken from the engine's output: it must be the only `ppp` interface with an address that did not exist before the engine started, and if there is not exactly one, nothing is moved;
  - routes are changed through the routing socket (`RTM_CHANGE`) with only numbers in the message, and each one is checked with `route get`;
  - it only moves interface routes (not gateway or default routes) that were not in the table before the engine started and that sit on another `ppp` interface carrying the same IP as this tunnel;
  - at most 256 routes are moved; if more would be, none are;
  - a lock shared by all Fortinet connections is held from the snapshot until the tunnel comes up or the engine exits, even past the 90 seconds, so a later connection cannot take a slow tunnel's interface for an old one and claim its routes. A connection that cannot take the lock within 30 seconds comes up without moving any route.
- The app reads the helper's own `MULTIGATE-…` lines only at the start of a line. Engine output can carry text from the server, so the helper prefixes any engine line that starts with `MULTIGATE-` (`motor: …`) before passing it on.
- `disconnect` only signals a PID recorded in its own `/var/run/multigate-vpn/` directory, and only after it checks that the process really is `openfortivpn`, `openconnect` or `openvpn`. For WireGuard it runs `wg-quick down` on the helper's own copy of the config. For IPsec it terminates the SA and unloads the connection and its secrets from charon. charon itself is only stopped through the PID the helper recorded, after checking that the process runs as root from strongSwan's Homebrew path.

- `connect`, `oc-connect`, `wg-up`, `ovpn-up` and `ipsec-up` keep running while the tunnel is up, and watch their stdin. When it closes, they take the tunnel down. They also take the tunnel down on SIGTERM, SIGHUP or SIGINT, and IPsec connections left without a watchdog are unloaded the next time an IPsec tunnel starts or stops. This is how tunnels are closed when the app quits or crashes. WireGuard and OpenVPN configs therefore arrive length-prefixed instead of being read until EOF.
- Input is bounded: each line read from stdin is at most 1 KiB, a WireGuard config at most 32 KiB, an OpenVPN config at most 64 KiB, and the whole input must arrive within 15 seconds or the helper exits.
- Every engine runs with an empty environment, a fixed `PATH` and `/` as the working directory. A per-profile lock (`flock`) stops two operations on the same profile from racing.

## Password handling

- Passwords, keys and one-time codes never appear in the engines' output, so they are not in the log files the app writes to `~/Library/Logs/MultiGate VPN/` (`0600`, your user). Those files do contain gateway addresses, tunnel IPs and routed networks.

- At rest, the password is stored in the macOS Keychain.
- When connecting, the app passes it to the helper on **stdin**, never as an argument, so it never appears in `ps` output.
- Fortinet: the helper writes it to `/var/run/multigate-vpn/<id>.ofv` in a root-only `0700` directory, with file mode `0600`. openfortivpn reads it at startup, and the file is deleted 3 seconds later, or as soon as the tunnel exits.
- OpenConnect: the helper passes the password (and, if set, the one-time code) to openconnect through a pipe (`--passwd-on-stdin`). Nothing is written to disk.
- WireGuard: the sanitized config, which includes the private key, stays in `/var/run/multigate-vpn/<name>.conf` (`0600`, root-only directory) while the tunnel is up, because `wg-quick down` needs it. It is deleted when the tunnel goes down.
- IPsec: the pre-shared key and the XAuth/EAP password are stored together as one Keychain item (in PSK-only profiles the password part is empty; in certificate + EAP profiles only the password is stored and the PSK part is empty). The app sends them to the helper on stdin (two lines), and the helper loads them into charon's memory through the vici socket. Nothing is written to disk. Both are unloaded from charon when the tunnel goes down.
- OpenVPN: the password and the config (which includes the private key) are stored together as one Keychain item. The helper writes the filtered config and, when the app passes a username, a username/password file to `/var/run/multigate-vpn/` (`0600`, root-only `0700` directory). OpenVPN reads them at startup, and both files are deleted 3 seconds later, or as soon as the tunnel exits. `auth-nocache` is not used, so the password stays in the memory of the root `openvpn` process while the tunnel is up (see the trade-offs below).

## The IPsec daemon

IPsec support is new in 0.3. IKEv1 with XAuth, IKEv2 with the pre-shared key alone and IKEv2 with a gateway certificate + EAP (new in 0.4) have been tested against real FortiGates; IKEv2 with PSK + EAP has not yet. The setup is built so that charon runs as root without reading anything your user can change, apart from its own binary and plugins (see below):

- charon reads `/var/run/multigate-vpn/ipsec/strongswan.conf`, which the helper writes with fixed content and no user input (`0600`, root-only `0700` directory). Homebrew's `strongswan.conf` and `swanctl.conf` are not used.
- The vici control socket is `/var/run/multigate-vpn/ipsec/charon.vici`. Only root can reach it, because only root can enter the directory.
- Plugins are listed one by one (`load_modular = no`): `nonce openssl kdf kernel-pfkey kernel-pfroute socket-default vici xauth-generic unity eap-identity eap-mschapv2 x509 pubkey pkcs1 pem constraints`. The last five (added in 0.4 for the gateway certificate) only decode and parse certificates and public keys and check the chain's constraints; `pem` is needed because vici hands certificate data to it for decoding. None of them reads files on its own or goes to the network. `updown` is not loaded, because it runs a shell script as root. `osx-attr` is not loaded, because it changes the DNS of the whole system. `revocation` and `curl` (which fetch CRLs and OCSP answers over the network) and `pkcs8` (which reads private keys) are left out, and so are `eap-gtc` and `eap-md5`, which would send the password in clear text or protect it weakly. Because `revocation` is not loaded, certificate revocation is not checked (see below).
- charon runs with an empty environment, a fixed `PATH`, `/` as its working directory and its own process group.

## Known trade-offs

The sudoers rule lets **any process running as your user** open or close tunnels for your saved profiles without a password. The helper validates everything it is given. However, it runs the tunnel engines from Homebrew: openfortivpn, openconnect and wg-quick from `/opt/homebrew/bin`, openvpn from `/opt/homebrew/sbin` (or `/opt/homebrew/opt/openvpn/sbin`) with its libraries (`openssl@3`/`openssl@4`, `lzo`, `lz4`, `pkcs11-helper`), and strongSwan's charon and its plugins from `/opt/homebrew/opt/strongswan`. Those directories are writable by your user. Malware already running under your account could replace one of those files and so gain root. This is the same exposure as any passwordless sudo rule that points at Homebrew software. If that is not acceptable for your machine:

- remove the sudoers file and run the helper through `sudo` with a password, or
- install the engines and their libraries in a root-owned prefix.

The same rule gives a second, deliberate power. Any process running as your user can ask the helper to bring up a WireGuard tunnel with a config of its own. That config can send all traffic (`AllowedIPs = 0.0.0.0/0`) and DNS to a server of the attacker's choosing, which would normally need an administrator password. `ipsec-up` is similar: it can be pointed at any gateway with any pre-shared key, and that gateway decides which networks go through the tunnel, all traffic included. DNS is not changed by IPsec tunnels. `ovpn-up` is similar too: a config of its own can point at any OpenVPN server, and that server can push routes, including `redirect-gateway`, that send all traffic through it. DNS is not changed by OpenVPN tunnels either. The planned fix is to keep profiles in a root-owned store, so that the helper accepts only a profile id.

**IKEv2 "PSK only".** With no EAP step, the client sends its pre-shared-key-based AUTH payload in the first IKE_AUTH request, before it has verified the gateway. Someone who can impersonate the gateway's address (a spoofed DNS answer, a hostile network) can capture that payload and try to guess the key offline. Everyone with the key gets in, and there is no per-user login or revocation. Use a long random key (at least 32 characters) that is unique to each gateway, or prefer PSK + EAP where the gateway supports it.

**IKEv2 certificate + EAP.** The gateway is accepted only if it signs with a certificate that chains to ISRG Root X1 or X2, whose subject is exactly `CN=<server name>`, and if it sends that DN as its IKE identity. A wildcard subject (`CN=*.example.com`) does not match. In practice the gateway needs a Let's Encrypt certificate for that name, and on a FortiGate the local ID must be left empty: a gateway that sends a domain name (`FQDN`) as its identity is refused. Remaining risks:

- Anyone who controls the domain's DNS, or can otherwise pass Let's Encrypt's domain validation for that name, can get a valid certificate for it and impersonate the gateway.
- Revocation is not checked (no CRL, no OCSP). A certificate whose private key was stolen stays acceptable until it expires (Let's Encrypt certificates are valid for 90 days or less).
- A peer that fails these checks does not receive an EAP response: charon verifies the gateway's certificate chain, subject and RSA signature before it answers the EAP challenge. This was observed against real FortiGates. The log shows `authentication of 'CN=…' with RSA signature successful` before the EAP exchange, and with a wrong expected identity the connection ended with an authentication failure (AUTH_FAILED) before any EAP step.

**OpenVPN password in memory.** The helper does not pass `auth-nocache`. The password file is deleted 3 seconds after OpenVPN starts, so on a renegotiation (`reneg-sec`) or a soft restart OpenVPN takes the password from its own memory; with `auth-nocache` it would try to read the deleted file and the tunnel would drop. The cost is that the password stays in the memory of the root `openvpn` process for as long as the tunnel is up.

**OpenVPN runs as root for the whole session.** It does not drop privileges, because on macOS it could then no longer remove its routes when it exits. A memory-safety bug in OpenVPN or OpenSSL that a server can trigger would run as root.

**What an OpenVPN server can push.** With `pull` (implied by `--client`), the server decides the routes: it can push `redirect-gateway` (all traffic), routes through `net_gateway`, or a network narrower than one that another tunnel carries, and so take that traffic. It can also push timers such as `inactive` and `session-timeout`. This is the same trust that OpenConnect and IPsec gateways get. The app warns about full tunnels and overlapping networks, but it does not block them. Pushed `verb` and `mute` are ignored, and pushed DNS settings are not applied.

DH group 2 (`modp1024`) is offered only because some older gateways still require it. It is weak; use group 14 or higher where the gateway allows it.

A future signed build will replace the sudoers rule with a privileged helper registered through `SMAppService`, which pins the binary it runs by its code signature.

## Windows (in development)

Everything above is about macOS. The Windows version is not released yet: no installer has been published and builds are unsigned. Its security model is simpler, because nothing runs with raised privileges.

- **No administrator rights.** The app and its tunnel processes run as your user. There is no helper, no sudoers rule and no service. The tunnel is set up by Windows' built-in IKEv2 client through the RAS API.
- **Tunnel process input.** The app starts its own executable as `--ras-tunnel <id> --server <host> --user <user>` and checks the values again there: the profile id is `[a-z0-9-]{1,48}`; the server is a host name or IPv4 address made of letters, digits, `.` and `-`, at most 253 characters, not starting with `-` or `.`; the username and password are shorter than 256 characters and contain no control characters. Only IKEv2 certificate + EAP profiles are accepted. The values go into RAS API structures, not onto another program's command line, so they cannot be read as options.
- **Password.** Stored in Windows Credential Manager (service `MultiGate VPN`). The app passes it to the tunnel process on stdin, never as an argument, so it does not appear in the process list. The tunnel process copies it into the dial parameters for `RasDialW` and overwrites its own copies after the call. This is best effort: the standard library's stdin buffer and the app's copy are not cleared. The app does not ask Windows to save the password with the VPN entry; whether Windows itself caches EAP credentials after a dial has not been checked yet.
- **Phone book.** VPN entries are written to your own phone book (`%APPDATA%\Microsoft\Network\Connections\Pbk\rasphone.pbk`), not to the one shared by all users. Entries are named `MultiGate-<profile id>`, and the app edits only those sections. The file is replaced through a new temporary file with an unpredictable name, and the change is abandoned if another program changed the phone book in the meantime. Deleting a profile deletes its entry. The app only touches connections dialed from your own phone book, so another user's `MultiGate-` tunnel on the same computer is left alone.
- **Gateway certificate.** Windows checks the gateway's certificate itself: it must come from a CA that Windows trusts and match the server name. The Let's Encrypt-only rule of the macOS helper does not apply on Windows.
- **Encryption** is fixed: AES-GCM 128, SHA-256, DH group 14, PFS group 14.
- **Output.** Text from Windows (RAS error messages) is reduced to one line and prefixed if it starts with `MULTIGATE-`, so it cannot be mistaken for the tunnel process's own status lines.
- **Ownership.** Each tunnel process holds a named mutex for its profile. A `MultiGate-` connection without that mutex has no owner and is hung up when the app starts or when its tunnel process ends. A second tunnel process for the same profile is refused, and only one copy of the app runs at a time. Windows' own automatic redial is turned off for these entries, so a dropped tunnel is re-established only by the app.
- **Mutex names** live in the session's `Local\` namespace (`MultiGateVPN-tunnel-<id>`, `MultiGateVPN-pbk`, `MultiGateVPN-app`). A program in the same session can create these names first and so stop a profile from connecting or keep an ownerless connection from being hung up. This is a denial of service, not a way to read or change a tunnel.
- **No Unix commands.** The route and interface analysis that runs `netstat` and `ifconfig` on macOS is switched off on Windows, so the app never runs a path like `C:\usr\sbin\netstat.exe` that any user could create.
- **Logs** are written to `%LOCALAPPDATA%\MultiGate VPN\Logs\`. They contain gateway addresses, tunnel IPs and log lines, not passwords.

Other programs running as your user can read and change your phone book and your Credential Manager entries, as with any per-user data. That is the same exposure as Windows' own VPN settings.

## Automatic updates

The app checks `https://github.com/hzkucuk/multigate-vpn/releases/latest/download/latest.json` over HTTPS, 20 seconds after it starts and every 6 hours after that. The request carries no profile data.

- **Signature.** Every installer and archive is signed with a minisign key when the release is built. The public key is built into the app (`plugins.updater.pubkey` in `tauri.conf.json`). The updater downloads the file, checks its signature against that key and refuses it if they do not match. A compromised GitHub account or a forged `latest.json` cannot install code unless it also has the private key.
- **Private key.** The key is kept offline on the maintainer's machine and, for the Windows builds, as an encrypted GitHub Actions secret. If it is lost, existing installs can no longer be updated automatically; if it leaks, an attacker who can also serve `latest.json` could push an update. In either case a new key is shipped in a manually downloaded release.
- **No silent installs.** A found update is only shown. It is installed when you confirm it in the window; the app then closes its tunnels, installs and restarts. On Windows the NSIS installer runs in passive mode (a progress bar, no questions).
- **macOS.** Builds are not yet signed with a Developer ID or notarized, so Gatekeeper's own checks do not add anything; the minisign signature is the check that matters. The helper is not updated by the updater: after an update the app asks you to reinstall the helper (its version must match the app's), which needs your administrator password as before.
- **Not yet tested end to end.** No release with the updater has been published yet.

## Reporting a vulnerability

Please open a GitHub security advisory ("Report a vulnerability" on the Security tab) rather than a public issue.
