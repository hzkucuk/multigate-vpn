# Security model

Creating a tunnel requires root: it brings up a network interface and changes the routing table. MultiGate VPN keeps everything that runs as root in **one small Rust binary** with a narrow interface, `multigate-helper`. From 0.8.0 it ships inside the app bundle (`Contents/MacOS/multigate-helper`).

The app reaches the helper in one of two ways (see [ARCHITECTURE.md](ARCHITECTURE.md#how-the-helper-is-started)):

- **The helper service** on macOS 13 and later, in release builds (new in 0.8.0).
- **sudo** on macOS 12 and in every debug build, as in 0.7.x.

Either way the helper receives the same commands and checks them against the same allow-lists ([below](#what-the-helper-accepts)). **Those allow-lists are the real security boundary.** The service's caller check narrows *who* can send a request; it does not limit *what* the request contains.

## The helper service (macOS 13+, new in 0.8.0)

**What registration changes.** **Yardımcıyı etkinleştir** calls `SMAppService.daemon(plistName:).register()` for the plist inside the bundle (`Contents/Library/LaunchDaemons/com.hzkucuk.multigatevpn.helper.plist`). macOS records a background item and the user allows it under **System Settings › General › Login Items & Extensions**. No password is asked, and nothing is copied out of the app: launchd runs the binary from the bundle and checks its code signature each time it starts it. The app registers only when it runs from `/Applications/…`.

**The socket.** `/var/run/multigate-vpn-helper.sock`, created by launchd, owner root, group `admin` (80), mode `0660`. Processes of accounts that are not administrators cannot connect at all; the kernel refuses them. Each connection that gets through is then checked by the daemon, in a child process, in this order:

1. **Administrator** (second layer). The caller's user (from the audit token, `LOCAL_PEERTOKEN`) must be root or a member of the `admin` group (checked through Open Directory, nested groups included). Under 0.7.x an administrator had to install the sudoers rule too. Standard accounts are refused.
2. **Code signature.** The caller's running code is looked up from the audit token (`SecCodeCopyGuestWithAttributes`, safe against PID reuse) and checked with `SecCodeCheckValidity` (strict validation) against:

   ```text
   anchor apple generic and identifier "com.hzkucuk.multigatevpn"
   and certificate 1[field.1.2.840.113635.100.6.2.6]
   and certificate leaf[field.1.2.840.113635.100.6.1.13]
   and certificate leaf[subject.OU] = "MRFDL75UWH"
   ```

   That is: the MultiGate VPN app, signed with a **Developer ID Application** certificate of this project's team (not an Apple Development or Distribution certificate).
3. **Not debuggable.** The running code must be valid and have the hardened runtime on, must not be debuggable (`CS_GET_TASK_ALLOW`) or have a debugger attached (`CS_DEBUGGED`), and must not hold `get-task-allow`, `disable-library-validation`, `allow-dyld-environment-variables` or `allow-unsigned-executable-memory`. These would let another process attach to the app or load code into it. `scripts/release-macos.sh` refuses to ship an app that is not hardened or has any entitlement.
4. **No early request.** If data is already waiting on the connection (`FIONREAD`), the client sent its request before being checked, and the connection is refused. Otherwise the daemon writes `?` (ready), and only now may the client send its request.
5. **Same caller.** After the request is read, the daemon takes the audit token again and compares all 32 bytes, pid version included, with the one it checked. If they differ, the request is refused. Steps 4 and 5 exist because `LOCAL_PEERTOKEN` is not the identity of whoever connected, but the current identity of the process that last used the socket. Without them a client could connect, send its request and then `exec` the signed app, and the signature check would see the app (an exec swap).
6. **Request.** The request must arrive promptly (a 2-second read timeout, 3 seconds in total): a 4-byte big-endian length (at most 16 KiB), at most 128 NUL-separated UTF-8 arguments, and with the first read exactly three file descriptors over `SCM_RIGHTS` (more, fewer or a truncated control message is refused). The first argument must be one of `version status connect oc-connect wg-up ovpn-up ipsec-up disconnect`; `daemon` cannot be requested. The rest is checked by the command itself, exactly as on the sudo path.

Then the daemon writes `+` and runs the command; when it ends, it writes the exit code as one byte. A caller that fails any step gets no reply, and the connection is closed; the daemon logs the refusal (pid, uid, reason) to `/var/run/multigate-vpn/daemon.log` (root, `0600`).

**Process model.** The main process only accepts, forks without `exec` and reaps children. It never calls Security.framework or CoreFoundation, which start threads; forking a multi-threaded process without `exec` is undefined. Before each fork it checks its own thread count: if it is more than 1, it does not fork but exits, and launchd starts a clean process on the next connection. Each connection is handled by its own child, which does all checks above and then runs the command with the caller's three pipes as stdin, stdout and stderr. At most 32 children run at once; further connections get `!` (busy). The main process exits after 30 idle seconds with no children. The plist sets `AbandonProcessGroup`, so when the main process exits or crashes, launchd does not kill the children: running tunnels continue, each child still writes its own exit code, and each tunnel still goes down when the app's stdin pipe closes.

**What the app checks.** Passwords travel over the pipes it sends, so before sending anything the app checks that the socket file is a socket owned by root and that the process on the other end (`LOCAL_PEERCRED`) is root. It sends the request only after `?`, and uses the pipes only after `+`; it waits up to 8 seconds for each. On `!` it reports that the service is busy; on a closed connection, that an administrator account and the signed app are required.

**Tampering and updates.** launchd validates the daemon's signature when it starts it. In a test on macOS 27.2 (see the [design note](design/0.8.0-privileged-daemon.md#spike-results-2026-12-08-macos-272-apple-silicon)), a daemon binary replaced by an unsigned, ad-hoc-signed or other team's binary was not started, and macOS withdrew the approval; an update to a new signed bundle kept the approval and ran the new binary. This has not yet been checked on macOS 13 or 14, or on an Intel Mac.

**Limits, stated plainly.**

- **Same user, same reach.** The signature check stops other programs from talking to the service directly. It does not stop malware running as your user from changing what the signed app sends: it can edit the app's profile file (`profiles.json`) and start the app. The helper's allow-lists still apply, and the Homebrew exposure below is unchanged.
- **No separation between users.** Every administrator account on the Mac can use the service, and `status` and `disconnect` are not yet limited to the caller's own tunnels: one administrator can see and close another's tunnels, and tunnel state files are shared. The service assumes a Mac with one user. Per-user scoping is on the [roadmap](ROADMAP.md).
- **No version pinning.** The requirement names the app, the certificate type and the team, not a version. An older signed 0.8.x app is accepted too, so someone who can run an old release on the Mac can talk to the service through it, with whatever bugs that app version has (a downgrade). The helper's own allow-lists are those of the installed bundle.

**Removal.** Turn off MultiGate VPN under **Login Items & Extensions › Allow in the Background**, or delete the app. The app has no uninstall button yet.

## Migration from 0.7.x

The first time the service runs (release builds only), it removes:

1. `/etc/sudoers.d/multigate-vpn`, only if it is a root-owned regular file (checked with `lstat`, so not a link) whose content is exactly the line the 0.7.x app wrote: `<user> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper`, with a user name of letters, digits, `_ - .`. Any other content is left alone and logged.
2. `/usr/local/libexec/multigate-helper`, only if the sudoers file is gone, `/usr/local/libexec` is a root-owned directory (not a link) and the helper is a root-owned regular file.

Files from 0.1.0 (`/usr/local/libexec/fortimenu-helper`, `/etc/sudoers.d/fortimenu`) are not touched; remove them yourself if they are still there.

## The sudo path (macOS 12 and development builds)

### What the installer changes

**Yardımcıyı kur** (Install helper) runs these steps with administrator rights, after one macOS password prompt:

1. Copies `multigate-helper` from the app bundle to `/usr/local/libexec/multigate-helper` (`root:wheel`, `0755`). Then it checks the root-owned copy against the SHA-256 digest compiled into the app. If the two differ, for example because the file in the bundle was swapped after the password prompt, the copy is deleted and no sudoers rule is written. The check uses `/sbin/sha256`, a compiled binary. `shasum` is avoided because it is a Perl script, and inherited variables such as `PERL5OPT` could make it load code as root. The digest only protects against changes made *after* the app starts: someone who replaces both the app and the helper beforehand defeats it. The helper service on macOS 13+ relies on code signing instead. At startup the app also hashes the installed helper (it is world-readable) and asks you to update it when the digest differs, even if the version number is the same.
2. Writes `/etc/sudoers.d/multigate-vpn` (`root:wheel`, `0440`), after checking it with `visudo -c`. The draft is written to `/var/root`, which only root can write, not to your `$TMPDIR`, so it cannot be swapped between the check and the install. The installer script also clears `PERL5*` and `TMPDIR` and calls every command by its full path.
   ```
   <your-user> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper
   ```

To uninstall:

```bash
sudo rm /usr/local/libexec/multigate-helper /etc/sudoers.d/multigate-vpn
```

## What the helper accepts

The same on both paths. Subcommands: `version`, `status`, `connect` (Fortinet SSL), `oc-connect` (OpenConnect), `wg-up` (WireGuard), `ovpn-up` (OpenVPN), `ipsec-up` (Fortinet IPsec), `disconnect`.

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
- IPsec (`ipsec-up`): the accepted options are `--server`, `--user`, `--ike 1|2`, `--auth eap|psk|cert`, `--dh` (one of 2, 5, 14, 15, 16, 19, 20, 21), `--pfs on|off`, `--mode aggressive|main`, `--localid`, `--net` (repeatable), and `--dns-domain` and `--dns-server` (repeatable, new in 0.8.0, see [Tunnel DNS](#tunnel-dns)). Anything else is rejected.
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
- Routes for IPsec tunnels are installed by the helper, not by charon (`install_routes = no`, new in 0.7.0). It runs only `/sbin/route`, `/usr/sbin/netstat` and `/sbin/ifconfig` by absolute path with an empty environment. Networks and prefixes come from charon's installed traffic selectors and are rebuilt from the parsed numbers; the interface name must match `utun[0-9]{1,4}`; at most 32 routes per tunnel. The gateway decides these networks (as before), so it can still route all traffic or a network that another tunnel also carries into its tunnel; the app warns about full tunnels and overlaps. The helper replaces an existing route only if it is on the wrong interface, has no gateway and is not a local network; routes of other tunnels and static routes with a gateway are not removed.
  - Selectors inside a reserved block (`0/8`, `127/8`, `169.254/16`, `224/4`, `240/4`) or inside a network that a non-tunnel interface is attached to (your LAN, a part of it, your router's address) are skipped and only reported. Wider selectors, such as a full tunnel, are still installed; the LAN's own, narrower route keeps working. Host and ARP entries, routes with a gateway, other tunnels' routes and routes that overlap a local network are never removed.
  - The tunnel's `utun` device must be new and must be the only interface carrying its virtual IP; if another interface (another VPN) already has that address, the tunnel is refused instead of taking over that VPN's routes. The watchdog never moves the routes to a different interface.
  - When a selector covers the gateway's own address, the helper adds a host route to the gateway through your router and records it in a root-only `0600` file (`/var/run/multigate-vpn/ipsec/<id>.excl`), so that it can be removed even after a crash; it is removed only if no other live IPsec tunnel uses the same gateway.
  - The gateway can change its traffic selectors on a rekey; the watchdog rereads them every 10 seconds with the same rules. If you list networks in the profile (`--net`), the gateway can only narrow those; without them it chooses the networks itself.
  - IPv6 is not tunnelled: IPv6 selectors are ignored, so with a full tunnel IPv6 traffic still leaves outside the tunnel. A gateway that assigns only an IPv6 virtual IP is refused.

## Tunnel DNS

New in 0.8.0, IPsec profiles on macOS only. The helper writes files in `/etc/resolver`, a system directory, so the rules are narrow:

- **Input.** Both `--dns-domain` and `--dns-server` are needed, or neither. At most 8 domains and 2 servers. A server must be an IPv4 address that is not unspecified, loopback, multicast or broadcast. A domain must be lowercase letters, digits and `-`, in at least two labels of 1 to 63 characters, with a letter in the last label, not under `arpa`, with no leading or trailing dot. So it cannot contain `/` or `..` and always names a file directly inside `/etc/resolver`. A domain may not cover the gateway's own name (case-insensitive, with or without a trailing dot on the gateway name), so a reconnect never depends on a DNS server that is only reachable through the tunnel. Both the app and the helper check this.
- **Server inside the tunnel.** After the routes are installed, every server must lie inside the tunnel's remote traffic selectors. If one does not, no file is written and a warning is logged: queries for the company's names should not leave in clear text over another path.
- **Ownership.** Each file starts with `# multigate-vpn <profile id>`. The helper writes a file only if no file of that name exists, or if the existing one is a regular file (not a link), at most 4 KiB, with this profile's marker. New files are created with `O_EXCL` and `O_NOFOLLOW`, mode `0644`. A file without the marker, or with another profile's marker, is not changed, and the app shows a warning.
- **Record first.** Before writing any file, the helper writes the list of domains to its root-only record `/var/run/multigate-vpn/<id>.dns`. If the record cannot be written, tunnel DNS is not set up.
- **Removal.** When the tunnel goes down (stdin closed, a signal, the gateway dropping the SA), the helper removes the files listed in the record, and only those that still carry the marker. If a file cannot be removed, the record stays, so a later cleanup tries again.
- **Leftovers.** When the helper service starts, and when an IPsec tunnel starts or stops, the helper also scans `/etc/resolver` directly and removes regular files with a `# multigate-vpn <id>` marker whose profile has no running tunnel. This does not depend on the records, which are lost at boot (`/var/run` is emptied), so files left by a crash or a power cut are removed too. A file is never removed unless it is a regular file of at most 4 KiB whose first line is exactly that marker. On the sudo path there is no service start, so the scan runs only when an IPsec tunnel starts or stops.
- **What it gives the caller.** Whoever can run `ipsec-up` can send names under the listed domains to a DNS server inside a tunnel to a gateway of their choice. This is narrower than the routes such a gateway can already pull into its tunnel (see below), but it is a new effect: before 0.8.0, IPsec tunnels did not change DNS at all.
- **Public domains are accepted.** The domain check is about form, not ownership: a public domain (for example `example.com`, as long as it does not cover the gateway's name) is accepted, and its names would then go to the tunnel's DNS server. The server must lie inside the tunnel's networks, and connections to those names are still protected by TLS where the services use it.
- **Not supported:** single-label domains (`corp`, `lan`) and internationalized domain names (non-ASCII, IDN).

## Known trade-offs

**Who can drive the helper.** On the sudo path, the sudoers rule lets **any process running as your user** open or close tunnels for your saved profiles without a password, with any arguments the allow-lists accept. On the service path only the signed app can connect, but a process running as your user can still change the profile file and start the app (see [Limits](#the-helper-service-macos-13-new-in-080)). In both cases the helper validates everything it is given.

**Homebrew engines.** The helper runs the tunnel engines from Homebrew: openfortivpn, openconnect and wg-quick from `/opt/homebrew/bin`, openvpn from `/opt/homebrew/sbin` (or `/opt/homebrew/opt/openvpn/sbin`) with its libraries (`openssl@3`/`openssl@4`, `lzo`, `lz4`, `pkcs11-helper`), and strongSwan's charon and its plugins from `/opt/homebrew/opt/strongswan`. Those directories are writable by your user. Malware already running under your account could replace one of those files and so gain root the next time a tunnel starts. This is the same exposure as any passwordless sudo rule that points at Homebrew software, and the helper service does not change it: the service checks who calls it, not the engines it runs. If that is not acceptable for your machine, install the engines and their libraries in a root-owned prefix.

**Helper service and tunnel DNS (0.8.0).** Three trade-offs are described in their sections above: the service's signature requirement does not pin a version, so an older signed 0.8.x app is accepted (a downgrade); tunnel DNS accepts public domains too, limited by the rule that the DNS server must be inside the tunnel's networks and by TLS on the services themselves; and single-label and internationalized domains are not supported.

**Tunnels of the caller's choosing.** On the sudo path any process running as your user can ask the helper to bring up a WireGuard tunnel with a config of its own; on the service path it has to go through the app, for example by editing the profile file. That config can send all traffic (`AllowedIPs = 0.0.0.0/0`) and DNS to a server of the attacker's choosing, which would normally need an administrator password. `ipsec-up` is similar: it can be pointed at any gateway with any pre-shared key, and that gateway decides which networks go through the tunnel, all traffic included. IPsec tunnels change DNS only for the domains listed with `--dns-domain` (see [Tunnel DNS](#tunnel-dns)). `ovpn-up` is similar too: a config of its own can point at any OpenVPN server, and that server can push routes, including `redirect-gateway`, that send all traffic through it. DNS is not changed by OpenVPN tunnels. The planned fix is to keep profiles in a root-owned store, so that the helper accepts only a profile id.

**IKEv2 "PSK only".** With no EAP step, the client sends its pre-shared-key-based AUTH payload in the first IKE_AUTH request, before it has verified the gateway. Someone who can impersonate the gateway's address (a spoofed DNS answer, a hostile network) can capture that payload and try to guess the key offline. Everyone with the key gets in, and there is no per-user login or revocation. Use a long random key (at least 32 characters) that is unique to each gateway, or prefer PSK + EAP where the gateway supports it.

**IKEv2 certificate + EAP.** The gateway is accepted only if it signs with a certificate that chains to ISRG Root X1 or X2, whose subject is exactly `CN=<server name>`, and if it sends that DN as its IKE identity. A wildcard subject (`CN=*.example.com`) does not match. In practice the gateway needs a Let's Encrypt certificate for that name, and on a FortiGate the local ID must be left empty: a gateway that sends a domain name (`FQDN`) as its identity is refused. Remaining risks:

- Anyone who controls the domain's DNS, or can otherwise pass Let's Encrypt's domain validation for that name, can get a valid certificate for it and impersonate the gateway.
- Revocation is not checked (no CRL, no OCSP). A certificate whose private key was stolen stays acceptable until it expires (Let's Encrypt certificates are valid for 90 days or less).
- A peer that fails these checks does not receive an EAP response: charon verifies the gateway's certificate chain, subject and RSA signature before it answers the EAP challenge. This was observed against real FortiGates. The log shows `authentication of 'CN=…' with RSA signature successful` before the EAP exchange, and with a wrong expected identity the connection ended with an authentication failure (AUTH_FAILED) before any EAP step.

**OpenVPN password in memory.** The helper does not pass `auth-nocache`. The password file is deleted 3 seconds after OpenVPN starts, so on a renegotiation (`reneg-sec`) or a soft restart OpenVPN takes the password from its own memory; with `auth-nocache` it would try to read the deleted file and the tunnel would drop. The cost is that the password stays in the memory of the root `openvpn` process for as long as the tunnel is up.

**OpenVPN runs as root for the whole session.** It does not drop privileges, because on macOS it could then no longer remove its routes when it exits. A memory-safety bug in OpenVPN or OpenSSL that a server can trigger would run as root.

**What an OpenVPN server can push.** With `pull` (implied by `--client`), the server decides the routes: it can push `redirect-gateway` (all traffic), routes through `net_gateway`, or a network narrower than one that another tunnel carries, and so take that traffic. It can also push timers such as `inactive` and `session-timeout`. This is the same trust that OpenConnect and IPsec gateways get. The app warns about full tunnels and overlapping networks, but it does not block them. Pushed `verb` and `mute` are ignored, and pushed DNS settings are not applied.

DH group 2 (`modp1024`) is offered only because some older gateways still require it. It is weak; use group 14 or higher where the gateway allows it.

## Windows (in development)

Everything above is about macOS. The Windows version is not released yet: no installer has been published and builds are unsigned. The app ships no privileged code on Windows: there is no helper, no sudoers rule and no service of its own. IPsec tunnels are set up by Windows' built-in IKEv2 client; OpenVPN tunnels by OpenVPN's own Interactive Service (see [OpenVPN on Windows](#openvpn-on-windows)).

### IPsec on Windows

- **No administrator rights.** The app and its tunnel processes run as your user. The tunnel is set up by Windows' built-in IKEv2 client through the RAS API.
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

### OpenVPN on Windows

New in 0.7.0, tested only against a test server in a virtual machine. The details below may still change after review.

- **Where the privilege is.** The user installs the official OpenVPN Community client (2.7 or later); the app does not install or update it. Its **Interactive Service** runs as SYSTEM and sets up the adapter, routes and DNS. `openvpn.exe` runs under your account. The app itself never runs elevated, except for the one-time group setup below.
- **The real boundary is the OpenVPN service.** The app runs every config through the same allow-list as the macOS helper (`helper/src/ovpn.rs`) and adds its own options after it (`--script-security 1`, `--auth-retry none`, `--verb 3`). But the service does not check what is in a config. Any program running as a member of "OpenVPN Administrators" (or Administrators) can ask it to start OpenVPN with any config, with or without this app. That is how the service works for `openvpn-gui` as well.
- **One-time group setup.** If your account is in neither group, the app can add it to "OpenVPN Administrators" after one UAC prompt. Before the prompt, the window explains what the membership means and asks for a second click. The elevated process is not the app: it is Windows' own `powershell.exe` from the System32 folder, given a fixed script with `-EncodedCommand`, so a DLL dropped next to the app (which lives in a folder your account can write to) is not loaded with administrator rights. The script loads only the built-in LocalAccounts module from System32, creates the group if it does not exist, and adds your account by its SID. Your SID is read from the app's own token (`S-1-5-21-…` or `S-1-12-1-…`; the built-in Administrator and Guest accounts are refused). The group name is read from OpenVPN's registry setting and used only if it is letters, digits, spaces and `- _ .`, and only if it is a local group, not a built-in one such as Administrators. The app's executable is also built with `/DEPENDENTLOADFLAG:0x800`, so the DLLs it imports are loaded from System32 only.
- **What the membership allows.** Members of "OpenVPN Administrators" can start any OpenVPN config with any option through the SYSTEM service, without a prompt: routes and DNS for all traffic, plugins, and `up` scripts. `openvpn.exe` runs with your account's elevated (High integrity) token when your account is an administrator. This applies to every program running under your account, not only to MultiGate VPN, and the membership stays when the app is uninstalled. To undo it: `net localgroup "OpenVPN Administrators" <your user name> /delete`. The same is true of the official OpenVPN GUI.
- **Elevation in general.** Like any UAC prompt, the elevated PowerShell can inherit environment settings that malware under your account may have written to `HKCU\Environment` (for example .NET profiler variables). The app cannot prevent this; it is a general Windows weakness of elevating from a compromised account.
- **Talking to the service.** The app connects to the service's named pipe and checks that the pipe's server process is the running `OpenVPNServiceInteractive` service before it sends anything.
- **Password.** Not written to disk and not passed as an argument. OpenVPN opens a management port on `127.0.0.1` only, protected by a random password that the app hands over through the service. Before sending anything on that connection, the app checks that the process on the other end is the `openvpn.exe` the service started. Then it sends the username and password. The app does not add `auth-nocache`.
- **Config file.** OpenVPN reads its config from a file. The filtered config, private key included, is written to `%LOCALAPPDATA%\MultiGate VPN\ovpn\<id>.ovpn` with a protected ACL (no inheritance, only SYSTEM and your account), and deleted as soon as OpenVPN has read it, normally within seconds. OpenVPN's own log for the session is kept in the same folder and deleted when the tunnel ends.
- **Secrets at rest.** The config and password are kept in Windows Credential Manager. Because one entry is limited to 2560 bytes, a long config is split across numbered entries.
- **DNS.** Pushed `block-outside-dns` and `dns …` options are ignored, so one server cannot pull every name lookup into its tunnel. A DNS server pushed as `dhcp-option DNS` is set only on that tunnel's adapter. Pushed `verb`, `mute` and `route-method` are ignored too.
- **Lifetime.** Each tunnel process holds a named mutex for its profile and starts OpenVPN with an exit event (`--service`). When its stdin closes, it signals the event and OpenVPN shuts down. If the tunnel process is killed, OpenVPN can stay up until the app notices: the app ends ownerless OpenVPN sessions when a tunnel process exits, when it starts, and when the next OpenVPN tunnel starts.
- **What a server can push** is the same as on macOS (routes, `redirect-gateway`), except that on Windows there is no route analysis yet, so the app does not warn about full tunnels or overlapping networks.

## Automatic updates

The app checks `https://github.com/hzkucuk/multigate-vpn/releases/latest/download/latest.json` over HTTPS, 20 seconds after it starts and every 6 hours after that. The request carries no profile data.

- **Signature.** Every installer and archive is signed with a minisign key when the release is built. The public key is built into the app (`plugins.updater.pubkey` in `tauri.conf.json`). The updater downloads the file, checks its signature against that key and refuses it if they do not match. A compromised GitHub account or a forged `latest.json` cannot install code unless it also has the private key.
- **Private key.** The key is kept offline on the maintainer's machine and, for the Windows builds, as an encrypted GitHub Actions secret. If it is lost, existing installs can no longer be updated automatically; if it leaks, an attacker who can also serve `latest.json` could push an update. In either case a new key is shipped in a manually downloaded release.
- **No silent installs.** A found update is only shown. It is installed when you confirm it in the window; the app then closes its tunnels, installs and restarts. On Windows the NSIS installer runs in passive mode (a progress bar, no questions).
- **macOS.** Release builds are signed with a Developer ID and notarized; the minisign signature is checked in addition. With the helper service (macOS 13+, from 0.8.0) the helper is part of the bundle and is replaced with it; macOS keeps the approval, and launchd checks the new binary's signature when it starts it. On the sudo path (macOS 12) the helper is not updated by the updater: after an update that changes it, the app asks you to reinstall it, which needs your administrator password as before.
- **Limited testing.** 0.7.0 was the first release published with the updater. The update from 0.8.0 to a later version, with the helper service, has not been tried yet.

## Reporting a vulnerability

Please open a GitHub security advisory ("Report a vulnerability" on the Security tab) rather than a public issue.
