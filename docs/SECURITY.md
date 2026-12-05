# Security model

Creating a tunnel requires root: it brings up a network interface and changes the routing table. MultiGate VPN keeps everything that runs as root in **one small Rust binary** with a narrow interface.

## What the installer changes

**Install helper** runs these steps with administrator rights, after one macOS password prompt:

1. Copies `multigate-helper` from the app bundle to `/usr/local/libexec/multigate-helper` (`root:wheel`, `0755`). Then it checks the root-owned copy against the SHA-256 digest compiled into the app. If the two differ, for example because the file in the bundle was swapped after the password prompt, the copy is deleted and no sudoers rule is written. The check uses `/sbin/sha256`, a compiled binary. `shasum` is avoided because it is a Perl script, and inherited variables such as `PERL5OPT` could make it load code as root. The digest only protects against changes made *after* the app starts: someone who replaces both the app and the helper beforehand defeats it, and only code signing (see the roadmap) can catch that.
2. Writes `/etc/sudoers.d/multigate-vpn` (`root:wheel`, `0440`), after checking it with `visudo -c`. The draft is written to `/var/root`, which only root can write, not to your `$TMPDIR`, so it cannot be swapped between the check and the install. The installer script also clears `PERL5*` and `TMPDIR` and calls every command by its full path.
   ```
   <your-user> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper
   ```

To uninstall:

```bash
sudo rm /usr/local/libexec/multigate-helper /etc/sudoers.d/multigate-vpn
```

## What the helper accepts

Subcommands: `version`, `status`, `connect` (Fortinet SSL), `oc-connect` (OpenConnect), `wg-up` (WireGuard), `disconnect`.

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
- `disconnect` only signals a PID recorded in its own `/var/run/multigate-vpn/` directory, and only after it checks that the process really is `openfortivpn` or `openconnect`. For WireGuard it runs `wg-quick down` on the helper's own copy of the config.

- `connect`, `oc-connect` and `wg-up` keep running while the tunnel is up, and watch their stdin. When it closes, they take the tunnel down. This is how tunnels are closed when the app quits or crashes. WireGuard's config therefore arrives length-prefixed instead of being read until EOF.
- Input is bounded: each line read from stdin is at most 1 KiB, a WireGuard config at most 32 KiB, and the whole input must arrive within 15 seconds or the helper exits.
- Every engine runs with an empty environment, a fixed `PATH` and `/` as the working directory. A per-profile lock (`flock`) stops two operations on the same profile from racing.

## Password handling

- At rest, the password is stored in the macOS Keychain.
- When connecting, the app passes it to the helper on **stdin**, never as an argument, so it never appears in `ps` output.
- Fortinet: the helper writes it to `/var/run/multigate-vpn/<id>.ofv` in a root-only `0700` directory, with file mode `0600`. openfortivpn reads it at startup, and the file is deleted 3 seconds later, or as soon as the tunnel exits.
- OpenConnect: the helper passes the password (and, if set, the one-time code) to openconnect through a pipe (`--passwd-on-stdin`). Nothing is written to disk.
- WireGuard: the sanitized config, which includes the private key, stays in `/var/run/multigate-vpn/<name>.conf` (`0600`, root-only directory) while the tunnel is up, because `wg-quick down` needs it. It is deleted when the tunnel goes down.

## Known trade-offs

The sudoers rule lets **any process running as your user** open or close tunnels for your saved profiles without a password. The helper validates everything it is given. However, it runs openfortivpn from Homebrew (`/opt/homebrew/bin`), and that directory is writable by your user. Malware already running under your account could replace that binary and so gain root. This is the same exposure as any passwordless sudo rule that points at Homebrew software. If that is not acceptable for your machine:

- remove the sudoers file and run the helper through `sudo` with a password, or
- install openfortivpn and its libraries in a root-owned prefix.

The same rule gives a second, deliberate power. Any process running as your user can ask the helper to bring up a WireGuard tunnel with a config of its own. That config can send all traffic (`AllowedIPs = 0.0.0.0/0`) and DNS to a server of the attacker's choosing, which would normally need an administrator password. The planned fix is to keep profiles in a root-owned store, so that the helper accepts only a profile id.

A future signed build will replace the sudoers rule with a privileged helper registered through `SMAppService`, which pins the binary it runs by its code signature.

## Reporting a vulnerability

Please open a GitHub security advisory ("Report a vulnerability" on the Security tab) rather than a public issue.
