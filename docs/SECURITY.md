# Security model

Creating a tunnel requires root: it brings up a network interface and changes the routing table. MultiGate VPN keeps everything that runs as root in **one small Rust binary** with a narrow interface.

## What the installer changes

**Install helper** runs these steps with administrator rights, after one macOS password prompt:

1. Copies `multigate-helper` from the app bundle to `/usr/local/libexec/multigate-helper` (`root:wheel`, `0755`).
2. Writes `/etc/sudoers.d/multigate-vpn` (`root:wheel`, `0440`), after checking it with `visudo -c`:
   ```
   <your-user> ALL=(root) NOPASSWD: /usr/local/libexec/multigate-helper
   ```

To uninstall:

```bash
sudo rm /usr/local/libexec/multigate-helper /etc/sudoers.d/multigate-vpn
```

## What the helper accepts

- Profile id: `[a-z0-9-]{1,48}`. Host: letters, digits, `.`, `-`, `:`. Port: 1–65535. Certificate digest: exactly 64 hex characters. Realm: `[A-Za-z0-9._-]`. OTP: digits only.
- Username and password: no control characters (so no newlines), and no leading or trailing whitespace.
- Any other option is rejected. The helper builds the openfortivpn configuration itself, so callers **cannot** pass arbitrary openfortivpn or pppd options such as `pppd-plugin`.
- `disconnect` only signals a PID recorded in its own `/var/run/multigate-vpn/` directory, and only after it checks that the process really is `openfortivpn`.

## Password handling

- At rest, the password is stored in the macOS Keychain.
- When connecting, the app passes it to the helper on **stdin**, never as an argument, so it never appears in `ps` output.
- The helper writes it to `/var/run/multigate-vpn/<id>.conf` in a root-only `0700` directory, with file mode `0600`. openfortivpn reads it at startup, and the file is deleted 3 seconds later, or as soon as the tunnel exits.

## Known trade-off

The sudoers rule lets **any process running as your user** open or close tunnels for your saved profiles without a password. The helper validates everything it is given. However, it runs openfortivpn from Homebrew (`/opt/homebrew/bin`), and that directory is writable by your user. Malware already running under your account could replace that binary and so gain root. This is the same exposure as any passwordless sudo rule that points at Homebrew software. If that is not acceptable for your machine:

- remove the sudoers file and run the helper through `sudo` with a password, or
- install openfortivpn and its libraries in a root-owned prefix.

A future signed build will replace the sudoers rule with a privileged helper registered through `SMAppService`, which pins the binary it runs by its code signature.

## Reporting a vulnerability

Please open a GitHub security advisory ("Report a vulnerability" on the Security tab) rather than a public issue.
