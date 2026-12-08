# mako

mako is a command-line client for Surfshark VPN. It logs in to your account, picks a server, and hands the connection to NetworkManager. It supports WireGuard and OpenVPN (UDP and TCP).

## Requirements

- Linux with NetworkManager.
- A recent NetworkManager-openvpn (tested with the Fedora 45 package, 1.12.5).
- WireGuard support in the kernel or in NetworkManager.
- A Surfshark account.

## Install

```
cargo install --path .
```

## Login

```
mako login          # email, password, then the 2FA code if your account has one
mako login --code   # shows a code; approve it in another logged-in Surfshark app or site
```

## Commands

```
mako login                         # log in
mako logout                        # forget the session
mako whoami                        # email, service credentials, WireGuard key expiry
mako locations --country de        # list servers (also --city, --type, --p2p, --protocol, --sort, --json)
mako fetch                         # write WireGuard and OpenVPN config files for use outside mako
mako connect de                    # connect to the best server in Germany
mako connect de-fra --protocol openvpn-tcp
mako connect --cleanweb            # reconnect to the last target with CleanWeb DNS
mako status                        # connection state and details (--json for scripts)
mako disconnect                    # drop the mako connection
mako key show                      # public key and expiry
mako key rotate                    # make and register a new WireGuard key
mako config get mtu                # read a setting
mako config set mtu 1280           # change a setting
mako completions zsh               # shell completions (bash, zsh, fish)
```

`key rotate` does not touch configs written by `mako fetch`; run `mako fetch` again to give them the new key.

Settings: `default-protocol`, `cleanweb`, `home-country`, `api-base-url`, `mtu`.

With no target, `connect` uses the last target, then `home-country`.

`--protocol openvpn` on `locations` and `fetch` covers both UDP and TCP. `connect` takes `openvpn-udp` or `openvpn-tcp`.

## Locations output

`mako locations` prints plain columns: Name, Country, City, Type, Load and Protocols. Columns are separated by two spaces and Load is right-aligned. The header is bold only when the output is a terminal and `NO_COLOR` is unset or empty. Piped output has no escape codes. `--json` is unchanged.

## Ctrl-C during connect

- Early on (looking up the server, calling the API), Ctrl-C exits at once with code 130.
- Once mako starts changing connections, the first Ctrl-C prints `cancelling...`. mako removes the half-made connection and exits with 130: `mako: connect cancelled - not connected to the VPN`. If the cleanup fails, the message ends with `run mako disconnect`.
- A second Ctrl-C exits at once. A mako connection may be left, so run `mako disconnect`.

## How a target is chosen

mako tries these in order and stops at the first match:

1. Short name, like `de-fra`.
2. Full hostname, like `de-fra.prod.surfshark.com`.
3. Country code, like `de`.
4. Prefix of the short name, like `uk`.
5. City, like `frankfurt`.
6. Country, like `germany`.

Matching ignores case. If several servers match, mako takes the one with the lowest load. Regular servers come before static ones. Obfuscated servers come last. A static server is used when you name it (steps 1 and 2).

## Files

| Path | What |
| --- | --- |
| `~/.config/mako/config.toml` | settings |
| `~/.local/state/mako/session.json` | last target and connection info, no secrets (mode 0600) |
| `~/.cache/mako/servers.json` | cached server list |
| `~/.cert/mako/` | OpenVPN CA and tls-auth key |
| `~/.local/share/mako/configs/` | output of `mako fetch` |

The CA and tls-auth files live in `~/.cert` so SELinux lets NetworkManager read them.

Set `MAKO_HOME` to move all of these under one directory.

## Security

- Your account password is never stored.
- The login tokens, the WireGuard private key and the OpenVPN service credentials are kept in the system keyring (see below), not in `session.json`.
- Secrets go to NetworkManager over D-Bus. They never appear on a command line.
- Connections are volatile. They are never written to `/etc/NetworkManager` and disappear when NetworkManager restarts.
- `mako key show` never prints the private key.

## Keyring

mako stores its secrets in the Secret Service keyring (the `default` collection, which is the `login` keyring in GNOME Keyring). There is one item per state directory, labelled `mako session secrets`, with the attributes `application = mako-vpn` and `state-dir`. It holds the login tokens, the WireGuard private key and the OpenVPN service credentials. `session.json` keeps only the last target and the connection info.

There is no plain-file fallback.

- If the keyring is unavailable or locked, mako fails with `cannot use the system keyring (<reason>) - unlock it, e.g. by logging in to the desktop, and retry`.
- With a desktop session (`WAYLAND_DISPLAY` or `DISPLAY` is set), mako asks the keyring to unlock. Without one, for example over SSH, it fails at once.
- `disconnect` always works. It never needs the keyring. Neither do `locations`, `config`, `completions` and `fetch --protocol openvpn`.
- `status` without the keyring prints the connection info, warns `keyring unavailable - skipping IP check` and exits 0.

Upgrading from v1: the first command that needs secrets moves them from `session.json` to the keyring and prints `moved secrets from session.json to the system keyring`. If the keyring fails, `session.json` is left as it was. Until the move, `status` skips the IP check and tells you to run `mako whoami`.

If the item is corrupt, mako says so. Remove it and log in again:

```
secret-tool clear application mako-vpn
```

## Polkit

mako asks NetworkManager to add and activate connections. If your user is in the `wheel` group, polkit allows this without a password prompt. Other users may get a prompt.

## Known limits

- IPv4 only.
- No IKEv2.
- No kill switch.
- No multi-hop.
- Old WireGuard keys are not removed from your Surfshark account.
