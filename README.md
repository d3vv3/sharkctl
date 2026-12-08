<p align="center">
  <img src="docs/logo.svg" alt="sharkctl logo" width="160">
</p>

<h1 align="center">sharkctl</h1>

<p align="center">A command-line client for Surfshark VPN on Linux.</p>

sharkctl is a command-line client for Surfshark VPN. It logs in to your account, picks a server, and hands the connection to NetworkManager. It supports WireGuard and OpenVPN (UDP and TCP).

sharkctl was formerly called mako. Its old directories and connections are picked up automatically (see Upgrading).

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
sharkctl login          # email, password, then the 2FA code if your account has one
sharkctl login --code   # shows a code; approve it in another logged-in Surfshark app or site
```

## Commands

```
sharkctl login                         # log in
sharkctl logout                        # forget the session
sharkctl whoami                        # email, service credentials, WireGuard key expiry
sharkctl locations --country de        # list servers (also --city, --type, --p2p, --protocol, --sort, --json)
sharkctl fetch                         # write WireGuard and OpenVPN config files for use outside sharkctl
sharkctl connect de                    # connect to the best server in Germany
sharkctl connect de-fra --protocol openvpn-tcp
sharkctl connect --cleanweb            # reconnect to the last target with CleanWeb DNS
sharkctl status                        # connection state and details (--json for scripts)
sharkctl disconnect                    # drop the sharkctl connection
sharkctl key show                      # public key and expiry
sharkctl key rotate                    # make and register a new WireGuard key
sharkctl config get mtu                # read a setting
sharkctl config set mtu 1280           # change a setting
sharkctl completions zsh               # shell completions (bash, zsh, fish)
```

`key rotate` does not touch configs written by `sharkctl fetch`; run `sharkctl fetch` again to give them the new key.

Settings: `default-protocol`, `cleanweb`, `home-country`, `api-base-url`, `mtu`.

With no target, `connect` uses the last target, then `home-country`.

`--protocol openvpn` on `locations` and `fetch` covers both UDP and TCP. `connect` takes `openvpn-udp` or `openvpn-tcp`.

## Locations output

`sharkctl locations` prints plain columns: Name, Country, City, Type, Load and Protocols. Columns are separated by two spaces and Load is right-aligned. The header is bold only when the output is a terminal and `NO_COLOR` is unset or empty. Piped output has no escape codes. `--json` is unchanged.

## Ctrl-C during connect

- Early on (looking up the server, calling the API), Ctrl-C exits at once with code 130.
- Once sharkctl starts changing connections, the first Ctrl-C prints `cancelling...`. sharkctl removes the half-made connection and exits with 130: `sharkctl: connect cancelled - not connected to the VPN`. If the cleanup fails, the message ends with `run sharkctl disconnect`.
- A second Ctrl-C exits at once. A sharkctl connection may be left, so run `sharkctl disconnect`.
- After the connection is activated, a Ctrl-C exits with 130 and the VPN stays up. Run `sharkctl disconnect` to stop it.

## How a target is chosen

sharkctl tries these in order and stops at the first match:

1. Short name, like `de-fra`.
2. Full hostname, like `de-fra.prod.surfshark.com`.
3. Country code, like `de`.
4. Prefix of the short name, like `uk`.
5. City, like `frankfurt`.
6. Country, like `germany`.

Matching ignores case. If several servers match, sharkctl takes the one with the lowest load. Regular servers come before static ones. Obfuscated servers come last. A static server is used when you name it (steps 1 and 2).

## Files

| Path | What |
| --- | --- |
| `~/.config/sharkctl/config.toml` | settings |
| `~/.local/state/sharkctl/session.json` | last target and connection info, no secrets (mode 0600) |
| `~/.cache/sharkctl/servers.json` | cached server list |
| `~/.cert/sharkctl/` | OpenVPN CA and tls-auth key |
| `~/.local/share/sharkctl/configs/` | output of `sharkctl fetch` |

The CA and tls-auth files live in `~/.cert` so SELinux lets NetworkManager read them.

Set `SHARKCTL_HOME` to move all of these under one directory.

## Security

- Your account password is never stored.
- The login tokens, the WireGuard private key and the OpenVPN service credentials are kept in the system keyring (see below), not in `session.json`.
- Secrets go to NetworkManager over D-Bus. They never appear on a command line.
- Connections are volatile. They are never written to `/etc/NetworkManager` and disappear when NetworkManager restarts.
- `sharkctl key show` never prints the private key.
- `sharkctl fetch` writes the WireGuard private key into the `.conf` files (mode 0600) under `~/.local/share/sharkctl/configs/wireguard`. Keep them private.

## Keyring

sharkctl stores its secrets in the Secret Service keyring (the `default` collection, which is the `login` keyring in GNOME Keyring). There is one item per state directory, labelled `sharkctl session secrets`, with the attributes `application = sharkctl` and `state-dir`. It holds the login tokens, the WireGuard private key and the OpenVPN service credentials. `session.json` keeps only the last target and the connection info.

There is no plain-file fallback.

- If the keyring is unavailable or locked, commands that need secrets fail with `cannot use the system keyring (<reason>) - unlock it, e.g. by logging in to the desktop, and retry`.
- With a desktop session (`WAYLAND_DISPLAY` or `DISPLAY` is set), sharkctl asks the keyring to unlock. Without one, for example over SSH, it fails at once.
- `disconnect` never needs the keyring. Neither do `locations`, `config`, `completions` and `fetch --protocol openvpn`.
- `status` without the keyring prints the connection info, warns `keyring unavailable - skipping IP check` and exits 0.

Upgrading from v1: the first command that needs secrets moves them from `session.json` to the keyring and prints `moved secrets from session.json to the system keyring`. If the keyring fails, `session.json` is left as it was. Until the move, `status` skips the IP check and tells you to run `sharkctl whoami`.

If the item is corrupt, sharkctl says so and prints the command with the real state directory. Remove it and log in again:

```
secret-tool clear application sharkctl state-dir <path>
```

## Upgrading from mako

On the first run without `SHARKCTL_HOME`, sharkctl moves the old `mako` directories (config, state, cache, data and `~/.cert/mako`) to their `sharkctl` names and prints a line for each. A directory is only moved if the new one does not exist yet; nothing is merged or overwritten. If a move fails, sharkctl warns and carries on with the new directory. `MAKO_HOME` is no longer read. Use `SHARKCTL_HOME` instead, and move the old directory yourself. Connections named `mako-*` that an older version started are still found by `status` and stopped by `disconnect` and by the next `connect`.

## Polkit

sharkctl asks NetworkManager to add and activate connections. If your user is in the `wheel` group, polkit allows this without a password prompt. Other users may get a prompt.

## Known limits

- IPv4 only.
- No IKEv2.
- No kill switch.
- No multi-hop.
- Old WireGuard keys are not removed from your Surfshark account.

## License

MIT, see [LICENSE](LICENSE). sharkctl is not affiliated with Surfshark.
