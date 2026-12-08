<p align="center">
  <img src="docs/logo.svg" alt="sharkctl logo" width="160">
</p>

<h1 align="center">sharkctl</h1>

<p align="center">Surfshark VPN from the terminal, on Linux.</p>

sharkctl logs in to your Surfshark account, picks a server and hands the connection to NetworkManager. No official app needed. It does WireGuard and OpenVPN, over UDP or TCP.

It used to be called mako. If you used mako before, sharkctl picks up your old setup on its own. See "Upgrading from mako" below.

## What you need

- Linux with NetworkManager
- NetworkManager-openvpn, if you want OpenVPN (tested with 1.12.5 on Fedora 45)
- WireGuard support, in the kernel or in NetworkManager
- A Surfshark account

## Install

sharkctl only runs on Linux for now. There's no macOS or Windows build.

Grab the file for your system from the [Releases](https://github.com/d3vv3/sharkctl/releases) page.

Fedora:

```
sudo dnf install ./sharkctl-*.rpm
```

Ubuntu and Debian:

```
sudo apt install ./sharkctl_*.deb
```

Any other Linux: unpack the `.tar.gz` and put `sharkctl` somewhere on your `PATH`. The shell completions are in the `completions` folder.

There are builds for x86_64 and aarch64. Every release has a `SHA256SUMS` file. To check your download, put it in the same folder and run:

```
sha256sum -c SHA256SUMS --ignore-missing
```

### From source

```
cargo install --path .
```

## Log in

```
sharkctl login          # email and password, then your 2FA code if you use one
sharkctl login --code   # prints a code, approve it in the Surfshark app or website
```

Your password is never saved.

## Use it

```
sharkctl connect de                              # best server in Germany
sharkctl connect de-fra --protocol openvpn-tcp   # a specific server over OpenVPN
sharkctl connect                                 # same place as last time
sharkctl status                                  # what you're connected to, and your IP
sharkctl disconnect

sharkctl locations --country de                  # list servers
sharkctl whoami                                  # who you're logged in as
sharkctl logout
```

A few more:

```
sharkctl fetch                   # write WireGuard and OpenVPN config files for other tools
sharkctl key show                # your WireGuard public key and when it expires
sharkctl key rotate              # make a new WireGuard key
sharkctl config set mtu 1280     # change a setting
sharkctl completions zsh         # shell completions (bash, zsh, fish)
```

Settings you can change: default-protocol, cleanweb, home-country, api-base-url and mtu.

Some notes:

- With no target, connect goes back to the last place you used. If there isn't one, it uses your home country.
- `--cleanweb` switches to Surfshark's ad-blocking DNS.
- On locations and fetch, `--protocol openvpn` means both UDP and TCP. Connect wants `openvpn-udp` or `openvpn-tcp`.
- After key rotate, run fetch again. Config files from an earlier fetch still have the old key.
- locations and status take `--json` for scripts.

## How sharkctl picks a server

It tries these in order and stops at the first match. Case doesn't matter.

1. Short name, like `de-fra`
2. Full hostname, like `de-fra.prod.surfshark.com`
3. Country code, like `de`
4. Start of a short name, like `uk`
5. City, like `frankfurt`
6. Country, like `germany`

If more than one server matches, it takes the least busy one. It prefers regular servers. Static servers only get picked if you name them, and obfuscated ones come last.

## Ctrl-C while connecting

- Before anything changes on your machine, sharkctl just exits.
- Once it starts setting up the connection, it removes the half-made connection and tells you you're not connected.
- If you press Ctrl-C again, it stops right away. A connection may be left behind, so run `sharkctl disconnect`.
- If the VPN is already up, Ctrl-C leaves it up. Use disconnect to stop it.

## Where things are stored

| Path | What's in it |
| --- | --- |
| `~/.config/sharkctl/config.toml` | settings |
| `~/.local/state/sharkctl/session.json` | last target and connection info, no secrets |
| `~/.cache/sharkctl/servers.json` | cached server list |
| `~/.cert/sharkctl/` | OpenVPN certificate files |
| `~/.local/share/sharkctl/configs/` | files written by fetch |

The OpenVPN certificate files are in `~/.cert` because SELinux on Fedora lets NetworkManager read from there.

Set `SHARKCTL_HOME` if you want everything under one directory.

## Secrets and the keyring

Your login tokens, WireGuard private key and OpenVPN credentials go in your system keyring. That's GNOME Keyring or anything else that speaks the Secret Service API. sharkctl doesn't keep them in its own files, and they never show up on a command line. sharkctl hands them to NetworkManager over D-Bus.

If the keyring is locked, sharkctl asks you to unlock it. That only works in a desktop session. Over SSH it fails right away with an error that tells you to unlock it. There's no fallback to a plain file. That's on purpose.

Some commands work without the keyring:

- disconnect, locations, config and completions don't need it.
- fetch only needs it for the WireGuard configs.
- status still shows the connection. It skips the IP check and prints a warning.

Connections only live in memory. NetworkManager never writes them to disk.

One thing to know: fetch writes your WireGuard private key into the .conf files it creates. They're only readable by you, but keep them private.

If the keyring entry ever gets corrupted, sharkctl tells you and prints the command to remove it. It looks like this:

```
secret-tool clear application sharkctl state-dir <path>
```

Then log in again.

## Upgrading from mako

The first time you run sharkctl, it moves your old mako folders to the new names and prints a line for each one. It never overwrites anything. If a sharkctl folder already exists, the old one stays where it is. If a move fails, you get a warning telling you to move it by hand.

Your secrets move into the keyring the first time you run a command that needs them, like whoami. Until then, status skips the IP check and tells you to run whoami.

VPN connections started by mako still show up in status, and disconnect still stops them.

`MAKO_HOME` isn't read anymore. Use `SHARKCTL_HOME`.

## Permissions

sharkctl asks NetworkManager to create and start connections. If you're in the wheel group, that works without a password prompt. Other users might get one.

## What it doesn't do

- IPv6
- IKEv2
- Kill switch
- Multi-hop
- Clean up old WireGuard keys on your Surfshark account

## License

MIT, see [LICENSE](LICENSE). sharkctl isn't affiliated with Surfshark.
