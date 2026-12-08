# sharkctl - a Surfshark CLI client in Rust

Status: approved 2026-12-07
Project location: ~/projects/mako (new git repo; nothing exists yet)

## Intent

A small, terminal-only replacement for Surfshark's official app on the
user's laptop (Fedora 45, Sway, NetworkManager, systemd-resolved, user is
in `wheel`). sharkctl logs in to Surfshark, collects VPN configs, creates the
credentials each protocol needs, lists locations, and connects and
disconnects, all from the command line.

## Goals

- Log in (email + password + 2FA, or login code), keep the session alive,
  log out.
- Collect all WireGuard and OpenVPN configs, on demand (`sharkctl fetch`)
  and automatically when `connect` needs something.
- Create and register a WireGuard keypair automatically; renew/rotate it
  when Surfshark expires it.
- Get the OpenVPN service credentials automatically.
- List locations with filters and load.
- Choose a protocol per connect, with a configurable default.
- Connect, disconnect, status (including public IP check).

## Non-goals (v1)

- IKEv2 (dropped by the user).
- Kill switch (later).
- IPv6 (IPv4 only; the tunnel interface gets IPv6 disabled, IPv6 traffic
  on other interfaces is not touched).
- Multi-hop / double VPN (not in the server list API we use).
- CleanWeb beyond picking CleanWeb DNS servers; no Nexus, IP rotator,
  Alternative ID, split tunnelling.
- GUI, tray, own daemon; non-Linux platforms; non-NetworkManager systems.
- Own tunnel implementation (no userspace WireGuard / OpenVPN code).

## Anti-goals

- Leaving the laptop without working network or DNS after a failed
  connect/disconnect or a sharkctl crash.
- Writing the account password anywhere on disk.
- Writing VPN secrets (WireGuard private key, OpenVPN password) into
  NetworkManager's persistent profiles, or exposing them on a command
  line.
- Needing the official Surfshark app.

## Constraints

- Rust, CLI only.
- Surfshark's API is undocumented. Everything below comes from
  reverse-engineering of the official Linux app v3.14.0
  (kylechoidev/surfshark-no-electron, docs/GROUND_TRUTH.md), community
  WireGuard scripts, and our own checks. Keep the API layer isolated and
  easy to patch.
- The user has a real Surfshark account with 2FA enabled to test with.

## Approaches considered (connect)

A. NetworkManager over D-Bus via `zbus` - CHOSEN by the user.
   Temporary ("volatile") connections created with
   `AddAndActivateConnection2` and `persist=volatile`: they live in
   memory only and NetworkManager deletes them when they deactivate.
   Secrets are passed as D-Bus values, never on a command line or on
   disk. sharkctl can wait for the activation state signals and report the
   real failure reason. DNS/routing stay with NetworkManager and
   systemd-resolved, survives suspend and wifi changes.
B. Run `nmcli` (import + up). Less code, but secrets end up on the
   command line (/proc/*/cmdline) and in /etc/NetworkManager profiles,
   profiles autoconnect by default, and errors have to be scraped from
   text output.
C. `wg-quick` / `openvpn` via sudo, or in-process netlink WireGuard
   (wireguard-control, defguard_wireguard_rs). Needs root, fights
   NetworkManager over DNS and routes, cleanup is ours, and does not help
   with OpenVPN.

## Surfshark API

Base URL `https://api.surfshark.com` (official app also uses
`https://ext2.surfshark.com`; configurable). JSON bodies. Identifying
headers kept in one place (official app sends User-Agent
`SurfsharkLinux/3.14.0 device/desktop`, `x-device-type: desktop`,
`x-device-platform: linux`, `x-device-version: 3.14.0`).

Auth
- `POST /v1/auth/login {username, password}` -> 200 `{token, renewToken}`.
- 2FA (user has it on): login answers 423 with `{token, renewToken}` in
  the body; then `POST /v1/auth/activate {otp}` with `Bearer token` ->
  200/204. Prompt for the code.
- Code login: `POST /v1/account/authorization/create` ->
  `{code, hash, expiresAfter}` (seconds); show the code, the user approves it in
  another logged-in Surfshark app/site; poll `POST /v1/auth/remote
  {hash}` every ~3s -> 404 pending, 200 `{token, renewToken}`; stop at
  expiresAfter seconds.
- Renew: `POST /v1/auth/renew` with `Bearer renewToken` -> new pair;
  400/401 -> "log in again".
- Logout: `POST /v1/auth/logout`; always wipe local session too.
- The HTTP client renews once on 401 and retries the request.

Account
- `GET /v1/account/users/me` -> includes `serviceCredentials
  {username, password}`. No API to regenerate them; if missing, tell the
  user to press "Generate credentials" on my.surfshark.com.

Servers
- `GET /v5/server/clusters/all` (no auth). Verified 2026-12-07: 185
  entries - generic 142, static 36, obfuscated 7; no double/multi-hop.
  Fields: id, country, countryCode, region, regionCode, location (city),
  connectionName (`<short>.prod.surfshark.com`), pubKey (WireGuard key,
  null for the 7 obfuscated), load (0-100), type, tags (p2p, virtual,
  physical, onboarding, cost, ...), coordinates, transitCluster.
- Parse leniently: unknown fields/types/tags must not break sharkctl.

WireGuard
- Keypair: 32 bytes from `getrandom` -> `x25519_dalek::StaticSecret`
  (feature `static_secrets`) -> public key; base64.
- `POST /v1/account/users/public-keys {pubKey}` registers (409 = already
  registered = fine).
- `POST /v1/account/users/public-keys/validate {pubKey}` -> 200 with
  `expiresAt`. Before each connect: if no key, create + register; if
  validate fails or expiry is past/near, re-register; if still rejected,
  generate a new key. One key per machine, never one per connect
  (unknown per-account key limit).
- Tunnel: address 10.14.0.2/16, MTU 1350, peer = cluster pubKey,
  endpoint `<connectionName>:51820`, allowed-ips 0.0.0.0/0,
  persistent-keepalive 25.
- DNS 162.252.172.57, 149.154.159.92; with `--cleanweb` (or config)
  151.236.14.64, 203.21.66.129.

OpenVPN
- Verified 2026-12-07: `https://my.surfshark.com/vpn/api/v1/server/configurations`
  serves a zip without auth (284 files: UDP 1194, TCP 1443). All 284
  files are identical except `remote` host and proto: same CA, same
  tls-auth key (key-direction 1), cipher AES-256-CBC, auth SHA512,
  remote-cert-tls server, tun-mtu 1500, mssfix 1450, ping 15,
  ping-restart 0, reneg-sec 0, auth-user-pass.
- So sharkctl downloads the zip once, extracts the CA and tls-auth key, and
  builds profiles for ANY cluster from the template - including the 36
  static servers that are not in the zip.
- Username/password = service credentials.

IP check
- `GET /v1/server/user` -> `{ip, isp, country, countryCode, city, secured}`.

## Design

### CLI (clap derive)

```
sharkctl login [--code]          # default: email + password (+ 2FA prompt)
sharkctl logout
sharkctl whoami                  # email, service creds present, WG key expiry (the API has no subscription expiry)

sharkctl locations [--country DE] [--city NAME] [--type generic|static|obfuscated]
               [--p2p] [--protocol wireguard|openvpn] [--sort load|name] [--json]
sharkctl fetch [--protocol wireguard|openvpn|all] [--force]

sharkctl connect [TARGET] [--protocol wireguard|openvpn-udp|openvpn-tcp] [--cleanweb]
sharkctl disconnect
sharkctl status [--json]

sharkctl key show | rotate
sharkctl config get|set KEY [VALUE]   # default-protocol, cleanweb, home-country, api-base-url, mtu
sharkctl completions <shell>
```

TARGET resolution (only among clusters usable with the chosen protocol;
obfuscated = OpenVPN only): exact short host (`de-fra`), full hostname,
country code (`de`), short-name prefix, city, country name;
case-insensitive. Several matches -> lowest load, and print which was
picked. In the country, prefix, city and country-name tiers, generic
servers win over static ones, even a less loaded static one; obfuscated
servers come last. A static server is used when named (short name or
hostname). No TARGET -> last
used target, else `home-country` from config, else error with hint.
`home-country` is set on first login from `/v1/server/user` only if no
VPN is active (the IP check would otherwise report the VPN's country).

### Files

- `~/.config/sharkctl/config.toml` - settings.
- `~/.local/state/sharkctl/session.json` (0600, dir 0700) - public data
  only: key expiry, last target, connected_at (UNIX seconds) and
  connected_name (the connection connected_at belongs to). The tokens,
  WireGuard private key and service credentials are in the keyring, see
  "Changes in v2". Never the account password.
- `~/.cache/sharkctl/servers.json` - cluster list + fetch time; refresh if
  older than 1h, on `--force`, or when a target is not found.
- `~/.cert/sharkctl/ca.crt`, `ta.key` - extracted from the zip. They live
  in `~/.cert` so SELinux lets NetworkManager read them.
- `sharkctl fetch` output (the "collect all configs" goal):
  `~/.local/share/sharkctl/configs/wireguard/<short>.conf` (wg-quick format,
  contains private key -> 0600) and
  `~/.local/share/sharkctl/configs/openvpn/<short>_{udp,tcp}.ovpn` (generated
  from template). These are for use outside sharkctl; `connect` does not
  need them.

### NetworkManager backend (zbus async API, driven with `block_on`)

- `trait Backend { connect(&Profile), disconnect(), active() }`;
  one implementation `NmBackend`.
- Connections named `sharkctl-<short>-<proto>`; WireGuard interface name is
  always `sharkctl-wg` (only one sharkctl connection at a time).
- Before connecting, deactivate any active `sharkctl-*` connection.
- Create with `org.freedesktop.NetworkManager.AddAndActivateConnection2`
  (device "/", specific object "/", options `{persist: "volatile"}`).
  Then follow the ActiveConnection `StateChanged` signal until
  ACTIVATED or DEACTIVATED, with a timeout (~30s); on failure report the
  reason and make sure the connection is gone.
- Common settings: `connection.autoconnect=false`,
  `ipv4.dns-search=["~."]`, `ipv4.dns-priority=-50` (all DNS through the
  VPN), `ipv6.method=disabled`.
- WireGuard: `connection.type=wireguard`, `wireguard.private-key`,
  `wireguard.mtu`, one peer (public-key, endpoint, allowed-ips,
  persistent-keepalive), `ipv4.method=manual`, address-data, dns.
- OpenVPN: `connection.type=vpn`,
  `vpn.service-type=org.freedesktop.NetworkManager.openvpn`, `vpn.data`
  with remote, port, proto-tcp, connection-type=password, username,
  password-flags=0, ca, ta, ta-dir=1, cipher, auth, remote-cert-tls,
  tunnel-mtu, mssfix, ping, reneg-seconds (exact key names: check
  NetworkManager-openvpn's properties), `vpn.secrets {password}`.
- Disconnect: `DeactivateConnection` (volatile -> NM deletes it).
- Status: find active `sharkctl-*` connection, show server/protocol/since,
  then `GET /v1/server/user`.
- Polkit: works without a prompt because the user is in `wheel`; note in
  README. Non-wheel fallback (`connection.permissions user:$USER`) is
  not needed for v1.

### Code layout (single crate: lib + bin)

```
src/main.rs           clap + dispatch
src/cli/*.rs          one file per command
src/api/mod.rs        HTTP client, headers, errors, renew-on-401
src/api/auth.rs       login, 2FA, code login, renew, logout
src/api/account.rs    users/me, public-keys register/validate
src/api/servers.rs    clusters, ip check
src/store.rs          paths, config/session/cache, permissions
src/servers.rs        filtering, target resolution
src/wireguard.rs      keypair, key lifecycle, profile + .conf rendering
src/openvpn.rs        zip download, CA/ta extraction, profile + .ovpn rendering
src/backend/mod.rs    Backend trait, Profile type
src/backend/nm.rs     zbus NetworkManager implementation
```

Crates: clap (+ clap_complete), reqwest (default-features = false;
blocking, json, rustls-tls), serde, serde_json, toml, x25519-dalek
(static_secrets), getrandom, base64, zbus (async, via block_on), zip, directories,
rpassword, anyhow, comfy-table. Dev: mockito, tempfile.

### UX

- One-line errors with a hint (`not logged in - run sharkctl login`).
- `--json` on locations and status.
- Token renewal is silent.

## Phases

1. Scaffold repo; API client; login with password + 2FA first, checked
   against the real account early, and real (scrubbed) responses saved
   as test fixtures; then code login, renew, logout, whoami, session
   store.
2. Locations: fetch, cache, filter, target resolution, table/json.
3. WireGuard: key lifecycle, NM D-Bus backend, connect/disconnect/status,
   `fetch --protocol wireguard`.
4. OpenVPN: service credentials, zip -> CA/ta, NM vpn profile,
   `fetch --protocol openvpn`.
5. Polish: completions, README, config command.

## Testing

- Unit: target resolution, config/profile rendering, store permissions.
- HTTP: mockito with fixtures recorded from the real account (2FA 423,
  code-login 404 polling, 409 key register, 401 -> renew).
- NM backend: thin and tested manually; profile building is unit-tested
  separately.
- Manual end-to-end checklist on the laptop: login with 2FA, code login,
  locations, connect WireGuard and OpenVPN UDP/TCP to a generic and a
  static server, `status` shows Surfshark IP, `resolvectl status` shows
  only Surfshark DNS on the default route, disconnect restores normal
  DNS/routes, kill sharkctl during connect and check nothing is left.

## Risks

- Undocumented API changes, or blocked user agents.
- SELinux on Fedora may stop the NetworkManager OpenVPN plugin from
  reading CA/ta files from the home directory. Verify in phase 4; if
  denied, put them under `~/.cert/sharkctl/` (labelled home_cert_t) or pass
  them inline if the plugin supports it.
- AES-256-CBC with OpenVPN 2.6 (data-ciphers fallback) - verify in the
  end-to-end test.
- Unknown limit on registered WireGuard keys.

## Left to the builder

Table layout, error type design, cache TTL, poll intervals, exact
D-Bus plumbing, exact NetworkManager-openvpn key names.

## Changes during implementation

- Code login returns `expiresAfter` (seconds), not `expiresAt`.
- `whoami` shows no subscription expiry; the API has no such field.
- The OpenVPN CA and ta files live in `~/.cert/sharkctl/`, not under
  `~/.local/share/sharkctl/`, because of the SELinux risk above.
- Target resolution prefers generic servers over static ones in the
  country, prefix, city and name tiers.

## Changes in v2

- **Keyring.** Session secrets (tokens, WireGuard key, OpenVPN service
  credentials) live in the Freedesktop Secret Service, in the `default`
  collection (`login` in gnome-keyring), never in `session.json`. One
  item per state dir: label `sharkctl session secrets`, attributes
  `application = sharkctl` and `state-dir` (absolute path). The secret is
  JSON. There is no plain-file fallback.
- **Public file.** `session.json` keeps `last_target`, `connected_at` and
  `connected_name`. Writes read the file as a JSON map, change only those
  keys, keep any other key and write 0600 atomically.
- **Who needs the keyring.** Required: `login`, `logout`, `whoami`,
  `connect`, `key show|rotate`, and `fetch` when WireGuard is included.
  Optional: `status`. Never: `disconnect`, `fetch --protocol openvpn`,
  `locations`, `config`, `completions`.
- **Locked or missing keyring.** A required load unlocks the keyring only
  if `WAYLAND_DISPLAY` or `DISPLAY` is set, so it cannot hang over SSH.
  Otherwise it fails with `cannot use the system keyring (<reason>) -
  unlock it, e.g. by logging in to the desktop, and retry`. `status` never
  unlocks: it prints the connection info, warns `keyring unavailable -
  skipping IP check` and exits 0. `delete` (called when all secrets are
  cleared) unlocks under the same display rule, because deleting from a
  locked collection fails instead of prompting.
- **Corrupt item.** Fails with `the sharkctl keyring item is corrupt - remove
  it with: secret-tool clear application sharkctl state-dir <path>`, with the
  real state dir and no parser text.
- **Migration.** The first required load that finds v1 secret keys in
  `session.json` writes them to the keyring (merged with any existing
  item, file values win), then removes the keys from the file and prints
  `moved secrets from session.json to the system keyring`. If the keyring
  fails, the file is unchanged. `status` does not migrate. While v1 keys
  remain it skips the IP check, because renewed tokens could not be saved,
  and warns `secrets not moved to the keyring yet - run sharkctl whoami once;
  skipping IP check`. Other saves leave the secret item alone and warn
  `not saving login changes until secrets are moved to the keyring - run
  sharkctl whoami`.
- **Save order.** Changed secrets are saved before the public file, or the
  item is deleted when all are empty. The public file is written only if
  its part changed.
- **Ctrl-C during `connect`.** The handler is installed once, only in
  `connect`. Before sharkctl changes connections, Ctrl-C exits 130 at once
  and does not save tokens renewed in that run, like the default SIGINT. From
  just before the old sharkctl connections are deactivated until activation
  settles, the first Ctrl-C prints `cancelling...`. The code checks the flag
  while waiting and around `add_and_activate`. An activation that succeeds
  with the flag set counts as cancelled and is deactivated. The result is
  `ConnectError::Cancelled`: exit 130 and `sharkctl: connect cancelled - not
  connected to the VPN`, with ` - run sharkctl disconnect` added if the cleanup
  failed. Nothing is recorded and OpenVPN credentials are kept. A second
  Ctrl-C exits 130 at once with `stopped - a sharkctl connection may be left,
  run sharkctl disconnect`.
- **`locations` output.** Plain columns (Name, Country, City, Type, Load,
  Protocols) with two spaces between them. `Load` is right-aligned and
  there are no borders or trailing spaces. The header is bold only when
  stdout is a terminal and `NO_COLOR` is unset or empty.
- **`--protocol openvpn`.** On `locations` it filters servers that support
  OpenVPN. On `fetch` it writes both UDP and TCP files. `connect` takes
  `openvpn-udp` or `openvpn-tcp`. The help text says so.
- **Rename.** The tool is now `sharkctl`; `mako` clashed with the Sway
  notification daemon. Env vars are `SHARKCTL_HOME`, `SHARKCTL_SECRETS_FILE`
  and `SHARKCTL_DUMP_DIR`, dirs are `.../sharkctl`, connections are
  `sharkctl-<short>-<proto>` and the WireGuard interface is `sharkctl-wg`.
  Without `SHARKCTL_HOME`, the old `mako` dirs are moved with `rename` when
  the new ones do not exist (never merged, a failed move only warns). Active
  connection detection, `disconnect` and the pre-connect cleanup also accept
  the legacy `mako-` prefix. The keyring item is new in v2, so it has no
  migration.
