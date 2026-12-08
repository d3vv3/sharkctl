//! NetworkManager backend over D-Bus.
//!
//! zbus has no blocking API, so every D-Bus call runs inside `zbus::block_on`.

use std::collections::HashMap;
use std::future::poll_fn;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, anyhow};
use zbus::export::futures_core::Stream;
use zbus::proxy::CacheProperties;
use zbus::{Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Variant, block_on};

use super::{ActiveInfo, Backend, OvpnProfile, Profile, WgProfile};
use crate::cancel;

pub type Settings = HashMap<String, HashMap<String, OwnedVariant>>;

const NAME_PREFIX: &str = "sharkctl-";
/// Connections made by v1, when the tool was called mako, are still ours to stop.
const LEGACY_NAME_PREFIX: &str = "mako-";
const WG_INTERFACE: &str = "sharkctl-wg";
pub const ACTIVATION_TIMEOUT: Duration = Duration::from_secs(30);
const DEACTIVATION_WAIT: Duration = Duration::from_secs(5);
const DEACTIVATION_POLL: Duration = Duration::from_millis(100);
/// The longest a wait goes without looking at the cancel flag.
const CANCEL_POLL: Duration = Duration::from_millis(200);

const STATE_ACTIVATED: u32 = 2;
const STATE_DEACTIVATED: u32 = 4;

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager",
    default_service = "org.freedesktop.NetworkManager",
    default_path = "/org/freedesktop/NetworkManager"
)]
trait NetworkManager {
    #[zbus(name = "AddAndActivateConnection2")]
    fn add_and_activate_connection2(
        &self,
        connection: Settings,
        device: &ObjectPath<'_>,
        specific_object: &ObjectPath<'_>,
        options: HashMap<&str, Variant<'_>>,
    ) -> zbus::Result<(
        OwnedObjectPath,
        OwnedObjectPath,
        HashMap<String, OwnedVariant>,
    )>;

    fn deactivate_connection(&self, active_connection: &ObjectPath<'_>) -> zbus::Result<()>;

    #[zbus(property)]
    fn active_connections(&self) -> zbus::Result<Vec<OwnedObjectPath>>;
}

#[zbus::proxy(
    interface = "org.freedesktop.NetworkManager.Connection.Active",
    default_service = "org.freedesktop.NetworkManager"
)]
trait ActiveConnection {
    #[zbus(property)]
    fn id(&self) -> zbus::Result<String>;

    // Not `state`: its property stream would clash with the `state_changed` signal.
    #[zbus(property, name = "State")]
    fn connection_state(&self) -> zbus::Result<u32>;

    #[zbus(signal)]
    fn state_changed(&self, state: u32, reason: u32) -> zbus::Result<()>;
}

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ConnectError {
    #[error("connection failed: {reason}")]
    Failed { reason: String },
    #[error("connection timed out after 30s")]
    Timeout,
    #[error("connect cancelled - not connected to the VPN{}", disconnect_hint(*.left_active))]
    Cancelled { left_active: bool },
}

fn disconnect_hint(left_active: bool) -> &'static str {
    if left_active {
        " - run sharkctl disconnect"
    } else {
        ""
    }
}

fn ov<'a>(v: impl Into<Variant<'a>>) -> anyhow::Result<OwnedVariant> {
    Ok(OwnedVariant::try_from(v.into())?)
}

fn set(s: &mut Settings, section: &str, key: &str, v: OwnedVariant) {
    s.entry(section.into()).or_default().insert(key.into(), v);
}

fn string_map(items: &[(&str, &str)]) -> HashMap<String, String> {
    items
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}

fn dict(items: Vec<(&str, OwnedVariant)>) -> HashMap<String, OwnedVariant> {
    items.into_iter().map(|(k, v)| (k.into(), v)).collect()
}

fn format_uuid_v4(mut b: [u8; 16]) -> String {
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let hex = |r: &[u8]| r.iter().map(|x| format!("{x:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        hex(&b[0..4]),
        hex(&b[4..6]),
        hex(&b[6..8]),
        hex(&b[8..10]),
        hex(&b[10..16])
    )
}

fn uuid_v4() -> anyhow::Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow!("cannot generate a uuid: {e}"))?;
    Ok(format_uuid_v4(b))
}

/// The NetworkManager settings dictionary for `p`, ready for `AddAndActivateConnection2`.
pub fn nm_settings(p: &Profile) -> anyhow::Result<Settings> {
    let mut s = match p {
        Profile::WireGuard(w) => wireguard_settings(w)?,
        Profile::OpenVpn(o) => openvpn_settings(o)?,
    };
    set(&mut s, "connection", "id", ov(p.name())?);
    set(&mut s, "connection", "uuid", ov(uuid_v4()?)?);
    set(&mut s, "connection", "autoconnect", ov(false)?);
    set(&mut s, "ipv4", "dns-search", ov(vec!["~."])?);
    set(&mut s, "ipv4", "dns-priority", ov(-50i32)?);
    set(&mut s, "ipv6", "method", ov("disabled")?);
    Ok(s)
}

fn wireguard_settings(w: &WgProfile) -> anyhow::Result<Settings> {
    let (addr, prefix) = w
        .address
        .split_once('/')
        .with_context(|| format!("invalid address {:?}, expected a.b.c.d/n", w.address))?;
    addr.parse::<Ipv4Addr>()
        .with_context(|| format!("invalid address {addr:?}"))?;
    let prefix: u32 = prefix
        .parse()
        .ok()
        .filter(|n| *n <= 32)
        .with_context(|| format!("invalid prefix length in {:?}", w.address))?;
    let dns = dns_to_u32(&w.dns)?;

    let peer = dict(vec![
        ("public-key", ov(w.peer_public_key.as_str())?),
        ("endpoint", ov(w.endpoint.as_str())?),
        ("allowed-ips", ov(vec!["0.0.0.0/0"])?),
        ("persistent-keepalive", ov(25u32)?),
    ]);
    let address = dict(vec![("address", ov(addr)?), ("prefix", ov(prefix)?)]);

    let mut s = Settings::new();
    set(&mut s, "connection", "type", ov("wireguard")?);
    set(&mut s, "connection", "interface-name", ov(WG_INTERFACE)?);
    set(
        &mut s,
        "wireguard",
        "private-key",
        ov(w.private_key.as_str())?,
    );
    set(&mut s, "wireguard", "mtu", ov(w.mtu)?);
    set(&mut s, "wireguard", "peers", ov(vec![peer])?);
    set(&mut s, "ipv4", "method", ov("manual")?);
    set(&mut s, "ipv4", "address-data", ov(vec![address])?);
    set(&mut s, "ipv4", "dns", ov(dns)?);
    Ok(s)
}

/// NetworkManager stores IPv4 addresses as network-byte-order `u32`s.
fn dns_to_u32(servers: &[String]) -> anyhow::Result<Vec<u32>> {
    servers
        .iter()
        .map(|d| {
            let ip: Ipv4Addr = d
                .parse()
                .with_context(|| format!("invalid dns server {d:?}"))?;
            Ok(u32::from_ne_bytes(ip.octets()))
        })
        .collect()
}

fn openvpn_settings(o: &OvpnProfile) -> anyhow::Result<Settings> {
    let path = |p: &std::path::Path| {
        p.to_str()
            .map(str::to_string)
            .with_context(|| format!("path {} is not valid utf-8", p.display()))
    };
    let (ca, ta) = (path(&o.ca_path)?, path(&o.ta_path)?);
    let data = string_map(&[
        ("connection-type", "password"),
        ("remote", &o.remote),
        ("proto-tcp", if o.tcp { "yes" } else { "no" }),
        ("username", &o.username),
        // 0: NetworkManager owns the secret and does not prompt for it
        ("password-flags", "0"),
        ("ca", &ca),
        ("ta", &ta),
        ("ta-dir", "1"),
        ("cipher", "AES-256-CBC"),
        // openvpn 2.6+ no longer offers CBC unless it is in this list
        (
            "data-ciphers",
            "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
        ),
        ("data-ciphers-fallback", "AES-256-CBC"),
        ("auth", "SHA512"),
        ("remote-cert-tls", "server"),
        ("tunnel-mtu", "1500"),
        ("mssfix", "1450"),
        ("ping", "15"),
        ("ping-restart", "0"),
        ("reneg-seconds", "0"),
        ("dev-type", "tun"),
    ]);

    let mut s = Settings::new();
    set(&mut s, "connection", "type", ov("vpn")?);
    set(
        &mut s,
        "vpn",
        "service-type",
        ov("org.freedesktop.NetworkManager.openvpn")?,
    );
    set(&mut s, "vpn", "user-name", ov(o.username.as_str())?);
    set(&mut s, "vpn", "data", ov(data)?);
    set(
        &mut s,
        "vpn",
        "secrets",
        ov(string_map(&[("password", &o.password)]))?,
    );
    set(&mut s, "ipv4", "method", ov("auto")?);
    if let Some(dns) = &o.dns {
        set(&mut s, "ipv4", "dns", ov(dns_to_u32(dns)?)?);
        // otherwise the pushed servers would be asked as well and CleanWeb would be bypassed
        set(&mut s, "ipv4", "ignore-auto-dns", ov(true)?);
    }
    Ok(s)
}

/// Short name for an `NMActiveConnectionStateReason` value.
fn reason_name(reason: u32) -> String {
    const NAMES: [&str; 15] = [
        "unknown",
        "none",
        "user-disconnected",
        "device-disconnected",
        "service-stopped",
        "ip-config-invalid",
        "connect-timeout",
        "service-start-timeout",
        "service-start-failed",
        "no-secrets",
        "login-failed",
        "connection-removed",
        "dependency-failed",
        "device-realize-failed",
        "device-removed",
    ];
    match NAMES.get(reason as usize) {
        Some(name) => (*name).into(),
        None => format!("reason {reason}"),
    }
}

/// Consumes `(state, reason)` pairs until the connection is activated, deactivated, `cancel`
/// turns true, or time runs out. It looks at `cancel` at least every `CANCEL_POLL`.
pub fn wait_activation(
    rx: &Receiver<(u32, u32)>,
    timeout: Duration,
    cancel: &dyn Fn() -> bool,
) -> Result<(), ConnectError> {
    let deadline = Instant::now() + timeout;
    loop {
        if cancel() {
            return Err(ConnectError::Cancelled { left_active: false });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left.min(CANCEL_POLL)) {
            Ok((STATE_ACTIVATED, _)) => return Ok(()),
            Ok((STATE_DEACTIVATED, reason)) => {
                return Err(ConnectError::Failed {
                    reason: reason_name(reason),
                });
            }
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) if left <= CANCEL_POLL => {
                return Err(ConnectError::Timeout);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err(ConnectError::Failed {
                    reason: "lost the state listener".into(),
                });
            }
        }
    }
}

/// An activation that succeeded while the user cancelled still counts as cancelled.
pub fn settle(result: Result<(), ConnectError>, cancelled: bool) -> Result<(), ConnectError> {
    match result {
        Ok(()) if cancelled => Err(ConnectError::Cancelled { left_active: false }),
        other => other,
    }
}

/// Passes `result` through, calling `deactivate` first when it is an error. `deactivate`
/// returns true when the connection could not be removed; a `Cancelled` error records that.
pub fn finish_activation(
    result: Result<(), ConnectError>,
    deactivate: impl FnOnce() -> bool,
) -> Result<(), ConnectError> {
    match result {
        Err(ConnectError::Cancelled { .. }) => Err(ConnectError::Cancelled {
            left_active: deactivate(),
        }),
        Err(e) => {
            deactivate();
            Err(e)
        }
        ok => ok,
    }
}

async fn nm_proxy(conn: &Connection) -> zbus::Result<NetworkManagerProxy<'static>> {
    NetworkManagerProxy::builder(conn)
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

async fn active_proxy(
    conn: &Connection,
    path: OwnedObjectPath,
) -> zbus::Result<ActiveConnectionProxy<'static>> {
    ActiveConnectionProxy::builder(conn)
        .path(path)
        .cache_properties(CacheProperties::No)
        .build()
        .await
}

/// Whether a connection id was made by this tool: the current prefix or the legacy one.
pub fn is_ours(id: &str) -> bool {
    id.starts_with(NAME_PREFIX) || id.starts_with(LEGACY_NAME_PREFIX)
}

/// Active connections that are ours. Entries that vanish mid-listing are skipped.
async fn active_ours(
    conn: &Connection,
) -> zbus::Result<Vec<(OwnedObjectPath, ActiveConnectionProxy<'static>)>> {
    let mut found = Vec::new();
    for path in nm_proxy(conn).await?.active_connections().await? {
        let Ok(proxy) = active_proxy(conn, path.clone()).await else {
            continue;
        };
        if proxy.id().await.is_ok_and(|id| is_ours(&id)) {
            found.push((path, proxy));
        }
    }
    Ok(found)
}

async fn deactivate(conn: &Connection, path: &OwnedObjectPath) -> zbus::Result<()> {
    nm_proxy(conn).await?.deactivate_connection(path).await
}

/// Tries every sharkctl connection, so one failure does not leave the others up.
/// Returns how many were really deactivated.
async fn deactivate_all(conn: &Connection) -> zbus::Result<usize> {
    let found = active_ours(conn).await?;
    let mut results = Vec::new();
    for (path, _) in &found {
        results.push(deactivate(conn, path).await);
    }
    settle_deactivations(results)
}

/// D-Bus error names `DeactivateConnection` uses for a connection that has already vanished.
const GONE_ERRORS: [&str; 3] = [
    "org.freedesktop.DBus.Error.UnknownObject",
    "org.freedesktop.NetworkManager.ConnectionNotActive",
    "org.freedesktop.NetworkManager.UnknownConnection",
];

/// A connection that is already gone needs no deactivation.
fn already_gone(e: &zbus::Error) -> bool {
    match e {
        // zbus turns the standard D-Bus error names into `fdo::Error` variants
        zbus::Error::FDO(e) => matches!(**e, zbus::fdo::Error::UnknownObject(_)),
        zbus::Error::MethodError(name, ..) => GONE_ERRORS.contains(&name.as_str()),
        _ => false,
    }
}

/// The number of successful deactivations, or the first error that is not `already_gone`.
fn settle_deactivations(results: Vec<zbus::Result<()>>) -> zbus::Result<usize> {
    let mut done = 0;
    let mut failure = None;
    for r in results {
        match r {
            Ok(()) => done += 1,
            Err(e) if already_gone(&e) => {}
            Err(e) => failure = failure.or(Some(e)),
        }
    }
    failure.map_or(Ok(done), Err)
}

/// Calls `done` every `interval` until it returns true; false if `timeout` ran out or
/// `cancel` turned true first.
fn wait_until(
    timeout: Duration,
    interval: Duration,
    mut done: impl FnMut() -> bool,
    cancel: &dyn Fn() -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if done() {
            return true;
        }
        if cancel() || Instant::now() >= deadline {
            return false;
        }
        thread::sleep(interval);
    }
}

async fn add_and_activate(conn: &Connection, settings: Settings) -> zbus::Result<OwnedObjectPath> {
    let root = ObjectPath::from_static_str_unchecked("/");
    let options = HashMap::from([("persist", Variant::from("volatile"))]);
    let (_, active, _) = nm_proxy(conn)
        .await?
        .add_and_activate_connection2(settings, &root, &root, options)
        .await?;
    Ok(active)
}

async fn first_active(conn: &Connection) -> zbus::Result<Option<ActiveInfo>> {
    let Some((_, proxy)) = active_ours(conn).await?.into_iter().next() else {
        return Ok(None);
    };
    Ok(Some(ActiveInfo {
        name: proxy.id().await?,
        activated: proxy.connection_state().await? == STATE_ACTIVATED,
    }))
}

/// Forwards `StateChanged` signals into `tx`; reports on `ready` once the subscription is in place.
async fn forward_state_changes(
    conn: Connection,
    path: OwnedObjectPath,
    tx: Sender<(u32, u32)>,
    ready: Sender<Result<(), String>>,
) {
    let proxy = match active_proxy(&conn, path).await {
        Ok(p) => p,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let mut stream = match proxy.receive_state_changed().await {
        Ok(s) => s,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    while let Some(msg) = poll_fn(|cx| Pin::new(&mut stream).poll_next(cx)).await {
        let Ok(args) = msg.args() else { continue };
        if tx.send((args.state, args.reason)).is_err() {
            break;
        }
    }
}

pub struct NmBackend {
    conn: Connection,
}

impl NmBackend {
    pub fn new() -> anyhow::Result<NmBackend> {
        let conn = block_on(Connection::system())
            .context("cannot reach the system D-Bus, is NetworkManager running?")?;
        Ok(NmBackend { conn })
    }

    /// Subscribes to state changes of `path`, then seeds the channel with the current state so
    /// an activation that already finished is not missed.
    fn watch_state(&self, path: &OwnedObjectPath) -> anyhow::Result<Receiver<(u32, u32)>> {
        let (tx, rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (conn, listen_path, listen_tx) = (self.conn.clone(), path.clone(), tx.clone());
        thread::spawn(move || {
            block_on(forward_state_changes(
                conn,
                listen_path,
                listen_tx,
                ready_tx,
            ))
        });
        ready_rx
            .recv()
            .map_err(|_| anyhow!("state listener stopped unexpectedly"))?
            .map_err(|e| anyhow!("cannot subscribe to connection state: {e}"))?;
        let state = block_on(async {
            active_proxy(&self.conn, path.clone())
                .await?
                .connection_state()
                .await
        })
        .context("cannot read connection state")?;
        let _ = tx.send((state, 0));
        Ok(rx)
    }
}

impl Backend for NmBackend {
    fn connect(&self, p: &Profile) -> anyhow::Result<()> {
        let settings = nm_settings(p)?;
        let _armed = cancel::arm();
        let cancelled = ConnectError::Cancelled { left_active: false };
        let stopped = block_on(deactivate_all(&self.conn))
            .context("cannot deactivate the current sharkctl connection")?;
        if stopped > 0 {
            // the old connection still holds the shared `sharkctl-wg` interface until it is gone;
            // on timeout carry on and let NetworkManager report any real conflict
            wait_until(
                DEACTIVATION_WAIT,
                DEACTIVATION_POLL,
                || block_on(active_ours(&self.conn)).map_or(true, |left| left.is_empty()),
                &cancel::cancelled,
            );
        }
        if cancel::cancelled() {
            return Err(cancelled.into());
        }
        let active = block_on(add_and_activate(&self.conn, settings))
            .context("NetworkManager refused the connection")?;
        let result = if cancel::cancelled() {
            Err(cancelled)
        } else {
            self.watch_state(&active)
                .map_err(|e| ConnectError::Failed {
                    reason: format!("{e:#}"),
                })
                .and_then(|rx| wait_activation(&rx, ACTIVATION_TIMEOUT, &cancel::cancelled))
        };
        let result = settle(result, cancel::cancelled());
        let mut left_active = false;
        finish_activation(result, || {
            left_active = block_on(deactivate(&self.conn, &active)).is_err();
            left_active
        })
        .map_err(|e| match e {
            ConnectError::Cancelled { .. } => e.into(),
            _ if left_active => anyhow!("{e} - run sharkctl disconnect"),
            _ => e.into(),
        })
    }

    fn disconnect(&self) -> anyhow::Result<bool> {
        let stopped = block_on(deactivate_all(&self.conn))
            .context("cannot deactivate the sharkctl connection")?;
        Ok(stopped > 0)
    }

    fn active(&self) -> anyhow::Result<Option<ActiveInfo>> {
        block_on(first_active(&self.conn)).context("cannot read active connections")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{OvpnProfile, WgProfile};
    use std::sync::mpsc;
    use zbus::fdo;

    #[test]
    fn is_ours_matches_new_and_legacy_prefix() {
        assert!(is_ours("sharkctl-de-fra-wg"));
        assert!(is_ours("mako-de-fra-udp"));
        assert!(!is_ours("sharkctl"));
        assert!(!is_ours("Wired connection 1"));
        assert!(!is_ours("my-mako-vpn"));
    }

    fn wg() -> WgProfile {
        WgProfile {
            name: "sharkctl-de-fra-wg".into(),
            private_key: "privkey=".into(),
            peer_public_key: "serverpub=".into(),
            endpoint: "de-fra.prod.surfshark.com:51820".into(),
            address: "10.14.0.2/16".into(),
            dns: vec!["162.252.172.57".into(), "149.154.159.92".into()],
            mtu: 1350,
        }
    }

    fn settings() -> Settings {
        nm_settings(&Profile::WireGuard(wg())).unwrap()
    }

    fn get<'a>(s: &'a Settings, section: &str, key: &str) -> &'a OwnedVariant {
        s.get(section)
            .and_then(|m| m.get(key))
            .unwrap_or_else(|| panic!("missing {section}.{key}"))
    }

    fn sig(v: &OwnedVariant) -> String {
        v.value_signature().to_string()
    }

    fn strings(v: &OwnedVariant) -> Vec<String> {
        Vec::<String>::try_from(v.try_clone().unwrap()).unwrap()
    }

    #[test]
    fn wg_settings_have_safety_flags() {
        let s = settings();
        assert!(!bool::try_from(get(&s, "connection", "autoconnect")).unwrap());
        assert_eq!(strings(get(&s, "ipv4", "dns-search")), ["~."]);
        assert_eq!(i32::try_from(get(&s, "ipv4", "dns-priority")).unwrap(), -50);
        assert_eq!(
            <&str>::try_from(get(&s, "ipv6", "method")).unwrap(),
            "disabled"
        );
        assert_eq!(
            <&str>::try_from(get(&s, "connection", "interface-name")).unwrap(),
            "sharkctl-wg"
        );
        assert_eq!(
            <&str>::try_from(get(&s, "connection", "type")).unwrap(),
            "wireguard"
        );
        assert_eq!(
            <&str>::try_from(get(&s, "connection", "id")).unwrap(),
            "sharkctl-de-fra-wg"
        );
    }

    #[test]
    fn wg_settings_peer_values() {
        let s = settings();
        assert_eq!(
            <&str>::try_from(get(&s, "wireguard", "private-key")).unwrap(),
            "privkey="
        );
        assert_eq!(u32::try_from(get(&s, "wireguard", "mtu")).unwrap(), 1350);
        let peers = Vec::<HashMap<String, OwnedVariant>>::try_from(
            get(&s, "wireguard", "peers").try_clone().unwrap(),
        )
        .unwrap();
        assert_eq!(peers.len(), 1);
        let peer = &peers[0];
        assert_eq!(<&str>::try_from(&peer["public-key"]).unwrap(), "serverpub=");
        assert_eq!(
            <&str>::try_from(&peer["endpoint"]).unwrap(),
            "de-fra.prod.surfshark.com:51820"
        );
        assert_eq!(strings(&peer["allowed-ips"]), ["0.0.0.0/0"]);
        assert_eq!(u32::try_from(&peer["persistent-keepalive"]).unwrap(), 25);
        assert_eq!(
            <&str>::try_from(get(&s, "ipv4", "method")).unwrap(),
            "manual"
        );
        let addrs = Vec::<HashMap<String, OwnedVariant>>::try_from(
            get(&s, "ipv4", "address-data").try_clone().unwrap(),
        )
        .unwrap();
        assert_eq!(addrs.len(), 1);
        assert_eq!(<&str>::try_from(&addrs[0]["address"]).unwrap(), "10.14.0.2");
        assert_eq!(u32::try_from(&addrs[0]["prefix"]).unwrap(), 16);
    }

    #[test]
    fn dns_encoded_as_nm_u32() {
        let s = settings();
        let dns = get(&s, "ipv4", "dns");
        assert_eq!(sig(dns), "au");
        assert_eq!(
            Vec::<u32>::try_from(dns.try_clone().unwrap()).unwrap(),
            [
                u32::from_ne_bytes([162, 252, 172, 57]),
                u32::from_ne_bytes([149, 154, 159, 92])
            ]
        );
    }

    #[test]
    fn wg_settings_dbus_types() {
        let s = settings();
        for (section, key, expected) in [
            ("connection", "id", "s"),
            ("connection", "uuid", "s"),
            ("connection", "type", "s"),
            ("connection", "interface-name", "s"),
            ("connection", "autoconnect", "b"),
            ("ipv4", "method", "s"),
            ("ipv4", "dns", "au"),
            ("ipv4", "address-data", "aa{sv}"),
            ("ipv4", "dns-search", "as"),
            ("ipv4", "dns-priority", "i"),
            ("ipv6", "method", "s"),
            ("wireguard", "private-key", "s"),
            ("wireguard", "mtu", "u"),
            ("wireguard", "peers", "aa{sv}"),
        ] {
            assert_eq!(sig(get(&s, section, key)), expected, "{section}.{key}");
        }
        let peers = Vec::<HashMap<String, OwnedVariant>>::try_from(
            get(&s, "wireguard", "peers").try_clone().unwrap(),
        )
        .unwrap();
        for (key, expected) in [
            ("public-key", "s"),
            ("endpoint", "s"),
            ("allowed-ips", "as"),
            ("persistent-keepalive", "u"),
        ] {
            assert_eq!(sig(&peers[0][key]), expected, "peer {key}");
        }
        let addrs = Vec::<HashMap<String, OwnedVariant>>::try_from(
            get(&s, "ipv4", "address-data").try_clone().unwrap(),
        )
        .unwrap();
        assert_eq!(sig(&addrs[0]["address"]), "s");
        assert_eq!(sig(&addrs[0]["prefix"]), "u");
    }

    #[test]
    fn settings_serialize_as_a_sa_sv() {
        use zbus::wire::{Endian, serialized::Context};
        assert_eq!(<Settings as zbus::Type>::SIGNATURE.to_string(), "a{sa{sv}}");
        let ctxt = Context::new(Endian::Little, 0);
        let data = zbus::wire::to_bytes(ctxt, &settings()).unwrap();
        let (back, _): (Settings, _) = data.deserialize().unwrap();
        assert_eq!(back.len(), settings().len());
        assert_eq!(sig(get(&back, "ipv4", "dns")), "au");
    }

    #[test]
    fn uuid_is_set_and_fresh_each_time() {
        let a = settings();
        let b = settings();
        let ua = <&str>::try_from(get(&a, "connection", "uuid")).unwrap();
        let ub = <&str>::try_from(get(&b, "connection", "uuid")).unwrap();
        assert_eq!(ua.len(), 36);
        assert_ne!(ua, ub);
    }

    #[test]
    fn uuid_format_is_v4() {
        assert_eq!(
            format_uuid_v4([0xff; 16]),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
        assert_eq!(
            format_uuid_v4([0; 16]),
            "00000000-0000-4000-8000-000000000000"
        );
    }

    fn ovpn() -> OvpnProfile {
        OvpnProfile {
            name: "sharkctl-de-fra-udp".into(),
            remote: "de-fra.prod.surfshark.com:1194".into(),
            tcp: false,
            username: "svc-user".into(),
            password: "svc-secret".into(),
            ca_path: "/home/u/.cert/sharkctl/ca.crt".into(),
            ta_path: "/home/u/.cert/sharkctl/ta.key".into(),
            dns: None,
        }
    }

    fn ovpn_settings(p: OvpnProfile) -> Settings {
        nm_settings(&Profile::OpenVpn(p)).unwrap()
    }

    fn ss_map(v: &OwnedVariant) -> HashMap<String, String> {
        HashMap::<String, String>::try_from(v.try_clone().unwrap()).unwrap()
    }

    #[test]
    fn ovpn_settings_have_safety_flags_and_secret() {
        let s = ovpn_settings(ovpn());
        assert!(!bool::try_from(get(&s, "connection", "autoconnect")).unwrap());
        assert_eq!(strings(get(&s, "ipv4", "dns-search")), ["~."]);
        assert_eq!(i32::try_from(get(&s, "ipv4", "dns-priority")).unwrap(), -50);
        assert_eq!(
            <&str>::try_from(get(&s, "ipv6", "method")).unwrap(),
            "disabled"
        );
        assert_eq!(<&str>::try_from(get(&s, "ipv4", "method")).unwrap(), "auto");
        assert_eq!(
            <&str>::try_from(get(&s, "connection", "type")).unwrap(),
            "vpn"
        );
        assert_eq!(
            <&str>::try_from(get(&s, "connection", "id")).unwrap(),
            "sharkctl-de-fra-udp"
        );
        assert_eq!(
            <&str>::try_from(get(&s, "vpn", "service-type")).unwrap(),
            "org.freedesktop.NetworkManager.openvpn"
        );
        assert_eq!(
            <&str>::try_from(get(&s, "vpn", "user-name")).unwrap(),
            "svc-user"
        );
        assert_eq!(
            ss_map(get(&s, "vpn", "secrets")),
            HashMap::from([("password".to_string(), "svc-secret".to_string())])
        );
        for (k, v) in ss_map(get(&s, "vpn", "data")) {
            assert!(!v.contains("svc-secret"), "password leaked in vpn.data {k}");
        }
        assert!(!ss_map(get(&s, "vpn", "data")).contains_key("password"));
        // the password must not be in any other setting either
        for (section, keys) in &s {
            for (k, v) in keys {
                if (section.as_str(), k.as_str()) != ("vpn", "secrets") {
                    assert!(!format!("{v:?}").contains("svc-secret"), "{section}.{k}");
                }
            }
        }
    }

    #[test]
    fn ovpn_settings_vpn_data_values() {
        let data = ss_map(get(&ovpn_settings(ovpn()), "vpn", "data"));
        let expect = HashMap::from(
            [
                ("remote", "de-fra.prod.surfshark.com:1194"),
                ("proto-tcp", "no"),
                ("connection-type", "password"),
                ("username", "svc-user"),
                ("password-flags", "0"),
                ("ca", "/home/u/.cert/sharkctl/ca.crt"),
                ("ta", "/home/u/.cert/sharkctl/ta.key"),
                ("ta-dir", "1"),
                ("cipher", "AES-256-CBC"),
                (
                    "data-ciphers",
                    "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
                ),
                ("data-ciphers-fallback", "AES-256-CBC"),
                ("auth", "SHA512"),
                ("remote-cert-tls", "server"),
                ("tunnel-mtu", "1500"),
                ("mssfix", "1450"),
                ("ping", "15"),
                ("ping-restart", "0"),
                ("reneg-seconds", "0"),
                ("dev-type", "tun"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string())),
        );
        assert_eq!(data, expect);
    }

    #[test]
    fn ovpn_tcp_sets_proto_tcp() {
        let p = OvpnProfile {
            tcp: true,
            remote: "de-fra.prod.surfshark.com:1443".into(),
            ..ovpn()
        };
        let data = ss_map(get(&ovpn_settings(p), "vpn", "data"));
        assert_eq!(data["proto-tcp"], "yes");
        assert_eq!(data["remote"], "de-fra.prod.surfshark.com:1443");
    }

    #[test]
    fn ovpn_without_cleanweb_leaves_dns_to_the_server() {
        let s = ovpn_settings(ovpn());
        assert!(!s["ipv4"].contains_key("dns"));
        assert!(!s["ipv4"].contains_key("ignore-auto-dns"));
    }

    #[test]
    fn ovpn_cleanweb_dns_is_set_and_exclusive() {
        let p = OvpnProfile {
            dns: Some(vec!["151.236.14.64".into(), "203.21.66.129".into()]),
            ..ovpn()
        };
        let s = ovpn_settings(p);
        let dns = get(&s, "ipv4", "dns");
        assert_eq!(sig(dns), "au");
        assert_eq!(
            Vec::<u32>::try_from(dns.try_clone().unwrap()).unwrap(),
            [
                u32::from_ne_bytes([151, 236, 14, 64]),
                u32::from_ne_bytes([203, 21, 66, 129])
            ]
        );
        assert!(bool::try_from(get(&s, "ipv4", "ignore-auto-dns")).unwrap());
    }

    #[test]
    fn ovpn_settings_dbus_types() {
        let s = ovpn_settings(ovpn());
        for (section, key, expected) in [
            ("connection", "id", "s"),
            ("connection", "uuid", "s"),
            ("connection", "type", "s"),
            ("connection", "autoconnect", "b"),
            ("ipv4", "method", "s"),
            ("ipv4", "dns-search", "as"),
            ("ipv4", "dns-priority", "i"),
            ("ipv6", "method", "s"),
            ("vpn", "service-type", "s"),
            ("vpn", "user-name", "s"),
            ("vpn", "data", "a{ss}"),
            ("vpn", "secrets", "a{ss}"),
        ] {
            assert_eq!(sig(get(&s, section, key)), expected, "{section}.{key}");
        }
    }

    #[test]
    fn ovpn_bad_dns_is_an_error_without_secrets() {
        let p = OvpnProfile {
            dns: Some(vec!["not-an-ip".into()]),
            ..ovpn()
        };
        let err = nm_settings(&Profile::OpenVpn(p)).unwrap_err();
        assert!(!format!("{err:#}").contains("svc-secret"));
    }

    #[test]
    fn bad_address_or_dns_is_an_error_without_secrets() {
        for (address, dns) in [
            ("10.14.0.2", "162.252.172.57"),
            ("10.14.0.2/x", "162.252.172.57"),
            ("10.14.0.2/16", "not-an-ip"),
        ] {
            let mut p = wg();
            p.address = address.into();
            p.dns = vec![dns.into()];
            let err = nm_settings(&Profile::WireGuard(p)).unwrap_err();
            assert!(!format!("{err:#}").contains("privkey"));
        }
    }

    fn never() -> bool {
        false
    }

    fn send_all(events: &[(u32, u32)]) -> Receiver<(u32, u32)> {
        let (tx, rx) = mpsc::channel();
        for e in events {
            tx.send(*e).unwrap();
        }
        // keep the channel open so the test sees Timeout rather than a hang-up
        std::mem::forget(tx);
        rx
    }

    #[test]
    fn wait_activation_ok() {
        let rx = send_all(&[(1, 0), (2, 0)]);
        assert_eq!(wait_activation(&rx, Duration::from_secs(1), &never), Ok(()));
    }

    #[test]
    fn wait_activation_skips_intermediate_states() {
        let rx = send_all(&[(0, 0), (1, 0), (3, 0), (2, 1)]);
        assert_eq!(wait_activation(&rx, Duration::from_secs(1), &never), Ok(()));
    }

    #[test]
    fn wait_activation_failed_reports_reason() {
        let rx = send_all(&[(1, 0), (4, 9)]);
        assert_eq!(
            wait_activation(&rx, Duration::from_secs(1), &never),
            Err(ConnectError::Failed {
                reason: "no-secrets".into()
            })
        );
        let rx = send_all(&[(4, 99)]);
        assert_eq!(
            wait_activation(&rx, Duration::from_secs(1), &never),
            Err(ConnectError::Failed {
                reason: "reason 99".into()
            })
        );
    }

    #[test]
    fn wait_activation_times_out() {
        let rx = send_all(&[]);
        assert_eq!(
            wait_activation(&rx, Duration::from_millis(10), &never),
            Err(ConnectError::Timeout)
        );
    }

    #[test]
    fn wait_activation_times_out_when_only_intermediate_states_arrive() {
        let rx = send_all(&[(1, 0)]);
        assert_eq!(
            wait_activation(&rx, Duration::from_millis(10), &never),
            Err(ConnectError::Timeout)
        );
    }

    #[test]
    fn wait_activation_fails_when_listener_is_gone() {
        let (tx, rx) = mpsc::channel::<(u32, u32)>();
        drop(tx);
        assert!(matches!(
            wait_activation(&rx, Duration::from_secs(1), &never),
            Err(ConnectError::Failed { .. })
        ));
    }

    #[test]
    fn reason_names_follow_nm_enum() {
        let names = [
            "unknown",
            "none",
            "user-disconnected",
            "device-disconnected",
            "service-stopped",
            "ip-config-invalid",
            "connect-timeout",
            "service-start-timeout",
            "service-start-failed",
            "no-secrets",
            "login-failed",
            "connection-removed",
            "dependency-failed",
            "device-realize-failed",
            "device-removed",
        ];
        for (n, name) in names.iter().enumerate() {
            assert_eq!(reason_name(n as u32), *name);
        }
        assert_eq!(reason_name(15), "reason 15");
    }

    #[test]
    fn finish_activation_deactivates_on_failure_and_timeout_only() {
        let calls = std::cell::Cell::new(0);
        let count = || {
            calls.set(calls.get() + 1);
            false
        };

        assert_eq!(finish_activation(Ok(()), count), Ok(()));
        assert_eq!(calls.get(), 0);

        let failed = ConnectError::Failed { reason: "x".into() };
        assert_eq!(finish_activation(Err(failed.clone()), count), Err(failed));
        assert_eq!(calls.get(), 1);

        assert_eq!(
            finish_activation(Err(ConnectError::Timeout), count),
            Err(ConnectError::Timeout)
        );
        assert_eq!(calls.get(), 2);
    }

    fn unknown_object() -> zbus::Error {
        zbus::Error::FDO(Box::new(fdo::Error::UnknownObject("/gone".into())))
    }

    /// An error reply as `DeactivateConnection` would return it, converted by zbus.
    fn error_reply(name: &str) -> zbus::Error {
        let call = zbus::message::Message::method_call("/org/freedesktop/NetworkManager", "Do")
            .build(&())
            .unwrap();
        let reply = zbus::message::Message::error(&call.header(), name)
            .build(&"details")
            .unwrap();
        zbus::Error::from(reply)
    }

    #[test]
    fn already_gone_for_each_vanished_connection_error() {
        for name in GONE_ERRORS {
            assert!(already_gone(&error_reply(name)), "{name}");
        }
    }

    #[test]
    fn already_gone_matches_the_method_error_branch_by_name() {
        // these names are not standard, so zbus keeps them as `MethodError`
        for name in [
            "org.freedesktop.NetworkManager.ConnectionNotActive",
            "org.freedesktop.NetworkManager.UnknownConnection",
        ] {
            let e = error_reply(name);
            assert!(matches!(e, zbus::Error::MethodError(..)));
            assert!(already_gone(&e), "{name}");
        }
    }

    #[test]
    fn already_gone_is_false_for_other_errors() {
        for name in [
            "org.freedesktop.NetworkManager.PermissionDenied",
            "org.freedesktop.DBus.Error.AccessDenied",
        ] {
            assert!(!already_gone(&error_reply(name)), "{name}");
        }
        assert!(!already_gone(&zbus::Error::Failure("x".into())));
    }

    #[test]
    fn settle_deactivations_counts_only_real_deactivations() {
        assert_eq!(settle_deactivations(vec![]).unwrap(), 0);
        assert_eq!(settle_deactivations(vec![Ok(()), Ok(())]).unwrap(), 2);
        assert_eq!(
            settle_deactivations(vec![Err(unknown_object()), Ok(())]).unwrap(),
            1
        );
        // everything already gone: nothing was disconnected
        assert_eq!(
            settle_deactivations(vec![
                Err(unknown_object()),
                Err(error_reply(GONE_ERRORS[1]))
            ])
            .unwrap(),
            0
        );
    }

    #[test]
    fn settle_deactivations_reports_first_real_error_after_trying_all() {
        let err = settle_deactivations(vec![
            Err(unknown_object()),
            Err(zbus::Error::Failure("first".into())),
            Ok(()),
            Err(zbus::Error::Failure("second".into())),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("first"), "{err}");
    }

    #[test]
    fn wait_until_returns_as_soon_as_done() {
        let mut calls = 0;
        let ok = wait_until(
            Duration::from_secs(5),
            Duration::from_millis(1),
            || {
                calls += 1;
                calls == 3
            },
            &never,
        );
        assert!(ok);
        assert_eq!(calls, 3);
    }

    #[test]
    fn wait_until_times_out() {
        let start = Instant::now();
        assert!(!wait_until(
            Duration::from_millis(30),
            Duration::from_millis(5),
            || false,
            &never
        ));
        assert!(start.elapsed() >= Duration::from_millis(30));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn wait_until_checks_once_even_with_zero_timeout() {
        assert!(wait_until(
            Duration::ZERO,
            Duration::from_millis(1),
            || true,
            &never
        ));
    }

    #[test]
    fn wait_activation_cancelled_within_300ms() {
        let rx = send_all(&[(1, 0)]);
        let start = Instant::now();
        let cancel = || start.elapsed() >= Duration::from_millis(100);
        assert_eq!(
            wait_activation(&rx, ACTIVATION_TIMEOUT, &cancel),
            Err(ConnectError::Cancelled { left_active: false })
        );
        assert!(start.elapsed() < Duration::from_millis(300));
    }

    #[test]
    fn wait_until_stops_on_cancel() {
        let start = Instant::now();
        let cancel = || start.elapsed() >= Duration::from_millis(30);
        assert!(!wait_until(
            Duration::from_secs(5),
            Duration::from_millis(5),
            || false,
            &cancel
        ));
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn ok_with_cancel_flag_is_cancelled() {
        assert_eq!(settle(Ok(()), false), Ok(()));
        assert_eq!(
            settle(Ok(()), true),
            Err(ConnectError::Cancelled { left_active: false })
        );
        assert_eq!(
            settle(Err(ConnectError::Timeout), true),
            Err(ConnectError::Timeout)
        );
    }

    #[test]
    fn finish_activation_keeps_cancelled_type_when_deactivate_fails() {
        let cancelled = Err(ConnectError::Cancelled { left_active: false });
        assert_eq!(
            finish_activation(cancelled.clone(), || true),
            Err(ConnectError::Cancelled { left_active: true })
        );
        assert_eq!(
            finish_activation(cancelled, || false),
            Err(ConnectError::Cancelled { left_active: false })
        );
    }

    #[test]
    fn cancelled_message_hints_at_disconnect_only_when_left_active() {
        assert_eq!(
            ConnectError::Cancelled { left_active: false }.to_string(),
            "connect cancelled - not connected to the VPN"
        );
        assert_eq!(
            ConnectError::Cancelled { left_active: true }.to_string(),
            "connect cancelled - not connected to the VPN - run sharkctl disconnect"
        );
    }
}
