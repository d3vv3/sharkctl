use serde_json::{Value, json};

use super::Ctx;
use crate::{
    backend::{ActiveInfo, Backend, nm::NmBackend},
    protocol::Protocol,
    servers::IpInfo,
    store::Session,
    time::now_secs,
};

pub fn run(ctx: &mut Ctx, as_json: bool) -> anyhow::Result<()> {
    let active = NmBackend::new()?.active()?;
    let ip = if !ctx.secrets_loaded {
        eprintln!("warning: keyring unavailable - skipping IP check");
        None
    } else if Session::v1_secrets_pending(&ctx.paths)? {
        // ip_info may renew the tokens, and the renewed ones could not be saved yet
        eprintln!(
            "warning: secrets not moved to the keyring yet - run sharkctl whoami once; skipping IP check"
        );
        None
    } else {
        match ctx.api.ip_info() {
            Ok(ip) => Some(ip),
            Err(e) => {
                eprintln!(
                    "warning: cannot look up the public IP: {:#}",
                    anyhow::Error::from(e)
                );
                None
            }
        }
    };
    // connected_at only describes the connection it was recorded for
    let connected_at = ctx
        .session
        .connected_at
        .filter(|_| active.as_ref().map(|a| &a.name) == ctx.session.connected_name.as_ref());
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&status_json(active.as_ref(), connected_at, ip.as_ref()))?
        );
    } else {
        print!(
            "{}",
            render_status(active.as_ref(), connected_at, ip.as_ref(), now_secs())
        );
    }
    Ok(())
}

/// Protocol from the `-wg`, `-udp` or `-tcp` suffix of a sharkctl connection name.
pub fn protocol_of(name: &str) -> Option<Protocol> {
    [
        Protocol::WireGuard,
        Protocol::OpenVpnUdp,
        Protocol::OpenVpnTcp,
    ]
    .into_iter()
    .find(|p| name.ends_with(&format!("-{}", p.short())))
}

pub fn format_duration(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86400,
        secs % 86400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, _) => format!("{m}m {s}s"),
        (0, _, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

pub fn render_status(
    active: Option<&ActiveInfo>,
    connected_at: Option<u64>,
    ip: Option<&IpInfo>,
    now: u64,
) -> String {
    let mut out = match active {
        None => "not connected".to_string(),
        Some(a) => {
            let state = if a.activated {
                "connected"
            } else {
                "connecting"
            };
            let mut line = format!("{state} to {}", a.name);
            if let Some(p) = protocol_of(&a.name) {
                line += &format!(" ({p})");
            }
            if let Some(at) = connected_at {
                line += &format!(" for {}", format_duration(now.saturating_sub(at)));
            }
            line
        }
    };
    out.push('\n');
    if let Some(ip) = ip {
        let place: Vec<&str> = [ip.city.as_deref(), ip.country.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let secured = match ip.secured {
            Some(true) => "yes",
            Some(false) => "no",
            None => "unknown",
        };
        out += &format!("IP {}", ip.ip);
        if !place.is_empty() {
            out += &format!(" ({})", place.join(", "));
        }
        out += &format!(" secured: {secured}\n");
    }
    out
}

/// `since` is the Unix time the connection was made, when known.
pub fn status_json(
    active: Option<&ActiveInfo>,
    connected_at: Option<u64>,
    ip: Option<&IpInfo>,
) -> Value {
    json!({
        "connection": active.map(|a| json!({
            "name": a.name,
            "protocol": protocol_of(&a.name),
            "since": connected_at,
        })),
        "ip": ip,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active(name: &str, activated: bool) -> ActiveInfo {
        ActiveInfo {
            name: name.into(),
            activated,
        }
    }

    fn ip() -> IpInfo {
        IpInfo {
            ip: "1.2.3.4".into(),
            isp: None,
            country_code: Some("DE".into()),
            country: Some("Germany".into()),
            city: Some("Frankfurt".into()),
            secured: Some(true),
        }
    }

    #[test]
    fn protocol_comes_from_name_suffix() {
        assert_eq!(protocol_of("sharkctl-de-fra-wg"), Some(Protocol::WireGuard));
        assert_eq!(
            protocol_of("sharkctl-de-fra-udp"),
            Some(Protocol::OpenVpnUdp)
        );
        assert_eq!(
            protocol_of("sharkctl-de-fra-tcp"),
            Some(Protocol::OpenVpnTcp)
        );
        assert_eq!(protocol_of("sharkctl-de-fra"), None);
    }

    #[test]
    fn durations_are_short_and_human() {
        for (secs, text) in [
            (0, "0s"),
            (59, "59s"),
            (60, "1m 0s"),
            (3725, "1h 2m"),
            (90_000, "1d 1h"),
        ] {
            assert_eq!(format_duration(secs), text);
        }
    }

    #[test]
    fn status_shows_connection_duration_and_ip() {
        let a = active("sharkctl-de-fra-wg", true);
        let text = render_status(Some(&a), Some(1000), Some(&ip()), 1125);
        assert_eq!(
            text,
            "connected to sharkctl-de-fra-wg (wireguard) for 2m 5s\n\
             IP 1.2.3.4 (Frankfurt, Germany) secured: yes\n"
        );
    }

    #[test]
    fn status_omits_duration_when_unknown() {
        let a = active("sharkctl-de-fra-udp", true);
        let text = render_status(Some(&a), None, None, 1125);
        assert_eq!(text, "connected to sharkctl-de-fra-udp (openvpn-udp)\n");
    }

    #[test]
    fn status_without_connection() {
        let text = render_status(None, Some(5), Some(&ip()), 10);
        assert_eq!(
            text,
            "not connected\nIP 1.2.3.4 (Frankfurt, Germany) secured: yes\n"
        );
    }

    #[test]
    fn status_marks_connecting() {
        let a = active("sharkctl-de-fra-wg", false);
        let text = render_status(Some(&a), None, None, 10);
        assert_eq!(text, "connecting to sharkctl-de-fra-wg (wireguard)\n");
    }

    #[test]
    fn json_has_connection_and_ip() {
        let a = active("sharkctl-de-fra-wg", true);
        let v = status_json(Some(&a), Some(1000), Some(&ip()));
        assert_eq!(v["connection"]["name"], "sharkctl-de-fra-wg");
        assert_eq!(v["connection"]["protocol"], "wireguard");
        assert_eq!(v["connection"]["since"], 1000);
        assert_eq!(v["ip"]["ip"], "1.2.3.4");
        assert_eq!(v["ip"]["secured"], true);
        let v = status_json(None, Some(1000), None);
        assert_eq!(v, json!({"connection": null, "ip": null}));
    }
}
