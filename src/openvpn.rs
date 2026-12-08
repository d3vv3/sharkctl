use std::{
    fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};

use crate::{
    api::{Api, servers::Cluster, update_session},
    backend::OvpnProfile,
    servers::short_name,
    store::{Paths, ServiceCredentials, Session, write_atomic},
    wireguard::CLEANWEB_DNS,
};

pub const ZIP_URL: &str = "https://my.surfshark.com/vpn/api/v1/server/configurations";

const UDP_PORT: u16 = 1194;
const TCP_PORT: u16 = 1443;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Upper bound for one `.ovpn` entry; the real ones are about 3 KB.
const MAX_OVPN_BYTES: u64 = 1 << 20;

fn block(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = text.find(&open)? + open.len();
    let len = text[start..].find(&format!("</{tag}>"))?;
    Some(format!("{}\n", text[start..start + len].trim()))
}

/// The contents of the `<ca>` and `<tls-auth>` blocks.
pub fn extract_blocks(ovpn: &str) -> Result<(String, String)> {
    let get = |tag| block(ovpn, tag).ok_or_else(|| anyhow!("the .ovpn file has no <{tag}> block"));
    Ok((get("ca")?, get("tls-auth")?))
}

fn first_ovpn(zip_bytes: Vec<u8>) -> Result<String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(zip_bytes))
        .context("the OpenVPN configs download is not a valid zip file")?;
    for i in 0..zip.len() {
        let file = zip.by_index(i).context("cannot read the OpenVPN zip")?;
        if !file.is_file() || !file.name().is_ok_and(|n| n.ends_with(".ovpn")) {
            continue;
        }
        let mut text = String::new();
        file.take(MAX_OVPN_BYTES)
            .read_to_string(&mut text)
            .context("cannot read an .ovpn file from the zip")?;
        return Ok(text);
    }
    bail!("the OpenVPN zip contains no .ovpn file")
}

fn download(url: &str) -> Result<Vec<u8>> {
    let resp = reqwest::blocking::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .build()?
        .get(url)
        .send()
        .context("cannot download the OpenVPN configs")?;
    let status = resp.status();
    if !status.is_success() {
        bail!(
            "cannot download the OpenVPN configs: HTTP {}",
            status.as_u16()
        );
    }
    Ok(resp
        .bytes()
        .context("cannot download the OpenVPN configs")?
        .to_vec())
}

/// The CA and tls-auth key paths in `paths.cert`, downloading and extracting them from the
/// zip when missing.
pub fn ensure_files(paths: &Paths, zip_url: &str) -> Result<(PathBuf, PathBuf)> {
    let ca = paths.cert.join("ca.crt");
    let ta = paths.cert.join("ta.key");
    if ca.is_file() && ta.is_file() {
        return Ok((ca, ta));
    }
    download_files(paths, zip_url)
}

/// Downloads the zip and (over)writes the CA and tls-auth key in `paths.cert`.
pub fn download_files(paths: &Paths, zip_url: &str) -> Result<(PathBuf, PathBuf)> {
    let ca = paths.cert.join("ca.crt");
    let ta = paths.cert.join("ta.key");
    let (ca_text, ta_text) = extract_blocks(&first_ovpn(download(zip_url)?)?)?;
    fs::create_dir_all(&paths.cert)
        .with_context(|| format!("cannot create {}", paths.cert.display()))?;
    write_atomic(&ca, ca_text.as_bytes(), 0o644)?;
    write_atomic(&ta, ta_text.as_bytes(), 0o600)?;
    // best effort: gives the files the SELinux label NetworkManager may read
    let _ = Command::new("restorecon")
        .arg("-R")
        .arg(&paths.cert)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    Ok((ca, ta))
}

/// The account's OpenVPN credentials: the session copy, else `me()`. Does not save the session.
pub fn ensure_credentials(api: &mut Api, s: &mut Session) -> Result<ServiceCredentials> {
    if let Some(c) = &s.service_credentials {
        return Ok(c.clone());
    }
    let me = api.me();
    update_session(api, s);
    let creds = me?.service_credentials.ok_or_else(|| {
        anyhow!(
            "no OpenVPN credentials on the account - press \"Generate credentials\" on my.surfshark.com, then retry"
        )
    })?;
    s.service_credentials = Some(creds.clone());
    Ok(creds)
}

pub fn profile(
    c: &Cluster,
    tcp: bool,
    creds: &ServiceCredentials,
    ca: &Path,
    ta: &Path,
    cleanweb: bool,
) -> OvpnProfile {
    let (suffix, port) = if tcp {
        ("tcp", TCP_PORT)
    } else {
        ("udp", UDP_PORT)
    };
    OvpnProfile {
        name: format!("sharkctl-{}-{suffix}", short_name(c)),
        remote: format!("{}:{port}", c.connection_name),
        tcp,
        username: creds.username.clone(),
        password: creds.password.clone(),
        ca_path: ca.to_path_buf(),
        ta_path: ta.to_path_buf(),
        dns: cleanweb.then(|| CLEANWEB_DNS.map(String::from).to_vec()),
    }
}

/// An `.ovpn` file with the same directives as Surfshark's; no credentials inside.
pub fn render_ovpn(c: &Cluster, tcp: bool, ca: &str, ta: &str) -> String {
    let (proto, port) = if tcp {
        ("tcp", TCP_PORT)
    } else {
        ("udp", UDP_PORT)
    };
    format!(
        "client\n\
         dev tun\n\
         proto {proto}\n\
         remote {host} {port}\n\
         remote-random\n\
         nobind\n\
         tun-mtu 1500\n\
         mssfix 1450\n\
         ping 15\n\
         ping-restart 0\n\
         reneg-sec 0\n\
         remote-cert-tls server\n\
         auth-user-pass\n\
         verb 3\n\
         fast-io\n\
         cipher AES-256-CBC\n\
         auth SHA512\n\
         <ca>\n{ca}\n</ca>\n\
         key-direction 1\n\
         <tls-auth>\n{ta}\n</tls-auth>\n",
        host = c.connection_name,
        ca = ca.trim(),
        ta = ta.trim(),
    )
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Write};
    use std::os::unix::fs::PermissionsExt;

    use mockito::Server;
    use zip::{ZipWriter, write::SimpleFileOptions};

    use super::*;
    use crate::store::Tokens;

    const CA: &str = "-----BEGIN CERTIFICATE-----\nMIIFCA\n-----END CERTIFICATE-----";
    const TA: &str = "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\nabcdef\n-----END OpenVPN Static key V1-----";

    fn sample() -> String {
        format!(
            "client\ndev tun\nproto udp\nremote de-fra.prod.surfshark.com 1194\nauth-user-pass\n\
             <ca>\n{CA}\n</ca>\nkey-direction 1\n<tls-auth>\n{TA}\n</tls-auth>\n"
        )
    }

    fn zip_with(files: &[(&str, &str)]) -> Vec<u8> {
        let mut w = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in files {
            w.start_file(*name, SimpleFileOptions::default()).unwrap();
            w.write_all(body.as_bytes()).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn cluster(name: &str, kind: &str) -> Cluster {
        Cluster {
            connection_name: format!("{name}.prod.surfshark.com"),
            kind: kind.into(),
            ..Cluster::default()
        }
    }

    fn creds() -> ServiceCredentials {
        ServiceCredentials {
            username: "svc-user".into(),
            password: "svc-pass".into(),
        }
    }

    fn api(server: &Server) -> Api {
        let tokens = Tokens {
            token: "t".into(),
            renew_token: "r".into(),
        };
        Api::new(&server.url(), Some(tokens)).unwrap()
    }

    #[test]
    fn extracts_ca_and_tls_auth() {
        let (ca, ta) = extract_blocks(&sample()).unwrap();
        assert_eq!(ca, format!("{CA}\n"));
        assert_eq!(ta, format!("{TA}\n"));
    }

    #[test]
    fn extract_blocks_errors_name_the_missing_block() {
        let err = extract_blocks("client\n<ca>\nx\n</ca>\n").unwrap_err();
        assert!(err.to_string().contains("<tls-auth>"), "{err}");
        let err = extract_blocks("client\n<tls-auth>\nx\n</tls-auth>\n").unwrap_err();
        assert!(err.to_string().contains("<ca>"), "{err}");
        let err = extract_blocks("<ca>\nnever closed").unwrap_err();
        assert!(err.to_string().contains("<ca>"), "{err}");
    }

    #[test]
    fn render_ovpn_udp_and_tcp() {
        let c = cluster("de-fra", "generic");
        let udp = render_ovpn(&c, false, CA, TA);
        assert!(
            udp.contains("remote de-fra.prod.surfshark.com 1194\n"),
            "{udp}"
        );
        assert!(udp.contains("proto udp\n"));
        let tcp = render_ovpn(&c, true, CA, TA);
        assert!(
            tcp.contains("remote de-fra.prod.surfshark.com 1443\n"),
            "{tcp}"
        );
        assert!(tcp.contains("proto tcp\n"));
        for text in [&udp, &tcp] {
            for line in [
                "key-direction 1\n",
                "cipher AES-256-CBC\n",
                "auth SHA512\n",
                "remote-cert-tls server\n",
                "tun-mtu 1500\n",
                "mssfix 1450\n",
                "ping 15\n",
                "ping-restart 0\n",
                "reneg-sec 0\n",
                "auth-user-pass\n",
                "nobind\n",
            ] {
                assert!(text.contains(line), "missing {line:?} in {text}");
            }
            assert!(!text.contains("auth-user-pass "));
            assert!(text.contains(&format!("<ca>\n{CA}\n</ca>\n")), "{text}");
            assert!(
                text.contains(&format!("<tls-auth>\n{TA}\n</tls-auth>\n")),
                "{text}"
            );
        }
    }

    #[test]
    fn rendered_ovpn_roundtrips_through_extract_blocks() {
        let text = render_ovpn(
            &cluster("de-fra", "generic"),
            false,
            &format!("{CA}\n"),
            &format!("{TA}\n"),
        );
        let (ca, ta) = extract_blocks(&text).unwrap();
        assert_eq!((ca, ta), (format!("{CA}\n"), format!("{TA}\n")));
    }

    #[test]
    fn profile_for_generic_server() {
        let ca = Path::new("/c/ca.crt");
        let ta = Path::new("/c/ta.key");
        let c = cluster("de-fra", "generic");
        let udp = profile(&c, false, &creds(), ca, ta, false);
        assert_eq!(udp.name, "sharkctl-de-fra-udp");
        assert_eq!(udp.remote, "de-fra.prod.surfshark.com:1194");
        assert!(!udp.tcp);
        assert_eq!(
            (udp.username.as_str(), udp.password.as_str()),
            ("svc-user", "svc-pass")
        );
        assert_eq!((udp.ca_path.as_path(), udp.ta_path.as_path()), (ca, ta));
        assert_eq!(udp.dns, None);
        let tcp = profile(&c, true, &creds(), ca, ta, false);
        assert_eq!(tcp.name, "sharkctl-de-fra-tcp");
        assert_eq!(tcp.remote, "de-fra.prod.surfshark.com:1443");
        assert!(tcp.tcp);
    }

    #[test]
    fn static_server_gets_profile() {
        let c = cluster("de-fra-st001", "static");
        let p = profile(
            &c,
            false,
            &creds(),
            Path::new("/c/ca.crt"),
            Path::new("/c/ta.key"),
            false,
        );
        assert_eq!(p.name, "sharkctl-de-fra-st001-udp");
        assert_eq!(p.remote, "de-fra-st001.prod.surfshark.com:1194");
    }

    #[test]
    fn cleanweb_sets_dns() {
        let p = profile(
            &cluster("de-fra", "generic"),
            false,
            &creds(),
            Path::new("/c/ca.crt"),
            Path::new("/c/ta.key"),
            true,
        );
        assert_eq!(
            p.dns,
            Some(vec!["151.236.14.64".into(), "203.21.66.129".into()])
        );
    }

    #[test]
    fn credentials_come_from_the_session_first() {
        let server = Server::new();
        let mut api = api(&server);
        let mut s = Session {
            service_credentials: Some(creds()),
            ..Session::default()
        };
        // no mock registered: a request would fail
        assert_eq!(ensure_credentials(&mut api, &mut s).unwrap(), creds());
    }

    #[test]
    fn credentials_fetched_from_me_are_stored_in_the_session() {
        let mut server = Server::new();
        let me = server
            .mock("GET", "/v1/account/users/me")
            .with_status(200)
            .with_body(
                r#"{"email":"a@b.c","serviceCredentials":{"username":"svc-user","password":"svc-pass"}}"#,
            )
            .expect(1)
            .create();
        let mut api = api(&server);
        let mut s = Session::default();
        assert_eq!(ensure_credentials(&mut api, &mut s).unwrap(), creds());
        assert_eq!(s.service_credentials, Some(creds()));
        me.assert();
    }

    #[test]
    fn missing_credentials_hint() {
        let mut server = Server::new();
        server
            .mock("GET", "/v1/account/users/me")
            .with_status(200)
            .with_body(r#"{"email":"a@b.c"}"#)
            .create();
        let mut api = api(&server);
        let mut s = Session::default();
        let err = ensure_credentials(&mut api, &mut s).unwrap_err();
        assert!(err.to_string().contains("Generate credentials"), "{err}");
        assert_eq!(s.service_credentials, None);
    }

    #[test]
    fn ensure_files_downloads_extracts_and_caches() {
        let mut server = Server::new();
        let zip = zip_with(&[
            ("readme.txt", "not a config"),
            ("de-fra.prod.surfshark.com_udp.ovpn", &sample()),
            ("zz.prod.surfshark.com_udp.ovpn", "<ca>\nother\n</ca>"),
        ]);
        let m = server
            .mock("GET", "/zip")
            .with_status(200)
            .with_body(zip)
            .expect(1)
            .create();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let url = format!("{}/zip", server.url());

        let (ca, ta) = ensure_files(&paths, &url).unwrap();

        assert_eq!(ca, paths.cert.join("ca.crt"));
        assert_eq!(ta, paths.cert.join("ta.key"));
        assert_eq!(std::fs::read_to_string(&ca).unwrap(), format!("{CA}\n"));
        assert_eq!(std::fs::read_to_string(&ta).unwrap(), format!("{TA}\n"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&ca), 0o644);
        assert_eq!(mode(&ta), 0o600);

        // second call uses the files
        assert_eq!(ensure_files(&paths, &url).unwrap(), (ca, ta));
        m.assert();
    }

    #[test]
    fn ensure_files_without_ovpn_entry_is_an_error() {
        let mut server = Server::new();
        server
            .mock("GET", "/zip")
            .with_status(200)
            .with_body(zip_with(&[("readme.txt", "hi")]))
            .create();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let err = ensure_files(&paths, &format!("{}/zip", server.url())).unwrap_err();
        assert!(err.to_string().contains(".ovpn"), "{err:#}");
        assert!(!paths.cert.join("ca.crt").exists());
    }

    #[test]
    fn ensure_files_reports_http_errors_and_garbage() {
        let mut server = Server::new();
        server.mock("GET", "/gone").with_status(404).create();
        server
            .mock("GET", "/junk")
            .with_status(200)
            .with_body("not a zip")
            .create();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let err = ensure_files(&paths, &format!("{}/gone", server.url())).unwrap_err();
        assert!(err.to_string().contains("404"), "{err:#}");
        let err = ensure_files(&paths, &format!("{}/junk", server.url())).unwrap_err();
        assert!(err.to_string().contains("zip"), "{err:#}");
    }
}
