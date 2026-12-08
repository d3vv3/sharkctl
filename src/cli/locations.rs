use std::io::IsTerminal;

use anyhow::Result;

use super::Sort;
use crate::{
    api::Api,
    protocol::Protocol,
    servers::{Cluster, Filter, filter, load_clusters, short_name, supports},
    store::{Config, Paths},
};

/// Needs no login, so it loads only config and an unauthenticated API client.
pub fn run(f: &Filter, sort: Sort, json: bool) -> Result<()> {
    let paths = Paths::discover()?;
    let config = Config::load(&paths)?;
    let mut api = Api::new(&config.api_base_url, None)?;
    let clusters = load_clusters(&mut api, &paths, false)?;
    let mut shown = filter(&clusters, f);
    sort_clusters(&mut shown, sort);
    if json {
        println!("{}", serde_json::to_string_pretty(&shown)?);
    } else if shown.is_empty() {
        eprintln!("no locations match");
    } else {
        let no_color = std::env::var_os("NO_COLOR").map(|v| v.to_string_lossy().into_owned());
        let bold = use_style(std::io::stdout().is_terminal(), no_color.as_deref());
        println!("{}", render(&shown, bold));
    }
    Ok(())
}

fn sort_clusters(cs: &mut [&Cluster], sort: Sort) {
    let by_name = |c: &Cluster| {
        (
            c.country.clone(),
            c.location.clone(),
            short_name(c).to_string(),
        )
    };
    match sort {
        Sort::Name => cs.sort_by_key(|c| by_name(c)),
        Sort::Load => cs.sort_by_key(|c| (c.load, by_name(c))),
    }
}

const HEADER: [&str; 6] = ["Name", "Country", "City", "Type", "Load", "Protocols"];
const LOAD_COL: usize = 4;

/// Plain columns separated by two spaces; only `Load` is right-aligned.
fn render(cs: &[&Cluster], bold_header: bool) -> String {
    let mut rows: Vec<[String; 6]> = vec![HEADER.map(String::from)];
    for c in cs {
        let protocols = if supports(c, Protocol::WireGuard) {
            "wg,ovpn"
        } else {
            "ovpn"
        };
        rows.push([
            short_name(c).to_string(),
            c.country.clone(),
            c.location.clone(),
            c.kind.clone(),
            format!("{}%", c.load),
            protocols.to_string(),
        ]);
    }
    let widths: [usize; 6] =
        std::array::from_fn(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0));
    let lines: Vec<String> = rows
        .iter()
        .enumerate()
        .map(|(n, row)| {
            let cells: Vec<String> = row
                .iter()
                .enumerate()
                .map(|(i, cell)| {
                    let pad = " ".repeat(widths[i] - cell.chars().count());
                    if i == LOAD_COL {
                        format!("{pad}{cell}")
                    } else {
                        format!("{cell}{pad}")
                    }
                })
                .collect();
            let line = cells.join("  ").trim_end().to_string();
            if n == 0 && bold_header {
                format!("\x1b[1m{line}\x1b[0m")
            } else {
                line
            }
        })
        .collect();
    lines.join("\n")
}

/// Styling only on a terminal, and not when `NO_COLOR` is set to a non-empty value.
fn use_style(is_tty: bool, no_color: Option<&str>) -> bool {
    is_tty && no_color.is_none_or(str::is_empty)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cluster(conn: &str, country: &str, city: &str, kind: &str, load: u8, wg: bool) -> Cluster {
        Cluster {
            connection_name: format!("{conn}.prod.surfshark.com"),
            country: country.into(),
            location: city.into(),
            kind: kind.into(),
            load,
            pub_key: wg.then(|| "key=".into()),
            ..Cluster::default()
        }
    }

    fn sample() -> Vec<Cluster> {
        vec![
            cluster("br-sao", "Brazil", "S\u{e3}o Paulo", "generic", 7, true),
            cluster("de-fra", "Germany", "Frankfurt", "static", 100, true),
            cluster(
                "de-fra-mp001",
                "Germany",
                "Frankfurt",
                "obfuscated",
                42,
                false,
            ),
        ]
    }

    fn rendered(bold: bool) -> String {
        let cs = sample();
        let refs: Vec<&Cluster> = cs.iter().collect();
        render(&refs, bold)
    }

    #[test]
    fn render_aligns_columns() {
        let expected = "\
Name          Country  City       Type        Load  Protocols
br-sao        Brazil   S\u{e3}o Paulo  generic       7%  wg,ovpn
de-fra        Germany  Frankfurt  static      100%  wg,ovpn
de-fra-mp001  Germany  Frankfurt  obfuscated   42%  ovpn";
        assert_eq!(rendered(false), expected);
    }

    #[test]
    fn load_right_aligned() {
        let out = rendered(false);
        let end_of = |line: &str, needle: &str| {
            let at = line.find(needle).unwrap();
            line[..at + needle.len()].chars().count()
        };
        let mut lines = out.lines();
        let header_end = end_of(lines.next().unwrap(), "Load");
        for l in lines {
            assert_eq!(end_of(l, "%"), header_end, "{out}");
        }
        let lines: Vec<&str> = out.lines().collect();
        assert!(lines[1].contains("  7%"), "{out}");
    }

    #[test]
    fn no_borders() {
        let out = rendered(false);
        assert!(!out.contains('|') && !out.contains('+'), "{out}");
        assert!(
            out.lines()
                .all(|l| !l.chars().all(|c| matches!(c, '-' | '=' | '+' | ' '))),
            "{out}"
        );
    }

    #[test]
    fn no_trailing_spaces() {
        for bold in [false, true] {
            let out = rendered(bold);
            assert!(out.lines().all(|l| l == l.trim_end()), "{out:?}");
        }
    }

    #[test]
    fn bold_header_only_when_asked() {
        let plain = rendered(false);
        assert!(!plain.contains('\x1b'), "{plain:?}");
        let bold = rendered(true);
        let (header, rest) = bold.split_once('\n').unwrap();
        assert!(header.starts_with("\x1b[1mName"), "{header:?}");
        assert!(header.ends_with("Protocols\x1b[0m"), "{header:?}");
        assert!(!rest.contains('\x1b'), "{rest:?}");
        assert_eq!(bold.replace("\x1b[1m", "").replace("\x1b[0m", ""), plain);
    }

    #[test]
    fn use_style_table() {
        assert!(use_style(true, None));
        assert!(use_style(true, Some("")));
        assert!(!use_style(true, Some("1")));
        assert!(!use_style(true, Some("0")));
        assert!(!use_style(false, None));
        assert!(!use_style(false, Some("")));
        assert!(!use_style(false, Some("1")));
    }
}
