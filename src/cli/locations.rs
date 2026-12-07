use anyhow::Result;
use comfy_table::{Table, presets::ASCII_FULL_CONDENSED};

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
        println!("{}", render(&shown));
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

fn render(cs: &[&Cluster]) -> Table {
    let mut table = Table::new();
    table.load_style(ASCII_FULL_CONDENSED);
    table.set_header(["Name", "Country", "City", "Type", "Load", "Protocols"]);
    for c in cs {
        let protocols = if supports(c, Protocol::WireGuard) {
            "wg,ovpn"
        } else {
            "ovpn"
        };
        table.add_row([
            short_name(c),
            &c.country,
            &c.location,
            &c.kind,
            &format!("{}%", c.load),
            protocols,
        ]);
    }
    table
}
