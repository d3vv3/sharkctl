use clap::Parser;
use mako::cli::{Cli, run};

fn main() {
    if let Err(e) = run(Cli::parse()) {
        let chain: Vec<String> = e.chain().map(|c| c.to_string()).collect();
        eprintln!("mako: {}", chain.join(": "));
        std::process::exit(1);
    }
}
