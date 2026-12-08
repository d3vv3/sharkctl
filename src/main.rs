use clap::Parser;
use mako::cli::{Cli, run};

fn main() {
    // Rust ignores SIGPIPE, which turns `mako locations | head` into a panic in println!
    // SAFETY: called first thing in main, before any other thread exists.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    if let Err(e) = run(Cli::parse()) {
        let chain: Vec<String> = e.chain().map(|c| c.to_string()).collect();
        eprintln!("mako: {}", chain.join(": "));
        std::process::exit(1);
    }
}
