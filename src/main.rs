use clap::Parser;
use sharkctl::backend::nm::ConnectError;
use sharkctl::cli::{Cli, run};

/// 130 (the shell's code for SIGINT) for a cancelled connect, else 1.
fn exit_code(e: &anyhow::Error) -> i32 {
    let cancelled = e
        .chain()
        .any(|c| matches!(c.downcast_ref(), Some(ConnectError::Cancelled { .. })));
    if cancelled { 130 } else { 1 }
}

fn main() {
    // Rust ignores SIGPIPE, which turns `sharkctl locations | head` into a panic in println!
    // SAFETY: called first thing in main, before any other thread exists.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    if let Err(e) = run(Cli::parse()) {
        let chain: Vec<String> = e.chain().map(|c| c.to_string()).collect();
        eprintln!("sharkctl: {}", chain.join(": "));
        std::process::exit(exit_code(&e));
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context;

    use super::*;

    #[test]
    fn cancelled_maps_to_exit_130() {
        let cancelled = ConnectError::Cancelled { left_active: true };
        assert_eq!(exit_code(&cancelled.clone().into()), 130);
        let wrapped = Err::<(), _>(cancelled)
            .context("while connecting")
            .unwrap_err();
        assert_eq!(exit_code(&wrapped), 130);

        assert_eq!(exit_code(&ConnectError::Timeout.into()), 1);
        assert_eq!(exit_code(&anyhow::anyhow!("boom")), 1);
    }
}
