//! Ctrl-C handling for `sharkctl connect`.
//!
//! The handler runs on ctrlc's own thread and never touches D-Bus. While armed, the first
//! Ctrl-C only sets a flag that the connect code polls, so it can deactivate what it made.

use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

static INSTALL: Once = Once::new();
static ARMED: AtomicBool = AtomicBool::new(false);
static CANCELLED: AtomicBool = AtomicBool::new(false);

const EXIT_SIGINT: i32 = 130;

#[derive(Debug, PartialEq, Eq)]
pub enum SignalAction {
    ExitNow,
    Cancel,
    ExitStopped,
}

pub fn on_signal(armed: bool, already: bool) -> SignalAction {
    match (armed, already) {
        (false, _) => SignalAction::ExitNow,
        (true, false) => SignalAction::Cancel,
        (true, true) => SignalAction::ExitStopped,
    }
}

fn handle_signal() {
    let armed = ARMED.load(Ordering::SeqCst);
    match on_signal(armed, CANCELLED.load(Ordering::SeqCst)) {
        SignalAction::ExitNow => std::process::exit(EXIT_SIGINT),
        SignalAction::Cancel => {
            CANCELLED.store(true, Ordering::SeqCst);
            eprintln!("cancelling...");
        }
        SignalAction::ExitStopped => {
            eprintln!("stopped - a sharkctl connection may be left, run sharkctl disconnect");
            std::process::exit(EXIT_SIGINT);
        }
    }
}

/// Installs the handler; later calls do nothing.
pub fn install() -> anyhow::Result<()> {
    let mut result = Ok(());
    INSTALL.call_once(|| {
        result = ctrlc::set_handler(handle_signal)
            .map_err(|e| anyhow::anyhow!("cannot install the Ctrl-C handler: {e}"));
    });
    result
}

/// While the guard lives, Ctrl-C cancels instead of exiting at once.
pub struct ArmGuard;

pub fn arm() -> ArmGuard {
    CANCELLED.store(false, Ordering::SeqCst);
    ARMED.store(true, Ordering::SeqCst);
    ArmGuard
}

impl Drop for ArmGuard {
    fn drop(&mut self) {
        ARMED.store(false, Ordering::SeqCst);
    }
}

pub fn cancelled() -> bool {
    CANCELLED.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn on_signal_table() {
        assert_eq!(on_signal(false, false), SignalAction::ExitNow);
        assert_eq!(on_signal(false, true), SignalAction::ExitNow);
        assert_eq!(on_signal(true, false), SignalAction::Cancel);
        assert_eq!(on_signal(true, true), SignalAction::ExitStopped);
    }
}
