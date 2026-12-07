use anyhow::bail;
use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

#[derive(Parser, Debug)]
#[command(
    name = "mako",
    version,
    about = "Surfshark VPN client for NetworkManager"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Log in to Surfshark
    Login {
        /// Log in with a one-time code instead of a password
        #[arg(long)]
        code: bool,
    },
    /// Forget the session
    Logout,
    /// Show the logged-in account
    Whoami,
    /// List server locations
    Locations {
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        city: Option<String>,
        /// Server type, e.g. static or double
        #[arg(long = "type")]
        kind: Option<String>,
        #[arg(long)]
        p2p: bool,
        #[arg(long, value_enum)]
        protocol: Option<ListProtocol>,
        #[arg(long, value_enum)]
        sort: Option<Sort>,
        #[arg(long)]
        json: bool,
    },
    /// Download WireGuard and OpenVPN configs
    Fetch {
        #[arg(long, value_enum, default_value = "all")]
        protocol: FetchProtocol,
        #[arg(long)]
        force: bool,
    },
    /// Connect to a location
    Connect {
        /// Country, city, or server (e.g. de, "new york", de-fra)
        target: Option<String>,
        #[arg(long, value_enum)]
        protocol: Option<ConnectProtocol>,
        #[arg(long)]
        cleanweb: bool,
    },
    /// Disconnect the active mako connection
    Disconnect,
    /// Show the connection status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Manage the WireGuard key
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// Read or change settings
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Print shell completions
    Completions { shell: Shell },
}

#[derive(Subcommand, Debug)]
pub enum KeyAction {
    /// Show the public key
    Show,
    /// Generate and register a new key
    Rotate,
}

#[derive(Subcommand, Debug)]
pub enum ConfigAction {
    Get { key: String },
    Set { key: String, value: String },
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListProtocol {
    Wireguard,
    Openvpn,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    Load,
    Name,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchProtocol {
    Wireguard,
    Openvpn,
    All,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectProtocol {
    Wireguard,
    OpenvpnUdp,
    OpenvpnTcp,
}

pub fn run(_cli: Cli) -> anyhow::Result<()> {
    bail!("not implemented")
}
