use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::{
    api::{Api, update_session},
    protocol::Protocol,
    servers::Filter,
    store::{Config, Paths, Session},
};

mod completions;
mod config;
mod connect;
mod disconnect;
mod fetch;
mod key;
mod locations;
mod login;
mod logout;
mod status;
mod whoami;

pub use login::{code_login_flow, login_flow};
pub use logout::wipe_login;
pub use whoami::render_whoami;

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

/// Everything a command needs: local state plus an API client that shares its tokens.
pub struct Ctx {
    pub paths: Paths,
    pub config: Config,
    pub session: Session,
    pub api: Api,
}

impl Ctx {
    pub fn load() -> anyhow::Result<Ctx> {
        let paths = Paths::discover()?;
        let config = Config::load(&paths)?;
        let session = Session::load(&paths)?;
        let api = Api::new(&config.api_base_url, session.tokens.clone())?;
        Ok(Ctx {
            paths,
            config,
            session,
            api,
        })
    }

    pub fn save(&mut self) -> anyhow::Result<()> {
        update_session(&self.api, &mut self.session);
        self.session.save(&self.paths)
    }
}

/// Runs `f`, then saves the session even when `f` failed (tokens may have been renewed).
/// An unchanged session is not written, so a read-only command cannot overwrite what a
/// concurrent command saved meanwhile.
fn with_ctx(f: impl FnOnce(&mut Ctx) -> anyhow::Result<()>) -> anyhow::Result<()> {
    let mut ctx = Ctx::load()?;
    let loaded = ctx.session.clone();
    let result = f(&mut ctx);
    update_session(&ctx.api, &mut ctx.session);
    let saved = if ctx.session == loaded {
        Ok(())
    } else {
        ctx.session.save(&ctx.paths)
    };
    result.and(saved)
}

pub fn run(cli: Cli) -> anyhow::Result<()> {
    match cli.command {
        Command::Login { code } => with_ctx(|c| login::run(c, code)),
        Command::Logout => with_ctx(logout::run),
        Command::Whoami => with_ctx(whoami::run),
        Command::Locations {
            country,
            city,
            kind,
            p2p,
            protocol,
            sort,
            json,
        } => {
            let filter = Filter {
                country,
                city,
                kind,
                p2p,
                protocol: protocol.map(|p| match p {
                    ListProtocol::Wireguard => Protocol::WireGuard,
                    ListProtocol::Openvpn => Protocol::OpenVpnUdp,
                }),
            };
            locations::run(&filter, sort.unwrap_or(Sort::Name), json)
        }
        Command::Connect {
            target,
            protocol,
            cleanweb,
        } => with_ctx(|c| connect::run(c, target, protocol, cleanweb)),
        Command::Fetch { protocol, force } => with_ctx(|c| fetch::run(c, protocol, force)),
        Command::Disconnect => with_ctx(disconnect::run),
        Command::Status { json } => with_ctx(|c| status::run(c, json)),
        Command::Key { action } => match action {
            KeyAction::Show => with_ctx(key::show),
            KeyAction::Rotate => with_ctx(key::rotate),
        },
        Command::Config { action } => config::run(action),
        Command::Completions { shell } => {
            completions::run(shell);
            Ok(())
        }
    }
}
