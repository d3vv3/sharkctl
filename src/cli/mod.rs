use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;

use crate::{
    api::{Api, update_session},
    protocol::Protocol,
    secrets::{SecretStore, may_prompt, open_store},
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

pub use crate::store::SecretNeed;
pub use login::{code_login_flow, login_flow};
pub use logout::wipe_login;
pub use whoami::render_whoami;

#[derive(Parser, Debug)]
#[command(
    name = "sharkctl",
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
    /// Disconnect the active sharkctl connection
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
    /// Servers that support OpenVPN (UDP and TCP; `connect` takes openvpn-udp or openvpn-tcp)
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
    /// OpenVPN files for both UDP and TCP (`connect` takes openvpn-udp or openvpn-tcp)
    Openvpn,
    All,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectProtocol {
    Wireguard,
    OpenvpnUdp,
    OpenvpnTcp,
}

/// What a command needs from the secret store; `None` means it never touches secrets.
/// `fetch` only needs them for WireGuard.
pub fn need_for(cmd: &Command) -> Option<SecretNeed> {
    match cmd {
        Command::Login { .. }
        | Command::Logout
        | Command::Whoami
        | Command::Connect { .. }
        | Command::Key { .. } => Some(SecretNeed::Required),
        Command::Fetch { protocol, .. } => {
            (*protocol != FetchProtocol::Openvpn).then_some(SecretNeed::Required)
        }
        Command::Status { .. } => Some(SecretNeed::Optional),
        Command::Disconnect
        | Command::Locations { .. }
        | Command::Config { .. }
        | Command::Completions { .. } => None,
    }
}

/// Everything a command needs: local state plus an API client that shares its tokens.
pub struct Ctx {
    pub paths: Paths,
    pub config: Config,
    pub session: Session,
    /// The session as loaded or last saved; `save` writes only what differs from it.
    pub loaded: Session,
    pub store: Box<dyn SecretStore>,
    /// False when no secrets were read (never-mode, or an optional load that failed): then
    /// only the public file is written.
    pub secrets_loaded: bool,
    pub api: Api,
}

impl Ctx {
    pub fn load(need: Option<SecretNeed>) -> anyhow::Result<Ctx> {
        let paths = Paths::discover()?;
        let config = Config::load(&paths)?;
        let store = open_store(
            &paths,
            std::env::var("SHARKCTL_SECRETS_FILE").ok().as_deref(),
        )?;
        let (session, secrets_loaded) = match need {
            Some(need) => {
                let wayland = std::env::var("WAYLAND_DISPLAY").ok();
                let display = std::env::var("DISPLAY").ok();
                let prompt = may_prompt(wayland.as_deref(), display.as_deref());
                Session::load(&paths, &*store, need, prompt)?
            }
            None => (Session::load_public(&paths)?, false),
        };
        let api = Api::new(&config.api_base_url, session.tokens.clone())?;
        Ok(Ctx {
            paths,
            config,
            loaded: session.clone(),
            session,
            store,
            secrets_loaded,
            api,
        })
    }

    /// Writes what changed since the load, secrets first. An unchanged session is not
    /// written, so a read-only command cannot overwrite what a concurrent command saved.
    pub fn save(&mut self) -> anyhow::Result<()> {
        update_session(&self.api, &mut self.session);
        self.session
            .save(&self.paths, &*self.store, &self.loaded, self.secrets_loaded)?;
        self.loaded = self.session.clone();
        Ok(())
    }
}

/// The command's error wins; a failed save then only gets a warning so it is not lost.
fn finish(
    result: anyhow::Result<()>,
    saved: anyhow::Result<()>,
    warn: &mut dyn std::io::Write,
) -> anyhow::Result<()> {
    match (result, saved) {
        (Err(e), Err(save_err)) => {
            let _ = writeln!(warn, "warning: could not save login changes: {save_err:#}");
            Err(e)
        }
        (result, saved) => result.and(saved),
    }
}

/// Runs `f`, then saves the session even when `f` failed (tokens may have been renewed).
fn with_ctx(
    need: Option<SecretNeed>,
    f: impl FnOnce(&mut Ctx) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut ctx = Ctx::load(need)?;
    let result = f(&mut ctx);
    let saved = ctx.save();
    finish(result, saved, &mut std::io::stderr())
}

pub fn run(cli: Cli) -> anyhow::Result<()> {
    let need = need_for(&cli.command);
    match cli.command {
        Command::Login { code } => with_ctx(need, |c| login::run(c, code)),
        Command::Logout => with_ctx(need, logout::run),
        Command::Whoami => with_ctx(need, whoami::run),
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
        } => with_ctx(need, |c| connect::run(c, target, protocol, cleanweb)),
        Command::Fetch { protocol, force } => with_ctx(need, |c| fetch::run(c, protocol, force)),
        Command::Disconnect => disconnect::run(),
        Command::Status { json } => with_ctx(need, |c| status::run(c, json)),
        Command::Key { action } => match action {
            KeyAction::Show => with_ctx(need, key::show),
            KeyAction::Rotate => with_ctx(need, key::rotate),
        },
        Command::Config { action } => config::run(action),
        Command::Completions { shell } => {
            completions::run(shell);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn need(args: &[&str]) -> Option<SecretNeed> {
        let cli = Cli::try_parse_from(std::iter::once("sharkctl").chain(args.iter().copied()));
        need_for(&cli.unwrap().command)
    }

    #[test]
    fn failed_command_and_failed_save_report_both() {
        let mut warned = Vec::new();
        let err = finish(
            Err(anyhow::anyhow!("command failed")),
            Err(anyhow::anyhow!("disk full")),
            &mut warned,
        )
        .unwrap_err();
        assert_eq!(err.to_string(), "command failed");
        assert_eq!(
            String::from_utf8(warned).unwrap(),
            "warning: could not save login changes: disk full\n"
        );
    }

    #[test]
    fn save_error_is_returned_when_the_command_succeeded() {
        let mut warned = Vec::new();
        let err = finish(Ok(()), Err(anyhow::anyhow!("disk full")), &mut warned).unwrap_err();
        assert_eq!(err.to_string(), "disk full");
        assert!(warned.is_empty());
    }

    #[test]
    fn need_for_table() {
        use SecretNeed::{Optional, Required};
        for (args, want) in [
            (&["disconnect"][..], None),
            (&["status"], Some(Optional)),
            (&["status", "--json"], Some(Optional)),
            (&["fetch", "--protocol", "openvpn"], None),
            (&["fetch", "--protocol", "wireguard"], Some(Required)),
            (&["fetch", "--protocol", "all"], Some(Required)),
            (&["fetch"], Some(Required)),
            (&["login"], Some(Required)),
            (&["login", "--code"], Some(Required)),
            (&["logout"], Some(Required)),
            (&["whoami"], Some(Required)),
            (&["connect", "de"], Some(Required)),
            (&["key", "show"], Some(Required)),
            (&["key", "rotate"], Some(Required)),
            (&["locations"], None),
            (&["config", "get", "mtu"], None),
            (&["completions", "zsh"], None),
        ] {
            assert_eq!(need(args), want, "{args:?}");
        }
    }
}
