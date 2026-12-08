use super::ConfigAction;
use crate::store::{Config, Paths};

/// Does not touch the session, so it works without a login.
pub fn run(action: ConfigAction) -> anyhow::Result<()> {
    let paths = Paths::discover()?;
    let mut config = Config::load(&paths)?;
    match action {
        ConfigAction::Get { key } => println!("{}", config.get(&key)?),
        ConfigAction::Set { key, value } => {
            config.set(&key, &value)?;
            config.save(&paths)?;
        }
    }
    Ok(())
}
