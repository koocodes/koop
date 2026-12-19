mod app;
mod cli;
mod config;
mod internal;
mod proxy;

use anyhow::{Error, Result};

use app::App;

const APPLICATION_NAME: &str = "koop";
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn run(args: &[String]) -> Result<Option<App>, Error> {
    let cli_options = cli::parse_cli(args)?;

    match cli_options.command {
        cli::Command::Version => {
            println!("{APPLICATION_NAME} {VERSION}");
            Ok(None)
        }
        cli::Command::Check => {
            let config = config::load(&cli_options.config_source)?;
            let app = App::new(config, app::Mode::Check)?;
            println!(
                "{APPLICATION_NAME} config ok ({} services)",
                app.config.services.len()
            );
            Ok(None)
        }
        cli::Command::Serve => {
            let mut config = config::load(&cli_options.config_source)?;
            if let Some(host) = cli_options.host_override {
                config.listen_host = host;
            }
            if let Some(port) = cli_options.port_override {
                config.listen_port = port;
            }
            Ok(Some(App::new(config, app::Mode::Serve)?))
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(app) = run(&args)? {
        app.serve().await?;
    }

    Ok(())
}
