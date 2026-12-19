use std::num::ParseIntError;
use std::path::PathBuf;

use thiserror::Error;

use crate::config::ConfigSource;

/// Selects the CLI subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Serve,
    Check,
    Version,
}

/// Parsed CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliOptions {
    pub command: Command,
    pub config_source: ConfigSource,
    pub host_override: Option<String>,
    pub port_override: Option<u16>,
    pub worker_count_override: Option<u64>,
    pub queue_capacity_override: Option<u64>,
}

/// Errors returned while parsing CLI arguments.
#[derive(Debug, Error)]
pub enum CliError {
    #[error("missing flag value")]
    MissingFlagValue,
    #[error("unknown flag: {0}")]
    UnknownFlag(String),
    #[error("unexpected argument")]
    UnexpectedArgument,
    #[error("conflicting flags")]
    ConflictingFlags,
    #[error(transparent)]
    InvalidNumber(#[from] ParseIntError),
}

/// Parses command-line arguments (skipping `args[0]`, the program name).
pub fn parse_cli(args: &[String]) -> Result<CliOptions, CliError> {
    let mut opts = CliOptions {
        command: Command::Serve,
        config_source: ConfigSource::DefaultHome,
        host_override: None,
        port_override: None,
        worker_count_override: None,
        queue_capacity_override: None,
    };

    let mut iter = args.iter().skip(1);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                if opts.command == Command::Check {
                    return Err(CliError::ConflictingFlags);
                }
                opts.command = Command::Version;
            }
            "--check" => {
                if opts.command == Command::Version {
                    return Err(CliError::ConflictingFlags);
                }
                opts.command = Command::Check;
            }
            "--config" | "-c" => {
                let path = iter.next().ok_or(CliError::MissingFlagValue)?;
                if matches!(opts.config_source, ConfigSource::Path(_)) {
                    return Err(CliError::UnexpectedArgument);
                }
                opts.config_source = ConfigSource::Path(PathBuf::from(path));
            }
            "--host" => {
                let host = iter.next().ok_or(CliError::MissingFlagValue)?;
                opts.host_override = Some(host.clone());
            }
            "--port" => {
                let val = iter.next().ok_or(CliError::MissingFlagValue)?;
                opts.port_override = Some(val.parse::<u16>()?);
            }
            "--workers" => {
                let val = iter.next().ok_or(CliError::MissingFlagValue)?;
                opts.worker_count_override = Some(val.parse::<u64>()?);
            }
            "--queue-cap" => {
                let val = iter.next().ok_or(CliError::MissingFlagValue)?;
                opts.queue_capacity_override = Some(val.parse::<u64>()?);
            }
            flag if flag.starts_with('-') => {
                return Err(CliError::UnknownFlag(flag.to_string()));
            }
            path => {
                if matches!(opts.config_source, ConfigSource::Path(_)) {
                    return Err(CliError::UnexpectedArgument);
                }
                opts.config_source = ConfigSource::Path(PathBuf::from(path));
            }
        }
    }

    Ok(opts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_flags_and_positional_path() {
        let opts = parse_cli(&args(&[
            "koop",
            "--host",
            "0.0.0.0",
            "--port",
            "9090",
            "--workers",
            "16",
            "--queue-cap",
            "128",
        ]))
        .expect("parse flags");

        assert_eq!(opts.command, Command::Serve);
        assert_eq!(opts.config_source, ConfigSource::DefaultHome);
        assert_eq!(opts.host_override.as_deref(), Some("0.0.0.0"));
        assert_eq!(opts.port_override, Some(9090));
        assert_eq!(opts.worker_count_override, Some(16));
        assert_eq!(opts.queue_capacity_override, Some(128));

        let opts = parse_cli(&args(&["koop", "--check", "--config", "custom.toml"]))
            .expect("parse check");
        assert_eq!(opts.command, Command::Check);
        assert_eq!(
            opts.config_source,
            ConfigSource::Path(PathBuf::from("custom.toml"))
        );

        let opts = parse_cli(&args(&["koop", "--version"])).expect("parse --version");
        assert_eq!(opts.command, Command::Version);

        let opts = parse_cli(&args(&["koop", "-V"])).expect("parse -V");
        assert_eq!(opts.command, Command::Version);

        let opts = parse_cli(&args(&["koop", "positional.toml"])).expect("parse positional");
        assert_eq!(
            opts.config_source,
            ConfigSource::Path(PathBuf::from("positional.toml"))
        );
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert!(matches!(
            parse_cli(&args(&["koop", "--port"])),
            Err(CliError::MissingFlagValue)
        ));
        assert!(matches!(
            parse_cli(&args(&["koop", "--prot", "9000"])),
            Err(CliError::UnknownFlag(flag)) if flag == "--prot"
        ));
        assert!(matches!(
            parse_cli(&args(&["koop", "--check", "--version"])),
            Err(CliError::ConflictingFlags)
        ));
        assert!(matches!(
            parse_cli(&args(&["koop", "-V", "--check"])),
            Err(CliError::ConflictingFlags)
        ));
        assert!(matches!(
            parse_cli(&args(&["koop", "a.toml", "b.toml"])),
            Err(CliError::UnexpectedArgument)
        ));
        assert!(matches!(
            parse_cli(&args(&["koop", "-c", "a.toml", "--config", "b.toml"])),
            Err(CliError::UnexpectedArgument)
        ));
    }
}
