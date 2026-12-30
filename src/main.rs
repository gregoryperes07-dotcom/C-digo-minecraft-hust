use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

use minestom_rs::server::{Server, ServerConfig};

fn main() -> ExitCode {
    let mut config = ServerConfig::default();
    let mut bind_address_seen = false;

    for argument in env::args().skip(1) {
        match argument.as_str() {
            "--offline" => config.online_mode = false,
            "--online" => config.online_mode = true,
            value if !bind_address_seen => match value.parse::<SocketAddr>() {
                Ok(address) => {
                    config.bind_address = address;
                    bind_address_seen = true;
                }
                Err(error) => {
                    eprintln!("Invalid bind address or option '{value}': {error}");
                    eprintln!("Usage: minestom-rs [IP:PORT] [--online|--offline]");
                    return ExitCode::FAILURE;
                }
            },
            value => {
                eprintln!("Unexpected argument: {value}");
                eprintln!("Usage: minestom-rs [IP:PORT] [--online|--offline]");
                return ExitCode::FAILURE;
            }
        }
    }

    let bind_address = config.bind_address;
    let online_mode = config.online_mode;
    let server = match Server::bind(config) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("Could not bind Minecraft TCP listener: {error}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "Minestom-RS {} listening on {} (online-mode: {}; login authentication enabled; configuration/world gameplay not implemented)",
        minestom_rs::PORT_VERSION,
        server.local_addr().unwrap_or(bind_address),
        online_mode
    );

    match server.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Server stopped with an I/O error: {error}");
            ExitCode::FAILURE
        }
    }
}
