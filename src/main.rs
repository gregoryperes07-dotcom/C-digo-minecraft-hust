use std::env;
use std::net::SocketAddr;
use std::process::ExitCode;

use minestom_rs::server::{Server, ServerConfig};

fn main() -> ExitCode {
    let bind_address = match env::args().nth(1) {
        Some(value) => match value.parse::<SocketAddr>() {
            Ok(address) => address,
            Err(error) => {
                eprintln!("Invalid bind address: {error}");
                eprintln!("Usage: minestom-rs [IP:PORT]");
                return ExitCode::FAILURE;
            }
        },
        None => ServerConfig::default().bind_address,
    };

    let config = ServerConfig {
        bind_address,
        ..ServerConfig::default()
    };

    let server = match Server::bind(config) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("Could not bind Minecraft TCP listener: {error}");
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "Minestom-RS {} listening on {} (status protocol only; login/gameplay are not implemented)",
        minestom_rs::PORT_VERSION,
        server.local_addr().unwrap_or(bind_address)
    );

    match server.run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Server stopped with an I/O error: {error}");
            ExitCode::FAILURE
        }
    }
}
