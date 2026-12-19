//! Binary entrypoint for the envs Hub v2 reference server.

use envs_server::{HubApp, RunningServer, ServerConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = ServerConfig::from_env()?;
    let bind_addr = config.bind_addr.clone();
    let app = HubApp::open(config)?;
    let _server = RunningServer::bind_and_serve(&bind_addr, &app)?;
    loop {
        std::thread::park();
    }
}
