mod handler;
mod message;
mod protocal;
mod setup;
mod utils;
use crate::setup::initialize;

fn main() {
    let mut rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime");
    if let Err(e) = rt.block_on(initialize()) {
        eprintln!("Server initialization failed: {}", e);
        std::process::exit(1);
    }
    println!("Server stopped successfully");
}
