mod utils;
mod handler;
mod message;
mod protocal;
mod setup;
use crate::setup::initialize;

fn main(){
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all();
    if let Ok(runtime) = rt.build() {
            runtime.block_on(initialize())

    }
}








