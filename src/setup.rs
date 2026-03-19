use crate::handler::handle::handle_request;
use crate::utils::consts::*;
use bytes::{Buf, BytesMut};
use dashmap::DashMap;
use dotenv::dotenv;
use std::env;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio_util::sync::CancellationToken;

pub async fn initialize() -> Result<(), Box<dyn std::error::Error>> {
    dotenv().ok();
    let port = match env::var("PORT") {
        Ok(val) => val.parse().unwrap_or(3478),
        Err(_) => 3478,
    };
    //udp socket 생성
    let socket_bind = match UdpSocket::bind(format!("0.0.0.0:{}", port)).await {
        Ok(s) => s,
        Err(e) => {
            return Err(e.into());
        }
    };
    //socket_bind를 Arc로 감싸서 여러 태스크에서 공유 가능하게 함(이는 cpu ram의 힙 영역에 할당)
    let socket = Arc::new(socket_bind);
    match socket.local_addr() {
        Ok(addr) => println!("stun/turn server listening on {}", addr),
        Err(e) => eprintln!("Failed to get local address: {}", e),
    }

    let state = Arc::new(ServerState {
        allocations: DashMap::new(),
        main_socket: socket.clone(),
    });
    let cancel_token = CancellationToken::new();
    loop {
        //udp socket이 들어올 시 다음 코드 실행, 들어오지 않을 시 대기
        //error시 loop 깨지며 종료
        let mut buf = BytesMut::with_capacity(1500);
        tokio::select! {
            res = socket.recv_buf_from(&mut buf) => {
                match res {
                    Ok((len,client_addr)) => {
                        println!("Received {} bytes from {}",len,client_addr);
                        let request_bytes = buf.split_to(len).freeze();
                //열쇠(포인터)를 복제(Shallow Clone)
                        let state_clone = Arc::clone(&state);
                        let token_clone = cancel_token.clone();
                        tokio::spawn(async move{
                            tokio::select! {
                                _ = token_clone.cancelled() => {
                                    println!("Cancellation signal received, stopping request handler for {}",client_addr);
                                }
                                res = handle_request(request_bytes,client_addr,state_clone) => {
                                     if let Err(e) = res {
                                        eprintln!("Failed to handle request from {}: {}",client_addr,e);
                                    }
                                }
                            }
                        });
                    },
                    Err(e) => {
                        eprintln!("Failed to receive data: {}",e);
                        cancel_token.cancel();
                        break;
                    }
                }
            },
            _ = tokio::signal::ctrl_c() => {
                println!("Shutdown signal received, stopping server...");
                cancel_token.cancel();
                break;
            }
        }
    }
    println!("Server is shutting down and cleaning up...");
    state.allocations.clear();
    Ok(())
}
