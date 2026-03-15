use std::sync::Arc;
use crate::utils::consts::*;
use bytes::{Buf, BytesMut};
use tokio::net::UdpSocket;
use dashmap::DashMap;
use dotenv::dotenv;
use std::env;
use crate::handler::handle::{handle_request};

pub async fn initialize() {
    dotenv().ok();
    let port = match env::var("PORT"){
        Ok(val)=> val.parse().unwrap_or(3478),
        Err(_)=> 3478,
    };
    //udp socket 생성
    let socket_bind  = match UdpSocket::bind(format!("0.0.0.0:{}",port)).await{
        Ok(s)=> s,
        Err(e)=>{
            eprintln!("Failed to bind UDP socket: {}",e);
            return;
        }
    };
    //socket_bind를 Arc로 감싸서 여러 태스크에서 공유 가능하게 함(이는 cpu ram의 힙 영역에 할당)
    let socket = Arc::new(socket_bind);
    match socket.local_addr(){
        Ok(addr)=> println!("stun/turn server listening on {}",addr),
        Err(e)=> eprintln!("Failed to get local address: {}",e),
    }
    let mut buf = BytesMut::with_capacity(1500);
    let state = Arc::new(ServerState{
        allocations: DashMap::new(),
        main_socket: socket.clone()
    });
    loop {
        //udp socket이 들어올 시 다음 코드 실행, 들어오지 않을 시 대기
        //error시 loop 깨지며 종료
        let (len,client_addr) = match socket.recv_buf_from(&mut buf).await{
            Ok((len,addr))=> {
                println!("Received {} bytes from {}",len,addr);
                (len,addr)
            },
            Err(e)=>{
                eprintln!("Failed to receive data: {}",e);
                break;
            }
        };
        
        let request_bytes = buf.copy_to_bytes(len);
        //열쇠(포인터)를 복제(Shallow Clone)
        let state_clone = Arc::clone(&state);
        tokio::spawn(async move{
            if let Err(e) = handle_request(request_bytes,client_addr,state_clone).await{
                eprintln!("Failed to handle request from {}: {}",client_addr,e);
            }
        });
    }
}
