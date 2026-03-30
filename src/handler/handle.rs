use crate::message::attribute::{
    add_data_attr, add_fingerprint_attr, add_lifetime_attr, add_message_integrity_attr,
    add_relayed_address_attr, add_xor_mapped_address_attr, add_xor_peer_address_attr,
    error_response_with_realm_nonce,
};
use crate::message::header::build_header;
use crate::protocal::integrity::{prepare_message_for_hmac, verify_message_integrity};
use crate::protocal::parser::{parse_allocate_attributes, parse_xor_address};
use crate::utils::consts::*;
use bytes::{Buf, Bytes, BytesMut};
use dashmap::mapref::entry::Entry;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tokio::sync::mpsc;

pub async fn handle_request(
    request: Bytes,
    client_addr: SocketAddr,
    state: Arc<ServerState>,
) -> Result<(), String> {
    let mut reader = request.clone();
    //check header
    if reader.len() < 20 {
        return Err("Packet too short".to_string());
    }
    println!("request message: {}", hex::encode(&reader));

    //split message state
    let msg_type = reader.get_u16();
    reader.get_u16();
    //check magic cookie
    //stun protocal packet일 경우 magic cookie가 반드시 포함되어야 함
    let magic_cookie = reader.get_u32();
    if magic_cookie != MAGIC_COOKIE {
        return Err("Invalid magic cookie".to_string());
    }
    let transaction_id = reader.copy_to_bytes(12);

    match msg_type {
        BINDING_REQUEST => handle_binding_request(state, client_addr, transaction_id).await,
        ALLOCATE_REQUEST => {
            handle_allocate_request(reader, request, client_addr, transaction_id, state).await
        }
        REFRESH_REQUEST => {
            handle_refresh_request(reader, request, client_addr, transaction_id, state).await
        }
        SEND_INDICATION => handle_send_indication(reader, client_addr, state).await,
        _ => return Err(format!("Unknown message type: {:04x}", msg_type)),
    }
}

pub async fn handle_binding_request(
    state: Arc<ServerState>,
    client_addr: SocketAddr,
    transaction_id: Bytes,
) -> Result<(), String> {
    //build response
    let mut response = build_header(BINDING_SUCCESS_RESPONSE, &transaction_id);

    //add XOR-MAPPED-ADDRESS attribute
    add_xor_mapped_address_attr(&mut response, client_addr);

    // calculate legnth (full length - header length 20)
    let response_len = (response.len() - 20) as u16;
    response[2..4].copy_from_slice(&response_len.to_be_bytes());

    if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
        return Err(format!("Failed to send response to {}: {}", client_addr, e));
    };
    Ok(())
}

pub async fn handle_refresh_request(
    mut attributes: Bytes,
    original_message: Bytes,
    client_addr: SocketAddr,
    transaction_id: Bytes,
    state: Arc<ServerState>,
) -> Result<(), String> {
    let ((username, realm, nonce, message_integrity), integrity_pos) =
        match parse_allocate_attributes(&mut attributes, &original_message) {
            Ok(vals) => vals,
            Err(e) => {
                eprint!("Authentication parsing failed for {}: {}", client_addr, e);
                //오류 응답 전송
                let response = error_response_with_realm_nonce(&transaction_id, &"example.org");
                if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
                    eprintln!("Failed to send error response to {}: {}", client_addr, e);
                    return Err("Failed to send error response".to_string());
                }
                return Ok(());
            }
        };
    //username이 userdb에 있는지 확인하는 코드입니다.
    //이후 db 연동이 필요합니다.
    let password = match USER_DB.get(&username) {
        Some(p) => p.value().clone(),
        None => return Err("Unknown username".to_string()),
    };

    //HMAC-SHA1으로 message_integrity 검증
    let key = md5::compute(format!("{}:{}:{}", username, realm, password).as_bytes());
    let message_for_hmac = prepare_message_for_hmac(&original_message, integrity_pos);
    println!(
        "Prepared message for HMAC: {}",
        hex::encode(&message_for_hmac)
    );
    if !verify_message_integrity(&key.0, &message_for_hmac, &message_integrity) {
        eprintln!("Message integrity verification failed for {}", client_addr);
        let response = error_response_with_realm_nonce(&transaction_id, &realm);
        if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
            eprintln!("Failed to send error response to {}: {}", client_addr, e);
            return Err("Failed to send error response".to_string());
        }
        return Ok(());
    }
    let allocation = match state.allocations.get(&client_addr) {
        Some(alloc) => alloc.value().clone(),
        None => {
            return Err("No allocation found for client".to_string());
        }
    };
    //새로운 만료 시간 계산
    let new_expiry = Instant::now() + Duration::from_secs(ALLOCATION_TIMEOUT);
    //할당 정보 업데이트

    allocation.write().await.expiry = new_expiry;
    //성공 응답 전송
    let mut response = build_header(REFRESH_SUCCESS_RESPONSE, &transaction_id);
    add_lifetime_attr(&mut response);
    let response_len = (response.len() - 20) as u16;
    response[2..4].copy_from_slice(&response_len.to_be_bytes());
    if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
        return Err(format!(
            "Failed to send REFRESH response to {}: {}",
            client_addr, e
        ));
    };
    Ok(())
}

pub async fn handle_allocate_request(
    mut attributes: Bytes,
    original_message: Bytes,
    client_addr: SocketAddr,
    transaction_id: Bytes,
    state: Arc<ServerState>,
) -> Result<(), String> {
    //인증
    let ((username, realm, nonce, message_integrity), integrity_pos) =
        match parse_allocate_attributes(&mut attributes, &original_message) {
            Ok(vals) => vals,
            Err(e) => {
                eprint!("Authentication parsing failed for {}: {}", client_addr, e);
                //오류 응답 전송
                let response = error_response_with_realm_nonce(&transaction_id, &"example.org");
                if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
                    eprintln!("Failed to send error response to {}: {}", client_addr, e);
                    return Err("Failed to send error response".to_string());
                }
                return Ok(());
            }
        };
    // println!(
    //     "Parsed ALLOCATE attributes for {}: username={}, realm={}, nonce={}, message_integrity={:?}, integrity_pos={}",
    //     client_addr,
    //     username,
    //     realm,
    //     nonce,
    //     hex::encode(&message_integrity),
    //     integrity_pos
    // );
    //username이 userdb에 있는지 확인하는 코드입니다.
    //이후 db 연동이 필요합니다.
    let password = match USER_DB.get(&username) {
        Some(p) => p.value().clone(),
        None => return Err("Unknown username".to_string()),
    };

    //HMAC-SHA1으로 message_integrity 검증
    let key = md5::compute(format!("{}:{}:{}", username, realm, password).as_bytes());
    let message_for_hmac = prepare_message_for_hmac(&original_message, integrity_pos);
    // println!(
    //     "Prepared message for HMAC: {}",
    //     hex::encode(&message_for_hmac)
    // );
    if !verify_message_integrity(&key.0, &message_for_hmac, &message_integrity) {
        eprintln!("Message integrity verification failed for {}", client_addr);
        let response = error_response_with_realm_nonce(&transaction_id, &realm);
        if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
            eprintln!("Failed to send error response to {}: {}", client_addr, e);
            return Err("Failed to send error response".to_string());
        }
        return Ok(());
    }
    // println!("message integrity verified for {}", client_addr);
    //relay socket 생성
    //할당마다 새 소켓을 생성하는 방식입니다.
    //이후 로드 밸런싱을 고려한 소켓 재사용 방식을 고려할 수 있습니다.
    let (relay_addr, allocation) = match state.allocations.entry(client_addr) {
        Entry::Occupied(e) => {
            let existing = e.get().clone();
            let port = existing.lock().relay_socket.local_addr().unwrap().port();
            let addr = SocketAddr::new(IpAddr::V4(*SERVER_PUBLIC_IP), port);
            println!(
                "Existing allocation found for {}, relay address: {}",
                client_addr, addr
            );
            (addr, existing)
        }
        Entry::Vacant(e) => {
            let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
                eprintln!("Failed to bind relay socket: ...");
                let response = error_response_with_realm_nonce(&transaction_id, &realm);
                if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
                    eprintln!("Failed to send error response to {}: {}", client_addr, e);
                    return Err("Failed to send error response".to_string());
                }
                return Ok(());
            };
            println!("Relay socket bound to {}", socket.local_addr().unwrap());
            let relay_socket = Arc::new(socket);
            let relay_addr = SocketAddr::new(
                IpAddr::V4(*SERVER_PUBLIC_IP),
                relay_socket.local_addr().unwrap().port(),
            );
            let (tx, mut rx) = mpsc::channel::<(Bytes, SocketAddr)>(MAX_ALLOCATION);
            let allocation = Arc::new(Allocation {
                client_addr,
                relay_socket: relay_socket.clone(),
                expiry: Instant::now() + Duration::from_secs(ALLOCATION_TIMEOUT),
                tx_relay: tx,
            });
            println!(
                "New relay socket bound for {} at {}",
                client_addr, relay_addr
            );
            e.insert(allocation.clone());
            let state_clone = state.clone();
            let allocation_clone = allocation.clone();
            let transaction_id_clone = transaction_id.clone();
            //relay 소켓에서 오는 데이터를 클라이언트로 전달하는 태스크
            tokio::spawn(async move {
                let mut relay_buf = BytesMut::with_capacity(1500);
                loop {
                    tokio::select! {
                            Ok((len,peer_addr)) = relay_socket.recv_from(&mut relay_buf) =>{
                                println!("Relayed {} bytes from {} to {}",len,peer_addr,client_addr);
                                let mut response = build_header(DATA_INDICATION,&transaction_id_clone);
                                add_xor_peer_address_attr(&mut response,peer_addr);
                                let received_data: Bytes = relay_buf.split_to(len).freeze();
                                add_data_attr(&mut response,received_data);

                                //length 업데이트
                                let response_len = (response.len() - 20) as u16;
                                response[2..4].copy_from_slice(&response_len.to_be_bytes());
                                if let Err(e) = state_clone.main_socket.send_to(&response,client_addr).await{
                                    eprintln!("Failed to send DATA-INDICATION to {}: {}",client_addr,e);
                                }
                            },
                            Some((data,peer_addr)) = rx.recv() =>{
                                println!("Received {} bytes to relay to {} from client {}",data.len(),peer_addr,client_addr);
                                //클라이언트에서 relay 소켓으로 보내는 데이터 처리
                                if let Err(e) = relay_socket.send_to(&data,peer_addr).await{
                                    eprintln!("Failed to relay data to {}: {}",peer_addr,e);
                                }else{
                                    println!("Relayed {} bytes from {} to {}",data.len(),client_addr,peer_addr);
                                }
                            },
                            //할당 만료 처리
                            _ = tokio::time::sleep_until(allocation_clone.expiry.into())=>{
                                println!("Allocation for {} expired",client_addr);
                                state_clone.allocations.remove(&client_addr);
                                break;
                        }
                    }
                }
            });
            (relay_addr, allocation)
        }
    };

    //성공 응답 전송
    let mut response = build_header(ALLOCATE_SUCCESS_RESPONSE, &transaction_id);
    add_xor_mapped_address_attr(&mut response, client_addr);
    add_relayed_address_attr(&mut response, relay_addr);
    add_lifetime_attr(&mut response);
    add_message_integrity_attr(&key.0, &mut response);
    //length 업데이트 (fingerprint length(8) - header length(20))
    let final_len = (response.len() + 8 - 20) as u16;
    response[2..4].copy_from_slice(&final_len.to_be_bytes());
    add_fingerprint_attr(&mut response);
    println!("real length {} {}", final_len, response.len());
    if let Err(e) = state.main_socket.send_to(&response, client_addr).await {
        return Err(format!(
            "Failed to send ALLOCATE response to {}: {}",
            client_addr, e
        ));
    };
    Ok(())
}

pub async fn handle_send_indication(
    mut attributes: Bytes,
    client_addr: SocketAddr,
    state: Arc<ServerState>,
) -> Result<(), String> {
    let allocation = match state.allocations.get(&client_addr) {
        Some(alloc) => alloc.clone(),
        None => {
            return Err("No allocation found for client".to_string());
        }
    };
    let mut peer_addr: Option<SocketAddr> = None;
    let mut data: Option<Bytes> = None;

    while attributes.has_remaining() {
        let attr_type = attributes.get_u16();
        let attr_len = attributes.get_u16() as usize;
        if attributes.remaining() < attr_len {
            return Err("Invalid attribute length".to_string());
        }
        let attr_value = attributes.split_to(attr_len);
        match attr_type {
            ATTR_XOR_PEER_ADDRESS => {
                if let Some(addr) = parse_xor_address(&attr_value) {
                    peer_addr = Some(addr);
                } else {
                    return Err("Failed to parse XOR-PEER-ADDRESS".to_string());
                }
            }
            ATTR_DATA => {
                data = Some(attr_value);
            }
            _ => {
                //알 수 없는 속성은 무시
            }
        }
        //속성 길이가 4의 배수가 아닐 경우 패딩을 추가
        if attr_len % 4 != 0 {
            let padding = 4 - (attr_len % 4);
            if attributes.len() < padding {
                return Err("Insufficient bytes for padding".to_string());
            }
            attributes.advance(padding);
        }
    }
    if peer_addr.is_none() || data.is_none() {
        return Err("Missing XOR-PEER-ADDRESS or DATA attribute".to_string());
    }
    //peer_addr와 data가 Some일 때만 값을 꺼내서 사용
    let peer_addr = peer_addr.unwrap();
    let data = data.unwrap();
    //relay 채널로 데이터 전송
    if let Err(e) = allocation.tx_relay.send((data, peer_addr)).await {
        return Err(format!("Failed to send data to relay channel: {}", e));
    }
    Ok(())
}
