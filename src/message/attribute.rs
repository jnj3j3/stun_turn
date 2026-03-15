use bytes::{BufMut, BytesMut, Bytes};
use crate::utils::consts::*;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use crc32fast::Hasher;
use std::net::SocketAddr;
use crate::message::header::build_header;
use crate::protocal::integrity::generate_nonce;
//--- Attribute 추가 함수들 ---
pub fn add_lifetime_attr(
    buf: &mut BytesMut
){
    buf.put_u16(ATTR_LIFETIME);
    buf.put_u16(4); // length
    buf.put_u32(ALLOCATION_TIMEOUT as u32);
}
pub fn error_response_with_realm_nonce(
    transaction_id: &Bytes,
    realm: &str
)->BytesMut{
    let mut response = build_header(ERROR_RESPONSE,transaction_id);
    add_error_code_attr(&mut response,CODE_UNAUTHORIZED,"Unauthorized");
    add_realm_attr(&mut response,realm);
    add_nonce_attr(&mut response,generate_nonce());
    //length 업데이트
    let response_len = (response.len() - 20) as u16;
    response[2..4].copy_from_slice(&response_len.to_be_bytes());
    response
}
pub fn add_relayed_address_attr(
    buf: &mut BytesMut, 
    addr: SocketAddr,
) {
    buf.put_u16(ATTR_RELAYED_ADDRESS);
    // state length
    // family(2) + port(2) + ip(4) 
    buf.put_u16(8); 
    //family: 0x00, 0x01(IPv4)
    buf.put_u8(0);
    buf.put_u8(1);
    // port
    buf.put_u16(addr.port());
    // ip
    match addr.ip() {
        std::net::IpAddr::V4(ipv4) => {
            buf.extend_from_slice(&ipv4.octets());
        }
        std::net::IpAddr::V6(_ipv6) => {
            panic!("IPv6 not supported yet");
        }
    }
    
}

pub fn add_xor_mapped_address_attr(
    buf: &mut BytesMut, 
    addr: SocketAddr,
) {
    // state type
    // 이 다음이 XOR-MAPPED-ADDRESS 속성임을 알려줌
    buf.put_u16(ATTR_XOR_MAPPED_ADDRESS);
    // state length
    // family(2) + port(2) + ip(4) 
    buf.put_u16(8); 
    //family: 0x00, 0x01(IPv4)
    buf.put_u8(0);
    buf.put_u8(1);
    // port
    let port_xor = addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    buf.put_u16(port_xor);

    match addr.ip() {
        std::net::IpAddr::V4(ipv4) => {
            let ip_bytes = ipv4.octets();
            let magic_bytes = MAGIC_COOKIE.to_be_bytes();
            let ip_xor:[u8;4] = [
                ip_bytes[0] ^ magic_bytes[0],
                ip_bytes[1] ^ magic_bytes[1],
                ip_bytes[2] ^ magic_bytes[2],
                ip_bytes[3] ^ magic_bytes[3],
            ];
            buf.extend_from_slice(&ip_xor);
        }
        std::net::IpAddr::V6(_ipv6) => {
            panic!("IPv6 not supported yet");
        }
    }
    
}
pub fn add_error_code_attr(
    buf: &mut BytesMut,
    code: u16,
    reason: &str,
) {
    buf.put_u16(ATTR_ERROR_CODE);

    let len_pos = buf.len();
    buf.put_u16(0); 
    // reserved(2) 00
    buf.put_u8(0);
    buf.put_u8(0);
    // class(1) and number(1)
    let class = (code / 100) as u8;
    let number = (code % 100) as u8;
    buf.put_u8(class);
    buf.put_u8(number);
    // reason phrase
    let reason_bytes = reason.as_bytes();
    buf.put_slice(reason_bytes);
    //패딩 추가
    let padding = (4 - (reason_bytes.len() % 4)) % 4;
    for _ in 0..padding {
        buf.put_u8(0);
    }
    //update length
    let total_attr_len = (4 + reason_bytes.len() + padding) as u16; // 4 bytes for reserved, class, number
    buf[len_pos..len_pos + 2].copy_from_slice(&total_attr_len.to_be_bytes());
}

pub fn add_realm_attr(
    buf: &mut BytesMut,
    realm: &str,
) {
    buf.put_u16(ATTR_REALM);
    let realm_bytes = realm.as_bytes();
    let len_pos = buf.len();
    buf.put_u16(0); // placeholder for length
    buf.put_slice(realm_bytes); //value
    //패딩 추가
    let padding = (4 - (realm_bytes.len() % 4)) % 4;
    for _ in 0..padding {
        buf.put_u8(0);
    }
    let total_attr_len = (realm_bytes.len() + padding) as u16;
    buf[len_pos..len_pos + 2].copy_from_slice(&total_attr_len.to_be_bytes());
}

pub fn add_nonce_attr(
    buf: &mut BytesMut,
    nonce: String,
) {
    buf.put_u16(ATTR_NONCE);
    let nonce_bytes = nonce.as_bytes();
    let len_pos = buf.len();
    buf.put_u16(0); // placeholder for length
    buf.put_slice(nonce_bytes); //value
    //패딩 추가
    let padding = (4 - (nonce_bytes.len() % 4)) % 4;
    for _ in 0..padding {
        buf.put_u8(0);
    }
    let total_attr_len = (nonce_bytes.len() + padding) as u16;
    buf[len_pos..len_pos + 2].copy_from_slice(&total_attr_len.to_be_bytes());
}

pub fn add_fingerprint_attr(
    buf: &mut BytesMut,
){
    buf.put_u16(ATTR_FINGERPRINT);
    buf.put_u16(4); // length
    let mut hasher = Hasher::new();
    hasher.update(&buf[..buf.len()-4]);
    buf.put_u32(hasher.finalize() ^ FINGERPRINT_XOR_VALUE);
}

pub fn add_xor_peer_address_attr(
    buf: &mut BytesMut,
    addr: SocketAddr,
) {
    buf.put_u16(ATTR_XOR_PEER_ADDRESS);
    // state length
    // family(2) + port(2) + ip(4) 
    buf.put_u16(8); 
    //family: 0x00, 0x01(IPv4)
    buf.put_u8(0);
    buf.put_u8(1);
    // port
    let port_xor = addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    buf.put_u16(port_xor);

    match addr.ip() {
        std::net::IpAddr::V4(ipv4) => {
            let ip_bytes = ipv4.octets();
            let magic_bytes = MAGIC_COOKIE.to_be_bytes();
            let ip_xor:[u8;4] = [
                ip_bytes[0] ^ magic_bytes[0],
                ip_bytes[1] ^ magic_bytes[1],
                ip_bytes[2] ^ magic_bytes[2],
                ip_bytes[3] ^ magic_bytes[3],
            ];
            buf.extend_from_slice(&ip_xor);
        }
        std::net::IpAddr::V6(_ipv6) => {
            panic!("IPv6 not supported yet");
        }
    }
    
}

pub fn add_data_attr(
    buf: &mut BytesMut,
    data: Bytes,
){
    let len_pos = buf.len();
    buf.put_u16(ATTR_DATA);
    buf.put_u16(0); // placeholder for length
    buf.put(data.clone()); //value
    //패딩 추가
    let padding = (4 - (data.len() % 4)) % 4;
    for _ in 0..padding {
        buf.put_u8(0);
    }
    let total_attr_len = (data.len() + padding) as u16;
    buf[len_pos..len_pos + 2].copy_from_slice(&total_attr_len.to_be_bytes());
}

pub fn add_message_integrity_attr(
    key: &[u8],
    message: &mut BytesMut,
){
    let mut mac = match Hmac::<Sha1>::new_from_slice(key){
        Ok(m)=> m,
        Err(_)=> return,
    };
    mac.update(&message);
    let integrity = mac.finalize().into_bytes();
    message.put_u16(ATTR_MESSAGE_INTEGRITY);
    message.put_u16(20); // length
    message.put_slice(&integrity);
}
