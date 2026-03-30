use crate::message::header::build_header;
use crate::protocal::integrity::generate_nonce;
use crate::utils::consts::*;
use bytes::{BufMut, Bytes, BytesMut};
use crc32fast::Hasher;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::net::SocketAddr;
//--- Attribute 추가 함수들 ---
pub fn add_lifetime_attr(buf: &mut BytesMut) {
    buf.put_u16(ATTR_LIFETIME);
    buf.put_u16(4); // length
    let start = buf.len();
    buf.put_u32(ALLOCATION_TIMEOUT as u32);
    let value_len = buf.len() - start;
    pad_to_4(buf, value_len);
}
pub fn error_response_with_realm_nonce(transaction_id: &Bytes, realm: &str) -> BytesMut {
    let mut response = build_header(ERROR_RESPONSE, transaction_id);
    add_error_code_attr(&mut response, CODE_UNAUTHORIZED, "Unauthorized");
    add_realm_attr(&mut response, realm);
    add_nonce_attr(&mut response, generate_nonce());
    //length 업데이트
    let response_len = (response.len() - 20) as u16;
    response[2..4].copy_from_slice(&response_len.to_be_bytes());
    response
}
pub fn add_relayed_address_attr(buf: &mut BytesMut, addr: SocketAddr) {
    buf.put_u16(ATTR_RELAYED_ADDRESS);
    // state length
    // family(2) + port(2) + ip(4)
    buf.put_u16(8);
    let start = buf.len();
    //family: 0x00, 0x01(IPv4)
    buf.put_u8(0);
    buf.put_u8(1);
    // ip
    match addr {
        SocketAddr::V4(ipv4) => {
            let xor_port = ipv4.port() ^ MAGIC_COOKIE_16;
            buf.put_u16(xor_port);
            let ip_u32 = u32::from_be_bytes(ipv4.ip().octets());
            let xor_ip = ip_u32 ^ MAGIC_COOKIE;
            buf.put_u32(xor_ip);
        }
        SocketAddr::V6(_ipv6) => {
            panic!("IPv6 not supported yet");
        }
    }
    let value_len = buf.len() - start;
    pad_to_4(buf, value_len);
}

pub fn add_xor_mapped_address_attr(buf: &mut BytesMut, addr: SocketAddr) {
    // state type
    // 이 다음이 XOR-MAPPED-ADDRESS 속성임을 알려줌
    buf.put_u16(ATTR_XOR_MAPPED_ADDRESS);
    // state length
    // family(2) + port(2) + ip(4)
    buf.put_u16(8);
    let start = buf.len();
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
            let ip_xor: [u8; 4] = [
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
    };
    let value_len = buf.len() - start;
    pad_to_4(buf, value_len);
}
pub fn add_error_code_attr(buf: &mut BytesMut, code: u16, reason: &str) {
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

pub fn add_realm_attr(buf: &mut BytesMut, realm: &str) {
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

pub fn add_nonce_attr(buf: &mut BytesMut, nonce: String) {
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

pub fn add_fingerprint_attr(buf: &mut BytesMut) {
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&buf[..]);
    let crc = hasher.finalize() ^ 0x5354554E;
    buf.put_u16(ATTR_FINGERPRINT);
    buf.put_u16(4); // length
    let start = buf.len();
    buf.put_u32(crc); // 마지막 4B 추가
    let value_len = buf.len() - start;
    pad_to_4(buf, value_len);
}

pub fn add_xor_peer_address_attr(buf: &mut BytesMut, addr: SocketAddr) {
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
            let ip_xor: [u8; 4] = [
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

pub fn add_data_attr(buf: &mut BytesMut, data: Bytes) {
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

pub fn add_message_integrity_attr(key: &[u8], message: &mut BytesMut) {
    let response_len = (message.len() - 20 + 24) as u16;
    message[2..4].copy_from_slice(&response_len.to_be_bytes());
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC key error");
    mac.update(&message[..]);
    let integrity = mac.finalize().into_bytes();
    message.put_u16(ATTR_MESSAGE_INTEGRITY);
    message.put_u16(20);
    let start = message.len();
    message.extend_from_slice(&[0u8; 20]);

    message[start..start + 20].copy_from_slice(&integrity);
}

pub fn pad_to_4(buf: &mut BytesMut, len: usize) {
    let padding = (4 - (len % 4)) % 4;
    for _ in 0..padding {
        buf.put_u8(0);
    }
}
