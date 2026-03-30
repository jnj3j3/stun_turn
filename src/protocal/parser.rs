use crate::utils::consts::MAGIC_COOKIE;
use crate::utils::consts::{ATTR_MESSAGE_INTEGRITY, ATTR_NONCE, ATTR_REALM, ATTR_USERNAME};
use bytes::{Buf, Bytes};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
//--allocation parse 함수들
pub fn parse_allocate_attributes(
    attributes: &mut Bytes,
    original_message: &Bytes,
) -> Result<((String, String, String, Bytes), usize), String> {
    let mut username: Option<String> = None;
    let mut realm: Option<String> = None;
    let mut nonce: Option<String> = None;
    let mut message_integrity: Option<Bytes> = None;
    let mut integrity_pos = 0;
    while attributes.has_remaining() {
        let attr_type = attributes.get_u16();
        let attr_len = attributes.get_u16() as usize;
        if attributes.remaining() < attr_len {
            return Err("Invalid attribute length".to_string());
        }
        let attr_value = attributes.split_to(attr_len);
        match attr_type {
            ATTR_USERNAME => {
                if let Ok(name) = String::from_utf8(attr_value.to_vec()) {
                    username = Some(name);
                } else {
                    return Err("Invalid UTF-8 in USERNAME attribute".to_string());
                }
            }
            ATTR_REALM => {
                if let Ok(r) = String::from_utf8(attr_value.to_vec()) {
                    realm = Some(r);
                } else {
                    return Err("Invalid UTF-8 in REALM attribute".to_string());
                }
            }
            ATTR_NONCE => {
                if let Ok(n) = String::from_utf8(attr_value.to_vec()) {
                    nonce = Some(n);
                } else {
                    return Err("Invalid UTF-8 in NONCE attribute".to_string());
                }
            }
            ATTR_MESSAGE_INTEGRITY => {
                integrity_pos = original_message.len() - attributes.remaining() - 4 - attr_len; //4는 attr_type(2) + attr_len(2)
                message_integrity = Some(attr_value);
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
    if realm.is_none() {
        return Err("Missing REALM attribute".to_string());
    }
    if nonce.is_none() {
        return Err("Missing NONCE attribute".to_string());
    }
    // 튜플 패턴 매칭을 사용하여 모든 값이 Some일 때만 변수에 담는다.
    if let (Some(username), Some(realm), Some(nonce), Some(message_integrity)) =
        (username, realm, nonce, message_integrity)
    {
        let parsed_values = (username, realm, nonce, message_integrity);
        Ok((parsed_values, integrity_pos))
    } else {
        // 하나 이상의 값이 None이므로, 에러(Err)를 반환한다.
        Err(
            "An essential attribute (USERNAME, REALM, NONCE, or MESSAGE-INTEGRITY) is missing."
                .to_string(),
        )
    }
}

pub fn parse_xor_address(attr_value: &Bytes) -> Option<SocketAddr> {
    let mut reader = attr_value.clone();
    if reader.len() < 8 {
        return None;
    }
    let _reserved = reader.get_u8();
    let family = reader.get_u8();
    let port_xor = reader.get_u16();
    let port: u16 = port_xor ^ ((MAGIC_COOKIE >> 16) as u16);
    match family {
        0x01 => {
            // IPv4
            if reader.len() < 4 {
                return None;
            }
            let ip_bytes = [
                reader.get_u8() ^ ((MAGIC_COOKIE >> 24) as u8),
                reader.get_u8() ^ ((MAGIC_COOKIE >> 16) as u8),
                reader.get_u8() ^ ((MAGIC_COOKIE >> 8) as u8),
                reader.get_u8() ^ (MAGIC_COOKIE as u8),
            ];
            let ip = Ipv4Addr::from(ip_bytes);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x02 => {
            // IPv6
            // IPv6는 아직 지원하지 않음
            None
        }
        _ => None,
    }
}
