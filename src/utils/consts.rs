use bytes::Bytes;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use std::env;
use std::sync::RwLock;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};
use tokio::{net::UdpSocket, sync::mpsc};

pub struct Allocation {
    pub client_addr: SocketAddr,
    pub relay_socket: Arc<UdpSocket>,
    pub expiry: Instant,
    pub tx_relay: mpsc::Sender<(Bytes, SocketAddr)>,
}

pub struct ServerState {
    pub allocations: DashMap<SocketAddr, Arc<RwLock<Allocation>>>, // username -> Allocation
    pub main_socket: Arc<UdpSocket>,
}

// --- STUN 상수 ---
pub const BINDING_REQUEST: u16 = 0x0001;
pub const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
// --- TURN 상수 ---
pub const ALLOCATE_REQUEST: u16 = 0x0003;
pub const ALLOCATE_SUCCESS_RESPONSE: u16 = 0x0103;
pub const SEND_INDICATION: u16 = 0x0016;
pub const DATA_INDICATION: u16 = 0x0017;
pub const REFRESH_REQUEST: u16 = 0x0004;
pub const REFRESH_SUCCESS_RESPONSE: u16 = 0x0104;
// --- STUN 속성 타입 상수 ---
pub const ATTR_USERNAME: u16 = 0x0006;
pub const ATTR_MESSAGE_INTEGRITY: u16 = 0x0008;
pub const ATTR_REALM: u16 = 0x0014;
pub const ATTR_NONCE: u16 = 0x0015;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
pub const ATTR_XOR_PEER_ADDRESS: u16 = 0x0012;
pub const ATTR_DATA: u16 = 0x0013;
pub const ATTR_RELAYED_ADDRESS: u16 = 0x0016;
pub const ATTR_LIFETIME: u16 = 0x000d;
pub const ERROR_RESPONSE: u16 = 0x0113;
pub const ATTR_ERROR_CODE: u16 = 0x0009;
pub const ATTR_FINGERPRINT: u16 = 0x8028;
pub const FINGERPRINT_XOR_VALUE: u32 = 0x5354554e;

// --- 기타 상수 ---
pub const MAGIC_COOKIE: u32 = 0x2112A442;
pub const MAGIC_COOKIE_16: u16 = 0x2112; // MAGIC_COOKIE의 상위 16비트
pub const CODE_UNAUTHORIZED: u16 = 401; //인증 실패 코드
pub static SERVER_PUBLIC_IP: Lazy<Ipv4Addr> = Lazy::new(|| match env::var("SERVER_PUBLIC_IP") {
    Ok(val) => val
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(127, 0, 0, 1)),
    Err(_) => Ipv4Addr::new(127, 0, 0, 1),
});
pub const MAX_ALLOCATION: usize = 1000; //최대 할당 수
pub const ALLOCATION_TIMEOUT: u64 = 600; //할당 타임아웃(초)

//사용자 데이터베이스입니다. 이후 DB 연동으로 수정이 필요합니다.
pub static USER_DB: Lazy<DashMap<String, String>> = Lazy::new(|| {
    let m = DashMap::new();
    m.insert("user".to_string(), "pass".to_string());
    m
});
