use bytes::{BufMut, BytesMut, Bytes};
use crate::utils::consts::{MAGIC_COOKIE};
//--- Header 생성 함수 ---
pub fn build_header(
    msg_type:u16,
    transaction_id: &Bytes,
)->BytesMut{
    let mut header = BytesMut::with_capacity(20);
    header.put_u16(msg_type);
    header.put_u16(0); //length will be updated later
    header.put_u32(MAGIC_COOKIE);
    header.extend_from_slice(transaction_id);
    header
}

