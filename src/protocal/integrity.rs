use bytes::{Bytes};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha1::Sha1;
use rand::{distributions::Alphanumeric};
pub fn verify_message_integrity(
    key: &[u8],
    message: &[u8],
    client_integrity: &Bytes,
)->bool{    
    println!("Key: {}", hex::encode(key));
    println!("Message: {}", hex::encode(message));
    println!("Client Integrity: {}", hex::encode(client_integrity));
    let mut mac = match Hmac::<Sha1>::new_from_slice(key){
        Ok(m)=> m,
        Err(_)=> return false,
    };
    mac.update(message);
    //verify_slice : HMAC 결과와 클라이언트가 보낸 무결성 값 비교 이때 검증되는 시간이 동일하여 타이밍 공격에 안전합니다.
    println!("Computed Integrity: {}", hex::encode(mac.clone().finalize().into_bytes()));
    match mac.verify_slice(&client_integrity){
        Ok(_) => true,
        Err(_) => false,
    }
}

/// HMAC 검증을 위해 메시지 헤더의 길이를 임시로 수정하고
/// MESSAGE-INTEGRITY 앞부분까지의 데이터를 반환합니다.
pub fn prepare_message_for_hmac(original_message: &[u8], integrity_pos: usize) -> Vec<u8> {
    // 1. MESSAGE-INTEGRITY 속성의 길이는 24바이트 (헤더 4 + 값 20)
    const MSG_INTEGRITY_LEN: u16 = 24;

    // 원본 메시지에서 MESSAGE-INTEGRITY 앞부분까지 복사
    let mut message_for_hmac = original_message[..integrity_pos].to_vec();

    // // 2. 원본 헤더의 속성 길이 (3, 4번째 바이트)를 읽음
    // let original_attr_len = u16::from_be_bytes([
    //     message_for_hmac[2],
    //     message_for_hmac[3],
    // ]);

    // // 3. HMAC 계산에 사용할 새로운 길이를 계산
    // let new_attr_len = original_attr_len - MSG_INTEGRITY_LEN;
    // let new_len_bytes = new_attr_len.to_be_bytes();

    // // 4. 복사된 데이터의 길이 필드를 새로운 길이로 덮어씀
    // message_for_hmac[2] = new_len_bytes[0];
    // message_for_hmac[3] = new_len_bytes[1];
    let new_attr_len = (integrity_pos as u16 + MSG_INTEGRITY_LEN) - 20; // 20은 HMAC 값의 길이
    let len_bytes = (new_attr_len as u16).to_be_bytes();
    message_for_hmac[2] = len_bytes[0];
    message_for_hmac[3] = len_bytes[1];
    // 5. 수정된 메시지 데이터 반환
    message_for_hmac
}


//-- 기타 유틸 함수들
pub fn generate_nonce() -> String {
    rand::thread_rng().sample_iter(&Alphanumeric).take(24).map(char::from).collect()
    //thread_rng() : 스레드 로컬 난수 생성기
    //sample_iter(&Alphanumeric) : 알파벳 대소문자와 숫자로 이루어진 무작위 문자 생성
    //take(24) : 24개의 문자 선택
    //map(char::from) : u8를 char로 변환
    //collect() : iterator를 String으로 수집
}
