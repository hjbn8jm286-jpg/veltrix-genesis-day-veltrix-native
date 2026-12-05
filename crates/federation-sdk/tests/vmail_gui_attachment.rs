// Use the same trailer implementation that ships in the EL0 GUI.
#[path = "../../../userspace/apps/src/vmail_attachment.rs"]
mod attachment;

use std::io::Read;
use veltrix_abi::{
    VMAIL_FLAG_HAS_ATTACHMENT, VMAIL_FLAG_SEALED, VMAIL_MAX_BODY_LEN,
    VMAIL_MAX_ENVELOPE_LEN, VMAIL_MAX_SUBJECT_LEN,
};
use veltrix_federation_sdk::{hpke::NativeHpkeEndpoint, SdkError};

fn os_entropy(out: &mut [u8]) -> Result<(), SdkError> {
    std::fs::File::open("/dev/urandom").unwrap().read_exact(out).unwrap();
    Ok(())
}

#[test]
fn whole_binary_file_survives_native_treaty_hpke_and_gui_open() {
    let filename = "课堂:笔记.bin";
    let mut message = "课件\n".repeat(22);
    let size = attachment::capacity(VMAIL_MAX_BODY_LEN, message.len(), filename.len());
    let original: Vec<u8> = (0..size).map(|i| (i % 255) as u8).collect();
    assert!(size > 192);
    attachment::append(&mut message, filename, &original, VMAIL_MAX_BODY_LEN).unwrap();
    assert!(message.len() > 1024);
    let (secret, public) = NativeHpkeEndpoint::generate_keypair(os_entropy).unwrap();
    let mut envelope = [0; VMAIL_MAX_ENVELOPE_LEN];
    let used = NativeHpkeEndpoint::seal_vmail_envelope(
        os_entropy, &public, b"alice", b"bob", b"class notes", message.as_bytes(),
        VMAIL_FLAG_SEALED | VMAIL_FLAG_HAS_ATTACHMENT, &mut envelope,
    ).unwrap();
    let mut subject = [0; VMAIL_MAX_SUBJECT_LEN];
    let mut body = [0; VMAIL_MAX_BODY_LEN];
    let (_, _, len) = NativeHpkeEndpoint::open_vmail_envelope(
        &secret, &envelope[..used], &mut subject, &mut body,
    ).unwrap();
    assert_eq!(attachment::decode(std::str::from_utf8(&body[..len]).unwrap()).unwrap(), original);
    envelope[used-1] ^= 1;
    assert!(NativeHpkeEndpoint::open_vmail_envelope(
        &secret, &envelope[..used], &mut subject, &mut body,
    ).is_err());
}
