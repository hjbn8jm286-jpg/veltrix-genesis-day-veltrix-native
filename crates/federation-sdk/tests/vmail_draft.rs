use std::io::Read;
use veltrix_abi::vmail_crypto::{is_draft, mailbox_can_read, open_local_envelope, seal_local_envelope_with_flags};
use veltrix_abi::{
    VMAIL_FLAG_DRAFT_RECIPIENT, VMAIL_FLAG_FOLDER_SHIFT, VMAIL_FLAG_SEALED, VMAIL_FOLDER_DRAFTS,
    VMAIL_MAX_BODY_LEN, VMAIL_MAX_ENVELOPE_LEN, VMAIL_MAX_SUBJECT_LEN,
};
use veltrix_federation_sdk::{hpke::NativeHpkeEndpoint, SdkError};

const LEGACY: u32 = VMAIL_FLAG_SEALED | VMAIL_FOLDER_DRAFTS << VMAIL_FLAG_FOLDER_SHIFT;
const DRAFT: u32 = LEGACY | VMAIL_FLAG_DRAFT_RECIPIENT;
const SECRET_BODY: &[u8] = b"reader\nunpublished text";

fn entropy(bytes: &mut [u8]) -> Result<(), SdkError> {
    std::fs::File::open("/dev/urandom").unwrap().read_exact(bytes).unwrap();
    Ok(())
}

#[test]
fn owner_only_including_legacy_envelopes_addressed_to_someone_else() {
    assert!(is_draft(LEGACY));
    for flags in [LEGACY, DRAFT] {
        assert!(mailbox_can_read(flags, b"writer", b"reader", b"writer"));
        assert!(!mailbox_can_read(flags, b"writer", b"reader", b"reader"));
        assert!(!mailbox_can_read(flags, b"writer", b"reader", b"other"));
    }
    assert!(mailbox_can_read(VMAIL_FLAG_SEALED, b"writer", b"reader", b"reader"));
    assert!(!mailbox_can_read(VMAIL_FLAG_SEALED, b"writer", b"reader", b"writer"));
}

#[test]
fn hpke_draft_keeps_addressee_and_text_encrypted_for_writer() {
    let (writer_key, public) = NativeHpkeEndpoint::generate_keypair(entropy).unwrap();
    let (reader_key, _) = NativeHpkeEndpoint::generate_keypair(entropy).unwrap();
    let mut envelope = [0; VMAIL_MAX_ENVELOPE_LEN];
    let len = NativeHpkeEndpoint::seal_vmail_envelope(entropy, &public, b"writer", b"writer",
        b"subject", SECRET_BODY, DRAFT, &mut envelope).unwrap();
    let envelope = &envelope[..len];
    assert!(!envelope.windows(6).any(|window| window == b"reader"));
    let mut subject = [0; VMAIL_MAX_SUBJECT_LEN];
    let mut body = [0; VMAIL_MAX_BODY_LEN];
    assert!(NativeHpkeEndpoint::open_vmail_envelope(&reader_key, envelope, &mut subject, &mut body).is_err());
    let (header, sl, bl) = NativeHpkeEndpoint::open_vmail_envelope(&writer_key, envelope, &mut subject, &mut body).unwrap();
    assert_eq!(header.flags, DRAFT);
    assert_eq!(&subject[..sl], b"subject");
    assert_eq!(&body[..bl], SECRET_BODY);
}

#[test]
fn local_seal_authenticates_draft_flags_before_persisting() {
    let key = [31; 32];
    let nonce = [17; 16];
    let mut envelope = [0; VMAIL_MAX_ENVELOPE_LEN];
    let len = seal_local_envelope_with_flags(&key, &nonce, b"writer", b"writer", b"",
        SECRET_BODY, DRAFT, &mut envelope).unwrap();
    let mut subject = [0; VMAIL_MAX_SUBJECT_LEN];
    let mut body = [0; VMAIL_MAX_BODY_LEN];
    let (header, sl, bl) = open_local_envelope(&key, &envelope[..len], &mut subject, &mut body).unwrap();
    assert_eq!(header.flags, DRAFT);
    assert_eq!(sl, 0);
    assert_eq!(&body[..bl], SECRET_BODY);
}
