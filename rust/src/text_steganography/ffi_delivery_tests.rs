use super::*;

fn fixture(cvc1: bool) -> (NativeSession, Vec<String>) {
    let resource = Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap();
    let session = if cvc1 {
        NativeSession::new_cvc1_fixture([0x42; 32])
    } else {
        NativeSession::new_fixture(AuthenticatedSession::new(resource), [0x42; 32])
    };
    let carriers = (0..if cvc1 { 1000 } else { 7680 })
        .map(|index| format!("　这是验证交付和重放处理的第{index}段。"))
        .collect::<Vec<_>>();
    let encoded = session
        .encode_with_control(
            &[0x42; 32],
            &carriers,
            b"delivery",
            None,
            &NoopOperationControl,
        )
        .unwrap();
    (session, encoded.carriers)
}

#[test]
fn synchronous_replay_is_rejected_before_protected_handle_insertion() {
    for cvc1 in [false, true] {
        let (session, carriers) = fixture(cvc1);
        let handle = sessions()
            .lock()
            .unwrap()
            .insert(Arc::new(session))
            .unwrap();
        let wire = serialize_batch(&carriers).unwrap();
        let mut output = TextStegoDecodeOutput::default();
        decode(handle, wire.as_ptr(), wire.len(), &mut output).unwrap();
        protected_secret::destroy(output.payload_handle).unwrap();
        let sentinel = output;
        protected_secret::fail_next_insert();
        let replay = decode(handle, wire.as_ptr(), wire.len(), &mut output);
        // Consume the thread-local fault before asserting, including on regression.
        let mut probe = 0;
        let mut protection = 0;
        let allocation = protected_secret::create_credential_utf8(
            b"probe".as_ptr(),
            5,
            5,
            &mut probe,
            &mut protection,
        );
        if probe != 0 {
            protected_secret::destroy(probe).unwrap();
        }
        cvt_stego_text_session_destroy(handle);
        assert_eq!(Err(NativeError::AuthenticationFailed), replay);
        assert_eq!(Err(NativeError::InvalidLength), allocation);
        assert_eq!(sentinel, output);
    }
}

#[test]
fn losing_delivery_commit_destroys_its_unpublished_protected_handle() {
    for cvc1 in [false, true] {
        let (session, carriers) = fixture(cvc1);
        let pending = || {
            session
                .decode_pending_with_control(&[0x42; 32], &carriers, &NoopOperationControl)
                .unwrap()
        };
        let winner = pending();
        let loser = pending();
        session.preflight_decode_delivery(&loser).unwrap();
        let mut handle = 0;
        let mut protection = 0;
        protected_secret::create_credential_utf8(
            b"delivery".as_ptr(),
            8,
            8,
            &mut handle,
            &mut protection,
        )
        .unwrap();
        session.commit_decode(winner).unwrap();
        let result = commit_decode_output(
            &session,
            loser,
            TextStegoDecodeOutput {
                payload_handle: handle,
                ..TextStegoDecodeOutput::default()
            },
        );
        assert_eq!(Err(NativeError::AuthenticationFailed), result);
        assert_eq!(
            Err(NativeError::InvalidHandle),
            protected_secret::credential_utf8_len(handle)
        );
    }
}
