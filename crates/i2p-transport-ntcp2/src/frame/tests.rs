use super::*;
use tokio::runtime::Runtime;

#[test]
fn sipmask_deterministic() {
    let sipkeys = [0xABu8; 32];
    let mut m1 = SipLenMask::from_sipkeys(&sipkeys);
    let mut m2 = SipLenMask::from_sipkeys(&sipkeys);
    // The first masks drawn from identical keys must agree, for determinism begins at the very start of the stream.
    assert_eq!(m1.next_mask(), m2.next_mask());
    // The second masks must agree as well, since the stream is deterministic step by step and not merely in its first word.
    assert_eq!(m1.next_mask(), m2.next_mask());
}

#[test]
fn sipmask_keys_differ() {
    let sipkeys_ab = [0xABu8; 32];
    let sipkeys_ba = [0xCDu8; 32];
    let mut ab = SipLenMask::from_sipkeys(&sipkeys_ab);
    let mut ba = SipLenMask::from_sipkeys(&sipkeys_ba);
    // Masks drawn from different keys should differ, for the keys are the only thing that keeps one stream from resembling another.
    assert_ne!(ab.next_mask(), ba.next_mask());
}

#[test]
fn frame_roundtrip() {
    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let data = read_frame(&mut stream).await.unwrap();
            write_frame(&mut stream, &data).await.unwrap();
        });

        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let payload = b"hello ntcp2";
            write_frame(&mut stream, payload).await.unwrap();
            let response = read_frame(&mut stream).await.unwrap();
            assert_eq!(&response, payload);
        });

        server.await.unwrap();
        client.await.unwrap();
    });
}

#[test]
fn obfs_frame_roundtrip() {
    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sipkeys_ab = [0x42u8; 32];
        let sipkeys_ba = [0x24u8; 32];

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut recv_mask = SipLenMask::from_sipkeys(&sipkeys_ab);
            let data = read_frame_obfs(&mut stream, &mut recv_mask).await.unwrap();
            let mut send_mask = SipLenMask::from_sipkeys(&sipkeys_ba);
            write_frame_obfs(&mut stream, &data, &mut send_mask)
                .await
                .unwrap();
        });

        let client = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let mut send_mask = SipLenMask::from_sipkeys(&sipkeys_ab);
            let payload = b"obfs test";
            write_frame_obfs(&mut stream, payload, &mut send_mask)
                .await
                .unwrap();
            let mut recv_mask = SipLenMask::from_sipkeys(&sipkeys_ba);
            let response = read_frame_obfs(&mut stream, &mut recv_mask).await.unwrap();
            assert_eq!(&response, payload);
        });

        server.await.unwrap();
        client.await.unwrap();
    });
}

/// For every class of frame size, the in-place writer must leave exactly the same
/// bytes on the wire as the allocating writer, even across a buffer reused from
/// frame to frame, with the length slot and the mask stream included in the
/// comparison.
#[test]
fn obfs_frame_in_place_matches_allocating_writer() {
    let rt = Runtime::new().unwrap();
    rt.block_on(async {
        let sipkeys = [0x5Au8; 32];
        let payloads: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"single byte".to_vec(),
            vec![0xABu8; 200],
            vec![0xCDu8; 4096],
            vec![0xEFu8; 60_000],
        ];
        let mut alloc_wire = Vec::new();
        let mut inplace_wire = Vec::new();
        let mut alloc_mask = SipLenMask::from_sipkeys(&sipkeys);
        let mut inplace_mask = SipLenMask::from_sipkeys(&sipkeys);
        let mut buf = Vec::with_capacity(FRAME_LEN_SLOT + 60_000);
        buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);
        for payload in &payloads {
            write_frame_obfs(&mut alloc_wire, payload, &mut alloc_mask)
                .await
                .unwrap();
            buf.extend_from_slice(payload);
            write_frame_obfs_in_place(&mut inplace_wire, buf.as_mut_slice(), &mut inplace_mask)
                .await
                .unwrap();                buf.truncate(FRAME_LEN_SLOT);
        }
        assert_eq!(alloc_wire, inplace_wire);

        // The bytes written in place must still decode back into the same frames, one after another.
        let mut read_mask = SipLenMask::from_sipkeys(&sipkeys);
        let mut rd: &[u8] = &inplace_wire;
        for payload in &payloads {
            let got = read_frame_obfs(&mut rd, &mut read_mask).await.unwrap();
            assert_eq!(&got, payload);
        }
    });
}
