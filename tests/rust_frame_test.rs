use ento::codec::MAX_FRAME_BYTES;
use ento::fabric::FrameReader;

#[test]
fn next_frame_survives_a_nearly_full_buffer() {
    let mut wire = Vec::new();
    let big = MAX_FRAME_BYTES - 100;
    wire.extend((big as u32).to_be_bytes());
    wire.extend(vec![1u8; big]);
    for _ in 0..3 {
        wire.extend(1000u32.to_be_bytes());
        wire.extend(vec![2u8; 1000]);
    }
    let mut r = FrameReader::default();
    let mut got = Vec::new();
    for c in wire.chunks(10000) {
        r.push(c);
        while let Some(b) = r.next_body().unwrap() {
            got.push(b.len());
        }
    }
    assert_eq!(got, vec![big, 1000, 1000, 1000]);
}
