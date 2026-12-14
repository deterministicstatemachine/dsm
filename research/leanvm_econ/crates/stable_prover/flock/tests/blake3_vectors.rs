//! The patched compression is BLAKE3 compression: checked against the blake3 crate (1.8.7) digests.
use flock::hash::blake2s_compress as compress;

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];
const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const ROOT: u32 = 8;

fn block(bytes: &[u8]) -> [u32; 16] {
    std::array::from_fn(|i| u32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap()))
}

#[test]
fn one_block_messages_are_blake3() {
    let seq: Vec<u8> = (0u8..64).collect();
    assert_eq!(
        compress(&IV, &block(&seq), 0, 64, CHUNK_START | CHUNK_END | ROOT),
        [
            0x4171ed4e, 0xd45c4aea, 0x6b6088b7, 0xe2463fd2, 0xac9caf12, 0x7ddcaceb, 0xc76d4c1f, 0x981b51f2
        ]
    );
    assert_eq!(
        compress(&IV, &block(&[0u8; 64]), 0, 64, CHUNK_START | CHUNK_END | ROOT),
        [
            0x7669004d, 0x96866a63, 0x30a609d9, 0xad1a08a4, 0xf8507c4d, 0x04eefd1a, 0x50f00b02, 0x556aab86
        ]
    );
}

#[test]
fn a_two_block_chunk_chains_as_blake3() {
    let seq: Vec<u8> = (0u8..128).collect();
    let cv = compress(&IV, &block(&seq[..64]), 0, 64, CHUNK_START);
    assert_eq!(
        compress(&cv, &block(&seq[64..]), 0, 64, CHUNK_END | ROOT),
        [
            0x05577ef1, 0x7865b264, 0xf4b73bc3, 0x39f54346, 0xdf054b62, 0x1fc8761a, 0x48d5ac30, 0xef454bc4
        ]
    );
}

/// A shifted placement reaches the same digest: the bytes 0..64 hashed from `W ‖ X ‖ Y` at every shift, with no
/// message of its own, against the blake3 crate's digest above.
#[test]
fn every_shift_reaches_the_one_block_digest() {
    use flock::hash::{Compression, compress as instruction};
    for s in 0..16usize {
        // S = W ‖ X ‖ Y holds the bytes 0..64 from its byte s, and other bytes around them.
        let mut src = [0xA5u8; 96];
        for (p, byte) in src[s..s + 64].iter_mut().enumerate() {
            *byte = p as u8;
        }
        let words = |bytes: &[u8]| -> Vec<u32> {
            bytes.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect()
        };
        let mut xyw = [0u32; 24];
        xyw[16..24].copy_from_slice(&words(&src[0..32]));
        xyw[0..8].copy_from_slice(&words(&src[32..64]));
        xyw[8..16].copy_from_slice(&words(&src[64..96]));
        let len = 64 | ((s ^ 7) as u32) << 8;
        let c: Compression = (IV, [0; 16], 0, len, CHUNK_START | CHUNK_END | ROOT, xyw);
        assert_eq!(
            instruction(&c),
            [
                0x4171ed4e, 0xd45c4aea, 0x6b6088b7, 0xe2463fd2, 0xac9caf12, 0x7ddcaceb, 0xc76d4c1f, 0x981b51f2
            ],
            "shift {s}"
        );
    }
}
