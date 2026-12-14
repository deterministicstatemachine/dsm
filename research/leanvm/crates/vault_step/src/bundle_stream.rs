//! BLAKE3 with its state explicit (research build): the reference stream the stream functions of
//! `guests/bundle_seg.py` are held to, cell for cell, and the compression the successor evidence's reference
//! (`successor_stream`) reads with. A stream can be cut between any two bytes and continued in the next proof.
//!
//! Until 2026-12-13 this module also held the acceptance bundle's decode as a stream; no proof of the narrowed carry
//! takes the bundle, and the decode is gone.

use crate::reference::D32;

// ── BLAKE3, with its state explicit ─────────────────────────────────────────────────────────────────────────────

pub const IV: [u32; 8] = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19];
pub const CHUNK_START: u32 = 1;
pub const CHUNK_END: u32 = 2;
pub const PARENT: u32 = 4;
pub const ROOT: u32 = 8;
const PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[allow(clippy::many_single_char_names)]
fn g(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(x);
    s[d] = (s[d] ^ s[a]).rotate_right(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(12);
    s[a] = s[a].wrapping_add(s[b]).wrapping_add(y);
    s[d] = (s[d] ^ s[a]).rotate_right(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_right(7);
}

/// The compression function: the first eight words of its output are the next chaining value.
pub fn compress(cv: &[u32; 8], block: &[u8; 64], counter: u64, len: u32, flags: u32) -> [u32; 8] {
    let mut m = [0u32; 16];
    for (i, w) in block.chunks(4).enumerate() {
        m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
    }
    let mut s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7], IV[0], IV[1], IV[2], IV[3], counter as u32,
        (counter >> 32) as u32, len, flags,
    ];
    for r in 0..7 {
        g(&mut s, 0, 4, 8, 12, m[0], m[1]);
        g(&mut s, 1, 5, 9, 13, m[2], m[3]);
        g(&mut s, 2, 6, 10, 14, m[4], m[5]);
        g(&mut s, 3, 7, 11, 15, m[6], m[7]);
        g(&mut s, 0, 5, 10, 15, m[8], m[9]);
        g(&mut s, 1, 6, 11, 12, m[10], m[11]);
        g(&mut s, 2, 7, 8, 13, m[12], m[13]);
        g(&mut s, 3, 4, 9, 14, m[14], m[15]);
        if r < 6 {
            let old = m;
            for i in 0..16 {
                m[i] = old[PERM[i]];
            }
        }
    }
    let mut out = [0u32; 8];
    for i in 0..8 {
        out[i] = s[i] ^ s[i + 8];
    }
    out
}

pub fn cv_bytes(cv: &[u32; 8]) -> D32 {
    let mut out = [0u8; 32];
    for (i, w) in cv.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn parent(l: &[u32; 8], r: &[u32; 8], root: bool) -> [u32; 8] {
    let mut block = [0u8; 64];
    block[..32].copy_from_slice(&cv_bytes(l));
    block[32..].copy_from_slice(&cv_bytes(r));
    compress(&IV, &block, 0, 64, PARENT | if root { ROOT } else { 0 })
}

/// Subtree slots: enough for 2^10 - 1 chunks (just under 1 MiB).
pub const SLOTS: usize = 10;

/// A BLAKE3 hash in progress. A block is compressed only once a byte follows it, and a chunk is pushed only once
/// its last block is compressed; slot `l` holds the subtree of 2^l chunks that bit `l` of `chunks` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream {
    /// Bytes absorbed.
    pub n: u64,
    /// The current chunk's chaining value after its compressed blocks.
    pub cv: [u32; 8],
    /// Blocks compressed in the current chunk (0..16).
    pub blocks: u32,
    /// The block not yet compressed: its first `buffered()` bytes, then zeros.
    pub buf: [u8; 64],
    /// Chunks completed (the current chunk's index).
    pub chunks: u64,
    pub slots: [[u32; 8]; SLOTS],
}

impl Default for Stream {
    fn default() -> Self {
        Stream { n: 0, cv: IV, blocks: 0, buf: [0; 64], chunks: 0, slots: [[0; 8]; SLOTS] }
    }
}

impl Stream {
    /// `H(tag ‖ 0 ‖ …)` begun.
    pub fn tagged(tag: &[u8]) -> Self {
        let mut s = Stream::default();
        s.absorb(tag);
        s.absorb(&[0]);
        s
    }

    pub fn buffered(&self) -> usize {
        (self.n - 64 * (16 * self.chunks + u64::from(self.blocks))) as usize
    }

    pub fn absorb(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.buffered() == 64 {
                let flags = if self.blocks == 0 { CHUNK_START } else { 0 } | if self.blocks == 15 { CHUNK_END } else { 0 };
                self.cv = compress(&self.cv, &self.buf, self.chunks, 64, flags);
                self.buf = [0; 64];
                self.blocks += 1;
                if self.blocks == 16 {
                    let cv = self.cv;
                    self.push(cv);
                    self.cv = IV;
                    self.blocks = 0;
                }
            }
            let at = self.buffered();
            self.buf[at] = b;
            self.n += 1;
        }
    }

    fn push(&mut self, mut cv: [u32; 8]) {
        let mut l = 0;
        while self.chunks >> l & 1 == 1 {
            cv = parent(&self.slots[l], &cv, false);
            self.slots[l] = [0; 8];
            l += 1;
        }
        self.slots[l] = cv;
        self.chunks += 1;
    }

    pub fn finalize(&self) -> D32 {
        let only = self.chunks == 0;
        let flags = CHUNK_END | if self.blocks == 0 { CHUNK_START } else { 0 } | if only { ROOT } else { 0 };
        let mut cv = compress(&self.cv, &self.buf, self.chunks, self.buffered() as u32, flags);
        let top = (0..SLOTS).rev().find(|&l| self.chunks >> l & 1 == 1);
        for l in 0..SLOTS {
            if self.chunks >> l & 1 == 1 {
                cv = parent(&self.slots[l], &cv, Some(l) == top);
            }
        }
        cv_bytes(&cv)
    }
}
