//! The Lean data of the aggregation guest, written from leanVM's own sources. A child of the
//! `aggregation` crate's root (the overlay's appended line), so `super::*` is everything it
//! defines, private items included.

use super::*;
// The crate's modules (`build.rs` widens their items).
use super::{
    cells::*, child::*, claim_pool::*, coverage::*, deferred::*, error::*, guest::*, hints::*, node::*,
    placeholders::*, proof::*, statement::*,
};
use std::collections::BTreeMap;
use verifier::E;

pub mod advice;
pub mod bytecode;
#[cfg(test)]
mod guest_diff;
pub mod manifest;
pub mod node_vectors;
pub mod source;

/// The program the Lean tree follows: the first (`claims::GuestVersion::V1`, `unified_guest`), the one
/// `aggregation`'s test `the_first_program_is_the_one_earlier_proofs_were_made_with` pins by `FIRST_PROGRAM_IV`. Its
/// statement has no economic cells, so every statement here is made with no economic statement.
pub const VERSION: GuestVersion = GuestVersion::V1;

/// A generated file: its path relative to `lean_vm/` and its text.
pub struct File {
    pub path: String,
    pub text: String,
}

/// The compiled guest at its self-consistent size.
pub fn guest() -> &'static isa::CompiledProgram {
    guest_of(VERSION)
}

/// The digest `aggregation`'s tests pin the first program by (`FIRST_PROGRAM_IV` in its `tests.rs`, read by
/// `build.rs`), in hex.
pub const FIRST_PROGRAM_IV: &str = env!("FIRST_PROGRAM_IV");

/// The exported guest's Fiat-Shamir IV (`Bytecode::fiat_shamir_iv`), in hex: what [`FIRST_PROGRAM_IV`] pins.
pub fn guest_iv() -> String {
    guest_of(VERSION).bytecode().fiat_shamir_iv().iter().map(|b| format!("{b:02x}")).collect()
}

/// The deployed placeholders, at the guest's log size.
pub fn placeholders() -> BTreeMap<String, String> {
    placeholder_map(VERSION, guest().prog.len().trailing_zeros() as usize)
}

/// The guest's source text, as the crate's `guest.rs` compiles it: research build, the node's with the vault step's
/// spliced in (`guest_source`).
pub fn guest_source_text() -> &'static str {
    guest_source(VERSION)
}

/// Every file this crate writes.
pub fn all_files() -> Vec<File> {
    let mut files = bytecode::files(guest());
    files.extend(source::files());
    files.push(advice::file());
    files.extend(advice::data_files());
    files.push(manifest::file());
    files.push(node_vectors::file());
    files
}
