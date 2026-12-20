// SPDX-License-Identifier: Apache-2.0

//! A token's policy as SoFi validation reads it, each row with Core's verdict: `sofi::validation`'s
//! `vault_tokens_permitted` (validation.rs 787-822) over evidence holding the row's bytes under the row's commit. That
//! function is private; its four checks are Core's public calls, made here in its order: a pre-rooted commit consults
//! nothing (`builtin_token_id_for_policy_commit`); bytes not held are `Missing::TokenPolicy`; bytes that do not
//! re-hash to the commit under `TAG_DSM_POLICY` (`domain_hash_bytes`) are `NonVerifyingObject` (both Incomplete);
//! `parse_token_policy` failing is `Invalid::TokenPolicyDoesNotParse`; `check_market_leg_permitted` failing is
//! `Invalid::TokenNotTransferable`. Built with DSM Core's public API only.
//!
//! ## The vector (`vectors/sofi_token_policy.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` (the
//! row names, comma separated) once, then for each row: `{row}_commit` (the token's commit), `{row}_policy` (the bytes
//! the evidence holds under it), `{row}_verdict` (Core's: `permitted`, `invalid: {name}`, or `refused: {name}`).
//!
//! ### Rows a vault of an accepted lineage can hold (every creation parses each token and requires it transferable)
//!
//! - `t_plain`: transferable, all at creation, one signer; `permitted`.
//! - `t_flags`: burn and transferable; `permitted`.
//! - `t_faucet`: the faucet release rule (no creator, threshold or signers); `permitted`.
//! - `t_signers`: sixteen 64-byte signer keys differing in their last byte, threshold 16; `permitted`.
//! - `t_allowlist`: all three flags and an inline allowlist of three ids; `permitted`.
//! - `t_texts`: a ticker of eight four-byte characters, an alias, a description and an icon of 65,535 bytes each of
//!   one- to four-byte characters; `permitted`.
//! - `t_big`: exactly 1,048,576 bytes (the store's cap): an inline allowlist of 32,700 ids and description padding;
//!   `permitted`.
//!
//! ### Rows built by hand (no accepted lineage holds such a vault)
//!
//! - `x_nontransferable`: burn only; `invalid: TokenNotTransferable`.
//! - `x_dup_signer`, `x_trailing`, `x_wrapper` (the blob's length a non-minimal varint), `x_ticker` (nine
//!   characters), `x_bad_utf8` (a surrogate in the description), `x_blank_alias` (an alias of white space),
//!   `x_rule` (release rule 2), `x_empty_blob`: `invalid: TokenPolicyDoesNotParse`.
//! - `r_nonverifying`: `t_plain`'s commit holding `t_flags`'s bytes; `refused: NonVerifyingObject`.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use dsm::common::domain_tags::TAG_DSM_POLICY;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::economic::token_policy::{
    parse_token_policy, ALLOWLIST_KIND_INLINE, ALLOWLIST_KIND_NONE, POLICY_FLAG_ALLOWLIST, POLICY_FLAG_BURN,
    POLICY_FLAG_TRANSFERABLE,
};
use dsm::types::proto;

type D32 = [u8; 32];

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("a field under 4 GiB").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn kept_vector(name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let found = match std::fs::read(&path) {
        Ok(kept) if kept == bytes => return Ok(()),
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    if std::env::var_os("DSM_WRITE_RESERVE_VECTORS").is_some() {
        return std::fs::write(&path, bytes).map_err(|e| format!("{path}: {e}"));
    }
    Err(format!("{path} {found}: run with DSM_WRITE_RESERVE_VECTORS=1 to keep this run's {} bytes", bytes.len()))
}

/// Core's verdict on a token whose commit is `commit` and whose policy bytes the evidence holds as `held`, in
/// `vault_tokens_permitted`'s order.
fn verdict(commit: &D32, held: Option<&[u8]>) -> String {
    if dsm::core::token::builtin_token_id_for_policy_commit(commit).is_some() {
        return "pre-rooted".into();
    }
    let Some(bytes) = held else { return "refused: TokenPolicy".into() };
    if domain_hash_bytes(TAG_DSM_POLICY, bytes) != *commit {
        return "refused: NonVerifyingObject".into();
    }
    let Ok(policy) = parse_token_policy(bytes) else { return "invalid: TokenPolicyDoesNotParse".into() };
    match dsm::economic::issuance::check_market_leg_permitted(&policy) {
        Ok(()) => "permitted".into(),
        Err(_) => "invalid: TokenNotTransferable".into(),
    }
}

/// A policy blob, field by field as `token_policy.rs` lays it out.
#[derive(Clone)]
struct Spec {
    flags: u8,
    rule: u8,
    threshold: u8,
    signers: Vec<Vec<u8>>,
    ticker: Vec<u8>,
    alias: Vec<u8>,
    description: Vec<u8>,
    icon: Vec<u8>,
    allowlist: Option<Vec<D32>>,
    trailing: Vec<u8>,
}

impl Spec {
    fn plain(flags: u8) -> Self {
        Spec {
            flags,
            rule: 0,
            threshold: 1,
            signers: vec![vec![0x5a; 64]],
            ticker: b"TOK".to_vec(),
            alias: b"Token".to_vec(),
            description: Vec::new(),
            icon: Vec::new(),
            allowlist: None,
            trailing: Vec::new(),
        }
    }

    fn blob(&self) -> Vec<u8> {
        let mut b = vec![3, 0, 0, self.flags, self.rule];
        if self.rule == 0 {
            b.extend_from_slice(&[0x11; 32]);
            b.extend_from_slice(&[0x22; 32]);
            b.push(self.threshold);
            b.push(self.signers.len() as u8);
            for key in &self.signers {
                b.extend_from_slice(&(key.len() as u16).to_be_bytes());
                b.extend_from_slice(key);
            }
        }
        b.push(self.ticker.len() as u8);
        b.extend_from_slice(&self.ticker);
        b.extend_from_slice(&(self.alias.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.alias);
        b.push(6);
        b.extend_from_slice(&1_000_000u128.to_be_bytes());
        b.extend_from_slice(&(self.description.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.description);
        b.extend_from_slice(&(self.icon.len() as u16).to_be_bytes());
        b.extend_from_slice(&self.icon);
        match &self.allowlist {
            None => {
                b.push(ALLOWLIST_KIND_NONE);
                b.extend_from_slice(&0u16.to_be_bytes());
            }
            Some(ids) => {
                b.push(ALLOWLIST_KIND_INLINE);
                b.extend_from_slice(&(ids.len() as u16).to_be_bytes());
                for id in ids {
                    b.extend_from_slice(id);
                }
            }
        }
        b.extend_from_slice(&self.trailing);
        b
    }

    fn policy(&self) -> Vec<u8> {
        prost::Message::encode_to_vec(&proto::TokenPolicyV3 { policy_bytes: self.blob() })
    }
}

/// UTF-8 text of exactly `len` bytes: `prefix`, then one- to four-byte characters in turn, closed with ASCII.
fn text(prefix: &str, len: usize) -> Vec<u8> {
    let cycle = ['\u{7f}', '\u{80}', '\u{7ff}', '\u{800}', '\u{d7ff}', '\u{e000}', '\u{ffff}', '\u{10000}', '\u{10ffff}'];
    let mut s = String::from(prefix);
    let mut i = 0;
    while s.len() + 4 <= len {
        s.push(cycle[i % cycle.len()]);
        i += 1;
    }
    while s.len() < len {
        s.push('a');
    }
    s.into_bytes()
}

fn id(i: u32) -> D32 {
    let mut d = [0x33; 32];
    d[..4].copy_from_slice(&i.to_be_bytes());
    d
}

fn rows() -> Vec<(String, D32, Vec<u8>)> {
    let t = POLICY_FLAG_TRANSFERABLE;
    let mut out: Vec<(String, D32, Vec<u8>)> = Vec::new();
    let mut add = |name: &str, policy: Vec<u8>| {
        let commit = domain_hash_bytes(TAG_DSM_POLICY, &policy);
        out.push((name.to_string(), commit, policy));
    };
    add("t_plain", Spec::plain(t).policy());
    add("t_flags", Spec::plain(t | POLICY_FLAG_BURN).policy());
    add("t_faucet", Spec { rule: 1, ..Spec::plain(t) }.policy());
    add(
        "t_signers",
        Spec {
            threshold: 16,
            signers: (0..16u8).map(|i| [vec![0x44; 63], vec![i]].concat()).collect(),
            ..Spec::plain(t)
        }
        .policy(),
    );
    add(
        "t_allowlist",
        Spec { allowlist: Some(vec![id(1), id(2), id(3)]), ..Spec::plain(t | POLICY_FLAG_BURN | POLICY_FLAG_ALLOWLIST) }
            .policy(),
    );
    let ticker: String = std::iter::repeat_n('\u{10348}', 8).collect();
    add(
        "t_texts",
        Spec {
            ticker: ticker.into_bytes(),
            alias: text("Alias ", 65_535),
            description: text("", 65_535),
            icon: text("https://", 65_535),
            ..Spec::plain(t)
        }
        .policy(),
    );
    // Exactly 1 MiB: 32,700 ids, the description padding the rest (the wrapper's length a three-byte varint).
    let base = Spec { allowlist: Some((0..32_700).map(id).collect()), ..Spec::plain(t | POLICY_FLAG_ALLOWLIST) };
    let pad = (1 << 20) - base.policy().len();
    add("t_big", Spec { description: vec![b'd'; pad], ..base }.policy());
    add("x_nontransferable", Spec::plain(POLICY_FLAG_BURN).policy());
    add("x_dup_signer", Spec { threshold: 2, signers: vec![vec![7; 64], vec![7; 64]], ..Spec::plain(t) }.policy());
    add("x_trailing", Spec { trailing: vec![0], ..Spec::plain(t) }.policy());
    let blob = Spec::plain(t).blob();
    let mut wrapper = vec![0x0a, 0x80 | (blob.len() as u8 & 0x7f), (blob.len() >> 7) as u8 | 0x80, 0x00];
    wrapper.extend_from_slice(&blob);
    add("x_wrapper", wrapper);
    add("x_ticker", Spec { ticker: b"NINECHARS".to_vec(), ..Spec::plain(t) }.policy());
    add("x_bad_utf8", Spec { description: vec![b'a', 0xed, 0xa0, 0x80], ..Spec::plain(t) }.policy());
    add("x_blank_alias", Spec { alias: "\u{3000} ".as_bytes().to_vec(), ..Spec::plain(t) }.policy());
    add("x_rule", Spec { rule: 2, ..Spec::plain(t) }.policy());
    add("x_empty_blob", prost::Message::encode_to_vec(&proto::TokenPolicyV3 { policy_bytes: vec![] }));
    let plain = out[0].1;
    let flags_bytes = out[1].2.clone();
    out.push(("r_nonverifying".to_string(), plain, flags_bytes));
    out
}

#[test]
fn sofi_token_policy_vectors() {
    let rows = rows();
    let mut v = Vec::new();
    let names: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    put(&mut v, "rows", names.join(",").as_bytes());
    let mut seen = std::collections::BTreeMap::new();
    for (name, commit, policy) in &rows {
        let core = verdict(commit, Some(policy));
        eprintln!("TPV {name:20} bytes={:8} {core}", policy.len());
        *seen.entry(core.clone()).or_insert(0) += 1;
        let want = match name.as_bytes()[0] {
            b't' => "permitted",
            b'r' => "refused: NonVerifyingObject",
            _ if name == "x_nontransferable" => "invalid: TokenNotTransferable",
            _ => "invalid: TokenPolicyDoesNotParse",
        };
        assert_eq!(core, want, "{name}");
        put(&mut v, &format!("{name}_commit"), commit);
        put(&mut v, &format!("{name}_policy"), policy);
        put(&mut v, &format!("{name}_verdict"), core.as_bytes());
    }
    assert_eq!(rows.iter().find(|r| r.0 == "t_big").map(|r| r.2.len()), Some(1 << 20));
    kept_vector("sofi_token_policy.bin", &v).expect("the kept vector");
}
