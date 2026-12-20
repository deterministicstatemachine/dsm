//! The SoFi token-policy segment program (`guests/sofi_tpol.py`, research build, mark 27): F_tp, a token's policy as
//! SoFi validation reads it (`sofi::validation::vault_tokens_permitted`, `validation.rs` 787-822).
//!
//! For each token of a vault's terms that is not pre-rooted, Core takes the `TokenPolicyV3` bytes its evidence holds
//! under the token's commit (none: `Missing::TokenPolicy`), re-hashes them under `TAG_DSM_POLICY` (another commit:
//! `Missing::NonVerifyingObject`, Incomplete), parses them with `parse_token_policy` (fails:
//! `Invalid::TokenPolicyDoesNotParse`) and asks `check_market_leg_permitted`, which reads `transferable` alone (not
//! set: `Invalid::TokenNotTransferable`). The program runs the successor read's own policy arms over the bytes alone
//! and states the commit they hash to and the transferable flag; [`permitted`] is the reader's rule over the fact.
//!
//! ## TokenPolicyDoesNotParse needs no proof
//!
//! A vault whose token's policy does not parse is never in an accepted lineage, and validation reads vault states
//! only from a vault's accepted genesis or the generation the device established after it (`sofi/resolve.rs`
//! `gather`, its doc and `vault_pre`). Every creation refuses such a token before anything is debited:
//! - a market vault creation binds the funded commits to the market policy's pair and runs
//!   `funded_tokens_permitted` over them (`economic/write_set.rs` 665-675, 762-797: re-hash, `parse_token_policy`,
//!   `check_market_leg_permitted`); an escrow vault creation does the same for its terms' token (881);
//! - every verifier of a genesis runs the same three checks on each token (`sofi/lineage.rs` `creation_accepted`
//!   1096-1103 for both market tokens, 1121 for an escrow's, `token_is_a_market_leg` 1138-1159);
//! - a vault's policy slots never change after genesis (`sofi/validation.rs` 1235-1240 copies them into every
//!   post-state), and the commit is the hash of the bytes, so the bytes validation reads are the bytes creation parsed.
//!
//! So in production only "parses and transferable" occurs for a vault Core validates; both Invalid verdicts are
//! reached only by building evidence by hand (as the vector's `x_*` rows do). The program proves every policy that
//! parses, transferable or not (the flag is stated, the reader decides), and has no proof of bytes that do not parse.

use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{arm as sarm, byte_cells, stream_cells, Image, Step, M_OFF, PARSE_WEIGHT, KEY_WEIGHT};
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_tpol.py");

const CONSTANTS: &str =
    "# ======================================================================== sofi token policy: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi token policy: functions";

/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-token-policy-stream/state/v1";
/// The tag of the constant the first segment starts from.
pub const TAG_START: &[u8] = b"DSM/economic-proof/sofi-token-policy-stream/start/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-token-policy/v1";
/// The longest policy the program reads (1 MiB, a stored object's cap).
pub const MAX_POLICY: usize = 1 << 20;
/// The kind the state names (`TP_KIND`): a transfer's, never a burn's, so the arms move as a carried policy's.
const KIND: u8 = 39;
/// `AT_P_HEAD`, `AT_SIG_LEN` of the successor read.
const AT_P_HEAD: u8 = 16;
const AT_SIG_LEN: u8 = 8;
/// The successor read's state cells (`SS_STW`) and the indices this program sets apart.
const STATE_CELLS: usize = 53;
const SQ_TIPF: usize = 6;
const SQ_ODF: usize = 7;

/// What the program states of a policy that parses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// `domain_hash_bytes(TAG_DSM_POLICY, bytes)`.
    pub commit: D32,
    pub transferable: bool,
}

/// Why the program has no proof of these bytes.
pub type Refused = &'static str;

/// The commit of `policy` (`TAG_DSM_POLICY`, `crate::econ::TAG_POLICY`).
pub fn commit_of(policy: &[u8]) -> D32 {
    let mut s = Hash::tagged(crate::econ::TAG_POLICY);
    s.absorb(policy);
    s.finalize()
}

/// What the program states of `policy` if it parses: its commit and its flags' transferable bit (`flags` at the
/// blob's fourth byte, after the wrapper's key and minimal length). Whether it parses is the program's: bytes that
/// do not have no run (the vault_step test runs every vector row). Refused: no policy, or one past 1 MiB.
pub fn resolve(policy: &[u8]) -> Result<Resolved, Refused> {
    if policy.is_empty() {
        return Err("no policy bytes");
    }
    if policy.len() > MAX_POLICY {
        return Err("a policy past 1 MiB");
    }
    let mut at = 1;
    while at < policy.len() && at < 4 && policy[at] >= 0x80 {
        at += 1;
    }
    let flags = policy.get(at + 1 + 3).copied().unwrap_or(0);
    Ok(Resolved { commit: commit_of(policy), transferable: flags & 2 != 0 })
}

impl Resolved {
    /// F_tp's 5 cells: the key, the commit, g^transferable.
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(&self.commit));
        c.push(gp(u64::from(self.transferable)));
        c
    }

    /// F_tp: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

/// Core's verdict on a token as the fact's reader decides it (`vault_tokens_permitted`): the fact must name the
/// token's commit, else no verdict (Core: `NonVerifyingObject`, Incomplete); then permitted, or
/// `TokenNotTransferable`. A token with no fact (no bytes held, or bytes that do not parse: no proof) has no verdict
/// from the reader; Core's `TokenPolicyDoesNotParse` needs a vault no accepted lineage holds (module doc).
pub fn permitted(token: &D32, fact: Option<&Resolved>) -> Result<Result<(), &'static str>, Refused> {
    let f = fact.ok_or("no fact of the token's policy")?;
    if f.commit != *token {
        return Err("a fact naming another commit (Core: NonVerifyingObject)");
    }
    Ok(if f.transferable { Ok(()) } else { Err("TokenNotTransferable") })
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("TP_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("TP_START", &h(TAG_START, &[])));
    out.extend(pair("TP_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the release read's source
/// (which holds the successor read's) with this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::release_seg_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi token-policy program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

// ── the read ────────────────────────────────────────────────────────────────────────────────────────────────────

/// Before the policy's first byte: the successor read's state at a carried policy's head, the policy's digest begun,
/// nothing else taking its bytes (the program's `tp_start`).
pub fn start(commit: &D32, len: u64) -> Image {
    let mut s = Image::start();
    s.at = AT_P_HEAD;
    s.op_end = len;
    s.kind = KIND;
    s.policy_commit = *commit;
    s.parse = crate::successor_stream::Parse { end: len, ..Default::default() };
    s.policy = Hash::tagged(crate::econ::TAG_POLICY);
    s
}

/// The state's cells as this program holds them: the successor read's, with only the policy's stream taking bytes.
pub fn state_cells(s: &Image) -> Vec<F128> {
    let mut c = s.cells();
    assert_eq!(c.len(), STATE_CELLS);
    c[SQ_TIPF] = gp(0);
    c[SQ_ODF] = gp(0);
    c
}

/// The state's digest, as `tp_digest` hashes it.
pub fn digest(s: &Image) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in state_cells(s).iter().chain(stream_cells(&s.policy).iter()) {
        hasher.update(&cell_bytes(x));
    }
    *hasher.finalize().as_bytes()
}

/// Whether the read has ended (the program's `tp_polfin` reached).
fn ended(s: &Image, len: u64) -> bool {
    s.at == AT_SIG_LEN && s.p == len
}

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The policy's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
    pub commit: D32,
    pub len: u64,
    /// For the refusal tests only: the first segment's hints naming this commit or this end in place of the policy's.
    pub forged_commit: Option<D32>,
    pub forged_end: Option<u64>,
}

/// What a step weighs: the bytes the policy's digest takes, and of a text's or a key's piece its bytes' parse.
fn weight(before: &Image, after: &Image, step: &Step) -> u64 {
    let parsed = match step.arm {
        sarm::TEXT => PARSE_WEIGHT * step.take,
        sarm::KEY => KEY_WEIGHT * step.take,
        _ => 0,
    };
    (after.p - before.p) + parsed
}

/// The most weight one segment takes.
pub const SEGMENT_WEIGHT: u64 = 400_000;

impl Plan {
    /// The read of `policy` (that must hash to `commit`), each segment to `budget`, a step never split unless it is
    /// a piece of a run (a key's piece that does not end it whole 16-byte chunks).
    pub fn new(policy: &[u8], commit: &D32, budget: u64) -> Plan {
        let len = policy.len() as u64;
        let mut s = start(commit, len);
        let mut segments = Vec::new();
        'segments: loop {
            let from = s.clone();
            let mut steps = Vec::new();
            let mut room = budget;
            loop {
                if ended(&s, len) {
                    segments.push(Segment { from, steps, to: s.clone() });
                    break 'segments;
                }
                let mut probe = s.clone();
                let Some(st) = probe.step(policy, None) else {
                    segments.push(Segment { from, steps, to: s.clone() });
                    break 'segments;
                };
                let w = weight(&s, &probe, &st);
                if w <= room {
                    room -= w;
                    s = probe;
                    steps.push(st);
                    continue;
                }
                if !sarm::is_piece(st.arm) || st.take == 0 {
                    if steps.is_empty() {
                        s = probe;
                        steps.push(st);
                    }
                    break;
                }
                let each = (w / st.take).max(1);
                let mut take = room / each;
                if st.arm == sarm::KEY {
                    take = take / 16 * 16;
                }
                if take == 0 {
                    if steps.is_empty() {
                        take = if st.arm == sarm::KEY { 16.min(st.take) } else { 1 };
                    } else {
                        break;
                    }
                }
                let st = s.step(policy, Some(s.p + take)).expect("a piece");
                steps.push(st);
                break;
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments, commit: *commit, len, forged_commit: None, forged_end: None }
    }

    pub fn planned(policy: &[u8], commit: &D32) -> Plan {
        Plan::new(policy, commit, SEGMENT_WEIGHT)
    }

    /// The digests segment `k` starts from and ends at.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { h(TAG_START, &[]) } else { digest(&seg.from) };
        let to = if k + 1 == self.segments.len() { *fact } else { digest(&seg.to) };
        (from, to)
    }

    /// The hints of segment `k`, as `tp_segment` pops them.
    pub fn hints(&self, policy: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = vec![0u8; M_OFF as usize];
        m.extend_from_slice(policy);
        let c0 = (M_OFF + seg.from.p) / 16 - 1;
        let c1 = (M_OFF + seg.to.p + 96) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("tp_first", one(bit(first)));
        w.push("tp_last", one(bit(last)));
        w.push("tp_c0", one(gp(c0)));
        w.push("tp_nch", one(gp(nch)));
        w.push("tp_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("tp_src", sixteen.to_vec());
        }
        if first {
            w.push("tp_commit", cells(&self.forged_commit.unwrap_or(self.commit)).to_vec());
            w.push("tp_pend", one(gp(M_OFF + self.forged_end.unwrap_or(self.len))));
        } else {
            w.push("tp_s0", state_cells(&seg.from));
            w.push("tp_sw", stream_cells(&seg.from.policy));
        }
        for step in &seg.steps {
            w.push("tp_op", one(gp(step.arm)));
            if sarm::is_piece(step.arm) {
                w.push("ss_take", one(gp(step.take)));
            }
        }
    }
}

/// A segment's statement cells: 27, 0, the digest it starts from, the digest it ends at or, the last, the fact,
/// first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(27, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
