// SPDX-License-Identifier: Apache-2.0

//! The payer's carry (DSM Amendment A47): the proof a receiver accepts a
//! payer's step through, in place of reading the payer's history.
//!
//! A carry is a proof of the economic engine's program (leanvm-e1) that the
//! payer's register reached its state at a position by valid steps from its
//! activation, each final at its own position, and that it owes nothing. A
//! receiver takes the payer's step at that position only through such a carry,
//! bound to the exact debit it is accepting:
//!
//! - the carry verifies, under the pinned engine and program, and is a carry
//!   owing nothing ([`verified_carry`]);
//! - it is of the payer's genesis and device, at the debit's position, of the
//!   register set the debit's claim binds;
//! - it names the debit's claim, the root before the debit and the root after
//!   it, and the source fact a payee's credit opens is the one recomputed here
//!   from the debit's own terms ([`bind_to_debit`]).
//!
//! The step itself is then validated natively, from the root before it the
//! carry proves, exactly as Amendment A14 states the step (Core's
//! `advance_validated`, the claim final at the cell routed from that root, the
//! authority evidence and the successor evidence): see
//! `peer_lineage::validate_peer_step`. Nothing reads a position before the one
//! asked about.
//!
//! A payee's credit is taken the same way, through the payee's own carry
//! (a sender verifying its payee's release): of the payee's genesis and device
//! at the credit's position, naming the credit's claim, its register set and
//! its roots before and after, and giving the credit statement recomputed here
//! from the credit's own objects and the payer's debit, the one this check
//! accepted through the payer's carry ([`bind_to_credit`]).
//!
//! A missing carry, or one that does not verify or bind, is refused with a
//! [`CarryRefusal`]. There is no other way in.
//!
//! Core links the economic engine's verifier side only: it decodes a carry,
//! checks the engine's version and the program's digest against the pins
//! here, and verifies the proof. It never proves. Beta's vault engine
//! (leanvm-b3, `research/leanvm`) stays pinned apart: a proof of either engine
//! is refused by the other.

use econ_aggregation::{AggregateProof, EconomicClaims, EconomicKind, GuestVersion};
use econ_vault_step as vs;

/// A carry record's leading bytes, what it is and its layout's version; the
/// carry follows, length-prefixed.
pub const CARRY_RECORD_MAGIC: &[u8] = b"DSM/economic-proof/carry-record/v2";
/// The economic engine's version: its own, apart from beta's vault engine.
pub const ECON_ENGINE_TAG: &[u8] = b"leanvm-e1";
/// The economic program (the narrowed carry's) under the economic engine: the
/// Fiat-Shamir digest of its bytecode.
pub const ECON_PROGRAM_IV: &str = "37f44486f60753ee30483e45137716c2cfab08cd184147a5be63eab6a9055936";

/// Why a payer's carry is refused. Each is a refusal: the step is not
/// accepted through that carry, and nothing accepts it without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarryRefusal {
    /// Nothing was published under the payer's locator for this position.
    Missing,
    /// This build's economic engine is not the pinned one: no carry is
    /// verified with it.
    EngineNotPinned(String),
    /// The bytes are not a carry record.
    NotACarryRecord(String),
    /// The proof states no economic statement, or one that is not a carry.
    NotACarry(String),
    /// The carry still owes facts.
    OwesFacts,
    /// The carry is of another payer's register.
    OtherRegister,
    /// The carry is of another device of the payer's register.
    OtherDevice,
    /// The carry is of another position than the debit's: a stale carry, or
    /// another payment's.
    OtherPosition { carry: u64, debit: u64 },
    /// The proof does not verify against what it states.
    DoesNotVerify,
    /// The carry is of another register set than the one the debit's claim
    /// binds.
    OtherRegisterSet,
    /// The carry names another claim than the debit's.
    OtherClaim,
    /// The carry's root before the debit is not the debit's.
    OtherRootBefore,
    /// The carry's root after the debit is not the debit's.
    OtherRoot,
    /// The step is not a transfer debit the carry covers (a kind whose proof
    /// is not built is refused here).
    NotACoveredDebit(String),
    /// The source fact the carry gives is not the one the debit's terms give.
    OtherSourceFact,
    /// The step is not a peer credit the carry covers: its objects do not
    /// decode as one (a debit carry offered for a credit lands here).
    NotACoveredCredit(String),
    /// The credit's source is not the payer's debit this check accepted
    /// through the payer's own carry.
    OtherSource,
    /// The credit statement the carry gives is not the one the credit's
    /// objects and the payer's debit give.
    OtherCreditStatement,
    /// The carry does not continue the state this receiver kept of the payer.
    NotTheKeptHead(String),
    /// Every candidate under the payer's locator was refused, each for its
    /// own reason.
    NoneBinds(Vec<CarryRefusal>),
}

impl core::fmt::Display for CarryRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing => write!(f, "no carry is published for the payer's position"),
            Self::EngineNotPinned(why) => write!(f, "the economic engine is not the pinned one: {why}"),
            Self::NotACarryRecord(why) => write!(f, "not a carry record: {why}"),
            Self::NotACarry(what) => write!(f, "the proof is not a carry: {what}"),
            Self::OwesFacts => write!(f, "the carry still owes facts"),
            Self::OtherRegister => write!(f, "a carry of another register"),
            Self::OtherDevice => write!(f, "a carry of another device"),
            Self::OtherPosition { carry, debit } => write!(
                f,
                "a carry of position {carry}, not the debit's {debit}: a stale carry or another \
                 payment's"
            ),
            Self::DoesNotVerify => write!(f, "the carry does not verify"),
            Self::OtherRegisterSet => write!(f, "a carry of another register set"),
            Self::OtherClaim => write!(f, "the carry names another claim than the debit's"),
            Self::OtherRootBefore => write!(f, "the carry's root before is not the debit's"),
            Self::OtherRoot => write!(f, "the carry's root is not the debit's"),
            Self::NotACoveredDebit(why) => {
                write!(f, "the step is not a transfer debit the carry covers: {why}")
            }
            Self::OtherSourceFact => {
                write!(f, "the carry's source fact is not the one the debit's terms give")
            }
            Self::NotACoveredCredit(why) => {
                write!(f, "the step is not a peer credit the carry covers: {why}")
            }
            Self::OtherSource => write!(
                f,
                "the credit's source is not the payer's debit accepted through the payer's carry"
            ),
            Self::OtherCreditStatement => write!(
                f,
                "the carry's credit statement is not the one the credit and the payer's debit give"
            ),
            Self::NotTheKeptHead(why) => {
                write!(f, "the carry does not continue the state kept of the payer: {why}")
            }
            Self::NoneBinds(each) => {
                write!(f, "no carry under the payer's locator binds:")?;
                for refusal in each {
                    write!(f, " [{refusal}]")?;
                }
                Ok(())
            }
        }
    }
}

type D32 = [u8; 32];

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The economic program's digest as this build computes it (compiling the
/// program the first time; verification compiles it anyway).
pub fn econ_program_iv() -> String {
    hex(&econ_aggregation::guest_of(GuestVersion::V2)
        .bytecode()
        .fiat_shamir_iv())
}

/// Whether this build's economic engine and program are the pinned ones,
/// checked once per process.
pub fn engine_pinned() -> Result<(), CarryRefusal> {
    static PINNED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    PINNED
        .get_or_init(|| {
            if econ_verifier::TAG != ECON_ENGINE_TAG {
                return Err(format!(
                    "the engine is {:?}, not leanvm-e1",
                    String::from_utf8_lossy(econ_verifier::TAG)
                ));
            }
            let iv = econ_program_iv();
            if iv != ECON_PROGRAM_IV {
                return Err(format!(
                    "the program's digest is {iv}, not the pinned {ECON_PROGRAM_IV}"
                ));
            }
            Ok(())
        })
        .clone()
        .map_err(CarryRefusal::EngineNotPinned)
}

/// Takes one four-byte big-endian length-prefixed field off the front of
/// `rest`.
fn take<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, tail) = rest.split_first_chunk::<4>()?;
    let Ok(len) = usize::try_from(u32::from_be_bytes(*len)) else {
        return None;
    };
    let (field, tail) = tail.split_at_checked(len)?;
    *rest = tail;
    Some(field)
}

/// A carry record's carry: its claims and its proof, decoded, not verified.
pub fn decode_carry_record(bytes: &[u8]) -> Result<(EconomicClaims, AggregateProof), CarryRefusal> {
    let refused = |why: &str| CarryRefusal::NotACarryRecord(why.to_string());
    let mut rest = bytes
        .strip_prefix(CARRY_RECORD_MAGIC)
        .ok_or_else(|| refused("its leading bytes are not a carry record's"))?;
    let node = take(&mut rest).ok_or_else(|| refused("the record is cut short"))?;
    if !rest.is_empty() {
        return Err(refused("the record has bytes past its carry"));
    }
    let mut node = node;
    let claims = take(&mut node).ok_or_else(|| refused("the carry's claims are cut short"))?;
    let proof = take(&mut node).ok_or_else(|| refused("the carry's proof is cut short"))?;
    if !node.is_empty() {
        return Err(refused("the carry has bytes past its proof"));
    }
    let claims = EconomicClaims::from_bytes(claims)
        .ok_or_else(|| refused("the carry's claims do not decode"))?;
    let proof = AggregateProof::from_bytes_of(GuestVersion::V2, proof)
        .ok_or_else(|| refused("the carry's proof does not decode"))?;
    Ok((claims, proof))
}

/// What a verified carry states of the payer's register at its position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedState {
    /// The register set the carry's claims bind.
    pub register_set: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// The root at the position before, proven by the carry's recursion.
    pub root_prev: D32,
    /// The root the step at `position` installed.
    pub root: D32,
    /// The entry digest (`storage_cell::entry_digest`) of the claim accepted
    /// at the position before.
    pub claim_prev: D32,
    /// The entry digest of the claim accepted at `position`.
    pub claim: D32,
    /// The step's terms, which a payee's credit opens as its source fact.
    pub terms: D32,
}

fn all_zero(d: &D32) -> bool {
    d.iter().all(|b| *b == 0)
}

/// A carry record verified as a carry owing nothing of `(genesis, device)` at
/// `position`, under the pinned engine and program: what it states.
pub fn verified_carry(
    record: &[u8],
    genesis: &D32,
    device: &D32,
    position: u64,
) -> Result<CarriedState, CarryRefusal> {
    engine_pinned()?;
    let (claims, proof) = decode_carry_record(record)?;
    let s = claims
        .economic
        .ok_or_else(|| CarryRefusal::NotACarry("it states no economic statement".into()))?;
    if s.kind != EconomicKind::Carry {
        return Err(CarryRefusal::NotACarry(format!("it states a {:?}", s.kind)));
    }
    if !all_zero(&s.owed) {
        return Err(CarryRefusal::OwesFacts);
    }
    if s.genesis != *genesis {
        return Err(CarryRefusal::OtherRegister);
    }
    if s.device != *device {
        return Err(CarryRefusal::OtherDevice);
    }
    if s.position != position {
        return Err(CarryRefusal::OtherPosition {
            carry: s.position,
            debit: position,
        });
    }
    // The cheap checks first: verification evaluates the program at a point
    // the sender chose.
    if !proof.verify_economic(&claims) {
        return Err(CarryRefusal::DoesNotVerify);
    }
    Ok(CarriedState {
        register_set: s.network,
        genesis: s.genesis,
        device: s.device,
        position: s.position,
        root_prev: s.root_prev,
        root: s.root,
        claim_prev: s.claim_prev,
        claim: s.claim,
        terms: s.anchors,
    })
}

/// The exact debit Core is accepting: its claim envelope and the four objects
/// its manifest names, as the receiver fetched them by address, and the
/// network the receiver verifies.
pub struct DebitObjects<'a> {
    pub network: &'a [u8],
    pub claim: &'a [u8],
    pub manifest: &'a [u8],
    pub witness: &'a [u8],
    pub successor: &'a [u8],
    pub authority: &'a [u8],
}

/// A verified carry bound to the debit Core is accepting: the claim it names
/// is the debit's, of the debit's register set, from the debit's root before
/// to its root after, and the source fact it gives is the one the debit's own
/// terms give. A step that is not a transfer debit the carry covers is
/// refused.
pub fn bind_to_debit(c: &CarriedState, d: &DebitObjects<'_>) -> Result<(), CarryRefusal> {
    if crate::storage_cell::entry_digest(d.claim) != c.claim {
        return Err(CarryRefusal::OtherClaim);
    }
    let (claim, _) = vs::econ::claim(d.claim)
        .map_err(|e| CarryRefusal::NotACoveredDebit(format!("the claim: {e:?}")))?;
    if claim.genesis != c.genesis || claim.device != c.device || claim.position != c.position {
        return Err(CarryRefusal::OtherClaim);
    }
    if claim.storage_set_id != c.register_set {
        return Err(CarryRefusal::OtherRegisterSet);
    }
    let witness = crate::economic::decode::decode_transition_witness(d.witness)
        .map_err(|e| CarryRefusal::NotACoveredDebit(format!("the witness: {e}")))?;
    if witness.pre_economic_root != c.root_prev {
        return Err(CarryRefusal::OtherRootBefore);
    }
    if witness.post_economic_root != c.root || claim.root != c.root {
        return Err(CarryRefusal::OtherRoot);
    }
    let position_prev = c
        .position
        .checked_sub(1)
        .ok_or_else(|| CarryRefusal::NotACoveredDebit("a debit at position 0".into()))?;
    let inputs = vs::econ::StepInputs {
        network: d.network,
        storage_set_id: claim.storage_set_id,
        genesis: c.genesis,
        device: c.device,
        position_prev,
        root_prev: c.root_prev,
        claim: d.claim,
        manifest: d.manifest,
        witness: d.witness,
        successor: d.successor,
        authority: d.authority,
    };
    // The signatures are verified where their bytes are, in the native step
    // the caller validates; the terms need only the decoding.
    let step = vs::econ::debit_step_unsigned(&inputs)
        .map_err(|e| CarryRefusal::NotACoveredDebit(format!("{e:?}")))?;
    let terms = vs::econ_program::credit_terms(&step, position_prev, &c.root_prev);
    let given = vs::credit_facts::source(&c.register_set, &c.genesis, &c.device, c.position, &c.terms);
    let owed = vs::credit_facts::source(&claim.storage_set_id, &c.genesis, &c.device, c.position, &terms);
    if given != owed {
        return Err(CarryRefusal::OtherSourceFact);
    }
    Ok(())
}

/// The exact credit Core is accepting: its claim envelope and the four objects
/// its manifest names, read by address, and the network the receiver
/// verifies. The same fields as a debit's.
pub type CreditObjects<'a> = DebitObjects<'a>;

/// A verified carry bound to the credit Core is accepting: the claim it names
/// is the credit's, of the payee's genesis, device and position and the
/// credit's register set, from the credit witness's root before to its root
/// after, the post-credit root the claim installs; and the credit statement
/// it gives is the one recomputed from the credit's own objects and `payer`,
/// the payer's debit this check accepted through the payer's carry, from
/// `payer_root_prev`, the root before that debit the payer's carry proved.
/// The credit must name that very debit as its source. A step that is not a
/// peer credit is refused.
pub fn bind_to_credit(
    c: &CarriedState,
    d: &CreditObjects<'_>,
    payer: &DebitObjects<'_>,
    payer_root_prev: &D32,
) -> Result<(), CarryRefusal> {
    let not_credit = |what: &str, e: vs::econ::Refused| {
        CarryRefusal::NotACoveredCredit(format!("{what}: {e:?}"))
    };
    if crate::storage_cell::entry_digest(d.claim) != c.claim {
        return Err(CarryRefusal::OtherClaim);
    }
    let (claim, _) = vs::econ::claim(d.claim).map_err(|e| not_credit("the claim", e))?;
    if claim.genesis != c.genesis || claim.device != c.device || claim.position != c.position {
        return Err(CarryRefusal::OtherClaim);
    }
    if claim.storage_set_id != c.register_set {
        return Err(CarryRefusal::OtherRegisterSet);
    }
    let witness = vs::econ::credit_witness(d.witness).map_err(|e| not_credit("the witness", e))?;
    if witness.root_prev != c.root_prev {
        return Err(CarryRefusal::OtherRootBefore);
    }
    if witness.root != c.root || claim.root != c.root {
        return Err(CarryRefusal::OtherRoot);
    }
    let (manifest, acceptance_addr) =
        vs::econ::faucet_manifest(d.manifest).map_err(|e| not_credit("the manifest", e))?;
    let (embedded_parent, c_dsm_plus) =
        vs::econ::successor_pair(d.successor).map_err(|e| not_credit("the successor", e))?;
    let (authority, _) =
        vs::econ::authority(d.authority, &c.genesis, &c.device, &manifest.authority_position)
            .map_err(|e| not_credit("the authority evidence", e))?;
    // The payer's debit, as this check bound the payer's carry to it.
    let (payer_claim, _) =
        vs::econ::claim(payer.claim).map_err(|e| not_credit("the payer's claim", e))?;
    let src = &witness.source;
    if (src.peer_genesis, src.peer_devid, src.peer_position)
        != (payer_claim.genesis, payer_claim.device, payer_claim.position)
    {
        return Err(CarryRefusal::OtherSource);
    }
    let payer_position_prev = payer_claim
        .position
        .checked_sub(1)
        .ok_or(CarryRefusal::OtherSource)?;
    let payer_step = vs::econ::debit_step_unsigned(&vs::econ::StepInputs {
        network: payer.network,
        storage_set_id: payer_claim.storage_set_id,
        genesis: payer_claim.genesis,
        device: payer_claim.device,
        position_prev: payer_position_prev,
        root_prev: *payer_root_prev,
        claim: payer.claim,
        manifest: payer.manifest,
        witness: payer.witness,
        successor: payer.successor,
        authority: payer.authority,
    })
    .map_err(|e| not_credit("the payer's debit", e))?;
    let position_prev = c
        .position
        .checked_sub(1)
        .ok_or_else(|| CarryRefusal::NotACoveredCredit("a credit at position 0".into()))?;
    let inputs = vs::econ_program::CreditInputs {
        genesis: c.genesis,
        device: c.device,
        storage_set_id: claim.storage_set_id,
        position_prev,
        root_prev: c.root_prev,
        c_dsm_plus,
        embedded_parent,
        manifest,
        acceptance_addr,
        witness,
        amount: payer_step.successor.amount,
        payer: &payer_step,
        payer_position_prev,
        payer_root_prev: *payer_root_prev,
        authority,
    };
    if vs::econ_program::credit_statement(&inputs) != c.terms {
        return Err(CarryRefusal::OtherCreditStatement);
    }
    Ok(())
}

/// A carry a receiver accepted a payer's step through: what it keeps of it,
/// so that a later proof of its own (a credit's) can name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedCarry {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// The carry record, exact bytes.
    pub record: Vec<u8>,
}
