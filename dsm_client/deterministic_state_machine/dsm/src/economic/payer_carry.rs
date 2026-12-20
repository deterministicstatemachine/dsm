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
//! Every other step kind the economic program proves is bound the same way,
//! to its own statement recomputed here from the step's own objects: a burn
//! ([`bind_to_debit`], the burn's token and amount), a token creation
//! ([`bind_to_creation`], the token's commit and supply), and a faucet claim
//! at any position ([`bind_to_faucet`], the release's generation and address,
//! from the release Core established final). Each is of the step's genesis,
//! device and position, names its claim and register set, its roots before
//! and after, and gives the statement its own objects give.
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
/// Fiat-Shamir digest of its bytecode. Re-pinned from cec73ac1... (the
/// program vendored from feat/reserve-lineage-carry 0e41dedca: faucet claims,
/// transfers, credits, burns and token creation) to the program vendored from
/// feat/sofi-proofs 31bdcd276, which also proves the single-root SoFi steps
/// (a setup, a market vault creation, an escrow vault creation), so that every
/// single-root step kind a payer's lineage holds has a carry.
pub const ECON_PROGRAM_IV: &str = "e2991da8a2b620f20de3ec323c0fd5651f3295f9795c94fa3c80b70c4eedfddf";
/// The third program (SoFi conditional positions: the conditional carry,
/// mark 18, and the ladder that discharges it) under the economic engine:
/// the Fiat-Shamir digest of its bytecode. Re-pinned from 4f230484... to the
/// program stripped to what DSM needs (feat/sofi-proofs 8d106f546, vendored
/// at 7dff6ad47): no cell reader, refusals or duel; the ladder's branch is
/// Core's rule over the kept facts, a signed leg's verdict on the release's
/// outcome Realized and on another Void; a computed escrow leg has no carry.
/// The second program verifies a proof of this one as a step's conditional
/// parent and recomputes its bytecode claim against this program, so the two
/// pins move together.
pub const SOFI_PROGRAM_IV: &str = "ca4b912961f29b070bba9e2bcce3761d2eacc3b4bf76f4d46d7d4cbda9c7e09c";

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
    /// The step is not a transfer debit or a burn the carry covers (a kind
    /// whose proof is not built is refused here).
    NotACoveredDebit(String),
    /// The step is not a token creation the carry covers: its objects do not
    /// decode as one.
    NotACoveredCreation(String),
    /// The step is not a faucet claim the carry covers: its objects, or the
    /// release it names, do not decode as one.
    NotACoveredFaucet(String),
    /// The step is not a single-root SoFi step the carry covers (a setup, a
    /// market vault creation or an escrow vault creation): its objects do not
    /// decode as one.
    NotACoveredSofiStep(String),
    /// The step statement the carry gives (a burn's, a creation's, a faucet
    /// claim's) is not the one the step's own objects give.
    OtherStepStatement,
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
    /// The statement is not a conditional carry (the third program's mark
    /// 18) of a SoFi conditional position.
    NotAConditionalCarry(String),
    /// The conditional carry names another fulfillment than the one `C_q`
    /// names, the claim Core read at `K_root(q)`.
    OtherFulfillment,
    /// The conditional carry's computed legs' cells (each leg's vault, label,
    /// `K_start` and the start and match cells' entry ids) are not the ones
    /// Core read at those cells when it resolved the position.
    OtherComputedCells,
    /// The conditional carry's computed legs' terms elements (each leg's
    /// vault, token, `K_match` and the outcome's recipient) are not the ones
    /// Core read in the vaults' terms when it resolved the position.
    OtherComputedTerms,
    /// The conditional carry's verdict digest Dv (cells 36-37) is not the one
    /// Core's reading of the signed escrow leg gives: its `K_verdict` and the
    /// outcome the release queries.
    OtherSignedVerdict,
    /// The conditional carry states a verdict digest Dv (cells 36-37) where
    /// Core read no signed escrow leg: Dv is zero for a computed leg or none.
    VerdictWithoutSignedLeg,
    /// Native resolution stood on an exercise rebuilt from public objects
    /// (SoFi Amendment S25), which no conditional carry reads.
    RebuiltExercise,
    /// The conditional carry names another exercise than the one the first
    /// leg's attempt cell holds, which resolution stood on.
    OtherExercise,
    /// The trader's parent carry is not at the position before the
    /// conditional position.
    OtherParentPosition { parent: u64, position: u64 },
    /// The trader's parent carry's root after is not the conditional
    /// carry's root before.
    OtherParentRoot,
    /// The trader's parent carry's history root is not the one the
    /// conditional carry names.
    OtherParentHistory,
    /// The trader's parent carry's authority fact is not the one the
    /// conditional carry names.
    OtherParentAuthority,
    /// The parent P names, the parent carry's claim and the digest the
    /// conditional carry names its parent by are not one claim.
    OtherParentReference,
    /// The creations the conditional carry record carries do not hash to the
    /// W it states.
    OtherWitness,
    /// The pinned set W names is not the network's.
    OtherPinnedSet,
    /// W's creation step statement for this leg of P is not the one the
    /// owner's verified carry names (or P has no such leg).
    OtherCreation { leg: u8 },
    /// The position holds a single-root claim where a conditional carry was
    /// offered for it.
    NotAConditionalPosition,
    /// No carry this receiver accepted or kept stands for the trader's parent
    /// at `q - 1` (nothing is read for it).
    ParentNotCarried(String),
    /// Native resolution handed back no readings of the position to bind the
    /// conditional carry to.
    NoConditionalReading(String),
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
                write!(f, "the step is not a transfer debit or a burn the carry covers: {why}")
            }
            Self::NotACoveredCreation(why) => {
                write!(f, "the step is not a token creation the carry covers: {why}")
            }
            Self::NotACoveredFaucet(why) => {
                write!(f, "the step is not a faucet claim the carry covers: {why}")
            }
            Self::NotACoveredSofiStep(why) => {
                write!(f, "the step is not a single-root SoFi step the carry covers: {why}")
            }
            Self::OtherStepStatement => write!(
                f,
                "the carry's step statement is not the one the step's own objects give"
            ),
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
            Self::NotAConditionalCarry(why) => write!(f, "not a conditional carry: {why}"),
            Self::OtherFulfillment => write!(
                f,
                "the conditional carry names another fulfillment than the claim at the position's \
                 root cell"
            ),
            Self::OtherComputedCells => write!(
                f,
                "the conditional carry's computed legs' cells are not the ones Core read at them"
            ),
            Self::OtherComputedTerms => write!(
                f,
                "the conditional carry's computed legs' terms are not the ones Core read"
            ),
            Self::OtherSignedVerdict => write!(
                f,
                "the conditional carry's signed verdict digest is not the one Core's reading of the \
                 signed leg gives"
            ),
            Self::VerdictWithoutSignedLeg => write!(
                f,
                "the conditional carry states a signed verdict digest where Core read no signed leg"
            ),
            Self::RebuiltExercise => write!(
                f,
                "the position was resolved over a rebuilt exercise, which no conditional carry reads"
            ),
            Self::OtherExercise => write!(
                f,
                "the conditional carry names another exercise than the first leg's attempt cell holds"
            ),
            Self::OtherParentPosition { parent, position } => write!(
                f,
                "the parent carry is at position {parent}, not the one before position {position}"
            ),
            Self::OtherParentRoot => write!(
                f,
                "the parent carry's root is not the conditional carry's root before"
            ),
            Self::OtherParentHistory => write!(
                f,
                "the parent carry's history root is not the conditional carry's"
            ),
            Self::OtherParentAuthority => write!(
                f,
                "the parent carry's authority fact is not the conditional carry's"
            ),
            Self::OtherParentReference => write!(
                f,
                "the parent P names, the parent carry's claim and the conditional carry's parent \
                 digest are not one claim"
            ),
            Self::OtherWitness => write!(
                f,
                "the conditional carry record's creations do not hash to the W it states"
            ),
            Self::OtherPinnedSet => write!(f, "W names another pinned set than the network's"),
            Self::OtherCreation { leg } => write!(
                f,
                "W's creation for leg {leg} is not the one the owner's verified carry names"
            ),
            Self::NotAConditionalPosition => write!(
                f,
                "a conditional carry offered for a position holding a single-root claim"
            ),
            Self::ParentNotCarried(why) => write!(
                f,
                "no accepted or kept carry stands for the trader's parent: {why}"
            ),
            Self::NoConditionalReading(why) => write!(
                f,
                "native resolution handed back no readings to bind the conditional carry to: {why}"
            ),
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

/// The third program's digest as this build computes it (compiling the
/// program the first time).
pub fn sofi_program_iv() -> String {
    hex(&econ_aggregation::guest_of(GuestVersion::V3)
        .bytecode()
        .fiat_shamir_iv())
}

/// Whether this build's third program is the pinned one (and its engine and
/// second program, [`engine_pinned`]), checked once per process: no
/// conditional carry is verified otherwise.
pub fn sofi_engine_pinned() -> Result<(), CarryRefusal> {
    engine_pinned()?;
    static PINNED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    PINNED
        .get_or_init(|| {
            let iv = sofi_program_iv();
            if iv != SOFI_PROGRAM_IV {
                return Err(format!(
                    "the third program's digest is {iv}, not the pinned {SOFI_PROGRAM_IV}"
                ));
            }
            Ok(())
        })
        .clone()
        .map_err(CarryRefusal::EngineNotPinned)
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
    /// The register's history root with this position's leaf written (the
    /// statement's history, cell 20 of the conditional carry that extends
    /// it): what a conditional carry one position on names as its parent's.
    pub history: D32,
    /// The carry's authority fact (the statement's authority, cell 24 of the
    /// conditional carry that extends it).
    pub authority: D32,
}

impl CarriedState {
    /// This carry as the parent carry of a conditional carry one position on
    /// (`bind_to_conditional`; DSM Amendment A14, one hop): its position, the
    /// root after it, its history root and authority fact, and the claim it
    /// names, from that claim's exact envelope bytes (the bytes acceptance
    /// bound it to). Data only: nothing is read.
    pub fn as_parent(&self, claim: &[u8]) -> Result<ParentCarry, CarryRefusal> {
        Ok(ParentCarry {
            position: self.position,
            root: self.root,
            history: self.history,
            authority: self.authority,
            claim: ParentCarriedClaim::single_root(&self.claim, claim)?,
        })
    }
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
        history: s.history,
        authority: s.authority,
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
/// to its root after; for a transfer, the source fact it gives is the one the
/// debit's own terms give; for a burn, the statement it gives is the burn's
/// own (its token, amount and kind). A step that is not a transfer debit or a
/// burn the carry covers is refused.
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
    if step.successor.kind == vs::facts::KIND_BURN {
        // A burn is no credit's source: its carry is bound to the burn's own
        // statement, which names the token burned, the amount and the kind.
        if vs::econ_program::debit_statement(&step, position_prev, &c.root_prev) != c.terms {
            return Err(CarryRefusal::OtherStepStatement);
        }
        return Ok(());
    }
    let terms = vs::econ_program::credit_terms(&step, position_prev, &c.root_prev);
    let given = vs::credit_facts::source(&c.register_set, &c.genesis, &c.device, c.position, &c.terms);
    let owed = vs::credit_facts::source(&claim.storage_set_id, &c.genesis, &c.device, c.position, &terms);
    if given != owed {
        return Err(CarryRefusal::OtherSourceFact);
    }
    Ok(())
}

/// The claim a carry names, held to the step: the step's own envelope (by the
/// entry digest the register knows it by), of the carry's genesis, device and
/// position and register set. `not_covered` names the kind a claim that does
/// not decode is not.
fn bound_claim(
    c: &CarriedState,
    claim: &[u8],
    not_covered: impl Fn(String) -> CarryRefusal,
) -> Result<(), CarryRefusal> {
    if crate::storage_cell::entry_digest(claim) != c.claim {
        return Err(CarryRefusal::OtherClaim);
    }
    let (decoded, _) =
        vs::econ::claim(claim).map_err(|e| not_covered(format!("the claim: {e:?}")))?;
    if decoded.genesis != c.genesis || decoded.device != c.device || decoded.position != c.position {
        return Err(CarryRefusal::OtherClaim);
    }
    if decoded.storage_set_id != c.register_set {
        return Err(CarryRefusal::OtherRegisterSet);
    }
    if decoded.root != c.root {
        return Err(CarryRefusal::OtherRoot);
    }
    Ok(())
}

/// The step's inputs as the economic program's reference reads them, from the
/// root before it the carry proves.
fn step_inputs<'a>(
    c: &CarriedState,
    d: &DebitObjects<'a>,
    position_prev: u64,
) -> vs::econ::StepInputs<'a> {
    vs::econ::StepInputs {
        network: d.network,
        storage_set_id: c.register_set,
        genesis: c.genesis,
        device: c.device,
        position_prev,
        root_prev: c.root_prev,
        claim: d.claim,
        manifest: d.manifest,
        witness: d.witness,
        successor: d.successor,
        authority: d.authority,
    }
}

/// The exact token creation Core is accepting: its claim envelope and the
/// four objects its manifest names, read by address. The same fields as a
/// debit's.
pub type CreationObjects<'a> = DebitObjects<'a>;

/// A verified carry bound to the token creation Core is accepting: the claim
/// it names is the creation's, of the creator's genesis, device and position
/// and the creation's register set, from the creation witness's root before
/// to its root after; and the creation statement it gives is the one the
/// creation's own objects give (the token's commit and supply, the fee and
/// the record and credit its write set makes). The anchored policy's own
/// checks are the carry's (it owes the policy's fact and discharged it) and
/// the native step's. A step that is not a token creation is refused.
pub fn bind_to_creation(c: &CarriedState, d: &CreationObjects<'_>) -> Result<(), CarryRefusal> {
    let not_creation = CarryRefusal::NotACoveredCreation;
    bound_claim(c, d.claim, not_creation)?;
    let witness = vs::econ::create_witness(d.witness)
        .map_err(|e| CarryRefusal::NotACoveredCreation(format!("the witness: {e:?}")))?;
    if witness.root_prev != c.root_prev {
        return Err(CarryRefusal::OtherRootBefore);
    }
    if witness.root != c.root {
        return Err(CarryRefusal::OtherRoot);
    }
    let position_prev = c
        .position
        .checked_sub(1)
        .ok_or_else(|| CarryRefusal::NotACoveredCreation("a creation at position 0".into()))?;
    // The signatures and the anchored policy are verified where their bytes
    // are, in the native step the caller validates; the statement needs only
    // the decoding and the write set.
    let step = vs::econ::create_step_unsigned(&step_inputs(c, d, position_prev))
        .map_err(|e| CarryRefusal::NotACoveredCreation(format!("{e:?}")))?;
    if vs::econ_create_program::create_statement(&step, &c.root_prev) != c.terms {
        return Err(CarryRefusal::OtherStepStatement);
    }
    Ok(())
}

/// The exact single-root SoFi step Core is accepting (a setup, a market vault
/// creation or an escrow vault creation): its claim envelope and the four
/// objects its manifest names, read by address. The same fields as a debit's.
pub type SofiStepObjects<'a> = DebitObjects<'a>;

/// A verified carry bound to the single-root SoFi step Core is accepting (a
/// setup, a market vault creation or an escrow vault creation): the claim it
/// names is the step's, of the trader's genesis, device and position and the
/// step's register set, from the SoFi witness's root before to its root
/// after; and the SoFi step statement it gives (its anchors, `T`) is the one
/// the step's own objects give: the program's statement over the step's
/// manifest, operation digest, the values digest X of the operation's head,
/// `C_dsm+`, the substrate's sign digest, the successor, authority and
/// witness addresses, from the root before the carry proves. What the
/// operation installs (the vault, its genesis root and reserves, a setup's
/// relationship leaf) is in X and the write set the decoding checks. The
/// signatures are verified where their bytes are, in the native step the
/// caller validates. Answers the operation's kind. A step that is not one of
/// the three is refused.
pub fn bind_to_sofi_step(
    c: &CarriedState,
    d: &SofiStepObjects<'_>,
) -> Result<vs::econ::SofiKind, CarryRefusal> {
    let not_sofi = CarryRefusal::NotACoveredSofiStep;
    bound_claim(c, d.claim, not_sofi)?;
    let witness = vs::econ::sofi_witness(d.witness)
        .map_err(|e| CarryRefusal::NotACoveredSofiStep(format!("the witness: {e:?}")))?;
    if witness.root_prev != c.root_prev {
        return Err(CarryRefusal::OtherRootBefore);
    }
    if witness.root != c.root {
        return Err(CarryRefusal::OtherRoot);
    }
    let position_prev = c
        .position
        .checked_sub(1)
        .ok_or_else(|| CarryRefusal::NotACoveredSofiStep("a SoFi step at position 0".into()))?;
    let step = vs::econ::sofi_step_unsigned(&step_inputs(c, d, position_prev))
        .map_err(|e| CarryRefusal::NotACoveredSofiStep(format!("{e:?}")))?;
    if vs::econ_sofi_program::sofi_statement(&step, &c.root_prev) != c.terms {
        return Err(CarryRefusal::OtherStepStatement);
    }
    Ok(step.semantic.kind)
}

/// Whether a step's successor evidence carries a single-root SoFi operation (a
/// setup, a market vault creation or an escrow vault creation), by the
/// operation tag the economic program's successor read decodes. Evidence that
/// does not decode carries none: the bind of the kind it is taken for refuses
/// it by name.
pub fn carries_sofi_operation(successor: &[u8]) -> bool {
    matches!(
        vs::successor_stream::read(successor).map(|s| s.operation),
        Ok(vs::successor_stream::Operation::Sofi { .. })
    )
}

/// The exact faucet claim Core is accepting: its claim envelope and the four
/// objects its manifest names, read by address. The same fields as a debit's.
pub type FaucetObjects<'a> = DebitObjects<'a>;

/// A verified carry bound to the faucet claim Core is accepting, at any
/// position: the claim it names is the claim's, of the claimant's genesis,
/// device and position and the claim's register set, from the faucet
/// witness's root before to its root after; and the faucet statement it gives
/// is the one the claim's own objects and `release` give (the release Core
/// established final at the generation the claim's source names, exact
/// bytes): the claim's generation and release address, its manifest, its
/// successor's digests. Which reserve state the release succeeds is the
/// carry's (it owes F_res and discharged it against the reserve's lineage
/// carry). A step that is not a faucet claim is refused.
pub fn bind_to_faucet(
    c: &CarriedState,
    d: &FaucetObjects<'_>,
    release: &[u8],
) -> Result<(), CarryRefusal> {
    let not_faucet = CarryRefusal::NotACoveredFaucet;
    bound_claim(c, d.claim, not_faucet)?;
    let witness = vs::econ::faucet_witness(d.witness)
        .map_err(|e| CarryRefusal::NotACoveredFaucet(format!("the witness: {e:?}")))?;
    if witness.root_prev != c.root_prev {
        return Err(CarryRefusal::OtherRootBefore);
    }
    if witness.root != c.root {
        return Err(CarryRefusal::OtherRoot);
    }
    let position_prev = c
        .position
        .checked_sub(1)
        .ok_or_else(|| CarryRefusal::NotACoveredFaucet("a claim at position 0".into()))?;
    let step = vs::econ::faucet_step_unsigned(&step_inputs(c, d, position_prev), release)
        .map_err(|e| CarryRefusal::NotACoveredFaucet(format!("{e:?}")))?;
    if vs::econ_program::faucet_statement(&step) != c.terms {
        return Err(CarryRefusal::OtherStepStatement);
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

// ── SoFi conditional carries ────────────────────────────────────────────────

/// The mark a conditional carry's statement has: the third program's
/// `EconomicKind::SofiCarry`, the carry of a SoFi conditional position `q`
/// (`guests/sofi_carry.py`).
pub const SOFI_CARRY_MARK: u8 = 18;

/// The tag of a computed escrow leg's terms element (piece 4's tag 17), as
/// the conditional carry folds it into its first link product.
const TAG_TERMS_ELEMENT: u8 = 17;

/// The tag of a computed escrow leg's outcome element (E64), as the
/// conditional carry folds it into its second link product.
const TAG_OUTCOME_ELEMENT: u8 = 64;

/// The most bytes a computed escrow label takes in the outcome element: four
/// cells.
const OUTCOME_LABEL_MAX: usize = 64;

/// The key of W, the legs' vaults' creations digest: `H(tag || 0)`.
const TAG_SOFI_CARRY_CREATIONS: &[u8] = b"DSM/economic-proof/sofi-carry/creations/v1";

/// The key of Dv, a signed escrow leg's verdict digest: `H(tag || 0)`.
const TAG_SOFI_CARRY_SIGNED_VERDICT: &[u8] = b"DSM/economic-proof/sofi-carry/signed-verdict/v1";

/// The most legs a route has (Core's `ROUTE_MAX_LEGS`): W names one `T` a
/// leg and zeros for an absent second leg.
const CONDITIONAL_MAX_LEGS: usize = 2;

/// What a conditional carry states, in the economic slot's layout
/// (`claims::EconomicStatement`, ported field for field; the third program
/// writes its carry there, `vault_step::sofi_carry_program::Carry`). Only the
/// type is ported here: verifying the proof is the third program's
/// verifier's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConditionalCarryStatement {
    /// The statement's mark: [`SOFI_CARRY_MARK`] for a conditional carry.
    pub mark: u8,
    pub network: D32,
    pub genesis: D32,
    pub device: D32,
    /// q.
    pub position: u64,
    /// Cell 8: the parent's root, `C_q`'s void root.
    pub root_prev: D32,
    /// Cell 10: the root after, `C_q`'s realize root for a realized
    /// position and its void root for a void one.
    pub root: D32,
    /// Cell 12: P's parent digest, the digest P names its parent by.
    pub claim_prev: D32,
    /// The ladder's anchor.
    pub proof_prev: D32,
    /// Cell 16: the exercise's cell-entry id.
    pub operation: D32,
    /// Cell 18: W, the legs' vaults' creations digest.
    pub witness: D32,
    /// Cell 20: the parent's history root.
    pub anchors: D32,
    /// Cell 22: F's identity, the fulfillment `C_q` names.
    pub manifest: D32,
    /// Cell 24: the parent's authority fact.
    pub authority: D32,
    /// The legs' creations chain's link products, cells 26 and 27: the
    /// product of `(z + terms element)` over the computed legs, then the
    /// product of `(z + outcome element)` (E64), `(z, al)` F's identity's
    /// two cells.
    pub parent: D32,
    pub proof: D32,
    /// Cell 30: the cell-entry id of the claim at `K_root(G, DevID, q)`.
    pub claim: D32,
    pub owed: D32,
    /// The history root with q's leaf written.
    pub history: D32,
    /// Cells 36-37: Dv, a signed escrow leg's verdict digest
    /// ([`SignedLegReading::verdict_digest`]); zero without a signed leg.
    pub keys: D32,
}

/// One computed escrow leg as Core's native resolution read it when it
/// resolved the position (`read_release_cells` -> `read_computed_cells`):
/// the leg's vault, the release's outcome, what the vault's terms give for
/// it, and what Core read at the vault's start and match cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedLegReading<'a> {
    pub vault: D32,
    /// The label the release is released along.
    pub outcome: &'a [u8],
    /// The token the vault's terms hold.
    pub token: D32,
    /// `K_match`, the match cell the vault's terms derive.
    pub match_key: D32,
    /// The identity (genesis, device) the terms' branch labelled `outcome`
    /// pays; none when the terms have no such branch.
    pub recipient: Option<(D32, D32)>,
    /// `K_start`, the start cell's key.
    pub start_key: D32,
    /// The cell-entry id of the bytes Core read at the start cell.
    pub start_entry: D32,
    /// The cell-entry id of the occupant's bytes Core read at the match cell;
    /// none when the match cell was not read (after a Withdraw), which E64
    /// states as two zero cells.
    pub match_entry: Option<D32>,
}

impl<'a> ComputedLegReading<'a> {
    /// The leg as `read`, read under the vault's computed `terms`, reads it:
    /// the terms' token, `K_match` and the outcome's recipient, the start
    /// cell's key and the entry ids of the exact bytes the read holds at
    /// each cell. A read of another match cell than the terms', a start cell
    /// holding nothing, or a match cell read and holding nothing, is no
    /// reading a release was resolved on: refused.
    pub fn of(
        vault: D32,
        outcome: &'a [u8],
        terms: &crate::sofi::wire::ComputedEscrowTerms,
        read: &crate::sofi::computed::ComputedCellRead,
    ) -> Result<Self, CarryRefusal> {
        let match_key = crate::sofi::computed::match_cell_of(terms);
        if read.key() != match_key {
            return Err(CarryRefusal::OtherComputedCells);
        }
        let start = read.start().value().ok_or(CarryRefusal::OtherComputedCells)?;
        let match_entry = match read.matched() {
            None => None,
            Some(matched) => Some(crate::storage_cell::entry_digest(
                matched.value().ok_or(CarryRefusal::OtherComputedCells)?,
            )),
        };
        Ok(Self {
            vault,
            outcome,
            token: *terms.token(),
            match_key,
            recipient: terms
                .branch(outcome)
                .map(|b| (*b.recipient_genesis(), *b.recipient_device_id())),
            start_key: *read.start().key(),
            start_entry: crate::storage_cell::entry_digest(start),
            match_entry,
        })
    }

    /// The computed leg of the release native resolution read (none when the
    /// release's vault is no computed escrow vault): its cells as
    /// [`Self::of`] reads them.
    pub fn of_release(
        release: &'a crate::sofi::resolve::ReleaseReading,
    ) -> Option<Result<Self, CarryRefusal>> {
        match (&release.read, &release.computed_terms) {
            (crate::sofi::escrow::EscrowCellRead::Computed(read), Some(terms)) => {
                Some(Self::of(release.vault_id, &release.outcome, terms, read))
            }
            (crate::sofi::escrow::EscrowCellRead::Computed(..), None) => {
                Some(Err(CarryRefusal::OtherComputedCells))
            }
            (
                crate::sofi::escrow::EscrowCellRead::Signed(..)
                | crate::sofi::escrow::EscrowCellRead::Unbound(..),
                _,
            ) => None,
        }
    }
}

/// A signed escrow leg as Core's native resolution read it when it resolved
/// the position (`read_release_cells`): the verdict cell `K_verdict` it read
/// and the outcome the release queries there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedLegReading<'a> {
    /// `K_verdict`, the key of the verdict cell Core read.
    pub verdict_key: D32,
    /// The outcome label the release queries.
    pub outcome: &'a [u8],
}

impl<'a> SignedLegReading<'a> {
    /// The signed leg of the release native resolution read (none when the
    /// release's vault is no signed escrow vault).
    pub fn of_release(release: &'a crate::sofi::resolve::ReleaseReading) -> Option<Self> {
        match &release.read {
            crate::sofi::escrow::EscrowCellRead::Signed(read) => Some(Self {
                verdict_key: *read.key(),
                outcome: &release.outcome,
            }),
            crate::sofi::escrow::EscrowCellRead::Computed(..)
            | crate::sofi::escrow::EscrowCellRead::Unbound(..) => None,
        }
    }

    /// Dv as the conditional carry states it (cells 36-37;
    /// `sofi_ladder_program::verdict_digest`): the plain BLAKE3 of nine
    /// 16-byte cells, each its `c0` then its `c1` little-endian: the key
    /// `H(tag || 0)` (two cells), `K_verdict` (two), the outcome label
    /// zero-padded to 64 bytes (four) and `g^len` (one). A label longer than
    /// four cells is stated by no carry: refused.
    pub fn verdict_digest(&self) -> Result<D32, CarryRefusal> {
        use vs::program::{cell, cells, gp};
        if self.outcome.len() > OUTCOME_LABEL_MAX {
            return Err(CarryRefusal::OtherSignedVerdict);
        }
        let mut v = cells(&vs::reference::h(TAG_SOFI_CARRY_SIGNED_VERDICT, &[])).to_vec();
        v.extend(cells(&self.verdict_key));
        let mut label = [0u8; OUTCOME_LABEL_MAX];
        label[..self.outcome.len()].copy_from_slice(self.outcome);
        v.extend(label.chunks(16).map(cell));
        v.push(gp(self.outcome.len() as u64));
        let mut hasher = blake3::Hasher::new();
        for c in v {
            hasher.update(&c.c0.to_le_bytes());
            hasher.update(&c.c1.to_le_bytes());
        }
        Ok(*hasher.finalize().as_bytes())
    }
}

/// What Core's native resolution of the conditional position established,
/// which the conditional carry is bound to: the payer's coordinate, `C_q`
/// as Core read it at `K_root(q)` with that claim's cell-entry id, the root
/// the resolution selected, the exercise it stood on, the parent `P` names,
/// each computed escrow leg's cells as it read them, the network's pinned
/// set, and each leg's vault's creation as the owner's verified carry names
/// it.
pub struct ConditionalReading<'a> {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub held: &'a crate::sofi::wire::SofiResolutionClaim,
    pub claim_entry: D32,
    pub selected_root: D32,
    /// The cell-entry id of the exercise the first leg's attempt cell holds,
    /// when resolution stood on it (`PositionReading::exercise_entry`); none
    /// when it stood on an exercise rebuilt from public objects.
    pub exercise_entry: Option<D32>,
    /// The parent `P` names, as Core decoded it (`PositionReading::parent`).
    pub named_parent: crate::sofi::wire::ParentClaimRef,
    pub computed: &'a [ComputedLegReading<'a>],
    /// The signed escrow leg Core read, if the position has one
    /// ([`SignedLegReading::of_release`]).
    pub signed: Option<SignedLegReading<'a>>,
    /// The network's pinned storage set
    /// (`register::resolve_root_register_profile(network).storage_set_id`).
    pub pinned_set: D32,
    /// Per leg of P, in P's order, the step statement `T` of the vault's
    /// creation: the anchors of the owner's carry at the creation, which
    /// acceptance verified.
    pub creations: &'a [D32],
}

/// The claim the trader's parent carry at `q - 1` is of, as P's parent is
/// named: a single-root claim by its envelope digest, or a conditional
/// position by the fulfillment its carry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParentCarriedClaim {
    SingleRoot { claim_ref: D32 },
    Conditional { fulfillment_id: D32 },
}

impl ParentCarriedClaim {
    /// The single-root claim a parent carry names (its claim's cell-entry
    /// id, `carry_claim`), from the claim's exact bytes: those bytes must be
    /// the claim the carry names, and the claim is named by their envelope
    /// digest.
    pub fn single_root(carry_claim: &D32, claim: &[u8]) -> Result<Self, CarryRefusal> {
        if crate::storage_cell::entry_digest(claim) != *carry_claim {
            return Err(CarryRefusal::OtherParentReference);
        }
        Ok(Self::SingleRoot {
            claim_ref: crate::sofi::derive::claim_ref(claim),
        })
    }
}

/// The trader's parent carry at `q - 1`, as acceptance verified it beside
/// the conditional carry (DSM Amendment A14, one hop): its position, the root
/// after it, its history root, its authority fact, and the claim it is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentCarry {
    pub position: u64,
    pub root: D32,
    pub history: D32,
    pub authority: D32,
    pub claim: ParentCarriedClaim,
}

/// W's preimage, as the conditional carry record carries it: the pinned set
/// and each leg's `T`, zeros for an absent second leg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConditionalWitness {
    pub pinned_set: D32,
    pub creations: [D32; CONDITIONAL_MAX_LEGS],
}

impl ConditionalWitness {
    /// W: the plain BLAKE3 of its key `H(tag || 0)`, the pinned set and each
    /// leg's `T` (the third program's `creations_digest`, whose cells are
    /// these bytes).
    pub fn digest(&self) -> D32 {
        let mut w = blake3::Hasher::new();
        w.update(&vs::reference::h(TAG_SOFI_CARRY_CREATIONS, &[]));
        w.update(&self.pinned_set);
        for t in &self.creations {
            w.update(t);
        }
        *w.finalize().as_bytes()
    }
}

/// The two link products as cells 26 and 27 state them (one each with no
/// computed leg), from Core's own readings, as their 32 bytes. Each computed
/// leg's terms element and outcome element (E64) are folded as the third
/// program folds them (`sofi_carry_program::terms_element`,
/// `outcome_element`): Horner in `al`; the terms element over its tag, the
/// leg's vault, g^1, the token, `K_match`, 0, whether the outcome has a
/// branch, and its recipient's genesis and device (zeros without one); E64
/// over its tag, the vault, the label (four cells and g^len), `K_start`, and
/// the start's and the match's entry ids. `(z, al)` are F's identity's two
/// cells. A label longer than four cells is stated by no carry: refused.
fn computed_link_products(
    fulfillment_id: &D32,
    computed: &[ComputedLegReading<'_>],
) -> Result<D32, CarryRefusal> {
    use vs::program::{cell, cells, gp};
    let (z, al) = (cell(&fulfillment_id[..16]), cell(&fulfillment_id[16..]));
    let small = |v: u8| {
        let mut b = [0u8; 16];
        b[0] = v;
        cell(&b)
    };
    let horner = |e: &[_]| e.iter().rev().fold(small(0), |acc, &x| acc * al + x);
    let (mut terms_product, mut outcome_product) = (small(1), small(1));
    for leg in computed {
        if leg.outcome.len() > OUTCOME_LABEL_MAX {
            return Err(CarryRefusal::OtherComputedCells);
        }
        let mut t = vec![small(TAG_TERMS_ELEMENT)];
        t.extend(cells(&leg.vault));
        t.push(gp(1));
        t.extend(cells(&leg.token));
        t.extend(cells(&leg.match_key));
        t.push(small(0));
        t.push(small(u8::from(leg.recipient.is_some())));
        match &leg.recipient {
            Some((genesis, device)) => {
                t.extend(cells(genesis));
                t.extend(cells(device));
            }
            None => t.extend([small(0); 4]),
        }
        terms_product *= z + horner(&t);

        let mut e = vec![small(TAG_OUTCOME_ELEMENT)];
        e.extend(cells(&leg.vault));
        let mut label = [0u8; OUTCOME_LABEL_MAX];
        label[..leg.outcome.len()].copy_from_slice(leg.outcome);
        e.extend(label.chunks(16).map(cell));
        e.push(gp(leg.outcome.len() as u64));
        e.extend(cells(&leg.start_key));
        e.extend(cells(&leg.start_entry));
        match &leg.match_entry {
            Some(entry) => e.extend(cells(entry)),
            // The match cell unread after a Withdraw: E64 states two zero
            // cells there.
            None => e.extend([small(0), small(0)]),
        }
        outcome_product *= z + horner(&e);
    }
    let mut out = D32::default();
    for (at, product) in [(0, terms_product), (16, outcome_product)] {
        out[at..at + 8].copy_from_slice(&product.c0.to_le_bytes());
        out[at + 8..at + 16].copy_from_slice(&product.c1.to_le_bytes());
    }
    Ok(out)
}

/// W's creation step statement per leg held to the ones Core holds for P's
/// legs, in P's order (`held`: each leg's vault's owner statement `T`, from
/// [`owner_statements`]), zeros after the last. P names one leg or two: no
/// creation for a first leg, or one past the second, is refused at that leg.
pub fn bind_leg_creations(witness: &ConditionalWitness, held: &[D32]) -> Result<(), CarryRefusal> {
    if held.is_empty() {
        return Err(CarryRefusal::OtherCreation { leg: 0 });
    }
    if held.len() > CONDITIONAL_MAX_LEGS {
        return Err(CarryRefusal::OtherCreation {
            leg: CONDITIONAL_MAX_LEGS as u8,
        });
    }
    for (j, t) in witness.creations.iter().enumerate() {
        let expected = match held.get(j) {
            Some(t) => *t,
            None => D32::default(),
        };
        if *t != expected {
            return Err(CarryRefusal::OtherCreation { leg: j as u8 });
        }
    }
    Ok(())
}

/// Each leg's owner statement `T`, in P's order, from the geneses Core
/// accepted for P's legs: the anchors of the owner's carry Core verified when
/// it accepted the owner's creation at `p_create`, held with the genesis
/// (kept with it, SoFi Amendment S43). A genesis holding no `T` is refused at
/// its leg: a leg's creation is never taken unbound.
pub fn owner_statements(
    geneses: &[&crate::sofi::lineage::AcceptedVaultGenesis],
) -> Result<Vec<D32>, CarryRefusal> {
    geneses
        .iter()
        .enumerate()
        .map(|(leg, genesis)| {
            genesis
                .owner_statement()
                .copied()
                .ok_or(CarryRefusal::OtherCreation { leg: leg as u8 })
        })
        .collect()
}

/// A conditional carry's statement bound to what Core's native resolution of
/// the position has just established, and to the trader's parent carry
/// acceptance verified beside it (DSM Amendment A14: the position is resolved
/// natively from its own parent, one hop; nothing here reads storage or
/// resolves anything):
///
/// - a conditional carry (mark 18) owing nothing;
/// - of the payer's genesis, device and position, and `C_q` of the same;
/// - naming the claim Core read at `K_root(q)` (cell 30, its cell-entry id)
///   and the fulfillment `C_q` names (cell 22);
/// - from `C_q`'s void root (cell 8) to the root the resolution selected
///   (cell 10), which is `C_q`'s realize root or its void root;
/// - naming the exercise resolution stood on, read in the first leg's
///   attempt cell (cell 16, its cell-entry id); a position resolved over a
///   rebuilt exercise has no conditional carry;
/// - its parent the trader's parent carry: at `q - 1`, its root the carry's
///   root before (cell 8), its history root cell 20, its authority fact cell
///   24, and the claim it is of the parent `P` names, by the digest cell 12
///   states;
/// - W (cell 18) the digest of `witness`, whose pinned set is the network's
///   and whose `T` per leg are the creations' Core holds, zeros after;
/// - its link products (cells 26 and 27) the ones Core's readings of each
///   computed leg give: the terms' token, `K_match` and the outcome's
///   recipient; `K_start`, the entry ids of the bytes Core read at the start
///   and match cells, the vault and the release's outcome;
/// - its verdict digest Dv (cells 36-37) the one Core's reading of a signed
///   leg gives (`K_verdict` and the queried outcome), zero without one.
///
/// Every mismatch is refused by name. The proof itself is the third
/// program's verifier's, checked before this.
pub fn bind_to_conditional(
    s: &ConditionalCarryStatement,
    n: &ConditionalReading<'_>,
    parent: &ParentCarry,
    witness: &ConditionalWitness,
) -> Result<(), CarryRefusal> {
    use crate::sofi::wire::ParentClaimRef;
    if s.mark != SOFI_CARRY_MARK {
        return Err(CarryRefusal::NotAConditionalCarry(format!(
            "it states mark {}",
            s.mark
        )));
    }
    if !all_zero(&s.owed) {
        return Err(CarryRefusal::OwesFacts);
    }
    if s.genesis != n.genesis {
        return Err(CarryRefusal::OtherRegister);
    }
    if s.device != n.device {
        return Err(CarryRefusal::OtherDevice);
    }
    if s.position != n.position {
        return Err(CarryRefusal::OtherPosition {
            carry: s.position,
            debit: n.position,
        });
    }
    let held = n.held;
    if (held.genesis, held.device_id, held.position) != (n.genesis, n.device, n.position)
        || s.claim != n.claim_entry
    {
        return Err(CarryRefusal::OtherClaim);
    }
    if s.manifest != held.fulfillment_id {
        return Err(CarryRefusal::OtherFulfillment);
    }
    if s.root_prev != held.void_root {
        return Err(CarryRefusal::OtherRootBefore);
    }
    if (n.selected_root != held.realize_root && n.selected_root != held.void_root)
        || s.root != n.selected_root
    {
        return Err(CarryRefusal::OtherRoot);
    }
    match n.exercise_entry {
        None => return Err(CarryRefusal::RebuiltExercise),
        Some(entry) if entry != s.operation => return Err(CarryRefusal::OtherExercise),
        Some(..) => {}
    }

    // The trader's parent carry, one hop.
    if parent.position.checked_add(1) != Some(s.position) {
        return Err(CarryRefusal::OtherParentPosition {
            parent: parent.position,
            position: s.position,
        });
    }
    if parent.root != s.root_prev {
        return Err(CarryRefusal::OtherParentRoot);
    }
    if parent.history != s.anchors {
        return Err(CarryRefusal::OtherParentHistory);
    }
    if parent.authority != s.authority {
        return Err(CarryRefusal::OtherParentAuthority);
    }
    let named = match (n.named_parent, parent.claim) {
        (
            ParentClaimRef::SingleRoot { claim_ref },
            ParentCarriedClaim::SingleRoot { claim_ref: carried },
        ) if claim_ref == carried => claim_ref,
        (
            ParentClaimRef::Conditional { fulfillment_id },
            ParentCarriedClaim::Conditional {
                fulfillment_id: carried,
            },
        ) if fulfillment_id == carried => fulfillment_id,
        _ => return Err(CarryRefusal::OtherParentReference),
    };
    if s.claim_prev != named {
        return Err(CarryRefusal::OtherParentReference);
    }

    // W: the legs' vaults' creations.
    if witness.digest() != s.witness {
        return Err(CarryRefusal::OtherWitness);
    }
    if witness.pinned_set != n.pinned_set {
        return Err(CarryRefusal::OtherPinnedSet);
    }
    bind_leg_creations(witness, n.creations)?;

    // The computed legs' link products.
    let products = computed_link_products(&held.fulfillment_id, n.computed)?;
    if s.parent[..16] != products[..16] {
        return Err(CarryRefusal::OtherComputedTerms);
    }
    if s.parent[16..] != products[16..] {
        return Err(CarryRefusal::OtherComputedCells);
    }

    // Dv: the signed leg's verdict digest, zero without a signed leg.
    match &n.signed {
        Some(leg) => {
            if s.keys != leg.verdict_digest()? {
                return Err(CarryRefusal::OtherSignedVerdict);
            }
        }
        None => {
            if !all_zero(&s.keys) {
                return Err(CarryRefusal::VerdictWithoutSignedLeg);
            }
        }
    }
    Ok(())
}

/// A conditional carry record's leading bytes: what it is and its layout's
/// version. The conditional carry (the third program's claims and proof)
/// follows, length-prefixed, then W's preimage, length-prefixed: the pinned
/// set and each leg's `T` (zeros for an absent second leg), 96 bytes.
pub const CONDITIONAL_CARRY_RECORD_MAGIC: &[u8] = b"DSM/economic-proof/conditional-carry-record/v1";

/// A conditional carry record's carry and W's preimage, decoded, not
/// verified.
pub fn decode_conditional_carry_record(
    bytes: &[u8],
) -> Result<(EconomicClaims, AggregateProof, ConditionalWitness), CarryRefusal> {
    let refused = |why: &str| CarryRefusal::NotACarryRecord(why.to_string());
    let mut rest = bytes
        .strip_prefix(CONDITIONAL_CARRY_RECORD_MAGIC)
        .ok_or_else(|| refused("its leading bytes are not a conditional carry record's"))?;
    let mut node = take(&mut rest).ok_or_else(|| refused("the record is cut short"))?;
    let witness = take(&mut rest).ok_or_else(|| refused("the record's W is cut short"))?;
    if !rest.is_empty() {
        return Err(refused("the record has bytes past its W"));
    }
    if witness.len() != 32 * (1 + CONDITIONAL_MAX_LEGS) {
        return Err(refused("the record's W is not a pinned set and two creations"));
    }
    let claims = take(&mut node).ok_or_else(|| refused("the carry's claims are cut short"))?;
    let proof = take(&mut node).ok_or_else(|| refused("the carry's proof is cut short"))?;
    if !node.is_empty() {
        return Err(refused("the carry has bytes past its proof"));
    }
    let claims = EconomicClaims::from_bytes(claims)
        .ok_or_else(|| refused("the carry's claims do not decode"))?;
    let proof = AggregateProof::from_bytes_of(GuestVersion::V3, proof)
        .ok_or_else(|| refused("the carry's proof does not decode"))?;
    let d = |at: usize| -> D32 {
        let mut out = D32::default();
        out.copy_from_slice(&witness[at..at + 32]);
        out
    };
    Ok((
        claims,
        proof,
        ConditionalWitness {
            pinned_set: d(0),
            creations: [d(32), d(64)],
        },
    ))
}

/// A conditional carry record verified as a conditional carry (the third
/// program's mark 18) owing nothing, of `(genesis, device)` at `position`,
/// under the pinned engine and third program: what it states, and W's
/// preimage it carries. The cheap checks come first; the proof is verified
/// last. Binding it to the position is [`bind_to_conditional`]'s.
pub fn verified_conditional_carry(
    record: &[u8],
    genesis: &D32,
    device: &D32,
    position: u64,
) -> Result<(ConditionalCarryStatement, ConditionalWitness), CarryRefusal> {
    sofi_engine_pinned()?;
    let (claims, proof, witness) = decode_conditional_carry_record(record)?;
    let s = claims
        .economic
        .ok_or_else(|| CarryRefusal::NotAConditionalCarry("it states no economic statement".into()))?;
    if s.kind != EconomicKind::SofiCarry {
        return Err(CarryRefusal::NotAConditionalCarry(format!("it states a {:?}", s.kind)));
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
    if !proof.verify_sofi(&claims) {
        return Err(CarryRefusal::DoesNotVerify);
    }
    Ok((ConditionalCarryStatement::of(&s), witness))
}

impl ConditionalCarryStatement {
    /// The statement the third program writes in the economic slot, field for
    /// field (its kind as its mark).
    pub fn of(s: &econ_aggregation::EconomicStatement) -> Self {
        Self {
            mark: s.kind.mark(),
            network: s.network,
            genesis: s.genesis,
            device: s.device,
            position: s.position,
            root_prev: s.root_prev,
            root: s.root,
            claim_prev: s.claim_prev,
            proof_prev: s.proof_prev,
            operation: s.operation,
            witness: s.witness,
            anchors: s.anchors,
            manifest: s.manifest,
            authority: s.authority,
            parent: s.parent,
            proof: s.proof,
            claim: s.claim,
            owed: s.owed,
            history: s.history,
            keys: s.keys,
        }
    }
}

/// A carry a receiver accepted a payer's step through: what it keeps of it,
/// so that a later proof of its own (a credit's) can name it, and a later
/// conditional carry of the payer one position on can be bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedCarry {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// The carry record, exact bytes.
    pub record: Vec<u8>,
    /// What the verified carry states, as acceptance verified it.
    pub carried: CarriedState,
    /// The exact envelope bytes of the claim the carry named, as acceptance
    /// bound it to them.
    pub claim: Vec<u8>,
}

impl AcceptedCarry {
    /// This carry as the parent carry of the payer's conditional carry one
    /// position on ([`CarriedState::as_parent`]).
    pub fn parent_carry(&self) -> Result<ParentCarry, CarryRefusal> {
        self.carried.as_parent(&self.claim)
    }
}

#[cfg(test)]
mod conditional_tests {
    //! The conditional carry's binding over Core-built SoFi positions
    //! (`research/reserve_vectors/vectors` on feat/sofi-proofs 9f44353bf):
    //! the ladder's computed escrow releases (`sofi_release_keyed.bin`:
    //! r_a_wins, r_b_wins, r_void, r_b_wins_x over keyed owner O's computed
    //! escrow vault o6), its signed escrow releases (`sofi_release_signed.bin`:
    //! s_a_win, s_b_win over O's signed escrow vault o6), each Realized, and a
    //! swap Core resolves Void (`sofi_resolution.bin`: s_void). Each row's
    //! values are regenerated by `research/sofi_bind_fixture` from the
    //! vectors' Core objects through the third program's Rust reference: `C_q`
    //! and its cell-entry id from the 0x007A claim, the root Core selected,
    //! the exercise's cell-entry id, P's parent digest (the envelope digest of
    //! the parent claim in the exercise's closure), the parent's history and
    //! authority as V3's carry tests build them, each leg's T from the owner's
    //! real creation step (O's o6; s_void's vault has no creation in the
    //! vectors, and its T is a value of the test's own), W, the occupants' entry
    //! ids from the exact bytes Core read at the start and match cells, and the
    //! link products as the carry states them, and a signed leg's verdict
    //! digest Dv (research/sofi_bind_fixture at feat/sofi-proofs 2db0fa37b,
    //! over 53442d8a2's vectors and ladder reference; the parent's history and
    //! authority regenerated at 27901a766, where V3's authority network is
    //! Core's named network). The vaults' terms are
    //! O's o6 terms objects, decoded here by Core.
    use super::*;
    use crate::sofi::wire::{ComputedEscrowTerms, EscrowKind, ParentClaimRef, SofiResolutionClaim};

    struct Row {
        name: &'static str,
        genesis: &'static str,
        device: &'static str,
        position: u64,
        fulfillment: &'static str,
        realize: &'static str,
        void: &'static str,
        claim: &'static str,
        selected: &'static str,
        exercise: &'static str,
        parent_digest: &'static str,
        parent_history: &'static str,
        parent_authority: &'static str,
        vault: &'static str,
        creation: &'static str,
        witness: &'static str,
        links: &'static str,
        leg: Leg,
    }

    enum Leg {
        Computed {
            label: &'static [u8],
            token: &'static str,
            k_match: &'static str,
            k_start: &'static str,
            start_entry: &'static str,
            match_entry: &'static str,
            recipient_genesis: &'static str,
            recipient_device: &'static str,
        },
        Signed {
            label: &'static [u8],
            k_verdict: &'static str,
            verdict_digest: &'static str,
        },
        /// A swap: no escrow leg.
        Swap,
    }

    const PINNED: &str = "00c1e1b2c782b9de862f2626c1facdc1d88d3f3b9a99f9e987169a6bdd07629c";
    const O6_COMPUTED_TERMS: &str = "00670002ad60139b1f3299ae31b6c57d1efe626b3e7166ca4dcdde4310ba6509ffda766059595959595959595959595959595959595959595959595959595959000003e8a7a9543303678e6944654c16a3b20aad13039a850ddf63662a9cbe35d75f7fb2d5fe49c377bd4f85c56e7bc4bfd666f26b6882698e2d19a2e92d8ffd7c036dfd00020000004078f64c05dd973238409cc049902c7080e61617f9affd072e5163942e570d126ffe795631e2ffe8ed4bd0d0bc139cae70f94c3e7af2f789923b7d88321a9437330002000000409ef07c65a6047639c989070955ee16c089b0d971fe3d5e2e0c12aded67d28633c10de0ce5944c1185e54d34db08fe5d0feeaac3efb47b1e1fff5d6d7e42bdefcfb7b6403b4236b03049287e80f4c24e61a20418edf9695ce722d06441b105db2942fce59a43b18b2c47be971d336c61f795bd613d81f9e12b9b06270c6f48faf0000000300000006612d77696e73111111111111111111111111111111111111111111111111111111111111111196e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d2178000000006622d77696e73111111111111111111111111111111111111111111111111111111111111111196e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d2178000000004766f6964111111111111111111111111111111111111111111111111111111111111111196e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780";
    const O6_SIGNED_TERMS: &str = "00630001ad60139b1f3299ae31b6c57d1efe626b3e7166ca4dcdde4310ba6509ffda76605b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b0000000200000005612d77696e0000000100020000004049207078e27b5c3be68b8a4b6feea2bf4e9d29665901983a10078b38b21a11f95550389b7629408ca33aadfa6595b070bb2b9d1d02039543f1b7d11d3b7b75ff111111111111111111111111111111111111111111111111111111111111111196e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d2178000000005622d77696e000000010002000000409a34cb81c9da37a77d0e17d2b9aca99fd5489826a286f5de424f39b2bcf828ead15e9c130574ace925cddfceead09e30d66546bad407d7b6b6e960b60592e45c111111111111111111111111111111111111111111111111111111111111111196e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780";
    const ROWS: [Row; 7] = [
        Row {
            name: "r_a_wins",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "7d319f8193d09baa1a707d559e0e4c00b1acf664886a17ddd14345a8afcdb910",
            realize: "87528e8f58a5e46bea64d417a1b2d0bc5dd72c02f6f2e399f116e230e60e84c0",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "1739743e04d3029da5da0dbf80e086b54e4384c8d5376c742ec401f6bef3454e",
            selected: "87528e8f58a5e46bea64d417a1b2d0bc5dd72c02f6f2e399f116e230e60e84c0",
            exercise: "58ecdd680b8d8e65725f97f60892dafa74d2ac74f0475a40dd44a61d9db190e7",
            parent_digest: "f36849c43ec3cb03ecc1c24f01ca46d1769091060055628574ac411b69c59b28",
            parent_history: "9f128f123a4e7f28b2d36e35c37383b78cd1fc32853c5207a0af982e1d04c683",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            creation: "7e822b3e3871506c4dd20a0caffd90d84f6407dfe631ad004d4c03f2c8913cbf",
            witness: "67d8d71ac8cfe615ce3e77d8b0d50d7375e3d2f8436a9f13f5056968598e1768",
            links: "a81400613eab7f56f72360c6b6809a37a751e41dc423a96af20e4192a2b8f20c",
            leg: Leg::Computed {
                label: b"a-wins",
                token: "ad60139b1f3299ae31b6c57d1efe626b3e7166ca4dcdde4310ba6509ffda7660",
                k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
                k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
                start_entry: "e9bb6cc8264cddcc5fe06d912fb5257a8b6b599e27385af8cf355b288e6158ca",
                match_entry: "b20b43a6070a23581595c5d13ba96806ee353d29f071019e414963349b987c9c",
                recipient_genesis: "1111111111111111111111111111111111111111111111111111111111111111",
                recipient_device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            },
        },
        Row {
            name: "r_b_wins",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "672ca280d9966e767b30d81353b76e5c2590f332a18df7a2b8627f6ad14792c4",
            realize: "2fb781b490b3ce5e32837d6b6ed7849d6c13a773e43c6bd2d46daef14946bae1",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "c6003d372b3bdc20d30d1b11206520f7c5dd260af9ea4fb9c947554da19098d9",
            selected: "2fb781b490b3ce5e32837d6b6ed7849d6c13a773e43c6bd2d46daef14946bae1",
            exercise: "10722d47c8dc7b0e3004d4305285612d1a2e631f3cd39753db90c3d4f34c390c",
            parent_digest: "f36849c43ec3cb03ecc1c24f01ca46d1769091060055628574ac411b69c59b28",
            parent_history: "9f128f123a4e7f28b2d36e35c37383b78cd1fc32853c5207a0af982e1d04c683",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            creation: "7e822b3e3871506c4dd20a0caffd90d84f6407dfe631ad004d4c03f2c8913cbf",
            witness: "67d8d71ac8cfe615ce3e77d8b0d50d7375e3d2f8436a9f13f5056968598e1768",
            links: "5f12983fba02966d54f546ebc71a2897846556146937ff7bfd06a485ea62d0d0",
            leg: Leg::Computed {
                label: b"b-wins",
                token: "ad60139b1f3299ae31b6c57d1efe626b3e7166ca4dcdde4310ba6509ffda7660",
                k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
                k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
                start_entry: "e9bb6cc8264cddcc5fe06d912fb5257a8b6b599e27385af8cf355b288e6158ca",
                match_entry: "a24854f9980396572165b9531aaeea6e3da67e86626bc1e4141185b83fa412a1",
                recipient_genesis: "1111111111111111111111111111111111111111111111111111111111111111",
                recipient_device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            },
        },
        Row {
            name: "r_void",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "cf18809e38ab550c68b3618c1d89f93b0d6dc7ebbb7ead0721974d13423ade16",
            realize: "31bccec60dafd46b2f528baab330e13f9dfdd6cdaa22b1d89b98a42d1bdc20bd",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "2e29e799a3c400d2e768893080f8a343bc197797634c6c1836b7e9fed893d018",
            selected: "31bccec60dafd46b2f528baab330e13f9dfdd6cdaa22b1d89b98a42d1bdc20bd",
            exercise: "742ab6fcb1a510df734693c355f65f35001133e519be73c4f1fc1f046ebea8ec",
            parent_digest: "f36849c43ec3cb03ecc1c24f01ca46d1769091060055628574ac411b69c59b28",
            parent_history: "9f128f123a4e7f28b2d36e35c37383b78cd1fc32853c5207a0af982e1d04c683",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            creation: "7e822b3e3871506c4dd20a0caffd90d84f6407dfe631ad004d4c03f2c8913cbf",
            witness: "67d8d71ac8cfe615ce3e77d8b0d50d7375e3d2f8436a9f13f5056968598e1768",
            links: "3220a6799d8ac5613635b0e8e7af08e45aacf61c8c37e3f927cbc1944d187537",
            leg: Leg::Computed {
                label: b"void",
                token: "ad60139b1f3299ae31b6c57d1efe626b3e7166ca4dcdde4310ba6509ffda7660",
                k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
                k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
                start_entry: "db64c58200d4fe8d16ef608e229fae9d78bef3c33fd25842ea7e43f3c602feaa",
                match_entry: "0000000000000000000000000000000000000000000000000000000000000000",
                recipient_genesis: "1111111111111111111111111111111111111111111111111111111111111111",
                recipient_device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            },
        },
        Row {
            name: "r_b_wins_x",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "672ca280d9966e767b30d81353b76e5c2590f332a18df7a2b8627f6ad14792c4",
            realize: "2fb781b490b3ce5e32837d6b6ed7849d6c13a773e43c6bd2d46daef14946bae1",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "c6003d372b3bdc20d30d1b11206520f7c5dd260af9ea4fb9c947554da19098d9",
            selected: "2fb781b490b3ce5e32837d6b6ed7849d6c13a773e43c6bd2d46daef14946bae1",
            exercise: "10722d47c8dc7b0e3004d4305285612d1a2e631f3cd39753db90c3d4f34c390c",
            parent_digest: "f36849c43ec3cb03ecc1c24f01ca46d1769091060055628574ac411b69c59b28",
            parent_history: "9f128f123a4e7f28b2d36e35c37383b78cd1fc32853c5207a0af982e1d04c683",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            creation: "7e822b3e3871506c4dd20a0caffd90d84f6407dfe631ad004d4c03f2c8913cbf",
            witness: "67d8d71ac8cfe615ce3e77d8b0d50d7375e3d2f8436a9f13f5056968598e1768",
            links: "5f12983fba02966d54f546ebc71a2897be10d68aeb690398e13e019c74156a23",
            leg: Leg::Computed {
                label: b"b-wins",
                token: "ad60139b1f3299ae31b6c57d1efe626b3e7166ca4dcdde4310ba6509ffda7660",
                k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
                k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
                start_entry: "e9bb6cc8264cddcc5fe06d912fb5257a8b6b599e27385af8cf355b288e6158ca",
                match_entry: "343644a445d847924b6c082f4549bc532ae9d3ba91a7b0efee8a0a7b0c541666",
                recipient_genesis: "1111111111111111111111111111111111111111111111111111111111111111",
                recipient_device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            },
        },
        Row {
            name: "s_a_win",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "f858da692a3534ccff61606eca200400370b2bddb59896bb1f963b6fbdc98f2b",
            realize: "556f3e3b1313af79a304f0c822fe095aaea192686ac1c15341559582d8b8103d",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "307a0fe40aac046c08c776af1fb8818e2724b4c1607e57a5a0896a9ff8d80eaa",
            selected: "556f3e3b1313af79a304f0c822fe095aaea192686ac1c15341559582d8b8103d",
            exercise: "a47bcf3edd3ff7b4d60d9e66d9b5e76ade7723b9c409a825fe3e6b238f7c82c6",
            parent_digest: "f36849c43ec3cb03ecc1c24f01ca46d1769091060055628574ac411b69c59b28",
            parent_history: "9f128f123a4e7f28b2d36e35c37383b78cd1fc32853c5207a0af982e1d04c683",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            creation: "17a5f8eb6a93ff32c453497f90abe8db359e243f7bcd16c50bf1d8b40e5a9cec",
            witness: "27a96708af82c7cc58cc4f48b64427b34bdc6f3fbf4355e840806f2ad4e29952",
            links: "0100000000000000000000000000000001000000000000000000000000000000",
            leg: Leg::Signed {
                label: b"a-win",
                k_verdict: "233acb8fa8b86959fd649119593458577f48fb01709cd873a01834e859bd5f20",
                verdict_digest: "636dfef096a49c7dca45ca9dd207a717492295d44c156a447e14db111fb9d7a5",
            },
        },
        Row {
            name: "s_b_win",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "9346faacfcf00305fbba3d0e117e32e7c5ce8e41ce1fb46f245e5790bb2253b8",
            realize: "bbd138f1b0b163acec831eaedd333e888c8636b8bbb46e46f79f1c7941341039",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "1020a98fec02cfe19a622a537192fa739c63527769c4d3894d9bcd6a6a0c3870",
            selected: "bbd138f1b0b163acec831eaedd333e888c8636b8bbb46e46f79f1c7941341039",
            exercise: "31be088fe092ec5355b93f3a3e09170dd527f27366aaea6fcda8a0e16b4ce71b",
            parent_digest: "f36849c43ec3cb03ecc1c24f01ca46d1769091060055628574ac411b69c59b28",
            parent_history: "9f128f123a4e7f28b2d36e35c37383b78cd1fc32853c5207a0af982e1d04c683",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            creation: "17a5f8eb6a93ff32c453497f90abe8db359e243f7bcd16c50bf1d8b40e5a9cec",
            witness: "27a96708af82c7cc58cc4f48b64427b34bdc6f3fbf4355e840806f2ad4e29952",
            links: "0100000000000000000000000000000001000000000000000000000000000000",
            leg: Leg::Signed {
                label: b"b-win",
                k_verdict: "233acb8fa8b86959fd649119593458577f48fb01709cd873a01834e859bd5f20",
                verdict_digest: "4c89a13f525eb960e6363b4d60b1b99577c0215aee8354cd8678e76ec8ea71a7",
            },
        },
        Row {
            name: "s_void",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "256b2ece4f73d66517f8504c2f33d85427f71cb96ec5b803e5b3ffabcd053768",
            realize: "e72c47929cba7a06edd8c124511ffb4ffa2a60ed80a27656c9565fdf33862991",
            void: "b6fdea93cdd8cc68071f7321d09048ab72e326e64ca68606d447b6351fd2c48c",
            claim: "7cd63f32555020e76cb94ae4eed7bd2f3edf494f45795eec27cb495891e21924",
            selected: "b6fdea93cdd8cc68071f7321d09048ab72e326e64ca68606d447b6351fd2c48c",
            exercise: "208877c8ce31100334897207e250270ecdbd73a6e7f4572ac545020a255ebf22",
            parent_digest: "2e492296e19677e0f722ebe0fc4b36e59121ee7c75c3eba172f43dc2efbfd6fc",
            parent_history: "daae5f721d8b0e13e57263d46d48a088ac5bb612c5cddbc0cffb6191c521b61b",
            parent_authority: "ed32c77b240ae1aa9181e476029bf4af593ecf5170f4bd1d590656b945eb0bb8",
            vault: "e9e1d875bf1b9a9b1af6abd4ba7da5c323c854397900985ae4ef49aead99f3ed",
            creation: "2470f421915397b728df922b2f0808fa6d7287910542dee65bbb1f203d859904",
            witness: "fec0b280ea9cb4a6202452c4cd5227085fb2fd23bb1924e4e7b05ffaa5a8ad0c",
            links: "0100000000000000000000000000000001000000000000000000000000000000",
            leg: Leg::Swap,
        },
    ];

    fn d32(hex: &str) -> D32 {
        bytes(hex).try_into().expect("32 bytes")
    }

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    /// O's computed escrow vault o6's terms, as Core decodes them.
    fn computed_terms() -> ComputedEscrowTerms {
        ComputedEscrowTerms::decode(&bytes(O6_COMPUTED_TERMS)).expect("o6's computed terms")
    }

    /// The row's computed leg as Core reads it: the token, `K_match` and the
    /// outcome's recipient from o6's terms, `K_start` from `K_match`, the
    /// entry ids of the bytes Core read at the start and match cells (none at
    /// the match cell after a Withdraw, the vector's zeros).
    fn computed_leg(r: &Row) -> Option<ComputedLegReading<'static>> {
        let Leg::Computed {
            label,
            start_entry,
            match_entry,
            ..
        } = r.leg
        else {
            return None;
        };
        let terms = computed_terms();
        let match_key = crate::sofi::computed::match_cell_of(&terms);
        Some(ComputedLegReading {
            vault: d32(r.vault),
            outcome: label,
            token: *terms.token(),
            match_key,
            recipient: terms
                .branch(label)
                .map(|b| (*b.recipient_genesis(), *b.recipient_device_id())),
            start_key: crate::sofi::computed::start_cell_key(&match_key),
            start_entry: d32(start_entry),
            match_entry: (match_entry.bytes().any(|c| c != b'0')).then(|| d32(match_entry)),
        })
    }

    /// The row's signed leg as Core reads it: the verdict cell's key and the
    /// outcome the release queries.
    fn signed_leg(r: &Row) -> Option<SignedLegReading<'static>> {
        let Leg::Signed { label, k_verdict, .. } = r.leg else {
            return None;
        };
        Some(SignedLegReading {
            verdict_key: d32(k_verdict),
            outcome: label,
        })
    }

    /// Dv as the row's carry states it: the third program's for a signed leg,
    /// zero for any other.
    fn stated_verdict(r: &Row) -> D32 {
        match r.leg {
            Leg::Signed { verdict_digest, .. } => d32(verdict_digest),
            Leg::Computed { .. } | Leg::Swap => D32::default(),
        }
    }

    /// Everything one binding takes, owned: the carry's statement and W's
    /// preimage as its record gives them, Core's readings of the position,
    /// and the parent carry acceptance verified beside it.
    #[derive(Clone)]
    struct Case {
        s: ConditionalCarryStatement,
        /// The payer's genesis, device and position the check is of.
        payer: (D32, D32, u64),
        held: SofiResolutionClaim,
        claim_entry: D32,
        selected: D32,
        exercise: Option<D32>,
        named: ParentClaimRef,
        legs: Vec<ComputedLegReading<'static>>,
        signed: Option<SignedLegReading<'static>>,
        pinned: D32,
        creations: Vec<D32>,
        parent: ParentCarry,
        witness: ConditionalWitness,
    }

    impl Case {
        /// The honest case of `r`: the statement the third program writes of
        /// the row once its ladder discharges (owing nothing), and what Core
        /// read when it resolved the position.
        fn of(r: &Row) -> Self {
            let held = SofiResolutionClaim {
                genesis: d32(r.genesis),
                device_id: d32(r.device),
                position: r.position,
                fulfillment_id: d32(r.fulfillment),
                realize_root: d32(r.realize),
                void_root: d32(r.void),
            };
            let s = ConditionalCarryStatement {
                mark: SOFI_CARRY_MARK,
                genesis: held.genesis,
                device: held.device_id,
                position: r.position,
                root_prev: held.void_root,
                root: d32(r.selected),
                claim_prev: d32(r.parent_digest),
                operation: d32(r.exercise),
                witness: d32(r.witness),
                anchors: d32(r.parent_history),
                manifest: held.fulfillment_id,
                authority: d32(r.parent_authority),
                parent: d32(r.links),
                claim: d32(r.claim),
                keys: stated_verdict(r),
                ..ConditionalCarryStatement::default()
            };
            Self {
                s,
                payer: (held.genesis, held.device_id, held.position),
                held,
                claim_entry: d32(r.claim),
                selected: d32(r.selected),
                exercise: Some(d32(r.exercise)),
                named: ParentClaimRef::SingleRoot {
                    claim_ref: d32(r.parent_digest),
                },
                legs: computed_leg(r).into_iter().collect(),
                signed: signed_leg(r),
                pinned: d32(PINNED),
                creations: vec![d32(r.creation)],
                parent: ParentCarry {
                    position: r.position - 1,
                    root: held.void_root,
                    history: d32(r.parent_history),
                    authority: d32(r.parent_authority),
                    claim: ParentCarriedClaim::SingleRoot {
                        claim_ref: d32(r.parent_digest),
                    },
                },
                witness: ConditionalWitness {
                    pinned_set: d32(PINNED),
                    creations: [d32(r.creation), D32::default()],
                },
            }
        }

        fn bind(&self) -> Result<(), CarryRefusal> {
            bind_to_conditional(
                &self.s,
                &ConditionalReading {
                    genesis: self.payer.0,
                    device: self.payer.1,
                    position: self.payer.2,
                    held: &self.held,
                    claim_entry: self.claim_entry,
                    selected_root: self.selected,
                    exercise_entry: self.exercise,
                    named_parent: self.named,
                    computed: &self.legs,
                    signed: self.signed,
                    pinned_set: self.pinned,
                    creations: &self.creations,
                },
                &self.parent,
                &self.witness,
            )
        }
    }

    /// Core reads o6's terms as the carry states them: the computed leg's
    /// token, `K_match` and recipients, and the signed terms' `K_verdict`.
    #[test]
    fn cores_reading_of_the_vaults_terms_is_what_the_carry_states() {
        for r in &ROWS {
            match r.leg {
                Leg::Computed {
                    token,
                    k_match,
                    k_start,
                    recipient_genesis,
                    recipient_device,
                    ..
                } => {
                    let leg = computed_leg(r).expect("a computed leg");
                    assert_eq!(leg.token, d32(token), "{}", r.name);
                    assert_eq!(leg.match_key, d32(k_match), "{}", r.name);
                    assert_eq!(leg.start_key, d32(k_start), "{}: Core's K_start", r.name);
                    assert_eq!(
                        leg.recipient,
                        Some((d32(recipient_genesis), d32(recipient_device))),
                        "{}",
                        r.name
                    );
                }
                Leg::Signed {
                    label,
                    k_verdict,
                    verdict_digest,
                } => {
                    let EscrowKind::Signed(terms) =
                        EscrowKind::decode(&bytes(O6_SIGNED_TERMS)).expect("o6's signed terms")
                    else {
                        panic!("{}: o6's terms are signed terms", r.name);
                    };
                    assert_eq!(
                        crate::sofi::escrow::verdict_cell_of(&terms),
                        d32(k_verdict),
                        "{}: Core's K_verdict",
                        r.name
                    );
                    assert!(terms.branch(label).is_some(), "{}: the outcome's branch", r.name);
                    assert_eq!(
                        signed_leg(r).expect("a signed leg").verdict_digest(),
                        Ok(d32(verdict_digest)),
                        "{}: Core's Dv is the third program's",
                        r.name
                    );
                }
                Leg::Swap => {}
            }
        }
        // The readings' digests are Core's: its cell-entry id is the function
        // the third program states the claim, the exercise and the occupants
        // with.
        assert_eq!(
            crate::storage_cell::entry_digest(b"occupant"),
            vs::reference::h(vs::econ::TAG_CELL_ENTRY, &[b"occupant"])
        );
    }

    /// An honest conditional carry binds to Core's readings of every row:
    /// the four computed releases, the two signed releases (no computed leg,
    /// link products one and one) and the swap Core resolves Void.
    #[test]
    fn a_conditional_carry_binds_to_cores_readings_of_each_position() {
        for r in &ROWS {
            assert_eq!(Case::of(r).bind(), Ok(()), "{}", r.name);
        }
    }

    /// A Void resolution: Core selected C_q's void root (the vector's root
    /// after), and the carry states it as its root after. A carry stating the
    /// realize root there, or Core selecting the realize root under a carry
    /// stating the void root, is refused.
    #[test]
    fn a_void_resolution_binds_to_c_qs_void_root() {
        let r = ROWS.iter().find(|r| r.name == "s_void").expect("the void row");
        let honest = Case::of(r);
        assert_eq!(honest.selected, honest.held.void_root, "Core selected the void root");
        assert_ne!(honest.held.realize_root, honest.held.void_root);
        assert_eq!(honest.bind(), Ok(()));
        let mut realize_stated = honest.clone();
        realize_stated.s.root = honest.held.realize_root;
        assert_eq!(realize_stated.bind(), Err(CarryRefusal::OtherRoot));
        let mut realize_selected = honest.clone();
        realize_selected.selected = honest.held.realize_root;
        assert_eq!(realize_selected.bind(), Err(CarryRefusal::OtherRoot));
    }

    /// A conditional carry differing from Core's readings in any bound field,
    /// or Core reading another value than the carry states, is refused, each
    /// by its own name.
    #[test]
    fn a_conditional_carry_differing_in_each_bound_field_is_refused_by_name() {
        let other = [0xEE; 32];
        let a_computed_leg = computed_leg(&ROWS[0]).expect("r_a_wins' computed leg");
        for r in &ROWS {
            let honest = Case::of(r);
            let p = r.position;
            let with = |f: &dyn Fn(&mut Case)| {
                let mut c = honest.clone();
                f(&mut c);
                c.bind().expect_err(r.name)
            };
            let other_root = if honest.selected == honest.held.realize_root {
                honest.held.void_root
            } else {
                honest.held.realize_root
            };
            let mut cases: Vec<(CarryRefusal, CarryRefusal)> = vec![
                // The statement.
                (with(&|c| c.s.mark = 19), CarryRefusal::NotAConditionalCarry("it states mark 19".into())),
                (with(&|c| c.s.owed = [1; 32]), CarryRefusal::OwesFacts),
                (with(&|c| c.s.genesis = other), CarryRefusal::OtherRegister),
                (with(&|c| c.s.device = other), CarryRefusal::OtherDevice),
                (
                    with(&|c| c.s.position += 1),
                    CarryRefusal::OtherPosition { carry: p + 1, debit: p },
                ),
                (with(&|c| c.s.claim = other), CarryRefusal::OtherClaim),
                (with(&|c| c.s.manifest = other), CarryRefusal::OtherFulfillment),
                (with(&|c| c.s.root_prev = other), CarryRefusal::OtherRootBefore),
                (with(&|c| c.s.root = other_root), CarryRefusal::OtherRoot),
                (with(&|c| c.s.operation = other), CarryRefusal::OtherExercise),
                (with(&|c| c.s.anchors = other), CarryRefusal::OtherParentHistory),
                (with(&|c| c.s.authority = other), CarryRefusal::OtherParentAuthority),
                (with(&|c| c.s.claim_prev = other), CarryRefusal::OtherParentReference),
                (with(&|c| c.s.witness = other), CarryRefusal::OtherWitness),
                (with(&|c| c.s.parent[0] ^= 1), CarryRefusal::OtherComputedTerms),
                (with(&|c| c.s.parent[16] ^= 1), CarryRefusal::OtherComputedCells),
                // C_q, its claim and the root Core selected.
                (with(&|c| c.held.position += 1), CarryRefusal::OtherClaim),
                (with(&|c| c.held.genesis = other), CarryRefusal::OtherClaim),
                (with(&|c| c.held.device_id = other), CarryRefusal::OtherClaim),
                (with(&|c| c.claim_entry = other), CarryRefusal::OtherClaim),
                (with(&|c| c.selected = other), CarryRefusal::OtherRoot),
                // The exercise resolution stood on.
                (with(&|c| c.exercise = None), CarryRefusal::RebuiltExercise),
                (with(&|c| c.exercise = Some(other)), CarryRefusal::OtherExercise),
                // The parent carry and the parent P names.
                (
                    with(&|c| c.parent.position = p),
                    CarryRefusal::OtherParentPosition { parent: p, position: p },
                ),
                (with(&|c| c.parent.root = other), CarryRefusal::OtherParentRoot),
                (with(&|c| c.parent.history = other), CarryRefusal::OtherParentHistory),
                (with(&|c| c.parent.authority = other), CarryRefusal::OtherParentAuthority),
                (
                    with(&|c| c.parent.claim = ParentCarriedClaim::SingleRoot { claim_ref: other }),
                    CarryRefusal::OtherParentReference,
                ),
                (
                    with(&|c| {
                        c.parent.claim = ParentCarriedClaim::Conditional {
                            fulfillment_id: d32(r.parent_digest),
                        }
                    }),
                    CarryRefusal::OtherParentReference,
                ),
                (
                    with(&|c| {
                        c.named = ParentClaimRef::Conditional {
                            fulfillment_id: d32(r.parent_digest),
                        }
                    }),
                    CarryRefusal::OtherParentReference,
                ),
                // W: the record's preimage (W restated over it) and Core's
                // pinned set and creations.
                (
                    with(&|c| {
                        c.witness.pinned_set = other;
                        c.s.witness = c.witness.digest();
                    }),
                    CarryRefusal::OtherPinnedSet,
                ),
                (with(&|c| c.pinned = other), CarryRefusal::OtherPinnedSet),
                (
                    with(&|c| {
                        c.witness.creations[0] = other;
                        c.s.witness = c.witness.digest();
                    }),
                    CarryRefusal::OtherCreation { leg: 0 },
                ),
                (
                    with(&|c| {
                        c.witness.creations[1] = other;
                        c.s.witness = c.witness.digest();
                    }),
                    CarryRefusal::OtherCreation { leg: 1 },
                ),
                (with(&|c| c.creations[0] = other), CarryRefusal::OtherCreation { leg: 0 }),
                (with(&|c| c.creations.clear()), CarryRefusal::OtherCreation { leg: 0 }),
                (with(&|c| c.creations.push(other)), CarryRefusal::OtherCreation { leg: 1 }),
                (
                    with(&|c| c.creations = vec![d32(r.creation); 3]),
                    CarryRefusal::OtherCreation { leg: 2 },
                ),
            ];
            if computed_leg(r).is_some() {
                // Core read other values in the computed leg's terms or at
                // its cells.
                let leg = |f: &dyn Fn(&mut ComputedLegReading<'static>)| {
                    with(&|c| f(&mut c.legs[0]))
                };
                cases.extend([
                    (leg(&|l| l.token = other), CarryRefusal::OtherComputedTerms),
                    (leg(&|l| l.match_key = other), CarryRefusal::OtherComputedTerms),
                    (leg(&|l| l.recipient = None), CarryRefusal::OtherComputedTerms),
                    (leg(&|l| l.recipient = Some((other, other))), CarryRefusal::OtherComputedTerms),
                    (leg(&|l| l.vault = other), CarryRefusal::OtherComputedTerms),
                    (leg(&|l| l.start_key = other), CarryRefusal::OtherComputedCells),
                    (leg(&|l| l.start_entry = other), CarryRefusal::OtherComputedCells),
                    (leg(&|l| l.match_entry = Some(other)), CarryRefusal::OtherComputedCells),
                    // The match cell unread where the carry states an
                    // occupant, or read where it states none.
                    (
                        leg(&|l| {
                            l.match_entry = match l.match_entry {
                                Some(_) => None,
                                None => Some(l.start_entry),
                            }
                        }),
                        CarryRefusal::OtherComputedCells,
                    ),
                    (
                        leg(&|l| {
                            l.outcome = if l.outcome == b"void" { &b"a-wins"[..] } else { &b"void"[..] }
                        }),
                        CarryRefusal::OtherComputedCells,
                    ),
                    // Core read no computed leg, or the same one twice.
                    (with(&|c| c.legs.clear()), CarryRefusal::OtherComputedTerms),
                    (
                        with(&|c| c.legs.push(c.legs[0].clone())),
                        CarryRefusal::OtherComputedTerms,
                    ),
                ]);
            } else {
                // Core read a computed leg where the carry states none.
                cases.push((
                    with(&|c| c.legs.push(a_computed_leg.clone())),
                    CarryRefusal::OtherComputedTerms,
                ));
            }
            if signed_leg(r).is_some() {
                // Dv other than Core's reading of the signed leg gives: the
                // carry's, the verdict cell Core read, or the outcome the
                // release queries; and Core reading no signed leg.
                let signed = |f: &dyn Fn(&mut SignedLegReading<'static>)| {
                    with(&|c| f(c.signed.as_mut().expect("the signed leg")))
                };
                cases.extend([
                    (with(&|c| c.s.keys[0] ^= 1), CarryRefusal::OtherSignedVerdict),
                    (with(&|c| c.s.keys = D32::default()), CarryRefusal::OtherSignedVerdict),
                    (signed(&|l| l.verdict_key = other), CarryRefusal::OtherSignedVerdict),
                    (
                        signed(&|l| {
                            l.outcome = if l.outcome == b"a-win" { &b"b-win"[..] } else { &b"a-win"[..] }
                        }),
                        CarryRefusal::OtherSignedVerdict,
                    ),
                    (signed(&|l| l.outcome = &[b'x'; 65][..]), CarryRefusal::OtherSignedVerdict),
                    (with(&|c| c.signed = None), CarryRefusal::VerdictWithoutSignedLeg),
                ]);
            } else {
                // A computed leg or none: Dv stated is refused, and so is a
                // signed leg Core read where the carry states zero.
                cases.extend([
                    (with(&|c| c.s.keys = other), CarryRefusal::VerdictWithoutSignedLeg),
                    (
                        with(&|c| c.signed = signed_leg(&ROWS[4])),
                        CarryRefusal::OtherSignedVerdict,
                    ),
                ]);
            }
            let (got, want): (Vec<_>, Vec<_>) = cases.into_iter().unzip();
            assert_eq!(got, want, "{}", r.name);
        }
    }

    /// A single-root parent claim is named by the envelope digest of the
    /// exact bytes its carry names by their cell-entry id; other bytes are
    /// refused.
    #[test]
    fn a_single_root_parent_is_named_by_the_bytes_its_carry_names() {
        let claim = b"the parent's exact claim bytes";
        let entry = crate::storage_cell::entry_digest(claim);
        assert_eq!(
            ParentCarriedClaim::single_root(&entry, claim),
            Ok(ParentCarriedClaim::SingleRoot {
                claim_ref: crate::sofi::derive::claim_ref(claim),
            })
        );
        assert_eq!(
            ParentCarriedClaim::single_root(&entry, b"other bytes"),
            Err(CarryRefusal::OtherParentReference)
        );
    }
}

#[cfg(test)]
mod sofi_step_tests {
    //! A single-root SoFi step's carry bound to the step Core accepts
    //! (`bind_to_sofi_step`), over the SoFi steps Core made and judged
    //! (`sofi_range.bin`, vendored with the economic engine from
    //! research/reserve_vectors at feat/sofi-proofs 31bdcd276): register A's
    //! market vault creation a3, its escrow vault creations a4 and a5, its
    //! setup a6, and register B's setups b2 and b3, each accepted by Core.
    //! The carry's statement each is bound to is the economic program's
    //! reference statement of the step (`econ_sofi_program::sofi_statement`
    //! over `econ::sofi_step`, signatures verified): the anchors the research
    //! build's register tests hold equal to the proven carry's
    //! (`tests/sofi_range.rs`, `tests/sofi_carry.rs`).
    use super::*;
    use std::collections::BTreeMap;

    const VECTOR: &[u8] = include_bytes!("../../../../../research/leanvm_econ/vectors/sofi_range.bin");

    type Fields = BTreeMap<&'static str, &'static [u8]>;

    fn fields() -> Fields {
        vs::econ::vector_fields(VECTOR).expect("Core's vector")
    }

    fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
        match f.get(format!("{row}_{name}").as_str()) {
            Some(value) => value,
            None => panic!("no {row}_{name}"),
        }
    }

    fn d32(bytes: &[u8]) -> D32 {
        bytes.try_into().expect("32 bytes")
    }

    fn objects(f: &Fields, row: &str) -> SofiStepObjects<'static> {
        DebitObjects {
            network: f["network"],
            claim: field(f, row, "claim"),
            manifest: field(f, row, "manifest"),
            witness: field(f, row, "witness"),
            successor: field(f, row, "successor"),
            authority: field(f, row, "authority"),
        }
    }

    fn position_prev(f: &Fields, row: &str) -> u64 {
        u64::from_be_bytes(field(f, row, "position_prev").try_into().expect("a position"))
    }

    /// What the honest carry of `row` states: the step's register, position
    /// and roots, its claim's entry digest, and the program's statement of
    /// the step.
    fn carried(f: &Fields, row: &str) -> CarriedState {
        let d = objects(f, row);
        let (genesis, device) = (d32(field(f, row, "genesis")), d32(field(f, row, "device")));
        let root_prev = d32(field(f, row, "root_prev"));
        let at = position_prev(f, row);
        let inputs = vs::econ::StepInputs {
            network: d.network,
            storage_set_id: d32(f["storage_set_id"]),
            genesis,
            device,
            position_prev: at,
            root_prev,
            claim: d.claim,
            manifest: d.manifest,
            witness: d.witness,
            successor: d.successor,
            authority: d.authority,
        };
        let step = match vs::econ::sofi_step(&inputs) {
            Ok(step) => step,
            Err(e) => panic!("{row}: Core's step: {e:?}"),
        };
        CarriedState {
            register_set: d32(f["storage_set_id"]),
            genesis,
            device,
            position: at + 1,
            root_prev,
            root: d32(field(f, row, "root")),
            claim_prev: [0x0C; 32],
            claim: crate::storage_cell::entry_digest(d.claim),
            terms: vs::econ_sofi_program::sofi_statement(&step, &root_prev),
            history: [0x0F; 32],
            authority: [0x10; 32],
        }
    }

    /// Each Core-accepted SoFi step, by kind.
    const ACCEPTED: [(&str, vs::econ::SofiKind); 6] = [
        ("a3", vs::econ::SofiKind::Vault),
        ("a4", vs::econ::SofiKind::Escrow),
        ("a5", vs::econ::SofiKind::Escrow),
        ("a6", vs::econ::SofiKind::Setup),
        ("b2", vs::econ::SofiKind::Setup),
        ("b3", vs::econ::SofiKind::Setup),
    ];

    /// Each step Core accepted binds its own carry, and its successor
    /// evidence is taken as a SoFi step's; a token creation's and a faucet
    /// claim's are not.
    #[test]
    fn each_sofi_step_binds_its_own_carry() {
        let f = fields();
        for (row, kind) in ACCEPTED {
            assert_eq!(field(&f, row, "verdict"), b"accepted", "{row}: Core accepted it");
            assert_eq!(bind_to_sofi_step(&carried(&f, row), &objects(&f, row)), Ok(kind), "{row}");
            assert!(carries_sofi_operation(field(&f, row, "successor")), "{row}: a SoFi operation");
        }
        for row in ["a1", "a2", "a7", "b1"] {
            assert!(!carries_sofi_operation(field(&f, row, "successor")), "{row}: no SoFi operation");
        }
    }

    /// Each field the carry is bound to, differing, is refused by name, for
    /// each of the three kinds.
    #[test]
    fn a_sofi_carry_differing_in_each_bound_field_is_refused_by_name() {
        let f = fields();
        let other = [0x5A; 32];
        for (row, _) in ACCEPTED {
            let honest = carried(&f, row);
            let d = objects(&f, row);
            let with = |change: &dyn Fn(&mut CarriedState)| {
                let mut c = honest.clone();
                change(&mut c);
                bind_to_sofi_step(&c, &d)
            };
            let cases: Vec<(&str, Result<vs::econ::SofiKind, CarryRefusal>, CarryRefusal)> = vec![
                ("claim", with(&|c| c.claim = other), CarryRefusal::OtherClaim),
                ("genesis", with(&|c| c.genesis = other), CarryRefusal::OtherClaim),
                ("device", with(&|c| c.device = other), CarryRefusal::OtherClaim),
                ("position", with(&|c| c.position += 1), CarryRefusal::OtherClaim),
                ("register set", with(&|c| c.register_set = other), CarryRefusal::OtherRegisterSet),
                ("root after", with(&|c| c.root = other), CarryRefusal::OtherRoot),
                ("root before", with(&|c| c.root_prev = other), CarryRefusal::OtherRootBefore),
                ("statement", with(&|c| c.terms = other), CarryRefusal::OtherStepStatement),
            ];
            for (what, got, refusal) in cases {
                assert_eq!(got, Err(refusal), "{row}: another {what}");
            }
        }
    }

    /// A carry offered for another step's objects is refused: another SoFi
    /// step's claim is not the one the carry names, and a token creation or
    /// a faucet claim does not decode as a SoFi step.
    #[test]
    fn a_sofi_carry_offered_for_another_step_is_refused_by_name() {
        let f = fields();
        let a3 = carried(&f, "a3");
        assert_eq!(bind_to_sofi_step(&a3, &objects(&f, "a4")), Err(CarryRefusal::OtherClaim));
        assert_eq!(bind_to_sofi_step(&carried(&f, "a6"), &objects(&f, "b2")), Err(CarryRefusal::OtherClaim));
        // A step of another kind under a carry naming its own claim.
        for row in ["a2", "b1"] {
            let d = objects(&f, row);
            let c = CarriedState {
                claim: crate::storage_cell::entry_digest(d.claim),
                genesis: d32(field(&f, row, "genesis")),
                device: d32(field(&f, row, "device")),
                position: position_prev(&f, row) + 1,
                root_prev: d32(field(&f, row, "root_prev")),
                root: d32(field(&f, row, "root")),
                ..a3.clone()
            };
            match bind_to_sofi_step(&c, &d) {
                Err(CarryRefusal::NotACoveredSofiStep(why)) => assert!(why.contains("witness"), "{row}: {why}"),
                other => panic!("{row}: {other:?}"),
            }
        }
        // A SoFi step's objects with another's witness: its roots are not the
        // carry's.
        let mut d = objects(&f, "a3");
        d.witness = field(&f, "a4", "witness");
        assert_eq!(bind_to_sofi_step(&a3, &d), Err(CarryRefusal::OtherRootBefore));
    }

    /// Every step Core refused has no binding carry: the step's own decoding
    /// refuses it, whatever statement a carry gives.
    #[test]
    fn no_sofi_step_core_refused_binds_a_carry() {
        let f = fields();
        let rows: Vec<&str> = std::str::from_utf8(f["rows"]).expect("row names").split(',').collect();
        let mut refused = Vec::new();
        for row in rows.into_iter().filter(|r| r.starts_with("r_")) {
            assert_ne!(field(&f, row, "verdict"), b"accepted", "{row}: Core refused it");
            let d = objects(&f, row);
            let c = CarriedState {
                register_set: d32(f["storage_set_id"]),
                genesis: d32(field(&f, row, "genesis")),
                device: d32(field(&f, row, "device")),
                position: position_prev(&f, row) + 1,
                root_prev: d32(field(&f, row, "root_prev")),
                root: d32(field(&f, row, "root")),
                claim_prev: [0x0C; 32],
                claim: crate::storage_cell::entry_digest(d.claim),
                terms: [0x0E; 32],
                history: [0x0F; 32],
                authority: [0x10; 32],
            };
            refused.push((row, bind_to_sofi_step(&c, &d)));
        }
        let names: Vec<(&str, String)> = refused
            .iter()
            .map(|(row, got)| match got {
                Err(CarryRefusal::NotACoveredSofiStep(why)) => (*row, why.clone()),
                other => panic!("{row}: {other:?}"),
            })
            .collect();
        let expected: Vec<(&str, String)> = [
            ("r_setup_twice", "the witness: Refused(\"a setup inserts a relationship leaf from zero; it never replaces one\")"),
            ("r_setup_foreign", "Refused(\"a setup writes into its own identity's tree\")"),
            ("r_setup_position", "Refused(\"SetupPositionIsNotThePredecessor\")"),
            ("r_setup_root", "Refused(\"the setup's R_T^setup is not the root its own transition produces\")"),
            ("r_vault_root", "Refused(\"the creation record states a genesis root the state does not derive\")"),
            ("r_vault_amounts", "Refused(\"the funded amounts are not the genesis reserves\")"),
            ("r_vault_position", "Refused(\"the creation names a position other than the one it lands at\")"),
            ("r_vault_policy", "Refused(\"the carried market policy is not the one the genesis state commits\")"),
            ("r_vault_pair", "Refused(\"FundingPoliciesNotTheFundedTokens\")"),
            ("r_vault_owner", "Refused(\"a creation debits its own owner's balances\")"),
            ("r_vault_funding", "Refused(\"FundingPoliciesNotTheFundedTokens\")"),
            ("r_vault_unordered", "Refused(\"a market policy that is not canonical authorizes no pair\")"),
            ("r_vault_nontransferable", "Refused(\"FundedTokenNotPermitted\")"),
            ("r_escrow_reserve_b", "Refused(\"an escrow creation funds a non-zero stake in reserve_a and nothing else\")"),
            ("r_escrow_terms", "Refused(\"the carried terms are not the object all three of the genesis state's slots name\")"),
            ("r_escrow_token", "Refused(\"a balance mutation outside the operation's legs\")"),
        ]
        .into_iter()
        .map(|(row, why)| (row, why.to_string()))
        .collect();
        assert_eq!(names, expected, "each step Core refused, refused by name");
    }

    /// Each leg's `T` is the one the accepted genesis holds: a genesis
    /// holding none is refused at its leg, never skipped, and a W naming
    /// another `T` than the one held is refused at that leg.
    #[test]
    fn a_legs_creation_is_the_owners_carry_statement_held_with_its_genesis() {
        use crate::sofi::lineage::AcceptedVaultGenesis;
        let c = crate::sofi::lineage::genesis_acceptance::valid();
        let preimage = crate::sofi::wire::VaultGenesisPreimage::decode(&c.preimage_bytes)
            .expect("a genesis preimage");
        let without =
            AcceptedVaultGenesis::of_preimage_for_test(preimage, crate::ccb::state::MarketPolicy::beta_constant_product([0x60; 32], [0x61; 32]).expect("a market"));
        let (t1, t2) = ([0x71; 32], [0x72; 32]);
        let with1 = without.clone().with_owner_statement(t1);
        let with2 = without.clone().with_owner_statement(t2);
        assert_eq!(owner_statements(&[&with1, &with2]), Ok(vec![t1, t2]));
        assert_eq!(owner_statements(&[&without]), Err(CarryRefusal::OtherCreation { leg: 0 }));
        assert_eq!(owner_statements(&[&with1, &without]), Err(CarryRefusal::OtherCreation { leg: 1 }));

        let pinned = [0x5E; 32];
        let w = |creations| ConditionalWitness { pinned_set: pinned, creations };
        assert_eq!(bind_leg_creations(&w([t1, D32::default()]), &[t1]), Ok(()));
        assert_eq!(bind_leg_creations(&w([t1, t2]), &[t1, t2]), Ok(()));
        assert_eq!(
            bind_leg_creations(&w([[0x99; 32], D32::default()]), &[t1]),
            Err(CarryRefusal::OtherCreation { leg: 0 })
        );
        assert_eq!(
            bind_leg_creations(&w([t1, [0x99; 32]]), &[t1, t2]),
            Err(CarryRefusal::OtherCreation { leg: 1 })
        );
        assert_eq!(
            bind_leg_creations(&w([t1, t2]), &[t1]),
            Err(CarryRefusal::OtherCreation { leg: 1 })
        );
        assert_eq!(bind_leg_creations(&w([t1, D32::default()]), &[]), Err(CarryRefusal::OtherCreation { leg: 0 }));
    }
}

#[cfg(test)]
mod after_resolved_tests {
    //! The trader's payment after a resolved SoFi position, bound to the
    //! carry it is accepted through (`sofi_after_resolved.bin`, vendored with
    //! the economic engine from research/reserve_vectors at feat/sofi-proofs
    //! 53ace6dc6): the routes' trader T pays O 1,000 of O's token at q + 1
    //! after k_route (q 5), r_a_wins and s_a_win (q 8), each payment built by
    //! Core's producer and accepted by Core from the state kept at P with q
    //! resolved natively, and again from the state kept at q. The carry is a
    //! second-program carry whose parent is the discharged conditional carry
    //! at q (the second program verifies it inside its recursion, research
    //! build `sofi_trader_tests::pay_after`): it names q's claim as the
    //! conditional carry names it, by the cell-entry id of the 0x007A bytes
    //! K_root(q) holds, and its root before is the root q selected.
    use super::*;
    use std::collections::BTreeMap;

    const VECTOR: &[u8] =
        include_bytes!("../../../../../research/leanvm_econ/vectors/sofi_after_resolved.bin");
    const ROWS: [&str; 3] = ["k_route_pay", "r_a_wins_pay", "s_a_win_pay"];

    type Fields = BTreeMap<&'static str, &'static [u8]>;

    fn fields() -> Fields {
        vs::econ::vector_fields(VECTOR).expect("Core's vector")
    }

    fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
        match f.get(format!("{row}_{name}").as_str()) {
            Some(value) => value,
            None => panic!("no {row}_{name}"),
        }
    }

    fn d32(bytes: &[u8]) -> D32 {
        bytes.try_into().expect("32 bytes")
    }

    fn u64_of(bytes: &[u8]) -> u64 {
        u64::from_be_bytes(bytes.try_into().expect("a position"))
    }

    fn objects(f: &Fields, row: &str) -> DebitObjects<'static> {
        DebitObjects {
            network: f["network"],
            claim: field(f, row, "claim"),
            manifest: field(f, row, "manifest"),
            witness: field(f, row, "witness"),
            successor: field(f, row, "successor"),
            authority: field(f, row, "authority"),
        }
    }

    /// What the honest carry of the payment states: T's register at q + 1,
    /// the root q selected before it and the payment's root after, q's claim
    /// as the conditional parent names it (the cell-entry id of the bytes
    /// K_root(q) holds), the payment's claim, and the credit terms its own
    /// objects give.
    fn carried(f: &Fields, row: &str) -> CarriedState {
        let d = objects(f, row);
        let (genesis, device) = (d32(field(f, row, "genesis")), d32(field(f, row, "device")));
        let root_prev = d32(field(f, row, "root_prev"));
        let q = u64_of(field(f, row, "position_prev"));
        let inputs = vs::econ::StepInputs {
            network: d.network,
            storage_set_id: d32(f["storage_set_id"]),
            genesis,
            device,
            position_prev: q,
            root_prev,
            claim: d.claim,
            manifest: d.manifest,
            witness: d.witness,
            successor: d.successor,
            authority: d.authority,
        };
        let step = match vs::econ::debit_step_unsigned(&inputs) {
            Ok(step) => step,
            Err(e) => panic!("{row}: Core's step: {e:?}"),
        };
        CarriedState {
            register_set: d32(f["storage_set_id"]),
            genesis,
            device,
            position: q + 1,
            root_prev,
            root: d32(field(f, row, "root")),
            claim_prev: crate::storage_cell::entry_digest(field(f, row, "q_claim")),
            claim: crate::storage_cell::entry_digest(d.claim),
            terms: vs::econ_program::credit_terms(&step, q, &root_prev),
            history: [0x0F; 32],
            authority: [0x10; 32],
        }
    }

    /// Each payment Core accepted after a resolved position binds the carry
    /// that states it.
    #[test]
    fn a_payment_after_a_resolved_position_binds_its_carry() {
        let f = fields();
        assert_eq!(f["rows"], ROWS.join(",").as_bytes());
        for row in ROWS {
            assert_eq!(field(&f, row, "kind"), b"debit", "{row}");
            assert_eq!(field(&f, row, "verdict"), b"accepted", "{row}");
            assert_eq!(bind_to_debit(&carried(&f, row), &objects(&f, row)), Ok(()), "{row}");
        }
    }

    /// A carry differing from the payment in any field it is bound to is
    /// refused by that field's name.
    #[test]
    fn a_payment_carry_differing_in_each_bound_field_is_refused_by_name() {
        let f = fields();
        for row in ROWS {
            let honest = carried(&f, row);
            let other = [0xEE; 32];
            let with = |change: &dyn Fn(&mut CarriedState)| {
                let mut c = honest.clone();
                change(&mut c);
                bind_to_debit(&c, &objects(&f, row))
            };
            let got = vec![
                with(&|c| c.claim = other),
                with(&|c| c.genesis = other),
                with(&|c| c.device = other),
                with(&|c| c.position += 1),
                with(&|c| c.register_set = other),
                with(&|c| c.root_prev = other),
                with(&|c| c.root = other),
                with(&|c| c.terms = other),
            ];
            let want = vec![
                Err(CarryRefusal::OtherClaim),
                Err(CarryRefusal::OtherClaim),
                Err(CarryRefusal::OtherClaim),
                Err(CarryRefusal::OtherClaim),
                Err(CarryRefusal::OtherRegisterSet),
                Err(CarryRefusal::OtherRootBefore),
                Err(CarryRefusal::OtherRoot),
                Err(CarryRefusal::OtherSourceFact),
            ];
            assert_eq!(got, want, "{row}");
            // Another payment's objects under this payment's carry.
            let next = ROWS[(ROWS.iter().position(|r| *r == row).expect("a row") + 1) % ROWS.len()];
            assert_eq!(
                bind_to_debit(&honest, &objects(&f, next)),
                Err(CarryRefusal::OtherClaim),
                "{row} carry, {next} objects"
            );
        }
    }

    /// How q's claim is named on each side. The conditional carry, and the
    /// payment's carry after it, name it by the cell-entry id of the exact
    /// 0x007A bytes K_root(q) holds (the third program's
    /// `sofi_claim_program::resolve`, `h(cell-entry || 0 || bytes)`, Core's
    /// `storage_cell::entry_digest`); Core accepts at q the claim `C_q =
    /// derive::resolution_claim(P, F)` decoded from those bytes, keeps it as
    /// `ParentClaimRef::Conditional { fulfillment_id }`, recognizes it at the
    /// cell by `entry_digest(CCB(C_q))` and references it by
    /// `claim_ref(CCB(C_q))`. The three digests are of two byte strings (the
    /// authorized pair F ‖ P, and the derived C_q), so none is computed from
    /// another, nor from the fulfillment id alone: they are tied only through
    /// the bytes at K_root(q).
    #[test]
    fn q_is_named_by_the_entry_id_of_the_bytes_at_its_root_cell() {
        use crate::economic::claim_envelope::{
            decode_registered_economic_claim, RegisteredEconomicClaim,
        };
        let f = fields();
        for row in ROWS {
            let bytes = field(&f, row, "q_claim");
            let carried = carried(&f, row);
            assert_eq!(
                carried.claim_prev,
                vs::reference::h(vs::econ::TAG_CELL_ENTRY, &[bytes]),
                "{row}: the third program's claim id is Core's cell-entry id"
            );
            let RegisteredEconomicClaim::ConditionalSofi(c_q) =
                decode_registered_economic_claim(bytes).expect("Core decodes q's claim")
            else {
                panic!("{row}: q holds no conditional claim");
            };
            let q = u64_of(field(&f, row, "position_prev"));
            assert_eq!((c_q.genesis, c_q.device_id, c_q.position), (carried.genesis, carried.device, q));
            assert_eq!(c_q.realize_root, carried.root_prev, "{row}: q realized");
            let derived = c_q.encode();
            assert_eq!(
                crate::sofi::derive::claim_ref(&derived),
                d32(field(&f, row, "q_claim_id")),
                "{row}: the claim Core accepted at q"
            );
            let identity = crate::storage_cell::entry_digest(&derived);
            assert_ne!(identity, carried.claim_prev, "{row}");
            assert_ne!(crate::sofi::derive::claim_ref(&derived), carried.claim_prev, "{row}");
            assert_ne!(c_q.fulfillment_id, carried.claim_prev, "{row}");
        }
    }

    /// A conditional carry record is refused by name when its bytes are not
    /// one: another record's magic, cut short, bytes past its W, a W that is
    /// not a pinned set and two creations, claims that do not decode.
    #[test]
    fn bytes_that_are_no_conditional_carry_record_are_refused_by_name() {
        let field = |b: &[u8]| {
            let mut out = (b.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(b);
            out
        };
        let record = |node: &[u8], w: &[u8], tail: &[u8]| {
            let mut r = CONDITIONAL_CARRY_RECORD_MAGIC.to_vec();
            r.extend(field(node));
            r.extend(field(w));
            r.extend_from_slice(tail);
            r
        };
        let mut node = field(b"claims");
        node.extend(field(b"proof"));
        let refused = |why: &str| Err(CarryRefusal::NotACarryRecord(why.into()));
        let mut v2 = CARRY_RECORD_MAGIC.to_vec();
        v2.extend(field(&node));
        let got = [
            decode_conditional_carry_record(&v2).map(|_| ()),
            decode_conditional_carry_record(CONDITIONAL_CARRY_RECORD_MAGIC).map(|_| ()),
            decode_conditional_carry_record(&record(&node, &[0; 96], b"x")).map(|_| ()),
            decode_conditional_carry_record(&record(&node, &[0; 64], b"")).map(|_| ()),
            decode_conditional_carry_record(&record(&node, &[0; 96], b"")).map(|_| ()),
        ];
        assert_eq!(
            got,
            [
                refused("its leading bytes are not a conditional carry record's"),
                refused("the record is cut short"),
                refused("the record has bytes past its W"),
                refused("the record's W is not a pinned set and two creations"),
                refused("the carry's claims do not decode"),
            ]
        );
        // A second-program carry record offered as a conditional one, and the
        // other way round, is refused by its magic.
        assert_eq!(
            verified_conditional_carry(&v2, &[1; 32], &[2; 32], 5).map(|_| ()),
            refused("its leading bytes are not a conditional carry record's")
        );
        assert_eq!(
            verified_carry(&record(&node, &[0; 96], b""), &[1; 32], &[2; 32], 5).map(|_| ()),
            refused("its leading bytes are not a carry record's")
        );
    }
}
