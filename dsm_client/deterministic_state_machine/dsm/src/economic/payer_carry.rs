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
/// Fiat-Shamir digest of its bytecode. Re-pinned from 37f44486... to the
/// program vendored from feat/reserve-lineage-carry 0e41dedca, which proves a
/// faucet claim at any position, transfers, credits and burns of any token,
/// and token creation with its anchored policy, so that every step kind a
/// payer's lineage holds outside SoFi has a carry.
pub const ECON_PROGRAM_IV: &str = "cec73ac17f80872987c7b8b58e727d4ded36681634f9c8b0cafdb4f0002d5890";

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

/// The tag of a computed escrow leg's outcome element (E64), as the
/// conditional carry folds it into its link products.
const TAG_OUTCOME_ELEMENT: u8 = 64;

/// The most bytes a computed escrow label takes in the outcome element: four
/// cells.
const OUTCOME_LABEL_MAX: usize = 64;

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
    /// The parent's root, `C_q`'s void root.
    pub root_prev: D32,
    /// The root after: `C_q`'s realize root for a realized position.
    pub root: D32,
    /// P's parent digest.
    pub claim_prev: D32,
    /// The ladder's anchor.
    pub proof_prev: D32,
    /// The exercise's cell-entry id.
    pub operation: D32,
    /// W, the legs' vaults' creations digest.
    pub witness: D32,
    /// The parent's history root.
    pub anchors: D32,
    /// F's identity, the fulfillment `C_q` names.
    pub manifest: D32,
    /// The authority fact.
    pub authority: D32,
    /// The legs' creations chain's link products, cells 26 and 27: the
    /// product of `(z + terms element)` over the computed legs, then the
    /// product of `(z + outcome element)` (E64), `(z, al)` F's identity's
    /// two cells.
    pub parent: D32,
    pub proof: D32,
    /// The cell-entry id of the claim at `K_root(G, DevID, q)`.
    pub claim: D32,
    pub owed: D32,
    /// The history root with q's leaf written.
    pub history: D32,
    pub keys: D32,
}

/// One computed escrow leg as Core's native resolution read it when it
/// resolved the position (`read_release_cells` -> `read_computed_cells`):
/// the leg's vault, the release's outcome, and what Core read at the vault's
/// start and match cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedLegReading<'a> {
    pub vault: D32,
    /// The label the release is released along.
    pub outcome: &'a [u8],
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
    /// The leg as `read` reads it: the start cell's key and the entry ids of
    /// the exact bytes the read holds at each cell. A start cell holding
    /// nothing, or a match cell read and holding nothing, is no reading a
    /// release was resolved on: refused.
    pub fn of(
        vault: D32,
        outcome: &'a [u8],
        read: &crate::sofi::computed::ComputedCellRead,
    ) -> Result<Self, CarryRefusal> {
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
            start_key: *read.start().key(),
            start_entry: crate::storage_cell::entry_digest(start),
            match_entry,
        })
    }
}

/// What Core's native resolution of the conditional position established,
/// which the conditional carry is bound to: the payer's coordinate, `C_q`
/// as Core read it at `K_root(q)` with that claim's cell-entry id, the root
/// the resolution selected, and each computed escrow leg's cells as it read
/// them.
pub struct ConditionalReading<'a> {
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub held: &'a crate::sofi::wire::SofiResolutionClaim,
    pub claim_entry: D32,
    pub selected_root: D32,
    pub computed: &'a [ComputedLegReading<'a>],
}

/// The product of the computed legs' `(z + E64)` as cell 27 states it (one
/// with no computed leg), from Core's own readings, as its sixteen bytes.
/// E64, a computed leg's outcome element, is folded as the third program
/// folds it (`sofi_carry_program::outcome_element`): Horner in `al` over its
/// tag, the leg's vault, the label (four cells and g^len), `K_start`, and the
/// start's and the match's entry ids; `(z, al)` are F's identity's two cells.
/// A label longer than four cells is stated by no carry: refused.
fn computed_cells_product(
    fulfillment_id: &D32,
    computed: &[ComputedLegReading<'_>],
) -> Result<[u8; 16], CarryRefusal> {
    use vs::program::{cell, cells, gp};
    let (z, al) = (cell(&fulfillment_id[..16]), cell(&fulfillment_id[16..]));
    let small = |v: u8| {
        let mut b = [0u8; 16];
        b[0] = v;
        cell(&b)
    };
    let mut product = small(1);
    for leg in computed {
        if leg.outcome.len() > OUTCOME_LABEL_MAX {
            return Err(CarryRefusal::OtherComputedCells);
        }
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
        let element = e.iter().rev().fold(small(0), |acc, &x| acc * al + x);
        product *= z + element;
    }
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&product.c0.to_le_bytes());
    out[8..].copy_from_slice(&product.c1.to_le_bytes());
    Ok(out)
}

/// A conditional carry's statement bound to what Core's native resolution of
/// the position has just established (DSM Amendment A14: the position is
/// resolved natively from its own parent; nothing here reads storage or
/// resolves anything):
///
/// - a conditional carry (mark 18) owing nothing;
/// - of the payer's genesis, device and position, and `C_q` of the same;
/// - naming the claim Core read at `K_root(q)` (its cell-entry id) and the
///   fulfillment `C_q` names;
/// - from `C_q`'s void root to the root the resolution selected, which is
///   `C_q`'s realize root or its void root;
/// - its E64 product (cell 27) the one Core's readings of each computed leg's
///   start and match cells give: `K_start`, the entry ids of the bytes Core
///   read there, the vault and the release's outcome.
///
/// Every mismatch is refused by name. The proof itself is the third
/// program's verifier's, checked before this.
pub fn bind_to_conditional(
    s: &ConditionalCarryStatement,
    n: &ConditionalReading<'_>,
) -> Result<(), CarryRefusal> {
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
    if s.parent[16..] != computed_cells_product(&held.fulfillment_id, n.computed)? {
        return Err(CarryRefusal::OtherComputedCells);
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

#[cfg(test)]
mod conditional_tests {
    //! The conditional carry's binding over the SoFi ladder's realized
    //! releases (`research/reserve_vectors/vectors/sofi_release_keyed.bin` on
    //! feat/sofi-proofs 718b785a5, Core-built: r_a_wins, r_b_wins, r_void,
    //! r_b_wins_x over keyed owner O's computed escrow vault o6). Each row's
    //! values were read from the vector's Core objects: `C_q`'s fields and
    //! the claim's cell-entry id from the 0x007A claim, the occupants' entry
    //! ids from the exact bytes Core read at the start and match cells, and
    //! the link products from the third program's Rust reference
    //! (`sofi_carry_program::links`) over those occupants and the vault's
    //! terms, as the carry states them.
    use super::*;
    use crate::sofi::wire::SofiResolutionClaim;

    struct Row {
        name: &'static str,
        genesis: &'static str,
        device: &'static str,
        position: u64,
        fulfillment: &'static str,
        realize: &'static str,
        void: &'static str,
        claim: &'static str,
        vault: &'static str,
        label: &'static [u8],
        k_match: &'static str,
        k_start: &'static str,
        start_entry: &'static str,
        match_entry: &'static str,
        links: &'static str,
    }

    const ROWS: [Row; 4] = [
        Row {
            name: "r_a_wins",
            genesis: "1111111111111111111111111111111111111111111111111111111111111111",
            device: "96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780",
            position: 6,
            fulfillment: "7d319f8193d09baa1a707d559e0e4c00b1acf664886a17ddd14345a8afcdb910",
            realize: "87528e8f58a5e46bea64d417a1b2d0bc5dd72c02f6f2e399f116e230e60e84c0",
            void: "8e0b7831f693f55629b14b2463c82442c4f11bdc7364a10fff5920bb6e899070",
            claim: "1739743e04d3029da5da0dbf80e086b54e4384c8d5376c742ec401f6bef3454e",
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            label: b"a-wins",
            k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
            k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
            start_entry: "e9bb6cc8264cddcc5fe06d912fb5257a8b6b599e27385af8cf355b288e6158ca",
            match_entry: "b20b43a6070a23581595c5d13ba96806ee353d29f071019e414963349b987c9c",
            links: "a81400613eab7f56f72360c6b6809a37a751e41dc423a96af20e4192a2b8f20c",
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
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            label: b"b-wins",
            k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
            k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
            start_entry: "e9bb6cc8264cddcc5fe06d912fb5257a8b6b599e27385af8cf355b288e6158ca",
            match_entry: "a24854f9980396572165b9531aaeea6e3da67e86626bc1e4141185b83fa412a1",
            links: "5f12983fba02966d54f546ebc71a2897846556146937ff7bfd06a485ea62d0d0",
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
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            label: b"void",
            k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
            k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
            start_entry: "db64c58200d4fe8d16ef608e229fae9d78bef3c33fd25842ea7e43f3c602feaa",
            match_entry: "0000000000000000000000000000000000000000000000000000000000000000",
            links: "3220a6799d8ac5613635b0e8e7af08e45aacf61c8c37e3f927cbc1944d187537",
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
            vault: "3d79eb013a90186ac8747c0d7b0515bd4f37ecd8e6ab0df908633713bfa91d45",
            label: b"b-wins",
            k_match: "d9ac56bb871f07b30e5f01a2e2a81b061b0827f4170d675af29e5a6d400ac651",
            k_start: "843238863ebb254c7dd03c7f1888c45818271ead506f1c4e01ae5cc96b675f26",
            start_entry: "e9bb6cc8264cddcc5fe06d912fb5257a8b6b599e27385af8cf355b288e6158ca",
            match_entry: "343644a445d847924b6c082f4549bc532ae9d3ba91a7b0efee8a0a7b0c541666",
            links: "5f12983fba02966d54f546ebc71a2897be10d68aeb690398e13e019c74156a23",
        },

    ];

    fn d32(hex: &str) -> D32 {
        (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
            .collect::<Vec<u8>>()
            .try_into()
            .expect("32 bytes")
    }

    /// The row's match cell entry: none after a Withdraw (the vector's zeros).
    fn match_entry(r: &Row) -> Option<D32> {
        (r.match_entry.bytes().any(|c| c != b'0')).then(|| d32(r.match_entry))
    }

    /// `C_q` as Core read it at the row's `K_root(q)`.
    fn held(r: &Row) -> SofiResolutionClaim {
        SofiResolutionClaim {
            genesis: d32(r.genesis),
            device_id: d32(r.device),
            position: r.position,
            fulfillment_id: d32(r.fulfillment),
            realize_root: d32(r.realize),
            void_root: d32(r.void),
        }
    }

    /// The computed leg as Core read it: `K_start` derived here by Core from
    /// the vault's `K_match`.
    fn leg(r: &Row) -> ComputedLegReading<'static> {
        ComputedLegReading {
            vault: d32(r.vault),
            outcome: r.label,
            start_key: crate::sofi::computed::start_cell_key(&d32(r.k_match)),
            start_entry: d32(r.start_entry),
            match_entry: match_entry(r),
        }
    }

    /// The carry's statement as the third program writes it for the row
    /// (`sofi_carry_program::statement`, realized, owing nothing once the
    /// ladder discharges): the fields this binding reads. The rest are the
    /// third program's own comparisons or other acceptance checks'.
    fn statement(r: &Row) -> ConditionalCarryStatement {
        ConditionalCarryStatement {
            mark: SOFI_CARRY_MARK,
            genesis: d32(r.genesis),
            device: d32(r.device),
            position: r.position,
            root_prev: d32(r.void),
            root: d32(r.realize),
            manifest: d32(r.fulfillment),
            parent: d32(r.links),
            claim: d32(r.claim),
            ..ConditionalCarryStatement::default()
        }
    }

    fn bind(
        s: &ConditionalCarryStatement,
        held: &SofiResolutionClaim,
        claim_entry: D32,
        selected_root: D32,
        computed: &[ComputedLegReading<'_>],
    ) -> Result<(), CarryRefusal> {
        bind_to_conditional(
            s,
            &ConditionalReading {
                genesis: held.genesis,
                device: held.device_id,
                position: held.position,
                held,
                claim_entry,
                selected_root,
                computed,
            },
        )
    }

    /// An honest conditional carry binds to Core's readings of each realized
    /// release: `C_q`, its claim's entry id, the selected realize root, and
    /// the computed leg's start and match cells.
    #[test]
    fn a_conditional_carry_binds_to_cores_readings_of_the_ladders_releases() {
        // The readings' digests are Core's: its cell-entry id and K_start are
        // the functions the third program states them with.
        assert_eq!(
            crate::storage_cell::entry_digest(b"occupant"),
            vs::reference::h(vs::econ::TAG_CELL_ENTRY, &[b"occupant"])
        );
        for r in &ROWS {
            assert_eq!(leg(r).start_key, d32(r.k_start), "{}: Core's K_start", r.name);
            let c = held(r);
            assert_eq!(
                bind(&statement(r), &c, d32(r.claim), c.realize_root, &[leg(r)]),
                Ok(()),
                "{}",
                r.name
            );
        }
    }

    /// A conditional carry differing from Core's readings in any bound field,
    /// or Core reading another cell value than the carry states, is refused,
    /// each by its own name.
    #[test]
    fn a_conditional_carry_differing_in_each_bound_field_is_refused_by_name() {
        let other = [0xEE; 32];
        for r in &ROWS {
            let c = held(r);
            let honest = statement(r);
            let claim = d32(r.claim);
            let mut refused = Vec::new();
            let with = |f: &dyn Fn(&mut ConditionalCarryStatement)| {
                let mut s = honest;
                f(&mut s);
                s
            };
            let statements = [
                with(&|s| s.mark = 19),
                with(&|s| s.owed = [1; 32]),
                with(&|s| s.genesis = other),
                with(&|s| s.device = other),
                with(&|s| s.position += 1),
                with(&|s| s.claim = other),
                with(&|s| s.manifest = other),
                with(&|s| s.root_prev = other),
                with(&|s| s.root = c.void_root),
                with(&|s| s.parent[16] ^= 1),
            ];
            for s in &statements {
                refused.push(bind(s, &c, claim, c.realize_root, &[leg(r)]).expect_err(r.name));
            }
            // Core read other values at the computed leg's cells.
            let readings = [
                ComputedLegReading { start_entry: other, ..leg(r) },
                // Another occupant at the match cell.
                ComputedLegReading { match_entry: Some(other), ..leg(r) },
                // The match cell unread where the carry states an occupant,
                // or read where it states none.
                ComputedLegReading {
                    match_entry: match match_entry(r) {
                        Some(_) => None,
                        None => Some(d32(r.start_entry)),
                    },
                    ..leg(r)
                },
                ComputedLegReading { start_key: other, ..leg(r) },
                ComputedLegReading {
                    outcome: if r.label == b"void" { b"a-wins" } else { b"void" },
                    ..leg(r)
                },
                ComputedLegReading { vault: other, ..leg(r) },
            ];
            for l in readings {
                refused.push(bind(&honest, &c, claim, c.realize_root, &[l]).expect_err(r.name));
            }
            // Core read no computed leg, or the same one twice.
            refused.push(bind(&honest, &c, claim, c.realize_root, &[]).expect_err(r.name));
            refused.push(
                bind(&honest, &c, claim, c.realize_root, &[leg(r), leg(r)]).expect_err(r.name),
            );
            // The resolution selected a root that is not C_q's.
            refused.push(bind(&honest, &c, claim, other, &[leg(r)]).expect_err(r.name));
            // C_q read of another position than the payer's.
            let shifted = SofiResolutionClaim { position: c.position + 1, ..c };
            refused.push(
                bind_to_conditional(
                    &honest,
                    &ConditionalReading {
                        genesis: c.genesis,
                        device: c.device_id,
                        position: c.position,
                        held: &shifted,
                        claim_entry: claim,
                        selected_root: c.realize_root,
                        computed: &[leg(r)],
                    },
                )
                .expect_err(r.name),
            );
            assert_eq!(
                refused,
                [
                    CarryRefusal::NotAConditionalCarry("it states mark 19".into()),
                    CarryRefusal::OwesFacts,
                    CarryRefusal::OtherRegister,
                    CarryRefusal::OtherDevice,
                    CarryRefusal::OtherPosition { carry: r.position + 1, debit: r.position },
                    CarryRefusal::OtherClaim,
                    CarryRefusal::OtherFulfillment,
                    CarryRefusal::OtherRootBefore,
                    CarryRefusal::OtherRoot,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherComputedCells,
                    CarryRefusal::OtherRoot,
                    CarryRefusal::OtherClaim,
                ],
                "{}",
                r.name
            );
        }
    }
}
