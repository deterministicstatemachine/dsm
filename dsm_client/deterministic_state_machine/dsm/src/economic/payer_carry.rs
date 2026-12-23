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
//! Core decodes a carry, checks the engine's version and the program's digest
//! against the pins here, and verifies the proof. A realized trade's carry is
//! the trade's own proof, the one its vaults' records are of
//! (`sofi::vault_proof`): there is one engine and one program.

use econ_aggregation::{AggregateProof, EconomicClaims, EconomicKind, EconomicStatement, GuestVersion};
use econ_vault_step as vs;
pub use econ_vault_step::econ_origin::Creation;
use econ_vault_step::econ_origin::{trade_digest, Origins};

/// A carry record's leading bytes, what it is and its layout's version; the
/// carry follows, length-prefixed.
pub const CARRY_RECORD_MAGIC: &[u8] = b"DSM/economic-proof/carry-record/v2";
/// The engine's version. The same engine proves a trade's vault steps.
pub const ECON_ENGINE_TAG: &[u8] = b"leanvm-e1";
/// The economic program (the narrowed carry's) under the economic engine: the
/// Fiat-Shamir digest of its bytecode. Re-pinned from a244922e... for the
/// schema-3 claim (field 10, `parent_claim_ref`), which the merge checks is
/// the step's claim before; then from 559f564a... for a payment's one proof
/// (step, merge, successor read and discharge in one trace); then from
/// 4c45500a... (through 602d6e39...) for the step node taking no debit: a
/// debit or a burn is that one proof alone, its successor evidence read in
/// one segment, its authority inherited from its parent carry; then from
/// 307af8f1... for the step routine with no debit arm (a credit or a faucet
/// claim); then from 522769... for the merge refusing a debit outside a
/// payment; then from 09cb6a52... for a payment's carried token policy read
/// as hashed bytes, not parsed (Core checks whether the token may move);
/// then from 9cdc201b... for no read but a payment's stating a debit's fact
/// (no debit or burn successor leaf); then from c7a1fd5a... for one proof
/// per transition: a credit, a faucet claim, a creation and a SoFi step
/// each one proof like a payment (a credit's payer carry and a faucet
/// claim's RC_n its second child), RC_n one proof, no authority read and no
/// device signature in any proof; then from 0d2d2b70... for every run no
/// read takes (and the claim's S1 in the claim id) entering its digests as
/// its whole chunks' chaining values, so evidence of every length the store
/// holds is one proof; then from 7ce55110... for the proof programs no
/// transition runs removed (the successor and release reads one segment
/// each, no carried policy's parse); then from 60317637... for a resolved
/// SoFi position's one proof over its parent carry (`C_q` hashed to the
/// claim entry, P naming the parent, Void the parent's root, Realized P's
/// realize root, for a swap of any number of legs, a close and a release);
/// its settlement, verdicts, F's signature and the vault side are Core's;
/// then from 82188860... for a realized position being its trade's own proof:
/// `E` opened once, the settlement and the trader's write set held to the
/// vault steps proven beside them, the balances before covering the trade,
/// and P's realize root the root that write set gives. A position with no
/// vault step is Void; then from dffd40fd... for a vault's first trade being
/// proven over the carry of the vault's creation, and every trade's position
/// naming its vaults' creations.
pub const ECON_PROGRAM_IV: &str =
    "d4bf889b7fb4db18f16ad691ee1d7f94016c75cc9a6a5ee204b3cc948c9db1f5";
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
    /// The payer did not include the claim its carry names one position before,
    /// so nothing says whether the step stands on a trade.
    ParentClaimNotIncluded,
    /// The step stands on what a SoFi trade paid, and the trade's finalization
    /// at the vaults' cells is not included, or is not that trade's.
    TradeNotFinalized { position: u64 },
    /// The step stands on what a SoFi trade paid, and that a vault of the
    /// trade was created is not shown: the trade's proof names other creations
    /// than the included ones, or one is not final at its owner's cell.
    VaultNotCreated { position: u64 },
    /// The carry does not continue the state this check proved of the payer.
    NotTheProvedHead(String),
    /// Every candidate under the payer's locator was refused, each for its
    /// own reason.
    NoneBinds(Vec<CarryRefusal>),
}

impl core::fmt::Display for CarryRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Missing => write!(f, "no carry is published for the payer's position"),
            Self::EngineNotPinned(why) => {
                write!(f, "the economic engine is not the pinned one: {why}")
            }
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
                write!(
                    f,
                    "the step is not a transfer debit or a burn the carry covers: {why}"
                )
            }
            Self::NotACoveredCreation(why) => {
                write!(
                    f,
                    "the step is not a token creation the carry covers: {why}"
                )
            }
            Self::NotACoveredFaucet(why) => {
                write!(f, "the step is not a faucet claim the carry covers: {why}")
            }
            Self::NotACoveredSofiStep(why) => {
                write!(
                    f,
                    "the step is not a single-root SoFi step the carry covers: {why}"
                )
            }
            Self::OtherStepStatement => write!(
                f,
                "the carry's step statement is not the one the step's own objects give"
            ),
            Self::OtherSourceFact => {
                write!(
                    f,
                    "the carry's source fact is not the one the debit's terms give"
                )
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
            Self::ParentClaimNotIncluded => write!(
                f,
                "the claim the carry names one position before is not included with it"
            ),
            Self::TradeNotFinalized { position } => write!(
                f,
                "the step stands on the trade at position {position}, and no finalization of \
                 that trade at its vaults' cells is included"
            ),
            Self::VaultNotCreated { position } => write!(
                f,
                "the step stands on the trade at position {position}, and its vaults' creations \
                 are not shown final"
            ),
            Self::NotTheProvedHead(why) => {
                write!(
                    f,
                    "the carry does not continue the state this check proved of the payer: {why}"
                )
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

/// What a payer includes with its carry past the register's first position: the
/// claim its step stands on and, where that claim is a SoFi trade whose result
/// the step stands on, what shows the trade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandsOn {
    pub claim: Vec<u8>,
    pub trade: Option<StandsOnTrade>,
}

/// What shows the trade a step stands on: that its vaults' cells took it, and
/// that its vaults were created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandsOnTrade {
    /// The finalization made for the trade at each vault's cell, in `P`'s leg
    /// order.
    pub finalization: Vec<Vec<crate::route_chain::ChainSlot>>,
    /// The trade's step statement, which the carry names by its digest and
    /// which names the vaults' creations.
    pub step: EconomicStatement,
    /// Each vault's creation, in the trade's hops' order.
    pub creations: Vec<CreatedVault>,
}

/// A vault's creation as its owner's register holds it, and the finalization
/// made for the claim there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedVault {
    pub creation: Creation,
    pub finalization: Vec<crate::route_chain::ChainSlot>,
}

/// A trade's vaults' creations in the order its proof names them, from the same
/// creations in any order; `None` when the step names others.
pub fn in_proven_order(
    step: &EconomicStatement,
    mut creations: Vec<CreatedVault>,
) -> Option<Vec<CreatedVault>> {
    let named = |vaults: &[CreatedVault]| origins_of(vaults).map(|o| trade_digest(&o));
    if named(&creations) != Some(step.origin) {
        creations.reverse();
    }
    (named(&creations) == Some(step.origin)).then_some(creations)
}

/// The creations' digests as a trade's proof names them; `None` for more
/// vaults than a proof steps, or none.
fn origins_of(creations: &[CreatedVault]) -> Option<Origins> {
    let mut origins = Origins::default();
    if creations.is_empty() || creations.len() > TRADE_VAULTS {
        return None;
    }
    for (slot, vault) in origins.iter_mut().zip(creations) {
        *slot = vault.creation.digest();
    }
    Some(origins)
}

/// The most vaults one trade's proof steps.
const TRADE_VAULTS: usize = econ_aggregation::VAULT_SLOTS;

impl StandsOnTrade {
    /// The creations the trade's proof was made over, where the ones included
    /// are those: the step is the one `carried` names, and it names these.
    pub fn proven_creations(&self, carried: &CarriedState) -> Option<&[CreatedVault]> {
        let origins = origins_of(&self.creations)?;
        (econ_aggregation::stated_digest(&self.step) == carried.proof_prev
            && self.step.origin == trade_digest(&origins))
        .then_some(self.creations.as_slice())
    }
}

/// One four-byte big-endian length-prefixed field.
fn field(bytes: &[u8]) -> Vec<u8> {
    [&(bytes.len() as u32).to_be_bytes()[..], bytes].concat()
}

/// A completion proof's slots, each length-prefixed.
pub fn encode_slots(slots: &[crate::route_chain::ChainSlot]) -> Vec<u8> {
    use prost::Message;
    slots
        .iter()
        .flat_map(|slot| field(&slot.to_proto().encode_to_vec()))
        .collect()
}

/// What [`encode_slots`] encoded.
pub fn decode_slots(mut bytes: &[u8]) -> Option<Vec<crate::route_chain::ChainSlot>> {
    use prost::Message;
    let mut slots = Vec::new();
    while !bytes.is_empty() {
        let Ok(slot) = crate::types::proto::ChainSlotV1::decode(take(&mut bytes)?) else {
            return None;
        };
        slots.push(crate::route_chain::ChainSlot::from_proto(&slot)?);
    }
    Some(slots)
}

/// A creation's canonical bytes: its six fields, fixed-width.
pub fn encode_creation(c: &Creation) -> Vec<u8> {
    [
        &c.network[..],
        &c.genesis,
        &c.device,
        &c.position.to_be_bytes(),
        &c.claim,
        &c.root_prev,
    ]
    .concat()
}

fn decode_creation(bytes: &[u8]) -> Option<Creation> {
    let (network, rest) = bytes.split_first_chunk::<32>()?;
    let (genesis, rest) = rest.split_first_chunk::<32>()?;
    let (device, rest) = rest.split_first_chunk::<32>()?;
    let (position, rest) = rest.split_first_chunk::<8>()?;
    let (claim, rest) = rest.split_first_chunk::<32>()?;
    let (root_prev, rest) = rest.split_first_chunk::<32>()?;
    rest.is_empty().then_some(Creation {
        network: *network,
        genesis: *genesis,
        device: *device,
        position: u64::from_be_bytes(*position),
        claim: *claim,
        root_prev: *root_prev,
    })
}

impl StandsOn {
    fn encode(&self) -> Vec<u8> {
        let mut out = field(&self.claim);
        if let Some(trade) = &self.trade {
            let cells: Vec<u8> = trade
                .finalization
                .iter()
                .flat_map(|slots| field(&encode_slots(slots)))
                .collect();
            out.extend(field(&cells));
            out.extend(field(&trade.step.to_bytes()));
            for vault in &trade.creations {
                out.extend(field(&encode_creation(&vault.creation)));
                out.extend(field(&encode_slots(&vault.finalization)));
            }
        }
        out
    }

    fn decode(mut rest: &[u8]) -> Option<Self> {
        let claim = take(&mut rest)?.to_vec();
        if rest.is_empty() {
            return Some(Self { claim, trade: None });
        }
        let mut cells = take(&mut rest)?;
        let mut finalization = Vec::new();
        while !cells.is_empty() {
            finalization.push(decode_slots(take(&mut cells)?)?);
        }
        let Ok(step) = take(&mut rest)?.try_into() else {
            return None;
        };
        let step = EconomicStatement::from_bytes(step)?;
        let mut creations = Vec::new();
        while !rest.is_empty() {
            creations.push(CreatedVault {
                creation: decode_creation(take(&mut rest)?)?,
                finalization: decode_slots(take(&mut rest)?)?,
            });
        }
        Some(Self {
            claim,
            trade: Some(StandsOnTrade {
                finalization,
                step,
                creations,
            }),
        })
    }

    /// `record`, a carry alone, with this included: what a payer publishes.
    pub fn included_in(&self, record: &[u8]) -> Vec<u8> {
        let included = self.encode();
        [
            record,
            &(included.len() as u32).to_be_bytes(),
            included.as_slice(),
        ]
        .concat()
    }

    /// What `record` includes, held to its carry: the claim is the one the
    /// carry names one position before, by its entry digest.
    pub fn of(record: &[u8], carried: &CarriedState) -> Result<Self, CarryRefusal> {
        record_parts(record)?
            .1
            .and_then(Self::decode)
            .filter(|on| crate::storage_cell::entry_digest(&on.claim) == carried.claim_prev)
            .ok_or(CarryRefusal::ParentClaimNotIncluded)
    }
}

/// A carry record's two parts: its carry, and what the payer includes with it
/// ([`StandsOn`]); `None` where the record holds the carry alone, as a trade's
/// own does and the first position's.
fn record_parts(bytes: &[u8]) -> Result<(&[u8], Option<&[u8]>), CarryRefusal> {
    let refused = |why: &str| CarryRefusal::NotACarryRecord(why.to_string());
    let mut rest = bytes
        .strip_prefix(CARRY_RECORD_MAGIC)
        .ok_or_else(|| refused("its leading bytes are not a carry record's"))?;
    let node = take(&mut rest).ok_or_else(|| refused("the record is cut short"))?;
    if rest.is_empty() {
        return Ok((node, None));
    }
    let included = take(&mut rest).ok_or_else(|| refused("what it includes is cut short"))?;
    if !rest.is_empty() {
        return Err(refused("the record has bytes past what it includes"));
    }
    Ok((node, Some(included)))
}

/// A carry record's carry: its claims and its proof, decoded, not verified.
pub fn decode_carry_record(bytes: &[u8]) -> Result<(EconomicClaims, AggregateProof), CarryRefusal> {
    let refused = |why: &str| CarryRefusal::NotACarryRecord(why.to_string());
    let (mut node, _) = record_parts(bytes)?;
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

/// The carry record of `claims` and `proof`, each in its canonical bytes: what
/// [`decode_carry_record`] decodes.
pub fn carry_record(claims: &[u8], proof: &[u8]) -> Vec<u8> {
    let node = [field(claims), field(proof)].concat();
    [CARRY_RECORD_MAGIC, &field(&node)].concat()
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
    /// The digest of the step statement of the position before.
    pub proof_prev: D32,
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
    /// Where vaults came from: the genesis root of the vault the step creates,
    /// or the digest of a trade's vaults' creations
    /// (`econ_vault_step::econ_origin`); zeros for every other step.
    pub origin: D32,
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
    let s = stated_carry(&claims)?;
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
    Ok(s)
}

/// What `claims` state as a carry owing nothing. Nothing is verified: it is
/// established only by a proof that verifies against exactly these claims.
pub(crate) fn stated_carry(claims: &EconomicClaims) -> Result<CarriedState, CarryRefusal> {
    let s = claims
        .economic
        .ok_or_else(|| CarryRefusal::NotACarry("it states no economic statement".into()))?;
    if s.kind != EconomicKind::Carry {
        return Err(CarryRefusal::NotACarry(format!("it states a {:?}", s.kind)));
    }
    if !all_zero(&s.owed) {
        return Err(CarryRefusal::OwesFacts);
    }
    Ok(CarriedState {
        register_set: s.network,
        genesis: s.genesis,
        device: s.device,
        position: s.position,
        root_prev: s.root_prev,
        root: s.root,
        claim_prev: s.claim_prev,
        proof_prev: s.proof_prev,
        claim: s.claim,
        terms: s.anchors,
        history: s.history,
        authority: s.authority,
        origin: s.origin,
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
    let given =
        vs::credit_facts::source(&c.register_set, &c.genesis, &c.device, c.position, &c.terms);
    let owed = vs::credit_facts::source(
        &claim.storage_set_id,
        &c.genesis,
        &c.device,
        c.position,
        &terms,
    );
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
    if decoded.genesis != c.genesis || decoded.device != c.device || decoded.position != c.position
    {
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
    let (authority, _) = vs::econ::authority(
        d.authority,
        &c.genesis,
        &c.device,
        &manifest.authority_position,
    )
    .map_err(|e| not_credit("the authority evidence", e))?;
    // The payer's debit, as this check bound the payer's carry to it.
    let (payer_claim, _) =
        vs::econ::claim(payer.claim).map_err(|e| not_credit("the payer's claim", e))?;
    let src = &witness.source;
    if (src.peer_genesis, src.peer_devid, src.peer_position)
        != (
            payer_claim.genesis,
            payer_claim.device,
            payer_claim.position,
        )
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

    const VECTOR: &[u8] =
        include_bytes!("../../../../../research/leanvm_econ/vectors/sofi_range.bin");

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
        u64::from_be_bytes(
            field(f, row, "position_prev")
                .try_into()
                .expect("a position"),
        )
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
            proof_prev: [0x0B; 32],
            claim: crate::storage_cell::entry_digest(d.claim),
            terms: vs::econ_sofi_program::sofi_statement(&step, &root_prev),
            history: [0x0F; 32],
            authority: [0x10; 32],
            origin: vs::econ_sofi_program::origin(&step),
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
            assert_eq!(
                field(&f, row, "verdict"),
                b"accepted",
                "{row}: Core accepted it"
            );
            assert_eq!(
                bind_to_sofi_step(&carried(&f, row), &objects(&f, row)),
                Ok(kind),
                "{row}"
            );
            assert!(
                carries_sofi_operation(field(&f, row, "successor")),
                "{row}: a SoFi operation"
            );
        }
        for row in ["a1", "a2", "a7", "b1"] {
            assert!(
                !carries_sofi_operation(field(&f, row, "successor")),
                "{row}: no SoFi operation"
            );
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
                (
                    "claim",
                    with(&|c| c.claim = other),
                    CarryRefusal::OtherClaim,
                ),
                (
                    "genesis",
                    with(&|c| c.genesis = other),
                    CarryRefusal::OtherClaim,
                ),
                (
                    "device",
                    with(&|c| c.device = other),
                    CarryRefusal::OtherClaim,
                ),
                (
                    "position",
                    with(&|c| c.position += 1),
                    CarryRefusal::OtherClaim,
                ),
                (
                    "register set",
                    with(&|c| c.register_set = other),
                    CarryRefusal::OtherRegisterSet,
                ),
                (
                    "root after",
                    with(&|c| c.root = other),
                    CarryRefusal::OtherRoot,
                ),
                (
                    "root before",
                    with(&|c| c.root_prev = other),
                    CarryRefusal::OtherRootBefore,
                ),
                (
                    "statement",
                    with(&|c| c.terms = other),
                    CarryRefusal::OtherStepStatement,
                ),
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
        assert_eq!(
            bind_to_sofi_step(&a3, &objects(&f, "a4")),
            Err(CarryRefusal::OtherClaim)
        );
        assert_eq!(
            bind_to_sofi_step(&carried(&f, "a6"), &objects(&f, "b2")),
            Err(CarryRefusal::OtherClaim)
        );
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
                Err(CarryRefusal::NotACoveredSofiStep(why)) => {
                    assert!(why.contains("witness"), "{row}: {why}")
                }
                other => panic!("{row}: {other:?}"),
            }
        }
        // A SoFi step's objects with another's witness: its roots are not the
        // carry's.
        let mut d = objects(&f, "a3");
        d.witness = field(&f, "a4", "witness");
        assert_eq!(
            bind_to_sofi_step(&a3, &d),
            Err(CarryRefusal::OtherRootBefore)
        );
    }

    /// Every step Core refused has no binding carry: the step's own decoding
    /// refuses it, whatever statement a carry gives.
    #[test]
    fn no_sofi_step_core_refused_binds_a_carry() {
        let f = fields();
        let rows: Vec<&str> = std::str::from_utf8(f["rows"])
            .expect("row names")
            .split(',')
            .collect();
        let mut refused = Vec::new();
        for row in rows.into_iter().filter(|r| r.starts_with("r_")) {
            assert_ne!(
                field(&f, row, "verdict"),
                b"accepted",
                "{row}: Core refused it"
            );
            let d = objects(&f, row);
            let c = CarriedState {
                register_set: d32(f["storage_set_id"]),
                genesis: d32(field(&f, row, "genesis")),
                device: d32(field(&f, row, "device")),
                position: position_prev(&f, row) + 1,
                root_prev: d32(field(&f, row, "root_prev")),
                root: d32(field(&f, row, "root")),
                claim_prev: [0x0C; 32],
                proof_prev: [0x0B; 32],
                claim: crate::storage_cell::entry_digest(d.claim),
                terms: [0x0E; 32],
                history: [0x0F; 32],
                authority: [0x10; 32],
                origin: [0x11; 32],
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
}
