//! The aggregate, its wire format and its native verification.

use super::deferred::{DeferredClaim, MATRIX_VARS, bytecode_vars};
use super::guest::guest_of;
use super::statement::{digest_bytes, statement_digest};
use claims::{AggregateClaims, EconomicStatement, EconomicClaims, GuestVersion};
use lean_vm_core::cpu::public_input_bytes;
use primitives::field::F128;

/// A proof of some [`AggregateClaims`], which travel separately: [`Self::verify`] checks it against
/// the claims the receiver expects.
#[derive(Clone, Debug)]
pub struct AggregateProof {
    /// The point of the deferred bytecode claim, `bytecode_vars()` long; its value is computed from it.
    pub(super) bytecode_point: Vec<F128>,
    /// The point of the deferred matrix claim, `MATRIX_VARS` long; its values are computed from it.
    pub(super) matrix_point: Vec<F128>,
    pub(super) proof: verifier::Proof,
}

// Wire format: the deferred point (a u64 count, then each element as two u64 limbs, all little-endian),
// then the VM proof. The encoding is canonical: the VM proof's decoder rejects trailing bytes.

pub(super) fn encode(point: &[F128], proof: &[u8]) -> Vec<u8> {
    let mut out = (point.len() as u64).to_le_bytes().to_vec();
    out.extend(point.iter().flat_map(|x| x.to_limbs()).flat_map(u64::to_le_bytes));
    out.extend(proof);
    out
}

/// The deferred point and the VM proof's bytes. A forged count allocates nothing.
pub(super) fn decode(bytes: &[u8]) -> Option<(Vec<F128>, &[u8])> {
    let (count, rest) = bytes.split_first_chunk::<8>()?;
    let count = usize::try_from(u64::from_le_bytes(*count)).ok()?;
    let (limbs, proof) = rest.split_at_checked(count.checked_mul(16)?)?;
    let limb = |bytes: &[u8; 8]| u64::from_le_bytes(*bytes);
    let pairs = limbs.as_chunks::<8>().0.as_chunks::<2>().0;
    let point = pairs.iter().map(|[c0, c1]| F128::new(limb(c0), limb(c1))).collect();
    Some((point, proof))
}

/// Whether each list is strictly sorted, so that no claim counts twice, and the vault chains are no more than a
/// statement has slots for, so that every chain listed is one the statement states.
pub(super) fn is_sorted(claims: &AggregateClaims) -> bool {
    claims.lean_xmss.windows(2).all(|w| w[0] < w[1])
        && claims.lean_sphincs.windows(2).all(|w| w[0] < w[1])
        && claims.vaults.len() <= claims::VAULT_SLOTS
}

impl AggregateProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(
            &[&self.bytecode_point[..], &self.matrix_point].concat(),
            &self.proof.to_bytes(),
        )
    }

    /// Decode a proof, `None` if the bytes are not one. This does not verify: call [`Self::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Self::from_bytes_of(GuestVersion::V1, bytes)
    }

    /// [`Self::from_bytes`], for a proof of the program of `version`: its deferred point is that program's length.
    /// Both programs are now 2^19 instructions, so the length does not tell them apart; verification does (each
    /// program's Fiat-Shamir seed and bytecode are in its statement).
    pub fn from_bytes_of(version: GuestVersion, bytes: &[u8]) -> Option<Self> {
        let (mut bytecode_point, proof) = decode(bytes)?;
        if bytecode_point.len() != bytecode_vars(version) + MATRIX_VARS {
            return None;
        }
        let matrix_point = bytecode_point.split_off(bytecode_vars(version));
        let proof = verifier::Proof::from_bytes(proof)?;
        Some(Self {
            bytecode_point,
            matrix_point,
            proof,
        })
    }

    /// The commitment of this proof with `claims`: the digest of the statement it is verified against, over the
    /// claims and the deferred claim this proof carries. What a vault step that extends this proof publishes as its
    /// chain's `parent` ([`claims::VaultChain`]), computed there from the same two inputs. Of claims this proof
    /// verifies against ([`Self::verify`]): the commitment of any other claims is of no proof.
    pub fn commitment(&self, claims: &AggregateClaims) -> [u8; 32] {
        self.commitment_of(GuestVersion::V1, claims, None)
    }

    /// [`Self::commitment`], of a proof of the second program with its claims.
    pub fn commitment_economic(&self, claims: &EconomicClaims) -> [u8; 32] {
        self.commitment_of(GuestVersion::V2, &claims.claims, claims.economic.as_ref())
    }

    /// [`Self::commitment`], of a proof of the third program (SoFi conditional positions) with its claims.
    pub fn commitment_sofi(&self, claims: &EconomicClaims) -> [u8; 32] {
        self.commitment_of(GuestVersion::V3, &claims.claims, claims.economic.as_ref())
    }

    pub(super) fn commitment_of(
        &self,
        version: GuestVersion,
        claims: &AggregateClaims,
        economic: Option<&EconomicStatement>,
    ) -> [u8; 32] {
        let defer = DeferredClaim::recompute(version, self.bytecode_point.clone(), self.matrix_point.clone());
        digest_bytes(&statement_digest(version, claims, economic, &defer))
    }

    /// Whether this proves `claims`: the lists are sorted, the vault chains fit the statement, the deferred claim
    /// holds, and the stark proof is valid.
    pub fn verify(&self, claims: &AggregateClaims) -> bool {
        self.verify_of(GuestVersion::V1, claims, None)
    }

    /// Whether this is a proof of the second program that proves `claims`, their economic chain included. A proof of
    /// the first program proves none of them, and [`Self::verify`] is false of every proof of the second.
    pub fn verify_economic(&self, claims: &EconomicClaims) -> bool {
        self.verify_of(GuestVersion::V2, &claims.claims, claims.economic.as_ref())
    }

    /// Whether this is a proof of the third program (SoFi conditional positions) that proves `claims`. A proof of the
    /// first or second program proves none of them, and neither of their verifiers takes a proof of this one.
    pub fn verify_sofi(&self, claims: &EconomicClaims) -> bool {
        self.verify_of(GuestVersion::V3, &claims.claims, claims.economic.as_ref())
    }

    pub(super) fn verify_of(
        &self,
        version: GuestVersion,
        claims: &AggregateClaims,
        economic: Option<&EconomicStatement>,
    ) -> bool {
        // The cheap checks first: the rest evaluates the bytecode at a point the sender chose. The point must be this
        // program's length (both programs now have the same length, which their Fiat-Shamir seeds and bytecodes in
        // the statement tell apart), and the first program's statement has no cell for an economic chain.
        if !is_sorted(claims)
            || (version == GuestVersion::V1 && economic.is_some())
            || self.bytecode_point.len() != bytecode_vars(version)
        {
            return false;
        }
        let defer = DeferredClaim::recompute(version, self.bytecode_point.clone(), self.matrix_point.clone());
        let pi = statement_digest(version, claims, economic, &defer);
        let verdict = verifier::verify_execution(guest_of(version).bytecode(), &public_input_bytes(&pi), &self.proof);
        if let Err(error) = &verdict {
            tracing::debug!(%error, "the proof does not verify");
        }
        verdict.is_ok()
    }
}
