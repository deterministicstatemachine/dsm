//! The aggregate, its wire format and its native verification.

use super::deferred::{DeferredClaim, MATRIX_VARS, bytecode_vars};
use super::guest::unified_guest;
use super::statement::{digest_bytes, statement_digest};
use claims::AggregateClaims;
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
        let (mut bytecode_point, proof) = decode(bytes)?;
        if bytecode_point.len() != bytecode_vars() + MATRIX_VARS {
            return None;
        }
        let matrix_point = bytecode_point.split_off(bytecode_vars());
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
        let defer = DeferredClaim::recompute(self.bytecode_point.clone(), self.matrix_point.clone());
        digest_bytes(&statement_digest(claims, &defer))
    }

    /// Whether this proves `claims`: the lists are sorted, the vault chains fit the statement, the deferred claim
    /// holds, and the stark proof is valid.
    pub fn verify(&self, claims: &AggregateClaims) -> bool {
        // The cheap check first: the rest evaluates the bytecode at a point the sender chose.
        if !is_sorted(claims) {
            return false;
        }
        let defer = DeferredClaim::recompute(self.bytecode_point.clone(), self.matrix_point.clone());
        let pi = statement_digest(claims, &defer);
        let verdict = verifier::verify_execution(unified_guest().bytecode(), &public_input_bytes(&pi), &self.proof);
        if let Err(error) = &verdict {
            tracing::debug!(%error, "the proof does not verify");
        }
        verdict.is_ok()
    }
}
