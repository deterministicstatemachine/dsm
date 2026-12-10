//! The claims an aggregate proof attests, and their byte form: shared by the library, which proves and verifies
//! them, and the sidecar's client, which builds neither.

use lean_sphincs::LeanSphincsPublicKey;
use lean_xmss::LeanXmssPublicKey;

/// One leanXMSS claim: a pubkey, and the message it signed at whatever leaf index its
/// signature carries.
pub type LeanXmssClaim = (LeanXmssPublicKey, lean_xmss::Message);

/// One leanSPHINCS claim: a pubkey, and the message it signed.
pub type LeanSphincsClaim = (LeanSphincsPublicKey, lean_sphincs::Message);

/// What an aggregate proof proves: every `(pubkey, message)` claim of two lists, one of leanXMSS and one of
/// leanSPHINCS, had a valid signature, and, optionally, a commitment is the root of a well-formed matrix of blobs
/// (`lean_da::BlobMatrix`).
///
/// Each list is strictly sorted (so without duplicates), and may be empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AggregateClaims {
    pub lean_xmss: Vec<LeanXmssClaim>,
    pub lean_sphincs: Vec<LeanSphincsClaim>,
    /// `None` for no blobs.
    pub da_commitment: Option<[u8; 32]>,
    /// Research build: the vault chain each of this node's steps extends, in the steps' order: none for a node
    /// without a vault step, one for a trade of one vault, [`VAULT_SLOTS`] for a route, which is one node with a step
    /// in each of its vaults.
    pub vaults: Vec<VaultChain>,
}

/// Research build: the most vault steps one node proves, and so the vault chains one statement carries: a route's
/// legs (DSM's `ROUTE_MAX_LEGS`).
pub const VAULT_SLOTS: usize = 2;

/// Research build: a run of consecutive steps of one SoFi vault, as a reader sees it: the vault, the tree root the
/// run starts from and the one it ends at, the last step's new generation, its external commitment, its attempt key,
/// and, when it is a release, the digest of the verdict cell and outcome it names (zeros otherwise).
///
/// `parent` is the commitment of the proof the last step extended: that proof's public statement digest, which the
/// step recomputes from the proof's own claims and deferred claim before it verifies the proof against it. It binds
/// everything the parent proof states, its own `parent` included, so a chain is one sequence of proofs and no other
/// with the same roots. `r_first` when the chain starts at this step, which extended no proof.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VaultChain {
    pub vault_id: [u8; 32],
    pub r_first: [u8; 32],
    pub r_last: [u8; 32],
    pub generation: u64,
    pub external_commitment: [u8; 32],
    pub attempt_key: [u8; 32],
    pub op_digest: [u8; 32],
    pub parent: [u8; 32],
}

/// Research build: which program a proof is of. A proof verifies against a statement that leads with its program's
/// digest, so a proof of one program is no proof of the other, and a node verifies children of its own program only.
///
/// `V1` is the program of every vault proof made so far. `V2` adds one economic chain to a statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuestVersion {
    V1,
    V2,
}

/// Research build: one device's economic register over a run of steps, as the second program states it, the way a
/// [`VaultChain`] states a vault's: the device (its genesis and its id), the root and position the chain starts from
/// and the root and position its last step leaves, the statement digest of that last step (`econ_step.py`), the
/// authority position the chain's steps are under, and `parent`: the commitment of the proof the last step extended,
/// or, for a chain that starts at this step, the root it starts from.
///
/// A chain states where it starts. A reader takes a chain as the device's register only when it starts at the
/// activation root at position 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EconomicChain {
    pub genesis: [u8; 32],
    pub device: [u8; 32],
    pub root_first: [u8; 32],
    pub root_last: [u8; 32],
    pub position_first: u64,
    pub position_last: u64,
    pub step: [u8; 32],
    pub authority: [u8; 32],
    pub parent: [u8; 32],
}

/// Research build: the claims of a proof of the second program: the first program's, and at most one economic
/// chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EconomicClaims {
    pub claims: AggregateClaims,
    pub economic: Option<EconomicChain>,
}

/// Which covered claims an aggregation proves.
#[derive(Clone, Copy, Debug)]
pub enum OutputClaims<'a> {
    /// Every covered signature claim. The DA root is `blobs`' if any, otherwise the first
    /// child's that has one, otherwise none.
    All,
    /// Exactly these, each covered by the inputs.
    Only(&'a AggregateClaims),
}

// The claims' byte form is specified in `bins/leanvm-sidecar/README.md` (Claims). Decoding is canonical: it rejects
// any other flag and trailing bytes. Order is kept, sorted or not.

const _: () = assert!(lean_xmss::PUB_KEY_SIZE == 32 && lean_sphincs::PUB_KEY_SIZE == 32);
const _: () = assert!(lean_xmss::MESSAGE_LEN == 32 && lean_sphincs::MESSAGE_LEN == 32);

fn encode_claims<K>(out: &mut Vec<u8>, claims: &[(K, [u8; 32])], pk_bytes: impl Fn(&K) -> [u8; 32]) {
    out.extend((claims.len() as u64).to_le_bytes());
    for (pk, message) in claims {
        out.extend(pk_bytes(pk));
        out.extend(message);
    }
}

/// Reads a count and that many `(pubkey, message)` pairs off the front of `bytes`. A forged count allocates nothing.
fn decode_claims<K>(bytes: &mut &[u8], pk: impl Fn(&[u8; 32]) -> K) -> Option<Vec<(K, [u8; 32])>> {
    let (count, rest) = bytes.split_first_chunk::<8>()?;
    let count = usize::try_from(u64::from_le_bytes(*count)).ok()?;
    let (pairs, rest) = rest.split_at_checked(count.checked_mul(64)?)?;
    *bytes = rest;
    let pairs = pairs.as_chunks::<32>().0.as_chunks::<2>().0;
    Some(pairs.iter().map(|[key, message]| (pk(key), *message)).collect())
}

impl AggregateClaims {
    /// The number of `(pubkey, message)` claims, not of distinct signers: a pubkey may sign
    /// several messages.
    pub fn num_signature_claims(&self) -> usize {
        self.lean_xmss.len() + self.lean_sphincs.len()
    }

    /// Encode claims, which [`Self::from_bytes`] reads back.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_claims(&mut out, &self.lean_xmss, LeanXmssPublicKey::to_bytes);
        encode_claims(&mut out, &self.lean_sphincs, LeanSphincsPublicKey::to_bytes);
        match self.da_commitment {
            None => out.push(0),
            Some(root) => {
                out.push(1);
                out.extend(root);
            }
        }
        out.push(self.vaults.len() as u8);
        for chain in &self.vaults {
            out.extend(chain.to_bytes());
        }
        out
    }

    /// Decode claims, `None` if the bytes are not exactly one encoding.
    pub fn from_bytes(mut bytes: &[u8]) -> Option<Self> {
        let lean_xmss = decode_claims(&mut bytes, LeanXmssPublicKey::from_bytes)?;
        let lean_sphincs = decode_claims(&mut bytes, LeanSphincsPublicKey::from_bytes)?;
        let (da_commitment, rest) = match bytes.split_first()? {
            (0, rest) => (None, rest),
            (1, rest) => {
                let (root, rest) = rest.split_first_chunk::<32>()?;
                (Some(*root), rest)
            }
            _ => return None,
        };
        let (&count, rest) = rest.split_first()?;
        if usize::from(count) > VAULT_SLOTS {
            return None;
        }
        let (chains, rest) = rest.as_chunks::<{ VaultChain::BYTES }>();
        if chains.len() != usize::from(count) || !rest.is_empty() {
            return None;
        }
        Some(Self {
            lean_xmss,
            lean_sphincs,
            da_commitment,
            vaults: chains.iter().map(VaultChain::from_bytes).collect(),
        })
    }
}

impl VaultChain {
    /// The byte length of [`Self::to_bytes`].
    pub const BYTES: usize = 7 * 32 + 8;

    /// The vault, the first root, the last root, the generation (`u64`), the external commitment, the attempt key,
    /// the op digest and the parent proof's commitment.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = [0; Self::BYTES];
        let parts: [&[u8]; 8] = [
            &self.vault_id,
            &self.r_first,
            &self.r_last,
            &self.generation.to_le_bytes(),
            &self.external_commitment,
            &self.attempt_key,
            &self.op_digest,
            &self.parent,
        ];
        let mut at = 0;
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    /// Reads [`Self::to_bytes`] back; every byte string of the length is one.
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Self {
        let d32 = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().unwrap() };
        Self {
            vault_id: d32(0),
            r_first: d32(32),
            r_last: d32(64),
            generation: u64::from_le_bytes(bytes[96..104].try_into().unwrap()),
            external_commitment: d32(104),
            attempt_key: d32(136),
            op_digest: d32(168),
            parent: d32(200),
        }
    }
}

impl EconomicChain {
    /// The byte length of [`Self::to_bytes`].
    pub const BYTES: usize = 7 * 32 + 16;

    /// The genesis, the device, the first and last roots, the first and last positions (`u64`, little-endian), the
    /// step, the authority and the parent.
    pub fn to_bytes(&self) -> [u8; Self::BYTES] {
        let mut out = Vec::with_capacity(Self::BYTES);
        for field in [&self.genesis, &self.device, &self.root_first, &self.root_last] {
            out.extend(field);
        }
        out.extend(self.position_first.to_le_bytes());
        out.extend(self.position_last.to_le_bytes());
        for field in [&self.step, &self.authority, &self.parent] {
            out.extend(field);
        }
        out.try_into().expect("the fields' lengths")
    }

    /// Reads [`Self::to_bytes`] back.
    pub fn from_bytes(bytes: &[u8; Self::BYTES]) -> Self {
        let d32 = |at: usize| -> [u8; 32] { bytes[at..at + 32].try_into().unwrap() };
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        Self {
            genesis: d32(0),
            device: d32(32),
            root_first: d32(64),
            root_last: d32(96),
            position_first: u64_at(128),
            position_last: u64_at(136),
            step: d32(144),
            authority: d32(176),
            parent: d32(208),
        }
    }
}

impl EconomicClaims {
    /// The first program's claims' bytes behind their length (`u32`, little-endian), then 0 for no economic chain or
    /// 1 and the chain's bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let claims = self.claims.to_bytes();
        let mut out = (claims.len() as u32).to_le_bytes().to_vec();
        out.extend(claims);
        match &self.economic {
            None => out.push(0),
            Some(chain) => {
                out.push(1);
                out.extend(chain.to_bytes());
            }
        }
        out
    }

    /// Decode claims, `None` if the bytes are not exactly one encoding.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (len, rest) = bytes.split_first_chunk::<4>()?;
        let (claims, rest) = rest.split_at_checked(usize::try_from(u32::from_le_bytes(*len)).ok()?)?;
        let claims = AggregateClaims::from_bytes(claims)?;
        let economic = match rest.split_first()? {
            (0, []) => None,
            (1, chain) => Some(EconomicChain::from_bytes(chain.try_into().ok()?)),
            _ => return None,
        };
        Some(Self { claims, economic })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn economic_claims_round_trip_and_are_canonical() {
        let mut chain = EconomicChain {
            position_first: 0x0102_0304_0506_0708,
            position_last: 0x1112_1314_1516_1718,
            ..EconomicChain::default()
        };
        // Each field its own bytes, so a field read at another's offset shows.
        let mut fill = 1u8;
        for field in [
            &mut chain.genesis,
            &mut chain.device,
            &mut chain.root_first,
            &mut chain.root_last,
            &mut chain.step,
            &mut chain.authority,
            &mut chain.parent,
        ] {
            *field = [fill; 32];
            fill += 1;
        }
        let bytes = chain.to_bytes();
        assert_eq!(bytes[128..136], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(bytes[144..176], [5; 32]);
        assert_eq!(EconomicChain::from_bytes(&bytes), chain);
        for economic in [None, Some(chain)] {
            let claims = EconomicClaims {
                claims: AggregateClaims {
                    da_commitment: Some([9; 32]),
                    ..AggregateClaims::default()
                },
                economic,
            };
            let bytes = claims.to_bytes();
            assert_eq!(EconomicClaims::from_bytes(&bytes), Some(claims.clone()));
            assert_eq!(EconomicClaims::from_bytes(&[&bytes[..], &[0]].concat()), None);
            assert_eq!(EconomicClaims::from_bytes(&bytes[..bytes.len() - 1]), None);
            // A length that is not the first claims'.
            let mut len = bytes.clone();
            len[0] ^= 1;
            assert_eq!(EconomicClaims::from_bytes(&len), None);
        }
    }

    #[test]
    fn byte_form_round_trips_and_is_canonical() {
        let vault = VaultChain {
            vault_id: [1; 32],
            r_first: [2; 32],
            r_last: [3; 32],
            generation: 0x0102_0304_0506_0708,
            external_commitment: [5; 32],
            attempt_key: [6; 32],
            op_digest: [7; 32],
            parent: [8; 32],
        };
        let other = VaultChain {
            vault_id: [4; 32],
            ..vault
        };
        for (da_commitment, vaults) in [
            (None, vec![]),
            (Some([9; 32]), vec![]),
            (None, vec![vault]),
            (Some([9; 32]), vec![vault]),
            (None, vec![vault, other]),
            (Some([9; 32]), vec![vault, other]),
        ] {
            let claims = AggregateClaims {
                da_commitment,
                vaults: vaults.clone(),
                ..AggregateClaims::default()
            };
            let bytes = claims.to_bytes();
            assert_eq!(AggregateClaims::from_bytes(&bytes), Some(claims.clone()));
            // One byte more, one less, or another flag: not an encoding.
            assert_eq!(AggregateClaims::from_bytes(&[&bytes[..], &[0]].concat()), None);
            assert_eq!(AggregateClaims::from_bytes(&bytes[..bytes.len() - 1]), None);
            let mut flag = bytes.clone();
            let at = bytes.len() - 1 - vaults.len() * VaultChain::BYTES;
            flag[at] = VAULT_SLOTS as u8 + 1;
            assert_eq!(AggregateClaims::from_bytes(&flag), None);
            // A count that is not the chains that follow.
            flag[at] = (vaults.len() as u8 + 1) % (VAULT_SLOTS as u8 + 1);
            assert_eq!(AggregateClaims::from_bytes(&flag), None);
        }
        // The vault's fields at their offsets.
        let bytes = vault.to_bytes();
        assert_eq!(bytes[96..104], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(VaultChain::from_bytes(&bytes), vault);
    }
}
