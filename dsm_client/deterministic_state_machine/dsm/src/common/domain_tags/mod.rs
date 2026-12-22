// SPDX-License-Identifier: MIT OR Apache-2.0

//! Domain tag constants for BLAKE3 domain-separated hashing.
//!
//! The dsm_domain_hasher(tag) primitive appends the trailing NUL byte at
//! hash time, so constants in this module are plain tag strings unless
//! explicitly suffixed with _NUL for compatibility cases.
//!
//! This module is intentionally split into a hierarchical structure so DSM
//! and DJTE namespaces remain easy to navigate and maintain.

mod djte;
mod dsm;

pub use dsm::*;
pub use djte::*;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::domain::TaggedHashDomain;
    use std::collections::HashSet;

    fn all_tags() -> Vec<TaggedHashDomain<'static>> {
        let mut tags = dsm::all_tags();
        tags.extend_from_slice(djte::TAGS);
        tags
    }

    #[test]
    fn all_tags_are_unique() {
        let tags = all_tags();
        let set: HashSet<&[u8]> = tags.iter().map(|t| t.source_bytes()).collect();
        assert_eq!(set.len(), tags.len(), "All domain tags must be unique");
    }

    #[test]
    fn all_tags_have_expected_prefixes() {
        for tag in all_tags() {
            let b = tag.source_bytes();
            assert!(
                b.starts_with(b"DSM/") || b.starts_with(b"DJTE."),
                "Tag {:?} must use DSM/ or DJTE. prefix",
                String::from_utf8_lossy(b)
            );
        }
    }

    /// PREFIX-FREEDOM, evaluated on the bytes the hasher actually consumes.
    ///
    /// The no-length-prefix argument in `hash.rs` holds only if a tag is
    /// self-delimiting. `tagged_hasher` makes it so by writing
    /// `source_bytes() || 0x00`, so `"A"` and `"AB"` become `"A\0"` and `"AB\0"`
    /// and differ at byte 1.
    ///
    /// That reasoning used to break when a tag CONTAINED a NUL, because the
    /// hasher appended a second one and `"X\0"` became a strict prefix of
    /// `"X\0\0"`. `TaggedHashDomain` now makes such a tag unrepresentable, so
    /// this test can no longer fail that way — but it is kept, because a tag
    /// that is a plain prefix of another (`"DSM/a"` vs `"DSM/ab"`) is still
    /// expressible and still must not collide once encoded.
    #[test]
    fn no_domain_tag_is_a_prefix_of_another_as_the_hasher_sees_it() {
        let tags = all_tags();
        let hashed: Vec<(String, Vec<u8>)> = tags
            .iter()
            .map(|t| {
                let mut bytes = t.source_bytes().to_vec();
                bytes.push(0); // the separator tagged_hasher appends
                (
                    String::from_utf8_lossy(t.source_bytes()).into_owned(),
                    bytes,
                )
            })
            .collect();

        for (i, (name_a, a)) in hashed.iter().enumerate() {
            for (j, (name_b, b)) in hashed.iter().enumerate() {
                if i == j {
                    continue;
                }
                assert!(
                    !b.starts_with(a),
                    "domain tag {name_a:?} is a prefix of {name_b:?} once the \
                     encoder's NUL separator is applied. H(tag_a || rest) can then \
                     equal H(tag_b || rest'), so the two domains are not separated."
                );
            }
        }
    }

    /// Was a runtime check; now a statement about the type.
    ///
    /// Every registered tag is a `TaggedHashDomain`, and neither constructor can
    /// produce one containing a NUL — `from_static` rejects at COMPILE time and
    /// `try_new` at construction. So "no registered tag carries a NUL" is not
    /// something this test discovers, it is something the type guarantees; the
    /// assertion below can only fail if a third constructor is ever added.
    ///
    /// That is the whole point of the cut: the invariant moved from a test that
    /// had to be remembered to a type that cannot be bypassed.
    #[test]
    fn no_registered_tag_can_carry_a_nul_by_construction() {
        for tag in all_tags() {
            assert!(
                !tag.source_bytes().contains(&0),
                "a registered tag contains a NUL, which TaggedHashDomain should \
                 have made unrepresentable — a constructor was added that does \
                 not validate"
            );
        }

        // The guarantee itself, exercised directly.
        assert!(TaggedHashDomain::try_new(b"DSM/x\0").is_err());
        assert!(TaggedHashDomain::try_new(b"DSM/a\0b").is_err());
        assert!(TaggedHashDomain::try_new(b"").is_err());
    }

    // ─── REGISTRY COMPLETENESS ──────────────────────────────────────────────
    //
    // Every check above traverses `all_tags()`. None of them can see a tag that
    // was declared and never added to a `TAGS` array — and 21 were. The
    // uniqueness and prefix-freedom tests were blind to them, so "the domain
    // tags are pairwise distinct" was a weaker claim than its name.
    //
    // Three checks below, proving three different things:
    //
    //   1. declaration equality  the registry is COMPLETE for what source
    //                            declares — the load-bearing guard
    //   2. expected count        change-control tripwire, consciously bumped
    //   3. must-be-present       targeted assertions for the domains whose
    //                            distinctness a formal proof depends on
    //
    // A count alone would not close this: declare tag #348, forget the array,
    // and the total is still 347. Membership alone would not either: it only
    // covers the tags someone thought to name.

    /// The number of `TaggedHashDomain` constants this crate declares.
    ///
    /// A **source-completeness tripwire, not a protocol constant.** Bump it
    /// deliberately when adding a tag — the same idiom as the CI Lean gate's
    /// hardcoded module count. It is the weakest of the three checks and is
    /// here only to make an accidental edit to the registry loud.
    // 389 since E1c-2a froze `DSM/sofi/vault-creation-key/v1`, the R_econ key
    // the owner's creation record occupies (P15-12).
    // +6 for the keyed-cell and ByteCommit formats (storage spec §14, 2026-09-23).
    // -3 for the retired signer-issuance tags, +1 for the genesis release
    // (SoFi §51), +1 for the spool seal (DSM Amendment A7), +2 for the
    // self-signed device directory, 2026-09-23.
    // -4 with the clock, 2026-09-24: the online-transfer nonce and payload
    // digest (their only caller's nonce was discarded), the anchor "tick" (a
    // tip hash shown as a time), and the v3 transfer signing preimage (no
    // caller; transfers sign the canonical Operation bytes).
    // -1 with the seeded RNG, 2026-09-24: the entropy mixer's seed (its only
    // callers were tests of itself). -5 with the SDK soft vault (no user): its
    // envelope, commitment, KEK, key-type and nonce domains. -1 with the
    // SmartPolicy vault condition: the DLV smart-policy hash domain.
    // -6 with invented response headers, 2026-09-24: a local answer names no
    // sender and no message, so the error-envelope device/chain/genesis
    // domains and the two JNI envelope message-id domains have no input.
    // -1 with the forward-linked commitment (ruling #4): its hash domain.
    // -2 with the balance anchors (ruling #7): an operation's amount references
    // no state, and a zero balance no invented one.
    // -3 with three genesis tags nothing derives from: an identity id, a
    // token participant and a sub-genesis device entropy.
    // +1 with the Kyber identity binding moving into Core (the SDK declared
    // it outside the registry).
    // -1 with the client-edited storage node list: its placement seed was the
    // network hash domain's only input.
    // +1 with the TraderPreBalance object namespace (SoFi Amendment S12).
    // +1 with the vault token locator (SoFi Amendment S16).
    // +1 with the signed resolution claim's digest (SoFi Amendment S20), and
    // +1 with the relationship-scoped transfer nonce (pre-audit item 5).
    // +6 with a Web2 application connected to a wallet (DSM Amendment A11):
    // the offer, its digest, the accept, the session id, the request and the
    // response. The endpoint's certificate pin is the TLS certificate hash.
    // +9 with escrow vaults (SoFi Amendment S21): `DSM/external/v1` and the
    // eight `DSM/escrow/*` domains.
    // +12 with computed escrow vaults (SoFi Amendment S22): the computed
    // table, the match and start cells and their seeds, the start statement,
    // the setup, the occupant id, the transcript head chain and statement,
    // and the move commitment.
    // +1 for the ready handshake (owner ruling 2026-10-06): `m_ready`.
    // +6 with shared lineages (SoFi Amendment S23): the genesis and generation
    // digests, the vault step digest, the checkpoint digest, the epoch locator
    // and the object namespace.
    // +1 for the route lane (client routing policy, owner 2026-10-07).
    // +4 with a vault's history (SoFi Amendment S26): its leaf, node, head
    // and locator.
    // +1 for an email receipt request's signature (DSM Amendment A17).
    // +2 from the 2026-10-15 security audit: a bilateral precommitment's own
    // tag beside h_0's (SA-44), and a match session key's KS1 Expand label
    // (SoFi Amendment S27).
    // +6 with key schedule KS1 (Extract-then-Expand): the three Extract salts
    // and twelve Expand / keyed labels replace the six v2 key-tree tags,
    // the v2 genesis nonce, the v1 GRK seed and the SDK entropy hash.
    // +1 for an offline settlement's operation id (SA-91, §6.103).
    // +9 with the rules a counterparty computes moving into Core (owner,
    // 2026-10-28): the inbox address's three axes, the reply and cert-resync
    // message ids and the copy key's content digest, which the SDK declared
    // inline, and the authored object's namespace, statement and locator.
    // -3 with the salted address no caller derived: `DSM/addr-{G,D,T}`.
    // +1 with the cert-restart statement moving into Core (§6.117; the SDK
    // declared it outside the registry).
    // +2 with the spool submission ids of a transfer and of its artifacts
    // moving into Core (§6.119; the SDK declared them inline).
    // +2 with the restart request and done statements of a certificate
    // restart (DSM Amendment A20).
    // +1 with the slot that orders a relationship's online steps (owner,
    // 2026-12-21): `DSM/relationship-slot/v1`, in the place of the join of
    // two transfers that cross, which it leaves nothing to do.
    // +2 with what an offline account holds received (owner, 2026-11-07: an
    // offline payment needs a board on both sides): its key and its value.
    // +6 with a relationship's write grants (DSM Amendment A34): the instance,
    // the write key's seed, the offer's binding and possession targets, the
    // grant's id and its signing target.
    // +5 with the write lock (DSM Amendment A34): the lock's seed, its AK
    // binding, the first inbox's key seed, a write's signing target and the
    // commitment of its envelope.
    // +2 with lock-bound inbox addresses (DSM Amendment A34): the route
    // digest and the locked address.
    // +5 with application cells (DSM Amendment A35): the writer set, the
    // cell, its seed, a write's statement and the step.
    // -1 with the first inbox bound to its writer's published lock (DSM
    // Amendment A37): the open address's `DSM/b0x` is gone, and the first
    // inbox's key seed is now the first-inbox lock's.
    // +3 with offline origin cells (DSM Amendment A39): the cell of an
    // offline account root, its seed, and the challenge a board signs a load
    // or an unload under.
    // +4 for owned cells (owner ruling, 2026-11-19): a device's cell lock, an
    // owned cell's address, and the two write proofs (an owned cell's, a
    // directory cell's).
    // +1 for the list of tokens a device has added (owner, 2026-11-21): what
    // its AK signs over that list, kept in its own directory cell.
    // +1 for each device's one backup slot (owner, 2026-11-23): the backup
    // cell and its route seed go, the slot, its start and its part digest
    // come.
    // +2 for the inbox doorbell (owner, 2026-11-23: the node signals the
    // phone when something is ready): a device's per-node doorbell key and
    // the hash a node names a doorbell by.
    // -2 with one trader signature per trade (SoFi Amendment S40): `m_P`'s
    // and `m_C`'s domains.
    // +3 with a vault's header (SoFi Amendment S39): the header, its cell and
    // its seed.
    // +1 with a value in parts (storage spec §6 rule 8, SoFi Amendment S45):
    // the address a shared run of a cell's value is kept at.
    // -4 with a payment final at its sender once delivered (DSM Amendment
    // A51): the recipient's economic release and the finality certificate,
    // each with its signing or statement domain and its artifact domain.
    const EXPECTED_TAG_COUNT: usize = 453;

    /// Scan the crate source for every declared domain-tag constant.
    ///
    /// Deliberately INDEPENDENT of the `TAGS` arrays: the point is to compare a
    /// registry against something that did not come from it. Source-wide rather
    /// than scoped to `domain_tags/`, because nothing constrains a declaration
    /// to that directory and scoping the scan there would make the guard depend
    /// on the very convention it exists to enforce.
    ///
    /// Both declaration forms in the tree are matched: `tagged_domain!(b"..")`
    /// and `TaggedHashDomain::from_static(b"..")`.
    fn declared_tags_from_source() -> Vec<(String, Vec<u8>)> {
        fn walk(dir: &std::path::Path, out: &mut Vec<(String, Vec<u8>)>) {
            let entries = std::fs::read_dir(dir).expect("readable source dir");
            for entry in entries {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    let text = std::fs::read_to_string(&path).expect("readable source file");
                    scan(&text, out);
                }
            }
        }

        fn scan(text: &str, out: &mut Vec<(String, Vec<u8>)>) {
            // `pub const TAG_X: TaggedHashDomain<'static> = <ctor>(b"literal");`
            // The declaration may wrap across lines, so join and split on `;`.
            for stmt in text.split(';') {
                let Some(idx) = stmt.find("pub const TAG_") else {
                    continue;
                };
                let rest = &stmt[idx + "pub const ".len()..];
                let Some(colon) = rest.find(':') else {
                    continue;
                };
                let name = rest[..colon].trim().to_string();
                if !rest[colon..].contains("TaggedHashDomain") {
                    continue;
                }
                let is_decl = rest.contains("tagged_domain!(")
                    || rest.contains("TaggedHashDomain::from_static(");
                if !is_decl {
                    continue;
                }
                let Some(bstart) = rest.find("b\"") else {
                    continue;
                };
                let after = &rest[bstart + 2..];
                let Some(bend) = after.find('"') else {
                    continue;
                };
                out.push((name, after.as_bytes()[..bend].to_vec()));
            }
        }

        let mut out = Vec::new();
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        walk(&src, &mut out);
        out
    }

    /// THE COMPLETENESS GUARD. Every declared tag reaches `all_tags()`.
    ///
    /// Compared as a **multiset of tag bytes**, not a set: set equality silently
    /// absorbs a duplicate declaration or a duplicated registry entry, because
    /// multiplicity disappears. Bytes rather than `(name, bytes)` because
    /// `all_tags()` returns `TaggedHashDomain` values and does not retain the
    /// constant names — so name uniqueness is checked source-side, separately,
    /// in the test below. `all_tags()` is not redesigned merely to make a CI
    /// check expressible.
    #[test]
    fn every_declared_domain_tag_reaches_the_registry() {
        let declared = declared_tags_from_source();
        assert!(
            declared.len() >= EXPECTED_TAG_COUNT,
            "the source scan found only {} declarations; it is meant to find at \
             least {}. The scan is broken, not the registry — fix the scan before \
             trusting this test.",
            declared.len(),
            EXPECTED_TAG_COUNT
        );

        let mut declared_bytes: Vec<Vec<u8>> = declared.iter().map(|(_, b)| b.clone()).collect();
        let mut registered_bytes: Vec<Vec<u8>> = all_tags()
            .iter()
            .map(|t| t.source_bytes().to_vec())
            .collect();
        declared_bytes.sort();
        registered_bytes.sort();

        let missing: Vec<String> = declared_bytes
            .iter()
            .filter(|b| !registered_bytes.contains(b))
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .collect();
        assert!(
            missing.is_empty(),
            "declared domain tags that never reach all_tags(): {missing:?}. Every \
             uniqueness and prefix-freedom check in this module traverses that \
             registry, so an unregistered tag is a tag nothing checks."
        );

        assert_eq!(
            declared_bytes, registered_bytes,
            "declared and registered domain tags differ as MULTISETS — either a \
             registry entry has no declaration, or one side carries a duplicate"
        );
    }

    /// Constant names are unique. Checked source-side because the registry does
    /// not carry names; two constants sharing a name cannot both compile, but
    /// this catches the scan finding one twice, which would mask a real gap.
    #[test]
    fn declared_domain_tag_constant_names_are_unique() {
        let declared = declared_tags_from_source();
        let mut names: Vec<&str> = declared.iter().map(|(n, _)| n.as_str()).collect();
        names.sort_unstable();
        let unique: HashSet<&str> = names.iter().copied().collect();
        assert_eq!(
            unique.len(),
            names.len(),
            "a domain-tag constant name was declared more than once"
        );
    }

    /// SoFi §14.1, MR-SOFI-0105: a retired domain is never reused. No
    /// registered tag names one, and no `tagged_domain!` anywhere in Core's
    /// sources declares one, registered or not.
    #[test]
    fn no_tag_reuses_a_retired_domain() {
        const RETIRED: &[&str] = &[
            "DSM/sofi/route-outcome/v2",
            "DSM/wallet-backup/v1",
            "DSM/wallet-backup/seed/v1",
            "DSM/sofi/trader-precommit-sign/v1",
            "DSM/sofi/resolution-claim-sign/v1",
            "DSM/recipient-economic-release-sign/v1",
            "DSM/recipient-economic-release/v1",
            "DSM/relationship-finalized/v1",
            "DSM/relationship-finalized-artifact/v1",
            "DSM/relationship-join/v1",
        ];
        for tag in all_tags() {
            assert!(
                !RETIRED
                    .iter()
                    .any(|retired| retired.as_bytes() == tag.source_bytes()),
                "the registered tag {:?} reuses a retired domain",
                String::from_utf8_lossy(tag.source_bytes())
            );
        }
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut pending = vec![src];
        while let Some(dir) = pending.pop() {
            let entries = match std::fs::read_dir(&dir) {
                Ok(entries) => entries,
                Err(e) => panic!("read {}: {e}", dir.display()),
            };
            for entry in entries {
                let path = match entry {
                    Ok(entry) => entry.path(),
                    Err(e) => panic!("an entry of {}: {e}", dir.display()),
                };
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                if path.extension().and_then(|e| e.to_str()) != Some("rs") {
                    continue;
                }
                let text = match std::fs::read_to_string(&path) {
                    Ok(text) => text,
                    Err(e) => panic!("read {}: {e}", path.display()),
                };
                for retired in RETIRED {
                    let declared = format!("tagged_domain!(b\"{retired}\")");
                    assert!(
                        !text.contains(&declared),
                        "{} declares the retired domain {retired}",
                        path.display()
                    );
                }
            }
        }
    }

    /// Change-control tripwire. NOT a completeness guard — see the module note.
    #[test]
    fn the_declared_domain_tag_count_is_the_expected_one() {
        assert_eq!(
            all_tags().len(),
            EXPECTED_TAG_COUNT,
            "the registry size moved. If you added a domain tag, add it to the \
             appropriate TAGS array and bump EXPECTED_TAG_COUNT deliberately."
        );
    }

    /// Targeted membership for the domains a formal proof's premise rests on.
    ///
    /// The economic-SMT separation proof (lean4/DSMEconomicSmtSeparation.lean)
    /// reduces its cross-domain non-aliasing obligations to "these tags are
    /// pairwise distinct". That premise is only as strong as the registry the
    /// distinctness test traverses, so these six are asserted present by name
    /// rather than left to the count.
    #[test]
    fn the_domains_a_proof_depends_on_are_registered() {
        let registered: HashSet<Vec<u8>> = all_tags()
            .iter()
            .map(|t| t.source_bytes().to_vec())
            .collect();

        let required: &[&[u8]] = &[
            // The economic-SMT domains frozen by amendment 2c-C2 that survive
            // the node cut (the vault-reserve and settlement-receipt keys went
            // with the old market's leaf classes).
            b"DSM/economic-balance-key/v1",
            b"DSM/economic-consumed-source-key/v1",
            b"DSM/economic-smt-leaf/v1",
            b"DSM/economic-smt-node/v1",
            b"DSM/economic-leaf-state/v1",
            b"DSM/trader-economic-root-register-key/v1",
        ];

        for tag in required {
            assert!(
                registered.contains(*tag),
                "{} is not in all_tags(), so no uniqueness or prefix-freedom \
                 check covers it",
                String::from_utf8_lossy(tag)
            );
        }
    }
}
