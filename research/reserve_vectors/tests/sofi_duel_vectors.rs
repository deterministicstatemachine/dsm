// SPDX-License-Identifier: Apache-2.0

//! What occupies a computed escrow vault's match cell (SoFi §19.10, Amendment S22), built with DSM Core's public API
//! and given Core's verdict under the production registry: `sofi::computed::match_occupant(bytes, K_match,
//! dsm_sdk::sdk::outcome_programs::registry())`, the registry every SDK verifier runs, in which `wildstate-duel` v1
//! is the one program registered.
//!
//! A row's verdict is `accepted: ` and the label the occupant gives (`a-wins` or `b-wins`), or `refused: ` and Core's
//! refusal (its `Debug`).
//!
//! ## The vector (`vectors/sofi_duel.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes: `rows` (the
//! row names, comma separated), then for each row `{row}_bytes` (what the match cell holds), `{row}_cell` (the
//! match cell `K_match` the verdict is for) and `{row}_verdict`.
//!
//! ### Accepted rows
//!
//! - `v00`.. : every frozen conformance vector of `wildstate-duel` v1 (`VECTORS_V1`), staked as the SDK stakes it
//!   (`outcome_programs::staked_setup`), played as a transcript of whole turns (each side's Commit, then each side's
//!   Reveal), both sides signing the head of their last entry.
//! - `t_garbled`: side A reveals each garbled form of a move (every way bytes miss a canonical `DuelMoveV1`), then
//!   side B knocks A's creature out.
//! - `t_resign_entry`: side B resigns with a Core `Resign` entry while its turn's commitment is open: `a-wins`.
//! - `t_resign_first`: side A's `Resign` is the first entry: one side played, one signature, `b-wins`.
//! - `t_cap_tiebreak`: sixty turns of passes between equal teams: decided at the cap on equal HP by the tiebreak
//!   seed's parity (the duel has no draw).
//! - `t_both_resign`: both sides reveal a resignation in one turn: decided as at the cap.
//! - `t_largest`: the largest transcript Core accepts: the widest setup (both duel session keys 4,096 bytes, three
//!   creatures a side), sixty turns of 64-byte reveals (240 entries).
//! - `e_equiv_a`, `e_equiv_b`: an equivocation proof of each side's key: the other side wins.
//! - `e_other_program`: an equivocation proof whose table pins a program no registry runs: Core's
//!   `equivocation_authority` reads no program, so side A wins.
//!
//! ### Refused rows
//!
//! Each a transcript (or proof) in which only the named rule fails, signatures made over what the row carries.
//! `x_cell`: honest bytes at another match cell. `x_class`: a `MatchStart` at the match cell. `x_trailing`: a byte
//! after the outcome. `x_same_keys`: one session key for both sides. `x_reveal`: a start reveal opening nothing.
//! `x_setup_digest`: the table commits another setup. `x_index`, `x_commit_open`, `x_nothing`, `x_opening`,
//! `x_after_resign`, `x_side`, `x_kind`, `x_entry_trailing`: entries that are not a canonical transcript.
//! `x_sig_forged`, `x_sig_head`, `x_sig_missing`, `x_sig_extra`, `x_sig_order`, `x_sig_short`: signatures.
//! `x_last_commit`: the last entry opens nothing. `x_unregistered`: the table pins another program.
//! `x_setup_program`, `x_setup_reveal`, `x_setup_fainted`, `x_setup_anchor`, `x_setup_cap`, `x_setup_species`,
//! `x_setup_charges`, `x_setup_hp`, `x_setup_trailing`: setups the program refuses. `x_unfinished`: the match has
//! not ended. `x_after_end`: a turn after the end. `x_commit_early`: a move committed before the last turn was
//! revealed. `x_commit_late`: a commitment after the other side's reveal of its turn. `e_equal_heads`,
//! `e_forged`, `e_index0`: equivocation proofs.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use dsm::ccb::sigalg;
use dsm::common::domain_tags::{TAG_DSM_ESCROW_COMPUTED_MATCH, TAG_DSM_ESCROW_COMPUTED_TABLE};
use dsm::crypto::blake3::dsm_domain_hasher;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::sofi::computed::{
    genesis_head, head_statement, match_cell_of_table, match_occupant, move_commitment, next_head, setup_digest,
    start_commitment,
};
use dsm::sofi::wire::{
    ComputedTable, EntryKind, EscrowSigner, MatchSide, SideSignature, StartReveals, TranscriptEntry,
    TranscriptOutcome,
};
use dsm_sdk::sdk::outcome_programs::{registry, staked_setup};
use wildstate_duel::vectors::DuelVectorSetV1;
use wildstate_duel::{CreatureStateV1, DuelMoveV1, DuelSetupV2, DuelSide};

type D32 = [u8; 32];

fn d(tag: u8, i: u32) -> D32 {
    let mut out = [tag; 32];
    out[28..].copy_from_slice(&i.to_be_bytes());
    out
}

fn hash(tag: dsm::crypto::domain::TaggedHashDomain<'static>, parts: &[&[u8]]) -> D32 {
    let mut h = dsm_domain_hasher(tag);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

struct Keys {
    pk: Vec<u8>,
    sk: Vec<u8>,
}

fn keys(seed: u8) -> Keys {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a key pair");
    Keys { pk: kp.public_key.clone(), sk: kp.secret_key.clone() }
}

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

fn u32b(n: usize) -> [u8; 4] {
    u32::try_from(n).expect("a u32").to_be_bytes()
}

/// A computed table laid out by hand (Core's `ComputedTable::canonical`): `P ‖ setup_digest ‖ key_a ‖ key_b ‖
/// start_commitment_a ‖ start_commitment_b`, each key `u16be(alg) ‖ u32be(|key|) ‖ key`.
fn table_bytes(program: &D32, sd: &D32, ka: &[u8], kb: &[u8], ca: &D32, cb: &D32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(program);
    out.extend_from_slice(sd);
    for k in [ka, kb] {
        out.extend_from_slice(&sigalg::SPHINCS_PLUS_SPX256F.to_be_bytes());
        out.extend_from_slice(&u32b(k.len()));
        out.extend_from_slice(k);
    }
    out.extend_from_slice(ca);
    out.extend_from_slice(cb);
    out
}

/// `K_match = H(computed-match/v1 ‖ Y ‖ H(computed-table/v1 ‖ table))`, over the table's bytes as laid out.
fn cell_of(y: &D32, table: &[u8]) -> D32 {
    hash(TAG_DSM_ESCROW_COMPUTED_MATCH, &[y, &hash(TAG_DSM_ESCROW_COMPUTED_TABLE, &[table])])
}

/// A transcript outcome laid out by hand (Core's `TranscriptOutcome::encode`).
fn outcome_bytes(y: &D32, table: &[u8], setup: &[u8], ra: &D32, rb: &D32, entries: &[Vec<u8>], sigs: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x69, 0x00, 0x02];
    out.extend_from_slice(y);
    out.extend_from_slice(table);
    out.extend_from_slice(&u32b(setup.len()));
    out.extend_from_slice(setup);
    out.extend_from_slice(ra);
    out.extend_from_slice(rb);
    out.extend_from_slice(&u32b(entries.len()));
    for e in entries {
        out.extend_from_slice(&u32b(e.len()));
        out.extend_from_slice(e);
    }
    out.extend_from_slice(&u32b(sigs.len()));
    for (side, sig) in sigs {
        out.push(*side);
        out.extend_from_slice(&u32b(sig.len()));
        out.extend_from_slice(sig);
    }
    out
}

/// An equivocation proof laid out by hand (Core's `EquivocationProof::encode`).
fn equivocation_bytes(y: &D32, table: &[u8], side: u8, index: u32, heads: [(&D32, &[u8]); 2]) -> Vec<u8> {
    let mut out = vec![0x00, 0x6A, 0x00, 0x02];
    out.extend_from_slice(y);
    out.extend_from_slice(table);
    out.push(side);
    out.extend_from_slice(&index.to_be_bytes());
    for (head, sig) in heads {
        out.extend_from_slice(head);
        out.extend_from_slice(&u32b(sig.len()));
        out.extend_from_slice(sig);
    }
    out
}

fn commit(index: u32, side: MatchSide, salt: &D32, played: &[u8]) -> Vec<u8> {
    TranscriptEntry::new(index, side, EntryKind::Commit { commitment: move_commitment(salt, played) })
        .expect("a commit")
        .encode()
}

fn reveal(index: u32, side: MatchSide, salt: &D32, played: &[u8]) -> Vec<u8> {
    TranscriptEntry::new(index, side, EntryKind::Reveal { salt: *salt, played: played.to_vec() }).expect("a reveal").encode()
}

fn resign(index: u32, side: MatchSide) -> Vec<u8> {
    TranscriptEntry::new(index, side, EntryKind::Resign).expect("a resign").encode()
}

fn salt(side: MatchSide, index: u32) -> D32 {
    d(0x5A ^ side.byte(), index)
}

/// Whole turns: side A commits at `4t + 1`, side B at `4t + 2`, A reveals at `4t + 3`, B at `4t + 4`.
fn turn_entries(turns: &[(Vec<u8>, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (t, (a, b)) in turns.iter().enumerate() {
        let base = 4 * t as u32;
        out.push(commit(base + 1, MatchSide::A, &salt(MatchSide::A, base + 1), a));
        out.push(commit(base + 2, MatchSide::B, &salt(MatchSide::B, base + 2), b));
        out.push(reveal(base + 3, MatchSide::A, &salt(MatchSide::A, base + 1), a));
        out.push(reveal(base + 4, MatchSide::B, &salt(MatchSide::B, base + 2), b));
    }
    out
}

/// The head after each entry over the entries' exact bytes (h_0 first), and the index of each side's last entry
/// (the side byte at offset 8 of each entry), whatever the entries are.
fn heads_of(cell: &D32, sd: &D32, entries: &[Vec<u8>]) -> (Vec<D32>, [Option<u32>; 2]) {
    let mut heads = vec![genesis_head(cell, sd)];
    let mut last = [None, None];
    for (i, e) in entries.iter().enumerate() {
        heads.push(next_head(heads.last().expect("a head"), e));
        match e.get(8) {
            Some(1) => last[0] = Some(i as u32 + 1),
            Some(2) => last[1] = Some(i as u32 + 1),
            _ => {}
        }
    }
    (heads, last)
}

fn sign(k: &Keys, cell: &D32, index: u32, head: &D32) -> Vec<u8> {
    sphincs_sign(&k.sk, &head_statement(cell, index, head)).expect("a signature")
}

/// A match: its `Y`, keys, setup and start entropy. The table is built from them unless a row changes it.
struct Game {
    y: D32,
    ka: Keys,
    kb: Keys,
    program: D32,
    setup: Vec<u8>,
    ra: D32,
    rb: D32,
}

impl Game {
    fn table(&self) -> Vec<u8> {
        table_bytes(
            &self.program,
            &setup_digest(&self.setup),
            &self.ka.pk,
            &self.kb.pk,
            &start_commitment(&self.ra),
            &start_commitment(&self.rb),
        )
    }

    fn cell(&self) -> D32 {
        cell_of(&self.y, &self.table())
    }

    /// Both sides' honest signatures over the heads of their last entries, in side order.
    fn signatures(&self, table: &[u8], entries: &[Vec<u8>]) -> Vec<(u8, Vec<u8>)> {
        let cell = cell_of(&self.y, table);
        let sd: D32 = table[32..64].try_into().expect("32");
        let (heads, last) = heads_of(&cell, &sd, entries);
        let mut sigs = Vec::new();
        for (side, k) in [(1u8, &self.ka), (2u8, &self.kb)] {
            if let Some(i) = last[usize::from(side - 1)] {
                sigs.push((side, sign(k, &cell, i, &heads[i as usize])));
            }
        }
        sigs
    }

    /// The honest outcome of `entries`, checked against Core's own encoder.
    fn outcome(&self, entries: &[Vec<u8>]) -> Vec<u8> {
        let table = self.table();
        let sigs = self.signatures(&table, entries);
        let bytes = outcome_bytes(&self.y, &table, &self.setup, &self.ra, &self.rb, entries, &sigs);
        let core_table = ComputedTable::new(
            self.program,
            setup_digest(&self.setup),
            EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &self.ka.pk).expect("a signer"),
            EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &self.kb.pk).expect("a signer"),
            start_commitment(&self.ra),
            start_commitment(&self.rb),
        )
        .expect("Core's table");
        assert_eq!(core_table.canonical(), table, "the table as Core lays it out");
        assert_eq!(match_cell_of_table(&self.y, &core_table), self.cell(), "the match cell as Core derives it");
        let sides = sigs
            .iter()
            .map(|(s, sig)| SideSignature::new(MatchSide::from_byte(*s).expect("a side"), sig).expect("a signature"))
            .collect();
        if let Ok(core) =
            TranscriptOutcome::new(self.y, core_table, &self.setup, StartReveals::new(self.ra, self.rb), entries.to_vec(), sides)
        {
            assert_eq!(core.encode(), bytes, "the outcome as Core lays it out");
        }
        bytes
    }

    /// An outcome with the given table, setup, reveals and signatures as given.
    fn outcome_with(&self, table: &[u8], setup: &[u8], entries: &[Vec<u8>], sigs: &[(u8, Vec<u8>)]) -> Vec<u8> {
        outcome_bytes(&self.y, table, setup, &self.ra, &self.rb, entries, sigs)
    }
}

fn mv(m: DuelMoveV1) -> Vec<u8> {
    m.encode()
}

fn strike() -> Vec<u8> {
    mv(DuelMoveV1::Move { index: 0 })
}

fn pass() -> Vec<u8> {
    mv(DuelMoveV1::Pass)
}

fn side_of(seed: u8, key_len: usize, team: Vec<CreatureStateV1>) -> DuelSide {
    DuelSide {
        genesis: d(0x47, u32::from(seed)),
        device_id: d(0x44, u32::from(seed)),
        session_public_key: (0..key_len).map(|i| (i as u8) ^ seed).collect(),
        poultice: 1,
        tonic: 1,
        team,
    }
}

fn born(tag: u32, species: u8) -> CreatureStateV1 {
    CreatureStateV1::birth(d(0x41, tag), species).expect("a creature")
}

/// The setup of a staked match of sides `a` and `b` under `program`, started on `ra` and `rb`.
fn setup_of(program: &D32, nonce: u32, ra: &D32, rb: &D32, a: DuelSide, b: DuelSide) -> Vec<u8> {
    DuelSetupV2::new(
        *program,
        d(0x4E, nonce),
        60,
        wildstate_duel::start_commitment(ra),
        wildstate_duel::start_commitment(rb),
        a,
        b,
    )
    .expect("a setup")
    .encode()
}

fn game(n: u32, setup: Vec<u8>, ra: D32, rb: D32) -> Game {
    Game { y: d(0x59, n), ka: keys(0xA1), kb: keys(0xB2), program: wildstate_duel::program_hash(), setup, ra, rb }
}

/// One creature a side (an embercub against a mossling), the plain match the refusal rows change.
fn base_game() -> Game {
    let p = wildstate_duel::program_hash();
    let (ra, rb) = (d(0x72, 1), d(0x72, 2));
    let setup = setup_of(&p, 1, &ra, &rb, side_of(1, 64, vec![born(1, 0)]), side_of(2, 64, vec![born(2, 1)]));
    game(1000, setup, ra, rb)
}

/// The base game's turns to a knockout: side B strikes, side A passes; the mossling's strike does 8 a turn (an
/// embercub of 40 HP falls at the fifth).
fn base_turns() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![(pass(), strike()); 5]
}

/// The verdict Core gives the bytes at the cell, under the production registry.
fn verdict(bytes: &[u8], cell: &D32) -> String {
    match match_occupant(bytes, cell, registry()) {
        Ok(o) => format!("accepted: {}", String::from_utf8_lossy(o.label())),
        Err(e) => format!("refused: {e:?}"),
    }
}

/// The offset of the first creature of side a in a setup whose side a has a `k`-byte session key.
fn first_creature(k: usize) -> usize {
    4 + 32 + 32 + 2 + 32 + 32 + 32 + 32 + 4 + k + 1 + 1 + 4
}

#[test]
fn computed_escrow_match_cells_with_cores_verdicts() -> Result<(), String> {
    let p = wildstate_duel::program_hash();
    assert!(registry().get(&p).is_some(), "the production registry runs wildstate-duel v1");
    let mut rows: Vec<(String, Vec<u8>, D32)> = Vec::new();

    // ── the frozen vectors, each staked and played as a transcript ──
    let set = DuelVectorSetV1::decode(wildstate_duel::VECTORS_V1).map_err(|e| format!("{e}"))?;
    for (i, v) in set.vectors.iter().enumerate() {
        let (setup, reveals) = staked_setup(p, v)?;
        let g = game(i as u32, setup, *reveals.side(MatchSide::A), *reveals.side(MatchSide::B));
        let turns: Vec<(Vec<u8>, Vec<u8>)> = v.opened.iter().map(|t| (t.a.clone(), t.b.clone())).collect();
        rows.push((format!("v{i:02}"), g.outcome(&turn_entries(&turns)), g.cell()));
    }

    // ── garbled reveals, then a knockout ──
    {
        let g = base_game();
        let garbled: Vec<Vec<u8>> = vec![
            vec![0x00],
            vec![0x57, 0x04, 0x00, 0x01],
            vec![0x57, 0x04, 0x00, 0x01, 0x00],
            vec![0x57, 0x04, 0x00, 0x01, 0x01],
            vec![0x57, 0x04, 0x00, 0x01, 0x01, 0x00],
            vec![0x57, 0x04, 0x00, 0x01, 0x04],
            vec![0x57, 0x04, 0x00, 0x01, 0x02, 0x00],
            vec![0x57, 0x04, 0x00, 0x01, 0x03, 0x00],
            vec![0x57, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00],
            vec![0x57, 0x04, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00],
            vec![0x57, 0x04, 0x00, 0x02, 0x02],
            vec![0x57, 0x05, 0x00, 0x01, 0x02],
            vec![0x56, 0x04, 0x00, 0x01, 0x00, 0x00],
            vec![0x57, 0x04, 0x01, 0x01, 0x01, 0x00, 0x00],
            vec![0x57; 64],
        ];
        let mut turns: Vec<(Vec<u8>, Vec<u8>)> = garbled.into_iter().map(|m| (m, pass())).collect();
        turns.extend(base_turns());
        rows.push(("t_garbled".into(), g.outcome(&turn_entries(&turns)), g.cell()));
    }

    // ── resignations ──
    {
        let g = base_game();
        let mut entries = turn_entries(&[(strike(), strike())]);
        entries.push(commit(5, MatchSide::A, &salt(MatchSide::A, 5), &strike()));
        entries.push(commit(6, MatchSide::B, &salt(MatchSide::B, 6), &strike()));
        entries.push(reveal(7, MatchSide::A, &salt(MatchSide::A, 5), &strike()));
        entries.push(resign(8, MatchSide::B));
        rows.push(("t_resign_entry".into(), g.outcome(&entries), g.cell()));
        rows.push(("t_resign_first".into(), g.outcome(&[resign(1, MatchSide::A)]), g.cell()));
        let both = mv(DuelMoveV1::Resign);
        rows.push(("t_both_resign".into(), g.outcome(&turn_entries(&[(strike(), pass()), (both.clone(), both)])), g.cell()));
    }

    // ── the cap ──
    {
        let (ra, rb) = (d(0x72, 3), d(0x72, 4));
        let setup = setup_of(&p, 2, &ra, &rb, side_of(3, 64, vec![born(3, 2)]), side_of(4, 64, vec![born(4, 2)]));
        let g = game(1001, setup, ra, rb);
        rows.push(("t_cap_tiebreak".into(), g.outcome(&turn_entries(&vec![(pass(), pass()); 60])), g.cell()));
    }

    // ── the largest transcript Core accepts ──
    {
        let (ra, rb) = (d(0x72, 5), d(0x72, 6));
        let a = side_of(5, 4096, vec![born(10, 3), born(11, 4), born(12, 5)]);
        let b = side_of(6, 4096, vec![born(13, 3), born(14, 4), born(15, 5)]);
        let setup = setup_of(&p, 3, &ra, &rb, a, b);
        let g = game(1002, setup, ra, rb);
        let wide: Vec<(Vec<u8>, Vec<u8>)> = (0..60u8).map(|t| (vec![0x57 ^ t; 64], vec![0x75 ^ t; 64])).collect();
        rows.push(("t_largest".into(), g.outcome(&turn_entries(&wide)), g.cell()));
    }

    // ── equivocation proofs ──
    {
        let g = base_game();
        let table = g.table();
        let cell = g.cell();
        for (name, side, k) in [("e_equiv_a", 1u8, &g.ka), ("e_equiv_b", 2u8, &g.kb)] {
            let (h1, h2) = (d(0x68, 1), d(0x68, 2));
            let (s1, s2) = (sign(k, &cell, 3, &h1), sign(k, &cell, 3, &h2));
            rows.push((name.into(), equivocation_bytes(&g.y, &table, side, 3, [(&h1, &s1), (&h2, &s2)]), cell));
        }
        let h1 = d(0x68, 1);
        let s1 = sign(&g.ka, &cell, 3, &h1);
        rows.push(("e_equal_heads".into(), equivocation_bytes(&g.y, &table, 1, 3, [(&h1, &s1), (&h1, &s1)]), cell));
        let h2 = d(0x68, 2);
        let mut s2 = sign(&g.ka, &cell, 3, &h2);
        s2[100] ^= 1;
        rows.push(("e_forged".into(), equivocation_bytes(&g.y, &table, 1, 3, [(&h1, &s1), (&h2, &s2)]), cell));
        let (z1, z2) = (sign(&g.ka, &cell, 0, &h1), sign(&g.ka, &cell, 0, &h2));
        rows.push(("e_index0".into(), equivocation_bytes(&g.y, &table, 1, 0, [(&h1, &z1), (&h2, &z2)]), cell));
    }

    // ── refusals of transcripts: only the named rule fails ──
    let g = base_game();
    let table = g.table();
    let cell = g.cell();
    let entries = turn_entries(&base_turns());
    let honest = g.outcome(&entries);
    rows.push(("x_cell".into(), honest.clone(), cell_of(&d(0x59, 999), &table)));
    {
        // An object of the start cell's class (0x006B) where the match cell's occupants belong: the class alone
        // refuses it.
        let mut start = vec![0x00, 0x6B, 0x00, 0x02];
        start.extend_from_slice(&g.y);
        start.extend_from_slice(&table);
        rows.push(("x_class".into(), start, cell));
    }
    let mut trailing = honest.clone();
    trailing.push(0);
    rows.push(("x_trailing".into(), trailing, cell));
    {
        let same = table_bytes(&p, &setup_digest(&g.setup), &g.ka.pk, &g.ka.pk, &start_commitment(&g.ra), &start_commitment(&g.rb));
        let sigs = g.signatures(&same, &entries);
        rows.push(("x_same_keys".into(), g.outcome_with(&same, &g.setup, &entries, &sigs), cell_of(&g.y, &same)));
    }
    {
        let mut bytes = outcome_bytes(&g.y, &table, &g.setup, &d(0x72, 99), &g.rb, &entries, &g.signatures(&table, &entries));
        rows.push(("x_reveal".into(), std::mem::take(&mut bytes), cell));
    }
    {
        let other = table_bytes(&p, &d(0x53, 1), &g.ka.pk, &g.kb.pk, &start_commitment(&g.ra), &start_commitment(&g.rb));
        let sigs = g.signatures(&other, &entries);
        rows.push(("x_setup_digest".into(), g.outcome_with(&other, &g.setup, &entries, &sigs), cell_of(&g.y, &other)));
    }
    let signed = |e: &[Vec<u8>]| g.outcome_with(&table, &g.setup, e, &g.signatures(&table, e));
    {
        let mut e = entries.clone();
        e[2] = reveal(4, MatchSide::A, &salt(MatchSide::A, 1), &pass());
        rows.push(("x_index".into(), signed(&e), cell));
        let mut e = entries.clone();
        e[1] = commit(2, MatchSide::A, &salt(MatchSide::A, 2), &pass());
        rows.push(("x_commit_open".into(), signed(&e), cell));
        let mut e = entries.clone();
        e[0] = reveal(1, MatchSide::A, &salt(MatchSide::A, 1), &pass());
        rows.push(("x_nothing".into(), signed(&e), cell));
        let mut e = entries.clone();
        e[2] = reveal(3, MatchSide::A, &salt(MatchSide::A, 77), &pass());
        rows.push(("x_opening".into(), signed(&e), cell));
        let mut e = vec![resign(1, MatchSide::A)];
        e.push(commit(2, MatchSide::B, &salt(MatchSide::B, 2), &pass()));
        rows.push(("x_after_resign".into(), signed(&e), cell));
        let mut e = entries.clone();
        e[0][8] = 3;
        rows.push(("x_side".into(), signed(&e), cell));
        let mut e = entries.clone();
        e[0][9] = 4;
        rows.push(("x_kind".into(), signed(&e), cell));
        let mut e = entries.clone();
        e[0].push(0);
        rows.push(("x_entry_trailing".into(), signed(&e), cell));
    }
    {
        let mut sigs = g.signatures(&table, &entries);
        sigs[0].1[777] ^= 0x10;
        rows.push(("x_sig_forged".into(), g.outcome_with(&table, &g.setup, &entries, &sigs), cell));
        let (heads, _) = heads_of(&cell, &setup_digest(&g.setup), &entries);
        let mut sigs = g.signatures(&table, &entries);
        sigs[1].1 = sign(&g.kb, &cell, 18, &heads[18]);
        rows.push(("x_sig_head".into(), g.outcome_with(&table, &g.setup, &entries, &sigs), cell));
        let sigs = g.signatures(&table, &entries);
        rows.push(("x_sig_missing".into(), g.outcome_with(&table, &g.setup, &entries, &sigs[..1]), cell));
        let one = vec![resign(1, MatchSide::A)];
        let (h1, _) = heads_of(&cell, &setup_digest(&g.setup), &one);
        let sigs = vec![(1u8, sign(&g.ka, &cell, 1, &h1[1])), (2u8, sign(&g.kb, &cell, 1, &h1[1]))];
        rows.push(("x_sig_extra".into(), g.outcome_with(&table, &g.setup, &one, &sigs), cell));
        let mut sigs = g.signatures(&table, &entries);
        sigs.swap(0, 1);
        rows.push(("x_sig_order".into(), g.outcome_with(&table, &g.setup, &entries, &sigs), cell));
        let mut sigs = g.signatures(&table, &entries);
        sigs[0].1.pop();
        rows.push(("x_sig_short".into(), g.outcome_with(&table, &g.setup, &entries, &sigs), cell));
        let mut e = entries.clone();
        e.push(commit(21, MatchSide::A, &salt(MatchSide::A, 21), &pass()));
        rows.push(("x_last_commit".into(), signed(&e), cell));
    }
    {
        let other = d(0x50, 1);
        let og = Game { program: other, ..base_game() };
        rows.push(("x_unregistered".into(), og.outcome(&entries), og.cell()));
    }
    // Setups the program refuses: the table commits each (its digest, the same commitments), so Core reaches the
    // program.
    let setup_row = |name: &str, setup: Vec<u8>, rows: &mut Vec<(String, Vec<u8>, D32)>| {
        let sg = Game { setup, ..base_game() };
        rows.push((name.into(), sg.outcome(&entries), sg.cell()));
    };
    {
        let (ra, rb) = (g.ra, g.rb);
        let s = setup_of(&d(0x50, 1), 1, &ra, &rb, side_of(1, 64, vec![born(1, 0)]), side_of(2, 64, vec![born(2, 1)]));
        setup_row("x_setup_program", s, &mut rows);
        let s = setup_of(&p, 1, &d(0x72, 98), &rb, side_of(1, 64, vec![born(1, 0)]), side_of(2, 64, vec![born(2, 1)]));
        setup_row("x_setup_reveal", s, &mut rows);
        let at = first_creature(64);
        let mut s = g.setup.clone();
        s[at + 41..at + 43].copy_from_slice(&0u16.to_be_bytes());
        setup_row("x_setup_fainted", s, &mut rows);
        let s2 = setup_of(&p, 1, &ra, &rb, side_of(1, 64, vec![born(1, 0)]), side_of(2, 64, vec![born(2, 1)]));
        let mut s = s2.clone();
        let other_anchor = s.len() - 51 + 4;
        let anchor: Vec<u8> = s[at + 4..at + 36].to_vec();
        s[other_anchor..other_anchor + 32].copy_from_slice(&anchor);
        setup_row("x_setup_anchor", s, &mut rows);
        let mut s = g.setup.clone();
        s[68..70].copy_from_slice(&61u16.to_be_bytes());
        setup_row("x_setup_cap", s, &mut rows);
        let mut s = g.setup.clone();
        s[at + 36] = 7;
        setup_row("x_setup_species", s, &mut rows);
        let mut s = g.setup.clone();
        s[at + 48] += 1;
        setup_row("x_setup_charges", s, &mut rows);
        let mut s = g.setup.clone();
        s[at + 41..at + 43].copy_from_slice(&41u16.to_be_bytes());
        setup_row("x_setup_hp", s, &mut rows);
        let mut s = g.setup.clone();
        s.push(0);
        setup_row("x_setup_trailing", s, &mut rows);
    }
    {
        rows.push(("x_unfinished".into(), signed(&turn_entries(&base_turns()[..4])), cell));
        let mut more = base_turns();
        more.push((pass(), strike()));
        rows.push(("x_after_end".into(), signed(&turn_entries(&more)), cell));
        // A's second-turn commitment before B revealed the first turn.
        let e = vec![
            commit(1, MatchSide::A, &salt(MatchSide::A, 1), &pass()),
            commit(2, MatchSide::B, &salt(MatchSide::B, 2), &strike()),
            reveal(3, MatchSide::A, &salt(MatchSide::A, 1), &pass()),
            commit(4, MatchSide::A, &salt(MatchSide::A, 4), &pass()),
            reveal(5, MatchSide::B, &salt(MatchSide::B, 2), &strike()),
            commit(6, MatchSide::B, &salt(MatchSide::B, 6), &strike()),
            reveal(7, MatchSide::A, &salt(MatchSide::A, 4), &pass()),
        ];
        rows.push(("x_commit_early".into(), signed(&e), cell));
        // B commits after A revealed its move of the turn.
        let e = vec![
            commit(1, MatchSide::A, &salt(MatchSide::A, 1), &pass()),
            reveal(2, MatchSide::A, &salt(MatchSide::A, 1), &pass()),
            commit(3, MatchSide::B, &salt(MatchSide::B, 3), &strike()),
            reveal(4, MatchSide::B, &salt(MatchSide::B, 3), &strike()),
        ];
        rows.push(("x_commit_late".into(), signed(&e), cell));
    }

    // ── an equivocation proof whose table pins another program: Core's equivocation_authority reads no program ──
    {
        let mut g = base_game();
        g.program = d(0x50, 1);
        let table = g.table();
        let cell = g.cell();
        let (h1, h2) = (d(0x68, 1), d(0x68, 2));
        let (s1, s2) = (sign(&g.kb, &cell, 3, &h1), sign(&g.kb, &cell, 3, &h2));
        rows.push(("e_other_program".into(), equivocation_bytes(&g.y, &table, 2, 3, [(&h1, &s1), (&h2, &s2)]), cell));
    }

    let mut out = Vec::new();
    let names: Vec<&str> = rows.iter().map(|(n, ..)| n.as_str()).collect();
    put(&mut out, "rows", names.join(",").as_bytes());
    for (name, bytes, cell) in &rows {
        let v = verdict(bytes, cell);
        let accepted = !name.starts_with("x_") && !matches!(name.as_str(), "e_equal_heads" | "e_forged" | "e_index0");
        assert_eq!(v.starts_with("accepted"), accepted, "{name}: {v}");
        eprintln!("{name:18} {:>7} bytes  {v}", bytes.len());
        put(&mut out, &format!("{name}_bytes"), bytes);
        put(&mut out, &format!("{name}_cell"), cell);
        put(&mut out, &format!("{name}_verdict"), v.as_bytes());
    }
    kept_vector("sofi_duel.bin", &out)
}


// ── the start cell: 0x006B MatchStart ──────────────────────────────────────────────────────────────────────────

use dsm::sofi::computed::{assemble_start, sign_ready, sign_withdraw, start_cell_key, start_occupant};
use dsm::sofi::wire::{MatchStart, StartBody};

/// A `MatchStart` laid out by hand (Core's `MatchStart::encode`): a Start (`kind` 1, both ready signatures, both
/// start reveals) or a Withdraw (`kind` 2, the side byte, its signature).
fn start_bytes(y: &D32, table: &[u8], kind: u8, body: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0x00, 0x6B, 0x00, 0x02];
    out.extend_from_slice(y);
    out.extend_from_slice(table);
    out.push(kind);
    for b in body {
        out.extend_from_slice(b);
    }
    out
}

fn part(b: &[u8]) -> Vec<u8> {
    let mut out = u32b(b.len()).to_vec();
    out.extend_from_slice(b);
    out
}

impl Game {
    fn core_table(&self) -> ComputedTable {
        ComputedTable::new(
            self.program,
            setup_digest(&self.setup),
            EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &self.ka.pk).expect("a signer"),
            EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &self.kb.pk).expect("a signer"),
            start_commitment(&self.ra),
            start_commitment(&self.rb),
        )
        .expect("Core's table")
    }

    fn start_cell(&self) -> D32 {
        start_cell_key(&self.cell())
    }

    fn ready(&self, side: MatchSide) -> Vec<u8> {
        let k = if side == MatchSide::A { &self.ka } else { &self.kb };
        sign_ready(&self.y, &self.core_table(), side, &k.sk).expect("a ready signature")
    }

    /// The honest Start, as Core's `assemble_start` makes it (it refuses one that does not prove its authority).
    fn start(&self) -> Vec<u8> {
        let s = assemble_start(
            &self.y,
            &self.core_table(),
            &self.ready(MatchSide::A),
            &self.ready(MatchSide::B),
            StartReveals::new(self.ra, self.rb),
        )
        .expect("Core assembles the Start");
        let bytes = s.encode();
        let mut reveals = self.ra.to_vec();
        reveals.extend_from_slice(&self.rb);
        let by_hand = start_bytes(&self.y, &self.table(), 1, &[&part(&self.ready(MatchSide::A)), &part(&self.ready(MatchSide::B)), &reveals]);
        assert_eq!(bytes, by_hand, "the Start as Core lays it out");
        bytes
    }

    /// The honest Withdraw of `side`, as Core's `sign_withdraw` makes it.
    fn withdraw(&self, side: MatchSide) -> Vec<u8> {
        let k = if side == MatchSide::A { &self.ka } else { &self.kb };
        let w: MatchStart = sign_withdraw(&self.y, &self.core_table(), side, &k.sk).expect("a withdraw");
        let StartBody::Withdraw { signature, .. } = w.body() else { panic!("a withdraw") };
        let bytes = w.encode();
        assert_eq!(bytes, start_bytes(&self.y, &self.table(), 2, &[&[side.byte()], &part(signature)]), "the Withdraw as Core lays it out");
        bytes
    }
}

fn start_verdict(bytes: &[u8], start_cell: &D32) -> String {
    match start_occupant(bytes, start_cell) {
        Ok(kind) => format!("accepted: {}", match kind {
            dsm::sofi::wire::StartKind::Start => "start",
            dsm::sofi::wire::StartKind::Withdraw => "withdraw",
        }),
        Err(e) => format!("refused: {e:?}"),
    }
}

/// `sofi_duel_start.bin`: occupants of a computed vault's start cell `K_start = H(computed-start/v1 ‖ K_match)`, each
/// with Core's verdict there (`start_occupant`).
///
/// Accepted: `s_base` and `s_v00`..`s_v03` (Starts of the base game and of four frozen vectors' games), `w_a`, `w_b`
/// (each side's Withdraw), `s_other_program` (a Start whose table pins a program no registry runs: Core's
/// `start_authority` reads no program).
///
/// Refused, each with only the named rule failing: `r_cell`, `w_cell` (honest bytes of another match);
/// `r_ready_b_by_a` (B's slot holds A's ready), `r_ready_swapped`, `r_ready_forged`, `r_ready_other_match` (readies
/// over another match's `K_match`), `r_ready_withdraw_stmt` (readies over `m_withdraw`), `r_ready_short` (49,855
/// bytes), `r_ready_empty`, `r_ready_long` (65,537 bytes); `r_reveal_a`, `r_reveal_b` (a reveal opening nothing);
/// `r_kind0`, `r_kind3`; `r_trailing`, `r_truncated`; `r_class` (a transcript's class), `r_schema` (schema 1);
/// `r_same_keys`, `r_table_alg`; `w_by_other_key`, `w_ready_stmt` (a Withdraw over `m_ready`), `w_forged`,
/// `w_side0`, `w_side3`, `w_trailing`.
#[test]
fn computed_escrow_start_cells_with_cores_verdicts() -> Result<(), String> {
    let p = wildstate_duel::program_hash();
    let mut rows: Vec<(String, Vec<u8>, D32)> = Vec::new();
    let g = base_game();
    let (cell, kst) = (g.cell(), g.start_cell());
    rows.push(("s_base".into(), g.start(), kst));
    let set = DuelVectorSetV1::decode(wildstate_duel::VECTORS_V1).map_err(|e| format!("{e}"))?;
    for (i, v) in set.vectors.iter().take(4).enumerate() {
        let (setup, reveals) = staked_setup(p, v)?;
        let gi = game(i as u32, setup, *reveals.side(MatchSide::A), *reveals.side(MatchSide::B));
        rows.push((format!("s_v{i:02}"), gi.start(), gi.start_cell()));
    }
    rows.push(("w_a".into(), g.withdraw(MatchSide::A), kst));
    rows.push(("w_b".into(), g.withdraw(MatchSide::B), kst));
    {
        let mut go = base_game();
        go.program = d(0x50, 1);
        rows.push(("s_other_program".into(), go.start(), go.start_cell()));
    }

    // ── refusals ──
    let table = g.table();
    let (ra_sig, rb_sig) = (g.ready(MatchSide::A), g.ready(MatchSide::B));
    let mut reveals = g.ra.to_vec();
    reveals.extend_from_slice(&g.rb);
    let start = |a: &[u8], b: &[u8], rv: &[u8]| start_bytes(&g.y, &table, 1, &[&part(a), &part(b), rv]);
    let other = game(2000, g.setup.clone(), g.ra, g.rb);
    rows.push(("r_cell".into(), other.start(), kst));
    rows.push(("w_cell".into(), other.withdraw(MatchSide::A), kst));
    rows.push(("r_ready_b_by_a".into(), start(&ra_sig, &ra_sig, &reveals), kst));
    rows.push(("r_ready_swapped".into(), start(&rb_sig, &ra_sig, &reveals), kst));
    let mut forged = ra_sig.clone();
    forged[1000] ^= 1;
    rows.push(("r_ready_forged".into(), start(&forged, &rb_sig, &reveals), kst));
    let other_cell = other.cell();
    let ready_other = |k: &Keys| sphincs_sign(&k.sk, &hash(dsm::common::domain_tags::TAG_DSM_ESCROW_COMPUTED_READY, &[&other_cell])).expect("a signature");
    rows.push(("r_ready_other_match".into(), start(&ready_other(&g.ka), &ready_other(&g.kb), &reveals), kst));
    let m_withdraw = hash(dsm::common::domain_tags::TAG_DSM_ESCROW_COMPUTED_START_STATEMENT, &[&kst, &[2]]);
    let wd = |k: &Keys| sphincs_sign(&k.sk, &m_withdraw).expect("a signature");
    rows.push(("r_ready_withdraw_stmt".into(), start(&wd(&g.ka), &wd(&g.kb), &reveals), kst));
    rows.push(("r_ready_short".into(), start(&ra_sig[..ra_sig.len() - 1], &rb_sig, &reveals), kst));
    rows.push(("r_ready_empty".into(), start_bytes(&g.y, &table, 1, &[&u32b(0), &part(&rb_sig), &reveals]), kst));
    let mut long = ra_sig.clone();
    long.resize(65_537, 0);
    rows.push(("r_ready_long".into(), start(&long, &rb_sig, &reveals), kst));
    let mut bad = reveals.clone();
    bad[0] ^= 1;
    rows.push(("r_reveal_a".into(), start(&ra_sig, &rb_sig, &bad), kst));
    let mut bad = reveals.clone();
    bad[63] ^= 1;
    rows.push(("r_reveal_b".into(), start(&ra_sig, &rb_sig, &bad), kst));
    let honest = g.start();
    let mut k0 = honest.clone();
    k0[304] = 0;
    rows.push(("r_kind0".into(), k0, kst));
    let mut k3 = honest.clone();
    k3[304] = 3;
    rows.push(("r_kind3".into(), k3, kst));
    let mut tr = honest.clone();
    tr.push(0);
    rows.push(("r_trailing".into(), tr, kst));
    rows.push(("r_truncated".into(), honest[..honest.len() - 1].to_vec(), kst));
    let mut cl = honest.clone();
    cl[1] = 0x69;
    rows.push(("r_class".into(), cl, kst));
    let mut sc = honest.clone();
    sc[3] = 1;
    rows.push(("r_schema".into(), sc, kst));
    {
        let same = table_bytes(&g.program, &setup_digest(&g.setup), &g.ka.pk, &g.ka.pk, &start_commitment(&g.ra), &start_commitment(&g.rb));
        let c = start_cell_key(&cell_of(&g.y, &same));
        let r = |k: &Keys| sphincs_sign(&k.sk, &hash(dsm::common::domain_tags::TAG_DSM_ESCROW_COMPUTED_READY, &[&cell_of(&g.y, &same)])).expect("a signature");
        rows.push(("r_same_keys".into(), start_bytes(&g.y, &same, 1, &[&part(&r(&g.ka)), &part(&r(&g.ka)), &reveals]), c));
        let mut alg = table.clone();
        alg[65] = 0x03;
        let c = start_cell_key(&cell_of(&g.y, &alg));
        let r2 = |k: &Keys| sphincs_sign(&k.sk, &hash(dsm::common::domain_tags::TAG_DSM_ESCROW_COMPUTED_READY, &[&cell_of(&g.y, &alg)])).expect("a signature");
        rows.push(("r_table_alg".into(), start_bytes(&g.y, &alg, 1, &[&part(&r2(&g.ka)), &part(&r2(&g.kb)), &reveals]), c));
    }
    let wd_b = wd(&g.kb);
    rows.push(("w_by_other_key".into(), start_bytes(&g.y, &table, 2, &[&[1], &part(&wd_b)]), kst));
    rows.push(("w_ready_stmt".into(), start_bytes(&g.y, &table, 2, &[&[1], &part(&ra_sig)]), kst));
    let mut wf = wd(&g.ka);
    wf[5000] ^= 1;
    rows.push(("w_forged".into(), start_bytes(&g.y, &table, 2, &[&[1], &part(&wf)]), kst));
    rows.push(("w_side0".into(), start_bytes(&g.y, &table, 2, &[&[0], &part(&wd(&g.ka))]), kst));
    rows.push(("w_side3".into(), start_bytes(&g.y, &table, 2, &[&[3], &part(&wd(&g.ka))]), kst));
    let mut wt = g.withdraw(MatchSide::B);
    wt.push(0);
    rows.push(("w_trailing".into(), wt, kst));
    let _ = cell;

    let mut out = Vec::new();
    let names: Vec<&str> = rows.iter().map(|(n, ..)| n.as_str()).collect();
    put(&mut out, "rows", names.join(",").as_bytes());
    for (name, bytes, cell) in &rows {
        let v = start_verdict(bytes, cell);
        let accepted = !name.starts_with("r_") && !matches!(name.as_str(), "w_cell" | "w_by_other_key" | "w_ready_stmt" | "w_forged" | "w_side0" | "w_side3" | "w_trailing");
        assert_eq!(v.starts_with("accepted"), accepted, "{name}: {v}");
        eprintln!("{name:22} {:>7} bytes  {v}", bytes.len());
        put(&mut out, &format!("{name}_bytes"), bytes);
        put(&mut out, &format!("{name}_cell"), cell);
        put(&mut out, &format!("{name}_verdict"), v.as_bytes());
    }
    kept_vector("sofi_duel_start.bin", &out)
}
