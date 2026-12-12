//! The history append (`guests/history.py`) under both accumulators against the reference
//! (`vault_step::history`): the root after is the reference's, from the root before, and nothing else proves.
mod common;

use common::{refused, run, stream};
use primitives::field::F128;
use vault_step::history::{AppendWitness, Entry, Fixed, Kind, Mmr, hints, program};
use vault_step::reference::D32;

fn entry(q: u64) -> Entry {
    let d = |k: u8| -> D32 { std::array::from_fn(|i| k.wrapping_mul(29).wrapping_add(i as u8)) };
    Entry { network: d(1), genesis: d(2), device: d(3), position: q, claim: d(q as u8 ^ 0x33), root: d(q as u8) }
}

/// Both histories over positions 1 .. q - 1, and what appending q is given and gives under each.
fn at(q: u64) -> [(Kind, D32, D32, AppendWitness); 2] {
    let (mut m, mut f) = (Mmr::default(), Fixed::default());
    for p in 1..q {
        m.append(&entry(p));
        f.append(&entry(p));
    }
    let (mo, fo, peaks, sib) = (m.root(), f.root(), m.peaks(), f.siblings(q));
    m.append(&entry(q));
    f.append(&entry(q));
    [
        (Kind::Mmr, mo, m.root(), AppendWitness::Mmr(peaks)),
        (Kind::Fixed, fo, f.root(), AppendWitness::Fixed(sib)),
    ]
}

#[test]
fn an_append_gives_the_references_root() {
    let programs = [program(Kind::Mmr), program(Kind::Fixed)];
    // The first position; powers of two and one less; a long run of set digits; position 489.
    for q in [1u64, 2, 3, 4, 7, 8, 63, 64, 255, 489] {
        for (k, (kind, old, new, w)) in at(q).into_iter().enumerate() {
            let (witness, statement) = hints(&entry(q), &old, &new, &w);
            run(&programs[k], &witness, statement).unwrap_or_else(|e| panic!("{kind:?} at {q}: {e}"));
        }
    }
}

#[test]
fn another_history_or_entry_is_refused() {
    let programs = [program(Kind::Mmr), program(Kind::Fixed)];
    let q = 23;
    for (k, (kind, old, new, w)) in at(q).into_iter().enumerate() {
        let p = &programs[k];
        let (honest, statement) = hints(&entry(q), &old, &new, &w);
        // The root before of another history, the statement it would publish.
        let mut other = old;
        other[0] ^= 1;
        let (witness, st) = hints(&entry(q), &other, &new, &w);
        refused(p, &format!("{kind:?}: another root before"), &witness, st);
        // A root after other than the reference's.
        let mut after = new;
        after[9] ^= 1;
        let (_, st) = hints(&entry(q), &old, &after, &w);
        refused(p, &format!("{kind:?}: another root after"), &honest, st);
        // A changed peak or sibling.
        let mut witness = honest.clone();
        let name = if kind == Kind::Mmr { "hx_peak" } else { "hx_sib" };
        stream(&mut witness, name)[0][1] += F128::new(1, 0);
        refused(p, &format!("{kind:?}: a changed {name}"), &witness, statement);
        // The digits of another position.
        let mut witness = honest.clone();
        stream(&mut witness, "hx_bits")[0][0] += F128::new(1, 0);
        refused(p, &format!("{kind:?}: another position's digits"), &witness, statement);
        // A digit that is not Boolean, whose weighted sum is still the position: 23 = 1 + 2 + 4 + 16 with digit 0
        // replaced by 3 and digit 1 by 1 (1 ⊕ 2·1 is not 3 in the field, so even this is refused by the sum).
        let mut witness = honest.clone();
        stream(&mut witness, "hx_bits")[0][0] = F128::new(3, 0);
        refused(p, &format!("{kind:?}: a digit that is not Boolean"), &witness, statement);
        // Position q appended where q - 1 was the last: the entry of another position.
        let (witness, _) = hints(&entry(q + 1), &old, &new, &w);
        refused(p, &format!("{kind:?}: the entry of another position"), &witness, statement);
    }
    // The fixed tree refuses an append over a leaf already written: position 5 again over the history to 23.
    let mut f = Fixed::default();
    for p in 1..=23 {
        f.append(&entry(p));
    }
    let old = f.root();
    let sib = f.siblings(5);
    let new = vault_step::history::fold(vault_step::history::leaf(&entry(5)), 5, &sib);
    let (witness, st) = hints(&entry(5), &old, &new, &AppendWitness::Fixed(sib));
    refused(&programs[1], "Fixed: a leaf already written", &witness, st);
}
