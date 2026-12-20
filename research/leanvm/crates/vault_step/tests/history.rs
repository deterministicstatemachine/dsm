//! The history append (`guests/history.py`) under both accumulators against the reference
//! (`vault_step::history`): the root after is the reference's, from the root before, and nothing else proves.
mod common;

use common::{refused, run, stream};
use primitives::field::F128;
use vault_step::history::{AppendWitness, DEPTH, Entry, Fixed, Frontier, Kind, Mmr, TOP, empty, fixed_hints, hints, program};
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

fn stand_in(l: usize) -> D32 {
    vault_step::reference::h(b"test/history/subtree", &[&(l as u64).to_le_bytes()])
}

/// The fixed tree's root before and after position q (2 or more) and q's siblings: positions 1 .. q - 2 a stand-in
/// whole subtree at each level (the append reads none of them), then position q - 1, then q.
fn far(q: u64) -> (D32, D32, Vec<D32>) {
    let mut t = Frontier::with_subtrees(q - 2, stand_in);
    t.append(&entry(q - 1));
    let (old, sib) = (t.root(), t.siblings());
    t.append(&entry(q));
    (old, t.root(), sib)
}

/// Positions at and past 2^32, to the last u64: the tree of 32 levels to 2^32 - 1, widened at 2^32, of 64 levels
/// after; each append gives the reference's root.
#[test]
fn an_append_at_any_u64_position_gives_the_references_root() {
    let p = program(Kind::Fixed);
    let q32 = 1u64 << 32;
    for q in [q32 - 1, q32, q32 + 1, q32 + 2, 1 << 33, (1 << 33) + 1, 1 << 48, 1 << 63, u64::MAX - 1, u64::MAX] {
        let (old, new, sib) = far(q);
        assert_eq!(sib.len(), if q < q32 { DEPTH } else { TOP });
        let (witness, statement) = hints(&entry(q), &old, &new, &AppendWitness::Fixed(sib));
        run(&p, &witness, statement).unwrap_or_else(|e| panic!("at {q}: {e}"));
    }
}

/// Each reading of the tree's height is pinned: a position at or past 2^32 read in 32 levels, one below it read in
/// 64, the root before at 2^32 taken as already of 64 levels, a changed sibling or digit: none proves.
#[test]
fn the_trees_height_is_the_positions() {
    let p = program(Kind::Fixed);
    let q32 = 1u64 << 32;
    let with = |q: u64, sib: &[D32], hi: bool| -> Vec<(String, Vec<Vec<F128>>)> {
        let (bits_name, n) = if hi { ("hx_bits64", 64) } else { ("hx_bits", 32) };
        vec![
            ("hx_entry".to_string(), vec![vault_step::history::entry_cells(&entry(q))]),
            ("hx_hi".to_string(), vec![vec![F128::from(u128::from(hi))]]),
            (bits_name.to_string(), vec![(0..n).map(|l| F128::from(u128::from((q >> l) & 1))).collect()]),
            ("hx_sib".to_string(), vec![sib.iter().flat_map(|d| vault_step::program::cells(d)).collect()]),
        ]
    };
    let statement = |old: &D32, new: &D32| hints(&entry(1), old, new, &AppendWitness::Fixed(vec![])).1;
    let old_of = |w: &mut Vec<(String, Vec<Vec<F128>>)>, old: &D32| {
        w.push(("hx_old".to_string(), vec![vault_step::program::cells(old).to_vec()]));
    };
    for q in [q32, q32 + 1, u64::MAX] {
        let (old, new, sib) = far(q);
        // In 32 levels: q's low 32 digits, its low 32 siblings, the root they fold to.
        let low = vault_step::history::fold(vault_step::history::leaf(&entry(q)), q, &sib[..DEPTH]);
        let mut w = with(q, &sib[..DEPTH], false);
        old_of(&mut w, &old);
        refused(&p, &format!("{q} read in 32 levels"), &w, statement(&old, &low));
        let mut w = with(q, &sib, true);
        old_of(&mut w, &old);
        run(&p, &w, statement(&old, &new)).unwrap_or_else(|e| panic!("{q}, the honest hints written out: {e}"));
        let mut changed = w.clone();
        stream(&mut changed, "hx_sib")[0][2 * DEPTH + 1] += F128::new(1, 0);
        refused(&p, &format!("{q}: a changed sibling above 2^32"), &changed, statement(&old, &new));
        let mut changed = w.clone();
        stream(&mut changed, "hx_bits64")[0][40] += F128::new(1, 0);
        refused(&p, &format!("{q}: another position's digits"), &changed, statement(&old, &new));
    }
    // Below 2^32 read in 64 levels: q's digits (none set at or above 2^32) and the root of 64 levels they fold to.
    for q in [5u64, q32 - 1] {
        let (old, _, sib) = far(q);
        let mut wide = sib.clone();
        wide.extend((DEPTH..TOP).map(empty));
        let mut wold = old;
        for l in DEPTH..TOP {
            wold = vault_step::history::node(&wold, &empty(l));
        }
        let new = vault_step::history::fold(vault_step::history::leaf(&entry(q)), q, &wide);
        let mut w = with(q, &wide, true);
        old_of(&mut w, &wold);
        refused(&p, &format!("{q} read in 64 levels"), &w, statement(&wold, &new));
    }
    // At 2^32 the root before is of 32 levels: the root before already widened is no history's.
    let (old, new, sib) = far(q32);
    let mut wold = old;
    for l in DEPTH..TOP {
        wold = vault_step::history::node(&wold, &empty(l));
    }
    let (witness, st) = hints(&entry(q32), &wold, &new, &AppendWitness::Fixed(sib.clone()));
    refused(&p, "2^32 from a root before of 64 levels", &witness, st);
    // The hints the merge and the reserve step take are the standalone program's.
    assert_eq!(
        fixed_hints(q32, &sib).into_iter().map(|(k, _)| k).collect::<Vec<_>>(),
        ["hx_hi", "hx_bits64", "hx_sib"]
    );
}
