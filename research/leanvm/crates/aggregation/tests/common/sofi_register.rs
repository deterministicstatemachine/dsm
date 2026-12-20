// Shared by the SoFi register tests (tests/sofi_range.rs, tests/sofi_carry.rs): a register's steps of a vector in
// sofi_range.bin's layout proven through the economic node, each from its carry before it to a carry owing nothing.
use aggregation::successor::{self as succ, Of};
use aggregation::{
    AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge, EconomicStep,
    EconomicStepKind, EconomicWork, OutputClaims, SuccessorRun, aggregate_economic, aggregate_economic_work,
};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::spx::PK_BYTES;
use vault_step::successor_stream as stream;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type Proven = (EconomicClaims, AggregateProof);

const GATE: usize = 1 << 24;
/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

pub fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

pub fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
    StepInputs {
        network: f["network"],
        storage_set_id: d32(f["storage_set_id"]),
        genesis: d32(field(f, row, "genesis")),
        device: d32(field(f, row, "device")),
        position_prev: u64::from_be_bytes(field(f, row, "position_prev").try_into().expect("a position")),
        root_prev: d32(field(f, row, "root_prev")),
        claim: field(f, row, "claim"),
        manifest: field(f, row, "manifest"),
        witness: field(f, row, "witness"),
        successor: field(f, row, "successor"),
        authority: field(f, row, "authority"),
    }
}

fn leaf_of() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release_run: None,
        source: None,
        reserve: None,
        successor_run: None,
    }
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
}

/// The committed words the prover's layout gives for `rows` and `memory` (`measure_payments::committed_of`).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// A signature's WOTS chain steps and its digits equal to 15.
fn steps_and_d15(key: &[u8; PK_BYTES], signed: &D32, signature: &[u8]) -> (u32, u32) {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0, 0);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    (steps, d15)
}

/// The words of a proof holding one signature at Core's signature bound (`long_successor::at_bound`).
fn at_bound(s: &Stats, steps: u32, d15: u32) -> usize {
    let pad = (STEP_BOUND - steps) as usize;
    let mut r = s.table_heights;
    r[6] += pad;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, r);
    r[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, r))
}

/// The worst words of every proof printed, for the row's summary.
#[derive(Default)]
struct Worst(usize, usize, u128);

impl Worst {
    /// One proof's statistics: held under the gate, and at the signature bound when it holds `signature`.
    fn take(&mut self, what: &str, s: &Stats, ms: u128, signature: Option<(&[u8; PK_BYTES], &D32, &[u8])>) {
        assert!(s.total_committed < GATE, "{what}: {} committed words", s.total_committed);
        let bound = match signature {
            Some((key, signed, sig)) => {
                let (steps, d15) = steps_and_d15(key, signed, sig);
                at_bound(s, steps, d15)
            }
            None => s.total_committed,
        };
        assert!(bound < GATE, "{what}: {bound} committed words at the signature bound");
        eprintln!(
            "TOKEN {what}: committed={} at_bound={bound} margin={} prove_ms={ms} memory={}",
            s.total_committed,
            GATE - bound,
            s.memory_used
        );
        self.0 = self.0.max(bound);
        self.1 += 1;
        self.2 += ms;
    }
}

fn work(worst: &mut Worst, what: &str, children: &[Proven], w: EconomicWork<'_>, signature: Option<(&[u8; PK_BYTES], &D32, &[u8])>) -> Proven {
    let t = std::time::Instant::now();
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(children, 1, w).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
    worst.take(what, &stats, t.elapsed().as_millis(), signature);
    (claims, proof)
}

fn step_node(worst: &mut Worst, what: &str, parent: Option<&Proven>, step: &EconomicStep<'_>) -> Proven {
    let t = std::time::Instant::now();
    let kids: Vec<Proven> = parent.cloned().into_iter().collect();
    let (claims, proof, stats) = aggregate_economic::<StableProver>(&kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(step))
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
    worst.take(what, &stats, t.elapsed().as_millis(), None);
    if std::env::var_os("DBG_STEP_LAYOUT").is_some() {
        let base = committed_of(stats.memory_used, stats.table_heights);
        let down = |n: usize| if n.is_power_of_two() { n / 2 } else { n.next_power_of_two() / 2 };
        let mut line = format!("LAYOUT {what}: memory={} rows={:?} committed={base}", stats.memory_used, stats.table_heights);
        line += &format!(" mem_down={}", base as i64 - committed_of(down(stats.memory_used), stats.table_heights) as i64);
        for t in 0..7 {
            let mut r = stats.table_heights;
            r[t] = down(r[t]);
            line += &format!(" t{t}_down={}", base as i64 - committed_of(stats.memory_used, r) as i64);
        }
        // Each table's headroom to the next bin (rows until its committed size grows) and the words one row past it
        // would cost; the memory's the same; the BLAKE3 table at each of its piece bounds past 4,096.
        let up = |n: usize| n.next_power_of_two() + 1;
        line += &format!(" mem_room={} mem_up={}", stats.memory_used.next_power_of_two() - stats.memory_used, committed_of(up(stats.memory_used), stats.table_heights) as i64 - base as i64);
        for t in 0..7 {
            let mut r = stats.table_heights;
            r[t] = up(r[t]);
            line += &format!(" t{t}_room={} t{t}_up={}", r[t] - 1 - stats.table_heights[t], committed_of(stats.memory_used, r) as i64 - base as i64);
        }
        for b in [4096, 4097, 5120, 5121, 6144, 6145] {
            let mut r = stats.table_heights;
            r[6] = b;
            line += &format!(" blake3@{b}={}", committed_of(stats.memory_used, r));
        }
        eprintln!("{line}");
    }
    (claims, proof)
}

/// The claim's own signature (S1, verified in the merge): its key, the digest signed, the signature.
fn claim_signature(claim: &[u8]) -> ([u8; PK_BYTES], D32, &[u8]) {
    let (decoded, signature) = econ::claim(claim).expect("Core's claim");
    (decoded.key, decoded.sign_digest, signature)
}

/// The merge of the claim registered for a step, held at the claim signature's bound.
fn merge(worst: &mut Worst, what: &str, step: Proven, claim: &[u8], owed: efp::Owed, history: &vault_step::history::Fixed, position: u64) -> Proven {
    let m = EconomicMerge { claim: claim.to_vec(), owed, history: history.siblings(position) };
    let (key, signed, sig) = claim_signature(claim);
    work(worst, what, &[step], EconomicWork::Merge(&m), Some((&key, &signed, sig)))
}

/// A successor evidence's fact proven by the SDK's call, each proof held under the gate, the last at the signature
/// bound: the facts node.
fn successor_fact(worst: &mut Worst, what: &str, evidence: &[u8], key: [u8; PK_BYTES], signed: D32, of: Of) -> Proven {
    let p = succ::prove::<StableProver>(evidence, key, signed, of).unwrap_or_else(|e| panic!("{what}: {e}"));
    let summary = stream::read(evidence).expect("Core's evidence");
    let sig = stream::signature(evidence, &summary);
    let n = p.count();
    for (k, (s, ms)) in p.stats.iter().enumerate() {
        let last = k + 1 == n;
        worst.take(&format!("{what} proof {k} of {n}"), s, *ms, last.then_some((&key, &signed, sig)));
    }
    p.facts
}

/// The reserve lineage's carry RC_g for the faucet claim `row`'s release (generation g): RC_1 from R_0, each later
/// carry extending the one before it (`reserve::extend`).
fn reserve_carry(f: &Fields, releases: &[&str], row: &str, release: &[u8]) -> Proven {
    let mut history = vault_step::history::Fixed::default();
    let mut parent: Option<Proven> = None;
    for (g, r) in releases.iter().enumerate() {
        let x = aggregation::reserve::extend::<StableProver>(parent.as_ref(), field(f, r, "release"), &history.siblings(g as u64 + 1))
            .unwrap_or_else(|e| panic!("{row}: RC_{} ({r}): {e:?}", g + 1));
        let c = aggregation::reserve::verify(&x.carry.0, &x.carry.1).expect("RC verifies");
        assert_eq!(c.generation, g as u64 + 1, "{r}: its generation");
        if *r == row {
            assert_eq!(field(f, r, "release"), release, "{row}: its release");
            return x.carry;
        }
        history.append(&c.entry());
        parent = Some(x.carry);
    }
    panic!("{row}: no release of the reserve's lineage")
}

/// A faucet claim at position 1 proven to its carry owing nothing (`long_successor::faucet_carry`): the step, the
/// merge, the authority leaf, the successor leaf, F_res from RC_1, the discharge.
fn faucet_carry(worst: &mut Worst, f: &Fields, releases: &[&str], row: &str, first: &StepInputs<'_>, release: &[u8]) -> (Proven, vault_step::history::Fixed, D32) {
    let faucet = econ::faucet_step(first, release).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let step1 = step_node(worst, &format!("{row}: the faucet step"), None, &step);
    let mut history = vault_step::history::Fixed::default();
    let carry = merge(worst, &format!("{row}: the faucet merge"), step1, first.claim, efp::Owed::of_faucet(&faucet), &history, 1);
    history.append(&entry_of(&carry.0.economic.expect("the carry")));
    let o = &faucet.owed;
    let authority = aggregation::authority::leaf_of::<StableProver>(first).unwrap_or_else(|e| panic!("{row}: the authority leaf: {e}"));
    let fs = stream::faucet_successor_fact(first.successor, &first.genesis, &first.device, &o[3].key).expect("Core's claim");
    let successor = successor_fact(worst, &format!("{row}: the faucet successor"), first.successor, o[3].key, o[3].message, Of::Faucet);
    let rc = reserve_carry(f, releases, row, release);
    let fa = efp::authority_fact_of(first.authority).expect("Core's authority");
    let two = work(
        worst,
        &format!("{row}: facts 1-2"),
        &[authority, successor],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa]), (1, vec![fs])], ..leaf_of() }),
        None,
    );
    let all = work(
        worst,
        &format!("{row}: facts 1-3"),
        &[two, rc],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa, fs])], reserve: Some(1), ..leaf_of() }),
        None,
    );
    let k1 = work(worst, &format!("{row}: discharge 1"), &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }), None);
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]), "{row}: K_1");
    (k1, history, faucet.witness.root)
}

/// The facts a step owes, proven and listed: the authority leaf when the first owed fact is the authority's, then
/// `rest` (each a proof whose list is one fact), combined two at a time by facts nodes; the last facts node's list is
/// the owed list.
fn owed_proven(worst: &mut Worst, what: &str, i: &StepInputs<'_>, owes: &[D32], rest: Vec<(D32, Proven, bool)>) -> Proven {
    // Each part: its facts, its proof, and whether it is a run (a policy's) the facts node takes whole.
    let mut parts: Vec<(Vec<D32>, Proven, bool)> = Vec::new();
    let rest_facts: Vec<D32> = rest.iter().map(|r| r.0).collect();
    if owes.len() > rest_facts.len() {
        assert_eq!(owes.len(), rest_facts.len() + 1, "{what}: the authority's fact and the rest");
        let authority = aggregation::authority::leaf_of::<StableProver>(i).unwrap_or_else(|e| panic!("{what}: the authority leaf: {e}"));
        parts.push((vec![owes[0]], authority, false));
    }
    assert_eq!(&owes[owes.len() - rest_facts.len()..], &rest_facts[..], "{what}: the owed facts' order");
    parts.extend(rest.into_iter().map(|(f, p, run)| (vec![f], p, run)));
    let mut acc = parts.remove(0);
    assert!(!acc.2, "{what}: a run is never first");
    for (k, (facts, proof, run)) in parts.into_iter().enumerate() {
        let node = if run {
            EconomicFacts { kids: vec![(0, acc.0.clone())], successor_run: Some(SuccessorRun { child: 1, cuts: vec![] }), ..leaf_of() }
        } else {
            EconomicFacts { kids: vec![(0, acc.0.clone()), (1, facts.clone())], ..leaf_of() }
        };
        let joined = work(worst, &format!("{what}: facts {}", k + 2), &[acc.1, proof], EconomicWork::Facts(&node), None);
        let mut all = acc.0;
        all.extend(facts);
        acc = (all, joined, false);
    }
    assert_eq!(acc.1 .0.economic.expect("a list").network, vault_step::facts::list(owes), "{what}: the facts proven are the owed list");
    acc.1
}

/// The list the carry owes: its own facts, after the authority's when the step does not inherit it (the carry's owed
/// digest says which).
fn owed_of(c: &aggregation::EconomicStatement, i: &StepInputs<'_>, own: &[D32]) -> Vec<D32> {
    if vault_step::facts::list(own) == c.owed {
        return own.to_vec();
    }
    let fa = efp::authority_fact_of(i.authority).expect("Core's authority");
    let all: Vec<D32> = std::iter::once(fa).chain(own.iter().copied()).collect();
    assert_eq!(vault_step::facts::list(&all), c.owed, "the carry owes the authority's fact and its own");
    all
}

/// The anchored policy's fact proven as the run of its segments, each held under the gate.
fn policy_run(worst: &mut Worst, what: &str, policy: &[u8], commit: D32) -> Proven {
    let (cuts, run, stats) = succ::prove_policy::<StableProver>(policy, commit).unwrap_or_else(|e| panic!("{what}: {e}"));
    let n = stats.len();
    for (k, (s, ms)) in stats.iter().enumerate() {
        worst.take(&format!("{what}: policy segment {k} of {n} (cuts {cuts:?})"), s, *ms, None);
    }
    run
}

/// A creation proven from the register's carry before it to its carry owing nothing: the step, the merge, the facts
/// it owes (the authority's unless inherited, the creation's successor fact, the anchored policy's fact), the
/// discharge. Answers the carry, and the history after it.
fn creation(worst: &mut Worst, f: &Fields, row: &str, parent: &Proven, mut history: vault_step::history::Fixed) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let policy = field(f, row, "policy");
    let step = econ::create_step(&i, policy).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let at = i.position_prev + 1;
    let node = EconomicStep { step: EconomicStepKind::Create(step.clone(), i.witness), position_prev: i.position_prev, root_prev: i.root_prev };
    let s = step_node(worst, &format!("{row}: the creation step"), Some(parent), &node);
    let owed = efp::Owed::of_create(&step);
    let carry = merge(worst, &format!("{row}: the merge"), s, i.claim, owed, &history, at);
    let c = carry.0.economic.expect("the carry");
    history.append(&entry_of(&c));
    let (key, signed) = (step.owed[3].key, step.owed[3].message);
    let fcs = stream::create_successor_fact(i.successor, &i.genesis, &i.device, &key).expect("Core's creation");
    let fpol = stream::anchored_policy_fact(policy, &step.witness.policy_commit).expect("Core's policy");
    let succ_proof = successor_fact(worst, &format!("{row}: the creation's successor"), i.successor, key, signed, Of::Debit);
    let pol = policy_run(worst, &format!("{row}: the anchored policy"), policy, step.witness.policy_commit);
    let slot_owes = owed_of(&c, &i, &[fcs, fpol]);
    let all = owed_proven(worst, row, &i, &slot_owes, vec![(fcs, succ_proof, false), (fpol, pol, true)]);
    let k = work(worst, &format!("{row}: the discharge"), &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }), None);
    let sk = k.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, step.witness.root, [0; 32]), "{row}: the carry");
    (k, history)
}

/// A SoFi step proven from the register's carry before it to its carry owing nothing: the step, the merge, the facts
/// it owes (the authority's unless inherited, the successor fact), the discharge. Answers the carry, and the history
/// after it.
fn sofi(worst: &mut Worst, f: &Fields, row: &str, parent: &Proven, mut history: vault_step::history::Fixed) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let step = econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let at = i.position_prev + 1;
    let node = EconomicStep { step: EconomicStepKind::Sofi(step.clone(), i.witness), position_prev: i.position_prev, root_prev: i.root_prev };
    let s = step_node(worst, &format!("{row}: the SoFi step"), Some(parent), &node);
    let owed = efp::Owed::of_sofi(&step);
    let carry = merge(worst, &format!("{row}: the merge"), s, i.claim, owed, &history, at);
    let c = carry.0.economic.expect("the carry");
    history.append(&entry_of(&c));
    let (key, signed) = (step.owed[3].key, step.owed[3].message);
    let fact = stream::sofi_successor_fact(i.successor, &i.genesis, &i.device, &key).expect("Core's SoFi step");
    let succ_proof = successor_fact(worst, &format!("{row}: the SoFi successor"), i.successor, key, signed, Of::Debit);
    let slot_owes = owed_of(&c, &i, &[fact]);
    let all = if slot_owes.len() == 1 {
        assert_eq!(slot_owes, [fact], "{row}: the owed fact");
        succ_proof
    } else {
        owed_proven(worst, row, &i, &slot_owes, vec![(fact, succ_proof, false)])
    };
    let k = work(worst, &format!("{row}: the discharge"), &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }), None);
    let sk = k.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, step.witness.root, [0; 32]), "{row}: the carry");
    (k, history)
}

/// A debit (a transfer or a burn) of the token proven from the register's carry before it to its carry owing nothing.
fn debit(worst: &mut Worst, f: &Fields, row: &str, parent: &Proven, mut history: vault_step::history::Fixed) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let step = econ::debit_step(&i).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let at = i.position_prev + 1;
    let node = EconomicStep { step: EconomicStepKind::Debit(step.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let s = step_node(worst, &format!("{row}: the debit step"), Some(parent), &node);
    let owed = efp::Owed::of(&step);
    let carry = merge(worst, &format!("{row}: the merge"), s, i.claim, owed, &history, at);
    let c = carry.0.economic.expect("the carry");
    history.append(&entry_of(&c));
    let (key, signed) = (step.owed[3].key, step.owed[3].message);
    let fact = stream::successor_fact(i.successor, &i.genesis, &i.device, &key).expect("Core's debit");
    let succ_proof = successor_fact(worst, &format!("{row}: the debit's successor"), i.successor, key, signed, Of::Debit);
    let slot_owes = owed_of(&c, &i, &[fact]);
    let all = if slot_owes.len() == 1 {
        assert_eq!(slot_owes, [fact], "{row}: the owed fact");
        succ_proof
    } else {
        owed_proven(worst, row, &i, &slot_owes, vec![(fact, succ_proof, false)])
    };
    let k = work(worst, &format!("{row}: the discharge"), &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }), None);
    let sk = k.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, step.witness.root, [0; 32]), "{row}: the carry");
    (k, history)
}

/// A debit of `f`'s row `row` proven from `parent`, a carry owing nothing of either program (a carry of this one, or a
/// SoFi conditional carry the ladder discharged, mark 18, a child of the third program), with the register's history
/// `history` over positions 1 ..= the parent's: the step, the merge, the successor fact, the discharge. Answers the
/// carry owing nothing, the worst words at the signature bound, the proofs made and the proving ms.
pub fn debit_over(f: &Fields, row: &str, parent: &Proven, history: vault_step::history::Fixed) -> (Proven, usize, usize, u128) {
    let mut w = Worst::default();
    let t = std::time::Instant::now();
    let (k, _) = debit(&mut w, f, row, parent, history);
    summary(&w, &format!("{row} (a debit)"), t);
    (k, w.0, w.1, w.2)
}

fn summary(worst: &Worst, what: &str, t: std::time::Instant) {
    eprintln!(
        "TOKEN {what}: {} proofs, worst {} committed words at the bound, margin {}, {} ms proving, {} ms in all",
        worst.1,
        worst.0,
        GATE - worst.0,
        worst.2,
        t.elapsed().as_millis()
    );
}

/// A register's rows of the vector `f` in order from its faucet claim: K_1, then each creation or SoFi step proven
/// from the carry before it to a carry owing nothing at the root Core's witness names. `releases`: the vector's faucet
/// releases in the reserve's order. `then`: rows each proven from the last carry (alternative steps at the same
/// position). Answers every row's carry.
pub fn carried_in(f: &Fields, releases: &[&str], rows: &[&str], then: &[&str]) -> Vec<(String, Proven)> {
    carried_with(f, releases, rows, then, &[])
}

/// [`carried_in`], with debits (`debit` rows) and credits (`credit` rows) too: a credit's source is its payer's carry at
/// the debit (its row `{row}_payer`), looked up in `payers` (the carries of registers carried before).
pub fn carried_with(f: &Fields, releases: &[&str], rows: &[&str], then: &[&str], payers: &[(String, Proven)]) -> Vec<(String, Proven)> {
    StableProver::init();
    let f = f.clone();
    let t = std::time::Instant::now();
    let mut all = Worst::default();
    let first = inputs(&f, rows[0]);
    let (mut carry, mut history, mut root) = faucet_carry(&mut all, &f, releases, rows[0], &first, field(&f, rows[0], "release"));
    summary(&all, &format!("{} (the faucet claim, K_1)", rows[0]), t);
    let mut out = vec![(rows[0].to_string(), carry.clone())];
    let step = |all: &mut Worst, row: &str, carry: &Proven, history: vault_step::history::Fixed, root: D32| {
        let i = inputs(&f, row);
        assert_eq!(i.root_prev, root, "{row} extends the carry before it");
        let kind = std::str::from_utf8(field(&f, row, "kind")).expect("a kind").to_string();
        let mut w = Worst::default();
        let tr = std::time::Instant::now();
        let (next, history) = match kind.as_str() {
            "create" => creation(&mut w, &f, row, carry, history),
            "vault" | "escrow" | "setup" => sofi(&mut w, &f, row, carry, history),
            "debit" => debit(&mut w, &f, row, carry, history),
            "credit" => {
                let payer = std::str::from_utf8(field(&f, row, "payer")).expect("a payer row");
                let source = &payers.iter().find(|(r, _)| r == payer).unwrap_or_else(|| panic!("{row}: {payer}'s carry")).1;
                credit(&mut w, &f, row, carry, history, source)
            }
            other => panic!("{row}: a {other} row"),
        };
        let k = next.0.economic.expect("the carry");
        assert_eq!(k.position, i.position_prev + 1, "{row}");
        summary(&w, &format!("{row} (a {kind})"), tr);
        all.0 = all.0.max(w.0);
        all.1 += w.1;
        all.2 += w.2;
        (next, history, k.root)
    };
    for row in &rows[1..] {
        (carry, history, root) = step(&mut all, row, &carry, history, root);
        out.push((row.to_string(), carry.clone()));
    }
    for row in then {
        let (alt, _, _) = step(&mut all, row, &carry, history.clone(), root);
        out.push((row.to_string(), alt));
    }
    summary(&all, &format!("register {}", &rows[0][..rows[0].len() - 1]), t);
    out
}

/// A credit's program inputs from its row: the register before it, its own evidence, manifest and witness, and the
/// payer's debit (its row `{row}_payer`), whose register before the debit holds the payer's terms.
fn credit_inputs<'a>(f: &Fields, row: &str, payer_inputs: &StepInputs<'a>, payer: &'a econ::DebitStep<'a>) -> vault_step::econ_program::CreditInputs<'a> {
    let i = inputs(f, row);
    let (manifest, acceptance_addr) = econ::faucet_manifest(i.manifest).expect("the credit's manifest");
    let witness = econ::credit_witness(i.witness).expect("the credit's witness");
    let (embedded_parent, c_dsm_plus) = econ::successor_pair(i.successor).expect("the credit's evidence");
    let (authority, _) = econ::authority(i.authority, &i.genesis, &i.device, &manifest.authority_position).expect("the credit's authority");
    vault_step::econ_program::CreditInputs {
        genesis: i.genesis,
        device: i.device,
        storage_set_id: i.storage_set_id,
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        c_dsm_plus,
        embedded_parent,
        manifest,
        acceptance_addr,
        witness,
        amount: payer.successor.amount,
        payer,
        payer_position_prev: payer_inputs.position_prev,
        payer_root_prev: payer_inputs.root_prev,
        authority,
    }
}

/// A credit (of any token) proven from the register's carry before it to its carry owing nothing: the step, the
/// merge, the facts it owes (the authority's unless inherited, the credit's own successor fact, and the source: the
/// payer's carry at its debit, owing nothing, taken by a facts node), the discharge.
fn credit(
    worst: &mut Worst,
    f: &Fields,
    row: &str,
    parent: &Proven,
    mut history: vault_step::history::Fixed,
    source: &Proven,
) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let payer_row = std::str::from_utf8(field(f, row, "payer")).expect("a payer row");
    let pi = inputs(f, payer_row);
    let payer = econ::debit_step(&pi).unwrap_or_else(|e| panic!("{row}: the payer's debit {payer_row}: {}", e.0));
    let c = credit_inputs(f, row, &pi, &payer);
    let at = i.position_prev + 1;
    let node = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let s = step_node(worst, &format!("{row}: the credit step"), Some(parent), &node);
    let owed = efp::Owed::of_credit(&c).unwrap_or_else(|e| panic!("{row}: the credit's owed values: {}", e.0));
    let carry = merge(worst, &format!("{row}: the merge"), s, i.claim, owed, &history, at);
    let k = carry.0.economic.expect("the carry");
    history.append(&entry_of(&k));
    let (key, signed) = (c.authority.key, vault_step::econ_program::credit_sign_digest(&c));
    let fc = stream::credit_successor_fact(i.successor, &i.genesis, &i.device, &key).expect("Core's credit");
    let own = successor_fact(worst, &format!("{row}: the credit's own successor"), i.successor, key, signed, Of::Credit);
    let ps = source.0.economic.expect("the payer's carry");
    assert_eq!((ps.kind, ps.position, ps.owed), (EconomicKind::Carry, pi.position_prev + 1, [0; 32]), "{row}: the source is the payer's carry at its debit");
    let src = vault_step::credit_facts::source(&ps.network, &ps.genesis, &ps.device, ps.position, &ps.anchors);
    let with_source = work(
        worst,
        &format!("{row}: facts (its successor, {payer_row}'s carry as the source)"),
        &[own, source.clone()],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fc])], source: Some(1), ..leaf_of() }),
        None,
    );
    let slot_owes = owed_of(&k, &i, &[fc, src]);
    let all = if slot_owes.len() == 2 {
        with_source
    } else {
        let authority = aggregation::authority::leaf_of::<StableProver>(&i).unwrap_or_else(|e| panic!("{row}: the authority leaf: {e}"));
        work(
            worst,
            &format!("{row}: facts (the authority's, then the rest)"),
            &[authority, with_source],
            EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![slot_owes[0]]), (1, vec![fc, src])], ..leaf_of() }),
            None,
        )
    };
    assert_eq!(all.0.economic.expect("a list").network, vault_step::facts::list(&slot_owes), "{row}: the facts proven are the owed list");
    let kd = work(worst, &format!("{row}: the discharge"), &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }), None);
    let sk = kd.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, c.witness.root, [0; 32]), "{row}: the carry");
    (kd, history)
}
