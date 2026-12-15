//! Research build: the SoFi token-policy program (`guests/sofi_tpol.py`, `vault_step::sofi_tpol_program`, mark 27).
//!
//! The rows are `reserve_vectors/vectors/sofi_token_policy.bin`'s, each a token's commit and the policy bytes Core's
//! evidence holds under it, with Core's verdict (`vault_tokens_permitted`'s checks in its order). Every policy that
//! parses is read in segments to F_tp, and the reader's rule over the fact (`permitted`) gives Core's verdict: the
//! commit compared with the token's (NonVerifyingObject otherwise), then the transferable flag. Every policy Core does
//! not parse has no run: its honest hints fail a constraint of the arm whose rule the bytes break. A first segment
//! naming another commit or another end than the bytes' is refused by a constraint.
//!
//! TokenPolicyDoesNotParse and TokenNotTransferable cannot arise for a vault in an accepted lineage: every creation
//! refuses such a token before anything is debited (`economic/write_set.rs` 665-675 binds a market creation's funded
//! commits to the market policy's pair and runs `funded_tokens_permitted` over them, 762-797 re-hashing, parsing and
//! requiring `transferable`; 881 does the same for an escrow's terms' token); every verifier of a genesis runs the
//! same checks (`sofi/lineage.rs` `creation_accepted` 1096-1103 and 1121, `token_is_a_market_leg` 1138-1159);
//! validation reads a vault's state only from its accepted genesis or a generation the device established after it
//! (`sofi/resolve.rs` `gather`); and the policy slots never change after genesis (`sofi/validation.rs` 1235-1240
//! copies them into each post-state), while the commit is the hash of the bytes creation parsed. The `x_*` rows are
//! evidence built by hand: `x_nontransferable` still proves (the fact states the flag, the reader refuses), the rows
//! that do not parse have no proof and need none.
use std::sync::OnceLock;

use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::sofi_tpol_program::{self as tq, permitted, resolve, statement, Plan, Streams};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_token_policy.bin");

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 27
    fi, la, i0, i1, o0, o1 = tp_segment()
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn seg_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| tq::program_with(SEG_MAIN))
}

fn run_segment(policy: &[u8], plan: &Plan, k: usize, io: [F128; 8]) -> Result<(usize, usize), String> {
    let mut w = Streams::default();
    plan.hints(policy, k, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok((run.cycles, run.mem_used))
}

fn run_all(policy: &[u8], plan: &Plan, fact: &[u8; 32]) -> Result<(usize, usize), String> {
    let (mut c, mut m) = (0, 0);
    for k in 0..plan.segments.len() {
        let (from, to) = plan.digests(k, fact);
        let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
        let (cy, me) = std::panic::catch_unwind(|| run_segment(policy, plan, k, io))
            .map_err(|_| format!("segment {k} panicked"))?
            .map_err(|e| format!("segment {k}: {e}"))?;
        c = c.max(cy);
        m = m.max(me);
    }
    Ok((c, m))
}

/// Every row: its name, the token's commit, the policy bytes held, Core's verdict.
pub fn rows() -> Vec<(String, [u8; 32], Vec<u8>, String)> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    names
        .into_iter()
        .map(|n| {
            let commit: [u8; 32] = f[format!("{n}_commit").as_str()].try_into().expect("32");
            let policy = f[format!("{n}_policy").as_str()].to_vec();
            let v = String::from_utf8_lossy(f[format!("{n}_verdict").as_str()]).to_string();
            (n, commit, policy, v)
        })
        .collect()
}

#[test]
fn sofi_tpol_every_row_gives_cores_verdict_and_no_unparsed_policy_runs() {
    let (mut proven, mut refused, mut worst_c, mut worst_m) = (vec![], vec![], 0, 0);
    for (name, commit, policy, core) in rows() {
        let r = resolve(&policy);
        let ran = match &r {
            Ok(r) => {
                let plan = Plan::planned(&policy, &r.commit);
                run_all(&policy, &plan, &r.fact()).map(|cm| (cm, plan.segments.len()))
            }
            Err(e) => Err(e.to_string()),
        };
        match ran {
            Ok(((c, m), segs)) => {
                worst_c = worst_c.max(c);
                worst_m = worst_m.max(m);
                let r = r.unwrap();
                let ours = permitted(&commit, Some(&r));
                let agrees = match &ours {
                    Ok(Ok(())) => core == "permitted",
                    Ok(Err(v)) => core == format!("invalid: {v}"),
                    Err(_) => core == "refused: NonVerifyingObject",
                };
                eprintln!("TP {name:20} segments={segs} cycles={c} mem={m} reader={ours:?} Core={core}");
                assert!(agrees, "{name}: the reader over the fact gives Core's verdict");
                proven.push(name);
            }
            Err(e) => {
                eprintln!("TP {name:20} no run ({e}) Core={core}");
                assert_eq!(core, "invalid: TokenPolicyDoesNotParse", "{name}: only a policy Core does not parse has no run");
                refused.push(name);
            }
        }
    }
    assert_eq!(
        proven,
        ["t_plain", "t_flags", "t_faucet", "t_signers", "t_allowlist", "t_texts", "t_big", "x_nontransferable", "r_nonverifying"]
    );
    assert_eq!(
        refused,
        ["x_dup_signer", "x_trailing", "x_wrapper", "x_ticker", "x_bad_utf8", "x_blank_alias", "x_rule", "x_empty_blob"]
    );
    eprintln!("TP worst segment cycles={worst_c} memory={worst_m}");
}

#[test]
fn sofi_tpol_a_forged_commit_or_end_is_refused() {
    for (name, _, policy, core) in rows() {
        if core != "permitted" {
            continue;
        }
        let r = resolve(&policy).expect("a parsing policy");
        let honest = Plan::planned(&policy, &r.commit);
        if honest.segments.len() != 1 {
            continue;
        }
        let mut other = r.commit;
        other[0] ^= 1;
        let forged_fact = tq::Resolved { commit: other, transferable: r.transferable }.fact();
        let mut forged = honest.clone();
        forged.forged_commit = Some(other);
        assert!(run_all(&policy, &forged, &forged_fact).is_err(), "{name}: a forged commit runs");
        for end in [policy.len() as u64 - 1, policy.len() as u64 + 1] {
            let mut forged = honest.clone();
            forged.forged_end = Some(end);
            assert!(run_all(&policy, &forged, &r.fact()).is_err(), "{name}: a forged end {end} runs");
        }
        assert!(run_all(&policy, &honest, &r.fact()).is_ok(), "{name}: the honest run");
        eprintln!("TP {name:20} forged commit and ends refused");
    }
}
