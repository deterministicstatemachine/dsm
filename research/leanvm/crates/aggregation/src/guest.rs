//! Compiling the guest to a fixed point on its own size, and what every prover and verifier derives from it once.

use super::placeholders::placeholder_map;
use super::statement::ECON_CELLS;
use claims::GuestVersion;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{CompiledProgram, Program};
use primitives::field::F128;
use std::sync::OnceLock;
use zkdsl_compiler::{compile, parse_with_replacements};

/// The aggregation guest's own zkDSL source.
const NODE_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/lean_ethereum.py"));

/// The aggregation guest's zkDSL source: the node's, with the vault step's (`guests/vault_step.py`, research build)
/// spliced in, its constants after the node's BLAKE3 IV and its functions ahead of the node's `main`. The constants
/// both programs define (`Y_TOWER`, the IV) are the node's.
pub(super) fn guest_source(version: GuestVersion) -> &'static str {
    static FIRST: OnceLock<String> = OnceLock::new();
    static SECOND: OnceLock<String> = OnceLock::new();
    static THIRD: OnceLock<String> = OnceLock::new();
    let first = FIRST.get_or_init(first_source);
    #[cfg(feature = "econ-unify")]
    {
        static UNIFIED: OnceLock<String> = OnceLock::new();
        let _ = (&SECOND, &THIRD);
        return match version {
            GuestVersion::V1 => first,
            GuestVersion::V2 | GuestVersion::V3 => UNIFIED.get_or_init(|| unified_source(&second_source(first))),
        };
    }
    // Each economic program its own, each verifying a child of the other in the recursion (`cross.rs`).
    #[cfg(not(feature = "econ-unify"))]
    match version {
        GuestVersion::V1 => first,
        GuestVersion::V2 => SECOND.get_or_init(|| super::cross::node_patches(cross_second(&second_source(first)))),
        GuestVersion::V3 => THIRD.get_or_init(|| {
            super::cross::third_patches(super::cross::node_patches(third_source(&second_source(first))))
        }),
    }
}

/// Measurement only (feature `econ-unify`): one economic program with both slots, the second program's economic slot
/// and the third's SoFi slot, dispatched by `u_sofi` (the mark a node states says which slot made it). One bytecode, one
/// Fiat-Shamir IV: a step whose parent is a conditional carry (mark 18) verifies it as a recursion child of this
/// bytecode, as it verifies a carry (mark 3), and the conditional carry may verify its trader's parent carry (mark 3 or
/// 18) as a child the same way (`ca_pchild`). Both are the same fs_seed and the same deferred bytecode claim as every
/// other child. Not shipped: `GuestVersion::V2` and `V3` both name this program while the feature is on.
#[cfg(feature = "econ-unify")]
fn unified_source(second: &str) -> String {
    let mut consts = String::new();
    let mut defs = String::new();
    for (c, d) in sofi_parts() {
        consts += &format!("{c}\n");
        defs += &format!("{d}\n");
    }
    // The conditional carry's trader parent as a recursion child (prototype).
    assert_eq!(defs.matches(CA_AU_AT).count(), 1, "the carry's authority hash");
    let defs = defs.replacen(CA_AU_AT, &format!("{CA_AU_AT}{CA_PARENT_CHILD}"), 1);
    assert_eq!(second.matches(EC_COND_DEF).count(), 1, "the second program's conditional parent");
    let second = second.replacen(EC_COND_DEF, "", 1);
    assert_eq!(second.matches(EC_COND_ARM).count(), 1, "the step's conditional parent arm");
    let second = second.replacen(EC_COND_ARM, EC_COND_CHILD, 1);
    let econ = ECON_SLOT.replacen(EC_COND_ARM, EC_COND_CHILD, 1);
    assert_eq!(second.matches(econ.as_str()).count(), 1, "the economic slot");
    let indent = |text: &str| -> String {
        text.lines().map(|l| if l.is_empty() { "\n".to_string() } else { format!("    {l}\n") }).collect()
    };
    let head = "    # ---- the economic slot ----\n    own_econ = own_vault * GEN ** EC_OFF\n";
    let econ_body = econ.strip_prefix(head).expect("the economic slot's head");
    let sofi = sofi_slot();
    let sofi_head = "    # ---- the SoFi slot ----\n    own_econ = own_vault * GEN ** EC_OFF\n";
    let sofi_body = sofi.strip_prefix(sofi_head).expect("the SoFi slot's head");
    let slot = format!(
        "    # ---- the unified economic slot (econ-unify) ----\n    own_econ = own_vault * GEN ** EC_OFF\n    u_sofi = hint_witness(\"u_sofi\")\n    assert u_sofi * u_sofi == u_sofi\n    if u_sofi == 1:\n{}    else:\n{}",
        indent(sofi_body),
        indent(econ_body)
    );
    let mut source = second.replacen(econ.as_str(), &slot, 1);
    for (at, with) in [
        (SOFI_CONSTS_AT.to_string(), format!("{SOFI_CONSTS_AT}{consts}\n")),
        ("\ndef main():".to_string(), format!("\n{defs}\n\ndef main():")),
    ] {
        assert_eq!(source.matches(&at).count(), 1, "the unified program's patch point: {at:?}");
        source = source.replacen(&at, &with, 1);
    }
    source
}

/// The second program with its conditional parent a verified child of the third.
#[cfg(not(feature = "econ-unify"))]
fn cross_second(second: &str) -> String {
    assert_eq!(second.matches(EC_COND_DEF).count(), 1, "the second program's conditional parent");
    let second = second.replacen(EC_COND_DEF, "", 1);
    assert_eq!(second.matches(super::cross::EC_COND_ARM).count(), 1, "the step's conditional parent arm");
    second.replacen(super::cross::EC_COND_ARM, super::cross::EC_COND_CHILD, 1)
}

/// Where the carry's trader parent child goes: after the authority fact is hashed.
#[cfg(feature = "econ-unify")]
const CA_AU_AT: &str = "    au0, au1 = ss_hash(kb, fa, GEN ** (16 * 28))\n";

/// The carry's trader parent as a recursion child (prototype): a carry (mark 3) or a conditional carry (mark 18) of
/// this register and network, at the claim's parent position p, whose root is the void root (cell 8), whose history
/// is the one the setups were read under (cell 20), whose authority fact is the one opened here (cell 24), owing
/// nothing.
#[cfg(feature = "econ-unify")]
const CA_PARENT_CHILD: &str = "    pq_on = hint_witness(\"ca_pchild\")
    assert pq_on * pq_on == pq_on
    if pq_on == 1:
        xq = hint_witness(\"ca_parent\")
        assert log(xq) < log(ncg)
        pq = cv * xq ** VS_ALL * GEN ** EC_OFF
        assert (pq[GEN ** 0] + 3) * (pq[GEN ** 0] + 18) == 0
        assert pq[GEN ** 1] == cp[GEN ** 28]
        assert pq[GEN ** 2] == fs[GEN ** 3]
        assert pq[GEN ** 3] == fs[GEN ** 4]
        for i in unroll(0, 4):
            assert pq[GEN ** (4 + i)] == cp[GEN ** (4 + i)]
        assert pq[GEN ** 10] == cp[GEN ** 12]
        assert pq[GEN ** 11] == cp[GEN ** 13]
        assert pq[GEN ** 34] == fs[GEN ** 14]
        assert pq[GEN ** 35] == fs[GEN ** 15]
        assert pq[GEN ** 24] == au0
        assert pq[GEN ** 25] == au1
        assert pq[GEN ** 32] == 0
        assert pq[GEN ** 33] == 0
";

/// The step's conditional parent arm as the second program has it (named by digest, not verified).
#[cfg(feature = "econ-unify")]
const EC_COND_ARM: &str = "                if ec_cond == 1:
                    ec_p, ec_c0, ec_c1 = ec_conditional_parent()
                    ec_pp[0] = ec_p
                    ec_pp[1] = ec_c0
                    ec_pp[2] = ec_c1
";

/// The unified program's: the conditional parent is a child of this bytecode (mark 18), verified as a carry child is.
#[cfg(feature = "econ-unify")]
const EC_COND_CHILD: &str = "                if ec_cond == 1:
                    ec_xq = hint_witness(\"ec_cextends\")
                    assert n_children_g != 1
                    assert log(ec_xq) < log(n_children_g)
                    ec_cq = child_vaults * ec_xq ** VS_ALL * GEN ** EC_OFF
                    assert ec_cq[GEN ** 0] == 18
                    ec_pp[0] = ec_cq
                    ec_qi = ec_xq * ec_xq
                    ec_pp[1] = child_pi[ec_qi]
                    ec_pp[2] = child_pi[ec_qi * GEN]
";

/// Research build: the third program's source (SoFi conditional positions, design (b)): the second's, its node and
/// statement as they are (a statement of the second's layout, the economic slot after the vault slots), with the
/// SoFi pieces' constants and functions added, no vault step (its slots are zeros), and the economic slot replaced by
/// the SoFi slot ([`SOFI_SLOT`]). The second program's source is not touched, so the second program stays the program
/// its proofs were made with; this one is compiled as the second is (`without_unreachable`), so of the second's
/// economic functions only those the SoFi pieces call are in it.
#[cfg_attr(feature = "econ-unify", allow(dead_code))]
fn third_source(second: &str) -> String {
    let mut consts = String::new();
    let mut defs = String::new();
    for (c, d) in sofi_parts() {
        consts += &format!("{c}\n");
        defs += &format!("{d}\n");
    }
    assert_eq!(second.matches(EC_COND_DEF).count(), 1, "the second program's conditional parent");
    let second = &second.replacen(EC_COND_DEF, "", 1);
    let at = second.find(VAULT_STEPS).expect("the vault steps");
    let end = second.find(STATEMENT).expect("the node's statement");
    assert!(at < end && second.matches(VAULT_STEPS).count() == 1 && second.matches(STATEMENT).count() == 1);
    let mut source = format!("{}{NO_VAULT_STEP}{}{}", &second[..at], sofi_slot(), &second[end..]);
    // The second program's name for a conditional parent (S2) is in its economic slot, which is not in this one.
    assert!(!source.contains("V3_SEED_"), "the third program names no seed of its own");
    for (at, with) in [
        (SOFI_CONSTS_AT.to_string(), format!("{SOFI_CONSTS_AT}{consts}\n")),
        ("\ndef main():".to_string(), format!("\n{defs}\n\ndef main():")),
    ] {
        assert_eq!(source.matches(&at).count(), 1, "the third program's patch point: {at:?}");
        source = source.replacen(&at, &with, 1);
    }
    source
}

/// The SoFi slot with the conditional carry (mark 18, `sp_ca`), its facts node (mark 19, `sp_cp`) and the legs'
/// creations chain (a leg's values, mark 32, `sp_cx`; its statement, mark 33, `sp_ct`; a computed leg's binding, mark
/// 34, `sp_cb`, over its duel pair, mark 35, `sp_cd`, and consumer, mark 36, `sp_cc`; `guests/sofi_carry.py`), the
/// ladder (mark 41: its head `sp_lh`, an ingest node `sp_li`, the discharge `sp_ld`; `guests/sofi_ladder.py`) beside
/// the segment pieces: none reads bytes or states a range; every other node of the slot is [`SOFI_SLOT`]'s, unchanged.
fn sofi_slot() -> String {
    let head = "    # ---- the SoFi slot ----\n    own_econ = own_vault * GEN ** EC_OFF\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n";
    let rest = SOFI_SLOT.strip_prefix(head).expect("the SoFi slot's head");
    let mut out = format!(
        "{head}    sp_ca = hint_witness(\"sp_ca\")\n    assert sp_ca * sp_ca == sp_ca\n    sp_cp = hint_witness(\"sp_cp\")\n    assert sp_cp * sp_cp == sp_cp\n    assert sp_ca * sp_cp == 0\n    sp_cx = hint_witness(\"sp_cx\")\n    assert sp_cx * sp_cx == sp_cx\n    assert sp_cx * (sp_ca + sp_cp) == 0\n    sp_ct = hint_witness(\"sp_ct\")\n    assert sp_ct * sp_ct == sp_ct\n    assert sp_ct * (sp_ca + sp_cp + sp_cx) == 0\n    sp_cb = hint_witness(\"sp_cb\")\n    assert sp_cb * sp_cb == sp_cb\n    assert sp_cb * (sp_ca + sp_cp + sp_cx + sp_ct) == 0\n    sp_cd = hint_witness(\"sp_cd\")\n    assert sp_cd * sp_cd == sp_cd\n    assert sp_cd * (sp_ca + sp_cp + sp_cx + sp_ct + sp_cb) == 0\n    sp_cc = hint_witness(\"sp_cc\")\n    assert sp_cc * sp_cc == sp_cc\n    assert sp_cc * (sp_ca + sp_cp + sp_cx + sp_ct + sp_cb + sp_cd) == 0\n    sp_lh = hint_witness(\"sp_lh\")\n    assert sp_lh * sp_lh == sp_lh\n    assert sp_lh * (sp_ca + sp_cp + sp_cx + sp_ct + sp_cb + sp_cd + sp_cc) == 0\n    sp_li = hint_witness(\"sp_li\")\n    assert sp_li * sp_li == sp_li\n    assert sp_li * (sp_ca + sp_cp + sp_cx + sp_ct + sp_cb + sp_cd + sp_cc + sp_lh) == 0\n    sp_ld = hint_witness(\"sp_ld\")\n    assert sp_ld * sp_ld == sp_ld\n    assert sp_ld * (sp_ca + sp_cp + sp_cx + sp_ct + sp_cb + sp_cd + sp_cc + sp_lh + sp_li) == 0\n    if sp_ca == 1:\n        ca_carry(child_vaults, n_children_g, own_econ)\n    elif sp_cp == 1:\n        ca_pair(child_vaults, n_children_g, own_econ)\n    elif sp_cx == 1:\n        ca_xnode(child_vaults, n_children_g, own_econ)\n    elif sp_ct == 1:\n        ca_tnode(child_vaults, n_children_g, own_econ)\n    elif sp_cb == 1:\n        ca_bind(child_vaults, n_children_g, own_econ)\n    elif sp_cd == 1:\n        ca_dpair(child_vaults, n_children_g, own_econ)\n    elif sp_cc == 1:\n        ca_cons(child_vaults, n_children_g, own_econ)\n    elif sp_lh == 1:\n        ld_head(child_vaults, n_children_g, own_econ)\n    elif sp_li == 1:\n        ld_ingest(child_vaults, n_children_g, own_econ)\n    elif sp_ld == 1:\n        ld_disch(child_vaults, n_children_g, own_econ)\n    else:\n"
    );
    for line in rest.lines() {
        if line.is_empty() {
            out.push('\n');
        } else {
            out += &format!("    {line}\n");
        }
    }
    out
}

/// The SoFi pieces' constants and functions, in the order they build on each other.
fn sofi_parts() -> Vec<(String, String)> {
    vec![
        vault_step::sofi_claim_program::parts(),
        vault_step::sofi_fold_program::parts(),
        vault_step::sofi_exercise_program::parts(),
        vault_step::sofi_setups_program::parts(),
        vault_step::sofi_duel_program::parts(),
        vault_step::sofi_object_program::parts(),
        vault_step::sofi_carry_program::parts(),
        vault_step::sofi_terms_program::parts(),
        vault_step::sofi_verdict_program::parts(),
        vault_step::sofi_tpol_program::parts(),
        vault_step::sofi_bal_program::parts(),
        vault_step::sofi_val_program::parts(),
        vault_step::sofi_ws_program::parts(),
        vault_step::sofi_rv_program::parts(),
        vault_step::sofi_ladder_program::parts(),
        vault_step::sofi_cell_program::parts(),
        vault_step::sofi_refusal_program::parts(),
    ]
}

/// The SoFi pieces' placeholders.
pub(super) fn sofi_placeholders() -> std::collections::BTreeMap<String, String> {
    let mut map = vault_step::sofi_claim_program::placeholders();
    map.extend(vault_step::sofi_fold_program::placeholders());
    map.extend(vault_step::sofi_exercise_program::placeholders());
    map.extend(vault_step::sofi_setups_program::placeholders());
    map.extend(vault_step::sofi_duel_program::placeholders());
    map.extend(vault_step::sofi_object_program::placeholders());
    map.extend(vault_step::sofi_carry_program::placeholders());
    map.extend(vault_step::sofi_terms_program::placeholders());
    map.extend(vault_step::sofi_verdict_program::placeholders());
    map.extend(vault_step::sofi_tpol_program::placeholders());
    map.extend(vault_step::sofi_bal_program::placeholders());
    map.extend(vault_step::sofi_val_program::placeholders());
    map.extend(vault_step::sofi_ws_program::placeholders());
    map.extend(vault_step::sofi_rv_program::placeholders());
    map.extend(vault_step::sofi_ladder_program::placeholders());
    map.extend(vault_step::sofi_cell_program::placeholders());
    map.extend(vault_step::sofi_refusal_program::placeholders());
    map
}

#[cfg_attr(feature = "econ-unify", allow(dead_code))]
const VAULT_STEPS: &str = "    # ---- research build: the vault steps ----\n";
#[cfg_attr(feature = "econ-unify", allow(dead_code))]
const STATEMENT: &str = "    own_0, own_1 = statement_digest(";
const SOFI_CONSTS_AT: &str = "DA_REGION = DA_SUM + DA_CELLS + 1            # cells of one blob's tree and running sum\n";

/// The third program proves no vault step: every vault slot of its statements is zeros.
#[cfg_attr(feature = "econ-unify", allow(dead_code))]
const NO_VAULT_STEP: &str = "    # ---- no vault step in this program (third_source): every vault slot zeros ----
    vs_on = StackBuf(VS_SLOTS)
    hint_witness(vs_on, \"vs_on\")
    for at in unroll(0, VS_SLOTS):
        assert vs_on[at] == 0
        own = own_vault * GEN ** (VS_CELLS * at)
        for i in unroll(0, VS_CELLS):
            own[GEN ** i] = 0
";

/// The third program's economic slot, the SoFi slot. A node reads one range of a SoFi piece's read in segments, as
/// the second program's authority and release segments do (the prover naming the piece, `sp_fold` and `sp_ex`): the
/// `0x007A` claim (mark 16, `guests/sofi_claim.py`), the trader fold over `CCB(T°)` (mark 17, `guests/sofi_fold.py`)
/// or the exercise at the first leg's attempt cell (mark 20, `guests/sofi_exercise.py`). Cells
/// 2, 3 the digest of the state the range starts from, 4, 5 the digest of the state it ends at (the fact at the end),
/// 6 whether it starts at the start state, 7 whether it ends the read. A segment node reads one segment: the first,
/// with no child; one that extends the child that is the run before it (not ended, whose end digest is this
/// segment's start); or one standing alone, from the state it starts at. A join node reads nothing and states the
/// range of two children, the first not ended, ending at the digest the second, not at the start, starts from. Every
/// child is of the node's own mark.
const SOFI_SLOT: &str = r#"    # ---- the SoFi slot ----
    own_econ = own_vault * GEN ** EC_OFF
    sx_tab_fill0(tabs)
    sx_tab_fill123(tabs)
    sp_fold = hint_witness("sp_fold")
    assert sp_fold * sp_fold == sp_fold
    sp_ex = hint_witness("sp_ex")
    assert sp_ex * sp_ex == sp_ex
    assert sp_fold * sp_ex == 0
    sp_su = hint_witness("sp_su")
    assert sp_su * sp_su == sp_su
    assert sp_su * (sp_fold + sp_ex) == 0
    sp_du = hint_witness("sp_du")
    assert sp_du * sp_du == sp_du
    assert sp_du * (sp_fold + sp_ex) == 0
    assert sp_du * sp_su == 0
    sp_ob = hint_witness("sp_ob")
    assert sp_ob * sp_ob == sp_ob
    assert sp_ob * (sp_fold + sp_ex) == 0
    assert sp_ob * (sp_su + sp_du) == 0
    sp_te = hint_witness("sp_te")
    assert sp_te * sp_te == sp_te
    assert sp_te * (sp_fold + sp_ex) == 0
    assert sp_te * (sp_su + sp_du) == 0
    assert sp_te * sp_ob == 0
    sp_tp = hint_witness("sp_tp")
    assert sp_tp * sp_tp == sp_tp
    assert sp_tp * (sp_fold + sp_ex) == 0
    assert sp_tp * (sp_su + sp_du) == 0
    assert sp_tp * (sp_ob + sp_te) == 0
    sp_bl = hint_witness("sp_bl")
    assert sp_bl * sp_bl == sp_bl
    assert sp_bl * (sp_fold + sp_ex) == 0
    assert sp_bl * (sp_su + sp_du) == 0
    assert sp_bl * (sp_ob + sp_te + sp_tp) == 0
    sp_va = hint_witness("sp_va")
    assert sp_va * sp_va == sp_va
    assert sp_va * (sp_fold + sp_ex) == 0
    assert sp_va * (sp_su + sp_du) == 0
    assert sp_va * (sp_ob + sp_te) == 0
    assert sp_va * (sp_tp + sp_bl) == 0
    sp_ws = hint_witness("sp_ws")
    assert sp_ws * sp_ws == sp_ws
    assert sp_ws * (sp_fold + sp_ex) == 0
    assert sp_ws * (sp_su + sp_du) == 0
    assert sp_ws * (sp_ob + sp_te) == 0
    assert sp_ws * (sp_tp + sp_bl) == 0
    assert sp_ws * sp_va == 0
    sp_rv = hint_witness("sp_rv")
    assert sp_rv * sp_rv == sp_rv
    assert sp_rv * (sp_fold + sp_ex) == 0
    assert sp_rv * (sp_su + sp_du) == 0
    assert sp_rv * (sp_ob + sp_te) == 0
    assert sp_rv * (sp_tp + sp_bl) == 0
    assert sp_rv * (sp_va + sp_ws) == 0
    sp_ce = hint_witness("sp_ce")
    assert sp_ce * sp_ce == sp_ce
    assert sp_ce * sp_fold == 0
    assert sp_ce * sp_ex == 0
    assert sp_ce * sp_su == 0
    assert sp_ce * sp_du == 0
    assert sp_ce * sp_ob == 0
    assert sp_ce * sp_te == 0
    assert sp_ce * sp_tp == 0
    assert sp_ce * sp_bl == 0
    assert sp_ce * sp_va == 0
    assert sp_ce * sp_ws == 0
    assert sp_ce * sp_rv == 0
    sp_vd = hint_witness("sp_vd")
    assert sp_vd * sp_vd == sp_vd
    assert sp_vd * (sp_fold + sp_ex) == 0
    assert sp_vd * (sp_su + sp_du) == 0
    assert sp_vd * (sp_ob + sp_te) == 0
    assert sp_vd * (sp_tp + sp_bl) == 0
    assert sp_vd * (sp_va + sp_ws) == 0
    assert sp_vd * sp_rv == 0
    assert sp_vd * sp_ce == 0
    sp_rf = hint_witness("sp_rf")
    assert sp_rf * sp_rf == sp_rf
    assert sp_rf * (sp_fold + sp_ex) == 0
    assert sp_rf * (sp_su + sp_du) == 0
    assert sp_rf * (sp_ob + sp_te) == 0
    assert sp_rf * (sp_tp + sp_bl) == 0
    assert sp_rf * (sp_va + sp_ws) == 0
    assert sp_rf * sp_rv == 0
    assert sp_rf * (sp_ce + sp_vd) == 0
    # 16 + sp_fold + 4 sp_ex + 5 sp_su + 8 sp_du + 9 sp_ob + 10 sp_te + 11 sp_tp + 13 sp_bl + 14 sp_va + 15 sp_ws +
    # 56 sp_rv + 58 sp_ce + 59 sp_vd + 60 sp_rf: 16, 17, 20, 21, 24, 25, 26, 27, 29, 30, 31, 40, 42, 43 or 44 (the
    # field's sums of 010000 with 000001, 000100, 000101, 001000, 001001, 001010, 001011, 001101, 001110, 001111, 111000,
    # 111010, 111011 or 111100).
    sp_m = 16 + sp_fold + 4 * sp_ex + 5 * sp_su + 8 * sp_du + 9 * sp_ob + 10 * sp_te + 11 * sp_tp + 13 * sp_bl + 14 * sp_va + 15 * sp_ws + 56 * sp_rv + 58 * sp_ce + 59 * sp_vd + 60 * sp_rf
    sp_j = hint_witness("sp_join")
    own_econ[GEN ** 0] = sp_m
    own_econ[GEN ** 1] = 0
    if sp_j == 1:
        sp_a = hint_witness("sp_left")
        sp_b = hint_witness("sp_right")
        assert n_children_g != 1
        assert log(sp_a) < log(n_children_g)
        assert log(sp_b) < log(n_children_g)
        sp_ca = child_vaults * sp_a ** VS_ALL * GEN ** EC_OFF
        sp_cb = child_vaults * sp_b ** VS_ALL * GEN ** EC_OFF
        assert sp_ca[GEN ** 0] == sp_m
        assert sp_cb[GEN ** 0] == sp_m
        assert sp_ca[GEN ** 7] == 0
        assert sp_cb[GEN ** 6] == 0
        assert sp_ca[GEN ** 4] == sp_cb[GEN ** 2]
        assert sp_ca[GEN ** 5] == sp_cb[GEN ** 3]
        own_econ[GEN ** 2] = sp_ca[GEN ** 2]
        own_econ[GEN ** 3] = sp_ca[GEN ** 3]
        own_econ[GEN ** 6] = sp_ca[GEN ** 6]
        own_econ[GEN ** 4] = sp_cb[GEN ** 4]
        own_econ[GEN ** 5] = sp_cb[GEN ** 5]
        own_econ[GEN ** 7] = sp_cb[GEN ** 7]
    else:
        sp_o = StackBuf(6)
        if sp_ce == 1:
            ce_f, ce_l, ce_i0, ce_i1, ce_o0, ce_o1 = ce_segment()
            sp_o[0] = ce_f
            sp_o[1] = ce_l
            sp_o[2] = ce_i0
            sp_o[3] = ce_i1
            sp_o[4] = ce_o0
            sp_o[5] = ce_o1
        elif sp_rf == 1:
            rf_f, rf_l, rf_i0, rf_i1, rf_o0, rf_o1 = rf_segment()
            sp_o[0] = rf_f
            sp_o[1] = rf_l
            sp_o[2] = rf_i0
            sp_o[3] = rf_i1
            sp_o[4] = rf_o0
            sp_o[5] = rf_o1
        elif sp_vd == 1:
            vd_f, vd_l, vd_i0, vd_i1, vd_o0, vd_o1 = vd_segment()
            sp_o[0] = vd_f
            sp_o[1] = vd_l
            sp_o[2] = vd_i0
            sp_o[3] = vd_i1
            sp_o[4] = vd_o0
            sp_o[5] = vd_o1
        elif sp_rv == 1:
            rv_f, rv_l, rv_i0, rv_i1, rv_o0, rv_o1 = rv_segment()
            sp_o[0] = rv_f
            sp_o[1] = rv_l
            sp_o[2] = rv_i0
            sp_o[3] = rv_i1
            sp_o[4] = rv_o0
            sp_o[5] = rv_o1
        elif sp_ws == 1:
            ws_f, ws_l, ws_i0, ws_i1, ws_o0, ws_o1 = ws_segment()
            sp_o[0] = ws_f
            sp_o[1] = ws_l
            sp_o[2] = ws_i0
            sp_o[3] = ws_i1
            sp_o[4] = ws_o0
            sp_o[5] = ws_o1
        elif sp_va == 1:
            va_f, va_l, va_i0, va_i1, va_o0, va_o1 = va_segment()
            sp_o[0] = va_f
            sp_o[1] = va_l
            sp_o[2] = va_i0
            sp_o[3] = va_i1
            sp_o[4] = va_o0
            sp_o[5] = va_o1
        elif sp_bl == 1:
            bl_f, bl_l, bl_i0, bl_i1, bl_o0, bl_o1 = bl_segment()
            sp_o[0] = bl_f
            sp_o[1] = bl_l
            sp_o[2] = bl_i0
            sp_o[3] = bl_i1
            sp_o[4] = bl_o0
            sp_o[5] = bl_o1
        elif sp_tp == 1:
            tp_f, tp_l, tp_i0, tp_i1, tp_o0, tp_o1 = tp_segment()
            sp_o[0] = tp_f
            sp_o[1] = tp_l
            sp_o[2] = tp_i0
            sp_o[3] = tp_i1
            sp_o[4] = tp_o0
            sp_o[5] = tp_o1
        elif sp_te == 1:
            te_f, te_l, te_i0, te_i1, te_o0, te_o1 = te_segment()
            sp_o[0] = te_f
            sp_o[1] = te_l
            sp_o[2] = te_i0
            sp_o[3] = te_i1
            sp_o[4] = te_o0
            sp_o[5] = te_o1
        elif sp_ob == 1:
            so_f, so_l, so_i0, so_i1, so_o0, so_o1 = so_segment()
            sp_o[0] = so_f
            sp_o[1] = so_l
            sp_o[2] = so_i0
            sp_o[3] = so_i1
            sp_o[4] = so_o0
            sp_o[5] = so_o1
        elif sp_su == 1:
            su_f, su_l, su_i0, su_i1, su_o0, su_o1 = su_segment()
            sp_o[0] = su_f
            sp_o[1] = su_l
            sp_o[2] = su_i0
            sp_o[3] = su_i1
            sp_o[4] = su_o0
            sp_o[5] = su_o1
        elif sp_du == 1:
            dq_f, dq_l, dq_i0, dq_i1, dq_o0, dq_o1 = dq_segment()
            sp_o[0] = dq_f
            sp_o[1] = dq_l
            sp_o[2] = dq_i0
            sp_o[3] = dq_i1
            sp_o[4] = dq_o0
            sp_o[5] = dq_o1
        elif sp_ex == 1:
            ex_f, ex_l, ex_i0, ex_i1, ex_o0, ex_o1 = ex_segment()
            sp_o[0] = ex_f
            sp_o[1] = ex_l
            sp_o[2] = ex_i0
            sp_o[3] = ex_i1
            sp_o[4] = ex_o0
            sp_o[5] = ex_o1
        else:
            if sp_fold == 1:
                sf_f, sf_l, sf_i0, sf_i1, sf_o0, sf_o1 = sf_segment()
                sp_o[0] = sf_f
                sp_o[1] = sf_l
                sp_o[2] = sf_i0
                sp_o[3] = sf_i1
                sp_o[4] = sf_o0
                sp_o[5] = sf_o1
            else:
                sc_f, sc_l, sc_i0, sc_i1, sc_o0, sc_o1 = sc_segment()
                sp_o[0] = sc_f
                sp_o[1] = sc_l
                sp_o[2] = sc_i0
                sp_o[3] = sc_i1
                sp_o[4] = sc_o0
                sp_o[5] = sc_o1
        if sp_o[0] == 1:
            own_econ[GEN ** 2] = sp_o[2]
            own_econ[GEN ** 3] = sp_o[3]
            own_econ[GEN ** 6] = 1
        else:
            sp_alone = hint_witness("sp_alone")
            if sp_alone == 1:
                own_econ[GEN ** 2] = sp_o[2]
                own_econ[GEN ** 3] = sp_o[3]
                own_econ[GEN ** 6] = 0
            else:
                sp_x = hint_witness("sp_extends")
                assert n_children_g != 1
                assert log(sp_x) < log(n_children_g)
                sp_c = child_vaults * sp_x ** VS_ALL * GEN ** EC_OFF
                assert sp_c[GEN ** 0] == sp_m
                assert sp_c[GEN ** 7] == 0
                assert sp_c[GEN ** 4] == sp_o[2]
                assert sp_c[GEN ** 5] == sp_o[3]
                own_econ[GEN ** 2] = sp_c[GEN ** 2]
                own_econ[GEN ** 3] = sp_c[GEN ** 3]
                own_econ[GEN ** 6] = sp_c[GEN ** 6]
        own_econ[GEN ** 4] = sp_o[4]
        own_econ[GEN ** 5] = sp_o[5]
        own_econ[GEN ** 7] = sp_o[1]
    for i in unroll(8, EC_CELLS):
        own_econ[GEN ** i] = 0
"#;

/// The second program's source: the first's, with a slot for one economic chain after the vault chains in every
/// statement. The first program's source is not touched, so the first program stays the program its proofs were
/// made with.
///
/// The slot rides the cells a node already carries for its own and each child's vault chains: they are hinted,
/// hashed into the statement and read by one count of cells, `VS_ALL`, which here counts the economic slot too.
/// A node writes its own economic slot, and until a step program fills it the slot is zeros: no node of this program
/// states an economic chain.
fn second_source(first: &str) -> String {
    let (econ_consts, econ_defs, _) = vault_step::econ_program::econ_parts();
    let (merge_consts, merge_defs) = vault_step::econ_final_program::parts();
    // Research build: the creation step program (guests/econ_create.py), after the merge's functions, whose stream
    // functions it reads.
    let (create_consts, create_defs) = vault_step::econ_create_program::parts();
    // Research build: the SoFi step program (guests/econ_sofi.py), after the creation program, whose functions it
    // calls.
    let (sofi_consts, sofi_defs) = vault_step::econ_sofi_program::parts();
    let patches = [
        (
            "VS_ALL = VS_SLOTS * VS_CELLS\n".to_string(),
            format!("EC_CELLS = {ECON_CELLS}\nEC_OFF = VS_SLOTS * VS_CELLS\nVS_ALL = EC_OFF + EC_CELLS\n{econ_consts}"),
        ),
        // The merge's constants after the vault program's, whose `TWO_32` they use.
        ("TWO_32 = 4294967296\n".to_string(), format!("TWO_32 = 4294967296\n{merge_consts}\n{create_consts}\n{sofi_consts}")),
        // Main's first cells hold the window tables (TAB), which the economic slot fills where a node reads them.
        (
            "\ndef main():".to_string(),
            format!(
                "{econ_defs}\n{merge_defs}\n{create_defs}\n{sofi_defs}\n{EC_COND_DEF}\n\ndef main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB"
            ),
        ),
        (
            "    vs_outs = HeapBuf(VS_ALL)\n".to_string(),
            "    vs_outs = HeapBuf(VS_ALL)\n    ec_out = HeapBuf(29)\n".to_string(),
        ),
        (
            "    own_0, own_1 = statement_digest(".to_string(),
            format!("{ECON_SLOT}    own_0, own_1 = statement_digest("),
        ),
        // No node of this program verifies a raw signature or checks a blob matrix: every economic node is built with
        // neither (`aggregate_economic*`), so the counts are pinned to none and the code that would read them is not
        // in the program. A claim this program states is then covered by a child of this program only.
        (RAW_AND_DA.to_string(), NO_RAW_NO_DA.to_string()),
    ];
    let mut source = first.to_string();
    let mut patches = patches.to_vec();
    if cfg!(feature = "bound-pad") {
        patches.push((
            "    own_0, own_1 = statement_digest(".to_string(),
            format!("{BOUND_PAD}    own_0, own_1 = statement_digest("),
        ));
    }
    for (at, with) in patches {
        assert_eq!(
            source.matches(&at).count(),
            1,
            "the second program's patch point: {at:?}"
        );
        source = source.replace(&at, &with);
    }
    source
}

/// The first program's raw signature loops and its data availability check, as its source has them.
const RAW_AND_DA: &str = "    # byte_bits[g^v] = v, read at a hinted byte's exponent (sp_from_bytes, da_verify).
    byte_bits = HeapBuf(SP_BYTE_VALUES)
    for v in unroll(0, SP_BYTE_VALUES):
        byte_bits[GEN ** v] = v
    # The chain indices a leanXMSS chain step hashes after its value, those no other
    # cell holds (`walk`), set once here and carried through the signature loop.
    lx_tags = StackBuf(LX_N_TAGS)
    for i in unroll(1, LX_V):
        if const(LX_TAG_SLOT[i] != 0):
            lx_tags[LX_TAG_SLOT[i] - 1] = i
    for xi in mul_range(1, n_raw_x_g):
        idx = hint_witness(\"raw_index\")
        # The runtime bound is small by `assert_gpow(n_total_g)` above (its log below
        # the memory size). Without it this degenerates to what DEREF alone gives and an
        # index could reach past `cover`, which is the whole bijection. The bound is the
        # leanXMSS region, so a raw leanXMSS signature covers no leanSPHINCS claim.
        assert log(idx) < log(lx_slots_g)
        cover[idx] = xi
        verify_lean_xmss(lx_table * (idx ** 4), lx_tags)
    for xj in mul_range(1, n_raw_s_g):
        off_hint = hint_witness(\"sp_raw_index\")
        assert log(off_hint) < log(lean_sphincs_slots_g)
        sp_cover[off_hint] = n_raw_x_g * xj
        verify_sig_lean_sphincs(lean_sphincs_table * (off_hint ** 4), byte_bits)

    # ---- data availability ----
    # One DA digest per child, read off its statement below, then the node's own:
    # H(root, challenge) of its blob matrix, or zeros without blobs.
    da_digests = HeapBuf(da_digests_size)
    own_da = da_digests * n_children_g ** 2
    if n_direct_da_g == GEN:
        root_0, root_1, z = da_verify(byte_bits)
        keccak([root_0, root_1], [z, 0], own_da[0:2])
    else:
        own_da[1] = 0
        own_da[GEN] = 0
";

/// The second program's: no raw signature and no blob matrix, its own DA digest zeros.
const NO_RAW_NO_DA: &str = "    # No raw signature and no blob matrix in this program (`second_source`).
    assert n_raw_x_g == 1
    assert n_raw_s_g == 1
    assert n_direct_da_g == 1

    # ---- data availability ----
    # One DA digest per child, read off its statement below, then the node's own: zeros.
    da_digests = HeapBuf(da_digests_size)
    own_da = da_digests * n_children_g ** 2
    own_da[1] = 0
    own_da[GEN] = 0
";

/// Measurement only (feature `bound-pad`): blocks of 64 BLAKE3s, SETs, XORs and 65 MULs, as many as the hint names,
/// then single BLAKE3s, so a proof can be sized as it would be at a resource bound, or at an exact row count. Never
/// in a program built without the feature.
const BOUND_PAD: &str = "    dbg_pad = StackBuf(5)
    hint_witness(dbg_pad, \"dbg_pad\")
    for dpi in unroll(0, 5):
        assert log(dbg_pad[dpi]) < 4096
    dpz = StackBuf(2)
    dpz[0] = 0
    dpz[1] = 0
    for dpb in mul_range(1, dbg_pad[0]):
        for dpu in unroll(0, 64):
            dpo = StackBuf(2)
            blake3(dpz[0:2], dpz[0:2], dpz[0:2], SX_MD_F, dpo)
    for dpb in mul_range(1, dbg_pad[4]):
        dpo = StackBuf(2)
        blake3(dpz[0:2], dpz[0:2], dpz[0:2], SX_MD_F, dpo)
    for dps in mul_range(1, dbg_pad[1]):
        dpt = StackBuf(64)
        for dpu in unroll(0, 64):
            dpt[dpu] = dpu + 7
    for dpx in mul_range(1, dbg_pad[2]):
        dpx2 = dpx * GEN
        dpc = dpx + dpx2
        for dpu in unroll(0, 32):
            dpd = dpc + dpx
            dpc = dpd + dpx2
    for dpm in mul_range(1, dbg_pad[3]):
        dpe = dpm * dpm
        for dpu in unroll(0, 64):
            dpe = dpe * dpm
";

/// The node's economic slot (DSM Amendment A46, not in force). A slot with a step holds the step's statement, kind 2.
/// The step is either the first, from the activation root at position 0, and names A46's `c_0` as its parent and as
/// the commitment before it; or it extends a child that is a **carry** (kind 3) of the same network, genesis and
/// device, at the step's position before and root before, under the same authority, owing nothing. It then takes the
/// carry's claim and proof commitment as the ones before it, its authority fact, and names the statement digest this node rebuilt
/// for that child, and verified it against, as its parent. A child stated as a step is never taken. The cells, two a
/// digest after the mark and the position: 2 network, 4 genesis, 6 device, 8 root before, 10 root, 12 claim before,
/// 14 proof before, 16 operation, 18 witness, 20 (a step: its parent's authority fact; a carry: zero), 22 manifest, 24 authority, 26 parent, 28 proof, 30 claim,
/// 32 owed, 34 history (a step: its parent carry's history root, the empty tree's at the first step; a carry: the
/// root after its own position's leaf is written), 36 zero (once the EK keys; the carry holds none since the acceptance
/// bundle's signatures left it).
///
/// A slot with a successor segment (`ec_sseg`) holds a run of successor evidence's segments (kind 7,
/// `claims::EconomicKind::Successor`): cells 2, 3 the digest of the state the run starts from, 4, 5 the digest of the
/// state it ends at or, ended, the successor fact, 6 whether it starts the evidence, 7 whether it ends it. A segment
/// that is not the evidence's first extends a child that is such a run.
///
/// A slot with a reserve step (`ec_rstep`, research build) holds a **reserve-lineage carry** (kind 8,
/// `claims::EconomicKind::Reserve`; `vault_step::reserve`): release n's fact from a facts child, extending the child that
/// is RC_{n-1} owing nothing, or R_0 at n = 1; owing its release's entry's authority fact until a discharge proves it.
/// No other arm takes a child of mark 8, and the reserve step takes no child of another mark.
///
/// A slot with an authority segment (`ec_aseg`, research build) holds a run of authority evidence's segments (kind 10,
/// `claims::EconomicKind::AuthoritySegment`; `guests/auth_seg.py`), as a successor segment's slot: cells 2, 3 the
/// digest of the state the run starts from, 4, 5 the digest of the state it ends at or, ended, the authority fact, 6
/// whether it starts the evidence, 7 whether it ends it. With `ag_rel` the slot holds a run of a reserve release's
/// segments instead (kind 11, `claims::EconomicKind::ReleaseSegment`; `guests/rel_seg.py`), the same cells, ended the
/// release fact; a node's children are of its own mark. Only a facts node takes a run that both starts and ends the
/// read, as its fact (`fx_facts`).
///
/// A slot with a merge holds a **carry** (kind 3): the node verified a child stated as a step, and the registered
/// claim names that step's fields (`ef_carry`). It takes no storage evidence: which claim DSM accepted is the
/// receiving endpoint's reading of the head's cell. The carry is the step's fields, cell 20 zero, the digest this node
/// rebuilt for the step child as its proof, the claim's entry digest as its claim, and as owed the step's owed with
/// the claim's signature.
/// Research build (S2, `conditional.rs`): a step's conditional parent, a conditional carry of the third program (mark
/// 18), which this program does not verify. Its cells are hinted (no vault chains, then the economic cells) with the
/// deferred cells of its proof, and its statement digest is rebuilt under the third program's seed with an economic
/// node's header (the empty claim lists, no DA). Returns where its economic cells are and the digest, which the step
/// names as its parent. Only the second program has it: [`third_source`] takes it out with the economic slot.
const EC_COND_DEF: &str = r#"
def ec_conditional_parent():
    cv = HeapBuf(VS_ALL)
    cd = HeapBuf(DEFER_STMT_CELLS)
    for i in unroll(0, EC_OFF):
        cv[GEN ** i] = 0
    hint_witness(cv[EC_OFF:VS_ALL], "ec_cparent")
    hint_witness(cd[0:DEFER_STMT_CELLS], "ec_cdefer")
    p = cv * GEN ** EC_OFF
    assert p[GEN ** 0] == 18
    c0, c1 = statement_digest(V3_SEED_0_PLACEHOLDER, V3_SEED_1_PLACEHOLDER, V3_XD_0_PLACEHOLDER, V3_XD_1_PLACEHOLDER, V3_XD_0_PLACEHOLDER, V3_XD_1_PLACEHOLDER, V3_DA_0_PLACEHOLDER, V3_DA_1_PLACEHOLDER, cd, cv)
    return p, c0, c1
"#;

const ECON_SLOT: &str = r#"    # ---- the economic slot ----
    own_econ = own_vault * GEN ** EC_OFF
    ec_on = hint_witness("ec_on")
    assert ec_on * ec_on == ec_on
    ec_merge = hint_witness("ec_merge")
    assert ec_merge * ec_merge == ec_merge
    assert ec_on * ec_merge == 0
    ec_facts = hint_witness("ec_facts")
    assert ec_facts * ec_facts == ec_facts
    ec_disch = hint_witness("ec_discharge")
    assert ec_disch * ec_disch == ec_disch
    assert (ec_on + ec_merge) * ec_facts == 0
    assert (ec_on + ec_merge + ec_facts) * ec_disch == 0
    ec_sseg = hint_witness("ec_sseg")
    assert ec_sseg * ec_sseg == ec_sseg
    assert (ec_on + ec_merge + ec_facts + ec_disch) * ec_sseg == 0
    ec_rstep = hint_witness("ec_rstep")
    assert ec_rstep * ec_rstep == ec_rstep
    assert (ec_on + ec_merge + ec_facts + ec_disch + ec_sseg) * ec_rstep == 0
    ec_aseg = hint_witness("ec_aseg")
    assert ec_aseg * ec_aseg == ec_aseg
    assert (ec_on + ec_merge + ec_facts + ec_disch + ec_sseg + ec_rstep) * ec_aseg == 0
    # The window tables (TAB), filled where a node reads them: T_0, the SPX constants and T_1..T_3 in a merge, a facts
    # list, a successor evidence segment, a reserve step, and an authority evidence or release segment. The flags are
    # exclusive, so their sum is one or zero.
    ec_tab = ec_merge + ec_facts + ec_sseg + ec_rstep + ec_aseg
    if ec_tab == 1:
        sx_tab_fill0(tabs)
        sx_tab_fill123(tabs)
    if ec_merge == 1:
        ec_xm = hint_witness("ec_merges")
        assert n_children_g != 1
        assert log(ec_xm) < log(n_children_g)
        ec_st = child_vaults * ec_xm ** VS_ALL * GEN ** EC_OFF
        ec_mi = ec_xm * ec_xm
        ef_carry(ec_st, child_pi[ec_mi], child_pi[ec_mi * GEN], own_econ)
    else:
        if ec_on == 1:
            # Research build: a token creation (es_create), which reads the stream functions and so the window
            # tables, filled here (no other flag that fills them is set with ec_on); else a step of es_step's kinds.
            ec_cr = hint_witness("ec_create")
            assert ec_cr * ec_cr == ec_cr
            # Research build: a SoFi setup or vault creation (es_sofi), which reads them too.
            ec_sf = hint_witness("ec_sofi")
            assert ec_sf * ec_sf == ec_sf
            assert ec_cr * ec_sf == 0
            if ec_cr + ec_sf == 1:
                sx_tab_fill0(tabs)
                sx_tab_fill123(tabs)
            if ec_cr == 1:
                es_create(ec_out)
            else:
                if ec_sf == 1:
                    es_sofi(ec_out)
                else:
                    es_step(ec_out)
            own_econ[GEN ** 0] = 2
            own_econ[GEN ** 1] = ec_out[GEN ** 9]
            own_econ[GEN ** 2] = ec_out[GEN ** 20]
            own_econ[GEN ** 3] = ec_out[GEN ** 21]
            for i in unroll(0, 8):
                own_econ[GEN ** (4 + i)] = ec_out[GEN ** i]
            own_econ[GEN ** 16] = ec_out[GEN ** 14]
            own_econ[GEN ** 17] = ec_out[GEN ** 15]
            own_econ[GEN ** 18] = ec_out[GEN ** 16]
            own_econ[GEN ** 19] = ec_out[GEN ** 17]
            own_econ[GEN ** 22] = ec_out[GEN ** 18]
            own_econ[GEN ** 23] = ec_out[GEN ** 19]
            own_econ[GEN ** 24] = ec_out[GEN ** 12]
            own_econ[GEN ** 25] = ec_out[GEN ** 13]
            for i in unroll(28, 32):
                own_econ[GEN ** i] = 0
            own_econ[GEN ** 32] = ec_out[GEN ** 10]
            own_econ[GEN ** 33] = ec_out[GEN ** 11]
            own_econ[GEN ** 36] = 0
            own_econ[GEN ** 37] = 0
            ec_act = ec_out[GEN ** 24]
            if ec_act == 1:
                own_econ[GEN ** 12] = 0
                own_econ[GEN ** 13] = 0
                own_econ[GEN ** 14] = ec_out[GEN ** 22]
                own_econ[GEN ** 15] = ec_out[GEN ** 23]
                own_econ[GEN ** 20] = 0
                own_econ[GEN ** 21] = 0
                own_econ[GEN ** 26] = ec_out[GEN ** 22]
                own_econ[GEN ** 27] = ec_out[GEN ** 23]
                own_econ[GEN ** 34] = HX_EMPTY[2 * HX_DEPTH]
                own_econ[GEN ** 35] = HX_EMPTY[2 * HX_DEPTH + 1]
            else:
                # The parent: a carry among the children (mark 3), its digest the child's statement; or (research
                # build, S2, `conditional.rs`) a conditional carry of the third program (mark 18), which this program
                # does not verify: it rebuilds the parent's statement digest under the third program's seed, over the
                # parent's cells hinted (no vault chains, an economic node's header), and names it. Acceptance verifies
                # the named proof beside the step. The parent's cells are compared the same way in both.
                ec_cond = hint_witness("ec_cond")
                assert ec_cond * ec_cond == ec_cond
                ec_pp = StackBuf(3)
                if ec_cond == 1:
                    ec_p, ec_c0, ec_c1 = ec_conditional_parent()
                    ec_pp[0] = ec_p
                    ec_pp[1] = ec_c0
                    ec_pp[2] = ec_c1
                else:
                    ec_xc = hint_witness("ec_extends")
                    assert n_children_g != 1
                    assert log(ec_xc) < log(n_children_g)
                    ec_ch = child_vaults * ec_xc ** VS_ALL * GEN ** EC_OFF
                    assert ec_ch[GEN ** 0] == 3
                    ec_pp[0] = ec_ch
                    ec_pi = ec_xc * ec_xc
                    ec_pp[1] = child_pi[ec_pi]
                    ec_pp[2] = child_pi[ec_pi * GEN]
                ec_prev = ec_pp[0]
                assert ec_prev[GEN ** 1] == ec_out[GEN ** 8]
                for i in unroll(2, 8):
                    assert ec_prev[GEN ** i] == own_econ[GEN ** i]
                assert ec_prev[GEN ** 10] == ec_out[GEN ** 4]
                assert ec_prev[GEN ** 11] == ec_out[GEN ** 5]
                assert ec_prev[GEN ** 32] == 0
                assert ec_prev[GEN ** 33] == 0
                own_econ[GEN ** 12] = ec_prev[GEN ** 30]
                own_econ[GEN ** 13] = ec_prev[GEN ** 31]
                own_econ[GEN ** 14] = ec_prev[GEN ** 28]
                own_econ[GEN ** 15] = ec_prev[GEN ** 29]
                own_econ[GEN ** 20] = ec_prev[GEN ** 24]
                own_econ[GEN ** 21] = ec_prev[GEN ** 25]
                own_econ[GEN ** 26] = ec_pp[1]
                own_econ[GEN ** 27] = ec_pp[2]
                own_econ[GEN ** 34] = ec_prev[GEN ** 34]
                own_econ[GEN ** 35] = ec_prev[GEN ** 35]
        else:
            if ec_facts == 1:
                fx_facts(child_vaults, n_children_g, own_econ, VS_ALL, EC_OFF)
            else:
                if ec_disch == 1:
                    fx_discharge(child_vaults, n_children_g, own_econ, VS_ALL, EC_OFF)
                else:
                    if ec_sseg == 1:
                        # A segment of successor evidence (guests/succ_seg.py): the evidence's first,
                        # with no child, or one that extends the child that is the run of the segments
                        # before it: a successor run (mark 7), not ended, whose end
                        # digest is the digest of the state this segment starts from. The run it states
                        # starts where the child's does. Every value taken from the child is a cell of
                        # the statement this node verified it against.
                        sg_f, sg_l, sg_i0, sg_i1, sg_o0, sg_o1 = ss_segment()
                        own_econ[GEN ** 0] = 7
                        own_econ[GEN ** 1] = 0
                        if sg_f == 1:
                            own_econ[GEN ** 2] = sg_i0
                            own_econ[GEN ** 3] = sg_i1
                            own_econ[GEN ** 6] = 1
                        else:
                            sg_x = hint_witness("sg_extends")
                            assert n_children_g != 1
                            assert log(sg_x) < log(n_children_g)
                            sg_c = child_vaults * sg_x ** VS_ALL * GEN ** EC_OFF
                            assert sg_c[GEN ** 0] == 7
                            assert sg_c[GEN ** 7] == 0
                            assert sg_c[GEN ** 4] == sg_i0
                            assert sg_c[GEN ** 5] == sg_i1
                            own_econ[GEN ** 2] = sg_c[GEN ** 2]
                            own_econ[GEN ** 3] = sg_c[GEN ** 3]
                            own_econ[GEN ** 6] = sg_c[GEN ** 6]
                        own_econ[GEN ** 4] = sg_o0
                        own_econ[GEN ** 5] = sg_o1
                        own_econ[GEN ** 7] = sg_l
                        for i in unroll(8, EC_CELLS):
                            own_econ[GEN ** i] = 0
                    else:
                        if ec_rstep == 1:
                            # Research build: the reserve step (econ_final.py, rs_step): a reserve
                            # release's fact, from a facts child, extending the reserve-lineage carry
                            # among the children (mark 8) or R_0. It states mark 8.
                            rs_step(child_vaults, n_children_g, child_pi, own_econ, VS_ALL, EC_OFF)
                        else:
                            if ec_aseg == 1:
                                # Research build: authority evidence (guests/auth_seg.py, mark 10) or a reserve
                                # release (guests/rel_seg.py, mark 11) read in segments, the prover naming which
                                # (ag_rel), each node stating a range of the read: cells 2,3 the digest of the state
                                # it starts from, 4,5 the digest of the state it ends at (the fact at the end), 6
                                # whether it starts at the start state, 7 whether it ends the read. A segment node
                                # reads one segment: the first, with no child; one that extends the child that is the
                                # run before it (not ended, whose end digest is this segment's start); or one standing
                                # alone, from the state it starts at. A join node reads nothing and states the range
                                # of two children, the first not ended, ending at the digest the second, not at the
                                # start, starts from. Every child is of the node's own mark. Only a facts node takes a
                                # whole range (first and last) as the fact.
                                ag_r = hint_witness("ag_rel")
                                assert ag_r * ag_r == ag_r
                                # 10 + ag_r: 10 or 11 (the field's sum of 1010 and 0001 is 1011).
                                ag_m = 10 + ag_r
                                ag_j = hint_witness("ag_join")
                                own_econ[GEN ** 0] = ag_m
                                own_econ[GEN ** 1] = 0
                                if ag_j == 1:
                                    ag_a = hint_witness("ag_left")
                                    ag_b = hint_witness("ag_right")
                                    assert n_children_g != 1
                                    assert log(ag_a) < log(n_children_g)
                                    assert log(ag_b) < log(n_children_g)
                                    ag_ca = child_vaults * ag_a ** VS_ALL * GEN ** EC_OFF
                                    ag_cb = child_vaults * ag_b ** VS_ALL * GEN ** EC_OFF
                                    assert ag_ca[GEN ** 0] == ag_m
                                    assert ag_cb[GEN ** 0] == ag_m
                                    assert ag_ca[GEN ** 7] == 0
                                    assert ag_cb[GEN ** 6] == 0
                                    assert ag_ca[GEN ** 4] == ag_cb[GEN ** 2]
                                    assert ag_ca[GEN ** 5] == ag_cb[GEN ** 3]
                                    own_econ[GEN ** 2] = ag_ca[GEN ** 2]
                                    own_econ[GEN ** 3] = ag_ca[GEN ** 3]
                                    own_econ[GEN ** 6] = ag_ca[GEN ** 6]
                                    own_econ[GEN ** 4] = ag_cb[GEN ** 4]
                                    own_econ[GEN ** 5] = ag_cb[GEN ** 5]
                                    own_econ[GEN ** 7] = ag_cb[GEN ** 7]
                                else:
                                    ag_o = StackBuf(6)
                                    if ag_r == 1:
                                        rg_f, rg_l, rg_i0, rg_i1, rg_o0, rg_o1 = rr_segment()
                                        ag_o[0] = rg_f
                                        ag_o[1] = rg_l
                                        ag_o[2] = rg_i0
                                        ag_o[3] = rg_i1
                                        ag_o[4] = rg_o0
                                        ag_o[5] = rg_o1
                                    else:
                                        as_f, as_l, as_i0, as_i1, as_o0, as_o1 = as_segment()
                                        ag_o[0] = as_f
                                        ag_o[1] = as_l
                                        ag_o[2] = as_i0
                                        ag_o[3] = as_i1
                                        ag_o[4] = as_o0
                                        ag_o[5] = as_o1
                                    if ag_o[0] == 1:
                                        own_econ[GEN ** 2] = ag_o[2]
                                        own_econ[GEN ** 3] = ag_o[3]
                                        own_econ[GEN ** 6] = 1
                                    else:
                                        ag_alone = hint_witness("ag_alone")
                                        if ag_alone == 1:
                                            own_econ[GEN ** 2] = ag_o[2]
                                            own_econ[GEN ** 3] = ag_o[3]
                                            own_econ[GEN ** 6] = 0
                                        else:
                                            ag_x = hint_witness("ag_extends")
                                            assert n_children_g != 1
                                            assert log(ag_x) < log(n_children_g)
                                            ag_c = child_vaults * ag_x ** VS_ALL * GEN ** EC_OFF
                                            assert ag_c[GEN ** 0] == ag_m
                                            assert ag_c[GEN ** 7] == 0
                                            assert ag_c[GEN ** 4] == ag_o[2]
                                            assert ag_c[GEN ** 5] == ag_o[3]
                                            own_econ[GEN ** 2] = ag_c[GEN ** 2]
                                            own_econ[GEN ** 3] = ag_c[GEN ** 3]
                                            own_econ[GEN ** 6] = ag_c[GEN ** 6]
                                    own_econ[GEN ** 4] = ag_o[4]
                                    own_econ[GEN ** 5] = ag_o[5]
                                    own_econ[GEN ** 7] = ag_o[1]
                                for i in unroll(8, EC_CELLS):
                                    own_econ[GEN ** i] = 0
                            else:
                                for i in unroll(0, EC_CELLS):
                                    own_econ[GEN ** i] = 0
"#;

fn first_source() -> String {
    {
        let vs = vault_step::program::SOURCE;
        let defs_at = vs
            .find("\n# ======================================================================== tables")
            .expect("tables");
        let main_at = vs
            .find("\n# ================================================================== main")
            .expect("main");
        let shared = ["from snark_lib", "Y_TOWER =", "B3_IV0 =", "B3_IV1 ="];
        let consts: String = vs[..defs_at]
            .lines()
            .filter(|l| !shared.iter().any(|s| l.starts_with(s)))
            .map(|l| format!("{l}\n"))
            .collect();
        let anchor = "B3_IV1 = B3_IV1_PLACEHOLDER\n";
        let at = NODE_SOURCE.find(anchor).expect("the node's IV") + anchor.len();
        let main = NODE_SOURCE.find("\ndef main():").expect("the node's main");
        format!(
            "{}{consts}{}{}\n{}",
            &NODE_SOURCE[..at],
            &NODE_SOURCE[at..main],
            &vs[defs_at..main_at],
            &NODE_SOURCE[main..]
        )
    }
}

/// The aggregation bytecode, compiled to a fixed point on its own size: the one fixed program every node proves, and
/// whose stacked bytecode every node's bytecode claims are about.
///
/// The recursion placeholders are a function of the inner bytecode's log size,
/// and here the inner bytecode is this one, so the size has to agree with
/// itself. The guess converges in one or two rounds because the map's only
/// size-dependent part is a handful of unrolled sumcheck rounds.
pub fn unified_guest() -> &'static Program {
    guest_of(GuestVersion::V1)
}

/// The program of `version`, compiled as [`unified_guest`] is: each is its own fixed point, and a proof of one
/// verifies no proof of the other.
pub fn guest_of(version: GuestVersion) -> &'static Program {
    static FIRST: OnceLock<Program> = OnceLock::new();
    static SECOND: OnceLock<Program> = OnceLock::new();
    static THIRD: OnceLock<Program> = OnceLock::new();
    let guest = match version {
        GuestVersion::V1 => &FIRST,
        GuestVersion::V2 => &SECOND,
        GuestVersion::V3 => &THIRD,
    };
    #[cfg(feature = "econ-unify")]
    if version == GuestVersion::V3 {
        let _ = &THIRD;
        return guest_of(GuestVersion::V2);
    }
    guest.get_or_init(|| {
        // A guess at the guest's own size: right, it compiles once; wrong, one more round.
        let mut guess = 20;
        for _ in 0..8 {
            let guest = compile_guest(version, guess);
            let actual = guest.prog.len().trailing_zeros() as usize;
            if actual == guess {
                return Program::from(guest);
            }
            guess = actual;
        }
        panic!("the aggregation bytecode's self-referential compile did not converge");
    })
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fs_seed(version: GuestVersion) -> [F128; 2] {
    hash_to_scalars(&guest_of(version).bytecode().fiat_shamir_iv())
}

pub(super) fn compile_guest(version: GuestVersion, kbc: usize) -> CompiledProgram {
    let replacements = placeholder_map(version, kbc);
    // `DBG_PLACEHOLDERS=path`: dump the baked guest constants, to read alongside
    // a `DBG_PROF_DUMP` profile (the guest's shape is entirely in these).
    if let Ok(path) = std::env::var("DBG_PLACEHOLDERS") {
        let dump: String = replacements.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
        std::fs::write(&path, dump).expect("write DBG_PLACEHOLDERS");
    }
    let ast = parse_with_replacements(guest_source(version), &replacements)
        .expect("the repository aggregation guest must parse");
    // The second program's patches take code out of `main` (`second_source`); the functions only it called go too.
    // The first program is compiled as it always was.
    let guest = match version {
        GuestVersion::V1 => compile(&ast),
        GuestVersion::V2 | GuestVersion::V3 => compile(&ast.without_unreachable()),
    };
    // `DBG_DISASM=path`: dump the guest's disassembly, to read alongside a
    // `DBG_PROF_DUMP` per-pc profile. Function boundaries lead the dump, so the
    // pc a failed guest check reports can be resolved to a source function
    // without re-deriving the layout by hand.
    if let Ok(path) = std::env::var("DBG_DISASM") {
        let mut ranges: Vec<_> = guest.fn_ranges.iter().collect();
        ranges.sort_by_key(|(_, entry, _)| *entry);
        let mut dump = String::new();
        for (name, entry, len) in ranges {
            dump += &format!("# fn {entry:>7}..{:<7} {name}\n", entry + len);
        }
        dump += &zkdsl_compiler::disassemble(&guest.prog);
        std::fs::write(&path, dump).expect("write DBG_DISASM");
    }
    guest
}
