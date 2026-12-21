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
    let first = FIRST.get_or_init(first_source);
    match version {
        GuestVersion::V1 => first,
        GuestVersion::V2 => SECOND.get_or_init(|| second_source(first)),
    }
}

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
                "{econ_defs}\n{merge_defs}\n{create_defs}\n{sofi_defs}\n{PAYMENT_DEFS}\n\ndef main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB"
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
    ec_pay = hint_witness("ec_pay")
    assert ec_pay * ec_pay == ec_pay
    assert (ec_on + ec_merge + ec_facts + ec_disch + ec_sseg + ec_rstep + ec_aseg) * ec_pay == 0
    # The window tables (TAB), filled where a node reads them: T_0, the SPX constants and T_1..T_3 in a merge, a facts
    # list, a successor evidence segment, a reserve step, and an authority evidence or release segment. The flags are
    # exclusive, so their sum is one or zero.
    ec_tab = ec_merge + ec_facts + ec_sseg + ec_rstep + ec_aseg + ec_pay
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
                # A first step's claim before: Core's activation parent, which its claim's field 10 names.
                own_econ[GEN ** 12] = EF_ACT_PARENT0
                own_econ[GEN ** 13] = EF_ACT_PARENT1
                own_econ[GEN ** 14] = ec_out[GEN ** 22]
                own_econ[GEN ** 15] = ec_out[GEN ** 23]
                own_econ[GEN ** 20] = 0
                own_econ[GEN ** 21] = 0
                own_econ[GEN ** 26] = ec_out[GEN ** 22]
                own_econ[GEN ** 27] = ec_out[GEN ** 23]
                own_econ[GEN ** 34] = HX_EMPTY[2 * HX_DEPTH]
                own_econ[GEN ** 35] = HX_EMPTY[2 * HX_DEPTH + 1]
            else:
                ec_xc = hint_witness("ec_extends")
                assert n_children_g != 1
                assert log(ec_xc) < log(n_children_g)
                ec_prev = child_vaults * ec_xc ** VS_ALL * GEN ** EC_OFF
                assert ec_prev[GEN ** 0] == 3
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
                ec_pi = ec_xc * ec_xc
                own_econ[GEN ** 26] = child_pi[ec_pi]
                own_econ[GEN ** 27] = child_pi[ec_pi * GEN]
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
                                if ec_pay == 1:
                                    # Research build: a debit's or a burn's one proof (ec_payment): its parent
                                    # carry verified as a child, its step, its merge and its successor evidence's
                                    # read in this trace, stating the carry owing nothing.
                                    ec_payment(child_vaults, n_children_g, child_pi, own_econ, VS_ALL, EC_OFF)
                                else:
                                    for i in unroll(0, EC_CELLS):
                                        own_econ[GEN ** i] = 0
"#;

/// Research build: a debit's or a burn's one proof (`EconomicWork::Payment`), the only proof of one: every debit or
/// burn Core accepts. In one trace, the checks of the step, the merge and the facts the merge owes, as their own arms
/// make them:
///
/// - the step (`es_debit`, as `es_step` runs it for a transfer the device pays or a burn) and its statement, cell for
///   cell as the step arm writes it; its parent the carry among the children (mark 3, the same network, genesis and
///   device, at the step's position and root before, owing nothing), whose fields it takes as the step arm does. A
///   debit is never the first step (its balance is never under the activation root), so there is no activation arm;
/// - the merge (`ef_carry_of`, pay 1): Core's Final reading of the claim's cell, the claim decoded naming the step, its
///   field 10 the step's claim before, the authority fact (inherited from the parent, or owed), the debit statement
///   opened, the carry with its history leaf written. The step's statement digest (BLAKE3 of its 38 cells) is what
///   the carry names as its proof, there being no step proof;
/// - the successor evidence, of any length Core admits, read as Core reads it: every segment of the planner's read
///   (`ss_segment_of`, ns 1) in this trace, each after the first starting from the state the one before it ends at
///   (the digest it hands on), the first from the evidence's start, the last ending in the fact; its address, C,
///   operation digest, recipient, token, amount, kind and any authority policy in the fact;
/// - unless the step inherits its authority, the authority evidence read as the authority leaf reads it: every
///   segment (`as_segment`) chained the same way, each walked object's signature verified in the segment holding its
///   bytes, the last ending in the fact;
/// - the list of those facts (the authority's first when owed, then the successor's) the very list the merge owes:
///   what the discharge checks of a facts node's list.
///
/// The device's own two signatures (the claim's S1 and the successor evidence's) are the only checks left out: each
/// is hinted to the cells its check writes, so the hashes read the exact bytes, and the receiver verifies both natively
/// in Core. The carry owes nothing.
const PAYMENT_DEFS: &str = r#"
def ec_payment(cv, ncg, cpi, own, stride: Const, off: Const):
    eo = HeapBuf(29)
    es_debit(eo)
    ps = HeapBuf(40)
    ps[GEN ** 0] = 2
    ps[GEN ** 1] = eo[GEN ** 9]
    ps[GEN ** 2] = eo[GEN ** 20]
    ps[GEN ** 3] = eo[GEN ** 21]
    for i in unroll(0, 8):
        ps[GEN ** (4 + i)] = eo[GEN ** i]
    ps[GEN ** 16] = eo[GEN ** 14]
    ps[GEN ** 17] = eo[GEN ** 15]
    ps[GEN ** 18] = eo[GEN ** 16]
    ps[GEN ** 19] = eo[GEN ** 17]
    ps[GEN ** 22] = eo[GEN ** 18]
    ps[GEN ** 23] = eo[GEN ** 19]
    ps[GEN ** 24] = eo[GEN ** 12]
    ps[GEN ** 25] = eo[GEN ** 13]
    for i in unroll(28, 32):
        ps[GEN ** i] = 0
    ps[GEN ** 32] = eo[GEN ** 10]
    ps[GEN ** 33] = eo[GEN ** 11]
    for i in unroll(36, 40):
        ps[GEN ** i] = 0
    # The parent: the carry among the children the step extends, exactly as the step arm takes it.
    assert eo[GEN ** 24] == 0
    xc = hint_witness("ec_extends")
    assert ncg != 1
    assert log(xc) < log(ncg)
    pv = cv * xc ** stride * GEN ** off
    assert pv[GEN ** 0] == 3
    assert pv[GEN ** 1] == eo[GEN ** 8]
    for i in unroll(2, 8):
        assert pv[GEN ** i] == ps[GEN ** i]
    assert pv[GEN ** 10] == eo[GEN ** 4]
    assert pv[GEN ** 11] == eo[GEN ** 5]
    assert pv[GEN ** 32] == 0
    assert pv[GEN ** 33] == 0
    ps[GEN ** 12] = pv[GEN ** 30]
    ps[GEN ** 13] = pv[GEN ** 31]
    ps[GEN ** 14] = pv[GEN ** 28]
    ps[GEN ** 15] = pv[GEN ** 29]
    ps[GEN ** 20] = pv[GEN ** 24]
    ps[GEN ** 21] = pv[GEN ** 25]
    pi = xc * xc
    ps[GEN ** 26] = cpi[pi]
    ps[GEN ** 27] = cpi[pi * GEN]
    ps[GEN ** 34] = pv[GEN ** 34]
    ps[GEN ** 35] = pv[GEN ** 35]
    # The step's statement digest: BLAKE3 of its 38 cells, the proof the carry names.
    sd = ef_chunk(ps, 0, GEN ** 10, 32, 10)
    o0, o1, inh = ef_carry_of(ps, sd[0], sd[1], own, 1)
    # The successor evidence's fact, read whole; the authority evidence's before it unless inherited. Their list is
    # the one the merge owes.
    z0, z1 = ec_successor_read()
    lr = StackBuf(2)
    if inh == 1:
        l0, l1 = fx_append(FX_L0_0, FX_L0_1, z0, z1)
        lr[0] = l0
        lr[1] = l1
    else:
        a0, a1 = ec_authority_read()
        m0, m1 = fx_append(FX_L0_0, FX_L0_1, a0, a1)
        n0, n1 = fx_append(m0, m1, z0, z1)
        lr[0] = n0
        lr[1] = n1
    assert lr[0] == o0
    assert lr[1] == o1
    return


def ec_successor_read():
    # Every segment of the successor evidence's read, in order, in this trace: the first from the evidence's start
    # (first), each after it from the digest the one before it ends at (not first, the one before not the last), the
    # last ending in the fact. The device's signature, read by the last, is hinted (ns 1). ec_succ_more is 2^(segments - 1).
    nr = hint_witness("ec_succ_more")
    assert log(nr) < 4096
    cs = HeapBuf(nr * nr * GEN ** 2)
    lf = HeapBuf(nr * GEN)
    fi, la, i0, i1, o0, o1 = ss_segment_of(1)
    assert fi == 1
    cs[1] = o0
    cs[GEN] = o1
    lf[1] = la
    for xj in mul_range(1, nr):
        x2 = xj * xj
        assert lf[xj] == 0
        f2, l2, j0, j1, p0, p1 = ss_segment_of(1)
        assert f2 == 0
        assert j0 == cs[x2]
        assert j1 == cs[x2 * GEN]
        cs[x2 * GEN ** 2] = p0
        cs[x2 * GEN ** 3] = p1
        lf[xj * GEN] = l2
    assert lf[nr] == 1
    n2 = nr * nr
    return cs[n2], cs[n2 * GEN]


def ec_authority_read():
    # Every segment of the authority evidence's read (guests/auth_seg.py), chained as ec_successor_read chains the
    # successor's: each walked object's signature verified in the segment holding its bytes, the last ending in the
    # fact. ec_auth_more is 2^(segments - 1).
    nr = hint_witness("ec_auth_more")
    assert log(nr) < 4096
    cs = HeapBuf(nr * nr * GEN ** 2)
    lf = HeapBuf(nr * GEN)
    fi, la, i0, i1, o0, o1 = as_segment()
    assert fi == 1
    cs[1] = o0
    cs[GEN] = o1
    lf[1] = la
    for xj in mul_range(1, nr):
        x2 = xj * xj
        assert lf[xj] == 0
        f2, l2, j0, j1, p0, p1 = as_segment()
        assert f2 == 0
        assert j0 == cs[x2]
        assert j1 == cs[x2 * GEN]
        cs[x2 * GEN ** 2] = p0
        cs[x2 * GEN ** 3] = p1
        lf[xj * GEN] = l2
    assert lf[nr] == 1
    n2 = nr * nr
    return cs[n2], cs[n2 * GEN]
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

static FIRST: OnceLock<Program> = OnceLock::new();
static SECOND: OnceLock<Program> = OnceLock::new();

/// The program of `version`, compiled as [`unified_guest`] is: each is its own fixed point, and a proof of one
/// verifies no proof of the other.
pub fn guest_of(version: GuestVersion) -> &'static Program {
    let guest = match version {
        GuestVersion::V1 => &FIRST,
        GuestVersion::V2 => &SECOND,
    };
    guest.get_or_init(|| compile_program(version))
}

/// The first program's Fiat-Shamir IV, for a caller that checks it and keeps nothing: the program already held if a
/// proof compiled it, else compiled here and dropped, the same bytes [`unified_guest`] holds.
pub fn unified_guest_iv() -> [u8; 32] {
    match FIRST.get() {
        Some(held) => held.bytecode().fiat_shamir_iv(),
        None => compile_program(GuestVersion::V1).bytecode().fiat_shamir_iv(),
    }
}

fn compile_program(version: GuestVersion) -> Program {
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
        GuestVersion::V2 => compile(&ast.without_unreachable()),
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
