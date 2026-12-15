//! Two economic programs (V2 and V3), each with its own bytecode, each verifying a child
//! of the other inside the recursion.
//!
//! - A statement of the second or third program carries, after its own deferred claims, the other program's
//!   Fiat-Shamir seed and a deferred claim on the other program's stacked bytecode. Neither seed is a constant of
//!   either program: a node is hinted both, copies them into every child statement it rebuilds (swapped for a child
//!   of the other program) and states them, and the native verifier checks the root's two against the two pinned
//!   programs. So neither program's pin depends on the other's.
//! - Each child is hinted whether it is of the other program (`child_x`). Its fresh claim and its own deferred claim
//!   go to the batch of the bytecode it is a proof of; its other claim to the other batch. The node's own claim is
//!   the first batch, its other claim the second. The second batch runs only when a selector (`x_on`) says so; with
//!   it off, no child is of the other program and every child's other claim is the all-zeros point at the value the
//!   node states for it, which the root recomputes.
//! - A child of the other program is of one mark only: the second program takes a conditional carry (mark 18) of
//!   the third, the third a carry (mark 3) of the second.
//!
//! The first program has none of this. Under `econ-unify` (measurement only) none of it is compiled.
#![cfg(not(feature = "econ-unify"))]

use claims::GuestVersion;

/// The other economic program.
pub(super) fn other(version: GuestVersion) -> GuestVersion {
    match version {
        GuestVersion::V2 => GuestVersion::V3,
        GuestVersion::V3 => GuestVersion::V2,
        GuestVersion::V1 => panic!("the first program has no other"),
    }
}

/// Whether statements of `version` carry the other program's seed and claim.
pub(super) fn on(version: GuestVersion) -> bool {
    version != GuestVersion::V1
}

/// The only mark a child of the other program may state, as a node of `version` reads it.
pub(super) fn cross_mark(version: GuestVersion) -> usize {
    match version {
        GuestVersion::V2 => 18,
        GuestVersion::V3 => 3,
        GuestVersion::V1 => panic!("the first program has no other"),
    }
}

/// Applies `(at, with)` once each, asserting each anchor is found exactly once.
fn patch(mut source: String, patches: &[(&str, String)], what: &str) -> String {
    for (at, with) in patches {
        assert_eq!(source.matches(at).count(), 1, "{what}: the patch point {at:?}");
        source = source.replacen(at, with, 1);
    }
    source
}

/// The node's patches, on the second program's source (so on the third's too, which is made from it).
pub(super) fn node_patches(source: String) -> String {
    let p: Vec<(&str, String)> = vec![
        (
            "AGG_CHILD_WORDS = 2 + DEFER_SIZE + DEFER_STMT_CELLS\n",
            "XB_CELLS = BYTECODE_VARS + 1\nXCARRY = DEFER_STMT_CELLS + XB_CELLS\nAGG_CHILD_WORDS = 2 + DEFER_SIZE + XCARRY + 1\nXP_CROSS_MARK = XP_CROSS_MARK_PLACEHOLDER\n".into(),
        ),
        (
            "STMT_CELLS = STMT_DEFER_OFF + DEFER_STMT_CELLS\n",
            "STMT_CELLS = STMT_DEFER_OFF + DEFER_STMT_CELLS\nXS_OFF = STMT_CELLS\nXC_OFF = STMT_CELLS + 2\nXSTMT_CELLS = XC_OFF + XB_CELLS\n".into(),
        ),
        // The statement: the other program's seed and the other bytecode claim after the deferred cells.
        (
            "def statement_digest(seed_0, seed_1, xd_0, xd_1, sd_0, sd_1, da_0, da_1, defer, vault):",
            "def statement_digest(seed_0, seed_1, xd_0, xd_1, sd_0, sd_1, da_0, da_1, defer, vault, xs_0, xs_1):".into(),
        ),
        ("    cells = StackBuf(STMT_CELLS)\n", "    cells = StackBuf(XSTMT_CELLS)\n".into()),
        (
            "        cells[STMT_DEFER_OFF + i] = defer[GEN ** i]\n",
            "        cells[STMT_DEFER_OFF + i] = defer[GEN ** i]\n    cells[XS_OFF] = xs_0\n    cells[XS_OFF + 1] = xs_1\n    for i in unroll(0, XB_CELLS):\n        cells[XC_OFF + i] = defer[GEN ** (DEFER_STMT_CELLS + i)]\n".into(),
        ),
        // The other seed, the selector and the value of the all-zeros claim on the other bytecode.
        (
            "    seed_1 = fs_seed[1]\n",
            "    seed_1 = fs_seed[1]\n    fs_xseed = StackBuf(2)\n    hint_witness(fs_xseed, \"fs_xseed\")\n    xseed_0 = fs_xseed[0]\n    xseed_1 = fs_xseed[1]\n    x_on = hint_witness(\"x_on\")\n    assert x_on * x_on == x_on\n    x_val = hint_witness(\"x_val\")\n".into(),
        ),
        ("    child_carried_size = n_children_g ** DEFER_STMT_CELLS\n", "    child_carried_size = n_children_g ** XCARRY\n".into()),
        ("    own_vault = HeapBuf(VS_ALL)\n", "    own_vault = HeapBuf(VS_ALL)\n    child_x = HeapBuf(n_children_g)\n".into()),
        (
            "        carried = child_carried * xc ** DEFER_STMT_CELLS\n        hint_witness(carried[0:DEFER_STMT_CELLS], \"child_defer\")\n",
            "        carried = child_carried * xc ** XCARRY\n        hint_witness(carried[0:XCARRY], \"child_defer\")\n".into(),
        ),
        (
            "        pi_0, pi_1 = statement_digest(seed_0, seed_1, cx_0, cx_1, cs_0, cs_1, child_da[1], child_da[GEN], carried, child_vault)\n",
            CHILD_STATEMENT.into(),
        ),
        (
            "        verify_sub(pi_0, pi_1, seed_0, seed_1, g_squares, child_fresh * xc ** DEFER_SIZE)\n",
            "        verify_sub(pi_0, pi_1, cseed_0, cseed_1, g_squares, child_fresh * xc ** DEFER_SIZE)\n".into(),
        ),
        ("    defer_stmt = HeapBuf(DEFER_STMT_CELLS)\n", "    defer_stmt = HeapBuf(XCARRY)\n".into()),
        (
            "        defer_stmt[GEN ** DEFER_STMT_MAT_B] = leaf_values[2]\n    else:\n",
            "        defer_stmt[GEN ** DEFER_STMT_MAT_B] = leaf_values[2]\n        assert x_on == 0\n    else:\n".into(),
        ),
        (
            "        aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, g_squares * GEN ** WIN_TAB_AT)\n",
            format!("        aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, g_squares * GEN ** WIN_TAB_AT, child_x, x_on)\n{X_OFF}"),
        ),
        (
            "    own_0, own_1 = statement_digest(seed_0, seed_1, xd_0, xd_1, sd_0, sd_1, da[1], da[GEN], defer_stmt, own_vault)\n",
            "    own_0, own_1 = statement_digest(seed_0, seed_1, xd_0, xd_1, sd_0, sd_1, da[1], da[GEN], defer_stmt, own_vault, xseed_0, xseed_1)\n".into(),
        ),
        // The batch: the own claims weighed by whether the child is this program's, then the other batch.
        (
            "def aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, tabs):",
            "def aggregate_claims(n_children_g, child_pi, child_fresh, child_carried, defer_stmt, tabs, child_x, x_on):".into(),
        ),
        (
            "    carried_row = HeapBuf(n_children_g)\n",
            "    carried_row = HeapBuf(n_children_g)\n    own_row = HeapBuf(n_children_g)\n    oth_row = HeapBuf(n_children_g)\n".into(),
        ),
        (
            "        carried = child_carried * xc ** DEFER_STMT_CELLS\n        carried_row[xc] = carried\n",
            "        carried = child_carried * xc ** XCARRY\n        carried_row[xc] = carried\n        cxb = child_x[xc]\n        own_row[xc] = carried * (1 + cxb * (GEN ** DEFER_STMT_CELLS + 1))\n        oth_row[xc] = carried * (GEN ** DEFER_STMT_CELLS + cxb * (GEN ** DEFER_STMT_CELLS + 1))\n".into(),
        ),
        (
            "                    if const((pos - 2 - DEFER_SIZE) // DEFER_STMT_CELLS == 0):\n                        fs_pack(rate, pos % 4, carried[GEN ** (pos - 2 - DEFER_SIZE)], DS_OBSERVE)\n                    if const((pos - 2 - DEFER_SIZE) // DEFER_STMT_CELLS != 0):\n                        fs_pack(rate, pos % 4, 0, DS_OBSERVE)\n",
            "                    if const((pos - 2 - DEFER_SIZE) // XCARRY == 0):\n                        fs_pack(rate, pos % 4, carried[GEN ** (pos - 2 - DEFER_SIZE)], DS_OBSERVE)\n                    if const(pos == 2 + DEFER_SIZE + XCARRY):\n                        fs_pack(rate, pos % 4, child_x[xc], DS_OBSERVE)\n                    if const((pos - 2 - DEFER_SIZE) // XCARRY != 0):\n                        if const(pos != 2 + DEFER_SIZE + XCARRY):\n                            fs_pack(rate, pos % 4, 0, DS_OBSERVE)\n".into(),
        ),
        (
            "        fresh = fresh_row[xc]\n        carried = carried_row[xc]\n        nxt = row * GEN ** PAIR_SLOTS\n        nxt[GEN ** 0] = lam_pow * lam_sq\n        nxt[GEN ** 1] = row[GEN ** 1] + lam_pow * (fresh[GEN ** FRESH_BC_VALUE] + lam * carried[GEN ** DEFER_STMT_BC_VALUE])\n",
            "        fresh = fresh_row[xc]\n        carried = own_row[xc]\n        nxt = row * GEN ** PAIR_SLOTS\n        nxt[GEN ** 0] = lam_pow * lam_sq\n        nxt[GEN ** 1] = row[GEN ** 1] + lam_pow * ((1 + child_x[xc]) * fresh[GEN ** FRESH_BC_VALUE] + lam * carried[GEN ** DEFER_STMT_BC_VALUE])\n".into(),
        ),
        (
            "        fresh = fresh_row[xc]\n        carried = carried_row[xc]\n        for k in unroll(0, BYTECODE_VARS):\n",
            "        fresh = fresh_row[xc]\n        carried = own_row[xc]\n        for k in unroll(0, BYTECODE_VARS):\n".into(),
        ),
        (
            "        bc_wsum[xc * GEN] = bc_wsum[xc] + row[GEN ** 0] * (eq_fresh + lam * eq_carried)\n",
            "        bc_wsum[xc * GEN] = bc_wsum[xc] + row[GEN ** 0] * ((1 + child_x[xc]) * eq_fresh + lam * eq_carried)\n".into(),
        ),
        ("    msp = fs_cap(fs0, fs1, fs2, fs3, fs4)\n", X_BATCH.into()),
    ];
    patch(source, &p, "cross")
}

/// A child's statement under the program it is of: this program's seed first for a child of this program, the
/// other's for a child of the other program. A child of the other program states its one cross mark, and only a node
/// running the other batch takes one; with the batch off, every child's other claim is the all-zeros point at the
/// value this node states.
const CHILD_STATEMENT: &str = "        cxb = hint_witness(\"child_x\")
        assert cxb * cxb == cxb
        assert cxb * (x_on + 1) == 0
        assert cxb * (child_vault[GEN ** EC_OFF] + XP_CROSS_MARK) == 0
        child_x[xc] = cxb
        if x_on == 0:
            for k in unroll(0, BYTECODE_VARS):
                assert carried[GEN ** (DEFER_STMT_CELLS + k)] == 0
            assert carried[GEN ** (DEFER_STMT_CELLS + BYTECODE_VARS)] == x_val
        sw_0 = cxb * (seed_0 + xseed_0)
        sw_1 = cxb * (seed_1 + xseed_1)
        cseed_0 = seed_0 + sw_0
        cseed_1 = seed_1 + sw_1
        pi_0, pi_1 = statement_digest(cseed_0, cseed_1, cx_0, cx_1, cs_0, cs_1, child_da[1], child_da[GEN], carried, child_vault, xseed_0 + sw_0, xseed_1 + sw_1)
";

/// With the other batch off (a leaf, or no child needs it), the other claim is the all-zeros point at `x_val`.
const X_OFF: &str = "    if x_on == 0:
        for k in unroll(0, BYTECODE_VARS):
            defer_stmt[GEN ** (DEFER_STMT_CELLS + k)] = 0
        defer_stmt[GEN ** (DEFER_STMT_CELLS + BYTECODE_VARS)] = x_val
";

/// Where the leaf's branch writes its other claim: the leaf takes `X_OFF` after the branch (its `x_on` is zero).
/// The other batch, after the own one and before the matrix batch, on the same transcript: a grind, a challenge, and
/// the sumcheck over the other bytecode's claims (a child of the other program's fresh claim, and every child's other
/// claim). Skipped whole with the selector off.
const X_BATCH: &str = "    # ---- cross: the other program's bytecode batch ----
    xst = StackBuf(5)
    x_msgs = HeapBuf(BC_LAM_WORDS + BC_ROUND_WORDS * BYTECODE_VARS)
    x_point = HeapBuf(BYTECODE_VARS)
    x_point1 = HeapBuf(BYTECODE_VARS)
    x_chain = HeapBuf((n_children_g * GEN) ** PAIR_SLOTS)
    x_wsum = HeapBuf(n_children_g * GEN)
    if x_on == 1:
        hint_witness(x_msgs[0:BC_LAM_WORDS + BC_ROUND_WORDS * BYTECODE_VARS], \"x_sumcheck_msgs\")
        x_star = hint_witness(\"x_star_hint\")
        xsp = fs_cap(fs0, fs1, fs2, fs3, fs4)
        xrate = StackBuf(8)
        xsp, lam_x, xcur = fs_grind_squeeze(xsp, xrate, 0, x_msgs, tabs, BATCH_LAM_GRIND_BITS)
        lam_x2 = lam_x * lam_x
        x_chain[GEN ** 0] = 1
        x_chain[GEN ** 1] = 0
        for xc in mul_range(1, n_children_g):
            row = x_chain * xc ** PAIR_SLOTS
            lp = row[GEN ** 0]
            fresh = fresh_row[xc]
            oc = oth_row[xc]
            nxt = row * GEN ** PAIR_SLOTS
            nxt[GEN ** 0] = lp * lam_x2
            nxt[GEN ** 1] = row[GEN ** 1] + lp * (child_x[xc] * fresh[GEN ** FRESH_BC_VALUE] + lam_x * oc[GEN ** DEFER_STMT_BC_VALUE])
        x_end = x_chain * n_children_g ** PAIR_SLOTS
        y0, y1, y2, y3, y4, x_running = batch_sumcheck(xsp[8], xsp[9], xsp[10], xsp[11], xsp[12], xcur, x_end[GEN ** 1], x_point, tabs, BYTECODE_VARS)
        for k in unroll(0, BYTECODE_VARS):
            x_point1[GEN ** k] = 1 + x_point[GEN ** k]
        x_wsum[GEN ** 0] = 0
        for xc in mul_range(1, n_children_g):
            fresh = fresh_row[xc]
            oc = oth_row[xc]
            for k in unroll(0, BYTECODE_VARS):
                rk1 = x_point1[GEN ** k]
                if const(k == 0):
                    xe_f = fresh[GEN ** k] + rk1
                    xe_c = oc[GEN ** k] + rk1
                else:
                    xe_f *= fresh[GEN ** k] + rk1
                    xe_c *= oc[GEN ** k] + rk1
            row = x_chain * xc ** PAIR_SLOTS
            x_wsum[xc * GEN] = x_wsum[xc] + row[GEN ** 0] * (child_x[xc] * xe_f + lam_x * xe_c)
        assert x_running == x_star * x_wsum[n_children_g]
        for k in unroll(0, BYTECODE_VARS):
            defer_stmt[GEN ** (DEFER_STMT_CELLS + k)] = x_point[GEN ** k]
        defer_stmt[GEN ** (DEFER_STMT_CELLS + BYTECODE_VARS)] = x_star
        xst[0] = y0
        xst[1] = y1
        xst[2] = y2
        xst[3] = y3
        xst[4] = y4
    else:
        xst[0] = fs0
        xst[1] = fs1
        xst[2] = fs2
        xst[3] = fs3
        xst[4] = fs4
    msp = fs_cap(xst[0], xst[1], xst[2], xst[3], xst[4])
";

/// The second program's conditional parent arm as it is (named by digest, not verified).
pub(super) const EC_COND_ARM: &str = "                if ec_cond == 1:
                    ec_p, ec_c0, ec_c1 = ec_conditional_parent()
                    ec_pp[0] = ec_p
                    ec_pp[1] = ec_c0
                    ec_pp[2] = ec_c1
";

/// The conditional parent as a recursion child of the third program (mark 18, `child_x` one), verified and batched
/// like any child; the step's comparisons that follow are the ones it makes of a carry child.
pub(super) const EC_COND_CHILD: &str = "                if ec_cond == 1:
                    ec_xq = hint_witness(\"ec_cextends\")
                    assert n_children_g != 1
                    assert log(ec_xq) < log(n_children_g)
                    assert child_x[ec_xq] == 1
                    ec_cq = child_vaults * ec_xq ** VS_ALL * GEN ** EC_OFF
                    assert ec_cq[GEN ** 0] == 18
                    ec_pp[0] = ec_cq
                    ec_qi = ec_xq * ec_xq
                    ec_pp[1] = child_pi[ec_qi]
                    ec_pp[2] = child_pi[ec_qi * GEN]
";

/// The third program's patches: the first leg's values node may verify the trader's parent carry (mark 3 of the second
/// program, or mark 18 of this one owing nothing) as a second child and states its position and its block's digest;
/// the chain carries them to its end; the carry holds them to its own (`ca_pcheck`).
///
/// The parent's position rides cell 1 of every chain node; its block (network, G, DevID, root, authority fact,
/// history) rides as one digest (`sofi_carry_program::trader_parent_digest`) at cells 13-14 of a values or binding node
/// and 15-16 of a statement node: cells no chain node uses otherwise (the chain's other cells are full since S1c and
/// the ladder's Dc).
pub(super) fn third_patches(source: String) -> String {
    let p: Vec<(&str, String)> = vec![
        ("CA_KCRE1 = CA_KCRE1_PLACEHOLDER\n", "CA_KCRE1 = CA_KCRE1_PLACEHOLDER\nCA_KPAR0 = CA_KPAR0_PLACEHOLDER\nCA_KPAR1 = CA_KPAR1_PLACEHOLDER\n".into()),
        ("def ca_xnode(cv, ncg, own):\n", "def ca_xnode(cv, ncg, own, cxs):\n".into()),
        ("        ca_xnode(child_vaults, n_children_g, own_econ)\n", "        ca_xnode(child_vaults, n_children_g, own_econ, child_x)\n".into()),
        // values node: the parent's position and digest, from the parent child (first leg) or the statement node before.
        (
            "    pv = StackBuf(2)\n    own[GEN ** 0] = 32\n    own[GEN ** 1] = 0\n    if c[GEN ** 0] == 21:\n",
            format!("    pv = StackBuf(2)\n    pb = StackBuf(3)\n    qb = HeapBuf(16)\n    own[GEN ** 0] = 32\n    if c[GEN ** 0] == 21:\n{XN_PARENT}"),
        ),
        (
            "        own[GEN ** 9] = 0\n        own[GEN ** 10] = 0\n        for i in unroll(11, 15):\n            own[GEN ** i] = 0\n",
            "        own[GEN ** 9] = 0\n        own[GEN ** 10] = 0\n        own[GEN ** 11] = 0\n        own[GEN ** 12] = 0\n".into(),
        ),
        (
            "        assert c[GEN ** 0] == 33\n        assert c[GEN ** 4] == GEN\n",
            "        assert c[GEN ** 0] == 33\n        assert c[GEN ** 4] == GEN\n        pb[0] = c[GEN ** 1]\n        pb[1] = c[GEN ** 15]\n        pb[2] = c[GEN ** 16]\n".into(),
        ),
        (
            "        own[GEN ** 12] = c[GEN ** 12]\n        own[GEN ** 13] = 0\n        own[GEN ** 14] = 0\n",
            "        own[GEN ** 12] = c[GEN ** 12]\n".into(),
        ),
        (
            "    own[GEN ** 5] = pv[0]\n    own[GEN ** 6] = pv[1]\n",
            "    own[GEN ** 5] = pv[0]\n    own[GEN ** 6] = pv[1]\n    own[GEN ** 1] = pb[0]\n    own[GEN ** 13] = pb[1]\n    own[GEN ** 14] = pb[2]\n".into(),
        ),
        // statement node: carries them on.
        (
            "    own[GEN ** 0] = 33\n    own[GEN ** 1] = 0\n",
            "    own[GEN ** 0] = 33\n    own[GEN ** 1] = c[GEN ** 1]\n".into(),
        ),
        (
            "    for i in unroll(15, 28):\n        own[GEN ** i] = 0\n    for i in unroll(28, 32):\n        own[GEN ** i] = c[GEN ** i]\n    own[GEN ** 32] = c[GEN ** 36]\n",
            "    own[GEN ** 15] = c[GEN ** 13]\n    own[GEN ** 16] = c[GEN ** 14]\n    for i in unroll(17, 28):\n        own[GEN ** i] = 0\n    for i in unroll(28, 32):\n        own[GEN ** i] = c[GEN ** i]\n    own[GEN ** 32] = c[GEN ** 36]\n".into(),
        ),
        // binding node: carries the position on (cells 13-14 it copies already).
        (
            "    own[GEN ** 0] = 34\n    own[GEN ** 1] = 0\n",
            "    own[GEN ** 0] = 34\n    own[GEN ** 1] = c[GEN ** 1]\n".into(),
        ),
        // the carry: the trader's parent, as the chain's end states it.
        (
            "    au0, au1 = ss_hash(kb, fa, GEN ** (16 * 28))\n",
            format!("    au0, au1 = ss_hash(kb, fa, GEN ** (16 * 28))\n{CA_PCHECK}"),
        ),
    ];
    patch(source, &p, "cross (third)")
}

/// The first leg's values node: the trader's parent carry as a second child, when named: a carry of the second program
/// (mark 3, a child of the other program) or a conditional carry of this one (mark 18), owing nothing. Its position
/// and its block's digest are stated; the carry compares them.
const XN_PARENT: &str = "        pq_on = hint_witness(\"ca_pchild\")
        assert pq_on * pq_on == pq_on
        if pq_on == 1:
            xq = hint_witness(\"ca_parent\")
            assert log(xq) < log(ncg)
            pq = cv * xq ** VS_ALL * GEN ** EC_OFF
            pk = pq[GEN ** 0]
            assert cxs[xq] * (pk + 3) == 0
            assert (1 + cxs[xq]) * (pk + 18) == 0
            assert pq[GEN ** 32] == 0
            assert pq[GEN ** 33] == 0
            qb[1] = 0
            qb[GEN] = CA_KPAR0
            qb[GEN ** 2] = CA_KPAR1
            for i in unroll(0, 6):
                qb[GEN ** (3 + i)] = pq[GEN ** (2 + i)]
            qb[GEN ** 9] = pq[GEN ** 10]
            qb[GEN ** 10] = pq[GEN ** 11]
            qb[GEN ** 11] = pq[GEN ** 24]
            qb[GEN ** 12] = pq[GEN ** 25]
            qb[GEN ** 13] = pq[GEN ** 34]
            qb[GEN ** 14] = pq[GEN ** 35]
            qb[GEN ** 15] = 0
            q0, q1 = ss_hash(kb, qb, GEN ** (16 * 14))
            pb[0] = pq[GEN ** 1]
            pb[1] = q0
            pb[2] = q1
        else:
            for i in unroll(0, 3):
                pb[i] = 0
";

/// The carry's check of the trader's parent the chain's end states, made whenever the chain states one (its position,
/// cell 1, is not zero: a parent is at position 1 or later): at the claim's parent position p, its block's digest
/// that of this network, G and DevID, the void root (cell 8), the authority fact opened here (cell 24) and the
/// setups' history (cell 20). `ca_pcheck` is not the prover's choice: zero only when no parent is stated.
const CA_PCHECK: &str = "    pc_on = hint_witness(\"ca_pcheck\")
    assert pc_on * pc_on == pc_on
    assert (1 + pc_on) * ch[GEN ** 1] == 0
    pcb = HeapBuf(16)
    if pc_on == 1:
        assert ch[GEN ** 1] == cp[GEN ** 28]
        pcb[1] = 0
        pcb[GEN] = CA_KPAR0
        pcb[GEN ** 2] = CA_KPAR1
        pcb[GEN ** 3] = fs[GEN ** 3]
        pcb[GEN ** 4] = fs[GEN ** 4]
        for i in unroll(0, 4):
            pcb[GEN ** (5 + i)] = cp[GEN ** (4 + i)]
        pcb[GEN ** 9] = cp[GEN ** 12]
        pcb[GEN ** 10] = cp[GEN ** 13]
        pcb[GEN ** 11] = au0
        pcb[GEN ** 12] = au1
        pcb[GEN ** 13] = fs[GEN ** 14]
        pcb[GEN ** 14] = fs[GEN ** 15]
        pcb[GEN ** 15] = 0
        pd0, pd1 = ss_hash(kb, pcb, GEN ** (16 * 14))
        assert ch[GEN ** 15] == pd0
        assert ch[GEN ** 16] == pd1
";

thread_local! {
    static FORGED_CHILD_X: std::cell::Cell<Option<(usize, bool)>> = const { std::cell::Cell::new(None) };
    static FORCED_CONDITIONAL: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    static FORGED_XSEED: std::cell::Cell<Option<GuestVersion>> = const { std::cell::Cell::new(None) };
}

/// Test hook: runs `f` (a call that proves one node) with child `child`'s `child_x` hint forged to `cross`, the prover
/// lying about which program the child is a proof of. The node's own constraints must refuse it.
pub fn with_forged_child_x<T>(child: usize, cross: bool, f: impl FnOnce() -> T) -> T {
    FORGED_CHILD_X.set(Some((child, cross)));
    let out = f();
    FORGED_CHILD_X.set(None);
    out
}

/// Test hook: runs `f` (a call that proves one economic step) with the step's conditional parent forced to the child
/// at `child`, whatever its fields: the step's comparisons must refuse a child that is not its parent.
pub fn with_forced_conditional<T>(child: usize, f: impl FnOnce() -> T) -> T {
    FORCED_CONDITIONAL.set(Some(child));
    let out = f();
    FORCED_CONDITIONAL.set(None);
    out
}

/// Test hook: runs `f` (a call that proves one node) with the other program's seed hinted as `seed_of`'s, a third
/// program's: the children of the other program it verifies under that seed must not verify.
pub fn with_forged_xseed<T>(seed_of: GuestVersion, f: impl FnOnce() -> T) -> T {
    FORGED_XSEED.set(Some(seed_of));
    let out = f();
    FORGED_XSEED.set(None);
    out
}

pub(super) fn forged_child_x(child: usize, honest: bool) -> bool {
    match FORGED_CHILD_X.get() {
        Some((c, x)) if c == child => x,
        _ => honest,
    }
}

pub(super) fn forced_conditional() -> Option<usize> {
    FORCED_CONDITIONAL.get()
}

pub(super) fn xseed_of(honest: GuestVersion) -> GuestVersion {
    FORGED_XSEED.get().unwrap_or(honest)
}

thread_local! {
    static FORCED_X_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test hook: runs `f` (a call that proves one node) with the other batch's selector forced off: a node with a child
/// of the other program must then be refused (the child's claims would go unbatched).
pub fn with_x_off<T>(f: impl FnOnce() -> T) -> T {
    FORCED_X_OFF.set(true);
    let out = f();
    FORCED_X_OFF.set(false);
    out
}

pub(super) fn x_forced_off() -> bool {
    FORCED_X_OFF.get()
}

/// Test helper: `proof` with the first coordinate of its cross claim's point changed (its other claim moved), as a
/// prover or relay would send it.
pub fn with_moved_cross_point(proof: &crate::AggregateProof) -> crate::AggregateProof {
    let mut p = proof.clone();
    p.cross_point[0] += primitives::field::F128::ONE;
    p
}

/// Test helper: `proof`'s wire bytes with its cross claim's point left out (the first program's layout).
pub fn bytes_without_cross(proof: &crate::AggregateProof) -> Vec<u8> {
    let mut p = proof.clone();
    p.cross_point.clear();
    p.to_bytes()
}

thread_local! {
    static FORGED_CHILD_CROSS: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}

/// Test hook: runs `f` (a call that proves one node) with child `child`'s other claim, as hinted (`child_defer`),
/// moved off the one its proof carries: the statement the node rebuilds for the child is then not the one the child
/// was proven for.
pub fn with_forged_child_cross<T>(child: usize, f: impl FnOnce() -> T) -> T {
    FORGED_CHILD_CROSS.set(Some(child));
    let out = f();
    FORGED_CHILD_CROSS.set(None);
    out
}

pub(super) fn forged_child_cross(child: usize) -> bool {
    FORGED_CHILD_CROSS.get() == Some(child)
}

thread_local! {
    static PCHECK_OFF: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test hook: runs `f` (a call that proves a conditional carry) with the carry's parent check hinted off while its
/// chain states the trader's parent: the carry must then be refused.
pub fn with_pcheck_forged_off<T>(f: impl FnOnce() -> T) -> T {
    PCHECK_OFF.set(true);
    let out = f();
    PCHECK_OFF.set(false);
    out
}

pub(super) fn pcheck_forged_off() -> bool {
    PCHECK_OFF.get()
}
