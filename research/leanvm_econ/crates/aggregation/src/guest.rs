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
    // Research build: the resolved SoFi position program (guests/econ_resolved.py), after the SoFi program, whose
    // functions it calls.
    let (resolved_consts, resolved_defs) = vault_step::econ_resolved_program::parts();
    let patches = [
        (
            "VS_ALL = VS_SLOTS * VS_CELLS\n".to_string(),
            format!("EC_CELLS = {ECON_CELLS}\nEC_OFF = VS_SLOTS * VS_CELLS\nVS_ALL = EC_OFF + EC_CELLS\n{econ_consts}"),
        ),
        // The merge's constants after the vault program's, whose `TWO_32` they use.
        ("TWO_32 = 4294967296\n".to_string(), format!("TWO_32 = 4294967296\n{merge_consts}\n{create_consts}\n{sofi_consts}\n{resolved_consts}")),
        // Main's first cells hold the window tables (TAB), which the economic slot fills where a node reads them.
        (
            "\ndef main():".to_string(),
            format!(
                "{econ_defs}\n{merge_defs}\n{create_defs}\n{sofi_defs}\n{resolved_defs}\n{TRANSITION_DEFS}\n{RESOLVED_DEFS}\n\ndef main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB"
            ),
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
    // A vault step's output holds what its trade reads after its statement's cells.
    let patches = patches.into_iter().chain([
        ("    vs_outs = HeapBuf(VS_ALL)\n".to_string(), "    vs_outs = HeapBuf(VS_SLOTS * VS_OUT)\n".to_string()),
        (
            "            vs_out = vs_outs * GEN ** (VS_CELLS * at)\n".to_string(),
            "            vs_out = vs_outs * GEN ** (VS_OUT * at)\n".to_string(),
        ),
        // Each step's vault's creation, two cells a slot (guests/econ_origin.py): from the trade whose chain the step
        // extends, or, where the chain starts, from the creation's own carry.
        (
            "    vs_outs = HeapBuf(VS_SLOTS * VS_OUT)\n".to_string(),
            "    vs_outs = HeapBuf(VS_SLOTS * VS_OUT)\n    vs_org = HeapBuf(2 * VS_SLOTS)\n".to_string(),
        ),
        (
            "                own[GEN ** 15] = child_pi[pi * GEN]\n".to_string(),
            "                own[GEN ** 15] = child_pi[pi * GEN]\n                \
             or_extended(child_vaults * xc ** VS_ALL * GEN ** EC_OFF, xs, vs_org * GEN ** (2 * at))\n"
                .to_string(),
        ),
        (
            "                own[GEN ** 15] = vs_out[GEN ** 3]\n".to_string(),
            "                own[GEN ** 15] = vs_out[GEN ** 3]\n                \
             xo = hint_witness(\"or_from\")\n                \
             assert n_children_g != 1\n                \
             assert log(xo) < log(n_children_g)\n                \
             or_creation(child_vaults * xo ** VS_ALL * GEN ** EC_OFF, vs_out[GEN ** 2], vs_out[GEN ** 3], vs_org * GEN ** (2 * at))\n"
                .to_string(),
        ),
        (
            "            for i in unroll(0, VS_CELLS):\n                own[GEN ** i] = 0\n".to_string(),
            "            for i in unroll(0, VS_CELLS):\n                own[GEN ** i] = 0\n            \
             vs_org[GEN ** (2 * at)] = 0\n            vs_org[GEN ** (2 * at + 1)] = 0\n"
                .to_string(),
        ),
    ]);
    let mut source = vault_step::econ_trade_program::with_exports(first);
    let mut patches: Vec<(String, String)> = patches.collect();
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

/// The node's economic slot (DSM Amendment A46, not in force). Each economic node is one proof of one transition, and
/// there is no other economic node:
///
/// - a register's transition (`ec_pay`, `ec_transition`): a debit or a burn, a credit, a faucet claim, a token creation
///   or a SoFi step, its parent carry verified as a child (none at the register's first step, from the activation
///   root), its step, its merge and its successor evidence's read in one trace, and a credit's source (the payer's
///   carry) or a faucet claim's reserve fact (the reserve-lineage carry RC_n) verified as a second child. It states
///   the carry (kind 3) owing nothing. The cells, two a digest after the mark and the position: 2 network, 4 genesis,
///   6 device, 8 root before, 10 root, 12 claim before, 14 proof before, 16 operation, 18 witness, 20 the step's
///   terms (its statement), 22 manifest, 24 authority fact, 26 parent, 28 proof (the step's statement digest), 30
///   claim, 32 owed (zero), 34 history (the root after its own position's leaf is written), 36 origin (a creation's
///   vault's genesis root, a trade's vaults' creations, else zero: guests/econ_origin.py);
/// - a reserve step (`ec_rstep`, research build): release n read whole in the trace (both its signatures, the
///   faucet claimant's, verified there, where they first occur), extending the child that is RC_{n-1} owing nothing,
///   or R_0 at n = 1. It states RC_n (kind 8, `claims::EconomicKind::Reserve`; `vault_step::reserve`) owing nothing.
///
/// A node doing neither states zeros.
const ECON_SLOT: &str = r#"    # ---- the economic slot ----
    own_econ = own_vault * GEN ** EC_OFF
    ec_rstep = hint_witness("ec_rstep")
    assert ec_rstep * ec_rstep == ec_rstep
    ec_pay = hint_witness("ec_pay")
    assert ec_pay * ec_pay == ec_pay
    assert ec_rstep * ec_pay == 0
    ec_resolve = hint_witness("ec_resolve")
    assert ec_resolve * ec_resolve == ec_resolve
    assert (ec_rstep + ec_pay) * ec_resolve == 0
    # A vault step is proven only in its trader's position, tied to it (`tr_trade`).
    assert vs_on[0] * (ec_resolve + 1) == 0
    # The window tables (TAB), filled where a node reads them: T_0, the SPX constants and T_1..T_3. The flags are
    # exclusive, so their sum is one or zero.
    ec_tab = ec_rstep + ec_pay + ec_resolve
    if ec_tab == 1:
        sx_tab_fill0(tabs)
        sx_tab_fill123(tabs)
    if ec_pay == 1:
        ec_transition(child_vaults, n_children_g, child_pi, own_econ, VS_ALL, EC_OFF)
    else:
        if ec_rstep == 1:
            rs_step(child_vaults, n_children_g, child_pi, own_econ, VS_ALL, EC_OFF)
        else:
            if ec_resolve == 1:
                ec_resolved(child_vaults, n_children_g, child_pi, own_econ, vs_outs, vs_on[0], vs_on[1], vs_org, VS_ALL, EC_OFF)
            else:
                for i in unroll(0, EC_CELLS):
                    own_econ[GEN ** i] = 0
"#;

/// Research build: a transition's one proof (`EconomicWork::Transition`), the only proof of one. In one trace:
///
/// - the step: a debit or a burn (`es_debit`), a credit or a faucet claim (`es_step`), a token creation (`es_create`)
///   or a SoFi step (`es_sofi`), and its statement. At the register's first step (the step's activation flag) it
///   extends the activation root: its claim before Core's activation parent, its proof before and parent `c_0`, its
///   history the empty tree's. Otherwise its parent is the carry among the children (mark 3, the same network,
///   genesis and device, at the step's position and root before, owing nothing), whose claim, proof, authority fact
///   and history it takes, naming the statement digest this node rebuilt for that child as its parent;
/// - the merge (`ef_carry_of`): Core's Final reading of the claim's cell, the claim decoded naming the step, its field
///   10 the step's claim before, the authority fact stated at the first step and inherited from the parent at every
///   other, the step's statement opened, the carry with its history leaf written. The step's statement digest (BLAKE3
///   of its 38 cells) is what the carry names as its proof, there being no step proof;
/// - the successor evidence read in one segment as Core reads it (`ss_read`), its fact the merge's first;
/// - a credit's source (`fx_source_fact`, the payer's carry at its debit, owing nothing) or a faucet claim's reserve
///   fact (`fx_reserve_fact`, RC_n owing nothing), from a second child: the merge's second fact.
///
/// The list of those facts must be the very list the merge computes. Not in it: the device's own two signatures (the
/// claim's S1 and the successor evidence's), each hinted to the cells its check writes so the hashes read the exact
/// bytes, which the receiver verifies natively in Core; any authority evidence; any token policy. The carry owes
/// nothing.
const TRANSITION_DEFS: &str = r#"
def ec_transition(cv, ncg, cpi, own, stride: Const, off: Const):
    eo = HeapBuf(31)
    og = StackBuf(2)
    tc = hint_witness("ec_create")
    assert tc * tc == tc
    tf = hint_witness("ec_sofi")
    assert tf * tf == tf
    td = hint_witness("ec_debit")
    assert td * td == td
    assert tc * tf == 0
    assert (tc + tf) * td == 0
    if tc == 1:
        es_create(eo)
        og[0] = 0
        og[1] = 0
    else:
        if tf == 1:
            # The genesis root of the vault it creates; a setup's zeros.
            es_sofi(eo)
            og[0] = eo[GEN ** 29]
            og[1] = eo[GEN ** 30]
        else:
            og[0] = 0
            og[1] = 0
            if td == 1:
                es_debit(eo)
            else:
                es_step(eo)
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
    ps[GEN ** 36] = og[0]
    ps[GEN ** 37] = og[1]
    ps[GEN ** 38] = 0
    ps[GEN ** 39] = 0
    act = eo[GEN ** 24]
    if act == 1:
        # The register's first step, from the activation root: its claim before Core's activation parent, which its
        # claim's field 10 names; c_0 its proof before and its parent; the empty history.
        ps[GEN ** 12] = EF_ACT_PARENT0
        ps[GEN ** 13] = EF_ACT_PARENT1
        ps[GEN ** 14] = eo[GEN ** 22]
        ps[GEN ** 15] = eo[GEN ** 23]
        ps[GEN ** 20] = 0
        ps[GEN ** 21] = 0
        ps[GEN ** 26] = eo[GEN ** 22]
        ps[GEN ** 27] = eo[GEN ** 23]
        ps[GEN ** 34] = HX_EMPTY[2 * HX_DEPTH]
        ps[GEN ** 35] = HX_EMPTY[2 * HX_DEPTH + 1]
    else:
        # The parent: the carry among the children the step extends.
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
    o0, o1 = ef_carry_of(ps, sd[0], sd[1], own, act)
    # The successor evidence, read in one segment: the merge's first fact.
    zo0, zo1 = ss_read()
    l0, l1 = fx_append(FX_L0_0, FX_L0_1, zo0, zo1)
    # A credit's source (1: the payer's carry) or a faucet claim's reserve fact (2: RC_n), from a second child: the
    # merge's second fact. Whichever the prover names, the list is the merge's or the proof fails.
    sk = hint_witness("ec_second")
    assert sk * (sk + 1) * (sk + 2) == 0
    lt = StackBuf(2)
    # The second fact's work cells, on every path: a source fact takes 12 of them, a reserve fact 20.
    so = HeapBuf(20)
    if sk == 0:
        lt[0] = l0
        lt[1] = l1
    else:
        xs = hint_witness("ec_source")
        assert ncg != 1
        assert log(xs) < log(ncg)
        sc = cv * xs ** stride * GEN ** off
        fq = StackBuf(2)
        if sk == 1:
            fs = fx_source_fact(sc, so)
            fq[0] = fs[0]
            fq[1] = fs[1]
        else:
            fr = fx_reserve_fact(sc, so)
            fq[0] = fr[0]
            fq[1] = fr[1]
        m0, m1 = fx_append(l0, l1, fq[0], fq[1])
        lt[0] = m0
        lt[1] = m1
    assert lt[0] == o0
    assert lt[1] == o1
    return
"#;

/// Research build: a resolved SoFi position's one proof (`EconomicWork::Resolved`): the position at q over its parent
/// carry at p among the children (mark 3, owing nothing), `rv_resolved` (guests/econ_resolved.py) stating the carry at
/// q, its parent the statement digest this node rebuilt for that child: Realized over the vault steps this node proves
/// (`tr_trade`, guests/econ_trade.py), Void without one. What Core establishes when the position is current is not
/// read: F's signature, the verdicts and route facts selecting the outcome, finality.
const RESOLVED_DEFS: &str = r#"
def ec_resolved(cv, ncg, cpi, own, vx, real, two, org, stride: Const, off: Const):
    xc = hint_witness("ec_extends")
    assert ncg != 1
    assert log(xc) < log(ncg)
    pv = cv * xc ** stride * GEN ** off
    pi = xc * xc
    rv_resolved(pv, cpi[pi], cpi[pi * GEN], own, vx, real, two, org)
    return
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
