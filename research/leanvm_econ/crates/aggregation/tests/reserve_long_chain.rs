//! Research build: the reserve-lineage carry proven down a long lineage of Core's, from R_0 to RC_n, across the
//! release leaf's varint widths. The lineage is reserve_vectors' `core_establishes_a_long_lineage` (one register
//! claiming generation g at position g, so the generation and the recipient position both cross from one varint byte
//! to two at 128), written outside the repository at `DSM_LONG_LINEAGE` (about 200 KB a release). Each RC_g extends
//! RC_{g-1} through `reserve::extend` (its one proof), verifies, and states Core's X_g and d_g, generation g,
//! position g, its parent's statement and the history holding RC_1 .. RC_g.
//!
//! `CHAIN` lines: generation, widths, the one proof's time, RC_g's proof bytes, the time to verify it.

use aggregation::reserve;
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ;
use vault_step::history::Fixed;

type D32 = [u8; 32];

/// The bytes of Core's varint of v: the release's generation and its recipient's position are both g here.
fn varint_width(v: u64) -> u32 {
    (64 - v.leading_zeros()).div_ceil(7).max(1)
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

#[test]
#[ignore = "reads a long lineage written outside the repository; run with DSM_LONG_LINEAGE and --ignored"]
fn the_reserve_carry_proves_a_long_lineage_across_varint_widths() {
    StableProver::init();
    let path = std::env::var("DSM_LONG_LINEAGE").expect("DSM_LONG_LINEAGE names the lineage file");
    let bytes: &'static [u8] = Box::leak(std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}")).into_boxed_slice());
    let f = econ::vector_fields(bytes).expect("named fields");
    let n = u64::from_be_bytes(f["n"].try_into().expect("eight bytes"));
    let mut h = Fixed::default();
    let mut parent: Option<(reserve::Proven, D32)> = None;
    let (mut extend_ms, mut carry_bytes, mut verify_ms) = (Vec::new(), Vec::new(), Vec::new());
    let started = std::time::Instant::now();
    for g in 1..=n {
        let row = format!("g{g}");
        let envelope = f[format!("{row}_release").as_str()];
        let t = std::time::Instant::now();
        let x = reserve::extend::<StableProver>(parent.as_ref().map(|(p, _)| p), envelope, &h.siblings(g))
            .unwrap_or_else(|e| panic!("RC_{g}: {e:?}"));
        let ms = t.elapsed().as_millis();
        let rc = x.0;
        let t = std::time::Instant::now();
        let c = reserve::verify(&rc.0, &rc.1).unwrap_or_else(|| panic!("RC_{g} verifies"));
        let vms = t.elapsed().as_micros();
        assert_eq!(c.generation, g, "RC_{g}: its generation");
        assert_eq!(c.position, g, "RC_{g}: its recipient's position");
        assert_eq!(c.root, d32(f[format!("{row}_x").as_str()]), "RC_{g}: Core's X_g");
        assert_eq!(c.digest, d32(f[format!("{row}_d").as_str()]), "RC_{g}: Core's d_g");
        if let Some((_, parent_statement)) = &parent {
            assert_eq!(&c.parent, parent_statement, "RC_{g} names RC_{}'s statement", g - 1);
        }
        h.append(&c.entry());
        assert_eq!(c.history, h.root(), "RC_{g}'s history holds RC_1 .. RC_{g}");
        let size = rc.1.to_bytes().len();
        if g <= 2 || (126..=130).contains(&g) || g % 50 == 0 || g == n {
            eprintln!(
                "CHAIN generation {g}: widths ({}, {}) extend_ms={ms} carry_bytes={size} verify_us={vms}",
                varint_width(g), varint_width(g)
            );
        }
        extend_ms.push(ms);
        carry_bytes.push(size);
        verify_ms.push(vms);
        let statement = rc.1.commitment_economic(&rc.0);
        parent = Some((rc, statement));
    }
    let stats = |v: &mut Vec<u128>| {
        v.sort_unstable();
        (v[0], v[v.len() / 2], v[v.len() - 1])
    };
    let (e_min, e_med, e_max) = stats(&mut extend_ms);
    let (v_min, v_med, v_max) = stats(&mut verify_ms);
    carry_bytes.sort_unstable();
    eprintln!(
        "CHAIN RC_1 .. RC_{n} proven and verified in {} s: extend ms min/median/max {e_min}/{e_med}/{e_max}; \
         carry bytes min/max {}/{}; verify us min/median/max {v_min}/{v_med}/{v_max}",
        started.elapsed().as_secs(),
        carry_bytes[0],
        carry_bytes[carry_bytes.len() - 1]
    );
}
