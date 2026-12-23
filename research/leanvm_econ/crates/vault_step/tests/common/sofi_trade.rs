// Used by the resolved-position tests here and in `aggregation/tests`: the trade of a row of
// `vectors/sofi_resolved.bin`, from the bytes the row states (`P(E)`, each vault as it stood, the balances before).
use vault_step::econ_trade_program::{Trade, VaultRead, steps_of};
use vault_step::reference::{StepWitness, VaultStateLeaf};

struct TradeRow {
    preimage: &'static [u8],
    steps: Vec<(StepWitness, [u8; 32])>,
    balances: Vec<([u8; 32], u64)>,
}

impl TradeRow {
    fn trade(&self) -> Trade<'_> {
        Trade { preimage: self.preimage, steps: &self.steps, balances: &self.balances }
    }
}

fn vault_state(b: &[u8]) -> VaultStateLeaf {
    let at = |i: usize| -> [u8; 32] { b[i..i + 32].try_into().expect("32 bytes") };
    let n = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().expect("8 bytes"));
    let s = VaultStateLeaf {
        owner_genesis: at(4),
        owner_device_id: at(36),
        create_position: n(68),
        market_policy: at(76),
        fee_policy: at(108),
        release_policy: at(140),
        storage_set_id: at(172),
        generation: n(204),
        reserve_a: n(212),
        reserve_b: n(220),
        status: u16::from_be_bytes(b[228..230].try_into().expect("2 bytes")),
    };
    assert_eq!(s.encode(), b, "a vault state's bytes");
    s
}

/// The row's trade, its steps in hop order; `E` is the one its `P` names.
fn trade_row(f: &std::collections::BTreeMap<&'static str, &'static [u8]>, row: &str) -> TradeRow {
    let get = |name: &str| f.get(format!("{row}_{name}").as_str()).copied();
    let must = |name: &str| get(name).unwrap_or_else(|| panic!("no {row}_{name}"));
    let d = |b: &[u8]| -> [u8; 32] { b.try_into().expect("32 bytes") };
    let (_, p) = vault_step::econ_resolved_program::parts_of(must("held")).expect("C_q's parts");
    let e = vault_step::econ_resolved_program::precommit(p).expect("P").external_commitment;
    let mut vaults = Vec::new();
    for j in 0.. {
        let Some(state) = get(&format!("v{j}_state")) else { break };
        let v = |name: &str| must(&format!("v{j}_{name}"));
        let state = vault_state(state);
        let id = vault_step::reference::vault_id(&state.owner_genesis, &state.owner_device_id, state.create_position);
        vaults.push((
            id,
            VaultRead {
                state,
                token_a: d(v("token_a")),
                token_b: d(v("token_b")),
                fee_bps: u32::from_be_bytes(v("fee").try_into().expect("4 bytes")),
                present: v("present") == [1],
                attempt: u64::from_be_bytes(v("attempt").try_into().expect("8 bytes")),
                terms: get(&format!("v{j}_terms")),
            },
        ));
    }
    let preimage = must("preimage");
    let steps = steps_of(preimage, &e, &vaults).unwrap_or_else(|why| panic!("{row}: {why}"));
    let balances = must("balances").chunks(40).map(|c| (d(&c[..32]), u64::from_be_bytes(c[32..].try_into().expect("8 bytes")))).collect();
    TradeRow { preimage, steps, balances }
}
