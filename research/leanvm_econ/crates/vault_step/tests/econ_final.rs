//! The finality relation's reference (`econ_final`) against Core's own Final reading of economic root cells
//! (`dsm/tests/economic_root_cell_vector.rs`, which asserts `read_root_cell` gives `Held { Final }` on these bytes).
use std::collections::BTreeMap;

use vault_step::econ::{Refused, vector_fields};
use vault_step::econ_final::{self, Reading, entry, reading, route, position_seed, vector_reading};

const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_root_cell_final.bin");

fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    vector_fields(VECTOR).expect("the vector's fields")
}

const PAIRS: [[usize; 2]; 6] = [[1, 2], [1, 3], [1, 4], [2, 3], [2, 4], [3, 4]];

fn at(q: &str, pair: [usize; 2]) -> Reading {
    vector_reading(&fields(), q, pair).expect("the vector's reading")
}

#[test]
fn every_two_later_links_read_the_claim_final_as_core_does() {
    let f = fields();
    for q in ["q2", "q3"] {
        for pair in PAIRS {
            let fin = reading(&at(q, pair)).expect("Core reads this claim Final");
            assert_eq!(fin.claim_id.as_slice(), f[format!("{q}_held_id").as_str()], "the claim Core holds the cell with");
            assert_eq!(fin.key.as_slice(), f[format!("{q}_key").as_str()]);
            assert_eq!(fin.set_id.as_slice(), f["storage_set_id"], "the pinned set's id");
        }
    }
}

#[test]
fn the_route_and_every_copy_are_cores_bytes() {
    let f = fields();
    for q in ["q2", "q3"] {
        let r = at(q, [1, 2]);
        assert_eq!(position_seed(&r.genesis, &r.device, r.position, &r.parent_root).as_slice(), f[format!("{q}_seed").as_str()]);
        let seats = route(&position_seed(&r.genesis, &r.device, r.position, &r.parent_root)).expect("a route");
        let key: [u8; 32] = f[format!("{q}_key").as_str()].try_into().expect("a key");
        let leader = econ_final::Record {
            member_id: r.members[seats[0]].0.clone(),
            index: 1,
            running_hash: f[format!("{q}_seat0_proof_running_hash").as_str()].try_into().expect("a hash"),
        };
        for (p, &s) in seats.iter().enumerate() {
            assert_eq!(r.members[s].0.as_slice(), f[format!("{q}_route_{p}").as_str()], "route position {p}");
            let copy = entry(&key, &r.claim, &r.members[s].0, p, (p > 0).then_some(&leader));
            assert_eq!(copy.as_slice(), f[format!("{q}_seat{p}_entry").as_str()], "the copy at position {p}");
        }
    }
}

fn refused(r: &Reading) -> &'static str {
    match reading(r) {
        Ok(_) => panic!("a reading that is not Core's Final was accepted"),
        Err(Refused(why)) => why,
    }
}

/// The controlled fork test. Position 3's claim, with all of Core's Final evidence for it, read as the successor of
/// another parent root: the route that root seeds puts other members at the seats, so the leader's ByteCommit and
/// copy are not the leader's and nothing reads Final. A claim is Final here only under the root the parent carry
/// proved.
#[test]
fn a_reading_under_another_parents_route_is_refused() {
    let mut r = at("q3", [1, 2]);
    let canonical = route(&position_seed(&r.genesis, &r.device, r.position, &r.parent_root)).expect("a route");
    r.parent_root = at("q2", [1, 2]).parent_root;
    let other = route(&position_seed(&r.genesis, &r.device, r.position, &r.parent_root)).expect("a route");
    assert_ne!(canonical[0], other[0], "the two roots put different members at the leader");
    assert_eq!(refused(&r), "a ByteCommit is not the seat's");
}

#[test]
fn a_leader_copy_that_is_not_the_leaders_first_entry_is_refused() {
    let mut r = at("q2", [1, 2]);
    r.leader.index = 2;
    assert_eq!(refused(&r), "a ByteCommit opens the cell past the entry it is used for");
}

#[test]
fn one_seat_counts_once() {
    let mut r = at("q2", [1, 2]);
    r.later[1] = r.later[0].clone();
    assert_eq!(refused(&r), "the later links are not at two later route positions");
}

#[test]
fn a_seats_view_of_the_leader_must_be_the_leaders() {
    let mut r = at("q2", [1, 2]);
    r.later[0].leader_seen = r.later[0].committed.clone();
    assert_eq!(refused(&r), "a seat's view of the leader is not the leader's");
}

#[test]
fn a_claim_read_at_another_positions_cell_is_refused() {
    let mut r = at("q2", [1, 2]);
    r.claim = at("q3", [1, 2]).claim;
    assert_eq!(refused(&r), "the claim does not name the cell");
}

#[test]
fn a_changed_claim_byte_is_refused() {
    let mut r = at("q2", [1, 2]);
    let last = r.claim.len() - 1;
    r.claim[last] ^= 1;
    assert_eq!(refused(&r), "a ByteCommit opens the cell past the entry it is used for");
}

#[test]
fn a_bytecommit_off_its_members_chain_is_refused() {
    let mut r = at("q2", [1, 2]);
    r.later[1].committed.commit.parent_digest[0] ^= 1;
    assert_eq!(refused(&r), "a ByteCommit does not follow its member's previous one");
}
