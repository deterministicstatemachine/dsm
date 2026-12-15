//! Research build: a step of the second program whose parent is a conditional carry of the third (mark 18).
//!
//! The step verifies its conditional parent inside the recursion, as it verifies a carry child (mark 3): the parent is
//! one of the node's children, a proof of the third program (`child_x` one), its statement rebuilt under the third
//! program's seed, which the statement carries beside the second's, and its deferred bytecode claim batched in the
//! node's claim on the third program's bytecode, which the root recomputes against the pinned third program
//! (`cross.rs`). The step takes the parent's fields (position, network, G, DevID, the root, the claim id, the authority
//! fact, the history root) from the cells it verified the child against, and extends it only once it owes nothing
//! (cell 32), as a carry child.
//!
//! The earlier design (S2), in which the second program named the parent by its statement digest under the third
//! program's seed and acceptance verified the named proof beside the step, is superseded: no proof of the third program
//! is left unverified inside a proof of the second.
