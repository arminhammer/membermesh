//! A node restarted with the identity it had before is seen again.

#![expect(
    clippy::expect_used,
    reason = "test harness helpers: a failed expectation should fail the test"
)]

use membermesh::core::{
    LocalNodeInit, MemberMetadata, MemberStatus, MembershipTable, SessionId, SimInstant,
};
use membermesh_testkit::crypto::{TestSigner, TestVerifier};

const NOW: SimInstant = SimInstant(0);

fn init(session: u64, metadata: &str) -> LocalNodeInit {
    LocalNodeInit {
        session_id: SessionId(session),
        joined_at_unix_ms: 0,
        metadata: MemberMetadata::try_new(metadata.as_bytes().to_vec()).expect("metadata"),
        addr_hint: None,
        admission_token: None,
    }
}

fn found(name: &str, session: u64, metadata: &str) -> (TestSigner, MembershipTable) {
    let signer = TestSigner::from_name(name);
    let table = MembershipTable::found(&signer, init(session, metadata), NOW).expect("found");
    (signer, table)
}

/// What a discovered peer does: each merges the other's table, then `from`
/// sends whatever it re-signed.
fn sync(
    (signer, table): (&TestSigner, &mut MembershipTable),
    (peer_signer, peer): (&TestSigner, &mut MembershipTable),
) {
    peer.merge_snapshot(&table.snapshot(), &TestVerifier, peer_signer, NOW)
        .expect("merge");
    let outcome = table
        .merge_snapshot(&peer.snapshot(), &TestVerifier, signer, NOW)
        .expect("merge reply");
    if let Some(claim) = outcome.refutation {
        peer.apply_claim(claim, &TestVerifier, NOW).expect("apply");
    }
}

fn seen(table: &MembershipTable, of: &TestSigner) -> (MemberStatus, Vec<u8>) {
    let view = table
        .member(membermesh::core::ClaimSigner::peer_id(of))
        .expect("known");
    (view.status, view.metadata.as_bytes().to_vec())
}

/// `a` founded, and knows `b` after `b` published `updates` times.
fn pair(updates: u64) -> (TestSigner, MembershipTable, TestSigner) {
    let (a, mut ta) = found("a", 1, "a");
    let (b, mut tb) = found("b", 2, "old");
    sync((&b, &mut tb), (&a, &mut ta));
    for _ in 0..updates {
        let (claim, _) = tb
            .update_local_metadata(init(2, "old").metadata, &b, NOW)
            .expect("update");
        ta.apply_claim(claim, &TestVerifier, NOW).expect("apply");
    }
    (a, ta, b)
}

fn restarted_is_seen(a: &TestSigner, ta: &mut MembershipTable, b: &TestSigner) {
    let (_, mut tb) = found("b", 3, "new");
    sync((b, &mut tb), (a, ta));
    assert_eq!(seen(ta, b), (MemberStatus::Alive, b"new".to_vec()), "at a");
    assert_eq!(seen(&tb, b), (MemberStatus::Alive, b"new".to_vec()), "at b");
}

#[test]
fn after_being_killed() {
    let (a, mut ta, b) = pair(100);
    restarted_is_seen(&a, &mut ta, &b);
}

#[test]
fn after_leaving() {
    let (a, mut ta, b) = pair(3);
    let (_, mut tb) = found("b", 2, "old");
    sync((&b, &mut tb), (&a, &mut ta));
    let (left, _) = tb.leave(&b, NOW).expect("leave");
    ta.apply_claim(left, &TestVerifier, NOW).expect("apply");
    restarted_is_seen(&a, &mut ta, &b);
}

#[test]
fn after_the_old_entry_was_removed() {
    let (a, mut ta, b) = pair(3);
    let (_, mut tb) = found("b", 2, "old");
    sync((&b, &mut tb), (&a, &mut ta));
    let (left, _) = tb.leave(&b, NOW).expect("leave");
    ta.apply_claim(left, &TestVerifier, NOW).expect("apply");
    assert_eq!(ta.reap_expired(SimInstant(10), 1, 1).len(), 1, "removed");
    restarted_is_seen(&a, &mut ta, &b);
}

#[test]
fn after_partition_reap_with_same_session() {
    use membermesh::core::{
        ClaimSigner as _, IndirectAlertPayload, IndirectKind, SignedIndirectAlert,
    };

    let (a, mut ta) = found("a", 1, "server");
    let (b, mut tb) = found("b", 2, "worker");
    sync((&b, &mut tb), (&a, &mut ta));

    // `a` marks `b` Dead and reaps `b` into `reaped_high_water`.
    let b_view = ta.member(b.peer_id()).expect("b known at a");
    let dead = SignedIndirectAlert::sign(
        IndirectAlertPayload {
            subject: b.peer_id(),
            session_id: b_view.session_id,
            incarnation: b_view.incarnation,
            join_seq: b_view.join_seq,
            kind: IndirectKind::Dead,
            reporter: a.peer_id(),
        },
        &a,
    )
    .expect("sign dead");
    ta.apply_indirect_alert(&dead, &TestVerifier, &a, NOW)
        .expect("apply dead");
    assert_eq!(ta.reap_expired(SimInstant(10), 1, 1).len(), 1, "reaped b");
    assert!(ta.member(b.peer_id()).is_none(), "b removed from a");

    // `b` returns with the SAME session and unchanged metadata (no restart).
    sync((&b, &mut tb), (&a, &mut ta));
    assert_eq!(
        seen(&ta, &b),
        (MemberStatus::Alive, b"worker".to_vec()),
        "a should re-admit returning worker b"
    );
    assert_eq!(
        seen(&tb, &a),
        (MemberStatus::Alive, b"server".to_vec()),
        "b should still see a"
    );
}
