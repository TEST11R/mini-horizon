use anp_transport_quic::policy_pinned_tls;
use mh_amf::{grant_for, invocation, LaboratoryGuard};
use mh_anp::{open_data_plane, DraftError};

#[test]
fn canonical_transport_and_amf_link_with_the_runtime_gate_closed() {
    let (group, _) = policy_pinned_tls();
    assert_eq!(group, "X25519MLKEM768");

    let guard = LaboratoryGuard::memory();
    let scope = invocation(
        "ship-a",
        "pilot-a",
        "inventory",
        "inspect",
        b"",
        50,
        [1; 16],
        1,
    )
    .unwrap();
    assert!(guard.authorize(&scope, 10).is_err());
    guard.insert(&grant_for(scope.clone())).unwrap();
    guard.authorize(&scope, 10).unwrap();

    assert_eq!(open_data_plane(), Err(DraftError::TransportClosed));
}
