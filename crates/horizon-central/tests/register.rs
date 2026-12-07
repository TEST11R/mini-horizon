#[test]
fn checkpoint_register_does_not_claim_qualification() {
    let value: serde_json::Value =
        serde_json::from_str(include_str!("../../../registers/milestones.json")).unwrap();
    assert_eq!(value["checkpoint"], "CP-004");
    assert_eq!(value["qualified"], false);
    assert_eq!(value["production_approved"], false);
    assert_eq!(value["two_host_acceptance"], false);
    let milestones = value["milestones"].as_array().unwrap();
    assert_eq!(milestones.len(), 15);
    for milestone in milestones {
        assert_eq!(milestone["qualified"], false);
        assert_ne!(milestone["status"], "qualified");
        assert_ne!(milestone["status"], "production-approved");
    }

    let acceptance: serde_json::Value =
        serde_json::from_str(include_str!("../../../registers/acceptance.json")).unwrap();
    assert_eq!(acceptance["satisfied"], false);
    assert_eq!(acceptance["checkpoint"], "CP-004");
}
