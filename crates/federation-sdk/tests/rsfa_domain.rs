use veltrix_federation_sdk::domain::{
    DomainError, DomainRegistry, Lifecycle, Visibility,
};

#[test]
fn catalog_fixture_for_guest() {
    let mut domains = reg();
    let public_id = domains
        .create(
            "bridge-owner",
            true,
            None,
            "bridge-gate",
            Visibility::Public,
            Lifecycle::Persistent,
            10,
            "gate-secret",
            false,
        )
        .unwrap();
    let private_id = domains
        .create(
            "bridge-owner",
            true,
            Some(&public_id),
            "bridge-private",
            Visibility::Private,
            Lifecycle::Temporary,
            1,
            "hidden-secret",
            false,
        )
        .unwrap();
    let catalog = domains.public_catalog();
    assert!(catalog.contains(&public_id));
    assert!(!catalog.contains(&private_id));
    assert!(!catalog.contains("hidden-secret"));
    println!("CATALOG_BEGIN");
    println!("{catalog}");
    println!("CATALOG_END");
    println!("PRIVATE={private_id}");
}

#[test]
fn bridge_domain_for_gate() {
    let mut domains = reg();
    let id = domains
        .create(
            "bridge-owner",
            true,
            None,
            "bridge-gate",
            Visibility::Public,
            Lifecycle::Persistent,
            10,
            "gate-secret",
            false,
        )
        .unwrap();
    assert_eq!(domains.parent_of(&id), None);
    println!("BRIDGE_DOMAIN={id}");
}

fn reg() -> DomainRegistry {
    DomainRegistry::new()
}

#[test]
fn authenticated_caller_without_create_capability_is_denied() {
    let mut domains = reg();
    let err = domains
        .create("alice", false, None, "root", Visibility::Public, Lifecycle::Persistent, 100, "secret", false)
        .unwrap_err();
    assert_eq!(err, DomainError::Denied);
}

#[test]
fn private_child_is_hidden_and_parent_cannot_read_it() {
    let mut domains = reg();
    let root = domains
        .create("alice", true, None, "public-root", Visibility::Public, Lifecycle::Persistent, 100, "root-secret", false)
        .unwrap();
    domains.grant_membership("alice", &root, "bob").unwrap();
    let child = domains
        .create("bob", true, Some(&root), "private-child", Visibility::Private, Lifecycle::Temporary, 30, "child-secret", false)
        .unwrap();

    assert_eq!(domains.read_secret("alice", &child).unwrap_err(), DomainError::ParentBoundary);
    assert_eq!(domains.read_secret("bob", &child).unwrap(), "child-secret");
    assert_eq!(domains.discover("carol", &child).unwrap_err(), DomainError::NotFound);
    assert_eq!(domains.discover("bob", &child).unwrap().name, "private-child");
    assert!(domains.list_public().iter().all(|view| view.id != child));
    assert_eq!(domains.read_secret("alice", &root).unwrap(), "root-secret");
}

#[test]
fn child_budget_cannot_exceed_parent_and_restarts_round_trip() {
    let mut domains = reg();
    let root = domains
        .create("alice", true, None, "root", Visibility::Public, Lifecycle::Persistent, 100, "root", false)
        .unwrap();
    let child = domains
        .create("alice", true, Some(&root), "child", Visibility::Public, Lifecycle::Persistent, 40, "child", false)
        .unwrap();
    let err = domains
        .create("alice", true, Some(&child), "grandchild", Visibility::Private, Lifecycle::TaskBound, 50, "too-much", false)
        .unwrap_err();
    assert_eq!(err, DomainError::Budget);
    domains.spend("alice", &child, 40).unwrap();
    assert_eq!(domains.spend("alice", &child, 1).unwrap_err(), DomainError::Budget);

    let stored = domains.export_store();
    let mut restored = reg();
    restored.import_store(&stored).unwrap();
    assert_eq!(restored.read_secret("alice", &child).unwrap(), "child");
    assert_eq!(restored.discover("bob", &root).unwrap().name, "root");
}

#[test]
fn dissolved_domain_id_is_not_reused_or_discoverable() {
    let mut domains = reg();
    let root = domains
        .create("alice", true, None, "root", Visibility::Public, Lifecycle::Persistent, 20, "gone", false)
        .unwrap();
    domains.dissolve("alice", &root).unwrap();
    assert_eq!(domains.discover("alice", &root).unwrap_err(), DomainError::NotFound);
    let again = domains
        .create("alice", true, None, "root", Visibility::Public, Lifecycle::Persistent, 20, "new", false)
        .unwrap();
    assert_ne!(again, root);
    assert_eq!(domains.read_secret("alice", &again).unwrap(), "new");
}

#[test]
fn private_parent_cannot_sprout_a_public_child_without_explicit_authorization() {
    let mut domains = reg();
    let root = domains
        .create("alice", true, None, "private-root", Visibility::Private, Lifecycle::Persistent, 50, "hidden", false)
        .unwrap();
    let err = domains
        .create("alice", true, Some(&root), "leaky", Visibility::Public, Lifecycle::Persistent, 5, "x", false)
        .unwrap_err();
    assert_eq!(err, DomainError::Inconsistent);
}

#[test]
fn imported_cycle_rejects_further_creation() {
    let mut domains = reg();
    let text = "\
v1|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|a|alice|alice|public|persistent|active|10|0|0|alice|eA==
v1|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|b|alice|alice|public|persistent|active|1|0|0|alice|eA==
seq|3
";
    domains.import_store(text).unwrap();
    let err = domains
        .create("alice", true, Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "more", Visibility::Private, Lifecycle::Temporary, 1, "n", false)
        .unwrap_err();
    assert_eq!(err, DomainError::Cycle);
}

#[test]
fn public_domain_can_be_restricted_and_the_old_secret_is_gone() {
    let mut domains = reg();
    let root = domains
        .create("alice", true, None, "public-root", Visibility::Public, Lifecycle::Persistent, 100, "root-secret", false)
        .unwrap();
    let child = domains
        .create("alice", true, Some(&root), "public-child", Visibility::Public, Lifecycle::Persistent, 10, "old-secret", false)
        .unwrap();
    domains.restrict("alice", &child, "rotated-secret").unwrap();
    assert!(domains.public_catalog().contains("public-root"));
    assert!(!domains.public_catalog().contains("public-child"));
    assert!(!domains.public_catalog().contains("old-secret"));
    assert!(!domains.public_catalog().contains("rotated-secret"));
    assert_eq!(domains.discover("carol", &child).unwrap_err(), DomainError::NotFound);
    assert_eq!(domains.read_secret("alice", &child).unwrap(), "rotated-secret");
    assert_eq!(domains.exposure_risks(), vec![child.clone()]);
    let stored = domains.export_store();
    let mut restored = reg();
    restored.import_store(&stored).unwrap();
    assert_eq!(restored.exposure_risks(), vec![child.clone()]);
    assert_eq!(restored.read_secret("alice", &child).unwrap(), "rotated-secret");
}

#[test]
fn lateral_treaty_does_not_make_either_domain_a_child() {
    let mut left = reg();
    let local = left
        .create("alice", true, None, "left-root", Visibility::Public, Lifecycle::Persistent, 40, "left-secret", false)
        .unwrap();
    let child = left
        .create("alice", true, Some(&local), "left-child", Visibility::Private, Lifecycle::Temporary, 5, "c", false)
        .unwrap();
    assert_eq!(
        left.open_treaty("alice", &child, "vos-peer", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap_err(),
        DomainError::Denied
    );
    let id = left.open_treaty("alice", &local, "vos-peer", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").unwrap();
    assert_eq!(left.parent_of(&local), None);
    assert!(left.list_children("alice", &local).unwrap().iter().all(|item| item != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"));

    let mut right = reg();
    let peer = right
        .create("bob", true, None, "right-root", Visibility::Public, Lifecycle::Persistent, 40, "right-secret", false)
        .unwrap();
    right.accept_lateral(&peer, "vos-peer", &local, &id).unwrap();
    assert_eq!(right.parent_of(&peer), None);
    right.revoke_treaty("bob", &id).unwrap();
    assert!(!right.treaty_active(&id));
    assert_eq!(right.accept_lateral(&peer, "vos-peer", &local, &id).unwrap_err(), DomainError::Conflict);
}
