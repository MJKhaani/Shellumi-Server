use shellumi_server_domain::{
    Device, DomainError, Organization, Session, User, Vault, VaultKeyEnvelope, VaultMember,
    VaultRole, VaultType,
};
use shellumi_server_protocol::{
    CommitBatchRequest, EncryptedEnvelope, MutationItem, VaultRecordFormat, GROUP_GRAPH_ENTITY_V1,
};
use shellumi_server_store::{
    AuditRepository, DeviceRepository, KeyEnvelopeRepository, PgStore, SettingsRepository,
    SyncRepository, UserRepository, VaultRepository,
};
use uuid::Uuid;

fn bootstrap_data(name: &str) -> (User, Organization, Session) {
    let user = User {
        id: Uuid::new_v4(),
        username: name.into(),
        email: format!("{name}@example.com"),
        password_hash: "test-verifier".into(),
        created_at: 1,
        updated_at: 1,
        is_active: true,
    };
    let org = Organization {
        id: Uuid::new_v4(),
        name: name.into(),
        created_at: 1,
    };
    let session = Session {
        id: Uuid::new_v4(),
        user_id: user.id,
        device_id: None,
        refresh_token_hash: name.into(),
        expires_at: 100,
        created_at: 1,
        revoked_at: None,
    };
    (user, org, session)
}

#[tokio::test]
async fn fresh_database_bootstrap_is_atomic_and_single_use() {
    let Ok(url) = std::env::var("SHELLUMI_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("SHELLUMI_REQUIRE_POSTGRES").is_none(),
            "SHELLUMI_TEST_DATABASE_URL is required for the PostgreSQL job"
        );
        eprintln!("PostgreSQL acceptance skipped: SHELLUMI_TEST_DATABASE_URL is unset");
        return;
    };
    let store = PgStore::connect(&url).await.unwrap();
    store.run_migrations().await.unwrap();
    let mut settings = store.get_settings().await.unwrap();
    settings.bootstrap_token_hash = Some("expected-hash".into());
    store.update_settings(&settings).await.unwrap();
    let (a, oa, sa) = bootstrap_data("first");
    assert!(store.complete_bootstrap(None, &a, &oa, &sa).await.is_err());
    assert!(store
        .complete_bootstrap(Some("wrong"), &a, &oa, &sa)
        .await
        .is_err());
    let (b, ob, sb) = bootstrap_data("second");
    let (r1, r2) = tokio::join!(
        store.complete_bootstrap(Some("expected-hash"), &a, &oa, &sa),
        store.complete_bootstrap(Some("expected-hash"), &b, &ob, &sb)
    );
    assert_ne!(
        r1.is_ok(),
        r2.is_ok(),
        "exactly one bootstrap must succeed: {r1:?}, {r2:?}"
    );
    let users = store.list_users().await.unwrap();
    assert_eq!(users.len(), 1);
    let first = store.get_or_init_server_keys().await.unwrap();
    let reopened = PgStore::connect(&url).await.unwrap();
    assert_eq!(first, reopened.get_or_init_server_keys().await.unwrap());
    // Exercise both metadata query paths and recreation of the store handle.
    let (owner, tenant) = if r1.is_ok() {
        (a.id, oa.id)
    } else {
        (b.id, ob.id)
    };
    for (record_format, vault_type) in [
        (None, VaultType::Personal),
        (
            Some(VaultRecordFormat::StableGroupGraphV1),
            VaultType::Personal,
        ),
        (Some(VaultRecordFormat::StableGroupGraphV1), VaultType::Team),
    ] {
        let id = Uuid::new_v4();
        let row = Vault {
            id,
            tenant_id: tenant,
            owner_id: owner,
            vault_type,
            record_format,
            encrypted_name: None,
            active_key_epoch: 1,
            server_sequence: 0,
            created_at: 1,
            updated_at: 1,
            deleted_at: None,
        };
        store
            .create_vault(
                &row,
                &VaultMember {
                    vault_id: id,
                    user_id: owner,
                    role: VaultRole::Owner,
                    joined_at: 1,
                },
            )
            .await
            .unwrap();
        assert_eq!(
            reopened
                .find_vault_by_id(id)
                .await
                .unwrap()
                .unwrap()
                .record_format,
            record_format
        );
        let list = reopened.list_vaults_for_user(owner).await.unwrap();
        let listed = list.iter().find(|(vault, _)| vault.id == id).unwrap();
        assert_eq!(listed.0.record_format, record_format);
        if record_format.is_some() {
            assert_fenced_postgres_head_is_atomic(
                &store,
                &reopened,
                id,
                owner,
                vault_type == VaultType::Team,
            )
            .await;
        }
    }

    assert!(reopened
        .complete_bootstrap(None, &a, &oa, &sa)
        .await
        .is_err());
    sqlx::query("UPDATE server_settings SET token_signing_key = 'invalid'")
        .execute(reopened.pool())
        .await
        .unwrap();
    assert!(reopened.get_or_init_server_keys().await.is_err());
    let value: String = sqlx::query_scalar("SELECT token_signing_key FROM server_settings")
        .fetch_one(reopened.pool())
        .await
        .unwrap();
    assert_eq!(value, "invalid");
}

// The signed HTTP test checks signature and request hashing. This test drives
// two transactions against distinct objects from the same verified graph head.
async fn assert_fenced_postgres_head_is_atomic(
    a: &PgStore,
    b: &PgStore,
    vault_id: Uuid,
    owner: Uuid,
    is_team: bool,
) {
    let [left_device, right_device] = [Uuid::new_v4(), Uuid::new_v4()];
    for device in [left_device, right_device] {
        a.create_device(&Device {
            id: device,
            user_id: owner,
            device_name: "store fixture".into(),
            signing_public_key: format!("signing-fixture-{device}"),
            agreement_public_key: format!("agreement-fixture-{device}"),
            created_at: 1,
            last_seen_at: None,
            revoked_at: None,
        })
        .await
        .unwrap();
    }
    let mutation = |key: &str| CommitBatchRequest {
        protocol_version: 1,
        vault_id,
        idempotency_key: key.into(),
        base_cursor: Some("seq:0".into()),
        mutations: vec![MutationItem {
            object_id: Uuid::new_v4().to_string(),
            entity_type: GROUP_GRAPH_ENTITY_V1.into(),
            expected_revision: 0,
            deleted: false,
            key_epoch: 1,
            device_counter: 1,
            encrypted_envelope: Some(EncryptedEnvelope {
                format_version: 1,
                suite: "aes256gcm_dek_v1".into(),
                key_epoch: 1,
                nonce: "fixture".into(),
                ciphertext: "fixture".into(),
                salt: String::new(),
                kdf_iterations: 0,
                associated_data: String::new(),
            }),
            device_signature: "verified by the service".into(),
        }],
    };
    let left = mutation("left");
    let right = mutation("right");
    if is_team {
        assert!(matches!(
            a.apply_commit_batch(vault_id, left_device, &left, "left-hash")
                .await,
            Err(DomainError::InitialVaultKeyRequired),
        ));
        let wrap = |id| VaultKeyEnvelope {
            vault_id,
            epoch: 1,
            recipient_device_id: id,
            sender_device_id: id,
            wrapped_dek: format!("fixture-wrap-for-{id}"),
            key_agreement_ephemeral_pk: Some("fixture-ephemeral".into()),
            created_at: 1,
        };
        let left_key = wrap(left_device);
        let right_key = wrap(right_device);
        let (first, second) = tokio::join!(
            a.initialize_team_key(owner, &left_key),
            b.initialize_team_key(owner, &right_key),
        );
        let stored = match (first, second) {
            (Ok(true), Err(DomainError::InitialVaultKeyUnavailable)) => left_key,
            (Err(DomainError::InitialVaultKeyUnavailable), Ok(true)) => right_key,
            pair => panic!("expected exactly one first wrap: {pair:?}"),
        };
        assert!(!b.initialize_team_key(owner, &stored).await.unwrap());
        let mut changed = stored.clone();
        changed.wrapped_dek = "replacement".into();
        assert!(matches!(
            a.initialize_team_key(owner, &changed).await,
            Err(DomainError::InitialVaultKeyUnavailable)
        ));
        assert!(matches!(
            b.save_envelopes(&[changed]).await,
            Err(DomainError::StableTeamKeyWorkflowRequired)
        ));
        assert_eq!(
            b.list_all_envelopes_for_vault(vault_id, Some(1))
                .await
                .unwrap(),
            vec![stored.clone()]
        );
        let holder = stored.recipient_device_id;
        let other = if holder == left_device {
            right_device
        } else {
            left_device
        };
        assert!(matches!(
            a.apply_commit_batch(vault_id, other, &left, "left-hash")
                .await,
            Err(DomainError::InitialVaultKeyRequired),
        ));
        assert_eq!(
            a.apply_commit_batch(vault_id, holder, &left, "left-hash")
                .await
                .unwrap()
                .commit_sequence,
            1
        );
        assert_member_key_append_is_atomic(a, b, vault_id, owner, holder, other).await;
        a.revoke_device(holder, owner).await.unwrap();
        assert!(matches!(
            b.initialize_team_key(owner, &stored).await,
            Err(DomainError::DeviceRevoked)
        ));
        return;
    }
    let (first, second) = tokio::join!(
        a.apply_commit_batch(vault_id, left_device, &left, "left-hash"),
        b.apply_commit_batch(vault_id, right_device, &right, "right-hash"),
    );
    let (device, winner, hash, ack, loser, err) = match (first, second) {
        (Ok(ack), Err(err)) => (left_device, &left, "left-hash", ack, &right, err),
        (Err(err), Ok(ack)) => (right_device, &right, "right-hash", ack, &left, err),
        pair => panic!("expected one committed head and one precondition failure: {pair:?}"),
    };
    assert!(matches!(
        err,
        DomainError::StaleVaultHead {
            expected: 0,
            actual: 1
        }
    ));
    assert_eq!(ack.commit_sequence, 1);
    assert_eq!(
        b.apply_commit_batch(vault_id, device, winner, hash)
            .await
            .unwrap(),
        ack,
    );
    assert!(b
        .find_record(vault_id, &loser.mutations[0].object_id)
        .await
        .unwrap()
        .is_none());
    assert!(b
        .find_idempotency(vault_id, &loser.idempotency_key)
        .await
        .unwrap()
        .is_none());
}

// Invoked by the existing required PostgreSQL fixture, with two separate database pools.
async fn assert_member_key_append_is_atomic(
    a: &PgStore,
    b: &PgStore,
    vault_id: Uuid,
    owner: Uuid,
    holder: Uuid,
    unwrapped: Uuid,
) {
    let (recipient_user, _, _) = bootstrap_data("member-key-recipient");
    a.create_user(&recipient_user).await.unwrap();
    let recipient = Uuid::new_v4();
    a.create_device(&Device {
        id: recipient,
        user_id: recipient_user.id,
        device_name: "member fixture".into(),
        signing_public_key: "member-signing-fixture".into(),
        agreement_public_key: "member-agreement-fixture".into(),
        created_at: 1,
        last_seen_at: None,
        revoked_at: None,
    })
    .await
    .unwrap();
    let left = VaultKeyEnvelope {
        vault_id,
        epoch: 1,
        recipient_device_id: recipient,
        sender_device_id: holder,
        wrapped_dek: "left-fixture".into(),
        key_agreement_ephemeral_pk: Some("fixture-ephemeral".into()),
        created_at: 2,
    };
    assert!(matches!(
        b.grant_member_device_key(owner, &left).await,
        Err(DomainError::NotFound)
    ));
    a.add_vault_member(&VaultMember {
        vault_id,
        user_id: recipient_user.id,
        role: VaultRole::Editor,
        joined_at: 2,
    })
    .await
    .unwrap();
    assert!(matches!(
        a.grant_member_device_key(
            owner,
            &VaultKeyEnvelope {
                sender_device_id: unwrapped,
                ..left.clone()
            }
        )
        .await,
        Err(DomainError::InitialVaultKeyRequired)
    ));
    let right = VaultKeyEnvelope {
        wrapped_dek: "right-fixture".into(),
        ..left.clone()
    };
    let (winner, loser) = match tokio::join!(
        a.grant_member_device_key(owner, &left),
        b.grant_member_device_key(owner, &right),
    ) {
        (Ok(true), Err(DomainError::MemberKeyEnvelopeConflict)) => (&left, &right),
        (Err(DomainError::MemberKeyEnvelopeConflict), Ok(true)) => (&right, &left),
        pair => panic!("expected exactly one member key insert: {pair:?}"),
    };
    assert!(!b.grant_member_device_key(owner, winner).await.unwrap());
    assert!(matches!(
        b.grant_member_device_key(owner, loser).await,
        Err(DomainError::MemberKeyEnvelopeConflict)
    ));
    assert_eq!(
        b.get_envelopes_for_device(vault_id, recipient, Some(1))
            .await
            .unwrap(),
        vec![winner.clone()]
    );
    let log = b.list_audit_events(vault_id, 20, 0).await.unwrap();
    assert_eq!(
        log.iter()
            .filter(|event| event.action == "keys.grant_member_device")
            .count(),
        1
    );
    a.revoke_device(recipient, recipient_user.id).await.unwrap();
    assert!(matches!(
        b.grant_member_device_key(owner, winner).await,
        Err(DomainError::NotFound)
    ));
}

#[tokio::test]
async fn singleton_migration_preserves_existing_settings_and_rejects_duplicates() {
    let Ok(url) = std::env::var("SHELLUMI_TEST_DATABASE_URL") else {
        assert!(
            std::env::var_os("SHELLUMI_REQUIRE_POSTGRES").is_none(),
            "SHELLUMI_TEST_DATABASE_URL is required for the PostgreSQL job"
        );
        eprintln!("PostgreSQL acceptance skipped: SHELLUMI_TEST_DATABASE_URL is unset");
        return;
    };
    let store = PgStore::connect(&url).await.unwrap();
    for duplicate in [false, true] {
        let mut tx = store.pool().begin().await.unwrap();
        let schema = format!("upgrade_{}", Uuid::new_v4().simple());
        sqlx::query(&format!("CREATE SCHEMA {schema}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query(&format!("SET LOCAL search_path TO {schema}"))
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!(
            "../../../migrations/20261111000001_initial_schema.sql"
        ))
        .execute(&mut *tx)
        .await
        .unwrap();
        let install = Uuid::new_v4();
        sqlx::query("INSERT INTO server_settings (id, install_id, bootstrap_consumed, created_at, updated_at) VALUES ($1, $2, true, 1, 1)")
            .bind(Uuid::new_v4()).bind(install).execute(&mut *tx).await.unwrap();
        if duplicate {
            sqlx::query("INSERT INTO server_settings (id, install_id, created_at, updated_at) VALUES ($1, $2, 1, 1)")
                .bind(Uuid::new_v4()).bind(Uuid::new_v4()).execute(&mut *tx).await.unwrap();
        }
        let result = sqlx::raw_sql(include_str!(
            "../../../migrations/20261116000002_persistent_install_keys.sql"
        ))
        .execute(&mut *tx)
        .await;
        if duplicate {
            assert!(result.is_err());
        } else {
            result.unwrap();
            let row: (Uuid, bool) =
                sqlx::query_as("SELECT install_id, bootstrap_consumed FROM server_settings")
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
            assert_eq!(row, (install, true));
        }
        tx.rollback().await.unwrap();
    }
}

#[tokio::test]
async fn record_format_migration_preserves_existing_legacy_vaults() {
    let Ok(url) = std::env::var("SHELLUMI_TEST_DATABASE_URL") else {
        assert!(std::env::var_os("SHELLUMI_REQUIRE_POSTGRES").is_none());
        eprintln!("PostgreSQL acceptance skipped: SHELLUMI_TEST_DATABASE_URL is unset");
        return;
    };
    let store = PgStore::connect(&url).await.unwrap();
    let mut tx = store.pool().begin().await.unwrap();
    let schema = format!("format_upgrade_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!("SET LOCAL search_path TO {schema}"))
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql("CREATE TABLE vaults (id INTEGER PRIMARY KEY); INSERT INTO vaults VALUES (1)")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql(include_str!(
        "../../../migrations/20261206000001_vault_record_format.sql"
    ))
    .execute(&mut *tx)
    .await
    .unwrap();
    let old: bool = sqlx::query_scalar("SELECT stable_group_graph FROM vaults WHERE id = 1")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert!(!old);
    tx.rollback().await.unwrap();
}
