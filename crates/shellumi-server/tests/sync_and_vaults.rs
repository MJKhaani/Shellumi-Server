//! Integration tests for Milestone M2: Encrypted Vaults, CAS Commits, Idempotency, and Delta Sync.

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ring::signature::Ed25519KeyPair;
use serde_json::Value;
use shellumi_server::config::ServerConfig;
use shellumi_server::server::create_router;
use shellumi_server_crypto::{
    canonical_mutation_preimage_bytes, compute_ciphertext_digest, generate_test_ed25519_keypair,
    sign_message,
};
use shellumi_server_protocol::{
    BootstrapRequest, CommitBatchRequest, CreateVaultRequest, EncryptedEnvelope, MutationItem,
    RegisterDeviceRequest, CURRENT_PROTOCOL_VERSION,
};
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_app_and_bootstrap() -> (axum::Router, String, String) {
    let config = ServerConfig {
        access_token_ttl_secs: 3600,
        ..Default::default()
    };
    let app = create_router(config);

    let boot_req = BootstrapRequest {
        admin_username: "vault_admin".to_string(),
        admin_email: "vault_admin@example.com".to_string(),
        admin_password: "AdminSecurePassword123!".to_string(),
        org_name: "Acme Secure Org".to_string(),
        bootstrap_token: None,
    };

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/bootstrap")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&boot_req).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let token = json["access_token"].as_str().unwrap().to_string();
    let user_id = json["user_id"].as_str().unwrap().to_string();

    (app, token, user_id)
}

async fn register_test_device(
    app: &axum::Router,
    token: &str,
    name: &str,
) -> (Uuid, Ed25519KeyPair, String) {
    let (keypair, public_key_b64) = generate_test_ed25519_keypair().unwrap();

    let chal_req = Request::builder()
        .method("POST")
        .uri("/api/v1/devices/challenge")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let chal_resp = app.clone().oneshot(chal_req).await.unwrap();
    assert_eq!(chal_resp.status(), StatusCode::OK);
    let chal_body = axum::body::to_bytes(chal_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let chal_json: Value = serde_json::from_slice(&chal_body).unwrap();
    let challenge_str = chal_json["challenge"].as_str().unwrap();
    let sig = sign_message(&keypair, challenge_str.as_bytes());

    let reg_req = RegisterDeviceRequest {
        device_name: name.to_string(),
        signing_public_key: public_key_b64.clone(),
        agreement_public_key: BASE64_STANDARD.encode([2u8; 32]),
        challenge: Some(challenge_str.to_string()),
        challenge_signature: Some(sig),
    };

    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/devices")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&reg_req).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let device_id = Uuid::parse_str(json["device_id"].as_str().unwrap()).unwrap();

    (device_id, keypair, public_key_b64)
}

fn sample_envelope() -> EncryptedEnvelope {
    EncryptedEnvelope {
        format_version: 1,
        suite: "aes256gcm_dek_v1".to_string(),
        key_epoch: 1,
        salt: String::new(),
        nonce: BASE64_STANDARD.encode([2u8; 12]),
        ciphertext: BASE64_STANDARD.encode(b"ciphertext_sample_payload_with_gcm_tag!"),
        associated_data: "host:001".to_string(),
        kdf_iterations: 0,
    }
}

#[allow(clippy::too_many_arguments)]
fn create_signed_mutation(
    vault_id: Uuid,
    object_id: &str,
    entity_type: &str,
    expected_revision: u64,
    deleted: bool,
    key_epoch: u32,
    device_counter: u64,
    envelope: Option<&EncryptedEnvelope>,
    keypair: &Ed25519KeyPair,
) -> MutationItem {
    let digest = compute_ciphertext_digest(envelope);
    let preimage = canonical_mutation_preimage_bytes(
        vault_id,
        object_id,
        entity_type,
        expected_revision,
        deleted,
        key_epoch,
        device_counter,
        &digest,
    );
    let sig = sign_message(keypair, &preimage);

    MutationItem {
        object_id: object_id.to_string(),
        entity_type: entity_type.to_string(),
        expected_revision,
        deleted,
        key_epoch,
        device_counter,
        encrypted_envelope: envelope.cloned(),
        device_signature: sig,
    }
}

#[tokio::test]
async fn test_vault_crud_lifecycle() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;

    // 1. Create vault
    let create_req = CreateVaultRequest {
        name: Some("Personal Vault".to_string()),
        encrypted_name: None,
        vault_type: "personal".to_string(),
        record_format: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
        .unwrap();

    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = json["vault_id"].as_str().unwrap().to_string();
    assert_eq!(json["role"], "owner");
    assert_eq!(json["server_sequence"], 0);

    // 2. List vaults
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["vaults"].as_array().unwrap().len(), 1);

    // 3. Get single vault
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. Update vault metadata
    let update_req = serde_json::json!({
        "encrypted_name": "Updated Encrypted Name"
    });
    let req = Request::builder()
        .method("PATCH")
        .uri(format!("/api/v1/vaults/{vault_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&update_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["encrypted_name"], "Updated Encrypted Name");

    // 5. Delete vault
    let req = Request::builder()
        .method("DELETE")
        .uri(format!("/api/v1/vaults/{vault_id}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Vault should no longer be listed
    let req = Request::builder()
        .method("GET")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["vaults"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn test_two_clients_offline_convergence_without_conflict() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;

    // Register Device A and Device B
    let (dev_a_id, dev_a_key, _) = register_test_device(&app, &token, "MacBook Air").await;
    let (dev_b_id, dev_b_key, _) = register_test_device(&app, &token, "Linux Desktop").await;

    // Create a vault
    let create_req = CreateVaultRequest {
        name: Some("Convergence Vault".to_string()),
        encrypted_name: None,
        vault_type: "personal".to_string(),
        record_format: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = Uuid::parse_str(json["vault_id"].as_str().unwrap()).unwrap();

    let env = sample_envelope();

    // Device A commits Object 1 offline (expected_revision = 0)
    let m_a = create_signed_mutation(
        vault_id,
        "host-1",
        "host",
        0,
        false,
        1,
        1,
        Some(&env),
        &dev_a_key,
    );
    let commit_a = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "idem-a-1".to_string(),
        base_cursor: None,
        mutations: vec![m_a],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_a_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_a).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json_a: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_a["commit_sequence"], 1);

    // Device B commits Object 2 offline (expected_revision = 0)
    let m_b = create_signed_mutation(
        vault_id,
        "host-2",
        "host",
        0,
        false,
        1,
        1,
        Some(&env),
        &dev_b_key,
    );
    let commit_b = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "idem-b-1".to_string(),
        base_cursor: None,
        mutations: vec![m_b],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_b_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_b).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json_b: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json_b["commit_sequence"], 2);

    // Fetch change feed: both mutations converge in monotonic sequence order!
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/changes?since=0"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let feed: Value = serde_json::from_slice(&body).unwrap();
    let records = feed["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["sequence"], 1);
    assert_eq!(records[0]["object_id"], "host-1");
    assert_eq!(records[1]["sequence"], 2);
    assert_eq!(records[1]["object_id"], "host-2");
}

#[tokio::test]
async fn test_concurrent_same_object_cas_409_conflict() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;

    let (dev_a_id, dev_a_key, _) = register_test_device(&app, &token, "Device A").await;
    let (dev_b_id, dev_b_key, _) = register_test_device(&app, &token, "Device B").await;

    // Create vault
    let create_req = CreateVaultRequest {
        name: Some("Conflict Vault".to_string()),
        encrypted_name: None,
        vault_type: "personal".to_string(),
        record_format: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = Uuid::parse_str(json["vault_id"].as_str().unwrap()).unwrap();

    let env = sample_envelope();

    // Device A and Device B both start with expected_revision = 0 for "host-target"
    let m_a = create_signed_mutation(
        vault_id,
        "host-target",
        "host",
        0,
        false,
        1,
        1,
        Some(&env),
        &dev_a_key,
    );
    let m_b = create_signed_mutation(
        vault_id,
        "host-target",
        "host",
        0,
        false,
        1,
        1,
        Some(&env),
        &dev_b_key,
    );

    // Device A commits first -> Succeeds (revision 1 assigned)
    let commit_a = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "cas-a".to_string(),
        base_cursor: None,
        mutations: vec![m_a],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_a_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_a).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Device B attempts to commit concurrently with expected_revision = 0 -> Fails with HTTP 409 Conflict!
    let commit_b = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "cas-b".to_string(),
        base_cursor: None,
        mutations: vec![m_b],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_b_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_b).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["error_code"], "REVISION_CONFLICT");

    // Device B resolves conflict by committing with expected_revision = 1 -> Succeeds (revision 2 assigned)
    let m_b_resolved = create_signed_mutation(
        vault_id,
        "host-target",
        "host",
        1,
        false,
        1,
        2,
        Some(&env),
        &dev_b_key,
    );
    let commit_b_res = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "cas-b-resolved".to_string(),
        base_cursor: None,
        mutations: vec![m_b_resolved],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_b_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_b_res).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let ack_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ack_json["applied"][0]["assigned_revision"], 2);
}

#[tokio::test]
async fn test_idempotent_retries_and_payload_tamper_rejection() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;
    let (dev_id, dev_key, _) = register_test_device(&app, &token, "MacBook").await;

    // Create vault
    let create_req = CreateVaultRequest {
        name: Some("Idempotency Vault".to_string()),
        encrypted_name: None,
        vault_type: "personal".to_string(),
        record_format: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = Uuid::parse_str(json["vault_id"].as_str().unwrap()).unwrap();

    let env = sample_envelope();
    let m = create_signed_mutation(
        vault_id,
        "host-idem",
        "host",
        0,
        false,
        1,
        1,
        Some(&env),
        &dev_key,
    );

    let commit_req = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "idem-key-stable".to_string(),
        base_cursor: None,
        mutations: vec![m.clone()],
    };

    // First attempt -> Succeeds
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let first_body: Value = serde_json::from_slice(&body).unwrap();

    // Exact retry with identical key and payload -> Returns cached response with 200 OK
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let retry_body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(first_body, retry_body);

    // Another active device must not replay a response signed by the first device.
    let (other_device, _, _) = register_test_device(&app, &token, "Other Device").await;
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", other_device.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let error: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(error["error_code"], "IDEMPOTENCY_CONFLICT");

    // Reusing same idempotency key with modified payload -> Returns HTTP 409 Conflict (IDEMPOTENCY_CONFLICT)
    let m_diff = create_signed_mutation(
        vault_id,
        "host-tampered",
        "host",
        0,
        false,
        1,
        2,
        Some(&env),
        &dev_key,
    );
    let commit_diff = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "idem-key-stable".to_string(),
        base_cursor: None,
        mutations: vec![m_diff],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_diff).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["error_code"], "IDEMPOTENCY_CONFLICT");
}

#[tokio::test]
async fn test_tombstone_propagation_and_tampered_signature() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;
    let (dev_id, dev_key, _) = register_test_device(&app, &token, "MacBook").await;

    // Create vault
    let create_req = CreateVaultRequest {
        name: Some("Tombstone Vault".to_string()),
        encrypted_name: None,
        vault_type: "personal".to_string(),
        record_format: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&create_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = Uuid::parse_str(json["vault_id"].as_str().unwrap()).unwrap();

    let env = sample_envelope();

    // Create object
    let m = create_signed_mutation(
        vault_id,
        "snippet-to-delete",
        "snippet",
        0,
        false,
        1,
        1,
        Some(&env),
        &dev_key,
    );
    let commit = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "create-snip".to_string(),
        base_cursor: None,
        mutations: vec![m],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Tampered signature is rejected with HTTP 403 Forbidden (INVALID_SIGNATURE)
    let mut m_tampered = create_signed_mutation(
        vault_id,
        "snippet-to-delete",
        "snippet",
        1,
        true,
        1,
        2,
        None,
        &dev_key,
    );
    m_tampered.device_signature = BASE64_STANDARD.encode([42u8; 64]);
    let commit_tampered = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "tampered-sig".to_string(),
        base_cursor: None,
        mutations: vec![m_tampered],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_tampered).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["error_code"], "INVALID_SIGNATURE");

    // Valid deletion tombstone
    let m_del = create_signed_mutation(
        vault_id,
        "snippet-to-delete",
        "snippet",
        1,
        true,
        1,
        3,
        None,
        &dev_key,
    );
    let commit_del = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "valid-tombstone".to_string(),
        base_cursor: None,
        mutations: vec![m_del],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("X-Device-Id", dev_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit_del).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Snapshot query has 0 active records
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/snapshots/latest"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let snap: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snap["records"].as_array().unwrap().len(), 0);

    // Change feed has 2 entries (create + tombstone)
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/changes?since=0"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let feed: Value = serde_json::from_slice(&body).unwrap();
    let records = feed["records"].as_array().unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["deleted"], false);
    assert_eq!(records[1]["deleted"], true);
}

#[tokio::test]
async fn test_get_changes_rejects_malformed_cursors_with_400_invalid_cursor() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;

    // Create personal vault
    let vault_req = CreateVaultRequest {
        name: Some("Personal Cursors".to_string()),
        vault_type: "personal".to_string(),
        record_format: None,
        encrypted_name: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&vault_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let val: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = val["vault_id"].as_str().unwrap();

    // 1. Non-seq cursor prefix -> 400 INVALID_CURSOR
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/api/v1/vaults/{vault_id}/changes?cursor=invalid_prefix_123"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let err: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err["error_code"], "INVALID_CURSOR");

    // 2. Non-numeric seq suffix -> 400 INVALID_CURSOR
    let req = Request::builder()
        .method("GET")
        .uri(format!(
            "/api/v1/vaults/{vault_id}/changes?cursor=seq:not_a_number"
        ))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let err: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err["error_code"], "INVALID_CURSOR");

    // 3. Valid cursor seq:0 -> 200 OK
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/changes?cursor=seq:0"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_snapshot_bounded_revision_and_watermark() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;
    let (device_id, keypair, _pk) = register_test_device(&app, &token, "Snap Device").await;

    // Create vault
    let vault_req = CreateVaultRequest {
        name: Some("Snapshots Vault".to_string()),
        vault_type: "personal".to_string(),
        record_format: None,
        encrypted_name: None,
    };
    let req = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&vault_req).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let val: Value = serde_json::from_slice(&body).unwrap();
    let vault_id = Uuid::parse_str(val["vault_id"].as_str().unwrap()).unwrap();

    let env = sample_envelope();
    let m = create_signed_mutation(
        vault_id,
        "entry-1",
        "snippet",
        0,
        false,
        1,
        1,
        Some(&env),
        &keypair,
    );
    let commit = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "idem-snap-1".to_string(),
        base_cursor: None,
        mutations: vec![m],
    };
    let req = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-device-id", device_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&commit).unwrap()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 1. Snapshot at current watermark (sequence 1) -> 200 OK
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/snapshots"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let snap: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(snap["server_sequence"], 1);
    assert_eq!(snap["records"].as_array().unwrap().len(), 1);

    // 2. Snapshot with explicit bounded revision 1 -> 200 OK
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/snapshots/1"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // A historical revision must not return current or fabricated record state.
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/snapshots/0"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

    // 3. Snapshot with requested revision > watermark (e.g. 99) -> 422 Unprocessable Entity
    let req = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/vaults/{vault_id}/snapshots/99"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn test_repeated_object_batch_uses_sequential_cas() {
    let (app, token, _user_id) = setup_app_and_bootstrap().await;
    let (device_id, keypair, _) = register_test_device(&app, &token, "Batch Device").await;
    let create = CreateVaultRequest {
        name: Some("Batch vault".into()),
        vault_type: "personal".into(),
        record_format: None,
        encrypted_name: None,
    };
    let request = Request::builder()
        .method("POST")
        .uri("/api/v1/vaults")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&create).unwrap()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let value: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    let vault_id = Uuid::parse_str(value["vault_id"].as_str().unwrap()).unwrap();
    let env = sample_envelope();
    let batch = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "sequential-batch".into(),
        base_cursor: None,
        mutations: vec![
            create_signed_mutation(
                vault_id,
                "same",
                "snippet",
                0,
                false,
                1,
                1,
                Some(&env),
                &keypair,
            ),
            create_signed_mutation(
                vault_id,
                "same",
                "snippet",
                1,
                false,
                1,
                2,
                Some(&env),
                &keypair,
            ),
        ],
    };
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-device-id", device_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&batch).unwrap()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(value["commit_sequence"], 2);
    assert_eq!(value["applied"][0]["assigned_revision"], 1);
    assert_eq!(value["applied"][1]["assigned_revision"], 2);
    let failed = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "rollback-batch".into(),
        base_cursor: None,
        mutations: vec![
            create_signed_mutation(
                vault_id,
                "new",
                "snippet",
                0,
                false,
                1,
                3,
                Some(&env),
                &keypair,
            ),
            create_signed_mutation(
                vault_id,
                "same",
                "snippet",
                1,
                false,
                1,
                4,
                Some(&env),
                &keypair,
            ),
        ],
    };
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-device-id", device_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&failed).unwrap()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::CONFLICT
    );
    let retry = CommitBatchRequest {
        protocol_version: CURRENT_PROTOCOL_VERSION,
        vault_id,
        idempotency_key: "rollback-retry".into(),
        base_cursor: None,
        mutations: vec![create_signed_mutation(
            vault_id,
            "new",
            "snippet",
            0,
            false,
            1,
            3,
            Some(&env),
            &keypair,
        )],
    };
    let request = Request::builder()
        .method("POST")
        .uri(format!("/api/v1/vaults/{vault_id}/commits"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header("x-device-id", device_id.to_string())
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(&retry).unwrap()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let value: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(value["commit_sequence"], 3);
}

#[tokio::test]
async fn stable_group_records_require_explicit_format_on_every_data_route() {
    use shellumi_server_protocol::{
        VaultRecordFormat, GROUP_GRAPH_ENTITY_V1, RECORD_FORMAT_HEADER,
    };
    let (app, token, _) = setup_app_and_bootstrap().await;
    let (device, keys, _) = register_test_device(&app, &token, "group-fixture").await;
    let (second_device, second_keys, _) =
        register_test_device(&app, &token, "second-fixture").await;
    let format = VaultRecordFormat::StableGroupGraphV1.as_str();

    let send = |method: &str,
                uri: &str,
                capability: Option<&str>,
                device: Option<Uuid>,
                body: Option<Value>| {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(capability) = capability {
            req = req.header(RECORD_FORMAT_HEADER, capability);
        }
        if let Some(device) = device {
            req = req.header("x-device-id", device.to_string());
        }
        app.clone().oneshot(
            req.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
                .unwrap(),
        )
    };
    async fn body(response: axum::response::Response) -> Value {
        serde_json::from_slice(
            &axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap()
    }
    let caps = body(
        send("GET", "/api/v1/capabilities", None, None, None)
            .await
            .unwrap(),
    )
    .await;
    assert!(caps["supported_features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|feature| { feature == shellumi_server_protocol::VAULT_RECORD_FORMAT_FENCE_V1 }));
    assert!(caps["supported_features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|feature| { feature == shellumi_server_protocol::VAULT_HEAD_CAS_V1 }));
    assert!(caps["supported_features"]
        .as_array()
        .unwrap()
        .iter()
        .any(|feature| { feature == shellumi_server_protocol::STABLE_TEAM_KEY_BOOTSTRAP_V1 }));
    let new = send(
        "POST",
        "/api/v1/vaults",
        None,
        Some(device),
        Some(serde_json::json!({"vault_type":"team","record_format":format})),
    )
    .await
    .unwrap();
    assert_eq!(new.status(), StatusCode::CREATED);
    let created = body(new).await;
    assert_eq!(created["record_format"], format);
    let vault = created["vault_id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let base = format!("/api/v1/vaults/{vault}");
    let details = send("GET", &base, None, None, None).await.unwrap();
    assert_eq!(body(details).await["record_format"], format);

    let legacy = send(
        "POST",
        "/api/v1/vaults",
        None,
        None,
        Some(serde_json::json!({"name":"Legacy"})),
    )
    .await
    .unwrap();
    assert_eq!(legacy.status(), StatusCode::CREATED);
    let legacy = body(legacy).await;
    assert!(legacy.get("record_format").is_none());
    let legacy_vault = legacy["vault_id"]
        .as_str()
        .unwrap()
        .parse::<Uuid>()
        .unwrap();
    let legacy_commits = format!("/api/v1/vaults/{legacy_vault}/commits");
    let list = body(
        send("GET", "/api/v1/vaults", None, None, None)
            .await
            .unwrap(),
    )
    .await;
    assert!(list["vaults"].as_array().unwrap().iter().any(|entry| {
        entry["vault_id"] == created["vault_id"] && entry["record_format"] == format
    }));

    let id = Uuid::new_v4().to_string();
    let ciphertext = sample_envelope();
    let batch = |vault, kind, id, revision, deleted, counter, key, env| {
        serde_json::to_value(CommitBatchRequest {
            protocol_version: CURRENT_PROTOCOL_VERSION,
            vault_id: vault,
            idempotency_key: key,
            base_cursor: (vault != legacy_vault).then(|| format!("seq:{revision}")),
            mutations: vec![create_signed_mutation(
                vault, id, kind, revision, deleted, 1, counter, env, &keys,
            )],
        })
        .unwrap()
    };
    let commits = format!("{base}/commits");
    let insert = batch(
        vault,
        GROUP_GRAPH_ENTITY_V1,
        &id,
        0,
        false,
        1,
        "first".into(),
        Some(&ciphertext),
    );
    let invalid = [
        (None, insert.clone(), StatusCode::CONFLICT),
        (Some("other"), insert.clone(), StatusCode::CONFLICT),
        (
            Some(format),
            batch(
                vault,
                "group",
                &id,
                0,
                false,
                1,
                "old-group".into(),
                Some(&ciphertext),
            ),
            StatusCode::CONFLICT,
        ),
        (
            Some(format),
            batch(
                vault,
                GROUP_GRAPH_ENTITY_V1,
                "name-not-id",
                0,
                false,
                1,
                "bad-id".into(),
                Some(&ciphertext),
            ),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ];
    for (header, body, expected) in invalid {
        let denial = send("POST", &commits, header, Some(device), Some(body))
            .await
            .unwrap();
        assert_eq!(denial.status(), expected);
    }
    let denial = send(
        "POST",
        &legacy_commits,
        None,
        Some(device),
        Some(batch(
            legacy_vault,
            GROUP_GRAPH_ENTITY_V1,
            &id,
            0,
            false,
            1,
            "legacy-deny".into(),
            Some(&ciphertext),
        )),
    )
    .await
    .unwrap();
    assert_eq!(denial.status(), StatusCode::CONFLICT);

    let mut bad_envelope = ciphertext.clone();
    bad_envelope.key_epoch = 2;
    let denial = send(
        "POST",
        &commits,
        Some(format),
        Some(device),
        Some(batch(
            vault,
            GROUP_GRAPH_ENTITY_V1,
            &id,
            0,
            false,
            1,
            "wrong-epoch".into(),
            Some(&bad_envelope),
        )),
    )
    .await
    .unwrap();
    assert_eq!(denial.status(), StatusCode::UNPROCESSABLE_ENTITY);

    for cursor in [Value::Null, Value::from("seq:00"), Value::from("seq:+0")] {
        let mut malformed = insert.clone();
        malformed["base_cursor"] = cursor;
        let denied = send(
            "POST",
            &commits,
            Some(format),
            Some(device),
            Some(malformed),
        )
        .await
        .unwrap();
        assert_eq!(denied.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body(denied).await["error_code"], "INVALID_CURSOR");
    }

    let missing_key = send(
        "POST",
        &commits,
        Some(format),
        Some(device),
        Some(insert.clone()),
    )
    .await
    .unwrap();
    assert_eq!(missing_key.status(), StatusCode::CONFLICT);
    assert_eq!(
        body(missing_key).await["error_code"],
        "INITIAL_VAULT_KEY_REQUIRED"
    );
    let initialize = format!("{base}/keys/initialize");
    let envelopes = format!("{base}/keys/envelopes");
    let wrap = |vault, device, keys: &Ed25519KeyPair, fill| {
        let wrapped = BASE64_STANDARD.encode([fill; 60]);
        let ephemeral = BASE64_STANDARD.encode([5u8; 32]);
        let proof = shellumi_server_crypto::initial_team_vault_key_preimage(
            vault, device, &wrapped, &ephemeral,
        )
        .unwrap();
        serde_json::json!({
            "wrapped_dek": wrapped, "ephemeral_public_key": ephemeral,
            "device_signature": sign_message(keys, &proof),
        })
    };
    let first_wrap = wrap(vault, device, &keys, 1);
    let wrong_vault = wrap(legacy_vault, device, &keys, 1);
    let rejected = send(
        "POST",
        &initialize,
        Some(format),
        Some(device),
        Some(wrong_vault),
    )
    .await
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    assert_eq!(body(rejected).await["error_code"], "INVALID_SIGNATURE");
    let rejected = send(
        "POST",
        &initialize,
        Some(format),
        Some(second_device),
        Some(first_wrap.clone()),
    )
    .await
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
    let rejected = send(
        "POST",
        &initialize,
        None,
        Some(device),
        Some(first_wrap.clone()),
    )
    .await
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    for (route, json) in [
        (
            envelopes.clone(),
            serde_json::json!({"epoch":1,"envelopes":[]}),
        ),
        (
            format!("{base}/keys/epochs"),
            serde_json::json!({"new_epoch":2,"envelopes":[]}),
        ),
    ] {
        let rejected = send("POST", &route, Some(format), Some(device), Some(json))
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::CONFLICT);
        assert_eq!(
            body(rejected).await["error_code"],
            "STABLE_TEAM_KEY_WORKFLOW_REQUIRED"
        );
    }
    let done = send(
        "POST",
        &initialize,
        Some(format),
        Some(device),
        Some(first_wrap.clone()),
    )
    .await
    .unwrap();
    assert_eq!(done.status(), StatusCode::CREATED);
    assert_eq!(body(done).await["epoch"], 1);
    let second = wrap(vault, second_device, &second_keys, 2);
    let rejected = send(
        "POST",
        &initialize,
        Some(format),
        Some(second_device),
        Some(second),
    )
    .await
    .unwrap();
    assert_eq!(rejected.status(), StatusCode::CONFLICT);
    assert_eq!(
        body(rejected).await["error_code"],
        "INITIAL_VAULT_KEY_UNAVAILABLE"
    );
    let second_read = send("GET", &envelopes, Some(format), Some(second_device), None)
        .await
        .unwrap();
    assert_eq!(body(second_read).await["envelopes"], serde_json::json!([]));
    let read = send("GET", &envelopes, Some(format), Some(device), None)
        .await
        .unwrap();
    assert_eq!(
        body(read).await["envelopes"][0]["wrapped_dek"],
        first_wrap["wrapped_dek"]
    );

    let inserted = send(
        "POST",
        &commits,
        Some(format),
        Some(device),
        Some(insert.clone()),
    )
    .await
    .unwrap();
    assert_eq!(inserted.status(), StatusCode::OK);
    let unrelated_id = Uuid::new_v4().to_string();
    let retry = send(
        "POST",
        &initialize,
        Some(format),
        Some(device),
        Some(first_wrap),
    )
    .await
    .unwrap();
    assert_eq!(
        retry.status(),
        StatusCode::OK,
        "an exact authorized retry after writes is safe"
    );
    let stale_edit = batch(
        vault,
        GROUP_GRAPH_ENTITY_V1,
        &unrelated_id,
        0,
        false,
        2,
        "different-group".into(),
        Some(&ciphertext),
    );
    let stale = send(
        "POST",
        &commits,
        Some(format),
        Some(device),
        Some(stale_edit),
    )
    .await
    .unwrap();
    assert_eq!(stale.status(), StatusCode::CONFLICT);
    assert_eq!(body(stale).await["error_code"], "STALE_VAULT_HEAD");

    let same = send(
        "POST",
        &commits,
        Some(format),
        Some(device),
        Some(insert.clone()),
    )
    .await
    .unwrap();
    assert_eq!(same.status(), StatusCode::OK);
    assert_eq!(body(same).await["commit_sequence"], 1);

    let mut changed = insert.clone();
    changed["base_cursor"] = Value::from("seq:1");
    let changed = send("POST", &commits, Some(format), Some(device), Some(changed))
        .await
        .unwrap();
    assert_eq!(changed.status(), StatusCode::CONFLICT);
    assert_eq!(body(changed).await["error_code"], "IDEMPOTENCY_CONFLICT");

    let replay = send("POST", &commits, None, Some(device), Some(insert))
        .await
        .unwrap();
    assert_eq!(
        replay.status(),
        StatusCode::CONFLICT,
        "old idempotent retries also fail closed"
    );

    for route in ["changes", "snapshots", "snapshots/latest", "snapshots/1"] {
        let url = format!("{base}/{route}");
        let denial = send("GET", &url, None, Some(device), None).await.unwrap();
        assert_eq!(denial.status(), StatusCode::CONFLICT);
        assert_eq!(
            body(denial).await["error_code"],
            "VAULT_RECORD_FORMAT_MISMATCH"
        );
        let no_device = send("GET", &url, Some(format), None, None).await.unwrap();
        assert_eq!(no_device.status(), StatusCode::UNAUTHORIZED);
        let accepted = send("GET", &url, Some(format), Some(device), None)
            .await
            .unwrap();
        assert_eq!(accepted.status(), StatusCode::OK);
        let data = body(accepted).await;
        assert_eq!(data["records"][0]["object_id"], id);
        assert_eq!(
            data["records"][0]["encrypted_envelope"]["ciphertext"],
            ciphertext.ciphertext
        );
    }

    let deletion = batch(
        vault,
        GROUP_GRAPH_ENTITY_V1,
        &id,
        1,
        true,
        2,
        "delete".into(),
        None,
    );
    let deleted = send("POST", &commits, Some(format), Some(device), Some(deletion))
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::OK);
    let delta = body(
        send(
            "GET",
            &format!("{base}/changes?since=1"),
            Some(format),
            Some(device),
            None,
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(delta["records"][0]["deleted"], true);
    assert!(delta["records"][0].get("encrypted_envelope").is_none());
    let revoked = send(
        "DELETE",
        &format!("/api/v1/devices/{device}"),
        None,
        None,
        None,
    )
    .await
    .unwrap();
    assert_eq!(revoked.status(), StatusCode::NO_CONTENT);
    let denied = send(
        "GET",
        &format!("{base}/changes"),
        Some(format),
        Some(device),
        None,
    )
    .await
    .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(body(denied).await["error_code"], "DEVICE_REVOKED");
}
