//! Storage interfaces, traits, and implementations for Shellumi Server.

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use shellumi_server_domain::{
    AuditEvent, ChangeLogEntry, CollabParticipant, CollabSession, Device, DomainError,
    MutationIdempotency, OrgMembership, OrgRole, Organization, Record, ServerSettings, Session,
    User, Vault, VaultInvite, VaultKeyEnvelope, VaultMember, VaultRole, VaultType,
};
use shellumi_server_protocol::{CollabFrame, CommitBatchRequest, CommitBatchResponse, MutationAck};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use uuid::Uuid;

// Check inside the same lock or transaction used to append changes, after exact retry lookup.
fn verify_fenced_base_cursor(
    fenced: bool,
    cursor: Option<&str>,
    actual: u64,
) -> Result<(), DomainError> {
    if !fenced {
        return Ok(());
    }
    let expected = cursor
        .and_then(|value| value.strip_prefix("seq:"))
        .filter(|number| {
            !number.is_empty()
                && number.bytes().all(|b| b.is_ascii_digit())
                && (number.len() == 1 || !number.starts_with('0'))
        })
        .and_then(|number| number.parse::<u64>().ok())
        .filter(|sequence| *sequence <= i64::MAX as u64)
        .ok_or_else(|| {
            DomainError::InvalidCursor(
                "Fenced writes require a canonical seq:<number> base_cursor".into(),
            )
        })?;
    if expected != actual {
        return Err(DomainError::StaleVaultHead { expected, actual });
    }
    Ok(())
}

fn verify_initial_team_key(envelope: &VaultKeyEnvelope) -> Result<(), DomainError> {
    if envelope.vault_id.is_nil()
        || envelope.sender_device_id.is_nil()
        || envelope.sender_device_id != envelope.recipient_device_id
        || envelope.epoch != 1
    {
        return Err(DomainError::InvalidInput(
            "Initial wrap must target the calling device at epoch one".into(),
        ));
    }
    Ok(())
}

fn verify_member_key_scope(envelope: &VaultKeyEnvelope) -> Result<(), DomainError> {
    if envelope.vault_id.is_nil()
        || envelope.sender_device_id.is_nil()
        || envelope.recipient_device_id.is_nil()
        || envelope.sender_device_id == envelope.recipient_device_id
        || envelope.epoch == 0
    {
        return Err(DomainError::InvalidInput(
            "Member key grant needs a distinct recipient and current epoch".into(),
        ));
    }
    Ok(())
}

fn verify_member_key_epoch(provided: u32, current: u32) -> Result<(), DomainError> {
    match provided.cmp(&current) {
        std::cmp::Ordering::Less => Err(DomainError::StaleKeyEpoch { current, provided }),
        std::cmp::Ordering::Greater => Err(DomainError::FutureKeyEpoch { current, provided }),
        std::cmp::Ordering::Equal => Ok(()),
    }
}

fn member_key_audit(tenant_id: Uuid, caller: Uuid, envelope: &VaultKeyEnvelope) -> AuditEvent {
    AuditEvent {
        id: 0,
        vault_id: envelope.vault_id,
        tenant_id,
        actor_user_id: caller,
        actor_device_id: Some(envelope.sender_device_id),
        action: "keys.grant_member_device".into(),
        target_type: "device".into(),
        target_id: envelope.recipient_device_id.to_string(),
        details: None,
        predecessor_hash: String::new(),
        event_hash: String::new(),
        created_at: envelope.created_at,
    }
}

pub mod pg;
pub use pg::{run_migrations, AnyStore, PgStore, MIGRATOR};

pub const SERVER_SETTINGS_SINGLETON_ID: Uuid = Uuid::from_bytes([
    0x73, 0x68, 0x65, 0x6c, 0x6c, 0x75, 0x6d, 0x69, 0x5f, 0x73, 0x65, 0x74, 0x74, 0x69, 0x6e, 0x67,
]);

#[async_trait]
pub trait SettingsRepository: Send + Sync {
    async fn get_settings(&self) -> Result<ServerSettings, DomainError>;
    async fn update_settings(&self, settings: &ServerSettings) -> Result<(), DomainError>;
    async fn mark_bootstrap_consumed(
        &self,
        expected_token_hash: Option<&str>,
    ) -> Result<(), DomainError>;
    async fn complete_bootstrap(
        &self,
        expected_token_hash: Option<&str>,
        user: &User,
        org: &Organization,
        session: &Session,
    ) -> Result<(), DomainError>;
    async fn get_or_init_server_keys(&self) -> Result<(Uuid, Vec<u8>), DomainError>;
}

#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn create_user(&self, user: &User) -> Result<(), DomainError>;
    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError>;
    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<User>, DomainError>;
    async fn list_users(&self) -> Result<Vec<User>, DomainError>;
    async fn update_user(&self, user: &User) -> Result<(), DomainError>;
    async fn list_orgs_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Organization, OrgRole)>, DomainError>;
}

#[async_trait]
pub trait OrgRepository: Send + Sync {
    async fn create_org(&self, org: &Organization, owner_id: Uuid) -> Result<(), DomainError>;
    async fn find_org_by_id(&self, id: Uuid) -> Result<Option<Organization>, DomainError>;
    async fn add_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: OrgRole,
    ) -> Result<(), DomainError>;
    async fn get_member_role(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<OrgRole>, DomainError>;
}

#[async_trait]
pub trait DeviceRepository: Send + Sync {
    async fn create_device(&self, device: &Device) -> Result<(), DomainError>;
    async fn find_device_by_id(&self, id: Uuid) -> Result<Option<Device>, DomainError>;
    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<Device>, DomainError>;
    async fn revoke_device(&self, device_id: Uuid, user_id: Uuid) -> Result<(), DomainError>;
    async fn update_last_seen(&self, device_id: Uuid, timestamp: i64) -> Result<(), DomainError>;
}

#[async_trait]
pub trait SessionRepository: Send + Sync {
    async fn create_session(&self, session: &Session) -> Result<(), DomainError>;
    async fn find_session_by_id(&self, session_id: Uuid) -> Result<Option<Session>, DomainError>;
    async fn find_active_by_token_hash(&self, hash: &str) -> Result<Option<Session>, DomainError>;
    async fn rotate_refresh_token(
        &self,
        old_hash: &str,
        new_session: &mut Session,
    ) -> Result<Uuid, DomainError>;
    async fn list_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, DomainError>;
    async fn revoke_session(&self, session_id: Uuid) -> Result<(), DomainError>;
    async fn revoke_all_for_device(&self, device_id: Uuid) -> Result<(), DomainError>;
    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<(), DomainError>;
}

#[async_trait]
pub trait VaultRepository: Send + Sync {
    async fn create_vault(
        &self,
        vault: &Vault,
        initial_member: &VaultMember,
    ) -> Result<(), DomainError>;
    async fn find_vault_by_id(&self, vault_id: Uuid) -> Result<Option<Vault>, DomainError>;
    async fn list_vaults_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Vault, VaultRole)>, DomainError>;
    async fn update_vault_metadata(
        &self,
        vault_id: Uuid,
        encrypted_name: Option<String>,
    ) -> Result<(), DomainError>;
    async fn delete_vault(&self, vault_id: Uuid) -> Result<(), DomainError>;
    async fn get_vault_member_role(
        &self,
        vault_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<VaultRole>, DomainError>;
    async fn add_vault_member(&self, member: &VaultMember) -> Result<(), DomainError>;
    async fn list_vault_members(&self, vault_id: Uuid) -> Result<Vec<VaultMember>, DomainError>;
    async fn remove_vault_member(&self, vault_id: Uuid, user_id: Uuid) -> Result<(), DomainError>;
    async fn count_vault_owners(&self, vault_id: Uuid) -> Result<usize, DomainError>;
    async fn update_vault_key_epoch(
        &self,
        vault_id: Uuid,
        new_epoch: u32,
    ) -> Result<(), DomainError>;
}

#[async_trait]
pub trait InviteRepository: Send + Sync {
    async fn create_invite(&self, invite: &VaultInvite) -> Result<(), DomainError>;
    async fn find_invite_by_id(&self, invite_id: Uuid) -> Result<Option<VaultInvite>, DomainError>;
    async fn find_invite_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<VaultInvite>, DomainError>;
    async fn list_active_invites(&self, vault_id: Uuid) -> Result<Vec<VaultInvite>, DomainError>;
    async fn revoke_invite(&self, invite_id: Uuid, revoked_at: i64) -> Result<(), DomainError>;
    async fn accept_invite(
        &self,
        invite_id: Uuid,
        accepted_by_user_id: Uuid,
        accepted_at: i64,
    ) -> Result<(), DomainError>;
}

#[async_trait]
pub trait KeyEnvelopeRepository: Send + Sync {
    /// Insert the first wrap after serialized ownership/emptiness checks.
    /// Returns false for an authorized byte-identical retry.
    async fn initialize_team_key(
        &self,
        owner: Uuid,
        envelope: &VaultKeyEnvelope,
    ) -> Result<bool, DomainError>;
    /// Atomically authorize and append one member-device wrap, returning false on exact retry.
    async fn grant_member_device_key(
        &self,
        caller: Uuid,
        envelope: &VaultKeyEnvelope,
    ) -> Result<bool, DomainError>;
    async fn save_envelopes(&self, envelopes: &[VaultKeyEnvelope]) -> Result<(), DomainError>;
    async fn get_envelopes_for_device(
        &self,
        vault_id: Uuid,
        recipient_device_id: Uuid,
        epoch: Option<u32>,
    ) -> Result<Vec<VaultKeyEnvelope>, DomainError>;
    async fn list_all_envelopes_for_vault(
        &self,
        vault_id: Uuid,
        epoch: Option<u32>,
    ) -> Result<Vec<VaultKeyEnvelope>, DomainError>;
}

pub const GENESIS_AUDIT_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Computes the cryptographic hash of an audit event linked to its predecessor.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_hash(
    id: i64,
    vault_id: Uuid,
    actor_user_id: Uuid,
    action: &str,
    target_type: &str,
    target_id: &str,
    predecessor_hash: &str,
    created_at: i64,
) -> String {
    let mut hasher = Sha256::new();
    let preimage = format!(
        "{id}:{vault_id}:{actor_user_id}:{action}:{target_type}:{target_id}:{predecessor_hash}:{created_at}"
    );
    hasher.update(preimage.as_bytes());
    hex::encode(hasher.finalize())
}

#[async_trait]
pub trait AuditRepository: Send + Sync {
    async fn append_audit_event(&self, event: &mut AuditEvent) -> Result<(), DomainError>;
    async fn list_audit_events(
        &self,
        vault_id: Uuid,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditEvent>, DomainError>;
    async fn get_latest_audit_hash(&self, vault_id: Uuid) -> Result<String, DomainError>;
}

#[async_trait]
pub trait SyncRepository: Send + Sync {
    async fn find_record(
        &self,
        vault_id: Uuid,
        object_id: &str,
    ) -> Result<Option<Record>, DomainError>;
    async fn find_idempotency(
        &self,
        vault_id: Uuid,
        idempotency_key: &str,
    ) -> Result<Option<MutationIdempotency>, DomainError>;
    async fn apply_commit_batch(
        &self,
        vault_id: Uuid,
        device_id: Uuid,
        req: &CommitBatchRequest,
        request_hash: &str,
    ) -> Result<CommitBatchResponse, DomainError>;
    async fn get_changes(
        &self,
        vault_id: Uuid,
        since_sequence: u64,
        limit: usize,
    ) -> Result<Vec<ChangeLogEntry>, DomainError>;
    async fn get_snapshot_records(&self, vault_id: Uuid) -> Result<Vec<Record>, DomainError>;
    async fn get_snapshot_consistent(
        &self,
        vault_id: Uuid,
        requested_revision: Option<u64>,
    ) -> Result<(u64, Vec<Record>), DomainError>;
}

#[async_trait]
pub trait CollabRepository: Send + Sync {
    async fn create_collab_session(
        &self,
        session: &CollabSession,
        host_participant: &CollabParticipant,
    ) -> Result<(), DomainError>;
    async fn find_collab_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<CollabSession>, DomainError>;
    async fn list_active_collab_sessions_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<CollabSession>, DomainError>;
    async fn add_collab_participant(
        &self,
        participant: &CollabParticipant,
    ) -> Result<(), DomainError>;
    async fn find_collab_participant(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<Option<CollabParticipant>, DomainError>;
    async fn list_collab_participants(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<CollabParticipant>, DomainError>;
    async fn revoke_collab_participant(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
        revoked_at: i64,
    ) -> Result<(), DomainError>;
    async fn grant_collab_writer_lease(
        &self,
        session_id: Uuid,
        writer_user_id: Uuid,
        writer_device_id: Uuid,
        lease_expires_at: Option<i64>,
    ) -> Result<u64, DomainError>;
    async fn revoke_collab_writer_lease(&self, session_id: Uuid) -> Result<u64, DomainError>;
    async fn terminate_collab_session(&self, session_id: Uuid, now: i64)
        -> Result<(), DomainError>;
    async fn append_collab_frame(&self, frame: &CollabFrame) -> Result<(), DomainError>;
    async fn get_collab_frames(
        &self,
        session_id: Uuid,
        since_sequence: u64,
        limit: usize,
    ) -> Result<Vec<CollabFrame>, DomainError>;
}

pub trait Store:
    SettingsRepository
    + UserRepository
    + OrgRepository
    + DeviceRepository
    + SessionRepository
    + VaultRepository
    + SyncRepository
    + InviteRepository
    + KeyEnvelopeRepository
    + AuditRepository
    + CollabRepository
{
}

// ---------------------------------------------------------------------------
// Thread-safe In-Memory Store for Testing and Isolation
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MemoryState {
    settings: Option<ServerSettings>,
    users: HashMap<Uuid, User>,
    users_by_username: HashMap<String, Uuid>,
    users_by_email: HashMap<String, Uuid>,
    organizations: HashMap<Uuid, Organization>,
    memberships: Vec<OrgMembership>,
    devices: HashMap<Uuid, Device>,
    sessions: HashMap<Uuid, Session>,
    sessions_by_hash: HashMap<String, Uuid>,
    vaults: HashMap<Uuid, Vault>,
    vault_members: Vec<VaultMember>,
    records: HashMap<(Uuid, String), Record>,
    change_log: Vec<ChangeLogEntry>,
    idempotency: HashMap<(Uuid, String), MutationIdempotency>,
    device_counters: HashMap<(Uuid, Uuid), u64>,
    invites: HashMap<Uuid, VaultInvite>,
    invites_by_hash: HashMap<String, Uuid>,
    key_envelopes: Vec<VaultKeyEnvelope>,
    audit_events: Vec<AuditEvent>,
    next_audit_id: i64,
    collab_sessions: HashMap<Uuid, CollabSession>,
    collab_participants: Vec<CollabParticipant>,
    collab_frames: HashMap<Uuid, Vec<CollabFrame>>,
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryStore {
    state: Arc<RwLock<MemoryState>>,
}

impl InMemoryStore {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(MemoryState::default())),
        }
    }

    pub fn with_settings(settings: ServerSettings) -> Self {
        let memory = MemoryState {
            settings: Some(settings),
            ..Default::default()
        };
        Self {
            state: Arc::new(RwLock::new(memory)),
        }
    }
}

impl Store for InMemoryStore {}

#[async_trait]
impl SettingsRepository for InMemoryStore {
    async fn get_settings(&self) -> Result<ServerSettings, DomainError> {
        let lock = self.state.read().await;
        if let Some(s) = &lock.settings {
            Ok(s.clone())
        } else {
            // Default initial settings if not explicitly seeded
            let now = chrono::Utc::now().timestamp();
            Ok(ServerSettings {
                id: SERVER_SETTINGS_SINGLETON_ID,
                install_id: Uuid::new_v4(),
                schema_version: 1,
                bootstrap_consumed: false,
                bootstrap_token_hash: None,
                token_signing_key: None,
                created_at: now,
                updated_at: now,
            })
        }
    }

    async fn update_settings(&self, settings: &ServerSettings) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        lock.settings = Some(settings.clone());
        Ok(())
    }

    async fn mark_bootstrap_consumed(
        &self,
        expected_token_hash: Option<&str>,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let mut settings = if let Some(s) = lock.settings.clone() {
            s
        } else {
            let now = chrono::Utc::now().timestamp();
            ServerSettings {
                id: SERVER_SETTINGS_SINGLETON_ID,
                install_id: Uuid::new_v4(),
                schema_version: 1,
                bootstrap_consumed: false,
                bootstrap_token_hash: None,
                token_signing_key: None,
                created_at: now,
                updated_at: now,
            }
        };

        if settings.bootstrap_consumed {
            return Err(DomainError::BootstrapAlreadyConsumed);
        }

        if let Some(expected_hash) = &settings.bootstrap_token_hash {
            match expected_token_hash {
                Some(provided) if provided == expected_hash => {}
                _ => return Err(DomainError::InvalidBootstrapToken),
            }
        }

        settings.bootstrap_consumed = true;
        settings.updated_at = chrono::Utc::now().timestamp();
        lock.settings = Some(settings);
        Ok(())
    }

    async fn complete_bootstrap(
        &self,
        expected_token_hash: Option<&str>,
        user: &User,
        org: &Organization,
        session: &Session,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let mut settings = if let Some(s) = lock.settings.clone() {
            s
        } else {
            let now = chrono::Utc::now().timestamp();
            ServerSettings {
                id: SERVER_SETTINGS_SINGLETON_ID,
                install_id: Uuid::new_v4(),
                schema_version: 1,
                bootstrap_consumed: false,
                bootstrap_token_hash: None,
                token_signing_key: None,
                created_at: now,
                updated_at: now,
            }
        };

        if settings.bootstrap_consumed {
            return Err(DomainError::BootstrapAlreadyConsumed);
        }

        if let Some(expected_hash) = &settings.bootstrap_token_hash {
            match expected_token_hash {
                Some(provided) if provided == expected_hash => {}
                _ => return Err(DomainError::InvalidBootstrapToken),
            }
        }

        let lower_username = user.username.to_lowercase();
        let lower_email = user.email.to_lowercase();
        if lock.users_by_username.contains_key(&lower_username) {
            return Err(DomainError::Conflict(format!(
                "Username '{}' is already registered",
                user.username
            )));
        }
        if lock.users_by_email.contains_key(&lower_email) {
            return Err(DomainError::Conflict(format!(
                "Email '{}' is already registered",
                user.email
            )));
        }

        settings.bootstrap_consumed = true;
        settings.updated_at = chrono::Utc::now().timestamp();
        lock.settings = Some(settings);

        lock.users.insert(user.id, user.clone());
        lock.users_by_username.insert(lower_username, user.id);
        lock.users_by_email.insert(lower_email, user.id);

        lock.organizations.insert(org.id, org.clone());
        lock.memberships.push(OrgMembership {
            org_id: org.id,
            user_id: user.id,
            role: OrgRole::Owner,
            created_at: user.created_at,
        });

        lock.sessions.insert(session.id, session.clone());
        lock.sessions_by_hash
            .insert(session.refresh_token_hash.clone(), session.id);

        Ok(())
    }

    async fn get_or_init_server_keys(&self) -> Result<(Uuid, Vec<u8>), DomainError> {
        let mut lock = self.state.write().await;
        if let Some(ref mut settings) = lock.settings {
            if let Some(ref key_hex) = settings.token_signing_key {
                let bytes = hex::decode(key_hex).map_err(|_| {
                    DomainError::Configuration("Stored signing key is invalid".into())
                })?;
                if bytes.len() != 32 {
                    return Err(DomainError::Configuration(
                        "Stored signing key has invalid length".into(),
                    ));
                }
                return Ok((settings.install_id, bytes));
            }
            use ring::rand::SecureRandom;
            let rng = ring::rand::SystemRandom::new();
            let mut key = vec![0u8; 32];
            rng.fill(&mut key)
                .map_err(|_| DomainError::Internal("Entropy failure".into()))?;
            let hex_key = hex::encode(&key);
            settings.token_signing_key = Some(hex_key);
            settings.updated_at = chrono::Utc::now().timestamp();
            return Ok((settings.install_id, key));
        }

        let now = chrono::Utc::now().timestamp();
        let install_id = Uuid::new_v4();
        use ring::rand::SecureRandom;
        let rng = ring::rand::SystemRandom::new();
        let mut key = vec![0u8; 32];
        rng.fill(&mut key)
            .map_err(|_| DomainError::Internal("Entropy failure".into()))?;
        let hex_key = hex::encode(&key);

        let settings = ServerSettings {
            id: SERVER_SETTINGS_SINGLETON_ID,
            install_id,
            schema_version: 1,
            bootstrap_consumed: false,
            bootstrap_token_hash: None,
            token_signing_key: Some(hex_key),
            created_at: now,
            updated_at: now,
        };
        lock.settings = Some(settings);
        Ok((install_id, key))
    }
}

#[async_trait]
impl UserRepository for InMemoryStore {
    async fn create_user(&self, user: &User) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let lower_username = user.username.to_lowercase();
        let lower_email = user.email.to_lowercase();

        if lock.users_by_username.contains_key(&lower_username) {
            return Err(DomainError::Conflict(format!(
                "Username '{}' is already registered",
                user.username
            )));
        }

        if lock.users_by_email.contains_key(&lower_email) {
            return Err(DomainError::Conflict(format!(
                "Email '{}' is already registered",
                user.email
            )));
        }

        lock.users_by_username.insert(lower_username, user.id);
        lock.users_by_email.insert(lower_email, user.id);
        lock.users.insert(user.id, user.clone());
        Ok(())
    }

    async fn find_user_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.users.get(&id).cloned())
    }

    async fn find_by_identifier(&self, identifier: &str) -> Result<Option<User>, DomainError> {
        let lock = self.state.read().await;
        let lower = identifier.trim().to_lowercase();

        if let Some(&user_id) = lock.users_by_username.get(&lower) {
            return Ok(lock.users.get(&user_id).cloned());
        }

        if let Some(&user_id) = lock.users_by_email.get(&lower) {
            return Ok(lock.users.get(&user_id).cloned());
        }

        Ok(None)
    }

    async fn list_users(&self) -> Result<Vec<User>, DomainError> {
        let lock = self.state.read().await;
        let mut users: Vec<User> = lock.users.values().cloned().collect();
        users.sort_by_key(|u| u.created_at);
        Ok(users)
    }

    async fn update_user(&self, user: &User) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if !lock.users.contains_key(&user.id) {
            return Err(DomainError::NotFound);
        }
        lock.users.insert(user.id, user.clone());
        Ok(())
    }

    async fn list_orgs_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Organization, OrgRole)>, DomainError> {
        let lock = self.state.read().await;
        let mut orgs = Vec::new();

        for m in &lock.memberships {
            if m.user_id == user_id {
                if let Some(org) = lock.organizations.get(&m.org_id) {
                    orgs.push((org.clone(), m.role));
                }
            }
        }

        Ok(orgs)
    }
}

#[async_trait]
impl OrgRepository for InMemoryStore {
    async fn create_org(&self, org: &Organization, owner_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        lock.organizations.insert(org.id, org.clone());
        lock.memberships.push(OrgMembership {
            org_id: org.id,
            user_id: owner_id,
            role: OrgRole::Owner,
            created_at: org.created_at,
        });
        Ok(())
    }

    async fn find_org_by_id(&self, id: Uuid) -> Result<Option<Organization>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.organizations.get(&id).cloned())
    }

    async fn add_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: OrgRole,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if !lock.organizations.contains_key(&org_id) {
            return Err(DomainError::NotFound);
        }

        // Remove existing membership if present
        lock.memberships
            .retain(|m| !(m.org_id == org_id && m.user_id == user_id));
        lock.memberships.push(OrgMembership {
            org_id,
            user_id,
            role,
            created_at: chrono::Utc::now().timestamp(),
        });
        Ok(())
    }

    async fn get_member_role(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<OrgRole>, DomainError> {
        let lock = self.state.read().await;
        for m in &lock.memberships {
            if m.org_id == org_id && m.user_id == user_id {
                return Ok(Some(m.role));
            }
        }
        Ok(None)
    }
}

#[async_trait]
impl DeviceRepository for InMemoryStore {
    async fn create_device(&self, device: &Device) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;

        // Check if device with same user and signing key exists
        for existing in lock.devices.values() {
            if existing.user_id == device.user_id
                && existing.signing_public_key == device.signing_public_key
                && existing.revoked_at.is_none()
            {
                return Err(DomainError::Conflict(
                    "A device with this signing public key is already registered".to_string(),
                ));
            }
        }

        lock.devices.insert(device.id, device.clone());
        Ok(())
    }

    async fn find_device_by_id(&self, id: Uuid) -> Result<Option<Device>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.devices.get(&id).cloned())
    }

    async fn list_for_user(&self, user_id: Uuid) -> Result<Vec<Device>, DomainError> {
        let lock = self.state.read().await;
        let devices = lock
            .devices
            .values()
            .filter(|d| d.user_id == user_id)
            .cloned()
            .collect();
        Ok(devices)
    }

    async fn revoke_device(&self, device_id: Uuid, user_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let now = chrono::Utc::now().timestamp();

        let device = lock
            .devices
            .get_mut(&device_id)
            .ok_or(DomainError::DeviceNotFound)?;

        if device.user_id != user_id {
            return Err(DomainError::PermissionDenied(
                "Cannot revoke device belonging to another user".to_string(),
            ));
        }

        device.revoked_at = Some(now);

        // Also revoke all sessions tied to this device
        for session in lock.sessions.values_mut() {
            if session.device_id == Some(device_id) && session.revoked_at.is_none() {
                session.revoked_at = Some(now);
            }
        }

        Ok(())
    }

    async fn update_last_seen(&self, device_id: Uuid, timestamp: i64) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if let Some(dev) = lock.devices.get_mut(&device_id) {
            dev.last_seen_at = Some(timestamp);
        }
        Ok(())
    }
}

#[async_trait]
impl SessionRepository for InMemoryStore {
    async fn create_session(&self, session: &Session) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        lock.sessions_by_hash
            .insert(session.refresh_token_hash.clone(), session.id);
        lock.sessions.insert(session.id, session.clone());
        Ok(())
    }

    async fn find_session_by_id(&self, session_id: Uuid) -> Result<Option<Session>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.sessions.get(&session_id).cloned())
    }

    async fn find_active_by_token_hash(&self, hash: &str) -> Result<Option<Session>, DomainError> {
        let lock = self.state.read().await;
        let now = chrono::Utc::now().timestamp();

        if let Some(&session_id) = lock.sessions_by_hash.get(hash) {
            if let Some(session) = lock.sessions.get(&session_id) {
                if session.revoked_at.is_none() && session.expires_at > now {
                    return Ok(Some(session.clone()));
                }
            }
        }
        Ok(None)
    }

    async fn rotate_refresh_token(
        &self,
        old_hash: &str,
        new_session: &mut Session,
    ) -> Result<Uuid, DomainError> {
        let mut lock = self.state.write().await;
        let now = chrono::Utc::now().timestamp();

        let old_session_id = lock
            .sessions_by_hash
            .get(old_hash)
            .copied()
            .ok_or(DomainError::Unauthenticated)?;

        let old_session = lock
            .sessions
            .get_mut(&old_session_id)
            .ok_or(DomainError::Unauthenticated)?;

        if old_session.revoked_at.is_some() || old_session.expires_at <= now {
            // Token reuse / expired token rotation detected! Revoke all sessions for this user for security
            let user_id = old_session.user_id;
            for s in lock.sessions.values_mut() {
                if s.user_id == user_id && s.revoked_at.is_none() {
                    s.revoked_at = Some(now);
                }
            }
            return Err(DomainError::TokenReuseDetected);
        }

        let user_id = old_session.user_id;
        let device_id = old_session.device_id;

        // Revoke the old session
        old_session.revoked_at = Some(now);

        // Populate user and device on new session and persist
        new_session.user_id = user_id;
        new_session.device_id = device_id;

        lock.sessions_by_hash
            .insert(new_session.refresh_token_hash.clone(), new_session.id);
        lock.sessions.insert(new_session.id, new_session.clone());

        Ok(user_id)
    }

    async fn list_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, DomainError> {
        let lock = self.state.read().await;
        let mut list: Vec<Session> = lock
            .sessions
            .values()
            .filter(|s| s.user_id == user_id)
            .cloned()
            .collect();
        list.sort_by_key(|s| s.created_at);
        Ok(list)
    }

    async fn revoke_session(&self, session_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let now = chrono::Utc::now().timestamp();
        if let Some(s) = lock.sessions.get_mut(&session_id) {
            s.revoked_at = Some(now);
        }
        Ok(())
    }

    async fn revoke_all_for_device(&self, device_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let now = chrono::Utc::now().timestamp();
        for s in lock.sessions.values_mut() {
            if s.device_id == Some(device_id) && s.revoked_at.is_none() {
                s.revoked_at = Some(now);
            }
        }
        Ok(())
    }

    async fn revoke_all_for_user(&self, user_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let now = chrono::Utc::now().timestamp();
        for s in lock.sessions.values_mut() {
            if s.user_id == user_id && s.revoked_at.is_none() {
                s.revoked_at = Some(now);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl VaultRepository for InMemoryStore {
    async fn create_vault(
        &self,
        vault: &Vault,
        initial_member: &VaultMember,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if lock.vaults.contains_key(&vault.id) {
            return Err(DomainError::Conflict(format!(
                "Vault with id '{}' already exists",
                vault.id
            )));
        }
        lock.vaults.insert(vault.id, vault.clone());
        lock.vault_members.push(initial_member.clone());
        Ok(())
    }

    async fn find_vault_by_id(&self, vault_id: Uuid) -> Result<Option<Vault>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.vaults.get(&vault_id).cloned())
    }

    async fn list_vaults_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Vault, VaultRole)>, DomainError> {
        let lock = self.state.read().await;
        let mut results = Vec::new();
        for m in &lock.vault_members {
            if m.user_id == user_id {
                if let Some(vault) = lock.vaults.get(&m.vault_id) {
                    if vault.deleted_at.is_none() {
                        results.push((vault.clone(), m.role));
                    }
                }
            }
        }
        Ok(results)
    }

    async fn update_vault_metadata(
        &self,
        vault_id: Uuid,
        encrypted_name: Option<String>,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let vault = lock
            .vaults
            .get_mut(&vault_id)
            .ok_or(DomainError::VaultNotFound(vault_id))?;
        vault.encrypted_name = encrypted_name;
        vault.updated_at = chrono::Utc::now().timestamp();
        Ok(())
    }

    async fn delete_vault(&self, vault_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let vault = lock
            .vaults
            .get_mut(&vault_id)
            .ok_or(DomainError::VaultNotFound(vault_id))?;
        vault.deleted_at = Some(chrono::Utc::now().timestamp());
        Ok(())
    }

    async fn get_vault_member_role(
        &self,
        vault_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<VaultRole>, DomainError> {
        let lock = self.state.read().await;
        for m in &lock.vault_members {
            if m.vault_id == vault_id && m.user_id == user_id {
                return Ok(Some(m.role));
            }
        }
        Ok(None)
    }

    async fn add_vault_member(&self, member: &VaultMember) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if let Some(existing) = lock
            .vault_members
            .iter_mut()
            .find(|m| m.vault_id == member.vault_id && m.user_id == member.user_id)
        {
            existing.role = member.role;
        } else {
            lock.vault_members.push(member.clone());
        }
        Ok(())
    }

    async fn list_vault_members(&self, vault_id: Uuid) -> Result<Vec<VaultMember>, DomainError> {
        let lock = self.state.read().await;
        let members = lock
            .vault_members
            .iter()
            .filter(|m| m.vault_id == vault_id)
            .cloned()
            .collect();
        Ok(members)
    }

    async fn remove_vault_member(&self, vault_id: Uuid, user_id: Uuid) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        lock.vault_members
            .retain(|m| !(m.vault_id == vault_id && m.user_id == user_id));
        Ok(())
    }

    async fn count_vault_owners(&self, vault_id: Uuid) -> Result<usize, DomainError> {
        let lock = self.state.read().await;
        let count = lock
            .vault_members
            .iter()
            .filter(|m| m.vault_id == vault_id && m.role == VaultRole::Owner)
            .count();
        Ok(count)
    }

    async fn update_vault_key_epoch(
        &self,
        vault_id: Uuid,
        new_epoch: u32,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let vault = lock
            .vaults
            .get_mut(&vault_id)
            .ok_or(DomainError::VaultNotFound(vault_id))?;
        vault.active_key_epoch = new_epoch;
        vault.updated_at = chrono::Utc::now().timestamp();
        Ok(())
    }
}

#[async_trait]
impl InviteRepository for InMemoryStore {
    async fn create_invite(&self, invite: &VaultInvite) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if lock.invites.contains_key(&invite.id) {
            return Err(DomainError::Conflict(format!(
                "Invite with id '{}' already exists",
                invite.id
            )));
        }
        lock.invites.insert(invite.id, invite.clone());
        lock.invites_by_hash
            .insert(invite.invite_token_hash.clone(), invite.id);
        Ok(())
    }

    async fn find_invite_by_id(&self, invite_id: Uuid) -> Result<Option<VaultInvite>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.invites.get(&invite_id).cloned())
    }

    async fn find_invite_by_hash(
        &self,
        token_hash: &str,
    ) -> Result<Option<VaultInvite>, DomainError> {
        let lock = self.state.read().await;
        if let Some(id) = lock.invites_by_hash.get(token_hash) {
            Ok(lock.invites.get(id).cloned())
        } else {
            Ok(None)
        }
    }

    async fn list_active_invites(&self, vault_id: Uuid) -> Result<Vec<VaultInvite>, DomainError> {
        let lock = self.state.read().await;
        let now = chrono::Utc::now().timestamp();
        let invites = lock
            .invites
            .values()
            .filter(|inv| {
                inv.vault_id == vault_id
                    && inv.revoked_at.is_none()
                    && inv.accepted_at.is_none()
                    && inv.expires_at > now
            })
            .cloned()
            .collect();
        Ok(invites)
    }

    async fn revoke_invite(&self, invite_id: Uuid, revoked_at: i64) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let invite = lock
            .invites
            .get_mut(&invite_id)
            .ok_or(DomainError::InviteNotFound)?;
        invite.revoked_at = Some(revoked_at);
        Ok(())
    }

    async fn accept_invite(
        &self,
        invite_id: Uuid,
        accepted_by_user_id: Uuid,
        accepted_at: i64,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let invite = lock
            .invites
            .get_mut(&invite_id)
            .ok_or(DomainError::InviteNotFound)?;
        if invite.accepted_at.is_some() {
            return Err(DomainError::InviteAlreadyAccepted);
        }
        if invite.revoked_at.is_some() {
            return Err(DomainError::InviteRevoked);
        }
        if invite.expires_at <= accepted_at {
            return Err(DomainError::InviteExpired);
        }
        invite.accepted_at = Some(accepted_at);
        invite.accepted_by_user_id = Some(accepted_by_user_id);
        let vault_id = invite.vault_id;
        let role = invite.role;

        if let Some(existing) = lock
            .vault_members
            .iter_mut()
            .find(|m| m.vault_id == vault_id && m.user_id == accepted_by_user_id)
        {
            existing.role = role;
        } else {
            lock.vault_members.push(VaultMember {
                vault_id,
                user_id: accepted_by_user_id,
                role,
                joined_at: accepted_at,
            });
        }
        Ok(())
    }
}

#[async_trait]
impl KeyEnvelopeRepository for InMemoryStore {
    async fn initialize_team_key(
        &self,
        owner: Uuid,
        envelope: &VaultKeyEnvelope,
    ) -> Result<bool, DomainError> {
        verify_initial_team_key(envelope)?;
        let mut state = self.state.write().await;
        let vault = state
            .vaults
            .get(&envelope.vault_id)
            .filter(|vault| vault.deleted_at.is_none())
            .ok_or(DomainError::NotFound)?;
        let device = state
            .devices
            .get(&envelope.sender_device_id)
            .ok_or(DomainError::DeviceNotFound)?;
        if device.user_id != owner {
            return Err(DomainError::PermissionDenied(
                "Device does not belong to the caller".into(),
            ));
        }
        if device.revoked_at.is_some() {
            return Err(DomainError::DeviceRevoked);
        }
        let role = state
            .vault_members
            .iter()
            .find(|member| member.vault_id == envelope.vault_id && member.user_id == owner)
            .ok_or(DomainError::NotFound)?;
        if role.role != VaultRole::Owner {
            return Err(DomainError::PermissionDenied(
                "Only a vault owner can initialize its key".into(),
            ));
        }
        if vault.record_format.is_none() || vault.vault_type != VaultType::Team {
            return Err(DomainError::VaultRecordFormatMismatch);
        }
        if vault.active_key_epoch != 1 {
            return Err(DomainError::InitialVaultKeyUnavailable);
        }
        let existing = state.key_envelopes.iter().find(|row| {
            row.vault_id == envelope.vault_id
                && row.epoch == envelope.epoch
                && row.recipient_device_id == envelope.recipient_device_id
        });
        if existing.is_some_and(|row| {
            row.sender_device_id == envelope.sender_device_id
                && row.wrapped_dek == envelope.wrapped_dek
                && row.key_agreement_ephemeral_pk == envelope.key_agreement_ephemeral_pk
        }) {
            return Ok(false);
        }
        if vault.server_sequence != 0
            || state
                .key_envelopes
                .iter()
                .any(|row| row.vault_id == envelope.vault_id)
        {
            return Err(DomainError::InitialVaultKeyUnavailable);
        }
        state.key_envelopes.push(envelope.clone());
        Ok(true)
    }

    async fn grant_member_device_key(
        &self,
        caller: Uuid,
        envelope: &VaultKeyEnvelope,
    ) -> Result<bool, DomainError> {
        verify_member_key_scope(envelope)?;
        let mut state = self.state.write().await;
        let vault = state
            .vaults
            .get(&envelope.vault_id)
            .filter(|vault| vault.deleted_at.is_none())
            .ok_or(DomainError::NotFound)?;
        let member_role = |user| {
            state
                .vault_members
                .iter()
                .find(|member| member.vault_id == envelope.vault_id && member.user_id == user)
                .map(|member| member.role)
                .ok_or(DomainError::NotFound)
        };
        if !member_role(caller)?.can_admin() {
            return Err(DomainError::PermissionDenied(
                "Only owners and administrators can grant a member device key".into(),
            ));
        }
        let sender = state
            .devices
            .get(&envelope.sender_device_id)
            .filter(|device| device.user_id == caller)
            .ok_or(DomainError::NotFound)?;
        if sender.revoked_at.is_some() {
            return Err(DomainError::DeviceRevoked);
        }
        let recipient = state
            .devices
            .get(&envelope.recipient_device_id)
            .filter(|device| device.revoked_at.is_none())
            .ok_or(DomainError::NotFound)?;
        member_role(recipient.user_id)?;
        if ![caller, recipient.user_id]
            .into_iter()
            .all(|user| state.users.get(&user).is_some_and(|user| user.is_active))
        {
            return Err(DomainError::NotFound);
        }
        if vault.record_format.is_none() || vault.vault_type != VaultType::Team {
            return Err(DomainError::VaultRecordFormatMismatch);
        }
        verify_member_key_epoch(envelope.epoch, vault.active_key_epoch)?;
        let tenant_id = vault.tenant_id;
        let current = |device| {
            state.key_envelopes.iter().find(|row| {
                row.vault_id == envelope.vault_id
                    && row.epoch == envelope.epoch
                    && row.recipient_device_id == device
            })
        };
        if current(envelope.sender_device_id).is_none() {
            return Err(DomainError::InitialVaultKeyRequired);
        }
        if let Some(existing) = current(envelope.recipient_device_id) {
            return if existing.sender_device_id == envelope.sender_device_id
                && existing.wrapped_dek == envelope.wrapped_dek
                && existing.key_agreement_ephemeral_pk == envelope.key_agreement_ephemeral_pk
            {
                Ok(false)
            } else {
                Err(DomainError::MemberKeyEnvelopeConflict)
            };
        }
        state.key_envelopes.push(envelope.clone());
        append_memory_audit_event(
            &mut state,
            &mut member_key_audit(tenant_id, caller, envelope),
        );
        Ok(true)
    }

    async fn save_envelopes(&self, envelopes: &[VaultKeyEnvelope]) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if envelopes.iter().any(|env| {
            lock.vaults.get(&env.vault_id).is_some_and(|vault| {
                vault.record_format.is_some() && vault.vault_type == VaultType::Team
            })
        }) {
            return Err(DomainError::StableTeamKeyWorkflowRequired);
        }
        for env in envelopes {
            if let Some(existing) = lock.key_envelopes.iter_mut().find(|e| {
                e.vault_id == env.vault_id
                    && e.epoch == env.epoch
                    && e.recipient_device_id == env.recipient_device_id
            }) {
                *existing = env.clone();
            } else {
                lock.key_envelopes.push(env.clone());
            }
        }
        Ok(())
    }

    async fn get_envelopes_for_device(
        &self,
        vault_id: Uuid,
        recipient_device_id: Uuid,
        epoch: Option<u32>,
    ) -> Result<Vec<VaultKeyEnvelope>, DomainError> {
        let lock = self.state.read().await;
        let envelopes = lock
            .key_envelopes
            .iter()
            .filter(|e| {
                e.vault_id == vault_id
                    && e.recipient_device_id == recipient_device_id
                    && epoch.map_or(true, |ep| e.epoch == ep)
            })
            .cloned()
            .collect();
        Ok(envelopes)
    }

    async fn list_all_envelopes_for_vault(
        &self,
        vault_id: Uuid,
        epoch: Option<u32>,
    ) -> Result<Vec<VaultKeyEnvelope>, DomainError> {
        let lock = self.state.read().await;
        let envelopes = lock
            .key_envelopes
            .iter()
            .filter(|e| e.vault_id == vault_id && epoch.map_or(true, |ep| e.epoch == ep))
            .cloned()
            .collect();
        Ok(envelopes)
    }
}

fn append_memory_audit_event(lock: &mut MemoryState, event: &mut AuditEvent) {
    lock.next_audit_id += 1;
    let new_id = lock.next_audit_id;
    event.id = new_id;

    let latest_hash = lock
        .audit_events
        .iter()
        .rfind(|e| e.vault_id == event.vault_id)
        .map(|e| e.event_hash.clone())
        .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_string());

    event.predecessor_hash = latest_hash.clone();
    event.event_hash = compute_audit_hash(
        new_id,
        event.vault_id,
        event.actor_user_id,
        &event.action,
        &event.target_type,
        &event.target_id,
        &latest_hash,
        event.created_at,
    );

    lock.audit_events.push(event.clone());
}

#[async_trait]
impl AuditRepository for InMemoryStore {
    async fn append_audit_event(&self, event: &mut AuditEvent) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        append_memory_audit_event(&mut lock, event);
        Ok(())
    }

    async fn list_audit_events(
        &self,
        vault_id: Uuid,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<AuditEvent>, DomainError> {
        let lock = self.state.read().await;
        let mut events: Vec<AuditEvent> = lock
            .audit_events
            .iter()
            .filter(|e| e.vault_id == vault_id)
            .cloned()
            .collect();
        events.sort_by_key(|e| e.id);
        let paged = events.into_iter().skip(offset).take(limit).collect();
        Ok(paged)
    }

    async fn get_latest_audit_hash(&self, vault_id: Uuid) -> Result<String, DomainError> {
        let lock = self.state.read().await;
        let latest = lock
            .audit_events
            .iter()
            .rfind(|e| e.vault_id == vault_id)
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_string());
        Ok(latest)
    }
}

#[async_trait]
impl SyncRepository for InMemoryStore {
    async fn find_record(
        &self,
        vault_id: Uuid,
        object_id: &str,
    ) -> Result<Option<Record>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock
            .records
            .get(&(vault_id, object_id.to_string()))
            .cloned())
    }

    async fn find_idempotency(
        &self,
        vault_id: Uuid,
        idempotency_key: &str,
    ) -> Result<Option<MutationIdempotency>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock
            .idempotency
            .get(&(vault_id, idempotency_key.to_string()))
            .cloned())
    }

    async fn apply_commit_batch(
        &self,
        vault_id: Uuid,
        device_id: Uuid,
        req: &CommitBatchRequest,
        request_hash: &str,
    ) -> Result<CommitBatchResponse, DomainError> {
        let mut lock = self.state.write().await;
        let now = chrono::Utc::now().timestamp();

        let (base_sequence, active_key_epoch, fenced, is_team) = {
            let vault = lock
                .vaults
                .get(&vault_id)
                .ok_or(DomainError::VaultNotFound(vault_id))?;
            if vault.deleted_at.is_some() {
                return Err(DomainError::VaultNotFound(vault_id));
            }
            (
                vault.server_sequence,
                vault.active_key_epoch,
                vault.record_format.is_some(),
                vault.vault_type == VaultType::Team,
            )
        };

        let device = lock
            .devices
            .get(&device_id)
            .ok_or(DomainError::DeviceNotFound)?;
        if device.revoked_at.is_some() {
            return Err(DomainError::DeviceRevoked);
        }
        let member = lock
            .vault_members
            .iter()
            .find(|m| m.vault_id == vault_id && m.user_id == device.user_id)
            .ok_or(DomainError::NotFound)?;
        if !member.role.can_write() {
            return Err(DomainError::PermissionDenied(
                "Viewers do not have write access to this vault".to_string(),
            ));
        }

        // Return an authorized exact retry without applying another mutation.
        if let Some(existing) = lock
            .idempotency
            .get(&(vault_id, req.idempotency_key.clone()))
        {
            if existing.device_id == device_id && existing.request_hash == request_hash {
                let cached: CommitBatchResponse = serde_json::from_str(&existing.response_payload)
                    .map_err(|e| DomainError::Internal(e.to_string()))?;
                return Ok(cached);
            } else {
                return Err(DomainError::IdempotencyConflict {
                    key: req.idempotency_key.clone(),
                });
            }
        }

        verify_fenced_base_cursor(fenced, req.base_cursor.as_deref(), base_sequence)?;
        if fenced
            && is_team
            && !lock.key_envelopes.iter().any(|row| {
                row.vault_id == vault_id
                    && row.epoch == active_key_epoch
                    && row.recipient_device_id == device_id
            })
        {
            return Err(DomainError::InitialVaultKeyRequired);
        }

        // Validate key epoch for a new mutation.
        for m in &req.mutations {
            if m.key_epoch < active_key_epoch {
                return Err(DomainError::StaleKeyEpoch {
                    current: active_key_epoch,
                    provided: m.key_epoch,
                });
            }
            if m.key_epoch > active_key_epoch {
                return Err(DomainError::FutureKeyEpoch {
                    current: active_key_epoch,
                    provided: m.key_epoch,
                });
            }
        }

        // 3. Anti-replay monotonic device counter check
        let mut last_counter = lock
            .device_counters
            .get(&(vault_id, device_id))
            .copied()
            .unwrap_or(0);
        for m in &req.mutations {
            if m.device_counter <= last_counter {
                return Err(DomainError::Conflict(format!(
                    "Stale or replayed device counter: got {}, expected > {}",
                    m.device_counter, last_counter
                )));
            }
            last_counter = m.device_counter;
        }

        // 4. CAS and revision validation for each mutation
        let mut applied_acks = Vec::with_capacity(req.mutations.len());
        let mut new_records: HashMap<String, Record> = HashMap::with_capacity(req.mutations.len());
        let mut new_changes = Vec::with_capacity(req.mutations.len());

        for (idx, mutation) in req.mutations.iter().enumerate() {
            let mutation_seq = base_sequence + 1 + idx as u64;
            let existing = new_records
                .get(&mutation.object_id)
                .or_else(|| lock.records.get(&(vault_id, mutation.object_id.clone())));

            let assigned_revision = match (mutation.expected_revision, existing) {
                (0, None) => 1,
                (0, Some(rec)) => {
                    if !rec.deleted {
                        return Err(DomainError::RevisionConflict {
                            object_id: mutation.object_id.clone(),
                            expected: 0,
                            actual: rec.current_revision,
                        });
                    }
                    rec.current_revision + 1
                }
                (expected, None) => {
                    return Err(DomainError::RevisionConflict {
                        object_id: mutation.object_id.clone(),
                        expected,
                        actual: 0,
                    });
                }
                (expected, Some(rec)) => {
                    if rec.current_revision != expected {
                        return Err(DomainError::RevisionConflict {
                            object_id: mutation.object_id.clone(),
                            expected,
                            actual: rec.current_revision,
                        });
                    }
                    expected + 1
                }
            };

            let env_json = mutation
                .encrypted_envelope
                .as_ref()
                .map(|e| serde_json::to_string(e).unwrap());
            let digest = shellumi_server_crypto::compute_ciphertext_digest(
                mutation.encrypted_envelope.as_ref(),
            );

            let record = Record {
                vault_id,
                object_id: mutation.object_id.clone(),
                entity_type: mutation.entity_type.clone(),
                current_revision: assigned_revision,
                key_epoch: mutation.key_epoch,
                author_device_id: device_id,
                deleted: mutation.deleted,
                encrypted_envelope: env_json.clone(),
                ciphertext_digest: digest.clone(),
                last_server_sequence: mutation_seq,
                updated_at: now,
            };

            let entry = ChangeLogEntry {
                vault_id,
                sequence: mutation_seq,
                object_id: mutation.object_id.clone(),
                entity_type: mutation.entity_type.clone(),
                revision: assigned_revision,
                deleted: mutation.deleted,
                author_device_id: device_id,
                encrypted_envelope: env_json,
                ciphertext_digest: digest,
                created_at: now,
            };

            new_records.insert(record.object_id.clone(), record);
            new_changes.push(entry);
            applied_acks.push(MutationAck {
                object_id: mutation.object_id.clone(),
                assigned_revision,
                server_sequence: mutation_seq,
                deleted: mutation.deleted,
            });
        }

        let final_sequence = base_sequence + req.mutations.len() as u64;

        // Apply mutations to store
        if let Some(vault) = lock.vaults.get_mut(&vault_id) {
            vault.server_sequence = final_sequence;
            vault.updated_at = now;
        }

        for record in new_records.into_values() {
            lock.records
                .insert((vault_id, record.object_id.clone()), record);
        }
        for entry in new_changes {
            lock.change_log.push(entry);
        }

        lock.device_counters
            .insert((vault_id, device_id), last_counter);

        let response = CommitBatchResponse {
            vault_id,
            commit_sequence: final_sequence,
            next_cursor: format!("seq:{}", final_sequence),
            applied: applied_acks,
        };

        let response_payload =
            serde_json::to_string(&response).map_err(|e| DomainError::Internal(e.to_string()))?;

        lock.idempotency.insert(
            (vault_id, req.idempotency_key.clone()),
            MutationIdempotency {
                vault_id,
                idempotency_key: req.idempotency_key.clone(),
                device_id,
                request_hash: request_hash.to_string(),
                response_payload,
                created_at: now,
            },
        );

        Ok(response)
    }

    async fn get_changes(
        &self,
        vault_id: Uuid,
        since_sequence: u64,
        limit: usize,
    ) -> Result<Vec<ChangeLogEntry>, DomainError> {
        let lock = self.state.read().await;
        let mut matching: Vec<ChangeLogEntry> = lock
            .change_log
            .iter()
            .filter(|e| e.vault_id == vault_id && e.sequence > since_sequence)
            .cloned()
            .collect();

        matching.sort_by_key(|e| e.sequence);
        matching.truncate(limit);
        Ok(matching)
    }

    async fn get_snapshot_records(&self, vault_id: Uuid) -> Result<Vec<Record>, DomainError> {
        let lock = self.state.read().await;
        let records: Vec<Record> = lock
            .records
            .values()
            .filter(|r| r.vault_id == vault_id && !r.deleted)
            .cloned()
            .collect();
        Ok(records)
    }

    async fn get_snapshot_consistent(
        &self,
        vault_id: Uuid,
        requested_revision: Option<u64>,
    ) -> Result<(u64, Vec<Record>), DomainError> {
        let lock = self.state.read().await;
        let vault = lock
            .vaults
            .get(&vault_id)
            .ok_or(DomainError::VaultNotFound(vault_id))?;
        let watermark = vault.server_sequence;
        if let Some(target_seq) = requested_revision {
            if target_seq > watermark {
                return Err(DomainError::InvalidInput(format!(
                    "Requested snapshot revision {} exceeds current watermark {}",
                    target_seq, watermark
                )));
            }
            if target_seq < watermark {
                return Err(DomainError::InvalidInput(
                    "Historical snapshots are not supported; request the current watermark".into(),
                ));
            }
        }
        let mut list: Vec<Record> = lock
            .records
            .values()
            .filter(|r| r.vault_id == vault_id && !r.deleted)
            .cloned()
            .collect();
        list.sort_by(|a, b| a.object_id.cmp(&b.object_id));
        Ok((watermark, list))
    }
}

#[async_trait]
impl CollabRepository for InMemoryStore {
    async fn create_collab_session(
        &self,
        session: &CollabSession,
        host_participant: &CollabParticipant,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        lock.collab_sessions.insert(session.id, session.clone());
        lock.collab_participants.push(host_participant.clone());
        Ok(())
    }

    async fn find_collab_session(
        &self,
        session_id: Uuid,
    ) -> Result<Option<CollabSession>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock.collab_sessions.get(&session_id).cloned())
    }

    async fn list_active_collab_sessions_for_user(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<CollabSession>, DomainError> {
        let lock = self.state.read().await;
        let participant_session_ids: std::collections::HashSet<Uuid> = lock
            .collab_participants
            .iter()
            .filter(|p| p.user_id == user_id && p.revoked_at.is_none())
            .map(|p| p.session_id)
            .collect();

        let active_sessions = lock
            .collab_sessions
            .values()
            .filter(|s| {
                (s.host_user_id == user_id || participant_session_ids.contains(&s.id))
                    && s.terminated_at.is_none()
            })
            .cloned()
            .collect();

        Ok(active_sessions)
    }

    async fn add_collab_participant(
        &self,
        participant: &CollabParticipant,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        if let Some(existing) = lock.collab_participants.iter_mut().find(|p| {
            p.session_id == participant.session_id
                && p.user_id == participant.user_id
                && p.device_id == participant.device_id
        }) {
            existing.role = participant.role;
            existing.revoked_at = None;
        } else {
            lock.collab_participants.push(participant.clone());
        }
        Ok(())
    }

    async fn find_collab_participant(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
    ) -> Result<Option<CollabParticipant>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock
            .collab_participants
            .iter()
            .find(|p| {
                p.session_id == session_id && p.user_id == user_id && p.device_id == device_id
            })
            .cloned())
    }

    async fn list_collab_participants(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<CollabParticipant>, DomainError> {
        let lock = self.state.read().await;
        Ok(lock
            .collab_participants
            .iter()
            .filter(|p| p.session_id == session_id)
            .cloned()
            .collect())
    }

    async fn revoke_collab_participant(
        &self,
        session_id: Uuid,
        user_id: Uuid,
        device_id: Uuid,
        revoked_at: i64,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let p = lock
            .collab_participants
            .iter_mut()
            .find(|p| {
                p.session_id == session_id && p.user_id == user_id && p.device_id == device_id
            })
            .ok_or(DomainError::NotFound)?;
        p.revoked_at = Some(revoked_at);
        Ok(())
    }

    async fn grant_collab_writer_lease(
        &self,
        session_id: Uuid,
        writer_user_id: Uuid,
        writer_device_id: Uuid,
        lease_expires_at: Option<i64>,
    ) -> Result<u64, DomainError> {
        let mut lock = self.state.write().await;
        let session = lock
            .collab_sessions
            .get_mut(&session_id)
            .ok_or(DomainError::CollabSessionNotFound(session_id))?;

        session.lease_token += 1;
        session.active_writer_user_id = Some(writer_user_id);
        session.active_writer_device_id = Some(writer_device_id);
        session.lease_expires_at = lease_expires_at;

        let token = session.lease_token;
        Ok(token)
    }

    async fn revoke_collab_writer_lease(&self, session_id: Uuid) -> Result<u64, DomainError> {
        let mut lock = self.state.write().await;
        let session = lock
            .collab_sessions
            .get_mut(&session_id)
            .ok_or(DomainError::CollabSessionNotFound(session_id))?;

        session.lease_token += 1;
        session.active_writer_user_id = None;
        session.active_writer_device_id = None;
        session.lease_expires_at = None;

        let token = session.lease_token;
        Ok(token)
    }

    async fn terminate_collab_session(
        &self,
        session_id: Uuid,
        now: i64,
    ) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        let session = lock
            .collab_sessions
            .get_mut(&session_id)
            .ok_or(DomainError::CollabSessionNotFound(session_id))?;

        session.terminated_at = Some(now);
        session.active_writer_user_id = None;
        session.active_writer_device_id = None;
        Ok(())
    }

    async fn append_collab_frame(&self, frame: &CollabFrame) -> Result<(), DomainError> {
        let mut lock = self.state.write().await;
        lock.collab_frames
            .entry(frame.session_id)
            .or_default()
            .push(frame.clone());
        Ok(())
    }

    async fn get_collab_frames(
        &self,
        session_id: Uuid,
        since_sequence: u64,
        limit: usize,
    ) -> Result<Vec<CollabFrame>, DomainError> {
        let lock = self.state.read().await;
        let empty = Vec::new();
        let frames = lock.collab_frames.get(&session_id).unwrap_or(&empty);
        let mut matching: Vec<CollabFrame> = frames
            .iter()
            .filter(|f| f.sequence > since_sequence)
            .cloned()
            .collect();
        matching.sort_by_key(|f| f.sequence);
        matching.truncate(limit);
        Ok(matching)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_in_memory_store_user_and_org_lifecycle() {
        let store = InMemoryStore::new();
        let now = chrono::Utc::now().timestamp();

        let user = User {
            id: Uuid::new_v4(),
            username: "alice".to_string(),
            email: "alice@example.com".to_string(),
            password_hash: "argon2-hash".to_string(),
            created_at: now,
            updated_at: now,
            is_active: true,
        };

        store.create_user(&user).await.unwrap();

        // Duplicate username rejected
        let dup_user = User {
            id: Uuid::new_v4(),
            username: "ALICE".to_string(),
            email: "other@example.com".to_string(),
            password_hash: "hash".to_string(),
            created_at: now,
            updated_at: now,
            is_active: true,
        };
        assert!(store.create_user(&dup_user).await.is_err());

        // Find by username case-insensitively
        let found = store.find_by_identifier("Alice").await.unwrap().unwrap();
        assert_eq!(found.id, user.id);

        // Find by email case-insensitively
        let found_email = store
            .find_by_identifier("alice@EXAMPLE.com")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found_email.id, user.id);

        // Create organization
        let org = Organization {
            id: Uuid::new_v4(),
            name: "Acme Corp".to_string(),
            created_at: now,
        };
        store.create_org(&org, user.id).await.unwrap();

        let orgs = store.list_orgs_for_user(user.id).await.unwrap();
        assert_eq!(orgs.len(), 1);
        assert_eq!(orgs[0].0.name, "Acme Corp");
        assert_eq!(orgs[0].1, OrgRole::Owner);
    }

    #[tokio::test]
    async fn test_device_lifecycle_and_revocation() {
        let store = InMemoryStore::new();
        let user_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let device = Device {
            id: Uuid::new_v4(),
            user_id,
            device_name: "MacBook Pro".to_string(),
            signing_public_key: "ed25519-key-abc".to_string(),
            agreement_public_key: "x25519-key-xyz".to_string(),
            created_at: now,
            last_seen_at: None,
            revoked_at: None,
        };

        store.create_device(&device).await.unwrap();

        let devices = store.list_for_user(user_id).await.unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_name, "MacBook Pro");

        // Revoke device
        store.revoke_device(device.id, user_id).await.unwrap();
        let revoked = store.find_device_by_id(device.id).await.unwrap().unwrap();
        assert!(revoked.revoked_at.is_some());
    }

    #[tokio::test]
    async fn test_session_rotation_and_theft_detection() {
        let store = InMemoryStore::new();
        let user_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let s1 = Session {
            id: Uuid::new_v4(),
            user_id,
            device_id: None,
            refresh_token_hash: "hash-token-1".to_string(),
            expires_at: now + 3600,
            created_at: now,
            revoked_at: None,
        };

        store.create_session(&s1).await.unwrap();

        let mut s2 = Session {
            id: Uuid::new_v4(),
            user_id,
            device_id: None,
            refresh_token_hash: "hash-token-2".to_string(),
            expires_at: now + 3600,
            created_at: now,
            revoked_at: None,
        };

        // Normal rotation
        store
            .rotate_refresh_token("hash-token-1", &mut s2)
            .await
            .unwrap();

        // Old token cannot be retrieved as active
        assert!(store
            .find_active_by_token_hash("hash-token-1")
            .await
            .unwrap()
            .is_none());

        // Attempting to rotate old token again triggers reuse detection and revokes s2
        let mut s3 = Session {
            id: Uuid::new_v4(),
            user_id,
            device_id: None,
            refresh_token_hash: "hash-token-3".to_string(),
            expires_at: now + 3600,
            created_at: now,
            revoked_at: None,
        };
        let err = store
            .rotate_refresh_token("hash-token-1", &mut s3)
            .await
            .unwrap_err();
        match err {
            DomainError::TokenReuseDetected => {}
            _ => panic!("Expected TokenReuseDetected error"),
        }

        // s2 was automatically revoked upon reuse detection!
        assert!(store
            .find_active_by_token_hash("hash-token-2")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_vault_lifecycle_and_rbac() {
        let store = InMemoryStore::new();
        let tenant_id = Uuid::new_v4();
        let user_id = Uuid::new_v4();
        let vault_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let vault = Vault {
            id: vault_id,
            tenant_id,
            owner_id: user_id,
            vault_type: shellumi_server_domain::VaultType::Personal,
            record_format: None,
            encrypted_name: Some("My Encrypted Vault".to_string()),
            active_key_epoch: 1,
            server_sequence: 0,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };

        let member = VaultMember {
            vault_id,
            user_id,
            role: VaultRole::Owner,
            joined_at: now,
        };

        store.create_vault(&vault, &member).await.unwrap();

        let user_vaults = store.list_vaults_for_user(user_id).await.unwrap();
        assert_eq!(user_vaults.len(), 1);
        assert_eq!(user_vaults[0].0.id, vault_id);
        assert_eq!(user_vaults[0].1, VaultRole::Owner);

        // Role check
        let role = store
            .get_vault_member_role(vault_id, user_id)
            .await
            .unwrap();
        assert_eq!(role, Some(VaultRole::Owner));

        // Metadata update
        store
            .update_vault_metadata(vault_id, Some("Updated Name".to_string()))
            .await
            .unwrap();
        let fetched = store.find_vault_by_id(vault_id).await.unwrap().unwrap();
        assert_eq!(fetched.encrypted_name.as_deref(), Some("Updated Name"));

        // Delete vault
        store.delete_vault(vault_id).await.unwrap();
        let active = store.list_vaults_for_user(user_id).await.unwrap();
        assert_eq!(active.len(), 0);
    }

    #[tokio::test]
    async fn test_sync_repository_commit_batch_and_feed() {
        let store = InMemoryStore::new();
        let vault_id = Uuid::new_v4();
        let device_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let user_id = Uuid::new_v4();
        store
            .create_vault(
                &Vault {
                    id: vault_id,
                    tenant_id: Uuid::new_v4(),
                    owner_id: user_id,
                    vault_type: shellumi_server_domain::VaultType::Personal,
                    record_format: None,
                    encrypted_name: None,
                    active_key_epoch: 1,
                    server_sequence: 0,
                    created_at: now,
                    updated_at: now,
                    deleted_at: None,
                },
                &VaultMember {
                    vault_id,
                    user_id,
                    role: VaultRole::Owner,
                    joined_at: now,
                },
            )
            .await
            .unwrap();

        store
            .create_device(&Device {
                id: device_id,
                user_id,
                device_name: "test".into(),
                signing_public_key: "signing".into(),
                agreement_public_key: "agreement".into(),
                created_at: now,
                last_seen_at: None,
                revoked_at: None,
            })
            .await
            .unwrap();

        let req = CommitBatchRequest {
            protocol_version: 1,
            vault_id,
            idempotency_key: "idem-key-1".to_string(),
            base_cursor: None,
            mutations: vec![shellumi_server_protocol::MutationItem {
                object_id: "host-1".to_string(),
                entity_type: "host".to_string(),
                expected_revision: 0,
                device_counter: 1,
                deleted: false,
                key_epoch: 1,
                encrypted_envelope: Some(shellumi_server_protocol::EncryptedEnvelope {
                    format_version: 1,
                    suite: "xchacha20poly1305_argon2id".to_string(),
                    key_epoch: 1,
                    nonce: "abcd".to_string(),
                    ciphertext: "cipher".to_string(),
                    salt: String::new(),
                    kdf_iterations: 0,
                    associated_data: String::new(),
                }),
                device_signature: "sig".to_string(),
            }],
        };

        store
            .apply_commit_batch(vault_id, device_id, &req, "request-hash-1")
            .await
            .unwrap();

        // Idempotency lookup
        let idem = store
            .find_idempotency(vault_id, "idem-key-1")
            .await
            .unwrap();
        assert!(idem.is_some());
        assert_eq!(idem.unwrap().request_hash, "request-hash-1");

        // Record lookup
        let r = store.find_record(vault_id, "host-1").await.unwrap();
        assert!(r.is_some());
        assert_eq!(r.unwrap().current_revision, 1);

        // Changes feed
        let changes = store.get_changes(vault_id, 0, 10).await.unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].object_id, "host-1");
        assert_eq!(changes[0].sequence, 1);
        assert!(store
            .apply_commit_batch(vault_id, device_id, &req, "request-hash-1")
            .await
            .is_ok());
        store
            .add_vault_member(&VaultMember {
                vault_id,
                user_id,
                role: VaultRole::Viewer,
                joined_at: now,
            })
            .await
            .unwrap();
        assert!(matches!(
            store
                .apply_commit_batch(vault_id, device_id, &req, "request-hash-1")
                .await,
            Err(DomainError::PermissionDenied(_))
        ));
        store.remove_vault_member(vault_id, user_id).await.unwrap();
        assert!(matches!(
            store
                .apply_commit_batch(vault_id, device_id, &req, "request-hash-1")
                .await,
            Err(DomainError::NotFound)
        ));
        store
            .add_vault_member(&VaultMember {
                vault_id,
                user_id,
                role: VaultRole::Owner,
                joined_at: now,
            })
            .await
            .unwrap();
        store.revoke_device(device_id, user_id).await.unwrap();
        assert!(matches!(
            store
                .apply_commit_batch(vault_id, device_id, &req, "request-hash-1")
                .await,
            Err(DomainError::DeviceRevoked)
        ));
        assert_eq!(store.get_changes(vault_id, 0, 10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn test_vault_members_and_owner_count_and_removal() {
        let store = InMemoryStore::new();
        let vault_id = Uuid::new_v4();
        let user1 = Uuid::new_v4();
        let user2 = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let member1 = VaultMember {
            vault_id,
            user_id: user1,
            role: VaultRole::Owner,
            joined_at: now,
        };
        let member2 = VaultMember {
            vault_id,
            user_id: user2,
            role: VaultRole::Editor,
            joined_at: now,
        };

        store.add_vault_member(&member1).await.unwrap();
        store.add_vault_member(&member2).await.unwrap();

        assert_eq!(store.count_vault_owners(vault_id).await.unwrap(), 1);
        assert_eq!(store.list_vault_members(vault_id).await.unwrap().len(), 2);

        store.remove_vault_member(vault_id, user2).await.unwrap();
        assert_eq!(store.list_vault_members(vault_id).await.unwrap().len(), 1);
        assert_eq!(store.count_vault_owners(vault_id).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn test_invite_lifecycle_and_lookup() {
        let store = InMemoryStore::new();
        let vault_id = Uuid::new_v4();
        let inviter_id = Uuid::new_v4();
        let invite_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();
        let token_hash = "hash-12345".to_string();

        let invite = VaultInvite {
            id: invite_id,
            vault_id,
            inviter_user_id: inviter_id,
            role: VaultRole::Administrator,
            invite_token_hash: token_hash.clone(),
            recipient_email: Some("alice@example.com".to_string()),
            expires_at: now + 3600,
            accepted_at: None,
            accepted_by_user_id: None,
            revoked_at: None,
            created_at: now,
        };

        store.create_invite(&invite).await.unwrap();

        // Find by hash
        let found = store
            .find_invite_by_hash(&token_hash)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.id, invite_id);
        assert_eq!(found.role, VaultRole::Administrator);

        // List active
        let active = store.list_active_invites(vault_id).await.unwrap();
        assert_eq!(active.len(), 1);

        // Accept invite
        let accepted_by = Uuid::new_v4();
        store
            .accept_invite(invite_id, accepted_by, now + 10)
            .await
            .unwrap();

        let updated = store.find_invite_by_id(invite_id).await.unwrap().unwrap();
        assert_eq!(updated.accepted_by_user_id, Some(accepted_by));

        // Now not in active invites
        let active_after = store.list_active_invites(vault_id).await.unwrap();
        assert_eq!(active_after.len(), 0);
    }

    #[tokio::test]
    async fn test_key_envelope_device_filtering() {
        let store = InMemoryStore::new();
        let vault_id = Uuid::new_v4();
        let device1 = Uuid::new_v4();
        let device2 = Uuid::new_v4();
        let sender = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let env1 = VaultKeyEnvelope {
            vault_id,
            epoch: 1,
            recipient_device_id: device1,
            sender_device_id: sender,
            wrapped_dek: "wrapped-for-d1".to_string(),
            key_agreement_ephemeral_pk: None,
            created_at: now,
        };
        let env2 = VaultKeyEnvelope {
            vault_id,
            epoch: 1,
            recipient_device_id: device2,
            sender_device_id: sender,
            wrapped_dek: "wrapped-for-d2".to_string(),
            key_agreement_ephemeral_pk: None,
            created_at: now,
        };

        store.save_envelopes(&[env1, env2]).await.unwrap();

        // Device 1 fetches only its own
        let d1_envelopes = store
            .get_envelopes_for_device(vault_id, device1, None)
            .await
            .unwrap();
        assert_eq!(d1_envelopes.len(), 1);
        assert_eq!(d1_envelopes[0].wrapped_dek, "wrapped-for-d1");

        // Device 2 fetches only its own
        let d2_envelopes = store
            .get_envelopes_for_device(vault_id, device2, None)
            .await
            .unwrap();
        assert_eq!(d2_envelopes.len(), 1);
        assert_eq!(d2_envelopes[0].wrapped_dek, "wrapped-for-d2");
    }

    #[tokio::test]
    async fn test_audit_repository_hash_chaining() {
        let store = InMemoryStore::new();
        let vault_id = Uuid::new_v4();
        let tenant_id = Uuid::new_v4();
        let actor_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let mut event1 = AuditEvent {
            id: 0,
            vault_id,
            tenant_id,
            actor_user_id: actor_id,
            actor_device_id: None,
            action: "vault.create".to_string(),
            target_type: "vault".to_string(),
            target_id: vault_id.to_string(),
            details: None,
            predecessor_hash: String::new(),
            event_hash: String::new(),
            created_at: now,
        };

        store.append_audit_event(&mut event1).await.unwrap();
        assert_eq!(event1.id, 1);
        assert_eq!(event1.predecessor_hash, GENESIS_AUDIT_HASH);
        assert!(!event1.event_hash.is_empty());

        let mut event2 = AuditEvent {
            id: 0,
            vault_id,
            tenant_id,
            actor_user_id: actor_id,
            actor_device_id: None,
            action: "member.add".to_string(),
            target_type: "user".to_string(),
            target_id: Uuid::new_v4().to_string(),
            details: None,
            predecessor_hash: String::new(),
            event_hash: String::new(),
            created_at: now + 5,
        };

        store.append_audit_event(&mut event2).await.unwrap();
        assert_eq!(event2.id, 2);
        assert_eq!(event2.predecessor_hash, event1.event_hash);
        assert!(!event2.event_hash.is_empty());

        let events = store.list_audit_events(vault_id, 10, 0).await.unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, 1);
        assert_eq!(events[1].id, 2);
    }

    #[tokio::test]
    async fn test_user_list_update_and_session_listing() {
        let store = InMemoryStore::new();
        let user = User {
            id: Uuid::new_v4(),
            username: "admin_user".to_string(),
            email: "admin@example.com".to_string(),
            password_hash: "hash".to_string(),
            created_at: 100,
            updated_at: 100,
            is_active: true,
        };

        store.create_user(&user).await.unwrap();

        let users = store.list_users().await.unwrap();
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "admin_user");

        let mut updated = user.clone();
        updated.is_active = false;
        store.update_user(&updated).await.unwrap();

        let fetched = store.find_user_by_id(user.id).await.unwrap().unwrap();
        assert!(!fetched.is_active);

        let session = Session {
            id: Uuid::new_v4(),
            user_id: user.id,
            device_id: None,
            refresh_token_hash: "session_hash".to_string(),
            created_at: 110,
            expires_at: 1000,
            revoked_at: None,
        };
        store.create_session(&session).await.unwrap();

        let sessions = store.list_sessions_for_user(user.id).await.unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, session.id);
    }

    #[tokio::test]
    async fn test_collab_repository_lifecycle_and_fencing() {
        use shellumi_server_domain::{CollabMode, CollabRole};
        use shellumi_server_protocol::CollabFrameType;

        let store = InMemoryStore::new();
        let session_id = Uuid::new_v4();
        let host_user_id = Uuid::new_v4();
        let host_device_id = Uuid::new_v4();
        let writer_user_id = Uuid::new_v4();
        let writer_device_id = Uuid::new_v4();
        let now = chrono::Utc::now().timestamp();

        let session = CollabSession {
            id: session_id,
            host_user_id,
            host_device_id,
            title: "Test Collab Pairing".to_string(),
            mode: CollabMode::Controllable,
            active_writer_user_id: None,
            active_writer_device_id: None,
            lease_token: 1,
            lease_expires_at: None,
            expires_at: now + 3600,
            terminated_at: None,
            created_at: now,
        };

        let host_participant = CollabParticipant {
            session_id,
            user_id: host_user_id,
            device_id: host_device_id,
            role: CollabRole::Host,
            joined_at: now,
            revoked_at: None,
        };

        store
            .create_collab_session(&session, &host_participant)
            .await
            .unwrap();

        // Check find_collab_session
        let found = store
            .find_collab_session(session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(found.title, "Test Collab Pairing");
        assert_eq!(found.lease_token, 1);

        // Add participant
        let viewer = CollabParticipant {
            session_id,
            user_id: writer_user_id,
            device_id: writer_device_id,
            role: CollabRole::Viewer,
            joined_at: now + 1,
            revoked_at: None,
        };
        store.add_collab_participant(&viewer).await.unwrap();
        assert_eq!(
            store
                .list_collab_participants(session_id)
                .await
                .unwrap()
                .len(),
            2
        );

        // Grant writer lease
        let token2 = store
            .grant_collab_writer_lease(session_id, writer_user_id, writer_device_id, Some(now + 60))
            .await
            .unwrap();
        assert_eq!(token2, 2);

        let after_grant = store
            .find_collab_session(session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_grant.active_writer_user_id, Some(writer_user_id));
        assert_eq!(after_grant.lease_token, 2);

        // Revoke writer lease
        let token3 = store.revoke_collab_writer_lease(session_id).await.unwrap();
        assert_eq!(token3, 3);
        let after_revoke = store
            .find_collab_session(session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_revoke.active_writer_user_id, None);
        assert_eq!(after_revoke.lease_token, 3);

        // Append and read frames
        let frame1 = CollabFrame {
            session_id,
            sequence: 1,
            frame_type: CollabFrameType::Output,
            sender_user_id: host_user_id,
            sender_device_id: host_device_id,
            lease_token: None,
            encrypted_envelope: "cipher1".to_string(),
            created_at: now + 2,
        };
        let frame2 = CollabFrame {
            session_id,
            sequence: 2,
            frame_type: CollabFrameType::Input,
            sender_user_id: writer_user_id,
            sender_device_id: writer_device_id,
            lease_token: Some(2),
            encrypted_envelope: "cipher2".to_string(),
            created_at: now + 3,
        };

        store.append_collab_frame(&frame1).await.unwrap();
        store.append_collab_frame(&frame2).await.unwrap();

        let frames = store.get_collab_frames(session_id, 0, 10).await.unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0].sequence, 1);
        assert_eq!(frames[1].sequence, 2);

        let frames_since_1 = store.get_collab_frames(session_id, 1, 10).await.unwrap();
        assert_eq!(frames_since_1.len(), 1);
        assert_eq!(frames_since_1[0].sequence, 2);

        // Terminate session
        store
            .terminate_collab_session(session_id, now + 10)
            .await
            .unwrap();
        let terminated = store
            .find_collab_session(session_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(terminated.terminated_at, Some(now + 10));
    }

    #[tokio::test]
    async fn test_any_store_delegation_and_readiness() {
        let store = AnyStore::memory();
        assert!(store.is_ready().await);

        let settings = store.get_settings().await.unwrap();
        assert_eq!(settings.schema_version, 1);
        assert!(!settings.bootstrap_consumed);

        let user = User {
            id: Uuid::new_v4(),
            username: "anystore_user".to_string(),
            email: "anystore@example.com".to_string(),
            password_hash: "argon2id_hash".to_string(),
            created_at: 100,
            updated_at: 100,
            is_active: true,
        };
        store.create_user(&user).await.unwrap();
        let fetched = store.find_user_by_id(user.id).await.unwrap().unwrap();
        assert_eq!(fetched.username, "anystore_user");
    }
}
