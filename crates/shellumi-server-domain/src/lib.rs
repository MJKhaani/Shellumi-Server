//! Core domain logic, configuration models, authorization roles, and domain errors.

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("Configuration error: {0}")]
    Configuration(String),

    #[error("Authentication required")]
    Unauthenticated,

    #[error("Invalid credentials")]
    InvalidCredentials,

    #[error("Invalid token: {0}")]
    InvalidToken(String),

    #[error("Token expired")]
    TokenExpired,

    #[error("Token reuse detected")]
    TokenReuseDetected,

    #[error("Bootstrap has already been consumed")]
    BootstrapAlreadyConsumed,

    #[error("Invalid bootstrap token")]
    InvalidBootstrapToken,

    #[error("Device is revoked")]
    DeviceRevoked,

    #[error("Device not found")]
    DeviceNotFound,

    #[error("Invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("Permission denied: {0}")]
    PermissionDenied(String),

    #[error("Resource not found")]
    NotFound,

    #[error("Client record format does not match this vault")]
    VaultRecordFormatMismatch,

    #[error("The writing device needs a current stable team vault key envelope")]
    InitialVaultKeyRequired,

    #[error("This vault already has a key or encrypted records")]
    InitialVaultKeyUnavailable,

    #[error("A different key envelope already exists for this member device and epoch")]
    MemberKeyEnvelopeConflict,

    #[error("This vault requires the stable team key workflow")]
    StableTeamKeyWorkflowRequired,

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Revision conflict for object '{object_id}': expected revision {expected}, current revision {actual}")]
    RevisionConflict {
        object_id: String,
        expected: u64,
        actual: u64,
    },

    #[error(
        "Idempotency conflict for key '{key}': request payload does not match previous commit"
    )]
    IdempotencyConflict { key: String },

    #[error("Invalid signature: {0}")]
    InvalidSignature(String),

    #[error("Vault not found: {0}")]
    VaultNotFound(Uuid),

    #[error("Invitation not found")]
    InviteNotFound,

    #[error("Invitation has expired")]
    InviteExpired,

    #[error("Invitation has already been accepted")]
    InviteAlreadyAccepted,

    #[error("Invitation has been revoked")]
    InviteRevoked,

    #[error("Cannot revoke or demote the last vault owner")]
    CannotRevokeLastOwner,

    #[error("Stale key epoch: active vault epoch is {current}, commit used epoch {provided}")]
    StaleKeyEpoch { current: u32, provided: u32 },

    #[error("Future key epoch: active vault epoch is {current}, commit used epoch {provided}")]
    FutureKeyEpoch { current: u32, provided: u32 },

    #[error("Invalid cursor: {0}")]
    InvalidCursor(String),

    #[error("Vault head changed: expected sequence {expected}, current sequence {actual}")]
    StaleVaultHead { expected: u64, actual: u64 },

    #[error("Cursor has expired")]
    CursorExpired,

    #[error("Device challenge has expired")]
    ChallengeExpired,

    #[error("Invalid device challenge signature or nonce")]
    InvalidChallenge,

    #[error("Unsupported cryptographic suite: {0}")]
    UnsupportedSuite(String),

    #[error("Invalid cryptographic envelope: {0}")]
    InvalidEnvelope(String),

    #[error("Membership has been revoked")]
    MembershipRevoked,

    #[error("Payload too large: limit {limit} bytes, actual {actual} bytes")]
    PayloadTooLarge { limit: usize, actual: usize },

    #[error("Terminal collaboration is disabled on this server")]
    CollabDisabled,

    #[error("Collaboration session not found: {0}")]
    CollabSessionNotFound(Uuid),

    #[error("Collaboration session has expired")]
    CollabSessionExpired,

    #[error("Collaboration session has been terminated")]
    CollabSessionTerminated,

    #[error("Only the active writer holding the current lease may transmit input")]
    NotAuthorizedWriter,

    #[error("Stale lease token: active token is {current}, frame used {provided}")]
    StaleLeaseToken { current: u64, provided: u64 },

    #[error("Participant has been revoked from this session")]
    ParticipantRevoked,

    #[error("Only the session host can execute this operation")]
    NotSessionHost,

    #[error("Invalid input: {0}")]
    InvalidInput(String),

    #[error("Internal server error: {0}")]
    Internal(String),
}

/// Organization role for RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrgRole {
    Owner,
    Admin,
    Member,
}

impl fmt::Display for OrgRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Owner => write!(f, "owner"),
            Self::Admin => write!(f, "admin"),
            Self::Member => write!(f, "member"),
        }
    }
}

/// User domain entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub is_active: bool,
}

/// Organization / Tenant domain entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Organization {
    pub id: Uuid,
    pub name: String,
    pub created_at: i64,
}

/// Organization membership mapping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgMembership {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub role: OrgRole,
    pub created_at: i64,
}

/// Registered client device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_name: String,
    pub signing_public_key: String,
    pub agreement_public_key: String,
    pub created_at: i64,
    pub last_seen_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// User session / refresh token record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub device_id: Option<Uuid>,
    pub refresh_token_hash: String,
    pub expires_at: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

/// Server settings and bootstrap state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSettings {
    pub id: Uuid,
    pub install_id: Uuid,
    pub schema_version: u32,
    pub bootstrap_consumed: bool,
    pub bootstrap_token_hash: Option<String>,
    pub token_signing_key: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

// ---------------------------------------------------------------------------
// Vault & Sync Domain Entities
// ---------------------------------------------------------------------------

/// Role within a vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultRole {
    Viewer = 0,
    Editor = 1,
    Administrator = 2,
    Owner = 3,
}

impl VaultRole {
    pub fn can_write(&self) -> bool {
        matches!(self, Self::Owner | Self::Administrator | Self::Editor)
    }

    pub fn can_admin(&self) -> bool {
        matches!(self, Self::Owner | Self::Administrator)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Administrator => "administrator",
            Self::Owner => "owner",
        }
    }
}

impl fmt::Display for VaultRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Vault type: personal or shared team vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultType {
    Personal,
    Team,
}

impl VaultType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Personal => "personal",
            Self::Team => "team",
        }
    }
}

/// Vault domain entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vault {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub owner_id: Uuid,
    pub vault_type: VaultType,
    #[serde(default)]
    pub record_format: Option<shellumi_server_protocol::VaultRecordFormat>,
    pub encrypted_name: Option<String>,
    pub active_key_epoch: u32,
    pub server_sequence: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub deleted_at: Option<i64>,
}

/// Membership of a user in a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMember {
    pub vault_id: Uuid,
    pub user_id: Uuid,
    pub role: VaultRole,
    pub joined_at: i64,
}

/// Authoritative current state of a synced entity record in a vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub vault_id: Uuid,
    pub object_id: String,
    pub entity_type: String,
    pub current_revision: u64,
    pub key_epoch: u32,
    pub author_device_id: Uuid,
    pub deleted: bool,
    pub encrypted_envelope: Option<String>,
    pub ciphertext_digest: String,
    pub last_server_sequence: u64,
    pub updated_at: i64,
}

/// Append-only entry in a vault's monotonic change feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeLogEntry {
    pub vault_id: Uuid,
    pub sequence: u64,
    pub object_id: String,
    pub entity_type: String,
    pub revision: u64,
    pub deleted: bool,
    pub author_device_id: Uuid,
    pub encrypted_envelope: Option<String>,
    pub ciphertext_digest: String,
    pub created_at: i64,
}

/// Mutation idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationIdempotency {
    pub vault_id: Uuid,
    pub idempotency_key: String,
    pub device_id: Uuid,
    pub request_hash: String,
    pub response_payload: String,
    pub created_at: i64,
}

/// One-time scoped vault invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultInvite {
    pub id: Uuid,
    pub vault_id: Uuid,
    pub inviter_user_id: Uuid,
    pub role: VaultRole,
    pub invite_token_hash: String,
    pub recipient_email: Option<String>,
    pub expires_at: i64,
    pub accepted_at: Option<i64>,
    pub accepted_by_user_id: Option<Uuid>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

/// Client-wrapped Data Encryption Key (DEK) envelope for a recipient device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeyEnvelope {
    pub vault_id: Uuid,
    pub epoch: u32,
    pub recipient_device_id: Uuid,
    pub sender_device_id: Uuid,
    pub wrapped_dek: String,
    pub key_agreement_ephemeral_pk: Option<String>,
    pub created_at: i64,
}

/// Append-only hash-chained audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub vault_id: Uuid,
    pub tenant_id: Uuid,
    pub actor_user_id: Uuid,
    pub actor_device_id: Option<Uuid>,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub details: Option<String>,
    pub predecessor_hash: String,
    pub event_hash: String,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// Live Terminal Collaboration Domain Entities
// ---------------------------------------------------------------------------

/// Collaboration session operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollabMode {
    ReadOnly,
    Controllable,
}

impl CollabMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Controllable => "controllable",
        }
    }
}

impl fmt::Display for CollabMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Role of a participant in a collaboration session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollabRole {
    Host,
    Writer,
    Viewer,
}

impl CollabRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Host => "host",
            Self::Writer => "writer",
            Self::Viewer => "viewer",
        }
    }
}

impl fmt::Display for CollabRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Live terminal collaboration session entity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabSession {
    pub id: Uuid,
    pub host_user_id: Uuid,
    pub host_device_id: Uuid,
    pub title: String,
    pub mode: CollabMode,
    pub active_writer_user_id: Option<Uuid>,
    pub active_writer_device_id: Option<Uuid>,
    pub lease_token: u64,
    pub lease_expires_at: Option<i64>,
    pub expires_at: i64,
    pub terminated_at: Option<i64>,
    pub created_at: i64,
}

/// Participant enrolled in a collaboration session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabParticipant {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub role: CollabRole,
    pub joined_at: i64,
    pub revoked_at: Option<i64>,
}
