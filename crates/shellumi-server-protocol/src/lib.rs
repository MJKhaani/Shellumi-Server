//! Protocol definitions, DTOs, versioning, and wire formats for Shellumi Server.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Current wire protocol version.
pub const CURRENT_PROTOCOL_VERSION: u32 = 1;

/// Minimum supported wire protocol version.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

/// Health response payload for `/health/live` and `/health/ready`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Server capabilities response payload for `/api/v1/capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesResponse {
    pub server_instance_id: Uuid,
    pub server_version: String,
    pub protocol_version: u32,
    pub min_protocol_version: u32,
    pub supported_features: Vec<String>,
    pub supported_e2ee_suites: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub websocket: Option<WebSocketCapability>,
    pub limits: ServerLimits,
}

/// WebSocket capability configuration advertised by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebSocketCapability {
    pub endpoint: String,
    pub heartbeat_seconds: u64,
}

/// Bounded limits advertised by the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerLimits {
    pub max_request_bytes: usize,
    pub max_record_bytes: usize,
    pub max_mutations_per_commit: usize,
    #[serde(default = "default_max_change_page")]
    pub max_change_page: usize,
}

fn default_max_change_page() -> usize {
    500
}

/// Standard machine-readable error response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error_code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

// ---------------------------------------------------------------------------
// Authentication & Bootstrap DTOs
// ---------------------------------------------------------------------------

/// Request payload for one-time first-run bootstrap (`POST /api/v1/bootstrap`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapRequest {
    pub admin_username: String,
    pub admin_email: String,
    pub admin_password: String,
    pub org_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bootstrap_token: Option<String>,
}

/// Response payload for successful bootstrap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapResponse {
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

/// Request payload for user login (`POST /api/v1/auth/login`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub identifier: String,
    pub password: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
}

/// Response payload for successful login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginResponse {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

/// Request payload for token refresh (`POST /api/v1/auth/refresh`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenRequest {
    pub refresh_token: String,
}

/// Response payload for refreshed tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshTokenResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

/// Request payload for logout (`POST /api/v1/auth/logout`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogoutRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// Summary of an organization membership for user info.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserOrgSummary {
    pub org_id: Uuid,
    pub org_name: String,
    pub role: String,
}

/// Response payload for current authenticated user (`GET /api/v1/me`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeResponse {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub organizations: Vec<UserOrgSummary>,
}

// ---------------------------------------------------------------------------
// Device Management DTOs
// ---------------------------------------------------------------------------

/// Request for a device enrollment challenge (`POST /api/v1/devices/challenge`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DeviceChallengeRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_id: Option<Uuid>,
}

/// Response containing a cryptographic challenge nonce for device enrollment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceChallengeResponse {
    pub challenge: String,
    pub expires_at: i64,
}

/// Request payload for registering a new client device (`POST /api/v1/devices`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterDeviceRequest {
    pub device_name: String,
    pub signing_public_key: String,
    pub agreement_public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_signature: Option<String>,
}

/// Device representation returned by device management endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceResponse {
    pub device_id: Uuid,
    pub user_id: Uuid,
    pub device_name: String,
    pub signing_public_key: String,
    pub agreement_public_key: String,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

// ---------------------------------------------------------------------------
// Vault & Synchronization DTOs
// ---------------------------------------------------------------------------

fn default_format_version() -> u32 {
    1
}

fn default_suite() -> String {
    "aes256gcm_dek_v1".to_string()
}

/// Client-sealed authenticated ciphertext envelope supporting both direct-DEK and recovery suites.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    #[serde(default = "default_format_version")]
    pub format_version: u32,
    #[serde(default = "default_suite")]
    pub suite: String,
    #[serde(default)]
    pub key_epoch: u32,
    #[serde(default)]
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
    #[serde(default)]
    pub associated_data: String,
    #[serde(default)]
    pub kdf_iterations: u32,
}

fn default_vault_type() -> String {
    "personal".to_string()
}

/// Capability advertised by servers that enforce an immutable vault record format.
pub const VAULT_RECORD_FORMAT_FENCE_V1: &str = "vault_record_format_fence_v1";
/// Fenced commits require an exact optimistic precondition on the vault head.
pub const VAULT_HEAD_CAS_V1: &str = "vault_head_cas_v1";
/// A fresh stable-team vault can register one device-signed epoch-one wrap.
pub const STABLE_TEAM_KEY_BOOTSTRAP_V1: &str = "stable_team_key_bootstrap_v1";
/// Signed append-only grants for enrolled member devices in stable team vaults.
pub const STABLE_TEAM_MEMBER_KEY_V1: &str = "stable_team_member_key_v1";
/// Request header that acknowledges the vault's opt-in record format.
pub const RECORD_FORMAT_HEADER: &str = "x-shellumi-record-format";
pub const GROUP_GRAPH_ENTITY_V1: &str = "group_graph_v1";

/// Optional record format inside the existing v1 HTTP transport. Absence is legacy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultRecordFormat {
    StableGroupGraphV1,
}

impl VaultRecordFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StableGroupGraphV1 => "stable_group_graph_v1",
        }
    }
}

/// Request payload for creating a new vault (`POST /api/v1/vaults`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateVaultRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_name: Option<String>,
    #[serde(default = "default_vault_type")]
    pub vault_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_format: Option<VaultRecordFormat>,
}

/// Request payload for updating vault metadata (`PATCH /api/v1/vaults/{id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateVaultRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_name: Option<String>,
}

/// Representation of a vault returned by API endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultResponse {
    pub vault_id: Uuid,
    pub tenant_id: Uuid,
    pub owner_id: Uuid,
    pub vault_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_format: Option<VaultRecordFormat>,
    pub encrypted_name: Option<String>,
    pub active_key_epoch: u32,
    pub server_sequence: u64,
    pub role: String,
    pub created_at: i64,
    pub updated_at: i64,
}

/// List of vaults accessible to the authenticated user (`GET /api/v1/vaults`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultListResponse {
    pub vaults: Vec<VaultResponse>,
}

/// A single mutation item in a commit batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationItem {
    pub object_id: String,
    pub entity_type: String,
    pub expected_revision: u64,
    pub deleted: bool,
    pub key_epoch: u32,
    pub device_counter: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_envelope: Option<EncryptedEnvelope>,
    pub device_signature: String,
}

/// Batch commit request (`POST /api/v1/vaults/{id}/commits`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitBatchRequest {
    pub protocol_version: u32,
    pub vault_id: Uuid,
    pub idempotency_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_cursor: Option<String>,
    pub mutations: Vec<MutationItem>,
}

/// Acknowledged mutation result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MutationAck {
    pub object_id: String,
    pub assigned_revision: u64,
    pub server_sequence: u64,
    pub deleted: bool,
}

/// Response payload for a committed mutation batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitBatchResponse {
    pub vault_id: Uuid,
    pub commit_sequence: u64,
    pub next_cursor: String,
    pub applied: Vec<MutationAck>,
}

/// An entry in a change feed or snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncChangeItem {
    pub sequence: u64,
    pub object_id: String,
    pub entity_type: String,
    pub revision: u64,
    pub deleted: bool,
    pub author_device_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_envelope: Option<EncryptedEnvelope>,
    pub updated_at: i64,
}

/// Paginated delta feed response (`GET /api/v1/vaults/{id}/changes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeFeedResponse {
    pub vault_id: Uuid,
    pub latest_sequence: u64,
    pub next_cursor: String,
    pub has_more: bool,
    pub records: Vec<SyncChangeItem>,
}

/// Full vault recovery snapshot (`GET /api/v1/vaults/{id}/snapshots/{revision}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotResponse {
    pub vault_id: Uuid,
    pub server_sequence: u64,
    pub records: Vec<SyncChangeItem>,
}

// ---------------------------------------------------------------------------
// Team Collaboration, Invites, Key Envelopes & Audit DTOs
// ---------------------------------------------------------------------------

/// Representation of a vault member.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMemberResponse {
    pub vault_id: Uuid,
    pub user_id: Uuid,
    pub username: String,
    pub role: String,
    pub joined_at: i64,
}

/// List of members in a vault (`GET /api/v1/vaults/{id}/members`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMemberListResponse {
    pub members: Vec<VaultMemberResponse>,
}

/// Request to add or update a member's role (`POST /api/v1/vaults/{id}/members`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddVaultMemberRequest {
    pub user_id: Uuid,
    pub role: String,
}

/// Request to create a scoped invitation (`POST /api/v1/vaults/{id}/invites`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateInviteRequest {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Representation of an invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteResponse {
    pub invite_id: Uuid,
    pub vault_id: Uuid,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_email: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
}

/// List of invitations (`GET /api/v1/vaults/{id}/invites`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteListResponse {
    pub invites: Vec<InviteResponse>,
}

/// Request to accept an invitation (`POST /api/v1/invites/accept`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptInviteRequest {
    pub invite_token: String,
}

/// Response payload for accepted invitation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptInviteResponse {
    pub vault_id: Uuid,
    pub role: String,
}

/// Item representing a wrapped DEK for a recipient device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEnvelopeItem {
    pub recipient_device_id: Uuid,
    pub wrapped_dek: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_agreement_ephemeral_pk: Option<String>,
}

/// The calling device is the sender and recipient; epoch is fixed to one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InitializeTeamVaultKeyRequest {
    pub wrapped_dek: String,
    pub ephemeral_public_key: String,
    pub device_signature: String,
}

/// Explicit append-only key grant for one member device at the active epoch.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantMemberDeviceKeyRequest {
    pub epoch: u32,
    pub recipient_device_id: Uuid,
    pub wrapped_dek: String,
    pub ephemeral_public_key: String,
    pub device_signature: String,
}

/// Acknowledges the exact scope of the stored member-device key grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantMemberDeviceKeyResponse {
    pub vault_id: Uuid,
    pub epoch: u32,
    pub recipient_device_id: Uuid,
}

/// Request to publish wrapped key envelopes (`POST /api/v1/vaults/{id}/keys/envelopes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishKeyEnvelopesRequest {
    pub epoch: u32,
    pub envelopes: Vec<KeyEnvelopeItem>,
}

/// Representation of a stored key envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEnvelopeResponse {
    pub vault_id: Uuid,
    pub epoch: u32,
    pub recipient_device_id: Uuid,
    pub sender_device_id: Uuid,
    pub wrapped_dek: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_agreement_ephemeral_pk: Option<String>,
    pub created_at: i64,
}

/// List of key envelopes for the calling device (`GET /api/v1/vaults/{id}/keys/envelopes`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEnvelopeListResponse {
    pub envelopes: Vec<KeyEnvelopeResponse>,
}

/// Request to rotate key epoch (`POST /api/v1/vaults/{id}/keys/epochs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeyEpochRequest {
    pub new_epoch: u32,
    pub envelopes: Vec<KeyEnvelopeItem>,
}

/// Response for rotated key epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotateKeyEpochResponse {
    pub vault_id: Uuid,
    pub active_key_epoch: u32,
    pub enrolled_envelopes: usize,
}

/// Authorized member device capable of receiving wrapped DEKs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientDeviceResponse {
    pub device_id: Uuid,
    pub user_id: Uuid,
    pub device_name: String,
    pub agreement_public_key: String,
    pub key_fingerprint: String,
}

/// List of recipient devices for a vault (`GET /api/v1/vaults/{id}/recipient-devices`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipientDevicesResponse {
    pub vault_id: Uuid,
    pub devices: Vec<RecipientDeviceResponse>,
}

/// Representation of an audit event (`GET /api/v1/vaults/{id}/audit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventResponse {
    pub id: i64,
    pub vault_id: Uuid,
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

/// List of audit events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogResponse {
    pub vault_id: Uuid,
    pub events: Vec<AuditEventResponse>,
}

// ---------------------------------------------------------------------------
// Live Terminal Collaboration DTOs
// ---------------------------------------------------------------------------

/// Request payload to create a new collaboration session (`POST /api/v1/collab/sessions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCollabSessionRequest {
    pub title: String,
    pub mode: String, // "read_only" or "controllable"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Representation of a collaboration session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabSessionResponse {
    pub session_id: Uuid,
    pub host_user_id: Uuid,
    pub host_device_id: Uuid,
    pub title: String,
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_writer_user_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_writer_device_id: Option<Uuid>,
    pub lease_token: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_expires_at: Option<i64>,
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminated_at: Option<i64>,
    pub created_at: i64,
}

/// List of collaboration sessions (`GET /api/v1/collab/sessions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabSessionListResponse {
    pub sessions: Vec<CollabSessionResponse>,
}

/// Representation of a participant in a collaboration session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabParticipantResponse {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub role: String,
    pub joined_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

/// List of participants (`GET /api/v1/collab/sessions/{id}/participants`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabParticipantListResponse {
    pub participants: Vec<CollabParticipantResponse>,
}

/// Request to join or enroll a participant in a session (`POST /api/v1/collab/sessions/{id}/participants`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollParticipantRequest {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub role: String, // "writer" or "viewer"
}

/// Request to grant write control to a participant (`POST /api/v1/collab/sessions/{id}/control/grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantControlRequest {
    pub target_user_id: Uuid,
    pub target_device_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Types of collaboration frames forwarded across the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollabFrameType {
    Output,         // Host -> Viewers (terminal PTY output)
    Input,          // Writer -> Host (keystrokes / PTY input)
    Signal,         // Host <-> Participant key exchange / handshake
    ControlGranted, // Control grant notice
    ControlRevoked, // Control revoke notice
    Terminated,     // Session termination notice
}

impl CollabFrameType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Output => "output",
            Self::Input => "input",
            Self::Signal => "signal",
            Self::ControlGranted => "control_granted",
            Self::ControlRevoked => "control_revoked",
            Self::Terminated => "terminated",
        }
    }
}

/// Monotonically sequenced, client-encrypted collaboration frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabFrame {
    pub session_id: Uuid,
    pub sequence: u64,
    pub frame_type: CollabFrameType,
    pub sender_user_id: Uuid,
    pub sender_device_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<u64>,
    pub encrypted_envelope: String, // Opaque client-sealed ciphertext
    pub created_at: i64,
}

/// Request to submit an encrypted frame to the relay (`POST /api/v1/collab/sessions/{id}/frames`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendCollabFrameRequest {
    pub frame_type: CollabFrameType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<u64>,
    pub encrypted_envelope: String,
}

/// Query parameters for polling frames (`GET /api/v1/collab/sessions/{id}/poll`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CollabPollQuery {
    pub since_sequence: Option<u64>,
    pub limit: Option<usize>,
}

/// Response payload for polled frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollabPollResponse {
    pub frames: Vec<CollabFrame>,
    pub latest_sequence: u64,
}

// ---------------------------------------------------------------------------
// WebSocket Live Notification DTOs (`/api/v1/events/ws`)
// ---------------------------------------------------------------------------

/// Per-vault durable high-watermark reported on subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultWatermark {
    pub vault_id: Uuid,
    #[serde(alias = "current_sequence")]
    pub latest_sequence: u64,
}

/// Client-to-server WebSocket messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action")]
pub enum WsClientMessage {
    #[serde(rename = "subscribe")]
    Subscribe {
        request_id: String,
        vault_ids: Vec<Uuid>,
    },
    #[serde(rename = "unsubscribe")]
    Unsubscribe {
        request_id: String,
        vault_ids: Vec<Uuid>,
    },
    #[serde(rename = "ping")]
    Ping,
}

/// Server-to-client WebSocket notification messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event")]
pub enum WsServerMessage {
    #[serde(rename = "subscribed")]
    Subscribed {
        request_id: String,
        vaults: Vec<VaultWatermark>,
    },
    #[serde(rename = "vault.changed")]
    VaultChanged {
        vault_id: Uuid,
        latest_sequence: u64,
        notification_id: Uuid,
    },
    #[serde(rename = "vault.key_rotated")]
    VaultKeyRotated {
        vault_id: Uuid,
        #[serde(rename = "epoch", alias = "key_epoch")]
        epoch: u32,
        notification_id: Uuid,
    },
    #[serde(rename = "vault.access_revoked")]
    VaultAccessRevoked {
        vault_id: Uuid,
        notification_id: Uuid,
    },
    #[serde(rename = "error")]
    Error {
        #[serde(rename = "code", alias = "error_code")]
        code: String,
        message: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    #[serde(rename = "pong")]
    Pong,
}
