//! Strict human-edited configuration.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use nq_helper_sandbox::IsolationLimits;

/// The supported configuration document schema.
pub const CONFIG_SCHEMA: &str = "nq.config.v1";

/// Maximum accepted UTF-8 configuration document size.
pub const MAX_CONFIG_BYTES: usize = 1_048_576;

/// Maximum independently scheduled watcher instances in one daemon.
///
/// Together with the per-launch descriptor cap, this keeps the service's
/// worst-case retained helper descriptors below the packaged `LimitNOFILE`.
pub const MAX_WATCHERS: usize = 32;

/// One strictly parsed configuration and the exact source bytes that produced it.
///
/// Keeping the bytes next to the parsed value lets an operator workflow validate
/// intent once and atomically activate that same document without reopening a
/// mutable pathname.
#[derive(Debug)]
pub struct LoadedConfig {
    config: NqConfig,
    source_path: PathBuf,
    source_identity: ConfigSourceIdentity,
    source_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConfigSourceIdentity {
    device: u64,
    inode: u64,
    mode: u32,
    owner: u32,
    group: u32,
    length: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

/// Complete daemon configuration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NqConfig {
    /// Exact configuration schema identifier.
    pub schema: String,
    /// `SQLite` database path.
    pub database_path: PathBuf,
    /// Exact immediate predecessor seal required before this store can collect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replay_predecessor: Option<String>,
    /// Local daemon API socket.
    #[serde(default = "default_socket_path")]
    pub socket_path: PathBuf,
    /// Directory containing active admission locks.
    pub admissions_dir: PathBuf,
    /// Root for NQ-owned private persistent-helper socket directories.
    #[serde(default = "default_helper_runtime_dir")]
    pub helper_runtime_dir: PathBuf,
    /// Bounded ordinary history and persisted storage-envelope overrides.
    #[serde(default)]
    pub retention: RetentionConfig,
    /// Independently scheduled watcher instances.
    #[serde(default)]
    pub watchers: Vec<WatcherConfig>,
    /// Explicit notification routes. A route names a secret locator; its value
    /// is resolved only at an enabled dispatch boundary and is never stored.
    #[serde(default)]
    pub notification_routes: Vec<NotificationRouteConfig>,
    /// Optional operator-approved escalation document. Absence grants no paging.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_policy: Option<EscalationPolicyConfig>,
    /// Maximum age of an unclaimed intent before delivery degrades (default 120 s).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_claim_timeout_seconds: Option<std::num::NonZeroU16>,
}

/// Exact bytes approved separately from notification-provider credentials.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EscalationPolicyConfig {
    /// Absolute regular-file location, normally beside the routes configuration.
    pub path: PathBuf,
    /// SHA-256 of the exact installed bytes, approved outside the document.
    pub sha256: String,
}

/// Retention policy overrides. Automatic sizing is chosen once and persisted;
/// a restart never silently replaces that envelope with a smaller one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionConfig {
    /// Ordinary completed history availability window; defaults to seven days.
    pub horizon_seconds: u64,
    /// Aggregate byte ceiling override, including main database and auxiliaries.
    pub byte_ceiling: Option<u64>,
    /// Free-space reserve override. Absent uses the larger of 1 GiB and 20% of
    /// filesystem capacity when the first envelope is established.
    pub reserve_bytes: Option<u64>,
    /// Metadata and housekeeping allowance override; automatic default is 64 MiB.
    pub auxiliary_bytes: Option<u64>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            horizon_seconds: 7 * 24 * 60 * 60,
            byte_ceiling: None,
            reserve_bytes: None,
            auxiliary_bytes: None,
        }
    }
}

/// One bounded notification route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NotificationRouteConfig {
    pub reference: String,
    pub transport: NotificationTransportKind,
    /// Environment variable name holding an HTTPS endpoint at dispatch time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_secret_locator: Option<String>,
    /// Environment variable name holding a `PagerDuty` Events API v2 routing
    /// key. It is read only at an enabled dispatch boundary and never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_key_env: Option<String>,
    /// Descriptor-validated local inbox root for the `local_file` transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_inbox_directory: Option<PathBuf>,
    #[serde(default = "default_notification_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_notification_response_bytes")]
    pub max_response_bytes: usize,
    /// Optional canonical Nightshift replay required for owner-minted attention.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nightshift_attention_replay: Option<NightshiftAttentionReplayConfig>,
}

/// Exact local Nightshift implementation and policy admitted for attention replay.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NightshiftAttentionReplayConfig {
    pub executable: PathBuf,
    pub executable_sha256: String,
    pub store_locator: PathBuf,
    pub approved_policy_digest: String,
    pub execution_account: String,
}

/// The closed set of destination projections.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NotificationTransportKind {
    Slack,
    Discord,
    LocalFile,
    /// `PagerDuty` Events API v2 with a fixed endpoint and an environment routing key.
    #[serde(rename = "pagerduty")]
    PagerDuty,
}

fn default_notification_timeout_ms() -> u64 {
    10_000
}
fn default_notification_response_bytes() -> usize {
    32_768
}

/// NQ-owned watcher deployment binding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WatcherConfig {
    /// Stable, operator-chosen instance identifier.
    pub instance_id: String,
    /// Fixed executable and argument vector.
    pub command: CommandConfig,
    /// Helper carrier.
    #[serde(default)]
    pub carrier: Carrier,
    /// Requested compiled profile.
    pub profile: ProfileSelection,
    /// Optional immutable profile-owned verdict policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold_policy: Option<nq_profiles::ThresholdPolicyInput>,
    /// Profile-specific root subject token.
    pub subject: String,
    /// Maximum scope the instance may observe.
    pub scope: ScopeConfig,
    /// Named collection vantage.
    pub vantage: VantageConfig,
    /// Configured capability ceiling.
    #[serde(default)]
    pub capability_ceiling: BTreeSet<String>,
    /// Independent scheduling policy.
    #[serde(default)]
    pub schedule: ScheduleConfig,
    /// Per-request resource limits.
    #[serde(default)]
    pub resources: ResourceLimits,
    /// Optional checkpoint handling.
    #[serde(default)]
    pub checkpoint_policy: CheckpointPolicy,
}

/// Fixed helper command. No shell interpolation is performed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandConfig {
    /// Absolute executable path.
    pub executable: PathBuf,
    /// Fixed arguments following argv[0].
    #[serde(default)]
    pub args: Vec<String>,
    /// Minimal explicit environment additions after sanitization.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Local account name or decimal UID used only for this helper process.
    pub execution_account: String,
    /// Explicit debug-build exception for unprivileged same-identity tests.
    #[serde(default)]
    pub allow_same_identity_in_debug: bool,
    /// Sanitized working directory.
    pub working_directory: PathBuf,
}

/// Helper transport selection.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Carrier {
    /// One request per process over stdin/stdout.
    #[default]
    Stdio,
    /// Supervised persistent request/response helper over a private Unix socket.
    Unix,
}

/// Exact compiled profile selection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileSelection {
    /// Profile identifier.
    pub id: String,
    /// Profile semantic version.
    pub version: u32,
}

/// Profile-controlled scope binding with NQ-owned bounded parameters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    /// Compiled scope vocabulary entry.
    pub kind: String,
    /// Bounded structured scope. V1 profiles conventionally include an `id`
    /// string used for exact correlation.
    pub value: serde_json::Value,
}

/// Profile-controlled vantage binding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VantageConfig {
    /// Compiled vantage vocabulary entry.
    pub kind: String,
    /// Bounded structured vantage parameters.
    pub value: serde_json::Value,
}

/// Per-instance scheduling and deadline policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    /// Collection cadence.
    pub interval_seconds: u64,
    /// Maximum symmetric startup jitter.
    pub jitter_seconds: u64,
    /// Hard request deadline.
    pub deadline_ms: u64,
    /// Initial retry backoff.
    pub retry_backoff_seconds: u64,
    /// Maximum retry backoff.
    pub max_retry_backoff_seconds: u64,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            interval_seconds: 300,
            jitter_seconds: 15,
            deadline_ms: 30_000,
            retry_backoff_seconds: 10,
            max_retry_backoff_seconds: 300,
        }
    }
}

/// Bounds sent to and independently enforced against a helper.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    /// Maximum response frame bytes.
    pub max_response_bytes: usize,
    /// Maximum retained stderr bytes.
    pub max_stderr_bytes: usize,
    /// Maximum observations in a report.
    pub max_observations: usize,
    /// Maximum virtual address space for each helper process.
    pub max_address_space_bytes: u64,
    /// Maximum CPU seconds consumed by each helper process.
    pub max_cpu_seconds: u64,
    /// Maximum processes/threads available to the helper execution account.
    pub max_processes: u64,
    /// Maximum open descriptors available to each helper process.
    pub max_open_files: u64,
    /// Maximum size of any regular file written by a helper process.
    pub max_file_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_response_bytes: 1_048_576,
            max_stderr_bytes: 65_536,
            max_observations: 1_024,
            max_address_space_bytes: 536_870_912,
            max_cpu_seconds: 60,
            max_processes: 32,
            max_open_files: 128,
            max_file_bytes: 67_108_864,
        }
    }
}

impl ResourceLimits {
    pub(crate) fn isolation_limits(&self) -> IsolationLimits {
        IsolationLimits {
            address_space_bytes: self.max_address_space_bytes,
            cpu_seconds: self.max_cpu_seconds,
            processes: self.max_processes,
            open_files: self.max_open_files,
            file_bytes: self.max_file_bytes,
        }
    }
}

/// Checkpoint advancement policy.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointPolicy {
    /// This helper does not use checkpoints.
    #[default]
    Disabled,
    /// Advance only after the corresponding report commits as admitted.
    AdvanceAfterAdmission,
}

/// Configuration parsing or semantic validation failure.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// TOML parsing failed.
    #[error("invalid TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
    /// A semantic constraint failed.
    #[error("invalid configuration at {path}: {message}")]
    Invalid {
        /// Configuration path.
        path: String,
        /// Human-readable explanation.
        message: String,
    },
}

impl LoadedConfig {
    /// Open, bound, parse, and validate one regular configuration file without
    /// following a final symlink. On Linux, an explicit `/proc/self/fd/N`
    /// reference additionally supports an inherited, fully sealed descriptor;
    /// it is not a general symlink exception or permission grant.
    ///
    /// # Errors
    ///
    /// Returns an I/O error for an unsafe or unstable source, invalid UTF-8,
    /// an oversized document, or an invalid configuration.
    pub fn load(path: &Path) -> Result<Self, io::Error> {
        let (source_bytes, source_identity) = read_config_source(path)?;
        let input = std::str::from_utf8(&source_bytes).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("configuration is not UTF-8: {error}"),
            )
        })?;
        let config = NqConfig::from_toml(input)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(Self {
            config,
            source_path: path.to_path_buf(),
            source_identity,
            source_bytes,
        })
    }

    /// Return the strictly parsed configuration value.
    #[must_use]
    pub const fn config(&self) -> &NqConfig {
        &self.config
    }

    /// Return the exact bytes that were parsed and validated.
    #[must_use]
    pub fn source_bytes(&self) -> &[u8] {
        &self.source_bytes
    }

    /// Consume the snapshot and return its parsed configuration.
    #[must_use]
    pub fn into_config(self) -> NqConfig {
        self.config
    }

    /// Verify that the named source still identifies the same file and exact
    /// bytes captured by [`Self::load`].
    ///
    /// Activation remains safe even if the source changes immediately after
    /// this check because callers persist [`Self::source_bytes`], never bytes
    /// reopened from the pathname.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the source is gone, unsafe, oversized, or has
    /// changed since it was parsed.
    pub fn verify_source_unchanged(&self) -> Result<(), io::Error> {
        let (current_bytes, current_identity) = read_config_source(&self.source_path)?;
        if current_identity != self.source_identity || current_bytes != self.source_bytes {
            return Err(io::Error::other(
                "configuration source changed after validation",
            ));
        }
        Ok(())
    }
}

impl NqConfig {
    /// Parse and strictly validate a TOML document.
    ///
    /// # Errors
    ///
    /// Returns a strict TOML shape error or a semantic configuration error.
    pub fn from_toml(input: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(input)?;
        config.validate()?;
        Ok(config)
    }

    /// Parse a configuration file.
    ///
    /// # Errors
    ///
    /// Returns an I/O error or wraps invalid configuration as invalid data.
    pub fn load(path: &Path) -> Result<Self, std::io::Error> {
        LoadedConfig::load(path).map(LoadedConfig::into_config)
    }

    /// Enforce cross-field invariants that TOML shape cannot express.
    ///
    /// # Errors
    ///
    /// Returns the exact configuration path and violated invariant.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema != CONFIG_SCHEMA {
            return Err(invalid("schema", format!("expected {CONFIG_SCHEMA}")));
        }
        if let Some(seal) = &self.replay_predecessor {
            nq_protocol::Sha256Digest::parse(seal.clone()).map_err(|error| {
                invalid("replay_predecessor", error.to_string())
            })?;
        }
        if self.retention.horizon_seconds == 0
            || i64::try_from(self.retention.horizon_seconds)
                .ok()
                .and_then(chrono::TimeDelta::try_seconds)
                .and_then(|duration| chrono::Utc::now().checked_sub_signed(duration))
                .is_none()
        {
            return Err(invalid(
                "retention.horizon_seconds",
                "must be positive and produce a representable retention cutoff",
            ));
        }
        for (name, value) in [
            ("byte_ceiling", self.retention.byte_ceiling),
            ("reserve_bytes", self.retention.reserve_bytes),
            ("auxiliary_bytes", self.retention.auxiliary_bytes),
        ] {
            if value == Some(0) {
                return Err(invalid(
                    format!("retention.{name}"),
                    "must be positive when provided",
                ));
            }
        }
        require_absolute("database_path", &self.database_path)?;
        require_absolute("socket_path", &self.socket_path)?;
        require_absolute("admissions_dir", &self.admissions_dir)?;
        require_absolute("helper_runtime_dir", &self.helper_runtime_dir)?;
        if self.watchers.len() > MAX_WATCHERS {
            return Err(invalid(
                "watchers",
                format!("at most {MAX_WATCHERS} watcher instances are accepted"),
            ));
        }
        let mut route_references = HashSet::new();
        for (index, route) in self.notification_routes.iter().enumerate() {
            let base = format!("notification_routes[{index}]");
            validate_binding_token(&format!("{base}.reference"), &route.reference)?;
            if !route_references.insert(&route.reference) {
                return Err(invalid(
                    format!("{base}.reference"),
                    "duplicate route reference",
                ));
            }
            if route.routing_key_env.is_some()
                && route.transport != NotificationTransportKind::PagerDuty
            {
                return Err(invalid(
                    format!("{base}.routing_key_env"),
                    "is only accepted for a pagerduty route",
                ));
            }
            match route.transport {
                NotificationTransportKind::Slack | NotificationTransportKind::Discord => {
                    let locator = route.endpoint_secret_locator.as_deref().ok_or_else(|| {
                        invalid(
                            format!("{base}.endpoint_secret_locator"),
                            "is required for an HTTPS route",
                        )
                    })?;
                    if !valid_env_key(locator) || locator.len() > 128 || !locator.ends_with("_URL")
                    {
                        return Err(invalid(
                            format!("{base}.endpoint_secret_locator"),
                            "must be a bounded *_URL environment-variable name",
                        ));
                    }
                    if route.local_inbox_directory.is_some() {
                        return Err(invalid(
                            format!("{base}.local_inbox_directory"),
                            "is only accepted for a local_file route",
                        ));
                    }
                }
                NotificationTransportKind::PagerDuty => {
                    let locator = route.routing_key_env.as_deref().ok_or_else(|| {
                        invalid(
                            format!("{base}.routing_key_env"),
                            "is required for a pagerduty route",
                        )
                    })?;
                    if !valid_env_key(locator)
                        || locator.len() > 128
                        || !locator.ends_with("_ROUTING_KEY")
                    {
                        return Err(invalid(
                            format!("{base}.routing_key_env"),
                            "must be a bounded *_ROUTING_KEY environment-variable name",
                        ));
                    }
                    if route.endpoint_secret_locator.is_some() {
                        return Err(invalid(
                            format!("{base}.endpoint_secret_locator"),
                            "is not accepted for a pagerduty route; its endpoint is fixed",
                        ));
                    }
                    if route.local_inbox_directory.is_some() {
                        return Err(invalid(
                            format!("{base}.local_inbox_directory"),
                            "is only accepted for a local_file route",
                        ));
                    }
                }
                NotificationTransportKind::LocalFile => {
                    if route.endpoint_secret_locator.is_some() {
                        return Err(invalid(
                            format!("{base}.endpoint_secret_locator"),
                            "is not accepted for a local_file route",
                        ));
                    }
                    let inbox = route.local_inbox_directory.as_ref().ok_or_else(|| {
                        invalid(
                            format!("{base}.local_inbox_directory"),
                            "is required for a local_file route",
                        )
                    })?;
                    require_absolute(&format!("{base}.local_inbox_directory"), inbox)?;
                }
            }
            if !(100..=60_000).contains(&route.timeout_ms) {
                return Err(invalid(
                    format!("{base}.timeout_ms"),
                    "must be between 100 and 60000",
                ));
            }
            if !(1..=32_768).contains(&route.max_response_bytes) {
                return Err(invalid(
                    format!("{base}.max_response_bytes"),
                    "must be between 1 and 32768",
                ));
            }
            if let Some(replay) = &route.nightshift_attention_replay {
                require_absolute(
                    &format!("{base}.nightshift_attention_replay.executable"),
                    &replay.executable,
                )?;
                require_absolute(
                    &format!("{base}.nightshift_attention_replay.store_locator"),
                    &replay.store_locator,
                )?;
                for (field, value) in [
                    ("executable_sha256", replay.executable_sha256.as_str()),
                    (
                        "approved_policy_digest",
                        replay.approved_policy_digest.as_str(),
                    ),
                ] {
                    if value.len() != 71
                        || !value.starts_with("sha256:")
                        || !value[7..]
                            .bytes()
                            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    {
                        return Err(invalid(
                            format!("{base}.nightshift_attention_replay.{field}"),
                            "must be sha256: followed by 64 lowercase hexadecimal digits",
                        ));
                    }
                }
                validate_binding_token(
                    &format!("{base}.nightshift_attention_replay.execution_account"),
                    &replay.execution_account,
                )?;
            }
        }

        let mut ids = HashSet::new();
        for (index, watcher) in self.watchers.iter().enumerate() {
            let base = format!("watchers[{index}]");
            if watcher.instance_id.is_empty()
                || watcher.instance_id.len() > 128
                || !watcher
                    .instance_id
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
            {
                return Err(invalid(
                    format!("{base}.instance_id"),
                    "must be 1..=128 ASCII identifier characters",
                ));
            }
            if !ids.insert(&watcher.instance_id) {
                return Err(invalid(
                    format!("{base}.instance_id"),
                    "duplicate instance identifier",
                ));
            }
            require_absolute(
                format!("{base}.command.executable"),
                &watcher.command.executable,
            )?;
            require_absolute(
                format!("{base}.command.working_directory"),
                &watcher.command.working_directory,
            )?;
            nq_helper_sandbox::resolve_account(
                &watcher.command.execution_account,
                watcher.command.allow_same_identity_in_debug,
            )
            .map_err(|error| {
                invalid(
                    format!("{base}.command.execution_account"),
                    error.to_string(),
                )
            })?;
            if watcher.command.args.len() > 128
                || watcher
                    .command
                    .args
                    .iter()
                    .any(|argument| argument.len() > 4_096)
            {
                return Err(invalid(
                    format!("{base}.command.args"),
                    "at most 128 arguments of at most 4096 bytes are accepted",
                ));
            }
            if watcher.command.env.len() > 64
                || watcher
                    .command
                    .env
                    .values()
                    .any(|value| value.len() > 4_096)
            {
                return Err(invalid(
                    format!("{base}.command.env"),
                    "at most 64 variables with values of at most 4096 bytes are accepted",
                ));
            }
            if watcher.profile.id.is_empty() || watcher.profile.version == 0 {
                return Err(invalid(
                    format!("{base}.profile"),
                    "invalid profile identity",
                ));
            }
            validate_binding_token(&format!("{base}.subject"), &watcher.subject)?;
            validate_binding_token(&format!("{base}.scope.kind"), &watcher.scope.kind)?;
            validate_binding_token(&format!("{base}.vantage.kind"), &watcher.vantage.kind)?;
            let scope_bytes = serde_json::to_vec(&watcher.scope.value)
                .map_err(|error| invalid(format!("{base}.scope.value"), error.to_string()))?
                .len();
            let vantage_bytes = serde_json::to_vec(&watcher.vantage.value)
                .map_err(|error| invalid(format!("{base}.vantage.value"), error.to_string()))?
                .len();
            if scope_bytes > 65_536 || vantage_bytes > 65_536 {
                return Err(invalid(
                    format!("{base}.scope/vantage"),
                    "binding JSON exceeds 65536 bytes",
                ));
            }
            if let Some(policy) = &watcher.threshold_policy {
                validate_binding_token(&format!("{base}.threshold_policy.id"), &policy.id)?;
                validate_binding_token(
                    &format!("{base}.threshold_policy.version"),
                    &policy.version,
                )?;
                let policy_bytes =
                    nq_protocol::canonical_json_bytes(&policy.value).map_err(|error| {
                        invalid(format!("{base}.threshold_policy.value"), error.to_string())
                    })?;
                if policy_bytes.len() > 65_536 {
                    return Err(invalid(
                        format!("{base}.threshold_policy.value"),
                        "canonical policy exceeds 65536 bytes",
                    ));
                }
                policy
                    .verify_digest()
                    .map_err(|error| invalid(format!("{base}.threshold_policy.digest"), error))?;
            }
            if watcher.schedule.interval_seconds == 0 {
                return Err(invalid(
                    format!("{base}.schedule.interval_seconds"),
                    "must be non-zero",
                ));
            }
            if watcher.schedule.interval_seconds > 31_536_000
                || watcher.schedule.jitter_seconds > watcher.schedule.interval_seconds
            {
                return Err(invalid(
                    format!("{base}.schedule"),
                    "interval is capped at one year and jitter may not exceed interval",
                ));
            }
            if !(10..=3_600_000).contains(&watcher.schedule.deadline_ms) {
                return Err(invalid(
                    format!("{base}.schedule.deadline_ms"),
                    "must be between 10 and 3600000",
                ));
            }
            if watcher.schedule.retry_backoff_seconds > watcher.schedule.max_retry_backoff_seconds {
                return Err(invalid(
                    format!("{base}.schedule"),
                    "initial retry backoff exceeds maximum",
                ));
            }
            if !(256..=16_777_216).contains(&watcher.resources.max_response_bytes) {
                return Err(invalid(
                    format!("{base}.resources.max_response_bytes"),
                    "must be between 256 and 16777216",
                ));
            }
            if watcher.resources.max_stderr_bytes > 1_048_576 {
                return Err(invalid(
                    format!("{base}.resources.max_stderr_bytes"),
                    "must be no greater than 1048576",
                ));
            }
            if !(1..=100_000).contains(&watcher.resources.max_observations) {
                return Err(invalid(
                    format!("{base}.resources.max_observations"),
                    "must be between 1 and 100000",
                ));
            }
            if !(67_108_864..=4_294_967_296).contains(&watcher.resources.max_address_space_bytes) {
                return Err(invalid(
                    format!("{base}.resources.max_address_space_bytes"),
                    "must be between 67108864 and 4294967296",
                ));
            }
            if !(1..=3_600).contains(&watcher.resources.max_cpu_seconds) {
                return Err(invalid(
                    format!("{base}.resources.max_cpu_seconds"),
                    "must be between 1 and 3600",
                ));
            }
            if !(1..=256).contains(&watcher.resources.max_processes) {
                return Err(invalid(
                    format!("{base}.resources.max_processes"),
                    "must be between 1 and 256",
                ));
            }
            if !(64..=1_024).contains(&watcher.resources.max_open_files) {
                return Err(invalid(
                    format!("{base}.resources.max_open_files"),
                    "must be between 64 and 1024",
                ));
            }
            if watcher.resources.max_file_bytes > 1_073_741_824 {
                return Err(invalid(
                    format!("{base}.resources.max_file_bytes"),
                    "must be no greater than 1073741824",
                ));
            }
            for key in watcher.command.env.keys() {
                if !valid_env_key(key)
                    || key.starts_with("LD_")
                    || key.starts_with("DYLD_")
                    || matches!(
                        key.as_str(),
                        "PATH"
                            | "LANG"
                            | "LC_ALL"
                            | "TZ"
                            | "HOME"
                            | "LD_PRELOAD"
                            | "LD_LIBRARY_PATH"
                            | "PYTHONPATH"
                            | "PYTHONHOME"
                            | "PERL5LIB"
                            | "PERL5OPT"
                            | "RUBYLIB"
                            | "RUBYOPT"
                            | "NODE_PATH"
                            | "NODE_OPTIONS"
                            | "BASH_ENV"
                            | "ENV"
                            | "GCONV_PATH"
                            | "GLIBC_TUNABLES"
                            | "LOCPATH"
                            | "JAVA_TOOL_OPTIONS"
                            | "JDK_JAVA_OPTIONS"
                            | "NQ_HELPER_SOCKET"
                            | "NQ_HELPER_INSTANCE_ID"
                    )
                {
                    return Err(invalid(
                        format!("{base}.command.env.{key}"),
                        "unsafe, reserved, or invalid environment key",
                    ));
                }
            }
            if watcher.capability_ceiling.len() > 256 {
                return Err(invalid(
                    format!("{base}.capability_ceiling"),
                    "at most 256 capabilities are accepted",
                ));
            }
            for capability in &watcher.capability_ceiling {
                validate_binding_token(&format!("{base}.capability_ceiling"), capability)?;
            }
        }
        Ok(())
    }

    /// Resolve one configured instance.
    #[must_use]
    pub fn watcher(&self, instance_id: &str) -> Option<&WatcherConfig> {
        self.watchers
            .iter()
            .find(|watcher| watcher.instance_id == instance_id)
    }
}

fn read_config_source(path: &Path) -> Result<(Vec<u8>, ConfigSourceIdentity), io::Error> {
    let mut file = open_config_source(path)?;
    let identity_before = config_source_identity(&file)?;
    if identity_before.length > MAX_CONFIG_BYTES as u64 {
        return Err(config_too_large(identity_before.length));
    }

    let capacity = usize::try_from(identity_before.length)
        .map_err(|_| config_too_large(identity_before.length))?;
    let mut bytes = Vec::with_capacity(capacity);
    (&mut file)
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(config_too_large(bytes.len() as u64));
    }

    let identity_after = config_source_identity(&file)?;
    if identity_before != identity_after || identity_after.length != bytes.len() as u64 {
        return Err(io::Error::other(
            "configuration source changed while it was being read",
        ));
    }
    Ok((bytes, identity_after))
}

fn open_config_source(path: &Path) -> io::Result<File> {
    #[cfg(target_os = "linux")]
    if let Some(number) = path
        .as_os_str()
        .to_str()
        .and_then(|s| s.strip_prefix("/proc/self/fd/"))
    {
        use nix::fcntl::{FcntlArg, SealFlag, fcntl};
        use nix::sys::stat::{SFlag, fstat};
        use std::os::fd::AsRawFd;

        let descriptor: i32 = number.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed configuration reference requires a numeric descriptor",
            )
        })?;
        if descriptor < 3 || number != descriptor.to_string() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sealed configuration reference must be canonical and exclude standard streams",
            ));
        }
        let required = SealFlag::F_SEAL_WRITE
            | SealFlag::F_SEAL_GROW
            | SealFlag::F_SEAL_SHRINK
            | SealFlag::F_SEAL_SEAL;
        let verify_seals = |fd| -> io::Result<()> {
            let seals = fcntl(fd, FcntlArg::F_GET_SEALS).map_err(io::Error::from)?;
            if seals & required.bits() != required.bits() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "configuration descriptor must prohibit writes, growth, shrinkage and seal changes",
                ));
            }
            Ok(())
        };
        // Validate the inherited capability before opening its exact procfs
        // reference. Validate the opened handle again before reading anything;
        // an ordinary file, FIFO or replaced descriptor cannot supply this route.
        let original = fstat(descriptor).map_err(io::Error::from)?;
        if SFlag::from_bits_truncate(original.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "configuration descriptor must be a regular file",
            ));
        }
        verify_seals(descriptor)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)?;
        let opened = config_source_identity(&file)?;
        if opened.device != original.st_dev || opened.inode != original.st_ino {
            return Err(io::Error::other(
                "configuration descriptor changed while opening",
            ));
        }
        verify_seals(file.as_raw_fd())?;
        // Opening the descriptor reference creates an independent offset. The
        // common reader still checks type/size/identity and parses exactly once.
        return Ok(file);
    }
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn config_source_identity(file: &File) -> Result<ConfigSourceIdentity, io::Error> {
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration source must be a regular file",
        ));
    }
    Ok(ConfigSourceIdentity {
        device: metadata.dev(),
        inode: metadata.ino(),
        mode: metadata.mode(),
        owner: metadata.uid(),
        group: metadata.gid(),
        length: metadata.len(),
        modified_seconds: metadata.mtime(),
        modified_nanoseconds: metadata.mtime_nsec(),
        changed_seconds: metadata.ctime(),
        changed_nanoseconds: metadata.ctime_nsec(),
    })
}

fn config_too_large(actual_bytes: u64) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("configuration exceeds the {MAX_CONFIG_BYTES}-byte limit ({actual_bytes} bytes)"),
    )
}

fn invalid(path: impl Into<String>, message: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        path: path.into(),
        message: message.into(),
    }
}

fn require_absolute(path: impl Into<String>, value: &Path) -> Result<(), ConfigError> {
    if value.is_absolute() {
        Ok(())
    } else {
        Err(invalid(path, "must be absolute"))
    }
}

fn valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    matches!(chars.next(), Some(ch) if ch == '_' || ch.is_ascii_alphabetic())
        && chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
}

fn validate_binding_token(path: &str, value: &str) -> Result<(), ConfigError> {
    if value.is_empty()
        || value.len() > 255
        || !value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | ':' | '/' | '@'))
    {
        Err(invalid(path, "invalid controlled vocabulary token"))
    } else {
        Ok(())
    }
}

fn default_socket_path() -> PathBuf {
    PathBuf::from("/run/nq/nqd.sock")
}

fn default_helper_runtime_dir() -> PathBuf {
    PathBuf::from("/run/nq/helpers")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn minimal() -> String {
        format!(
            r#"
schema = "nq.config.v1"
database_path = "/var/lib/nq/nq.db"
admissions_dir = "/var/lib/nq/admissions"

[[watchers]]
instance_id = "host.primary"
subject = "host:local"
scope = {{ kind = "host", value = {{ id = "local" }} }}
vantage = {{ kind = "local", value = {{}} }}
capability_ceiling = ["host.read"]

[watchers.command]
executable = "/usr/lib/nq/nq-host-helper"
args = ["--stdio"]
execution_account = "{}"
allow_same_identity_in_debug = true
working_directory = "/var/empty"

[watchers.profile]
id = "nq.host"
version = 1
"#,
            nix::unistd::geteuid().as_raw()
        )
    }

    #[test]
    fn parses_minimal_strict_config() {
        let config = NqConfig::from_toml(&minimal()).expect("valid config");
        assert_eq!(config.watchers[0].schedule.deadline_ms, 30_000);
        assert_eq!(config.watchers[0].carrier, Carrier::Stdio);
        assert_eq!(config.retention, RetentionConfig::default());
    }

    #[test]
    fn retention_overrides_are_explicit_and_validated() {
        let text = format!(
            "{}\n[retention]\nhorizon_seconds = 86400\nbyte_ceiling = 536870912\nreserve_bytes = 1073741824\nauxiliary_bytes = 67108864\n",
            minimal()
        );
        let config = NqConfig::from_toml(&text).expect("retention overrides");
        assert_eq!(config.retention.horizon_seconds, 86400);
        assert_eq!(config.retention.byte_ceiling, Some(536870912));
        let zero = text.replace("horizon_seconds = 86400", "horizon_seconds = 0");
        assert!(NqConfig::from_toml(&zero).is_err());
        let unknown = format!("{text}\nunknown_retention_option = true");
        assert!(NqConfig::from_toml(&unknown).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let text = format!("{}\nmagic = true", minimal());
        assert!(matches!(
            NqConfig::from_toml(&text),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn rejects_duplicate_instances() {
        let text = format!(
            "{}\n{}",
            minimal(),
            minimal().split("[[watchers]]").nth(1).unwrap()
        );
        assert!(NqConfig::from_toml(&text).is_err());
    }

    #[test]
    fn rejects_more_than_the_proven_watcher_descriptor_budget() {
        let mut config = NqConfig::from_toml(&minimal()).expect("valid config");
        let template = config.watchers[0].clone();
        config.watchers = (0..=MAX_WATCHERS)
            .map(|index| {
                let mut watcher = template.clone();
                watcher.instance_id = format!("host.{index}");
                watcher
            })
            .collect();

        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid { path, message })
                if path == "watchers" && message.contains("at most 32")
        ));
    }

    #[test]
    fn rejects_os_resource_limits_outside_the_compiled_ceiling() {
        let mut config = NqConfig::from_toml(&minimal()).expect("valid config");
        config.watchers[0].resources.max_address_space_bytes = 67_108_863;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid { path, .. })
                if path.ends_with("resources.max_address_space_bytes")
        ));

        let mut config = NqConfig::from_toml(&minimal()).expect("valid config");
        config.watchers[0].resources.max_cpu_seconds = 3_601;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid { path, .. })
                if path.ends_with("resources.max_cpu_seconds")
        ));

        let mut config = NqConfig::from_toml(&minimal()).expect("valid config");
        config.watchers[0].resources.max_processes = 257;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid { path, .. })
                if path.ends_with("resources.max_processes")
        ));

        let mut config = NqConfig::from_toml(&minimal()).expect("valid config");
        config.watchers[0].resources.max_open_files = 63;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid { path, .. })
                if path.ends_with("resources.max_open_files")
        ));

        let mut config = NqConfig::from_toml(&minimal()).expect("valid config");
        config.watchers[0].resources.max_file_bytes = 1_073_741_825;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::Invalid { path, .. })
                if path.ends_with("resources.max_file_bytes")
        ));
    }

    #[test]
    fn rejects_loader_environment_escape() {
        for (key, value) in [
            ("LD_PRELOAD", "/tmp/x.so"),
            ("GLIBC_TUNABLES", "glibc.rtld.nns=8"),
            ("PATH", "/tmp"),
        ] {
            let text = minimal().replace(
                "working_directory = \"/var/empty\"",
                &format!(
                    "working_directory = \"/var/empty\"\n[watchers.command.env]\n{key} = \"{value}\""
                ),
            );
            assert!(NqConfig::from_toml(&text).is_err());
        }
    }

    #[test]
    fn notification_nightshift_replay_binding_is_closed_and_optional() {
        let route = r#"

[[notification_routes]]
reference = "ops.primary"
transport = "slack"
endpoint_secret_locator = "OPS_URL"

[notification_routes.nightshift_attention_replay]
executable = "/usr/local/bin/nightshift"
executable_sha256 = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
store_locator = "/var/lib/nightshift/attention.sqlite"
approved_policy_digest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
execution_account = "nightshift"
"#;
        let configured = NqConfig::from_toml(&(minimal() + route)).expect("closed replay config");
        assert!(
            configured.notification_routes[0]
                .nightshift_attention_replay
                .is_some()
        );

        for bad in [
            route.replace(
                "executable = \"/usr/local/bin/nightshift\"",
                "executable = \"nightshift\"",
            ),
            route.replace(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "sha256:any",
            ),
            route.replace(
                "store_locator = \"/var/lib/nightshift/attention.sqlite\"",
                "store_locator = \"relative.sqlite\"",
            ),
        ] {
            assert!(NqConfig::from_toml(&(minimal() + &bad)).is_err());
        }
        assert!(
            NqConfig::from_toml(&minimal())
                .expect("route remains optional")
                .notification_routes
                .is_empty()
        );
    }

    #[test]
    fn local_file_notification_route_requires_only_a_bounded_absolute_directory() {
        let route = r#"

[[notification_routes]]
reference = "local.ops"
transport = "local_file"
local_inbox_directory = "/var/lib/nq/inbox"
timeout_ms = 10000
max_response_bytes = 1024
"#;
        let configured = NqConfig::from_toml(&(minimal() + route)).expect("local route config");
        assert_eq!(
            configured.notification_routes[0].transport,
            NotificationTransportKind::LocalFile
        );
        assert!(
            configured.notification_routes[0]
                .endpoint_secret_locator
                .is_none()
        );

        let invalid = route.replace(
            "local_inbox_directory = \"/var/lib/nq/inbox\"",
            "endpoint_secret_locator = \"NQ_LOCAL_URL\"\nlocal_inbox_directory = \"/var/lib/nq/inbox\"",
        );
        assert!(NqConfig::from_toml(&(minimal() + &invalid)).is_err());
        assert!(
            NqConfig::from_toml(
                &(minimal() + &route.replace("reference = \"local.ops\"", "reference = \"\""))
            )
            .is_err()
        );
        assert!(
            NqConfig::from_toml(
                &(minimal()
                    + &route.replace(
                        "local_inbox_directory = \"/var/lib/nq/inbox\"",
                        "local_inbox_directory = \"relative-inbox\"",
                    ))
            )
            .is_err()
        );
    }

    #[test]
    fn pagerduty_route_requires_a_routing_key_locator_and_fixed_endpoint() {
        let route = r#"

[[notification_routes]]
reference = "pagerduty-test"
transport = "pagerduty"
routing_key_env = "NQ_PAGERDUTY_TEST_ROUTING_KEY"
"#;
        let configured = NqConfig::from_toml(&(minimal() + route)).expect("pagerduty route");
        assert_eq!(
            configured.notification_routes[0].transport,
            NotificationTransportKind::PagerDuty
        );
        for bad in [
            route.replace(
                "routing_key_env = \"NQ_PAGERDUTY_TEST_ROUTING_KEY\"",
                "",
            ),
            route.replace("_ROUTING_KEY\"", "_KEY\""),
            route.replace("NQ_PAGERDUTY_TEST_ROUTING_KEY", "nq-lower_ROUTING_KEY"),
            route.replace(
                "routing_key_env = \"NQ_PAGERDUTY_TEST_ROUTING_KEY\"",
                "routing_key_env = \"NQ_PAGERDUTY_TEST_ROUTING_KEY\"\nendpoint_secret_locator = \"NQ_PD_URL\"",
            ),
            route.replace(
                "routing_key_env = \"NQ_PAGERDUTY_TEST_ROUTING_KEY\"",
                "routing_key_env = \"NQ_PAGERDUTY_TEST_ROUTING_KEY\"\nlocal_inbox_directory = \"/var/lib/nq/inbox\"",
            ),
            route.replace("transport = \"pagerduty\"", "transport = \"slack\"\nendpoint_secret_locator = \"NQ_OPS_URL\""),
        ] {
            assert!(NqConfig::from_toml(&(minimal() + &bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn loaded_config_retains_exact_validated_bytes_and_detects_mutation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("candidate.toml");
        let source = minimal();
        std::fs::write(&path, &source).expect("write candidate");

        let loaded = LoadedConfig::load(&path).expect("load candidate snapshot");
        assert_eq!(loaded.source_bytes(), source.as_bytes());
        assert_eq!(loaded.config().schema, CONFIG_SCHEMA);

        std::fs::write(&path, b"unvalidated = true\n").expect("mutate candidate");
        let error = loaded
            .verify_source_unchanged()
            .expect_err("mutated candidate must be rejected");
        assert!(error.to_string().contains("changed after validation"));
        assert_eq!(loaded.source_bytes(), source.as_bytes());
    }

    #[cfg(target_os = "linux")]
    fn sealed_config_file(bytes: &[u8], seal: bool) -> File {
        use nix::fcntl::{FcntlArg, SealFlag, fcntl};
        use nix::sys::memfd::{MemFdCreateFlag, memfd_create};
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let descriptor = memfd_create(c"nq-config-test", MemFdCreateFlag::MFD_ALLOW_SEALING)
            .expect("create local config memfd");
        let mut file = File::from(descriptor);
        file.write_all(bytes).expect("write config");
        if seal {
            let seals = SealFlag::F_SEAL_WRITE
                | SealFlag::F_SEAL_GROW
                | SealFlag::F_SEAL_SHRINK
                | SealFlag::F_SEAL_SEAL;
            fcntl(file.as_raw_fd(), FcntlArg::F_ADD_SEALS(seals)).expect("seal config");
        }
        file
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sealed_descriptor_config_reads_exact_bytes_independently_of_offset() {
        use std::os::fd::AsRawFd;
        let source = minimal();
        let file = sealed_config_file(source.as_bytes(), true);
        // Writer offset is at EOF; the config loader must start at byte zero.
        let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
        let loaded = LoadedConfig::load(&path).expect("read sealed configuration");
        assert_eq!(loaded.source_bytes(), source.as_bytes());
        assert_eq!(loaded.config(), &NqConfig::from_toml(&source).unwrap());
        loaded
            .verify_source_unchanged()
            .expect("same sealed descriptor");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn descriptor_config_refuses_unsealed_ordinary_nonregular_and_invalid_handles() {
        use std::os::fd::AsRawFd;
        let unsealed = sealed_config_file(minimal().as_bytes(), false);
        let ordinary = tempfile::tempfile().unwrap();
        let (read_pipe, _write_pipe) = nix::unistd::pipe().unwrap();
        for descriptor in [
            unsealed.as_raw_fd(),
            ordinary.as_raw_fd(),
            read_pipe.as_raw_fd(),
            i32::MAX,
        ] {
            assert!(LoadedConfig::load(Path::new(&format!("/proc/self/fd/{descriptor}"))).is_err());
        }
        for name in ["0", "01", "-1", "3/../3", "invalid"] {
            assert!(LoadedConfig::load(Path::new(&format!("/proc/self/fd/{name}"))).is_err());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn sealed_descriptor_config_keeps_size_and_parse_limits() {
        use std::os::fd::AsRawFd;
        for bytes in [
            vec![b' '; MAX_CONFIG_BYTES + 1],
            b"schema =".to_vec(),
            vec![0xff],
        ] {
            let file = sealed_config_file(&bytes, true);
            let path = PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()));
            assert!(LoadedConfig::load(&path).is_err());
        }
        // A named symlink to a valid sealed descriptor is still not an explicit
        // descriptor reference and must retain ordinary final-symlink refusal.
        let file = sealed_config_file(minimal().as_bytes(), true);
        let directory = tempfile::tempdir().unwrap();
        let alias = directory.path().join("config.toml");
        symlink(format!("/proc/self/fd/{}", file.as_raw_fd()), &alias).unwrap();
        assert!(LoadedConfig::load(&alias).is_err());
    }

    #[test]
    fn loaded_config_detects_path_replacement_even_with_identical_bytes() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let path = directory.path().join("candidate.toml");
        let retained = directory.path().join("retained.toml");
        let source = minimal();
        std::fs::write(&path, &source).expect("write candidate");
        let loaded = LoadedConfig::load(&path).expect("load candidate snapshot");

        std::fs::rename(&path, &retained).expect("retain original inode");
        std::fs::write(&path, &source).expect("replace with same bytes");
        let error = loaded
            .verify_source_unchanged()
            .expect_err("replacement inode must be rejected");
        assert!(error.to_string().contains("changed after validation"));
    }

    #[test]
    fn file_loader_rejects_symlinks_and_oversized_documents() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let target = directory.path().join("target.toml");
        let link = directory.path().join("candidate.toml");
        std::fs::write(&target, minimal()).expect("write target");
        symlink(&target, &link).expect("create candidate symlink");
        assert!(
            LoadedConfig::load(&link).is_err(),
            "a candidate final symlink must not be followed"
        );

        let oversized = directory.path().join("oversized.toml");
        std::fs::write(&oversized, vec![b' '; MAX_CONFIG_BYTES + 1])
            .expect("write oversized candidate");
        let error = LoadedConfig::load(&oversized).expect_err("oversized input must fail");
        assert!(error.to_string().contains("byte limit"));
    }
}
