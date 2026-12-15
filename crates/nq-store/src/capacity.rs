//! Conservative SQLite capacity admission. Callers serialize admission through
//! transaction completion and use the same policy for every writable entrypoint.

use crate::StoreError;
use nix::sys::resource::{getrlimit, Resource, RLIM_INFINITY};
use nix::sys::statvfs::statvfs;
use rusqlite::{config::DbConfig, Connection};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Requested history duration; capacity refusal never reduces this duration.
pub const DEFAULT_HORIZON_SECONDS: u64 = 7 * 24 * 60 * 60;
// Includes an explicit allowance for SQLite SHM, validation/envelope sidecars,
// filesystem allocation rounding and simultaneous sidecar replacement.
const FIXED_ALLOWANCE: u64 = 4 * 1024 * 1024;
const MIN_PAGES: u64 = 256;
// Bundled SQLite sqlite3SectorSize() clamps every VFS result to 65536
// (sqlite3.c MAX_SECTOR_SIZE). FULL commits may repeat the final WAL
// frame until the next sector boundary; do not assume powersafe overwrite.
const MAX_SQLITE_SECTOR_BYTES: u64 = 65_536;
const SHM_REGION_BYTES: u64 = 32_768;
const SHM_FRAMES_PER_REGION: u64 = 4096;
// Bundled WALINDEX_HDR_SIZE consumes 34 page-map entries in the first
// region (sqlite3.c HASHTABLE_NPAGE_ONE=4062); later regions hold 4096.
const SHM_FIRST_REGION_FRAMES: u64 = 4062;

/// Operator intent, persisted together with the effective envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CapacityPolicy {
    /// History duration, independent of available capacity.
    pub horizon_seconds: u64,
    /// Explicit aggregate ceiling; absent means capacity minus reserve.
    pub byte_ceiling: Option<u64>,
    /// Free filesystem bytes that this store must leave unallocated.
    pub reserve_bytes: u64,
    /// Whether explicit restore may resolve the reserve on its new filesystem.
    /// Ordinary reopen always keeps the recorded effective reserve.
    pub reserve_is_automatic: bool,
    /// Additional admitted sidecars or maintenance allocations.
    pub auxiliary_bytes: u64,
}

/// An actual filesystem and process file-limit observation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapacityObservation {
    /// Device identity of the store directory.
    pub device: u64,
    /// Bytes currently available to this execution identity.
    pub available_bytes: u64,
    /// Total destination filesystem bytes.
    pub total_bytes: u64,
    /// Unallocated inodes available to this execution identity.
    pub available_inodes: u64,
    /// Applicable soft per-file limit; None denotes unlimited.
    pub file_limit_bytes: Option<u64>,
    /// Existing store main/WAL/SHM/journal and housekeeping allocated or logical bytes.
    pub occupied_bytes: u64,
    /// Exact known housekeeping paths and surviving owned temporary sidecars.
    pub auxiliary_occupied_bytes: u64,
}

/// A resource refusal: the envelope, reserve, inodes or per-file limit do not
/// admit the operation now. Callers may retry later; nothing was written.
fn refusal(message: impl Into<String>) -> StoreError {
    StoreError::Refused(crate::Refusal::Capacity(message.into()))
}

fn explain_capacity_refusal(
    error: StoreError,
    policy: &CapacityPolicy,
    available_bytes: u64,
    required_allocation: Option<u64>,
    inherited: bool,
) -> StoreError {
    let StoreError::Refused(crate::Refusal::Capacity(message)) = error else {
        return error;
    };
    let policy_source = match (inherited, policy.reserve_is_automatic) {
        (true, true) => "inherited from the source store (automatic)",
        (true, false) => "inherited from the source store (explicit)",
        (false, true) => "automatic",
        (false, false) => "explicit",
    };
    let allocation =
        required_allocation.map_or_else(|| "unknown".into(), |bytes| format!("{bytes} bytes"));
    refusal(format!(
        "{message}, effective reserve {} bytes, available {available_bytes} bytes, required allocation {allocation}, policy source: {policy_source}",
        policy.reserve_bytes,
    ))
}

/// Another reader or writer prevents the bounded write path right now.
fn contention(message: impl Into<String>) -> StoreError {
    StoreError::Refused(crate::Refusal::Contention(message.into()))
}

/// A persisted envelope or store file that cannot be honoured at all: a
/// configuration or integrity fault, not a transient refusal.
fn envelope_fault(message: impl Into<String>) -> StoreError {
    StoreError::Invariant(format!("capacity refused: {}", message.into()))
}

fn add(left: u64, right: u64) -> Result<u64, StoreError> {
    left.checked_add(right)
        .ok_or_else(|| refusal("byte arithmetic overflow"))
}

/// Observe the destination without opening SQLite or performing a write.
pub fn observe(path: &Path) -> Result<CapacityObservation, StoreError> {
    let parent = path
        .parent()
        .ok_or_else(|| refusal("database has no parent"))?;
    let fs = statvfs(parent).map_err(|error| refusal(error.to_string()))?;
    let (limit, _) =
        getrlimit(Resource::RLIMIT_FSIZE).map_err(|error| refusal(error.to_string()))?;
    let available_bytes = fs
        .blocks_available()
        .checked_mul(fs.fragment_size())
        .ok_or_else(|| refusal("filesystem capacity overflow"))?;
    let mut occupied_bytes = 0;
    for candidate in store_files(path) {
        match std::fs::metadata(candidate) {
            Ok(metadata) => {
                if !metadata.is_file() {
                    return Err(envelope_fault("store member is not a regular file"));
                }
                occupied_bytes = add(
                    occupied_bytes,
                    metadata.len().max(
                        metadata
                            .blocks()
                            .checked_mul(512)
                            .ok_or_else(|| refusal("allocated byte overflow"))?,
                    ),
                )?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    let auxiliary_occupied_bytes = auxiliary_occupancy(path)?;
    occupied_bytes = add(occupied_bytes, auxiliary_occupied_bytes)?;
    Ok(CapacityObservation {
        auxiliary_occupied_bytes,
        device: std::fs::metadata(parent)?.dev(),
        total_bytes: fs
            .blocks()
            .checked_mul(fs.fragment_size())
            .ok_or_else(|| refusal("filesystem total overflow"))?,
        available_bytes,
        available_inodes: fs.files_available(),
        file_limit_bytes: (limit != RLIM_INFINITY).then_some(limit),
        occupied_bytes,
    })
}

fn store_files(path: &Path) -> Vec<PathBuf> {
    ["", "-wal", "-shm", "-journal"]
        .into_iter()
        .map(|suffix| {
            let mut name = path.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        })
        .collect()
}

/// Resolve the admitted automatic policy from actual filesystem capacity.
/// Automatic reserve is at least 1 GiB and one fifth of total capacity;
/// the automatic ceiling uses only half of free bytes above that reserve.
pub fn resolve_policy(
    horizon_seconds: u64,
    byte_ceiling: Option<u64>,
    reserve_bytes: Option<u64>,
    auxiliary_bytes: Option<u64>,
    observed: &CapacityObservation,
) -> Result<CapacityPolicy, StoreError> {
    if horizon_seconds == 0 {
        return Err(refusal("retention horizon must be positive"));
    }
    let fifth = observed.total_bytes / 5 + u64::from(observed.total_bytes % 5 != 0);
    Ok(CapacityPolicy {
        horizon_seconds,
        byte_ceiling,
        reserve_bytes: reserve_bytes.unwrap_or((1024 * 1024 * 1024).max(fifth)),
        reserve_is_automatic: reserve_bytes.is_none(),
        auxiliary_bytes: auxiliary_bytes.unwrap_or(64 * 1024 * 1024),
    })
}

/// Versioned, serializable conservative operating envelope.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OperatingEnvelope {
    /// Envelope schema version.
    pub schema_version: u32,
    /// Original operator intent; it must not silently contract on reopen.
    pub policy: CapacityPolicy,
    /// Admission measurement.
    pub observed: CapacityObservation,
    /// Aggregate bound covering a full main file and full transaction WAL.
    pub aggregate_bytes: u64,
    /// Database page size used to derive frame bounds.
    pub page_size: u64,
    /// Main database page ceiling.
    pub max_pages: u64,
    /// Main-file ceiling.
    pub main_bytes: u64,
    /// Full-database WAL frame allowance, including WAL header.
    pub wal_bytes: u64,
}

impl OperatingEnvelope {
    /// Derive a conservative bound from actual capacity and applicable limits.
    pub fn derive(
        policy: CapacityPolicy,
        observed: CapacityObservation,
        page_size: u64,
        existing_pages: u64,
    ) -> Result<Self, StoreError> {
        Self::derive_with_source(policy, observed, page_size, existing_pages, false)
    }

    fn derive_with_source(
        policy: CapacityPolicy,
        observed: CapacityObservation,
        page_size: u64,
        existing_pages: u64,
        inherited: bool,
    ) -> Result<Self, StoreError> {
        let (aggregate_bytes, max_pages, main_bytes, wal_bytes) =
            Self::derive_bounds(&policy, &observed, page_size, existing_pages).map_err(
                |error| {
                    // Report new allocation above what is already charged at this path.
                    // An automatic ceiling has no allocation budget if its floor cannot fit.
                    let required = policy
                        .byte_ceiling
                        .map(|ceiling| ceiling.saturating_sub(observed.occupied_bytes))
                        .or_else(|| {
                            observed
                                .available_bytes
                                .checked_sub(policy.reserve_bytes)
                                .map(|free_above_reserve| free_above_reserve / 2)
                        });
                    explain_capacity_refusal(
                        error,
                        &policy,
                        observed.available_bytes,
                        required,
                        inherited,
                    )
                },
            )?;
        Ok(Self {
            schema_version: 2,
            policy,
            observed,
            aggregate_bytes,
            page_size,
            max_pages,
            main_bytes,
            wal_bytes,
        })
    }

    fn derive_bounds(
        policy: &CapacityPolicy,
        observed: &CapacityObservation,
        page_size: u64,
        existing_pages: u64,
    ) -> Result<(u64, u64, u64, u64), StoreError> {
        if policy.horizon_seconds == 0
            || !page_size.is_power_of_two()
            || !(512..=65536).contains(&page_size)
        {
            return Err(refusal("invalid horizon or SQLite page size"));
        }
        if policy.reserve_is_automatic
            && policy.reserve_bytes
                != resolve_policy(
                    policy.horizon_seconds,
                    policy.byte_ceiling,
                    None,
                    Some(policy.auxiliary_bytes),
                    observed,
                )?
                .reserve_bytes
        {
            return Err(refusal(
                "automatic reserve differs from admission observation",
            ));
        }
        if observed.available_inodes < 8 {
            return Err(refusal("insufficient free inodes"));
        }
        let capacity = add(observed.available_bytes, observed.occupied_bytes)?
            .checked_sub(policy.reserve_bytes)
            .ok_or_else(|| refusal("filesystem reserve unavailable"))?;
        let automatic = add(
            observed.occupied_bytes,
            observed
                .available_bytes
                .checked_sub(policy.reserve_bytes)
                .ok_or_else(|| refusal("filesystem reserve unavailable"))?
                / 2,
        )?;
        let aggregate_bytes = policy.byte_ceiling.unwrap_or(automatic);
        if aggregate_bytes > capacity {
            return Err(refusal("requested ceiling exceeds capacity minus reserve"));
        }
        let frame_bytes = add(page_size, 24)?;
        let padding_frames = (MAX_SQLITE_SECTOR_BYTES - 1).div_ceil(frame_bytes);
        let padding_bytes = padding_frames
            .checked_mul(frame_bytes)
            .ok_or_else(|| refusal("sector padding overflow"))?;
        let overhead = add(
            add(FIXED_ALLOWANCE, policy.auxiliary_bytes)?,
            add(
                SHM_REGION_BYTES + (SHM_FRAMES_PER_REGION - SHM_FIRST_REGION_FRAMES) * 8,
                add(padding_bytes, padding_frames * 8)?,
            )?,
        )?;
        let usable = aggregate_bytes
            .checked_sub(add(overhead, 32)?)
            .ok_or_else(|| refusal("ceiling cannot cover fixed allowance"))?;
        let mut max_pages = usable
            / add(
                page_size
                    .checked_mul(2)
                    .ok_or_else(|| refusal("page arithmetic overflow"))?,
                32,
            )?;
        if let Some(limit) = observed.file_limit_bytes {
            let margin = page_size.max(4096);
            let usable_file = limit
                .checked_sub(margin)
                .ok_or_else(|| refusal("per-file limit below required margin"))?;
            max_pages = max_pages
                .min(usable_file / page_size)
                .min(usable_file.saturating_sub(add(32, padding_bytes)?) / frame_bytes);
        }
        // SQLite's maximum page count is 2^32-2 for the bundled modern engine.
        max_pages = max_pages.min(4_294_967_294);
        if max_pages < MIN_PAGES || existing_pages > max_pages {
            return Err(refusal(
                "main-file or WAL allowance cannot fit current store",
            ));
        }
        let main_bytes = max_pages
            .checked_mul(page_size)
            .ok_or_else(|| refusal("main bound overflow"))?;
        let wal_bytes = add(
            32,
            add(max_pages, padding_frames)?
                .checked_mul(frame_bytes)
                .ok_or_else(|| refusal("WAL bound overflow"))?,
        )?;
        let shm_bytes = shm_allowance(add(max_pages, padding_frames)?)?;
        if add(
            add(add(main_bytes, wal_bytes)?, shm_bytes)?,
            add(FIXED_ALLOWANCE, policy.auxiliary_bytes)?,
        )? > aggregate_bytes
        {
            return Err(refusal("aggregate bound calculation failed"));
        }
        Ok((aggregate_bytes, max_pages, main_bytes, wal_bytes))
    }

    fn validate_derivation(&self) -> Result<(), StoreError> {
        let expected = Self::derive(
            self.policy.clone(),
            self.observed.clone(),
            self.page_size,
            0,
        )?;
        if &expected != self {
            return Err(envelope_fault(
                "persisted envelope fields disagree with derivation",
            ));
        }
        Ok(())
    }

    /// Recheck filesystem reserve and device before any SQLite write/open.
    pub fn preflight(&self, path: &Path) -> Result<(), StoreError> {
        self.preflight_with_source(path, false)
    }

    fn preflight_with_source(&self, path: &Path, inherited: bool) -> Result<(), StoreError> {
        self.validate_derivation()?;
        let current = observe(path)?;
        self.preflight_observation(&current, inherited)?;
        for (index, candidate) in store_files(path).into_iter().enumerate() {
            if let Ok(metadata) = std::fs::metadata(candidate) {
                let cap = match index {
                    0 => self.main_bytes,
                    1 => self.wal_bytes,
                    2 => shm_allowance(wal_frame_ceiling(self)?)?,
                    _ => self.wal_bytes,
                };
                if metadata.len() > cap {
                    return Err(self.explain_preflight_refusal(
                        refusal("existing SQLite file exceeds envelope"),
                        &current,
                        inherited,
                    ));
                }
            }
        }
        Ok(())
    }

    fn explain_preflight_refusal(
        &self,
        error: StoreError,
        current: &CapacityObservation,
        inherited: bool,
    ) -> StoreError {
        explain_capacity_refusal(
            error,
            &self.policy,
            current.available_bytes,
            Some(self.aggregate_bytes.saturating_sub(current.occupied_bytes)),
            inherited,
        )
    }

    fn preflight_observation(
        &self,
        current: &CapacityObservation,
        inherited: bool,
    ) -> Result<(), StoreError> {
        let refuse = |message| self.explain_preflight_refusal(refusal(message), current, inherited);
        if self.schema_version != 2 || current.device != self.observed.device {
            return Err(envelope_fault(
                "unsupported envelope or changed filesystem identity",
            ));
        }
        if current.auxiliary_occupied_bytes > add(FIXED_ALLOWANCE, self.policy.auxiliary_bytes)? {
            return Err(refuse("known sidecars exceed housekeeping allowance"));
        }
        if current.available_inodes < 8 {
            return Err(refuse("insufficient free inodes"));
        }
        let remaining = self
            .aggregate_bytes
            .checked_sub(current.occupied_bytes)
            .ok_or_else(|| refuse("existing store exceeds aggregate ceiling"))?;
        if current.available_bytes < add(self.policy.reserve_bytes, remaining)? {
            return Err(refuse(
                "filesystem cannot preserve reserve and admitted envelope",
            ));
        }
        let shm_bound = shm_allowance(wal_frame_ceiling(self)?)?;
        if current.file_limit_bytes.is_some_and(|limit| {
            limit
                < self
                    .main_bytes
                    .max(self.wal_bytes)
                    .max(shm_bound)
                    .saturating_add(self.page_size.max(4096))
        }) {
            return Err(refuse("current per-file limit is below persisted envelope"));
        }
        Ok(())
    }
}

fn shm_allowance(max_pages: u64) -> Result<u64, StoreError> {
    let indexed = add(max_pages, SHM_FRAMES_PER_REGION - SHM_FIRST_REGION_FRAMES)?;
    let regions = add(indexed, SHM_FRAMES_PER_REGION - 1)? / SHM_FRAMES_PER_REGION;
    regions
        .checked_mul(SHM_REGION_BYTES)
        .ok_or_else(|| refusal("SHM bound overflow"))
}

/// Disable implicit checkpoint/spill paths and apply the main-file page ceiling.
/// Invoke immediately after opening a connection, before persistent PRAGMAs.
pub fn configure(connection: &Connection, envelope: &OperatingEnvelope) -> Result<(), StoreError> {
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    connection.pragma_update(None, "cache_spill", "OFF")?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    connection.pragma_update(None, "wal_autocheckpoint", 0)?;
    let page_size: u64 = connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    if page_size != envelope.page_size {
        return Err(envelope_fault("page size differs from persisted envelope"));
    }
    let actual: u64 = connection.query_row(
        &format!("PRAGMA max_page_count={}", envelope.max_pages),
        [],
        |row| row.get(0),
    )?;
    if actual != envelope.max_pages {
        return Err(envelope_fault("SQLite could not apply page ceiling"));
    }
    Ok(())
}

/// Require successful WAL truncation before reserving one full-database write.
/// Caller holds common operation serialization through the following commit.
///
/// This is the strict form for explicit checkpoints, initialization,
/// restore and upgrades, whose purpose is a truncated WAL. Ordinary write
/// transactions use [`checkpoint_or_bound_before_write`].
pub fn checkpoint_before_write(
    connection: &Connection,
    path: &Path,
    envelope: &OperatingEnvelope,
) -> Result<(), StoreError> {
    envelope.preflight(path)?;
    if truncate_checkpoint_busy(connection)? {
        return Err(contention(CHECKPOINT_CONTENTION));
    }
    apply_page_ceiling(connection, envelope.max_pages)?;
    envelope.preflight(path)
}

/// Admit one ordinary write transaction. A successful TRUNCATE checkpoint
/// admits it exactly as [`checkpoint_before_write`] does. When a reader (or
/// writer) keeps the checkpoint from resetting the WAL, the write is still
/// admitted if it provably cannot take the WAL past the envelope's
/// `wal_bytes`: this connection's page ceiling is lowered by the frames the
/// WAL file may already hold, and the write is refused with the same
/// contention refusal only when the database already exceeds that lowered
/// ceiling. The next admitted write restores the envelope's ceiling.
///
/// With `cache_spill` off, one transaction appends at most one frame per page
/// of the database it commits plus the sector padding, which is exactly the
/// envelope's full-database WAL allowance with `max_pages` replaced by the
/// lowered ceiling; the frames already in the file use up the difference.
/// Caller holds common operation serialization through the following commit.
pub fn checkpoint_or_bound_before_write(
    connection: &Connection,
    path: &Path,
    envelope: &OperatingEnvelope,
) -> Result<(), StoreError> {
    checkpoint_or_bound_using(connection, path, envelope, truncate_checkpoint_busy)
}

// Store owns these connections and configures busy_timeout itself. Keep this
// private: replacing a timeout cannot restore an arbitrary caller busy handler.
// Strict checkpoints and the public connection helper retain their wait policy.
pub(super) fn checkpoint_or_bound_before_store_write(
    connection: &Connection,
    path: &Path,
    envelope: &OperatingEnvelope,
) -> Result<(), StoreError> {
    checkpoint_or_bound_using(connection, path, envelope, truncate_checkpoint_without_wait)
}

fn checkpoint_or_bound_using(
    connection: &Connection,
    path: &Path,
    envelope: &OperatingEnvelope,
    checkpoint: fn(&Connection) -> Result<bool, StoreError>,
) -> Result<(), StoreError> {
    envelope.preflight(path)?;
    let ceiling = if checkpoint(connection)? {
        contended_page_ceiling(connection, path, envelope)?
            .ok_or_else(|| contention(CHECKPOINT_CONTENTION))?
    } else {
        envelope.max_pages
    };
    apply_page_ceiling(connection, ceiling)?;
    PAGE_CEILING_LOWERED.with(|lowered| lowered.set(ceiling < envelope.max_pages));
    envelope.preflight(path)
}

thread_local! {
    /// Whether the write transaction this thread is admitting or running
    /// was admitted under a page ceiling lowered for a held WAL.
    static PAGE_CEILING_LOWERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Scope of one admitted write transaction: clears the lowered-ceiling mark
/// when the transaction (or a failed attempt to begin it) ends.
pub(crate) struct CeilingScope(());

impl CeilingScope {
    pub(crate) fn begin() -> Self {
        Self(())
    }
}

impl Drop for CeilingScope {
    fn drop(&mut self) {
        PAGE_CEILING_LOWERED.with(|lowered| lowered.set(false));
    }
}

/// SQLite's disk-full from a write admitted under a lowered page ceiling is
/// the held reader's WAL, not capacity: report it as that contention.
pub(crate) fn classify_sqlite_error(error: rusqlite::Error) -> StoreError {
    let full = matches!(
        &error,
        rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::DiskFull
    );
    if full && PAGE_CEILING_LOWERED.with(std::cell::Cell::get) {
        return contention(format!(
            "{CHECKPOINT_CONTENTION}: this write needs more pages than the page ceiling the \
             held WAL leaves ({error})"
        ));
    }
    StoreError::Sqlite(error)
}

const CHECKPOINT_CONTENTION: &str = "reader or writer prevents bounded WAL checkpoint";

// Avoid spending the write-lock timeout on an optional reset before the
// existing bounded-WAL fallback. Copying checkpoint pages may still take IO.
// Restore before propagating either query outcome; a restoration error refuses
// admission rather than proceeding with an altered actual write-lock timeout.
fn truncate_checkpoint_without_wait(connection: &Connection) -> Result<bool, StoreError> {
    let timeout_ms: u64 = connection.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
    connection.busy_timeout(std::time::Duration::ZERO)?;
    let checkpoint = truncate_checkpoint_busy(connection);
    connection.busy_timeout(std::time::Duration::from_millis(timeout_ms))?;
    checkpoint
}

fn truncate_checkpoint_busy(connection: &Connection) -> Result<bool, StoreError> {
    let (busy, _, _): (i64, i64, i64) =
        connection.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
    Ok(busy != 0)
}

/// The page ceiling under which one more transaction keeps the WAL file
/// inside `wal_bytes`, or `None` when the current database already exceeds
/// it. Every byte of the WAL file past its header counts as resident frames,
/// whether or not SQLite still considers them valid, so the measurement is
/// conservative. The caller's serialization guard keeps cooperating writers
/// from appending between this measurement and its commit.
fn contended_page_ceiling(
    connection: &Connection,
    path: &Path,
    envelope: &OperatingEnvelope,
) -> Result<Option<u64>, StoreError> {
    let wal_len = match std::fs::metadata(&store_files(path)[1]) {
        Ok(metadata) => metadata.len(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error.into()),
    };
    let resident_frames = wal_len
        .saturating_sub(32)
        .div_ceil(add(envelope.page_size, 24)?);
    let pages: u64 = connection.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    Ok(envelope
        .max_pages
        .checked_sub(resident_frames)
        .filter(|ceiling| pages <= *ceiling))
}

fn apply_page_ceiling(connection: &Connection, pages: u64) -> Result<(), StoreError> {
    let current: u64 = connection.query_row("PRAGMA max_page_count", [], |row| row.get(0))?;
    if current == pages {
        return Ok(());
    }
    let actual: u64 =
        connection.query_row(&format!("PRAGMA max_page_count={pages}"), [], |row| {
            row.get(0)
        })?;
    if actual != pages {
        return Err(envelope_fault("SQLite could not apply page ceiling"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn observation(bytes: u64) -> CapacityObservation {
        CapacityObservation {
            device: 1,
            available_bytes: bytes,
            total_bytes: bytes,
            available_inodes: 100,
            file_limit_bytes: None,
            occupied_bytes: 0,
            auxiliary_occupied_bytes: 0,
        }
    }
    fn policy(ceiling: u64) -> CapacityPolicy {
        CapacityPolicy {
            horizon_seconds: DEFAULT_HORIZON_SECONDS,
            byte_ceiling: Some(ceiling),
            reserve_bytes: 1024 * 1024 * 1024,
            reserve_is_automatic: false,
            auxiliary_bytes: 0,
        }
    }
    #[test]
    fn explicit_restore_preserves_reserve_intent_across_filesystem_sizes() {
        let source = observation(32 * 1024 * 1024 * 1024);
        let target = observation(16 * 1024 * 1024 * 1024);
        let automatic = resolve_policy(DEFAULT_HORIZON_SECONDS, None, None, None, &source).unwrap();
        let restored = policy_for_destination(&automatic, &target).unwrap();
        assert!(restored.reserve_is_automatic);
        assert_ne!(restored.reserve_bytes, automatic.reserve_bytes);
        assert_eq!(
            restored,
            resolve_policy(DEFAULT_HORIZON_SECONDS, None, None, None, &target).unwrap()
        );
        let envelope = OperatingEnvelope::derive(restored, target.clone(), 4096, 0).unwrap();
        // Reopen matches its recorded admission measurement, not new free space.
        let mut later = target;
        later.available_bytes -= 1024 * 1024;
        assert_eq!(
            envelope.policy,
            policy_for_destination(&envelope.policy, &later).unwrap()
        );

        let explicit = resolve_policy(
            DEFAULT_HORIZON_SECONDS,
            None,
            Some(automatic.reserve_bytes),
            None,
            &source,
        )
        .unwrap();
        assert_ne!(
            explicit, automatic,
            "equal bytes do not establish equal intent"
        );
        assert_eq!(policy_for_destination(&explicit, &later).unwrap(), explicit);
    }

    #[test]
    fn envelope_without_reserve_origin_is_not_inferred() {
        let envelope = OperatingEnvelope::derive(
            policy(8 * 1024 * 1024 * 1024),
            observation(24 * 1024 * 1024 * 1024),
            4096,
            0,
        )
        .unwrap();
        let mut document = serde_json::to_value(envelope).unwrap();
        document["policy"]
            .as_object_mut()
            .unwrap()
            .remove("reserve_is_automatic");
        assert!(serde_json::from_value::<OperatingEnvelope>(document).is_err());
    }
    #[test]
    fn insufficient_capacity_refuses_without_reducing_horizon() {
        let requested = policy(8 * 1024 * 1024 * 1024);
        assert!(OperatingEnvelope::derive(
            requested.clone(),
            observation(8 * 1024 * 1024 * 1024),
            4096,
            0
        )
        .is_err());
        assert_eq!(requested.horizon_seconds, 604800);
    }
    #[test]
    fn bound_reserves_full_database_and_full_wal() {
        let envelope = OperatingEnvelope::derive(
            policy(8 * 1024 * 1024 * 1024),
            observation(24 * 1024 * 1024 * 1024),
            4096,
            1,
        )
        .unwrap();
        assert!(envelope.main_bytes < 4 * 1024 * 1024 * 1024);
        assert!(
            envelope.main_bytes + envelope.wal_bytes + FIXED_ALLOWANCE <= envelope.aggregate_bytes
        );
        assert_eq!(
            envelope.wal_bytes,
            32 + (envelope.max_pages + (MAX_SQLITE_SECTOR_BYTES - 1).div_ceil(4120)) * 4120
        );
    }
    #[test]
    fn per_file_limit_caps_wal_as_well_as_main() {
        let mut observed = observation(32 * 1024 * 1024);
        observed.file_limit_bytes = Some(2 * 1024 * 1024);
        let mut requested = policy(16 * 1024 * 1024);
        requested.reserve_bytes = 0;
        let envelope = OperatingEnvelope::derive(requested, observed, 4096, 1).unwrap();
        assert!(envelope.wal_bytes + 4096 <= 2 * 1024 * 1024);
        assert!(envelope.main_bytes + 4096 <= 2 * 1024 * 1024);
    }
    #[test]
    fn tiny_limit_and_existing_oversized_store_refuse() {
        let mut observed = observation(32 * 1024 * 1024);
        observed.file_limit_bytes = Some(512);
        let mut requested = policy(16 * 1024 * 1024);
        requested.reserve_bytes = 0;
        assert!(OperatingEnvelope::derive(requested.clone(), observed, 4096, 1).is_err());
        assert!(
            OperatingEnvelope::derive(requested, observation(32 * 1024 * 1024), 4096, 10_000)
                .is_err()
        );
    }
    #[test]
    fn automatic_budget_preserves_reserve_and_unallocated_half() {
        let observed = observation(32 * 1024 * 1024 * 1024);
        let requested =
            resolve_policy(DEFAULT_HORIZON_SECONDS, None, None, None, &observed).unwrap();
        assert_eq!(requested.reserve_bytes, observed.total_bytes / 5 + 1);
        assert_eq!(requested.auxiliary_bytes, 64 * 1024 * 1024);
        let envelope =
            OperatingEnvelope::derive(requested.clone(), observed.clone(), 4096, 0).unwrap();
        assert_eq!(
            envelope.aggregate_bytes,
            (observed.available_bytes - requested.reserve_bytes) / 2
        );
        assert_eq!(envelope.policy.horizon_seconds, DEFAULT_HORIZON_SECONDS);
    }

    #[test]
    fn filesystem_total_sets_reserve_independently_of_available_bytes() {
        let mut observed = observation(2 * 1024 * 1024 * 1024);
        observed.total_bytes = 32 * 1024 * 1024 * 1024;
        let requested =
            resolve_policy(DEFAULT_HORIZON_SECONDS, None, None, None, &observed).unwrap();
        assert!(OperatingEnvelope::derive(requested, observed, 4096, 0).is_err());
    }

    #[test]
    fn full_commit_sector_padding_is_reserved_at_the_limit() {
        for page_size in [512_u64, 4096, 65536] {
            let frame = page_size + 24;
            let padding = (MAX_SQLITE_SECTOR_BYTES - 1).div_ceil(frame);
            for remainder in 1..MAX_SQLITE_SECTOR_BYTES {
                let extra = (MAX_SQLITE_SECTOR_BYTES - remainder).div_ceil(frame);
                assert!(extra <= padding);
            }
            let envelope = OperatingEnvelope::derive(
                policy(8 * 1024 * 1024 * 1024),
                observation(32 * 1024 * 1024 * 1024),
                page_size,
                0,
            )
            .unwrap();
            assert_eq!(
                envelope.wal_bytes,
                32 + (envelope.max_pages + padding) * frame
            );
            assert!(
                envelope.main_bytes
                    + envelope.wal_bytes
                    + shm_allowance(envelope.max_pages + padding).unwrap()
                    + FIXED_ALLOWANCE
                    + envelope.policy.auxiliary_bytes
                    <= envelope.aggregate_bytes
            );
        }
    }

    #[test]
    fn first_shm_region_header_is_charged_at_frame_boundaries() {
        assert_eq!(shm_allowance(4062).unwrap(), 32768);
        assert_eq!(shm_allowance(4063).unwrap(), 65536);
        assert_eq!(shm_allowance(4096).unwrap(), 65536);
        assert_eq!(shm_allowance(8158).unwrap(), 65536);
        assert_eq!(shm_allowance(8159).unwrap(), 98304);
    }

    fn status(index: usize, detail_bytes: usize) -> crate::StatusEventInput {
        crate::StatusEventInput {
            status_event_id: format!("capacity-status-{index}"),
            component_kind: "daemon".into(),
            component_id: "capacity-fixture".into(),
            state: "healthy".into(),
            code: "capacity_sample".into(),
            detail: crate::CanonicalDocument::from_serializable(&serde_json::json!({
                "qualification": "bounded capacity fixture", "sample": "x".repeat(detail_bytes)
            }))
            .unwrap(),
            observed_at: "2026-10-09T00:00:00Z".into(),
        }
    }

    fn tiny_store() -> (tempfile::TempDir, PathBuf, crate::Store) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nq.db");
        let store = crate::Store::initialize_with_capacity(
            &path,
            DEFAULT_HORIZON_SECONDS,
            Some(8 * 1024 * 1024),
            Some(0),
            Some(0),
        )
        .unwrap();
        (root, path, store)
    }

    fn assert_capacity_refusal(
        error: StoreError,
        prefix: &str,
        reserve: u64,
        available: u64,
        required: Option<u64>,
        source: &str,
    ) {
        let StoreError::Refused(crate::Refusal::Capacity(message)) = error else {
            panic!("expected capacity refusal, got {error}");
        };
        assert!(message.starts_with(prefix), "{message}");
        let allocation =
            required.map_or_else(|| "unknown".into(), |bytes| format!("{bytes} bytes"));
        for detail in [
            format!("effective reserve {reserve} bytes,"),
            format!("available {available} bytes,"),
            format!("required allocation {allocation},"),
            format!("policy source: {source}"),
        ] {
            assert!(
                message.contains(&detail),
                "missing {detail:?} in {message:?}"
            );
        }
    }

    #[test]
    fn backup_admission_on_large_nearly_full_destination() {
        let destination = CapacityObservation {
            total_bytes: 2_000_000_000_000,
            available_bytes: 111_000_000_000,
            ..observation(0)
        };
        let source_observed = observation(32 * 1024 * 1024 * 1024);
        let explicit = resolve_policy(
            3600,
            Some(16_777_216),
            Some(1_048_576),
            Some(0),
            &source_observed,
        )
        .unwrap();
        let envelope = derive_backup_envelope(Some(&explicit), destination.clone(), 4096, 512)
            .expect("the explicit 1 MiB floor leaves room for the backup");
        assert_eq!(envelope.policy, explicit);
        assert_eq!(envelope.aggregate_bytes, 16_777_216);

        let automatic =
            resolve_policy(3600, Some(16_777_216), None, Some(0), &source_observed).unwrap();
        assert_capacity_refusal(
            derive_backup_envelope(Some(&automatic), destination, 4096, 512).unwrap_err(),
            "filesystem reserve unavailable",
            400_000_000_000,
            111_000_000_000,
            Some(16_777_216),
            "inherited from the source store (automatic)",
        );

        let small = CapacityObservation {
            total_bytes: 64 * 1024 * 1024,
            available_bytes: 524_288,
            ..observation(0)
        };
        assert_capacity_refusal(
            derive_backup_envelope(Some(&explicit), small, 4096, 512).unwrap_err(),
            "filesystem reserve unavailable",
            1_048_576,
            524_288,
            Some(16_777_216),
            "inherited from the source store (explicit)",
        );
    }

    #[test]
    fn backup_admission_requires_room_for_copy_and_working_files() {
        let source_policy = CapacityPolicy {
            reserve_bytes: 1_048_576,
            ..policy(16_777_216)
        };
        let mut destination = CapacityObservation {
            available_bytes: 17_825_792,
            ..observation(64 * 1024 * 1024)
        };
        let envelope = derive_backup_envelope(Some(&source_policy), destination.clone(), 4096, 512)
            .expect("the copy and working allowance fit exactly above the reserve");
        assert_eq!(envelope.aggregate_bytes, 16_777_216);
        // Above the reserve, the 512-page copy fits by itself. One byte less
        // than the copy and the 4 MiB fixed working allowance is available.
        destination.available_bytes = 7_340_031;
        assert_capacity_refusal(
            derive_backup_envelope(Some(&source_policy), destination, 4096, 512).unwrap_err(),
            "requested ceiling exceeds capacity minus reserve",
            1_048_576,
            7_340_031,
            Some(16_777_216),
            "inherited from the source store (explicit)",
        );
    }

    #[test]
    fn backup_preflight_rechecks_room_for_copy_and_working_files() {
        let source_policy = CapacityPolicy {
            reserve_bytes: 1_048_576,
            ..policy(16_777_216)
        };
        let mut destination = CapacityObservation {
            available_bytes: 17_825_792,
            ..observation(64 * 1024 * 1024)
        };
        let envelope =
            derive_backup_envelope(Some(&source_policy), destination.clone(), 4096, 512).unwrap();
        envelope.preflight_observation(&destination, true).unwrap();
        destination.available_bytes -= 1;
        assert_capacity_refusal(
            envelope
                .preflight_observation(&destination, true)
                .unwrap_err(),
            "filesystem cannot preserve reserve and admitted envelope",
            1_048_576,
            17_825_791,
            Some(16_777_216),
            "inherited from the source store (explicit)",
        );
    }

    #[test]
    fn shared_admission_reports_reserve_when_existing_files_count_towards_capacity() {
        let observed = CapacityObservation {
            total_bytes: 2_000_000_000_000,
            available_bytes: 111_000_000_000,
            occupied_bytes: 300_000_000_000,
            ..observation(0)
        };
        let policy = resolve_policy(3600, None, None, None, &observed).unwrap();
        assert_capacity_refusal(
            OperatingEnvelope::derive(policy, observed, 4096, 512).unwrap_err(),
            "filesystem reserve unavailable",
            400_000_000_000,
            111_000_000_000,
            None,
            "automatic",
        );
    }

    #[test]
    fn backup_destination_inherits_source_capacity_policy() {
        let (root, _path, store) = tiny_store();
        let ceiling = 16 * 1024 * 1024;
        let source_observed = observation(32 * 1024 * 1024 * 1024);
        for reserve in [Some(1024 * 1024), None] {
            let source_policy = resolve_policy(
                3600,
                Some(ceiling),
                reserve,
                Some(2 * 1024 * 1024),
                &source_observed,
            )
            .unwrap();
            let source_envelope =
                OperatingEnvelope::derive(source_policy.clone(), source_observed.clone(), 4096, 0)
                    .unwrap();
            let encoded = crate::CanonicalDocument::from_serializable(&source_envelope).unwrap();
            store
                .connection
                .execute(
                    "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
                    [encoded.as_bytes()],
                )
                .unwrap();

            let destination = root.path().join("backup.db");
            let observed = observe(&destination).unwrap();
            let expected = resolve_policy(
                source_policy.horizon_seconds,
                source_policy.byte_ceiling,
                reserve,
                Some(source_policy.auxiliary_bytes),
                &observed,
            )
            .unwrap();
            match admit_backup_from_connection(&store.connection, &destination) {
                Ok((_guard, envelope)) => {
                    assert_eq!(envelope.policy, expected);
                    assert_eq!(envelope.aggregate_bytes, ceiling);
                }
                Err(StoreError::Refused(crate::Refusal::Capacity(message)))
                    if reserve.is_none() && observed.available_bytes < expected.reserve_bytes =>
                {
                    assert!(
                        message.starts_with("filesystem reserve unavailable"),
                        "{message}"
                    );
                }
                result => panic!("unexpected backup admission: {:?}", result.map(|(_, e)| e)),
            }
        }
    }

    /// The backup destination spills over a bounded cache in rollback-journal
    /// mode under the envelope's page ceiling, and its bytes equal a copy made
    /// with spill disabled, even when every page is forced through a spill.
    #[test]
    fn backup_target_spills_over_bounded_cache_with_identical_bytes() {
        let (root, _path, mut store) = tiny_store();
        for index in 0..16 {
            store.record_status(&status(index, 64 * 1024)).unwrap();
        }
        let copy = |name: &str, spill: bool| {
            let destination = root.path().join(name);
            let (_guard, envelope) =
                admit_backup_from_connection(&store.connection, &destination).unwrap();
            let mut target = Connection::open(&destination).unwrap();
            if spill {
                configure_backup_target(&target, &envelope).unwrap();
                let pragma = |name: &str| -> i64 {
                    target
                        .query_row(&format!("PRAGMA {name}"), [], |row| row.get(0))
                        .unwrap()
                };
                assert_eq!(pragma("cache_size"), -BACKUP_TARGET_CACHE_KIB);
                assert!(pragma("cache_spill") > 0, "spill enabled");
                assert_eq!(
                    u64::try_from(pragma("max_page_count")).unwrap(),
                    envelope.max_pages
                );
                let mode: String = target
                    .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(mode, "delete");
                // Force every page through a spill before commit.
                target.pragma_update(None, "cache_size", 1).unwrap();
            } else {
                target
                    .pragma_update(None, "page_size", envelope.page_size)
                    .unwrap();
                configure(&target, &envelope).unwrap();
            }
            rusqlite::backup::Backup::new(&store.connection, &mut target)
                .unwrap()
                .run_to_completion(64, std::time::Duration::from_millis(0), None)
                .unwrap();
            drop(target);
            assert!(!root.path().join(format!("{name}-journal")).exists());
            std::fs::read(&destination).unwrap()
        };
        let spilled = copy("spilled.db", true);
        let unspilled = copy("unspilled.db", false);
        assert!(spilled.len() > 1024 * 1024);
        assert!(spilled == unspilled, "spilled backup bytes differ");
        let artifact = store
            .backup_verified(root.path().join("verified.db"))
            .unwrap();
        assert_eq!(std::fs::read(artifact.path).unwrap(), unspilled);
    }

    fn stored_status_ids(store: &crate::Store) -> Vec<String> {
        store
            .connection
            .prepare("SELECT status_event_id FROM status_events ORDER BY status_sequence")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    }

    fn expected_capacity_error(error: &StoreError) -> bool {
        match error {
            StoreError::Sqlite(rusqlite::Error::SqliteFailure(code, _)) => {
                code.code == rusqlite::ErrorCode::DiskFull
            }
            StoreError::Refused(crate::Refusal::Capacity(_) | crate::Refusal::Contention(_)) => {
                assert!(error.is_refusal());
                assert!(error.to_string().starts_with("capacity refused: "), "{error}");
                true
            }
            _ => false,
        }
    }

    #[test]
    fn real_sqlite_ceiling_preserves_prior_rows_and_refused_retries_are_bounded() {
        let (_root, path, mut store) = tiny_store();
        let envelope = store.capacity.clone().unwrap();
        let mut committed = Vec::new();
        let mut first_refusal = None;
        // At most 8 MiB of input; database allocation remains inside the
        // admitted 8-MiB envelope. This loop cannot grow without a bound.
        for index in 0..128 {
            let input = status(index, 64 * 1024);
            match store.record_status(&input) {
                Ok(()) => committed.push(input.status_event_id),
                Err(error) => {
                    assert!(
                        expected_capacity_error(&error),
                        "unexpected refusal: {error}"
                    );
                    first_refusal = Some(index);
                    break;
                }
            }
            assert!(observe(&path).unwrap().occupied_bytes <= envelope.aggregate_bytes);
        }
        let refused_index = first_refusal.expect("bounded fixture must reach its page ceiling");
        assert!(!committed.is_empty());
        assert_eq!(stored_status_ids(&store), committed);
        let baseline = observe(&path).unwrap().occupied_bytes;
        assert!(baseline <= envelope.aggregate_bytes);
        for retry in 0..3 {
            let error = store
                .record_status(&status(refused_index + retry, 64 * 1024))
                .unwrap_err();
            assert!(
                expected_capacity_error(&error),
                "unexpected retry refusal: {error}"
            );
            assert_eq!(stored_status_ids(&store), committed);
            assert!(observe(&path).unwrap().occupied_bytes <= baseline);
        }
        drop(store);
        let restored = crate::Store::open(&path).unwrap();
        assert_eq!(stored_status_ids(&restored), committed);
        assert!(!restored.status_snapshots().unwrap().is_empty());
        assert!(observe(&path).unwrap().occupied_bytes <= envelope.aggregate_bytes);
        restored.validate().unwrap();
    }

    fn hold_reader(path: &Path) -> Connection {
        let reader =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM status_events", [], |row| row.get(0))
            .unwrap();
        reader
    }

    fn page_count(store: &crate::Store) -> u64 {
        store
            .connection
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap()
    }

    fn max_page_count(store: &crate::Store) -> u64 {
        store
            .connection
            .query_row("PRAGMA max_page_count", [], |row| row.get(0))
            .unwrap()
    }

    /// Extend the WAL file with zero bytes past its last valid frame, as a
    /// long-unreset WAL would be. SQLite ignores bytes after the last valid
    /// commit frame and overwrites them on the next append.
    fn pad_wal_to_frames(path: &Path, envelope: &OperatingEnvelope, frames: u64) {
        let wal = sidecar(path, "-wal");
        let current = std::fs::metadata(&wal).unwrap().len();
        let target = 32 + frames * (envelope.page_size + 24);
        assert!(target >= current, "fixture WAL already holds more frames");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&wal)
            .unwrap()
            .set_len(target)
            .unwrap();
    }

    #[test]
    fn held_reader_ordinary_write_does_not_wait_for_opportunistic_checkpoint() {
        let (_root, path, mut store) = tiny_store();
        let envelope = store.capacity.clone().unwrap();
        store.record_status(&status(0, 1024)).unwrap();
        let reader = hold_reader(&path);
        let before: i64 = reader
            .query_row("SELECT COUNT(*) FROM status_events", [], |r| r.get(0))
            .unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        let started = std::time::Instant::now();
        store.record_status(&status(1, 1024)).unwrap();
        let elapsed = started.elapsed();
        let timeout: u64 = store
            .connection
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(
            timeout, 1000,
            "actual write-lock waits retain their configured policy"
        );
        assert_eq!(
            reader
                .query_row::<i64, _, _>("SELECT COUNT(*) FROM status_events", [], |r| r.get(0))
                .unwrap(),
            before
        );
        assert_eq!(
            stored_status_ids(&store).len(),
            usize::try_from(before).unwrap() + 1
        );
        assert!(max_page_count(&store) < envelope.max_pages);
        assert!(std::fs::metadata(sidecar(&path, "-wal")).unwrap().len() <= envelope.wal_bytes);
        assert!(observe(&path).unwrap().occupied_bytes <= envelope.aggregate_bytes);
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "the optional checkpoint must not consume the one-second busy wait: {elapsed:?}"
        );
    }

    #[test]
    fn nonwaiting_checkpoint_restores_timeout_after_query_error() {
        let (_root, _path, store) = tiny_store();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(731))
            .unwrap();
        store.connection.execute_batch("BEGIN IMMEDIATE").unwrap();
        assert!(
            truncate_checkpoint_without_wait(&store.connection).is_err(),
            "checkpointing inside this connection's transaction must fail"
        );
        let timeout: u64 = store
            .connection
            .pragma_query_value(None, "busy_timeout", |r| r.get(0))
            .unwrap();
        assert_eq!(timeout, 731, "restore before propagating the query error");
        store.connection.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn ordinary_write_retains_its_actual_writer_lock_wait() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(100))
            .unwrap();
        let other_writer = Connection::open(&path).unwrap();
        other_writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let before = stored_status_ids(&store);
        let started = std::time::Instant::now();
        let error = store.record_status(&status(1, 1024)).unwrap_err();
        let elapsed = started.elapsed();
        assert!(
            matches!(error, StoreError::Sqlite(rusqlite::Error::SqliteFailure(ref code, _))
            if code.code == rusqlite::ErrorCode::DatabaseBusy),
            "{error:?}"
        );
        assert!(
            elapsed >= std::time::Duration::from_millis(75),
            "only the checkpoint hint skips waiting, not actual writer contention: {elapsed:?}"
        );
        assert_eq!(stored_status_ids(&store), before);
        assert_eq!(
            store
                .connection
                .pragma_query_value::<u64, _>(None, "busy_timeout", |r| r.get(0))
                .unwrap(),
            100
        );
        other_writer.execute_batch("ROLLBACK").unwrap();
        store.record_status(&status(1, 1024)).unwrap();
    }

    #[test]
    fn held_reader_admits_a_write_that_cannot_exceed_the_wal_bound() {
        let (_root, path, mut store) = tiny_store();
        let envelope = store.capacity.clone().unwrap();
        store.record_status(&status(0, 1024)).unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        let reader = hold_reader(&path);
        let wal = sidecar(&path, "-wal");
        let resident = std::fs::metadata(&wal).unwrap().len();
        let prior = stored_status_ids(&store);
        store.record_status(&status(1, 1024)).unwrap();
        assert_eq!(stored_status_ids(&store).len(), prior.len() + 1);
        // The reader keeps the WAL from resetting: the commit is appended.
        let grown = std::fs::metadata(&wal).unwrap().len();
        assert!(grown > resident);
        assert!(grown <= envelope.wal_bytes);
        assert!(observe(&path).unwrap().occupied_bytes <= envelope.aggregate_bytes);
        // While contended, this connection's page ceiling leaves room for the
        // resident frames; the reader's snapshot is unchanged.
        assert!(max_page_count(&store) < envelope.max_pages);
        let seen: i64 = reader
            .query_row("SELECT COUNT(*) FROM status_events", [], |row| row.get(0))
            .unwrap();
        assert_eq!(usize::try_from(seen).unwrap(), prior.len());
        // An explicit checkpoint still requires the truncation.
        let error = store.checkpoint_wal().unwrap_err();
        assert!(
            matches!(error, StoreError::Refused(crate::Refusal::Contention(ref text)) if text.contains("prevents bounded WAL checkpoint")),
            "{error:?}"
        );
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        store.record_status(&status(2, 1024)).unwrap();
        assert_eq!(stored_status_ids(&store).len(), prior.len() + 2);
        assert_eq!(max_page_count(&store), envelope.max_pages);
        assert!(std::fs::metadata(&wal).unwrap().len() < grown);
        store.checkpoint_wal().unwrap();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        store.validate().unwrap();
    }

    #[test]
    fn held_reader_refuses_a_write_that_could_exceed_the_wal_bound() {
        let (_root, path, mut store) = tiny_store();
        let envelope = store.capacity.clone().unwrap();
        store.record_status(&status(0, 1024)).unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        let reader = hold_reader(&path);
        let pages = page_count(&store);
        // One resident frame more than a full rewrite of the current pages
        // leaves room for: the next transaction could pass the WAL bound.
        pad_wal_to_frames(&path, &envelope, envelope.max_pages - pages + 1);
        let prior = stored_status_ids(&store);
        let error = store.record_status(&status(1, 1024)).unwrap_err();
        assert!(
            matches!(error, StoreError::Refused(crate::Refusal::Contention(ref text)) if text.contains("prevents bounded WAL checkpoint")),
            "{error:?}"
        );
        assert!(error.is_refusal());
        assert!(
            error
                .to_string()
                .starts_with("capacity refused: reader or writer prevents bounded WAL checkpoint")
        );
        assert_eq!(stored_status_ids(&store), prior);
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        store.record_status(&status(1, 1024)).unwrap();
        assert_eq!(stored_status_ids(&store).len(), prior.len() + 1);
        assert_eq!(max_page_count(&store), envelope.max_pages);
        store.validate().unwrap();
    }

    #[test]
    fn held_reader_caps_the_transaction_at_the_remaining_wal_bound() {
        let (_root, path, mut store) = tiny_store();
        let envelope = store.capacity.clone().unwrap();
        store.record_status(&status(0, 1024)).unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        let reader = hold_reader(&path);
        let pages = page_count(&store);
        let free: u64 = store
            .connection
            .query_row("PRAGMA freelist_count", [], |row| row.get(0))
            .unwrap();
        assert!(free < 16, "fixture must need new pages for 64 KiB");
        // Exactly a full rewrite of the current pages fits: the write is
        // admitted, but may not grow the database at all.
        pad_wal_to_frames(&path, &envelope, envelope.max_pages - pages);
        let prior = stored_status_ids(&store);
        let error = store.record_status(&status(1, 64 * 1024)).unwrap_err();
        // Not a disk-full: the held reader's WAL, not capacity, stopped it.
        assert!(
            matches!(&error, StoreError::Refused(crate::Refusal::Contention(text)) if text.starts_with("reader or writer prevents bounded WAL checkpoint") && text.contains("page ceiling")),
            "{error:?}"
        );
        assert!(error.is_refusal());
        assert_eq!(stored_status_ids(&store), prior);
        assert!(std::fs::metadata(sidecar(&path, "-wal")).unwrap().len() <= envelope.wal_bytes);
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
        store.record_status(&status(1, 64 * 1024)).unwrap();
        assert_eq!(stored_status_ids(&store).len(), prior.len() + 1);
        assert_eq!(max_page_count(&store), envelope.max_pages);
        store.validate().unwrap();
        // Without a held reader the envelope's own page ceiling still
        // surfaces as SQLite's disk-full capacity refusal.
        let full = (2..256)
            .find_map(|index| store.record_status(&status(index, 64 * 1024)).err())
            .expect("the envelope's page ceiling is reached");
        assert!(
            matches!(&full, StoreError::Sqlite(rusqlite::Error::SqliteFailure(code, _)) if code.code == rusqlite::ErrorCode::DiskFull),
            "{full:?}"
        );
    }

    #[test]
    fn held_reader_does_not_bypass_the_envelope_preflight() {
        let (_root, path, mut store) = tiny_store();
        let envelope = store.capacity.clone().unwrap();
        store.record_status(&status(0, 1024)).unwrap();
        store
            .connection
            .busy_timeout(std::time::Duration::from_millis(10))
            .unwrap();
        let reader = hold_reader(&path);
        let wal = sidecar(&path, "-wal");
        std::fs::OpenOptions::new()
            .write(true)
            .open(&wal)
            .unwrap()
            .set_len(envelope.wal_bytes + 1)
            .unwrap();
        let prior = stored_status_ids(&store);
        let error = store.record_status(&status(1, 1024)).unwrap_err();
        assert!(
            matches!(error, StoreError::Refused(crate::Refusal::Capacity(_))),
            "{error:?}"
        );
        assert_eq!(stored_status_ids(&store), prior);
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);
    }

    #[test]
    fn capacity_refusals_are_typed_and_configuration_faults_are_not() {
        assert!(refusal("insufficient free inodes").is_refusal());
        assert!(matches!(
            refusal("insufficient free inodes"),
            StoreError::Refused(crate::Refusal::Capacity(_))
        ));
        assert!(contention("reader or writer prevents bounded WAL checkpoint").is_refusal());
        let fault = envelope_fault("page size differs from persisted envelope");
        assert!(!fault.is_refusal());
        assert!(matches!(fault, StoreError::Invariant(ref text) if text.starts_with("capacity refused: ")));
        let full = StoreError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
            None,
        ));
        assert!(full.is_refusal());
        assert!(!StoreError::Integrity("x".into()).is_refusal());
        assert!(!StoreError::Invariant("x".into()).is_refusal());
    }

    #[test]
    fn concurrent_operation_guard_refuses_without_committing() {
        let (_root, path, first) = tiny_store();
        let mut second = crate::Store::open(&path).unwrap();
        let held = operation_guard(&path).unwrap();
        let error =
            operation_guard_with_timeout(&path, std::time::Duration::from_millis(10)).unwrap_err();
        assert!(
            matches!(error, StoreError::Refused(crate::Refusal::Contention(ref text)) if text.contains("concurrent writer owns operation guard"))
        );
        assert!(stored_status_ids(&first).is_empty());
        assert!(stored_status_ids(&second).is_empty());
        drop(held);
        second.record_status(&status(0, 1024)).unwrap();
        assert_eq!(stored_status_ids(&first).len(), 1);
    }

    fn lock_path(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(".capacity.lock");
        PathBuf::from(name)
    }

    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    }

    #[test]
    fn operation_guard_never_holds_a_lock_file_unlinked_from_the_database_path() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nq.db");
        let first = operation_guard(&path).unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let waiter_path = path.clone();
        let waiter = std::thread::spawn(move || {
            let guard =
                operation_guard_with_timeout(&waiter_path, std::time::Duration::from_secs(10));
            sender.send(()).unwrap();
            guard
        });
        // The waiter has opened the original lock inode and is polling it.
        std::thread::sleep(std::time::Duration::from_millis(100));
        // The original inode is unlinked and a cooperating writer's locked
        // replacement takes its name in one rename, before the original
        // holder releases: the waiter never sees an unheld name.
        let staged = root.path().join("replacement.lock");
        let replacement = nix::fcntl::Flock::lock(
            std::fs::File::create(&staged).unwrap(),
            nix::fcntl::FlockArg::LockExclusiveNonblock,
        )
        .map_err(|(_, error)| error)
        .unwrap();
        std::fs::rename(&staged, lock_path(&path)).unwrap();
        drop(first);
        assert!(
            receiver
                .recv_timeout(std::time::Duration::from_millis(300))
                .is_err(),
            "a guard on the unlinked inode must not coexist with the path's guard"
        );
        drop(replacement);
        receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let guard = waiter.join().unwrap().unwrap();
        let held = guard.metadata().unwrap();
        let named = std::fs::symlink_metadata(lock_path(&path)).unwrap();
        assert_eq!((held.dev(), held.ino()), (named.dev(), named.ino()));
    }

    #[test]
    fn a_failed_verified_backup_leaves_no_destination_lock() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        let copy_root = tempfile::tempdir().unwrap();
        let copy = copy_root.path().join("nq.db");
        crate::BACKUP_VERIFY_FAULT_FOR_TEST.with(|armed| armed.set(true));
        let error = store.backup_verified(&copy).expect_err("injected fault");
        assert!(error.to_string().contains("injected backup verification fault"));
        let left: Vec<_> = std::fs::read_dir(copy_root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert!(left.is_empty(), "failed backup left {left:?}");
        // The source's own lock is untouched and a later backup succeeds.
        assert!(lock_path(&path).exists());
        store.backup_verified(&copy).expect("backup after a failed attempt");
    }

    #[test]
    fn verified_backup_advances_on_a_read_only_wal_snapshot() {
        use std::os::unix::fs::PermissionsExt;

        let (completed, result) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let (root, path, mut store) = tiny_store();
            store.record_status(&status(0, 1024)).unwrap();
            let expected = stored_status_ids(&store);
            assert!(std::fs::metadata(&path).unwrap().len() > 64 * 4096);
            store.checkpoint_wal().unwrap();
            drop(store);
            for member in [&path, &sidecar(&path, "-wal"), &sidecar(&path, "-shm")] {
                std::fs::set_permissions(member, std::fs::Permissions::from_mode(0o400)).unwrap();
            }

            let source = crate::Store::open_read_only(&path).unwrap();
            let direct = root.path().join("backup.db");
            let pinned = root.path().join("pinned.db");
            source.backup_verified(&direct).unwrap();
            source.with_read_snapshot(|snapshot, _| snapshot.backup_verified(&pinned)).unwrap();
            for copy in [direct, pinned] {
                let copy = crate::Store::open_read_only(copy).unwrap();
                assert_eq!(stored_status_ids(&copy), expected);
            }
            completed.send(()).unwrap();
        });
        result.recv_timeout(std::time::Duration::from_secs(10))
            .expect("backup must advance past its first page batch");
        worker.join().unwrap();
    }

    #[test]
    fn closed_private_copy_sidecars_are_retired_under_their_own_guard() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        drop(store);
        let copy_root = tempfile::tempdir().unwrap();
        let copy = copy_root.path().join("nq.db");
        crate::Store::open_read_only(&path)
            .unwrap()
            .backup_verified(&copy)
            .unwrap();
        let archived = crate::Store::open(&copy).unwrap();
        archived.prepare_archive_copy().unwrap();
        drop(archived);
        std::fs::write(sidecar(&copy, "-shm"), [0_u8; 32]).unwrap();
        std::fs::write(sidecar(&copy, "-wal"), []).unwrap();
        assert!(lock_path(&copy).is_file());

        retire_private_copy_sidecars(&copy).unwrap();

        let mut names = std::fs::read_dir(copy_root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        names.sort();
        assert_eq!(names, ["nq.db"]);
        drop(crate::Store::open_immutable(&copy).unwrap());
        // The source store's own lock is untouched by retiring the copy's.
        assert!(lock_path(&path).is_file());
    }

    #[test]
    fn a_private_copy_with_committed_wal_frames_is_not_retired() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nq.db");
        drop(
            crate::Store::initialize_with_capacity(
                &path,
                DEFAULT_HORIZON_SECONDS,
                Some(8 * 1024 * 1024),
                Some(0),
                Some(0),
            )
            .unwrap(),
        );
        let mut store = crate::Store::open(&path).unwrap();
        store.record_status(&status(0, 1024)).unwrap();
        drop(store);
        let wal = std::fs::metadata(sidecar(&path, "-wal")).unwrap().len();
        assert!(wal > 0, "the last commit remains WAL-resident after close");

        let error = retire_private_copy_sidecars(&path).unwrap_err();
        assert!(
            matches!(error, StoreError::Integrity(ref text) if text.contains("write-ahead log")),
            "{error:?}"
        );
        assert_eq!(
            std::fs::metadata(sidecar(&path, "-wal")).unwrap().len(),
            wal
        );
        assert!(lock_path(&path).is_file());
        assert!(sidecar(&path, "-shm").is_file());
    }

    #[test]
    fn a_held_guard_prevents_retiring_its_lock() {
        let (_root, path, store) = tiny_store();
        drop(store);
        let held = operation_guard(&path).unwrap();
        let before = std::fs::symlink_metadata(lock_path(&path)).unwrap().ino();
        let error =
            retire_private_copy_sidecars_with_timeout(&path, std::time::Duration::from_millis(10))
                .unwrap_err();
        assert!(
            matches!(error, StoreError::Refused(crate::Refusal::Contention(ref text)) if text.contains("concurrent writer owns operation guard"))
        );
        assert_eq!(
            std::fs::symlink_metadata(lock_path(&path)).unwrap().ino(),
            before
        );
        drop(held);
    }

    #[test]
    fn explicit_wal_checkpoint_folds_the_last_commit_or_refuses_and_keeps_it() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        let wal = sidecar(&path, "-wal");
        let resident = std::fs::metadata(&wal).unwrap().len();
        assert!(resident > 0);
        let main_only = |label: &str| -> i64 {
            let copy_root = tempfile::tempdir().unwrap();
            let copy = copy_root.path().join("nq.db");
            std::fs::copy(&path, &copy).unwrap();
            Connection::open(&copy)
                .unwrap()
                .query_row("SELECT COUNT(*) FROM status_events", [], |row| row.get(0))
                .unwrap_or_else(|error| panic!("{label}: {error}"))
        };
        assert_eq!(main_only("before"), 0, "the commit is WAL-resident");

        let reader =
            Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM status_events", [], |row| row.get(0))
            .unwrap();
        let error = store.checkpoint_wal().unwrap_err();
        assert!(
            matches!(error, StoreError::Refused(crate::Refusal::Contention(ref text)) if text.contains("prevents bounded WAL checkpoint")),
            "{error:?}"
        );
        // A reader's snapshot blocks the reset, not the backfill already
        // admitted by the preflight: the WAL itself is kept.
        assert!(std::fs::metadata(&wal).unwrap().len() >= resident);
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);

        store.checkpoint_wal().unwrap();
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        assert_eq!(main_only("checkpointed"), 1);
        drop(store);
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
        assert_eq!(
            stored_status_ids(&crate::Store::open(&path).unwrap()).len(),
            1
        );
    }

    #[test]
    fn leftover_cold_rollback_journal_is_charged_without_removal() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        let before = observe(&path).unwrap().occupied_bytes;
        let mut name = path.as_os_str().to_owned();
        name.push("-journal");
        let journal = PathBuf::from(name);
        std::fs::write(&journal, [0_u8; 1024]).unwrap();
        assert!(observe(&path).unwrap().occupied_bytes >= before + 1024);
        store.capacity.as_ref().unwrap().preflight(&path).unwrap();
        assert_eq!(std::fs::metadata(&journal).unwrap().len(), 1024);
        assert_eq!(stored_status_ids(&store).len(), 1);
        std::fs::remove_file(&journal).unwrap();
        store.record_status(&status(1, 1024)).unwrap();
    }

    #[test]
    fn unavailable_advisory_watermark_preserves_open_and_allocates_no_temporary() {
        let (_root, path, mut store) = tiny_store();
        let watermark = crate::watermark_path(&path);
        std::fs::create_dir(&watermark).unwrap();
        let metadata = std::fs::metadata(&watermark).unwrap();
        assert!(observe(&path).unwrap().auxiliary_occupied_bytes >= metadata.blocks() * 512);
        let error = preflight_watermark(&path, 128).unwrap_err();
        assert!(matches!(error, StoreError::WatermarkWrite(_)));
        store.record_status(&status(0, 1024)).unwrap();
        drop(store);
        let reopened = crate::Store::open(&path).unwrap();
        assert_eq!(stored_status_ids(&reopened).len(), 1);
        assert!(watermark.is_dir());
        assert!(!std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .contains(".tmp-")
            }));
    }

    #[test]
    fn real_delete_journal_crash_recovers_prior_committed_rows() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        store.prepare_archive_copy().unwrap();
        drop(store);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "capacity::tests::crash_after_delete_journal_write",
                "--ignored",
            ])
            .env("NQ_CAPACITY_CRASH_FIXTURE", &path)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(
            journal_recovery_extent(&path).unwrap().is_some(),
            "fixture created a real SQLite hot journal"
        );
        let reopened = crate::Store::open(&path).unwrap();
        assert_eq!(stored_status_ids(&reopened), vec!["capacity-status-0"]);
        reopened.validate().unwrap();
        assert!(journal_recovery_extent(&path).unwrap().is_none());
        assert!(observe(&path).unwrap().occupied_bytes <= 8 * 1024 * 1024);
    }

    #[test]
    #[ignore = "subprocess qualification helper"]
    fn crash_after_delete_journal_write() {
        let Ok(path) = std::env::var("NQ_CAPACITY_CRASH_FIXTURE") else {
            return;
        };
        let connection = Connection::open(path).unwrap();
        connection.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA cache_size=1; PRAGMA cache_spill=ON; PRAGMA synchronous=FULL; BEGIN IMMEDIATE;").unwrap();
        for index in 1000..1008 {
            let input = status(index, 64 * 1024);
            connection.execute("INSERT INTO status_events(status_event_id,component_kind,component_id,state,code,detail_json,observed_at) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                rusqlite::params![input.status_event_id,input.component_kind,input.component_id,input.state,input.code,input.detail.as_bytes(),input.observed_at]).unwrap();
        }
        // Deliberately bypass connection Drop in this isolated crash fixture.
        std::process::exit(0);
    }

    #[test]
    fn cold_wal_bootstrap_refuses_small_file_limit_before_shm_creation() {
        let (_root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        drop(store);
        let mut wal_name = path.as_os_str().to_owned();
        wal_name.push("-wal");
        assert!(std::fs::metadata(PathBuf::from(wal_name)).unwrap().len() > 32);
        let mut shm_name = path.as_os_str().to_owned();
        shm_name.push("-shm");
        let shm = PathBuf::from(shm_name);
        match std::fs::remove_file(&shm) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => panic!("remove owned cold SHM fixture: {error}"),
        }
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "capacity::tests::small_limit_bootstrap_helper",
                "--ignored",
            ])
            .env("NQ_CAPACITY_SMALL_LIMIT_FIXTURE", &path)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(
            !shm.exists(),
            "bootstrap refusal must precede SQLite SHM allocation"
        );
        let reopened = crate::Store::open(&path).unwrap();
        assert_eq!(stored_status_ids(&reopened).len(), 1);
    }

    #[test]
    #[ignore = "subprocess qualification helper"]
    fn small_limit_bootstrap_helper() {
        let Ok(path) = std::env::var("NQ_CAPACITY_SMALL_LIMIT_FIXTURE") else {
            return;
        };
        nix::sys::resource::setrlimit(Resource::RLIMIT_FSIZE, 8192, 8192).unwrap();
        let error = crate::Store::open(&path)
            .err()
            .expect("bootstrap must refuse");
        assert!(matches!(error, StoreError::Refused(crate::Refusal::Capacity(ref text)) if text.contains("bootstrap SHM")));
        for error in [
            crate::Store::database_schema_version(&path).err(),
            crate::Store::open_read_only(&path).err(),
            crate::Store::open_v3_upgrade_source_read_only(&path).err(),
            crate::Store::open_v4_upgrade_source_read_only(&path).err(),
        ] {
            assert!(
                matches!(error, Some(StoreError::Refused(crate::Refusal::Capacity(ref text))) if text.contains("bootstrap SHM"))
            );
        }
    }

    const MIB: u64 = 1024 * 1024;

    fn configured(ceiling: u64) -> ConfiguredRetention {
        ConfiguredRetention {
            horizon_seconds: DEFAULT_HORIZON_SECONDS,
            byte_ceiling: Some(ceiling),
            reserve_bytes: Some(0),
            auxiliary_bytes: Some(0),
        }
    }

    fn persisted_capacity_bytes(path: &Path) -> Vec<u8> {
        let read =
            Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        read.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        read.query_row(
            "SELECT capacity_json FROM retention_state WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    /// Main and WAL bytes; a no-write operation must leave both unchanged.
    fn store_bytes(path: &Path) -> (Vec<u8>, Option<Vec<u8>>) {
        (
            std::fs::read(path).unwrap(),
            std::fs::read(sidecar(path, "-wal")).ok(),
        )
    }

    fn closed_tiny_store() -> (tempfile::TempDir, PathBuf) {
        let (root, path, mut store) = tiny_store();
        store.record_status(&status(0, 1024)).unwrap();
        drop(store);
        (root, path)
    }

    fn is_contention(error: &StoreError) -> bool {
        matches!(error, StoreError::Refused(crate::Refusal::Contention(_)))
    }

    #[test]
    fn readmission_grows_the_ceiling_with_canonical_rederived_envelope() {
        let (_root, path) = closed_tiny_store();
        let receipt = readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), false).unwrap();
        assert!(receipt.applied);
        assert_eq!(receipt.outcome, "grown");
        assert_eq!(receipt.schema, CAPACITY_READMISSION_SCHEMA);
        let prior = &receipt.prior;
        let current = &receipt.current;
        assert_eq!(prior.policy.byte_ceiling, Some(8 * MIB));
        assert_eq!(
            current.policy,
            CapacityPolicy {
                byte_ceiling: Some(16 * MIB),
                ..prior.policy.clone()
            }
        );
        assert_eq!(
            current.observed, prior.observed,
            "admission observation kept"
        );
        assert_eq!(
            current,
            &OperatingEnvelope::derive(
                current.policy.clone(),
                prior.observed.clone(),
                prior.page_size,
                0
            )
            .unwrap()
        );
        assert!(current.max_pages > prior.max_pages);
        let bytes = persisted_capacity_bytes(&path);
        let document = crate::CanonicalDocument::from_canonical_bytes(bytes.clone()).unwrap();
        assert_eq!(
            bytes,
            crate::CanonicalDocument::from_serializable(current)
                .unwrap()
                .as_bytes()
        );
        assert_eq!(document.digest(), receipt.current_sha256);
        assert_ne!(receipt.prior_sha256, receipt.current_sha256);
        assert_eq!(
            std::fs::metadata(sidecar(&path, "-wal")).map_or(0, |metadata| metadata.len()),
            0,
            "re-admission leaves a truncated WAL"
        );

        let old = crate::Store::open_with_capacity(
            &path,
            DEFAULT_HORIZON_SECONDS,
            Some(8 * MIB),
            Some(0),
            Some(0),
        )
        .err()
        .expect("old configuration refused");
        assert!(
            old.to_string().contains("explicit re-admission required"),
            "{old}"
        );
        let mut reopened = crate::Store::open_with_capacity(
            &path,
            DEFAULT_HORIZON_SECONDS,
            Some(16 * MIB),
            Some(0),
            Some(0),
        )
        .unwrap();
        assert_eq!(reopened.capacity.as_ref(), Some(current));
        assert_eq!(max_page_count(&reopened), current.max_pages);
        reopened.record_status(&status(1, 1024)).unwrap();
        assert_eq!(stored_status_ids(&reopened).len(), 2);
        reopened.validate().unwrap();
    }

    #[test]
    fn readmission_arithmetic_matches_the_production_figures() {
        let mut requested = policy(12 * 1024 * MIB);
        requested.auxiliary_bytes = 64 * MIB;
        let prior =
            OperatingEnvelope::derive(requested.clone(), observation(200 * 1024 * MIB), 4096, 0)
                .unwrap();
        assert_eq!(prior.max_pages, 1_558_061);
        requested.byte_ceiling = Some(14 * 1024 * MIB);
        let grown = OperatingEnvelope::derive(requested, prior.observed, 4096, 0).unwrap();
        assert_eq!(
            (grown.max_pages, grown.main_bytes, grown.wal_bytes),
            (1_819_185, 7_451_381_760, 7_495_108_152)
        );
    }

    #[test]
    fn readmission_dry_run_and_equal_envelope_write_nothing() {
        let (_root, path) = closed_tiny_store();
        let before = store_bytes(&path);
        let dry = readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), true).unwrap();
        assert!(!dry.applied);
        assert_eq!(dry.outcome, "would_grow");
        assert_eq!(dry.current.policy.byte_ceiling, Some(16 * MIB));
        assert_eq!(store_bytes(&path), before, "dry run changed store bytes");

        let same = readmit_byte_ceiling(&path, 8 * MIB, &configured(8 * MIB), false).unwrap();
        assert!(!same.applied);
        assert_eq!(same.outcome, "unchanged");
        assert_eq!(same.current, same.prior);
        assert_eq!(same.current_sha256, same.prior_sha256);
        assert_eq!(
            store_bytes(&path),
            before,
            "unchanged envelope was rewritten"
        );
    }

    #[test]
    fn readmission_refuses_while_a_writer_or_reader_holds_the_store() {
        let (_root, path) = closed_tiny_store();
        let before = store_bytes(&path);
        let request =
            |dry_run| readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), dry_run);

        let open = crate::Store::open(&path).unwrap();
        for dry_run in [true, false] {
            let error = request(dry_run).unwrap_err();
            assert!(is_contention(&error), "{error:?}");
        }
        drop(open);

        let reader = hold_reader(&path);
        let error = request(false).unwrap_err();
        assert!(is_contention(&error), "{error:?}");
        reader.execute_batch("ROLLBACK").unwrap();
        drop(reader);

        let writer = Connection::open(&path).unwrap();
        writer
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        let error = request(false).unwrap_err();
        assert!(is_contention(&error), "{error:?}");
        writer.execute_batch("ROLLBACK").unwrap();
        drop(writer);

        let guard = operation_guard(&path).unwrap();
        let started = std::time::Instant::now();
        let error = request(false).unwrap_err();
        assert!(is_contention(&error), "{error:?}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "waited"
        );
        drop(guard);

        assert_eq!(store_bytes(&path), before, "a refusal wrote");
        assert!(request(false).unwrap().applied);
    }

    #[test]
    fn readmission_refuses_shrink_and_ceilings_below_current_pages() {
        let (_root, path) = closed_tiny_store();
        readmit_byte_ceiling(&path, 32 * MIB, &configured(32 * MIB), false).unwrap();
        let before = store_bytes(&path);
        let shrink =
            readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), false).unwrap_err();
        assert!(
            matches!(&shrink, StoreError::Invariant(text) if text.contains("only grows")),
            "{shrink:?}"
        );
        let tiny = readmit_byte_ceiling(&path, MIB, &configured(MIB), false).unwrap_err();
        assert!(
            matches!(tiny, StoreError::Refused(crate::Refusal::Capacity(_))),
            "{tiny:?}"
        );
        assert_eq!(store_bytes(&path), before);
    }

    #[test]
    fn readmission_refuses_to_fix_an_automatic_ceiling_without_growth() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nq.db");
        let store = crate::Store::initialize_with_capacity(
            &path,
            DEFAULT_HORIZON_SECONDS,
            None,
            Some(0),
            Some(0),
        )
        .unwrap();
        let ceiling = store.capacity.as_ref().unwrap().aggregate_bytes;
        drop(store);
        let before = store_bytes(&path);

        let error = readmit_byte_ceiling(&path, ceiling, &configured(ceiling), false)
            .expect_err("changing an automatic ceiling to an equal fixed ceiling is not growth");
        assert!(matches!(&error, StoreError::Invariant(message) if message.contains("only grows")));
        assert_eq!(store_bytes(&path), before);
    }

    #[test]
    fn readmission_refuses_configuration_that_does_not_state_the_new_policy() {
        let (_root, path) = closed_tiny_store();
        let before = store_bytes(&path);
        let mut stale = configured(8 * MIB);
        let mut horizon = configured(16 * MIB);
        horizon.horizon_seconds += 1;
        let mut automatic_reserve = configured(16 * MIB);
        automatic_reserve.reserve_bytes = None;
        let mut auxiliary = configured(16 * MIB);
        auxiliary.auxiliary_bytes = None;
        for configuration in [
            &mut stale,
            &mut horizon,
            &mut automatic_reserve,
            &mut auxiliary,
        ] {
            let error = readmit_byte_ceiling(&path, 16 * MIB, configuration, false).unwrap_err();
            assert!(
                matches!(&error, StoreError::Invariant(text)
                    if text.contains("[retention].byte_ceiling = 16777216")),
                "{error:?}"
            );
        }
        assert_eq!(store_bytes(&path), before);
    }

    #[test]
    fn readmission_refuses_foreign_application_identity() {
        let (_root, path) = closed_tiny_store();
        let connection = Connection::open(&path).unwrap();
        connection
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        connection.pragma_update(None, "application_id", 0).unwrap();
        drop(connection);
        let before = store_bytes(&path);

        let error = readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), false)
            .expect_err("a foreign application ID must prevent capacity changes");
        assert!(matches!(error, StoreError::ApplicationIdMismatch { .. }));
        assert_eq!(store_bytes(&path), before);
    }

    #[test]
    fn readmission_refuses_drifted_schema() {
        let (_root, path) = closed_tiny_store();
        let connection = Connection::open(&path).unwrap();
        connection
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        connection
            .execute_batch("CREATE TABLE unexpected_schema_object (id INTEGER PRIMARY KEY)")
            .unwrap();
        drop(connection);
        let before = store_bytes(&path);

        let error = readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), false)
            .expect_err("schema drift must prevent capacity changes");
        assert!(matches!(error, StoreError::Integrity(_)), "{error:?}");
        assert_eq!(store_bytes(&path), before);
    }

    #[test]
    fn readmission_dry_run_refuses_readers_in_rollback_journal_mode() {
        let (_root, path) = closed_tiny_store();
        let connection = Connection::open(&path).unwrap();
        let mode: String = connection
            .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "delete");
        drop(connection);
        let reader = hold_reader(&path);
        let before = store_bytes(&path);

        let error = readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), true)
            .expect_err("dry run must require exclusive access in rollback journal mode");
        assert!(is_contention(&error), "{error:?}");
        assert_eq!(store_bytes(&path), before);
        drop(reader);
        let receipt = readmit_byte_ceiling(&path, 16 * MIB, &configured(16 * MIB), true).unwrap();
        assert_eq!(receipt.outcome, "would_grow");
        assert_eq!(store_bytes(&path), before);
    }

    /// Replace the persisted envelope of a closed store, canonically.
    fn persist_envelope(path: &Path, envelope: &OperatingEnvelope) {
        let connection = Connection::open(path).unwrap();
        connection
            .set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        connection
            .execute(
                "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
                [crate::CanonicalDocument::from_serializable(envelope)
                    .unwrap()
                    .as_bytes()],
            )
            .unwrap();
        connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
    }

    #[test]
    fn readmission_refuses_when_the_filesystem_reserve_would_not_admit() {
        let (_root, path) = closed_tiny_store();
        // Recorded admission saw far more free space than exists now, with an
        // explicit reserve equal to today's free bytes: the persisted envelope
        // is internally consistent, but growth cannot keep the reserve.
        let now = observe(&path).unwrap();
        let mut admitted = now.clone();
        admitted.available_bytes += 64 * 1024 * MIB;
        let policy = CapacityPolicy {
            horizon_seconds: DEFAULT_HORIZON_SECONDS,
            byte_ceiling: Some(8 * MIB),
            reserve_bytes: now.available_bytes,
            reserve_is_automatic: false,
            auxiliary_bytes: 0,
        };
        let envelope = OperatingEnvelope::derive(policy, admitted, 4096, 0).unwrap();
        persist_envelope(&path, &envelope);
        let before = store_bytes(&path);
        let configuration = ConfiguredRetention {
            reserve_bytes: Some(now.available_bytes),
            ..configured(1024 * MIB)
        };
        let error = readmit_byte_ceiling(&path, 1024 * MIB, &configuration, false).unwrap_err();
        assert!(
            matches!(&error, StoreError::Refused(crate::Refusal::Capacity(text))
                if text.contains("reserve")),
            "{error:?}"
        );
        assert_eq!(store_bytes(&path), before);
    }

    #[test]
    fn readmission_refuses_when_the_file_limit_would_not_admit() {
        let (_root, path) = closed_tiny_store();
        let before = store_bytes(&path);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "capacity::tests::readmission_file_limit_helper",
                "--ignored",
            ])
            .env("NQ_READMISSION_FILE_LIMIT_FIXTURE", &path)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        assert_eq!(store_bytes(&path), before);
        assert!(
            readmit_byte_ceiling(&path, 32 * MIB, &configured(32 * MIB), false)
                .unwrap()
                .applied
        );
    }

    #[test]
    #[ignore = "subprocess qualification helper"]
    fn readmission_file_limit_helper() {
        let Ok(path) = std::env::var("NQ_READMISSION_FILE_LIMIT_FIXTURE") else {
            return;
        };
        nix::sys::resource::setrlimit(Resource::RLIMIT_FSIZE, 4 * MIB, 4 * MIB).unwrap();
        let error = readmit_byte_ceiling(Path::new(&path), 32 * MIB, &configured(32 * MIB), false)
            .unwrap_err();
        assert!(
            matches!(&error, StoreError::Refused(crate::Refusal::Capacity(text))
                if text.contains("per-file limit")),
            "{error:?}"
        );
    }

    #[test]
    fn capacity_inspection_is_schema_checked_without_claiming_history_integrity() {
        let (_root, path, store) = tiny_store();
        // Valid SQL/JSON but noncanonical history: ordinary verified open refuses.
        store.connection.execute(
            "INSERT INTO status_events(status_event_id,component_kind,component_id,state,code,detail_json,observed_at) VALUES('unverified-history','daemon','fixture','unknown','fixture',?1,'2026-10-09T00:00:00Z')",
            [b"{ \"fixture\": true }".as_slice()],
        ).unwrap();
        let before = store.retention_capacity_document().unwrap();
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        assert!(crate::Store::open_read_only(&path).is_err());
        let report = crate::Store::inspect_capacity(&path).unwrap();
        assert_eq!(report.preflight, "admit");
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let connection = Connection::open(&path).unwrap();
        let recorded: Vec<u8> = connection
            .query_row(
                "SELECT capacity_json FROM retention_state WHERE singleton=1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(recorded, before.as_bytes());
        let oversized = crate::CanonicalDocument::from_serializable(
            &serde_json::json!({"padding": "x".repeat(16_384)}),
        )
        .unwrap();
        connection
            .execute(
                "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
                [oversized.as_bytes()],
            )
            .unwrap();
        assert!(
            crate::Store::inspect_capacity(&path)
                .unwrap_err()
                .to_string()
                .contains("metadata exceeds 16 KiB")
        );
        connection
            .execute_batch("PRAGMA application_id=123")
            .unwrap();
        assert!(matches!(
            crate::Store::inspect_capacity(&path),
            Err(StoreError::ApplicationIdMismatch { .. })
        ));
    }

    #[test]
    fn capacity_report_refuses_missing_admission_limit_instead_of_claiming_unlimited() {
        let (_root, path, store) = tiny_store();
        let mut document: serde_json::Value =
            serde_json::from_slice(store.retention_capacity_document().unwrap().as_bytes())
                .unwrap();
        document["observed"]
            .as_object_mut()
            .unwrap()
            .remove("file_limit_bytes");
        let incomplete = crate::CanonicalDocument::from_serializable(&document).unwrap();
        store
            .connection
            .execute(
                "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
                [incomplete.as_bytes()],
            )
            .unwrap();
        drop(store);
        let error = crate::Store::inspect_capacity(&path).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("admission file-limit observation unavailable")
        );
    }

    #[test]
    fn capacity_report_distinguishes_admission_from_lower_inspection_limit() {
        let (_root, path, store) = tiny_store();
        let before = store.retention_capacity_document().unwrap();
        let envelope: OperatingEnvelope = serde_json::from_slice(before.as_bytes()).unwrap();
        assert!(envelope.main_bytes > 1024 * 1024);
        drop(store);
        let bytes = std::fs::read(&path).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "capacity::tests::lower_limit_capacity_report_helper",
                "--ignored",
            ])
            .env("NQ_CAPACITY_REPORT_FIXTURE", &path)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        let reopened = crate::Store::open_read_only(&path).unwrap();
        assert_eq!(reopened.retention_capacity_document().unwrap(), before);
    }

    #[test]
    #[ignore = "isolated process file-limit fixture"]
    fn lower_limit_capacity_report_helper() {
        let Ok(path) = std::env::var("NQ_CAPACITY_REPORT_FIXTURE") else {
            return;
        };
        nix::sys::resource::setrlimit(Resource::RLIMIT_FSIZE, 1024 * 1024, 1024 * 1024).unwrap();
        let store = crate::Store::open_read_only(Path::new(&path)).unwrap();
        let envelope: OperatingEnvelope =
            serde_json::from_slice(store.retention_capacity_document().unwrap().as_bytes())
                .unwrap();
        let report = store.capacity_report().unwrap();
        assert_eq!(report.requested_byte_ceiling, Some(8 * 1024 * 1024));
        assert_eq!(
            report.admission_file_limit_bytes,
            envelope.observed.file_limit_bytes
        );
        assert_ne!(report.admission_file_limit_bytes, Some(1024 * 1024));
        assert_eq!(report.inspection_file_limit_bytes, Some(1024 * 1024));
        assert_eq!(report.wal_bytes, envelope.wal_bytes);
        assert!(report.wal_bytes > report.main_bytes);
        assert!(report.aggregate_bytes > report.main_bytes + report.wal_bytes);
        assert!(
            report
                .preflight
                .contains("current per-file limit is below persisted envelope")
        );
        let value = serde_json::to_value(report).unwrap();
        assert_eq!(value["inspection_file_limit_bytes"], 1024 * 1024);
        assert!(value.get("admission_file_limit_bytes").is_some());
    }

    #[test]
    fn arithmetic_overflow_refuses() {
        let mut observed = observation(u64::MAX);
        observed.occupied_bytes = 1;
        assert!(OperatingEnvelope::derive(policy(1024), observed, 4096, 0).is_err());
    }
}

/// Cooperating-writer guard retained through SQLite commit or rollback.
pub(crate) type OperationGuard = nix::fcntl::Flock<std::fs::File>;

pub(crate) fn operation_guard(path: &Path) -> Result<OperationGuard, StoreError> {
    operation_guard_with_timeout(path, std::time::Duration::from_secs(5))
}

fn operation_guard_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<OperationGuard, StoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(envelope_fault("database requires an unaliased regular pathname"));
        }
    }
    let lock = capacity_lock_path(path)?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_CLOEXEC | nix::libc::O_NOFOLLOW)
            .open(&lock)?;
        if !file.metadata()?.is_file() {
            return Err(envelope_fault("capacity lock is not a regular file"));
        }
        let error = match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock)
        {
            Ok(guard) => {
                // The lock is the inode currently named by the lock path. A
                // guard won on an inode that was unlinked (by the owner of a
                // private copy) or replaced while this process waited would
                // coexist with a guard on the named inode, so it is dropped and
                // the current name is locked instead.
                let held = guard.metadata()?;
                match std::fs::symlink_metadata(&lock) {
                    Ok(named) if (named.dev(), named.ino()) == (held.dev(), held.ino()) => {
                        return Ok(guard);
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
                nix::errno::Errno::EWOULDBLOCK
            }
            Err((_, error)) => error,
        };
        if !matches!(
            error,
            nix::errno::Errno::EWOULDBLOCK | nix::errno::Errno::EINTR
        ) {
            return Err(refusal(format!(
                "operation guard acquisition failed: {error}"
            )));
        }
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(contention(format!(
                "concurrent writer owns operation guard after bounded wait: {error}"
            )));
        }
        std::thread::sleep((deadline - now).min(std::time::Duration::from_millis(2)));
    }
}

pub(crate) fn capacity_lock_path(path: &Path) -> Result<PathBuf, StoreError> {
    let parent = std::fs::canonicalize(
        path.parent()
            .ok_or_else(|| refusal("database has no parent"))?,
    )?;
    let mut name = path
        .file_name()
        .ok_or_else(|| refusal("database has no file name"))?
        .to_owned();
    name.push(".capacity.lock");
    Ok(parent.join(name))
}

/// Remove the SQLite and capacity sidecars of a private database copy whose
/// connections have all closed, such as an archive staging copy.
///
/// The caller must own the copy exclusively: it was created under a fresh
/// private path by this process and no connection to it remains open. The
/// copy's own operation guard is acquired first (a bounded wait), so a lock
/// held by any other cooperating process is never removed, and the lock file
/// is unlinked while that guard is held; a waiter on the unlinked inode
/// re-locks the current name (see `operation_guard_with_timeout`). A
/// non-empty write-ahead log or a rollback journal holds committed or
/// uncommitted state that is not in the main file and is refused, leaving
/// every member in place. The empty WAL and the SHM index carry no state.
///
/// # Errors
///
/// Returns a refusal when another process holds the copy's guard, and an
/// integrity error when the main file does not hold the complete copy.
pub fn retire_private_copy_sidecars(path: &Path) -> Result<(), StoreError> {
    retire_private_copy_sidecars_with_timeout(path, std::time::Duration::from_secs(5))
}

fn retire_private_copy_sidecars_with_timeout(
    path: &Path,
    timeout: std::time::Duration,
) -> Result<(), StoreError> {
    let member = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let guard = operation_guard_with_timeout(path, timeout)?;
    match std::fs::symlink_metadata(member("-journal")) {
        Ok(_) => {
            return Err(StoreError::Integrity(
                "private copy has a rollback journal; its main file is not complete".into(),
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let mut removable = Vec::new();
    for suffix in ["-wal", "-shm"] {
        match std::fs::symlink_metadata(member(suffix)) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(envelope_fault("private copy sidecar is not a regular file"));
            }
            Ok(metadata) if suffix == "-wal" && metadata.len() != 0 => {
                return Err(StoreError::Integrity(format!(
                    "private copy write-ahead log holds {} bytes not in its main file",
                    metadata.len()
                )));
            }
            Ok(_) => removable.push(member(suffix)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    for sidecar in removable {
        std::fs::remove_file(sidecar)?;
    }
    std::fs::remove_file(capacity_lock_path(path)?)?;
    drop(guard);
    Ok(())
}

pub(crate) struct GuardedTransaction<'a> {
    pub(crate) transaction: rusqlite::Transaction<'a>,
    // Ownership is retained solely for its destructor after SQLite completion.
    #[allow(dead_code)]
    pub(crate) guard: Option<OperationGuard>,
    // Declared after the transaction, so it drops after the rollback.
    #[allow(dead_code)]
    pub(crate) ceiling: CeilingScope,
}
impl<'a> std::ops::Deref for GuardedTransaction<'a> {
    type Target = rusqlite::Transaction<'a>;
    fn deref(&self) -> &Self::Target {
        &self.transaction
    }
}
impl GuardedTransaction<'_> {
    pub(crate) fn commit(self) -> Result<(), rusqlite::Error> {
        self.transaction.commit()
    }
    #[allow(dead_code)]
    pub(crate) fn rollback(self) -> Result<(), rusqlite::Error> {
        self.transaction.rollback()
    }
}

pub(crate) fn admit_maintenance(
    path: &Path,
    horizon: u64,
    ceiling: Option<u64>,
    reserve: Option<u64>,
    auxiliary: Option<u64>,
) -> Result<(OperationGuard, OperatingEnvelope), StoreError> {
    let observed = observe(path)?;
    if observed.file_limit_bytes.is_some_and(|limit| limit < 8192) {
        return Err(refusal(
            "per-file limit cannot admit maintenance inspection",
        ));
    }
    let guard = operation_guard(path)?;
    bootstrap_preflight(path)?;
    recover_hot_journal(path)?;
    let read = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    read.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let page_size = read.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages = read.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    let policy = resolve_policy(horizon, ceiling, reserve, auxiliary, &observed)?;
    let envelope = OperatingEnvelope::derive(policy, observed, page_size, pages)?;
    envelope.preflight(path)?;
    Ok((guard, envelope))
}

/// Admit maintenance of an established store under its persisted operating
/// envelope, exactly as recorded: nothing is re-derived or resized.
pub(crate) fn admit_persisted_maintenance(
    path: &Path,
) -> Result<(OperationGuard, OperatingEnvelope), StoreError> {
    let observed = observe(path)?;
    if observed.file_limit_bytes.is_some_and(|limit| limit < 8192) {
        return Err(refusal(
            "per-file limit cannot admit maintenance inspection",
        ));
    }
    let guard = operation_guard(path)?;
    bootstrap_preflight(path)?;
    recover_hot_journal(path)?;
    let read = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    read.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let bytes: Vec<u8> = read.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let envelope: OperatingEnvelope = serde_json::from_slice(&bytes).map_err(|error| {
        StoreError::Invariant(format!("persisted capacity envelope invalid: {error}"))
    })?;
    envelope.preflight(path)?;
    Ok((guard, envelope))
}

pub(crate) fn admit_backup_destination(
    source: &Path,
    destination: &Path,
) -> Result<(OperationGuard, OperationGuard, OperatingEnvelope), StoreError> {
    let source_guard = operation_guard(source)?;
    let destination_guard = operation_guard(destination)?;
    bootstrap_preflight(source)?;
    let read = Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    read.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let page_size = read.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages = read.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    let observed = observe(destination)?;
    let policy = resolve_policy(DEFAULT_HORIZON_SECONDS, None, None, None, &observed)?;
    let envelope = OperatingEnvelope::derive(policy, observed, page_size, pages)?;
    envelope.preflight(destination)?;
    Ok((source_guard, destination_guard, envelope))
}

/// Page cache of a backup destination connection, in KiB.
pub(crate) const BACKUP_TARGET_CACHE_KIB: i64 = 64 * 1024;

/// Configure a fresh, private backup destination. [`configure`] disables
/// cache spill so a live store's WAL transaction appends at most one frame per
/// page; a destination is instead written in one rollback-journal transaction
/// over an empty file, which journals no page and whose spilled pages land in
/// the main file under the same page ceiling. Spill is therefore re-enabled
/// over a bounded page cache, so the copy's memory no longer grows with the
/// store it copies.
pub(crate) fn configure_backup_target(
    connection: &Connection,
    envelope: &OperatingEnvelope,
) -> Result<(), StoreError> {
    connection.pragma_update(None, "page_size", envelope.page_size)?;
    configure(connection, envelope)?;
    let journal_mode: String =
        connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("delete") {
        return Err(envelope_fault(
            "backup destination is not in rollback-journal mode",
        ));
    }
    connection.pragma_update(None, "cache_size", -BACKUP_TARGET_CACHE_KIB)?;
    connection.pragma_update(None, "cache_spill", "ON")?;
    Ok(())
}

pub(crate) fn admit_backup_from_connection(
    source: &Connection,
    destination: &Path,
) -> Result<(OperationGuard, OperatingEnvelope), StoreError> {
    let guard = operation_guard(destination)?;
    let page_size = source.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages = source.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    let observed = observe(destination)?;
    let source_policy = backup_source_policy(source)?;
    let envelope = derive_backup_envelope(source_policy.as_ref(), observed, page_size, pages)?;
    envelope.preflight_with_source(destination, source_policy.is_some())?;
    Ok((guard, envelope))
}

fn derive_backup_envelope(
    source_policy: Option<&CapacityPolicy>,
    observed: CapacityObservation,
    page_size: u64,
    pages: u64,
) -> Result<OperatingEnvelope, StoreError> {
    let policy = match source_policy {
        Some(policy) => policy_for_destination(policy, &observed)?,
        None => resolve_policy(DEFAULT_HORIZON_SECONDS, None, None, None, &observed)?,
    };
    OperatingEnvelope::derive_with_source(
        policy,
        observed,
        page_size,
        pages,
        source_policy.is_some(),
    )
}

fn backup_source_policy(source: &Connection) -> Result<Option<CapacityPolicy>, StoreError> {
    let version = source.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))?;
    if !matches!(version, 15 | crate::SCHEMA_VERSION) {
        return Ok(None);
    }
    let bytes: Vec<u8> = source.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    // In-memory stores start with the schema's empty capacity document.
    if bytes == b"{}" {
        return Ok(None);
    }
    let envelope: OperatingEnvelope = serde_json::from_slice(&bytes)
        .map_err(|error| envelope_fault(format!("invalid backup source envelope: {error}")))?;
    envelope.validate_derivation()?;
    Ok(Some(envelope.policy))
}

fn wal_frame_ceiling(envelope: &OperatingEnvelope) -> Result<u64, StoreError> {
    Ok((envelope.wal_bytes - 32) / add(envelope.page_size, 24)?)
}

fn auxiliary_occupancy(database: &Path) -> Result<u64, StoreError> {
    let parent = database
        .parent()
        .ok_or_else(|| refusal("database has no parent"))?;
    let stem = database
        .file_name()
        .ok_or_else(|| refusal("database has no basename"))?
        .to_string_lossy();
    let watermark = format!("{stem}.validation-watermark.json");
    let capacity_lock = format!("{stem}.capacity.lock");
    let mut bytes = 0;
    for (index, entry) in std::fs::read_dir(parent)?.enumerate() {
        if index >= 100_000 {
            return Err(refusal("sidecar directory exceeds bounded inspection"));
        }
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name == capacity_lock
            || name == watermark
            || name.starts_with(&format!("{watermark}.tmp-"))
            || (name.starts_with(&format!("{stem}.")) && name.ends_with(".nqd.lock"))
        {
            let metadata = std::fs::symlink_metadata(entry.path())?;
            // An unavailable advisory watermark cannot prevent ordinary
            // operation. Charge its own allocation without adopting directory
            // contents or following a symlink; watermark writing refuses it
            // separately before allocating a replacement temporary.
            if !metadata.is_file() && name != watermark {
                return Err(refusal("known sidecar is not a regular file"));
            }
            bytes = add(
                bytes,
                metadata.len().max(
                    metadata
                        .blocks()
                        .checked_mul(512)
                        .ok_or_else(|| refusal("sidecar allocation overflow"))?,
                ),
            )?;
        }
    }
    Ok(bytes)
}

/// Bound the exact encoded watermark and simultaneous old/new sidecar allocation.
/// The Store caller already holds its cooperating operation guard.
pub(crate) fn preflight_watermark(database: &Path, encoded_bytes: usize) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(crate::watermark_path(database)) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(StoreError::WatermarkWrite(
                "validation watermark destination is not a regular file; no replacement temporary allocated".into(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(StoreError::WatermarkWrite(error.to_string())),
    }
    bootstrap_preflight(database)?;
    let read = Connection::open_with_flags(database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    read.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let bytes: Vec<u8> = read.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let envelope: OperatingEnvelope = serde_json::from_slice(&bytes)
        .map_err(|error| refusal(format!("invalid watermark operating envelope: {error}")))?;
    envelope.preflight(database)?;
    let observed = observe(database)?;
    let encoded_bytes =
        u64::try_from(encoded_bytes).map_err(|_| refusal("watermark length overflow"))?;
    if observed
        .file_limit_bytes
        .is_some_and(|limit| encoded_bytes > limit.saturating_sub(4096))
    {
        return Err(refusal("encoded watermark exceeds current per-file limit"));
    }
    let fragment = statvfs(
        database
            .parent()
            .ok_or_else(|| refusal("database has no parent"))?,
    )
    .map_err(|error| refusal(error.to_string()))?
    .fragment_size()
    .max(4096);
    let allocation = encoded_bytes
        .div_ceil(fragment)
        .checked_mul(fragment)
        .ok_or_else(|| refusal("watermark allocation overflow"))?;
    if add(observed.auxiliary_occupied_bytes, allocation)?
        > add(FIXED_ALLOWANCE, envelope.policy.auxiliary_bytes)?
    {
        return Err(refusal(
            "watermark replacement exceeds housekeeping allowance",
        ));
    }
    if add(observed.occupied_bytes, allocation)? > envelope.aggregate_bytes
        || observed.available_bytes < add(envelope.policy.reserve_bytes, allocation)?
    {
        return Err(refusal(
            "watermark replacement exceeds aggregate or filesystem reserve",
        ));
    }
    Ok(())
}

/// Explicit restore receipt: original intent and the new destination admission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreCapacityAdmission {
    /// Source envelope copied from the verified backup.
    pub prior: OperatingEnvelope,
    /// Replacement envelope admitted on the restore destination.
    pub current: OperatingEnvelope,
}

/// Re-admit only an explicitly restored current-schema copy. Ordinary open
/// never calls this function and never fills a missing or partial envelope.
/// The caller retains this receipt before publishing the validated copy.
pub fn readmit_restored_copy(path: &Path) -> Result<RestoreCapacityAdmission, StoreError> {
    let observation = observe(path)?;
    if observation
        .file_limit_bytes
        .is_some_and(|limit| limit < 8192)
    {
        return Err(refusal("per-file limit cannot admit restore inspection"));
    }
    let _guard = operation_guard(path)?;
    bootstrap_preflight(path)?;
    let verified = crate::Store::open_read_only(path)?;
    verified.validate()?;
    drop(verified);
    let read = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    read.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    let bytes: Vec<u8> = read.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let prior: OperatingEnvelope = serde_json::from_slice(&bytes)
        .map_err(|error| refusal(format!("restore envelope invalid or incomplete: {error}")))?;
    let expected = OperatingEnvelope::derive(
        prior.policy.clone(),
        prior.observed.clone(),
        prior.page_size,
        0,
    )?;
    if prior != expected {
        return Err(refusal(
            "restore source envelope derivation is inconsistent",
        ));
    }
    let page_size = read.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let pages = read.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    drop(read);
    if prior.observed.device == observation.device && prior.preflight(path).is_ok() {
        return Ok(RestoreCapacityAdmission {
            current: prior.clone(),
            prior,
        });
    }
    let target = observe(path)?;
    let policy = policy_for_destination(&prior.policy, &target)?;
    let current = OperatingEnvelope::derive(policy, target, page_size, pages)?;
    current.preflight(path)?;
    let mut connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    configure(&connection, &current)?;
    checkpoint_before_write(&connection, path, &current)?;
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let latest: Vec<u8> = transaction.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    if latest != bytes {
        return Err(refusal("restore envelope changed after inspection"));
    }
    let document = crate::CanonicalDocument::from_serializable(&current)?;
    transaction.execute(
        "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
        [document.as_bytes()],
    )?;
    transaction.commit()?;
    // Publish a standalone main file rather than leaving authority-bearing WAL
    // beside the temporary pathname that the restore caller will rename/link.
    checkpoint_before_write(&connection, path, &current)?;
    Ok(RestoreCapacityAdmission { prior, current })
}

fn policy_for_destination(
    prior: &CapacityPolicy,
    target: &CapacityObservation,
) -> Result<CapacityPolicy, StoreError> {
    resolve_policy(
        prior.horizon_seconds,
        prior.byte_ceiling,
        (!prior.reserve_is_automatic).then_some(prior.reserve_bytes),
        Some(prior.auxiliary_bytes),
        target,
    )
}

/// Receipt schema for an explicit capacity re-admission.
pub const CAPACITY_READMISSION_SCHEMA: &str = "nq.capacity_readmission.v1";

/// The operator's configured `[retention]` intent, exactly as the config
/// file states it (absent values stay absent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredRetention {
    /// `[retention].horizon_seconds`.
    pub horizon_seconds: u64,
    /// `[retention].byte_ceiling`.
    pub byte_ceiling: Option<u64>,
    /// `[retention].reserve_bytes`.
    pub reserve_bytes: Option<u64>,
    /// `[retention].auxiliary_bytes`.
    pub auxiliary_bytes: Option<u64>,
}

/// Receipt of an explicit offline byte-ceiling re-admission.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CapacityReadmission {
    /// Always [`CAPACITY_READMISSION_SCHEMA`].
    pub schema: String,
    /// Database whose persisted envelope was inspected.
    pub database: PathBuf,
    /// Whether the replacement envelope was committed.
    pub applied: bool,
    /// `grown` (applied), `would_grow` (dry run) or `unchanged`.
    pub outcome: String,
    /// Envelope persisted before this operation.
    pub prior: OperatingEnvelope,
    /// Envelope persisted after this operation (or that would be).
    pub current: OperatingEnvelope,
    /// SHA-256 of the prior canonical `capacity_json` bytes.
    pub prior_sha256: String,
    /// SHA-256 of the replacement canonical `capacity_json` bytes.
    pub current_sha256: String,
    /// Main-file pages when admitted.
    pub page_count: u64,
    /// Free pages within `page_count` when admitted.
    pub freelist_count: u64,
    /// Current filesystem and file-limit observation captured after preflight.
    /// The envelope keeps its original admission observation in
    /// `current.observed`.
    pub admission_check_observation: CapacityObservation,
    /// RFC 3339 time of the decision.
    pub readmitted_at: String,
}

/// Raise the persisted byte ceiling of an offline store.
///
/// Only `byte_ceiling` changes: horizon, reserve, reserve origin, auxiliary
/// allowance and the original admission observation are kept, and every
/// derived field is re-derived with [`OperatingEnvelope::derive`]. The
/// replacement must admit the current filesystem and per-file limit exactly
/// as [`OperatingEnvelope::preflight`] does, must not lower `max_pages` or the
/// aggregate ceiling, and `configured` must already state the new ceiling and
/// otherwise the persisted policy.
///
/// The store must be offline: the cooperating operation guard is taken
/// without waiting and the database is read under SQLite's exclusive locking
/// mode with no busy wait, so an active SQLite reader or writer refuses the
/// operation as contention. A dry run neither commits nor checkpoints data.
///
/// # Errors
///
/// Refuses an unsupported or busy store, a changed non-ceiling policy,
/// a ceiling that fails growth or resource admission, or a failed write.
#[allow(clippy::too_many_lines)]
pub fn readmit_byte_ceiling(
    path: &Path,
    byte_ceiling: u64,
    configured: &ConfiguredRetention,
    dry_run: bool,
) -> Result<CapacityReadmission, StoreError> {
    if !path.is_file() || std::fs::metadata(path)?.len() == 0 {
        return Err(StoreError::NotInitialized(path.to_path_buf()));
    }
    let observed = observe(path)?;
    if observed.file_limit_bytes.is_some_and(|limit| limit < 8192) {
        return Err(refusal(
            "per-file limit cannot admit re-admission inspection",
        ));
    }
    let _guard = operation_guard_with_timeout(path, std::time::Duration::ZERO)?;
    if bootstrap_preflight(path)?.is_some() {
        return Err(envelope_fault(
            "store has a hot rollback journal; open it normally once before re-admission",
        ));
    }
    let mut store = crate::Store::for_capacity_inspection(exclusive_connection(path)?, path);
    store.validate_identity()?;
    store.validate_shape()?;
    let connection = &mut store.connection;
    let bytes: Vec<u8> = connection.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    let prior_document = crate::CanonicalDocument::from_canonical_bytes(bytes.clone())?;
    let prior: OperatingEnvelope = serde_json::from_slice(&bytes).map_err(|error| {
        StoreError::Invariant(format!("persisted capacity envelope invalid: {error}"))
    })?;
    let page_size: u64 = connection.query_row("PRAGMA page_size", [], |row| row.get(0))?;
    let page_count: u64 = connection.query_row("PRAGMA page_count", [], |row| row.get(0))?;
    let freelist_count: u64 =
        connection.query_row("PRAGMA freelist_count", [], |row| row.get(0))?;
    let consistent = OperatingEnvelope::derive(
        prior.policy.clone(),
        prior.observed.clone(),
        prior.page_size,
        0,
    )?;
    if consistent != prior || prior.schema_version != 2 || prior.page_size != page_size {
        return Err(envelope_fault(
            "persisted envelope fields disagree with derivation",
        ));
    }
    let policy = CapacityPolicy {
        byte_ceiling: Some(byte_ceiling),
        ..prior.policy.clone()
    };
    if configured.byte_ceiling != Some(byte_ceiling)
        || resolve_policy(
            configured.horizon_seconds,
            configured.byte_ceiling,
            configured.reserve_bytes,
            configured.auxiliary_bytes,
            &prior.observed,
        )? != policy
    {
        return Err(StoreError::Invariant(format!(
            "configuration does not state the re-admitted policy; set [retention].byte_ceiling = \
             {byte_ceiling} and keep horizon_seconds, reserve_bytes and auxiliary_bytes as \
             persisted (horizon_seconds = {}, reserve_bytes = {}, auxiliary_bytes = {}), then \
             rerun",
            prior.policy.horizon_seconds,
            if prior.policy.reserve_is_automatic {
                "absent (automatic)".to_owned()
            } else {
                prior.policy.reserve_bytes.to_string()
            },
            prior.policy.auxiliary_bytes,
        )));
    }
    let current = OperatingEnvelope::derive(policy, prior.observed.clone(), page_size, page_count)?;
    let unchanged = current == prior;
    if current.max_pages < prior.max_pages
        || (!unchanged && current.aggregate_bytes <= prior.aggregate_bytes)
    {
        return Err(StoreError::Invariant(format!(
            "re-admission only grows the envelope: requested max_pages {} must not lower \
             persisted max_pages {}, and requested aggregate {} must exceed persisted aggregate {}",
            current.max_pages, prior.max_pages, current.aggregate_bytes, prior.aggregate_bytes
        )));
    }
    current.preflight(path)?;
    let admission_check_observation = observe(path)?;
    let current_document = crate::CanonicalDocument::from_serializable(&current)?;
    let mut receipt = CapacityReadmission {
        schema: CAPACITY_READMISSION_SCHEMA.to_owned(),
        database: path.to_path_buf(),
        applied: false,
        outcome: if unchanged { "unchanged" } else { "would_grow" }.to_owned(),
        prior,
        current,
        prior_sha256: prior_document.digest().to_owned(),
        current_sha256: current_document.digest().to_owned(),
        page_count,
        freelist_count,
        admission_check_observation,
        readmitted_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    };
    if unchanged || dry_run {
        return Ok(receipt);
    }
    configure(connection, &receipt.current)?;
    checkpoint_before_write(connection, path, &receipt.current)?;
    let transaction =
        connection.transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)?;
    let latest: Vec<u8> = transaction.query_row(
        "SELECT capacity_json FROM retention_state WHERE singleton=1",
        [],
        |row| row.get(0),
    )?;
    if latest != bytes {
        return Err(contention("capacity envelope changed after inspection"));
    }
    transaction.execute(
        "UPDATE retention_state SET capacity_json=?1 WHERE singleton=1",
        [current_document.as_bytes()],
    )?;
    transaction.commit()?;
    checkpoint_before_write(connection, path, &receipt.current)?;
    drop(store);
    receipt.applied = true;
    "grown".clone_into(&mut receipt.outcome);
    Ok(receipt)
}

/// A read/write connection that has taken SQLite's exclusive database lock.
fn exclusive_connection(path: &Path) -> Result<Connection, StoreError> {
    let connection = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    connection.busy_timeout(std::time::Duration::ZERO)?;
    connection.pragma_update(None, "cache_spill", "OFF")?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    connection.pragma_update(None, "wal_autocheckpoint", 0)?;
    let mode: String =
        connection.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("exclusive") {
        return Err(envelope_fault("SQLite refused exclusive locking mode"));
    }
    // In rollback-journal mode a read alone may only take a shared lock.
    // Take the exclusive lock without changing data. Exclusive locking mode
    // retains it after rollback, through preflight and both checkpoints.
    connection
        .execute_batch("BEGIN EXCLUSIVE; ROLLBACK;")
        .map_err(exclusive_contention)?;
    Ok(connection)
}

fn exclusive_contention(error: rusqlite::Error) -> StoreError {
    match &error {
        rusqlite::Error::SqliteFailure(code, _)
            if matches!(
                code.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            contention(format!(
                "another reader or writer holds the store; stop every consumer first ({error})"
            ))
        }
        _ => StoreError::from(error),
    }
}

// SQLite first rollback header bounds original dbSize; later journal records
// with page numbers above that value are ignored by pager_playback_one_page.
// A max_page_count PRAGMA cannot replace this check: playback raises mxPgno.
fn journal_recovery_extent(path: &Path) -> Result<Option<u64>, StoreError> {
    use std::io::Read;
    let mut name = path.as_os_str().to_owned();
    name.push("-journal");
    let mut file = match std::fs::File::open(PathBuf::from(name)) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if file.metadata()?.len() == 0 {
        return Ok(None);
    }
    let mut header = [0_u8; 28];
    match file.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    if header[..8] != [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7] {
        return Ok(None);
    }
    let pages = u64::from(u32::from_be_bytes(header[16..20].try_into().unwrap()));
    let mut page_size = u64::from(u32::from_be_bytes(header[24..28].try_into().unwrap()));
    if page_size == 0 {
        let mut database = std::fs::File::open(path)?;
        let mut db_header = [0_u8; 18];
        database.read_exact(&mut db_header)?;
        if &db_header[..16] != b"SQLite format 3\0" {
            return Err(refusal(
                "legacy recovery lacks a valid database page-size header",
            ));
        }
        page_size = u64::from(u16::from_be_bytes(db_header[16..18].try_into().unwrap()));
        if page_size == 1 {
            page_size = 65536;
        }
    }
    if !page_size.is_power_of_two() || !(512..=65536).contains(&page_size) {
        return Err(refusal("rollback recovery page size is unsupported"));
    }
    Ok(Some(pages.checked_mul(page_size).ok_or_else(|| {
        refusal("rollback original extent overflow")
    })?))
}

/// Bound storage effects of SQLite metadata inspection before its first query.
/// This is allocation headroom, not a substitute for the persisted policy.
pub(crate) fn bootstrap_preflight(path: &Path) -> Result<Option<u64>, StoreError> {
    use std::io::Read;
    let observed = observe(path)?;
    if observed.available_inodes < 8 {
        return Err(refusal("insufficient bootstrap inodes"));
    }
    let mut wal_name = path.as_os_str().to_owned();
    wal_name.push("-wal");
    let mut frame_count = 0;
    match std::fs::File::open(PathBuf::from(wal_name)) {
        Ok(mut wal) => {
            let length = wal.metadata()?.len();
            let mut header = [0_u8; 12];
            let mut page_size = 512;
            if wal.read_exact(&mut header).is_ok() {
                let candidate = u64::from(u32::from_be_bytes(header[8..12].try_into().unwrap()));
                if candidate.is_power_of_two() && (512..=65536).contains(&candidate) {
                    page_size = candidate;
                }
            }
            frame_count = length.saturating_sub(32) / (page_size + 24);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let shm_bytes = shm_allowance(frame_count.max(1))?;
    let recovery_extent = journal_recovery_extent(path)?;
    let largest_write = shm_bytes.max(recovery_extent.unwrap_or(0));
    if observed
        .file_limit_bytes
        .is_some_and(|limit| limit < largest_write.saturating_add(4096))
    {
        return Err(refusal(
            "per-file limit cannot cover bootstrap SHM or rollback recovery extent",
        ));
    }
    // Full main rewrite headroom is conservative for copying filesystems;
    // the journal also remains charged in observed existing occupancy.
    let required = add(
        add(shm_bytes, recovery_extent.unwrap_or(0))?,
        FIXED_ALLOWANCE,
    )?;
    if observed.available_bytes < required {
        return Err(refusal(
            "filesystem cannot cover bootstrap SHM and rollback rewrite headroom",
        ));
    }
    Ok(recovery_extent)
}

/// Caller holds the common operation guard. SQLite itself validates/replays
/// the journal; this layer only bounds its possible original main extent.
pub(crate) fn recover_hot_journal(path: &Path) -> Result<(), StoreError> {
    if bootstrap_preflight(path)?.is_none() {
        return Ok(());
    }
    let connection =
        Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    connection.pragma_update(None, "cache_spill", "OFF")?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    connection.pragma_update(None, "wal_autocheckpoint", 0)?;
    let _: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(())
}
