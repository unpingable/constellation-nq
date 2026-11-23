//! Bounded factual qualification of a fresh Labelwatch read-only observation.
//! External-projection custody is explicit. No action authority, daemon, or
//! inference from an enactment receipt is introduced by this compiled profile.
use chrono::{DateTime, Utc};
use nq_protocol::semantic_digest;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
/// Filesystem identity, ownership, and content hash of one observed file.
pub struct FileIdentity {
    /// Filesystem device number.
    pub device: u64,
    /// Inode number.
    pub inode: u64,
    /// File size in bytes.
    pub bytes: u64,
    /// Owning user ID.
    pub uid: u32,
    /// Owning group ID.
    pub gid: u32,
    /// Filesystem permission and special mode bits.
    pub mode: u32,
    /// Lowercase SHA-256 of the observed file contents.
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Read-only verification of the observed database.
pub struct Database {
    /// Identity of the database file.
    pub identity: FileIdentity,
    /// Digest of the logical contents used for cut verification.
    pub verification_sha256: String,
    /// Whether the logical verification digest matches the enrolled cut.
    pub matches_declared_cut: bool,
    /// Observed application schema number.
    pub application_schema: u32,
    /// Result of the database integrity check.
    pub integrity: String,
    /// Digest of application progress metadata.
    pub progress_meta_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Capacity of the enrolled filesystem at observation.
pub struct Filesystem {
    /// Filesystem device number.
    pub device: u64,
    /// Available free bytes.
    pub free_bytes: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Presence of an enrolled pathname within the observation scope.
pub struct Presence {
    /// Whether the path was present.
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// File identity when the path was present.
    pub identity: Option<FileIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Scope of the observed absence, when applicable.
    pub scope: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
/// Enrolled process occurrence.
pub struct WriterIdentity {
    /// Process identifier.
    pub pid: u32,
    /// Process start time in clock ticks since boot.
    pub start_ticks: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Observed state of a writer process occurrence.
pub struct Writer {
    /// Whether the enrolled process was active.
    pub active: bool,
    /// Process identifier.
    pub pid: u32,
    /// Process start time in clock ticks since boot.
    pub start_ticks: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Presence or unavailability of one observation slot.
pub struct Observation<T> {
    /// Whether the observation could be made.
    pub state: ObservationState,
    /// Captured value when observed.
    pub value: Option<T>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
/// Availability of evidence for an observation slot.
pub enum ObservationState {
    #[serde(rename = "OBSERVED")]
    /// The observer captured the slot value.
    Observed,
    #[serde(rename = "NOT_OBSERVABLE")]
    /// The observer could not establish the slot value.
    NotObservable,
}

impl<T> Observation<T> {
    fn observed(&self) -> Result<Option<&T>, String> {
        match (&self.state, &self.value) {
            (ObservationState::Observed, Some(value)) => Ok(Some(value)),
            (ObservationState::NotObservable, None) => Ok(None),
            _ => Err("observation state/value contradiction".into()),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Reason an observation slot could not be established.
pub struct Unknown {
    /// Name of the unavailable slot.
    pub slot: String,
    /// Observer explanation for unavailability.
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// External read-only observation supplied to the relief evaluator.
pub struct Source {
    /// Source document schema identifier.
    pub schema: String,
    /// Declared owner of the observer.
    pub source_owner: String,
    /// Enrolled relief occurrence identifier.
    pub operation: String,
    /// Absolute path to the replacement database.
    pub source: String,
    /// Absolute enrolled path to the retained original.
    pub original: String,
    /// Application revision under observation.
    pub application_revision: String,
    /// Observation start time in UTC.
    pub started_at: DateTime<Utc>,
    /// Observation completion time in UTC.
    pub completed_at: DateTime<Utc>,
    /// Replacement database verification.
    pub database: Observation<Database>,
    /// Replacement filesystem capacity observation.
    pub filesystem: Observation<Filesystem>,
    /// Presence of the enrolled original pathname.
    pub original_presence: Observation<Presence>,
    /// Whether the enrolled write hold was in force.
    pub write_hold: Observation<bool>,
    /// Writer observations by enrolled role.
    pub writers: Observation<BTreeMap<String, Writer>>,
    /// Unavailable slots and their reasons.
    pub unknowns: Vec<Unknown>,
    /// Source-declared limits on interpretation.
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
/// Relief postcondition to establish.
pub enum Phase {
    #[serde(rename = "pre_ingest")]
    /// Held replacement before ingestion.
    PreIngest,
    #[serde(rename = "post_release")]
    /// Replacement and resource margin after release.
    PostRelease,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// Exact enrolled cut, subject, and time for relief qualification.
pub struct Request {
    /// Request schema identifier.
    pub schema: String,
    /// Enrolled operation occurrence identifier.
    pub operation: String,
    /// Absolute replacement database path.
    pub source: String,
    /// Absolute retained original path.
    pub original: String,
    /// Enrolled application revision.
    pub application_revision: String,
    /// Expected logical cut digest.
    pub expected_cut_sha256: String,
    /// Enrolled identity of the original database file.
    pub original_identity: FileIdentity,
    /// Enrolled replacement filesystem device number.
    pub replacement_device: u64,
    /// Enrolled replacement database inode number.
    pub replacement_inode: u64,
    /// Enrolled process occurrences by writer role.
    pub writer_identities: BTreeMap<String, WriterIdentity>,
    /// Relief phase to qualify.
    pub phase: Phase,
    /// Minimum free bytes for post-release resource margin.
    pub required_free_bytes: u64,
    /// Evaluation time in UTC.
    pub evaluated_at: DateTime<Utc>,
    /// Elapsed bound from observation start to evaluation.
    pub maximum_age_seconds: u32,
    /// Exact earlier qualified pre-ingest record; replayed, never an enactment.
    pub pre_ingest_qualification: Option<Value>,
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Qualifies an enrolled relief postcondition under the observation age bound.
///
/// # Errors
///
/// Returns an error for malformed or inconsistent evidence, an enrollment
/// mismatch, or a receipt that cannot be encoded.
pub fn qualify(raw: &[u8], request: &Request) -> Result<Value, String> {
    qualify_depth(raw, request, 0)
}

fn qualify_depth(raw: &[u8], r: &Request, depth: u8) -> Result<Value, String> {
    qualify_profile(raw, r, depth, false)
}

/// Qualify an explicitly bounded historical held acquisition, not currentness.
/// This separate profile does not change relief v1's 30-second semantics.
///
/// # Errors
///
/// Returns an error for an invalid phase or predecessor, malformed or
/// inconsistent evidence, or a receipt that cannot be encoded.
pub fn qualify_held_acquisition(raw: &[u8], r: &Request) -> Result<Value, String> {
    if r.phase != Phase::PreIngest || r.pre_ingest_qualification.is_some() {
        return Err("held acquisition is pre-ingest only".into());
    }
    qualify_profile(raw, r, 0, true)
}

fn qualify_profile(raw: &[u8], r: &Request, depth: u8, acquisition: bool) -> Result<Value, String> {
    if depth > 1 {
        return Err("bounded predecessor depth exceeded".into());
    }
    let value =
        nq_protocol::decode_json_document(raw, 2 * 1024 * 1024).map_err(|e| e.to_string())?;
    let s: Source = serde_json::from_value(value).map_err(|e| e.to_string())?;
    verify_binding(&s, r, acquisition)?;
    let (refuted, mut unknown) = evaluate_observations(&s, r)?;
    if r.phase == Phase::PreIngest {
        if r.pre_ingest_qualification.is_some() {
            return Err("pre-ingest cannot have a predecessor".into());
        }
    } else if let Some(previous) = &r.pre_ingest_qualification {
        replay_depth(previous, depth + 1)?;
        let pr: Request =
            serde_json::from_value(previous["request"].clone()).map_err(|e| e.to_string())?;
        if previous["disposition"] != "ESTABLISHED"
            || pr.phase != Phase::PreIngest
            || pr.operation != r.operation
            || pr.source != r.source
            || pr.original != r.original
            || pr.application_revision != r.application_revision
            || pr.expected_cut_sha256 != r.expected_cut_sha256
            || pr.original_identity != r.original_identity
            || pr.replacement_device != r.replacement_device
            || pr.replacement_inode != r.replacement_inode
            || pr.writer_identities != r.writer_identities
            || pr.evaluated_at > s.started_at
        {
            return Err("post-release predecessor not exact qualified pre-ingest subject".into());
        }
    } else {
        unknown.push("qualified pre-ingest evidence absent");
    }
    let disposition = if !refuted.is_empty() {
        "REFUTED"
    } else if !unknown.is_empty() {
        "NOT_OBSERVABLE"
    } else {
        "ESTABLISHED"
    };
    let receipt_schema = if acquisition {
        "nq.labelwatch-held-acquisition-qualification/v1"
    } else {
        "nq.labelwatch-relief-qualification/v1"
    };
    let mut result = json!({"schema":receipt_schema, "request":r,
        "source_utf8":std::str::from_utf8(raw).map_err(|e|e.to_string())?,
        "source_owner":"Labelwatch read-only observer", "disposition":disposition,
        "claim":if acquisition {"held_logical_cut_acquired_not_currentness"} else if r.phase==Phase::PreIngest {"held_logical_cut_preserved"} else {"resource_relief_postcondition"},
        "refuted":refuted,"unknown":unknown,"source_limitations":s.limitations,
        "limitations":["external projection under enrolled local source custody, not producer authentication",
            "qualified at observation interval, not persistent currentness or future execution",
            "no authorization or literal distributed exactly-once claim; pre-cut preservation and post-release reads are separate"]});
    result["receipt_id"] = json!(semantic_digest(&result).map_err(|e| e.to_string())?);
    Ok(result)
}

fn verify_binding(s: &Source, r: &Request, acquisition: bool) -> Result<(), String> {
    let request_schema = if acquisition {
        "nq.labelwatch-held-acquisition-request/v1"
    } else {
        "nq.labelwatch-relief-request/v1"
    };
    if r.schema != request_schema
        || s.schema != "labelwatch.sqlite-relief-observation/v1"
        || s.source_owner != "Labelwatch read-only observer"
        || s.operation != r.operation
        || r.operation.is_empty()
        || s.source != r.source
        || s.original != r.original
        || !r.source.starts_with('/')
        || !r.original.starts_with('/')
        || r.source == r.original
        || s.application_revision != r.application_revision
        || !hex(&r.application_revision, 40)
        || !hex(&r.expected_cut_sha256, 64)
        || !hex(&r.original_identity.sha256, 64)
        || !(1..=if acquisition { 7200 } else { 30 }).contains(&r.maximum_age_seconds)
        || r.writer_identities
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            != ["discovery", "main"]
        || r.writer_identities
            .values()
            .any(|w| w.pid == 0 || w.start_ticks == 0)
        || r.writer_identities["main"].pid == r.writer_identities["discovery"].pid
        || s.started_at > s.completed_at
        || s.completed_at > r.evaluated_at
    {
        return Err("exact request/source/identity/time binding refused".into());
    }
    Ok(())
}

fn evaluate_observations(
    s: &Source,
    r: &Request,
) -> Result<(Vec<&'static str>, Vec<&'static str>), String> {
    let database = s.database.observed()?;
    let filesystem = s.filesystem.observed()?;
    let presence = s.original_presence.observed()?;
    let hold = s.write_hold.observed()?;
    let writers = s.writers.observed()?;
    let mut unknown = Vec::new();
    let mut refuted = Vec::new();
    for (slot, missing) in [
        ("database", database.is_none()),
        ("filesystem", filesystem.is_none()),
        ("original_presence", presence.is_none()),
        ("write_hold", hold.is_none()),
        ("writers", writers.is_none()),
    ] {
        if missing {
            unknown.push(slot);
        }
    }
    let unknown_slots: std::collections::BTreeSet<_> =
        s.unknowns.iter().map(|u| u.slot.as_str()).collect();
    if unknown_slots != unknown.iter().copied().collect()
        || s.unknowns.len() != unknown_slots.len()
        || s.unknowns.iter().any(|u| u.reason.is_empty())
    {
        return Err("unknown accounting differs from actual observation states".into());
    }
    if (r.evaluated_at - s.started_at).num_milliseconds() > i64::from(r.maximum_age_seconds) * 1000
    {
        unknown.push("stale observation");
    }
    if let Some(d) = database {
        if !hex(&d.verification_sha256, 64)
            || !hex(&d.progress_meta_sha256, 64)
            || !hex(&d.identity.sha256, 64)
            || d.identity.mode > 0o7777
        {
            return Err("malformed database observation".into());
        }
        if d.matches_declared_cut != (d.verification_sha256 == r.expected_cut_sha256) {
            return Err("declared-cut comparison contradicts exact digest".into());
        }
        if d.application_schema != 23
            || d.integrity != "ok"
            || d.identity.device != r.replacement_device
            || d.identity.inode != r.replacement_inode
        {
            refuted.push("replacement identity/application verification");
        }
        if r.phase == Phase::PreIngest && !d.matches_declared_cut {
            refuted.push("logical cut differs");
        }
    }
    if let Some(f) = filesystem {
        if f.device != r.replacement_device {
            refuted.push("filesystem identity differs");
        }
        if r.phase == Phase::PostRelease && f.free_bytes < r.required_free_bytes {
            refuted.push("resource margin absent");
        }
    }
    if let Some(p) = presence {
        if p.present != p.identity.is_some()
            || (!p.present
                && p.scope.as_deref() != Some("enrolled original pathname, not whole filesystem"))
        {
            return Err("original presence/identity shape inconsistent".into());
        }
        if r.phase == Phase::PreIngest {
            if p.identity.as_ref() != Some(&r.original_identity) {
                refuted.push("retained original differs");
            }
        } else if p.present {
            refuted.push("original still present");
        }
    }
    if let Some(held) = hold
        && *held != (r.phase == Phase::PreIngest)
    {
        refuted.push("write hold phase differs");
    }
    if let Some(observed) = writers {
        if observed.len() != 2 {
            return Err("enrolled writer inventory differs".into());
        }
        for (role, expected) in &r.writer_identities {
            let current = observed
                .get(role)
                .ok_or("enrolled writer absent from inventory")?;
            if current.pid != expected.pid || current.start_ticks != expected.start_ticks {
                return Err("writer identity differs from enrolled occurrence".into());
            }
            if !current.active {
                refuted.push("enrolled writer not active");
            }
        }
    }
    Ok((refuted, unknown))
}

fn replay_depth(receipt: &Value, depth: u8) -> Result<(), String> {
    let r: Request =
        serde_json::from_value(receipt["request"].clone()).map_err(|e| e.to_string())?;
    let raw = receipt["source_utf8"]
        .as_str()
        .ok_or("source bytes absent")?;
    if qualify_depth(raw.as_bytes(), &r, depth)? != *receipt {
        return Err("qualification replay differs".into());
    }
    Ok(())
}

/// Recomputes a relief qualification from its retained inputs.
///
/// # Errors
///
/// Returns an error if the receipt cannot be reopened or recomputation differs.
pub fn replay(receipt: &Value) -> Result<(), String> {
    replay_depth(receipt, 0)
}
