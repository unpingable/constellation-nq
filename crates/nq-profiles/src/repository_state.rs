//! Closed Git-status observation profile. Replay establishes this historical
//! observation only; neither an atomic snapshot nor future execution custody.

use chrono::{DateTime, Utc};
use nq_protocol::{Sha256Digest, semantic_digest};
use serde::{Deserialize, Serialize};

/// Schema for one recorded repository execution.
pub const SCHEMA: &str = "nq.repository_state.execution.v1";
/// Identifier for the fixed Git-status evaluation.
pub const PROFILE: &str = "nq.repository_state.git_status.v1";
/// Maximum captured stdout bytes per operation.
pub const MAX_OUTPUT: usize = 1_048_576;

/// Worktree and filesystem identity captured at acquisition.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepositorySubject {
    /// Absolute worktree root.
    pub worktree: String,
    /// Device number of the worktree root.
    pub device: u64,
    /// Inode number of the worktree root.
    pub inode: u64,
    /// Absolute Git metadata directory.
    pub git_directory: String,
}

impl RepositorySubject {
    /// Hashes the canonical subject representation.
    ///
    /// # Errors
    ///
    /// Returns an error if the subject cannot be canonicalized.
    pub fn identity(&self) -> Result<Sha256Digest, String> {
        semantic_digest(self).map_err(|e| e.to_string())
    }
}

/// Exact stdout from a fixed, named acquisition operation. Error output is not
/// exported, because it may contain local configuration or sensitive locators.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CommandObservation {
    /// Operation name from [`OPERATIONS`].
    pub operation: String,
    /// Process exit code when available.
    pub exit_code: Option<i32>,
    /// Captured stdout bytes.
    pub stdout: Vec<u8>,
    /// Collector-reported acquisition failure, if any.
    pub failure: Option<String>,
}

/// Bounded inputs to the repository-state evaluator.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepositoryEvidence {
    /// Observed worktree and filesystem identity.
    pub subject: RepositorySubject,
    /// Canonical digest of [`Self::subject`].
    pub subject_identity: Sha256Digest,
    /// Acquisition start in UTC.
    pub started_at: DateTime<Utc>,
    /// Acquisition end in UTC.
    pub ended_at: DateTime<Utc>,
    /// Digest of the Git executable used for acquisition.
    pub git_executable: Sha256Digest,
    /// Digest of the collector executable that produced this evidence.
    pub collector_executable: Sha256Digest,
    /// Digest of the captured index, when present.
    pub index_snapshot: Option<Sha256Digest>,
    /// Digest of the captured repository exclude file, when present.
    pub exclude_snapshot: Option<Sha256Digest>,
    /// Identifier for the isolation and index-rebuild procedure.
    pub configuration: String,
    /// Command observations in [`OPERATIONS`] order.
    pub commands: Vec<CommandObservation>,
}

/// Repository status supported by the bounded observation interval.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum RepositoryDisposition {
    /// The acquired porcelain status is empty.
    Clean {
        /// HEAD object identifier observed before and after acquisition.
        head: String,
    },
    /// The acquired porcelain status contains one or more changes.
    ChangesPresent {
        /// HEAD object identifier observed before and after acquisition.
        head: String,
    },
    /// The observations do not support a repository-state conclusion.
    NotEstablished {
        /// Reason the acquisition could not establish a disposition.
        reason: String,
    },
}

/// Replayable repository evidence and its bound disposition.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepositoryExecution {
    /// Wire schema identifier.
    pub schema: String,
    /// Repository profile identifier.
    pub profile: String,
    /// Evaluator source-closure digest.
    pub evaluator_source: String,
    /// Exact captured evaluation inputs.
    pub evidence: RepositoryEvidence,
    /// Historical disposition produced by evaluating the captured inputs.
    pub disposition: RepositoryDisposition,
    /// Digest binding the identities, evidence, and disposition.
    pub content_digest: Sha256Digest,
}

/// Closed operations: no arbitrary predicate or command is admitted.
pub const OPERATIONS: [&str; 10] = [
    "bare",
    "head_before",
    "index",
    "status",
    "head_after",
    "index_flags",
    "worktree_root",
    "index_flags_before",
    "index_rebuild",
    "rebuilt_index",
];

/// Evaluates the captured commands for the observation interval.
///
/// # Errors
///
/// Returns an error when the subject binding, operation accounting, or command
/// output is invalid or inconsistent.
pub fn evaluate(evidence: &RepositoryEvidence) -> Result<RepositoryDisposition, String> {
    if evidence.configuration != "nq.isolated_git_configuration.rebuilt_index.v2"
        || evidence.subject_identity != evidence.subject.identity()?
        || !evidence.subject.worktree.starts_with('/')
        || !evidence.subject.git_directory.starts_with('/')
        || evidence.started_at > evidence.ended_at
        || (evidence.ended_at - evidence.started_at).num_seconds() > 30
        || evidence.commands.len() != OPERATIONS.len()
    {
        return Err("invalid subject, acquisition interval, or operation accounting".into());
    }
    for (command, operation) in evidence.commands.iter().zip(OPERATIONS) {
        if command.operation != operation || command.stdout.len() > MAX_OUTPUT {
            return Err("wrong operation or oversized evidence".into());
        }
        if command.failure.is_some() || command.exit_code != Some(0) {
            return Ok(RepositoryDisposition::NotEstablished {
                reason: format!("acquisition_unavailable:{operation}"),
            });
        }
    }
    let outputs = &evidence.commands;
    if !outputs[8].stdout.is_empty() || outputs[9].stdout != outputs[2].stdout {
        return Err("rebuilt status index does not preserve captured staged entries".into());
    }
    if outputs[5].stdout != outputs[7].stdout {
        return Err("private index flags changed".into());
    }
    if outputs[6].stdout != format!("{}\n", evidence.subject.worktree).as_bytes() {
        return Ok(RepositoryDisposition::NotEstablished {
            reason: "exact_worktree_root_required".into(),
        });
    }
    let flags = &outputs[5].stdout;
    if !flags.is_empty() && !flags.ends_with(&[0]) {
        return Err("truncated index flags".into());
    }
    for entry in flags.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        if entry.len() < 3 || entry[1] != b' ' {
            return Err("invalid index flags".into());
        }
        if entry[0].is_ascii_lowercase() || entry[0] == b'S' {
            return Ok(RepositoryDisposition::NotEstablished {
                reason: "index_suppression_flags_unsupported".into(),
            });
        }
        if !b"HMRCK?U".contains(&entry[0]) {
            return Err("unsupported index flag".into());
        }
    }
    if outputs[0].stdout != b"false\n" {
        return Ok(RepositoryDisposition::NotEstablished {
            reason: "bare_repository_unsupported".into(),
        });
    }
    let head = std::str::from_utf8(&outputs[1].stdout)
        .map_err(|_| "non-UTF8 HEAD")?
        .trim_end_matches('\n');
    if ![40, 64].contains(&head.len())
        || !head
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("invalid HEAD".into());
    }
    if outputs[1].stdout != outputs[4].stdout {
        return Ok(RepositoryDisposition::NotEstablished {
            reason: "head_changed_during_observation".into(),
        });
    }
    // Reject submodules instead of treating their potentially ignored dirt as
    // evidence about the enrolled repository. Strict stage framing is retained.
    let index = &outputs[2].stdout;
    if !index.is_empty() && !index.ends_with(&[0]) {
        return Err("truncated index".into());
    }
    for entry in index.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        if entry.starts_with(b"160000 ") {
            return Ok(RepositoryDisposition::NotEstablished {
                reason: "submodules_unsupported".into(),
            });
        }
        let Some(tab) = entry.iter().position(|b| *b == b'\t') else {
            return Err("invalid index entry".into());
        };
        if tab < 10 || !entry[..tab].contains(&b' ') || tab + 1 == entry.len() {
            return Err("invalid index framing".into());
        }
    }
    classify_status(&outputs[3].stdout, head)
}

fn classify_status(status: &[u8], head: &str) -> Result<RepositoryDisposition, String> {
    if status.is_empty() {
        return Ok(RepositoryDisposition::Clean { head: head.into() });
    }
    if !status.ends_with(&[0]) {
        return Err("truncated porcelain status".into());
    }
    let mut entries = status.split(|b| *b == 0).peekable();
    while let Some(entry) = entries.next() {
        if entry.is_empty() && entries.peek().is_none() {
            break;
        }
        if entry.len() < 4
            || entry[2] != b' '
            || !entry[..2].iter().all(|b| b" MADRCU?!T".contains(b))
            || &entry[..2] == b"  "
            || entry[..2].contains(&b'!')
        {
            return Err("invalid porcelain entry".into());
        }
        if entry[..2].iter().any(|b| b"RC".contains(b))
            && entries.next().is_none_or(<[u8]>::is_empty)
        {
            return Err("missing rename source".into());
        }
    }
    Ok(RepositoryDisposition::ChangesPresent { head: head.into() })
}

impl RepositoryExecution {
    /// Evaluates the evidence and binds the result to this evaluator's identity.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid evidence or if the result cannot be canonicalized.
    pub fn produce(evidence: RepositoryEvidence) -> Result<Self, String> {
        let disposition = evaluate(&evidence)?;
        let mut result = Self {
            schema: SCHEMA.into(),
            profile: PROFILE.into(),
            evaluator_source: crate::EVALUATOR_SOURCE_DIGEST.into(),
            evidence,
            disposition,
            content_digest: nq_protocol::sha256_bytes(b""),
        };
        result.content_digest = result.digest()?;
        Ok(result)
    }

    fn digest(&self) -> Result<Sha256Digest, String> {
        semantic_digest(&(
            SCHEMA,
            &self.profile,
            &self.evaluator_source,
            &self.evidence,
            &self.disposition,
        ))
        .map_err(|e| e.to_string())
    }

    /// Replay requires this exact evaluator source closure and exact producing
    /// executable; callers separately enroll the expected subject and time.
    ///
    /// # Errors
    ///
    /// Returns an error if the artifact identity, digest, or disposition fails
    /// verification or the evidence cannot be reopened.
    pub fn replay(&self, producer: &Sha256Digest) -> Result<(), String> {
        if self.schema != SCHEMA
            || self.profile != PROFILE
            || self.evaluator_source != crate::EVALUATOR_SOURCE_DIGEST
            || self.evidence.collector_executable != *producer
            || self.content_digest != self.digest()?
            || self.disposition != evaluate(&self.evidence)?
        {
            return Err("repository execution identity or replay mismatch".into());
        }
        Ok(())
    }
}
