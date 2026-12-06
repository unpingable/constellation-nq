use std::fs::{self, File};
use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::Args;
use nq_core::config::NqConfig;
use nq_store::{
    NotificationDisposition, SettlementProvenance, SettlementRequest, SettlementTargets, Store,
};
use serde_json::{Value, json};
use tempfile::NamedTempFile;

/// Inputs to offline notification settlement.
#[derive(Debug, Args)]
pub struct SettleNotification {
    /// Exact retained notification IDs. Repeat to settle an atomic batch.
    #[arg(long, required = true)]
    notification_id: Vec<String>,
    /// never-dispatched, verified-delivered, verified-failed, ambiguous-dispatch,
    /// indeterminate-evidence-absent, or superseded.
    #[arg(long)]
    disposition: NotificationDisposition,
    #[command(flatten)]
    common: SettlementArgs,
}

/// Inputs to offline saved-check claim settlement.
#[derive(Debug, Args)]
pub struct SettleSavedCheckClaim {
    /// Exact retained evaluation IDs. Repeat to settle an atomic batch.
    #[arg(long, required = true)]
    evaluation_id: Vec<String>,
    #[command(flatten)]
    common: SettlementArgs,
}

#[derive(Debug, Args)]
struct SettlementArgs {
    /// Operator accountable for this disposition.
    #[arg(long)]
    actor: String,
    /// Why the operator is closing custody.
    #[arg(long)]
    reason: String,
    /// Reference to retained evidence or the record of an exhausted search.
    #[arg(long)]
    evidence_reference: String,
    /// Optional sha256:<hex> digest of the referenced evidence.
    #[arg(long)]
    evidence_digest: Option<String>,
    /// Explicit RFC3339 event time. Reuse exactly for replay.
    #[arg(long)]
    occurred_at: String,
    /// New JSON receipt path in an existing directory.
    #[arg(long)]
    receipt: PathBuf,
    /// Preview exact rows and projected digests, then roll back.
    #[arg(long)]
    dry_run: bool,
}

pub(crate) fn notification(config: &Path, args: SettleNotification) -> Result<()> {
    settle(
        config,
        SettlementTargets::Notifications {
            notification_ids: args.notification_id,
            disposition: args.disposition,
        },
        args.common,
    )
}

pub(crate) fn saved_check(config: &Path, args: SettleSavedCheckClaim) -> Result<()> {
    settle(
        config,
        SettlementTargets::SavedCheckClaims {
            evaluation_ids: args.evaluation_id,
        },
        args.common,
    )
}

fn settle(config: &Path, targets: SettlementTargets, args: SettlementArgs) -> Result<()> {
    let config = NqConfig::load(config)?;
    let parent = args
        .receipt
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(&args.receipt) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("check settlement receipt path"),
        Ok(_) => bail!(
            "settlement receipt already exists at {}",
            args.receipt.display()
        ),
    }
    let directory = File::open(parent).context("open settlement receipt directory")?;
    let mut staging = NamedTempFile::new_in(parent).context("stage settlement receipt")?;
    let request = SettlementRequest {
        targets,
        occurred_at: args.occurred_at,
        provenance: SettlementProvenance {
            actor: args.actor,
            reason: args.reason,
            evidence_reference: args.evidence_reference,
            evidence_digest: args.evidence_digest,
        },
        dry_run: args.dry_run,
    };
    let mut bytes = Vec::new();
    let mut staged_plan = false;
    let result = (|| -> Result<()> {
        let _owner = crate::ownership::acquire(&config.database_path, "custody-settlement")?;
        let _custody = crate::ownership::custody_settlement(&config.database_path)?;
        let database = fs::canonicalize(&config.database_path)?;
        let mut store = Store::open(&config.database_path)?;
        store.settle_custody::<anyhow::Error>(&request, |receipt| {
            let mut value = serde_json::to_value(receipt)?;
            value["database"] = serde_json::to_value(&database)?;
            value["result"] = json!(if request.dry_run {
                "preview"
            } else {
                "applied"
            });
            bytes = stage_receipt(staging.as_file_mut(), &value)?;
            staged_plan = true;
            Ok(())
        })?;
        Ok(())
    })();
    if result.is_err() {
        // The operation may have refused before a guarded snapshot existed.
        // After staging a write plan, a commit error leaves its result
        // unconfirmed until the operator replays the exact inputs.
        bytes = stage_receipt(
            staging.as_file_mut(),
            &json!({
                "schema": "nq.custody_settlement_receipt.v1",
                "database": config.database_path,
                "inputs": request,
                "result": if staged_plan { "unconfirmed" } else { "refused" },
                "before_digest": null,
                "after_digest": null,
                "rows_appended": if staged_plan { Value::Null } else { json!([]) },
                "would_append": [],
                "already_settled": [],
            }),
        )?;
    }
    staging.persist_noclobber(&args.receipt).with_context(|| {
        format!(
            "publish receipt at {}; replay the same inputs with a new receipt path to reconcile",
            args.receipt.display()
        )
    })?;
    directory.sync_all()?;
    std::io::stdout().lock().write_all(&bytes)?;
    result
}

fn stage_receipt(file: &mut File, value: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    file.set_len(0)?;
    file.rewind()?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(bytes)
}
