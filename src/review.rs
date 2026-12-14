//! Local, untrusted snapshots. No observation here proves authentication.
use crate::{evidence, id, store::State};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use ssh_key::{HashAlg, PublicKey};
use std::path::Path;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Hit {
    line: usize,
    options_sha256: String,
    restricted: bool,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Inspection {
    plan: String,
    target: String,
    observed: u64,
    file_sha256: String,
    old: Vec<Hit>,
    new: Vec<Hit>,
    unsupported_lines: Vec<usize>,
}

fn hash(s: &str) -> String {
    format!("{:x}", Sha256::digest(s.as_bytes()))
}

// Split the options field only outside quoted values. Never interpret a command.
fn parse(line: &str) -> Option<(&str, PublicKey)> {
    if let Ok(k) = PublicKey::from_openssh(line) {
        return Some(("", k));
    }
    let mut quoted = false;
    let mut escape = false;
    for (i, ch) in line.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        match ch {
            '\\' if quoted => escape = true,
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => {
                let opts = &line[..i];
                if opts.to_ascii_lowercase().contains("cert-authority") {
                    return None;
                }
                return Some((opts, PublicKey::from_openssh(line[i..].trim_start()).ok()?));
            }
            _ => {}
        }
    }
    None
}

impl Inspection {
    pub fn validate(&self, s: &State) -> Result<()> {
        let (_, _, targets) = s
            .plans
            .get(&self.plan)
            .ok_or_else(|| anyhow::anyhow!("unknown plan"))?;
        let claim = &s
            .evidence
            .get(&self.target)
            .ok_or_else(|| anyhow::anyhow!("unknown target"))?
            .0;
        ensure!(targets.contains(claim), "target outside plan");
        Ok(())
    }
}

pub fn inspect(s: &mut State, plan: &str, target: &str, file: &Path, ts: u64) -> Result<()> {
    let mut check = Inspection {
        plan: plan.into(),
        target: target.into(),
        observed: ts,
        file_sha256: String::new(),
        old: vec![],
        new: vec![],
        unsupported_lines: vec![],
    };
    check.validate(s)?;
    let (old, new, _) = &s.plans[plan];
    (check.file_sha256, check.unsupported_lines) = scan(file, |fp, hit| {
        if fp == old {
            check.old.push(hit)
        } else if fp == new {
            check.new.push(hit)
        }
    })?;
    s.inspections.push(check);
    Ok(())
}

fn contexts(hits: &[Hit]) -> Vec<&str> {
    let mut hashes: Vec<_> = hits.iter().map(|h| h.options_sha256.as_str()).collect();
    hashes.sort_unstable();
    hashes
}

fn assess(history: &[&Inspection], ts: u64) -> (&'static str, &'static str) {
    let Some(current) = history.last() else {
        return (
            "unverified",
            "Confirm the source of truth and inspect a current authorized_keys snapshot",
        );
    };
    if !current.unsupported_lines.is_empty() {
        return (
            "blocked",
            "Review unsupported entries or CA trust with the administrator",
        );
    }
    if current.observed > ts || ts - current.observed > 86400 {
        return ("stale", "Inspect a fresh snapshot");
    }
    let Some(start) = history
        .iter()
        .position(|c| c.unsupported_lines.is_empty() && !c.old.is_empty() && c.new.is_empty())
    else {
        return (
            "baseline_missing",
            "No clean old-only baseline. Reconcile the current source with its owner",
        );
    };
    let base = history[start];
    let expected = contexts(&base.old);
    if expected.windows(2).any(|w| w[0] == w[1]) {
        return ("blocked", "Duplicate old entries require review");
    }
    if !current.old.is_empty() && contexts(&current.old) != expected
        || !current.new.is_empty() && contexts(&current.new) != expected
    {
        return (
            "drifted",
            "Key counts or restriction contexts differ from the baseline. Review before proceeding",
        );
    }
    match (current.old.is_empty(), current.new.is_empty()) {
        (false, true) if history.iter().any(|c| !c.new.is_empty()) => ("reconcile_required", "Replacement no longer present. Check deployment history and recovery access"),
        (false, true) => ("old_present", "Review recovery access, management ownership, CI consumers and restriction contexts before staging"),
        (false, false) => ("both_present", "Independently confirm replacement access and required capabilities. Obtain separate operator review"),
        (true, false) if history[start..].iter().any(|c| c.unsupported_lines.is_empty() && contexts(&c.old) == expected && contexts(&c.new) == expected) => ("replacement_only", "Check final access and other authorization sources. This file cannot establish revocation"),
        (true, false) => ("reconcile_required", "No matching snapshot with both keys. Review deployment history"),
        (true, true) => ("blocked", "Neither identity found. Review recovery access and the authoritative backend"),
    }
}

pub fn report(
    s: &State,
    plan: &str,
    filter: &str,
    ts: u64,
    history_only: bool,
) -> Result<Vec<Value>> {
    let (old, new, targets) = s
        .plans
        .get(plan)
        .ok_or_else(|| anyhow::anyhow!("unknown plan"))?;
    let mut rows = vec![];
    for c in targets {
        let target = id(c)?;
        if !filter.is_empty() && filter != target {
            continue;
        }
        let history: Vec<_> = s
            .inspections
            .iter()
            .filter(|h| h.plan == plan && h.target == target)
            .collect();
        if history_only {
            for h in history {
                rows.push(json!(h))
            }
            continue;
        }
        let (status, next) = assess(&history, ts);
        rows.push(json!({
            "target_id":target,"target":c,"old":old,"new":new,"status":status,
            "source_review":if c.source.ends_with(".ini"){"review Ansible role, exclusive tasks and CI dependencies"}else{"confirm backend ownership and recovery access"},
            "next":next,"snapshot":history.last(),"observations":history.len(),
            "access_verified":false,"removal_allowed":false,"coverage":"operator-provided file only"
        }))
    }
    Ok(rows)
}

fn scan(file: &Path, mut visit: impl FnMut(&str, Hit)) -> Result<(String, Vec<usize>)> {
    let text = evidence::read(file)?;
    ensure!(
        !text.contains("PRIVATE KEY-----"),
        "expected a public authorized_keys snapshot"
    );
    let mut unsupported = vec![];
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((options, key)) = parse(line) else {
            unsupported.push(n + 1);
            continue;
        };
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        visit(
            &fp,
            Hit {
                line: n + 1,
                options_sha256: hash(options),
                restricted: !options.is_empty(),
            },
        );
    }
    Ok((hash(&text), unsupported))
}

pub fn check(s: &State, key: &str, file: &Path) -> Result<Value> {
    ensure!(s.identities.contains_key(key), "unknown fingerprint");
    let mut hits = Vec::new();
    let (_, unsupported) = scan(file, |fp, hit| {
        if fp == key {
            hits.push(hit)
        }
    })?;
    Ok(
        json!({"fingerprint":key,"matches":hits,"unsupported_lines":unsupported,
        "access_verified":false,"coverage":"operator-provided file only"}),
    )
}
