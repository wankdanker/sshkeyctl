mod evidence;
mod store;
use anyhow::{ensure, Result};
use clyops::Cli;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    env,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};
use store::*;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn id(v: &impl serde::Serialize) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(v)?))[..24].into())
}
fn main() {
    if let Err(e) = execute() {
        eprintln!("{e}");
        std::process::exit(4)
    }
}
fn execute() -> Result<()> {
    let mut cli = Cli::new();
    cli.name("sshkeyctl");
    cli.env(std::iter::empty());
    let summary = env::var_os("SSHKEYCTL_SUMMARY_ONLY").is_some();
    if !summary {
        cli.opt(
            "DB",
            "inventory",
            "",
            "optional",
            "Inventory in a private directory",
        );
        cli.opt("FORMAT", "format", "", "table", "Output format")
            .rule("choice:table,json,csv");
    }
    for (group, leaves) in [
        ("discover", vec!["local"]),
        ("inventory", vec!["list", "gaps", "summary"]),
        ("key", vec!["list"]),
        ("scope", vec!["create", "list"]),
        ("ssh-config", vec!["preview"]),
        ("rotation", vec!["plan", "status"]),
        ("export", vec!["inventory"]),
    ] {
        if summary && group != "inventory" {
            continue;
        }
        let g = cli.command(group, group);
        for leaf in leaves {
            if summary && leaf != "summary" {
                continue;
            }
            let c = g.command(
                leaf,
                match leaf {
                    "local" => "Preview or save local evidence",
                    "gaps" => "Show missing or stale evidence",
                    "plan" => "Save a migration proposal for review",
                    "summary" => "Report aggregate counts",
                    _ => leaf,
                },
            );
            c.stdout("Inventory result", "text/plain");
            if !matches!(leaf, "local" | "create" | "plan") {
                c.effects(&["read-only"]);
            }
            match (group, leaf) {
                (_, "local") => {
                    c.opt("SAVE", "save", "", "flag", "Commit local discovery");
                    c.opt("SSH", "ssh-dir", "", "optional", "SSH directory");
                    c.opt(
                        "ROOT",
                        "root",
                        "",
                        "optional",
                        "Static inventory or Git root",
                    );
                    c.opt("IMPORT", "import", "", "optional", "JSON or CSV file");
                }
                (_, "create") => {
                    c.opt("NAME", "name", "", "", "Unique scope name");
                    c.opt(
                        "IDS",
                        "ids",
                        "",
                        "",
                        "Comma-separated reviewed evidence IDs",
                    );
                    c.opt("KEY", "key", "", "", "Old fingerprint");
                }
                (_, "plan") => {
                    c.opt("SCOPE", "scope", "", "", "Reviewed scope");
                    c.opt("OLD", "old", "", "", "Existing fingerprint");
                    c.opt("NEW", "new", "", "", "Replacement fingerprint");
                }
                (_, "status" | "preview") => {
                    c.opt("PLAN", "plan", "", "", "Plan ID");
                }
                ("inventory", "list" | "gaps") | ("export", _) => {
                    c.opt("KEY", "key", "", "optional", "Fingerprint filter");
                }
                _ => (),
            }
        }
    }
    let a = cli.run();
    let path = cli.command_path().join(" ");
    let home = PathBuf::from(env::var_os("HOME").ok_or_else(|| anyhow::anyhow!("missing HOME"))?);
    let default = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"))
    };
    let db = if summary || a.str("DB").is_empty() {
        default.join("sshkeyctl/inventory.json")
    } else {
        PathBuf::from(a.str("DB"))
    };
    let fmt = if summary { "json" } else { a.str("FORMAT") };
    let discover = path == "discover local";
    let write = if discover {
        a.bool("SAVE")
    } else {
        matches!(path.as_str(), "scope create" | "rotation plan")
    };
    let ts = now();
    let run = |s: &mut State| dispatch(s, &a, &path, &home, ts);
    ensure!(
        fmt != "csv" || path == "export inventory",
        "CSV requires export inventory"
    );
    let rows = if discover && !write {
        run(&mut State::default())?
    } else {
        transaction(&db, write, &path, run)?
    };
    match fmt {
        "json" => println!(
            "{}",
            json!({
                "schema_version": 1,
                "command": path,
                "saved": write,
                "results": rows
            })
        ),
        "csv" => {
            let mut w = csv::Writer::from_writer(std::io::stdout());
            if let Some(r) = rows.first() {
                w.write_record(r.as_object().unwrap().keys())?
            }
            for r in rows {
                w.write_record(r.as_object().unwrap().values().map(display))?
            }
            w.flush()?
        }
        _ => {
            let mut header = String::new();
            for r in rows {
                let obj = r.as_object().unwrap();
                let h = obj.keys().cloned().collect::<Vec<_>>().join("\t");
                if h != header {
                    println!("{h}");
                    header = h
                }
                println!(
                    "{}",
                    obj.values().map(display).collect::<Vec<_>>().join("\t")
                )
            }
        }
    }
    Ok(())
}
fn display(v: &Value) -> String {
    v.as_str()
        .map(String::from)
        .unwrap_or_else(|| v.to_string())
}
fn row(i: &str, c: &Claim, t: u64, ts: u64) -> Value {
    let mut v = json!(c);
    v["id"] = json!(i);
    v["seen"] = json!(t);
    v["last_verified"] = Value::Null;
    v["status"] = json!(if ts.saturating_sub(t) > 90 * 86400 {
        "stale"
    } else if c.key.is_empty() || c.user.is_empty() || c.route == "unresolved" {
        "unresolved"
    } else {
        "candidate"
    });
    v
}

fn dispatch(
    s: &mut State,
    a: &clyops::Values,
    path: &str,
    home: &std::path::Path,
    ts: u64,
) -> Result<Vec<Value>> {
    let mut rows: Vec<Value> = Vec::new();
    match path {
        "discover local" => {
            let dir = if a.str("SSH").is_empty() { home.join(".ssh") } else { a.str("SSH").into() };
            for c in evidence::scan(&dir, a.str("ROOT"), a.str("IMPORT"), s)? {
                let i = id(&c)?;
                s.evidence.insert(i.clone(), (c.clone(), ts));
                rows.push(row(&i, &c, ts, ts))
            }
            for (k, v) in &s.identities {
                rows.push(json!({
                    "fingerprint": k,
                    "algorithm": v.split_whitespace().next(),
                    "references": s.references.get(k)
                }))
            }
        }
        "key list" => {
            for (k, v) in &s.identities {
                rows.push(json!({
                    "fingerprint": k,
                    "algorithm": v.split_whitespace().next(),
                    "references": s.references.get(k)
                }))
            }
        }
        "inventory summary" => rows.push(json!({
            "identities": s.identities.len(),
            "candidates": s.evidence.len(),
            "verified": 0,
            "unresolved": s.evidence.values().filter(|(c,_)|c.user.is_empty()||c.key.is_empty()).count()
        })),
        "inventory list" | "inventory gaps" | "export inventory" => {
            for (i, (c, t)) in &s.evidence {
                if !a.str("KEY").is_empty() && a.str("KEY") != c.key {
                    continue;
                }
                let r = row(i, c, *t, ts);
                if path != "inventory gaps" || r["status"] != "candidate" {
                    rows.push(r)
                }
            }
        }
        "scope create" => {
            let name = a.str("NAME");
            ensure!(evidence::token(name) && !s.scopes.contains_key(name), "invalid or existing name");
            let mut ids = vec![];
            for i in a.str("IDS").split(',') {
                let (c, t) = s.evidence.get(i).ok_or_else(|| anyhow::anyhow!("unknown id"))?;
                ensure!(c.key == a.str("KEY") && row(i, c, *t, ts)["status"] == "candidate" && !ids.contains(&i.to_string()), "unresolved, stale, duplicate or mismatched evidence");
                ids.push(i.to_string())
            }
            rows.push(json!({
                "name": name,
                "ids": ids
            }));
            s.scopes.insert(name.into(), ids);
        }
        "scope list" => {
            for (name, ids) in &s.scopes {
                rows.push(json!({
                    "name": name,
                    "ids": ids
                }))
            }
        }
        "rotation plan" => {
            let old = a.str("OLD");
            let new = a.str("NEW");
            ensure!(old != new && s.identities.contains_key(new), "select a distinct known replacement");
            let mut targets = vec![];
            for i in s.scopes.get(a.str("SCOPE")).ok_or_else(|| anyhow::anyhow!("unknown scope"))? {
                let (c, t) = &s.evidence[i];
                ensure!(c.key == old && row(i, c, *t, ts)["status"] == "candidate", "scope mismatch or stale evidence");
                targets.push(c.clone())
            }
            let plan = (old.to_string(), new.to_string(), targets);
            let i = id(&plan)?;
            rows.push(json!({
                "plan": i,
                "targets": plan.2.len(),
                "status": "review_required"
            }));
            s.plans.entry(i).or_insert(plan);
        }
        "ssh-config preview" => {
            let (old, new, targets) = s.plans.get(a.str("PLAN")).ok_or_else(|| anyhow::anyhow!("unknown plan"))?;
            let identity = |key: &str| -> Result<String> {
                let Some([path]) = s.references.get(key).map(Vec::as_slice) else { anyhow::bail!("expected one local path per key") };
                ensure!(path.strip_prefix("~/.ssh/").is_some_and(evidence::token), "unsafe identity reference");
                Ok(path.clone())
            };
            let mut aliases = std::collections::BTreeSet::new();
            for c in targets {
                ensure!(
                    evidence::token(&c.alias)
                        && !s
                            .evidence
                            .values()
                            .any(|(other, _)| other.alias.eq_ignore_ascii_case(&c.alias) && !other.user.is_empty() && (other.user != c.user || other.route != c.route || other.port != c.port || other.host != c.host || (!other.key.is_empty() && other.key != *old && other.key != *new))),
                    "conflicting alias policy"
                );
                aliases.insert(c.alias.clone());
            }
            let content = format!("Host {}\n    IdentityFile {}\n    IdentityFile {}\n    IdentitiesOnly yes\n\nHost *\n", aliases.into_iter().collect::<Vec<_>>().join(" "), identity(new)?, identity(old)?);
            rows.push(json!({
                "content": content,
                "warning": "Preview only. Other matching IdentityFile directives accumulate. Effective config unchecked."
            }))
        }
        "rotation status" => {
            let (old, new, targets) = s.plans.get(a.str("PLAN")).ok_or_else(|| anyhow::anyhow!("unknown plan"))?;
            for c in targets {
                rows.push(json!({
                    "target": c,
                    "old": old,
                    "new": new,
                    "status": "unverified",
                    "next": if c.source.ends_with(".ini"){"review Ansible source and CI dependencies"}else{"identify authoritative key source and restrictions"},
                    "removal_allowed": false
                }))
            }
        }
        _ => anyhow::bail!("choose a command with --help"),
    }
    Ok(rows)
}
