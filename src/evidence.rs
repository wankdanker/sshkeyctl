use crate::store::*;
use anyhow::{ensure, Result};
use serde::Deserialize;
use ssh_key::{HashAlg, PublicKey};
use std::{collections::BTreeMap, fs, path::Path};
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Entry {
    host: String,
    user: String,
    port: Option<u16>,
    route: String,
    key: String,
    alias: String,
}
pub fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 256
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b))
}
pub(crate) fn read(p: &Path) -> Result<String> {
    plain(p)?;
    let m = p.symlink_metadata()?;
    ensure!(m.is_file() && m.len() < 8_388_608, "unsupported source");
    Ok(fs::read_to_string(p)?)
}
fn lines(text: &str) -> impl Iterator<Item = (usize, Vec<&str>)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| {
            (
                i + 1,
                l.split('#')
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .collect::<Vec<_>>(),
            )
        })
        .filter(|(_, v)| !v.is_empty())
}
pub fn scan(dir: &Path, root: &str, import: &str, db: &mut State) -> Result<Vec<Claim>> {
    plain(dir)?;
    let mut refs = BTreeMap::new();
    db.references.clear();
    if dir.try_exists()? {
        for f in fs::read_dir(dir)? {
            let f = f?;
            let p = f.path();
            if !f.file_type()?.is_file() || !p.extension().is_some_and(|x| x == "pub") {
                continue;
            }
            let raw = read(&p)?;
            let Ok(mut k) = PublicKey::from_openssh(raw.trim()) else {
                eprintln!("Skipped invalid public key");
                continue;
            };
            k.set_comment("");
            let fp = k.fingerprint(HashAlg::Sha256).to_string();
            db.identities.insert(fp.clone(), k.to_openssh()?);
            let stem = p.file_stem().unwrap().to_string_lossy();
            if token(&stem) {
                db.references
                    .entry(fp.clone())
                    .or_default()
                    .push(format!("~/.ssh/{stem}"));
            }
            for path in [
                format!("~/.ssh/{stem}"),
                p.with_extension("").display().to_string(),
            ] {
                refs.insert(path, fp.clone());
            }
        }
    }
    let mut claims = vec![];
    let mut emit = |mut e: Entry, source: &str, line: usize| -> Result<()> {
        if e.host.is_empty() {
            e.host = e.alias.clone()
        }
        if e.alias.is_empty() {
            e.alias = e.host.clone()
        }
        let port = e.port.unwrap_or(22);
        ensure!(
            port > 0
                && token(&e.host)
                && token(&e.alias)
                && (e.user.is_empty() || token(&e.user))
                && (e.route.is_empty() || e.route.split(',').all(|s| s.split('@').all(token))),
            "invalid endpoint at {source} line {line}"
        );
        let key = if db.identities.contains_key(&e.key) {
            e.key
        } else {
            refs.get(&e.key).cloned().unwrap_or_default()
        };
        claims.push(Claim {
            host: e.host,
            user: e.user,
            alias: e.alias,
            port,
            route: e.route,
            key,
            source: source.into(),
            locator: crate::id(&match source {
                "manual" => Path::new(import).to_owned(),
                "git" => Path::new(root).join(".git/config"),
                "config" | "known_hosts" => dir.join(source),
                _ => Path::new(root).join(source),
            })?,
            line,
            confidence: if source == "manual" {
                "operator"
            } else {
                "candidate"
            }
            .into(),
        });
        Ok(())
    };
    let config = dir.join("config");
    if config.try_exists()? {
        let text = read(&config)?;
        // Collect only explicit aliases. Apply global and literal Host * options
        // in file order, including defaults after an alias block.
        let mut aliases = BTreeMap::new();
        let mut defaults = Vec::new();
        let mut options: BTreeMap<String, Vec<_>> = BTreeMap::new();
        let mut global = true;
        let mut active = Vec::new();
        for (i, v) in lines(&text) {
            let name = v[0].to_ascii_lowercase();
            if name == "host" || name == "match" {
                active.clear();
                global = name == "host" && v[1..] == ["*"];
                if name == "host" && !global && !v[1..].iter().any(|a| a.starts_with('!')) {
                    for alias in v[1..].iter().filter(|a| token(a)) {
                        let id = alias.to_ascii_lowercase();
                        aliases.entry(id.clone()).or_insert((*alias, i));
                        active.push(id);
                    }
                }
                continue;
            }
            if v.len() != 2 && name != "proxycommand" {
                continue;
            }
            if global {
                defaults.push((i, v));
            } else {
                for id in &active {
                    options.entry(id.clone()).or_default().push((i, v.clone()));
                }
            }
        }
        for (id, (alias, n)) in aliases {
            let mut e = Entry {
                alias: alias.into(),
                ..Default::default()
            };
            let mut directives = options.remove(&id).unwrap_or_default();
            directives.extend(defaults.iter().cloned());
            directives.sort_by_key(|d| d.0);
            for (_, v) in directives {
                let name = v[0].to_ascii_lowercase();
                match name.as_str() {
                    "hostname" if e.host.is_empty() => e.host = v[1].into(),
                    "user" if e.user.is_empty() => e.user = v[1].into(),
                    "port" if e.port.is_none() => e.port = Some(v[1].parse()?),
                    "identityfile" if e.key.is_empty() => e.key = v[1].into(),
                    "proxyjump" if e.route.is_empty() => e.route = v[1].into(),
                    "proxycommand" => e.route = "unresolved".into(),
                    _ => (),
                }
            }
            emit(e, "config", n)?
        }
    }
    let known = dir.join("known_hosts");
    if known.try_exists()? {
        for (i, v) in lines(&read(&known)?) {
            if v.len() < 3 {
                continue;
            }
            for name in v[0].split(',') {
                let (host, port) = match name.strip_prefix('[').and_then(|s| s.split_once("]:")) {
                    Some((h, p)) => (h, Some(p.parse()?)),
                    None => (name, None),
                };
                if token(host) {
                    emit(
                        Entry {
                            host: host.into(),
                            port,
                            ..Default::default()
                        },
                        "known_hosts",
                        i,
                    )?
                }
            }
        }
    }
    if !root.is_empty() {
        let root = Path::new(root);
        plain(root)?;
        for name in ["hosts.ini", "inventory.ini"] {
            let p = root.join(name);
            if !p.try_exists()? {
                continue;
            }
            let mut skip = false;
            for (i, v) in lines(&read(&p)?) {
                if v[0].starts_with('[') {
                    skip = v[0].contains(':');
                    continue;
                }
                if skip || !token(v[0]) {
                    continue;
                }
                let mut e = Entry {
                    alias: v[0].into(),
                    ..Default::default()
                };
                for field in &v[1..] {
                    if let Some((k, val)) = field.split_once('=') {
                        match k {
                            "ansible_host" => e.host = val.into(),
                            "ansible_user" => e.user = val.into(),
                            "ansible_port" => e.port = Some(val.parse()?),
                            "ansible_ssh_private_key_file" => e.key = val.into(),
                            _ => (),
                        }
                    }
                }
                emit(e, name, i)?
            }
        }
        let p = root.join(".git/config");
        if p.try_exists()? {
            for (i, v) in lines(&read(&p)?) {
                if v.len() != 3 || v[..2] != ["url", "="] {
                    continue;
                }
                let Some((user, dest)) = v[2].trim_start_matches("ssh://").split_once('@') else {
                    continue;
                };
                if !token(user) {
                    continue;
                }
                let (host, port) = if v[2].starts_with("ssh://") {
                    let h = dest.split('/').next().unwrap();
                    match h.split_once(':') {
                        Some((a, b)) => (a, Some(b.parse()?)),
                        None => (h, None),
                    }
                } else if let Some((h, _)) = dest.split_once(':') {
                    (h, None)
                } else {
                    continue;
                };
                if token(host) {
                    emit(
                        Entry {
                            host: host.into(),
                            port,
                            user: user.into(),
                            ..Default::default()
                        },
                        "git",
                        i,
                    )?
                }
            }
        }
    }
    if !import.is_empty() {
        let raw = read(Path::new(import))?;
        let entries: Vec<Entry> = if import.ends_with(".csv") {
            csv::Reader::from_reader(raw.as_bytes())
                .deserialize()
                .collect::<Result<_, _>>()?
        } else {
            serde_json::from_str(&raw)?
        };
        for (i, e) in entries.into_iter().enumerate() {
            emit(e, "manual", i + 1)?
        }
    }
    Ok(claims)
}
