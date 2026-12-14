use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use ssh_key::{HashAlg, PublicKey};
use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub alias: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub route: String,
    pub key: String,
    pub source: String,
    pub locator: String,
    pub line: usize,
    pub confidence: String,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub schema_version: u32,
    pub revision: u64,
    pub identities: BTreeMap<String, String>,
    pub references: BTreeMap<String, Vec<String>>,
    pub evidence: BTreeMap<String, (Claim, u64)>,
    pub scopes: BTreeMap<String, Vec<String>>,
    pub plans: BTreeMap<String, (String, String, Vec<Claim>)>,
    #[serde(default)]
    pub inspections: Vec<crate::review::Inspection>,
    pub events: Vec<(u64, String)>,
}
impl State {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1 && self.events.len() as u64 == self.revision,
            "invalid revision or unsupported schema"
        );
        for (id, blob) in &self.identities {
            ensure!(
                *id == PublicKey::from_openssh(blob)?
                    .fingerprint(HashAlg::Sha256)
                    .to_string(),
                "key mismatch"
            )
        }
        for (id, (c, _)) in &self.evidence {
            ensure!(
                *id == crate::id(c)?
                    && c.port > 0
                    && (c.key.is_empty() || self.identities.contains_key(&c.key)),
                "invalid claim"
            )
        }
        for ids in self.scopes.values() {
            ensure!(
                !ids.is_empty() && ids.iter().all(|i| self.evidence.contains_key(i)),
                "invalid scope"
            )
        }
        for check in &self.inspections {
            check.validate(self)?;
        }
        for (id, p) in &self.plans {
            ensure!(
                *id == crate::id(p)?
                    && self.identities.contains_key(&p.0)
                    && self.identities.contains_key(&p.1)
                    && p.2
                        .iter()
                        .all(|c| c.key == p.0 && self.evidence.values().any(|(v, _)| v == c)),
                "invalid plan"
            )
        }
        Ok(())
    }
}
pub fn plain(p: &Path) -> Result<()> {
    for a in p.ancestors().filter(|a| !a.as_os_str().is_empty()) {
        ensure!(!a.is_symlink() && !a.ends_with(".."), "unsafe path")
    }
    Ok(())
}
fn secure(p: &Path, dir: bool) -> Result<()> {
    let m = p.symlink_metadata()?;
    ensure!(
        m.uid() == unsafe { libc::geteuid() }
            && if dir {
                m.is_dir() && m.mode() & 0o777 == 0o700
            } else {
                m.is_file() && m.nlink() == 1 && m.mode() & 0o777 == 0o600
            },
        "unsafe inventory permissions or ownership"
    );
    Ok(())
}
fn sibling(p: &Path, suffix: &str) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(suffix);
    s.into()
}
fn atomic(p: &Path, data: &[u8]) -> Result<()> {
    let dir = p.parent().unwrap();
    let mut f = NamedTempFile::new_in(dir)?;
    f.write_all(data)?;
    f.as_file().sync_all()?;
    f.persist(p)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}
pub fn transaction<T>(
    p: &Path,
    write: bool,
    op: &str,
    run: impl FnOnce(&mut State) -> Result<T>,
) -> Result<T> {
    plain(p)?;
    let dir = p.parent().unwrap();
    if write {
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?
    }
    secure(dir, true)?;
    let lock = sibling(p, ".lock");
    let backup = sibling(p, ".bak");
    let _guard = if write {
        if lock.try_exists()? {
            secure(&lock, false)?
        }
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock)?;
        secure(&lock, false)?;
        f.lock()?;
        Some(f)
    } else {
        None
    };
    plain(&backup)?;
    if backup.try_exists()? {
        secure(&backup, false)?
    }
    let prior = if p.try_exists()? {
        secure(p, false)?;
        Some(fs::read(p)?)
    } else {
        ensure!(
            write && !backup.exists(),
            "missing inventory, check backup or initialize with discover local --save"
        );
        None
    };
    let mut db = match &prior {
        Some(b) => serde_json::from_slice::<State>(b)?,
        None => State {
            schema_version: 1,
            ..Default::default()
        },
    };
    db.validate()?;
    let result = run(&mut db)?;
    if write {
        db.revision += 1;
        db.events.push((crate::now(), op.into()));
        db.validate()?;
        if let Some(b) = prior {
            atomic(&backup, &b)?
        }
        atomic(p, &serde_json::to_vec_pretty(&db)?)?
    }
    Ok(result)
}
