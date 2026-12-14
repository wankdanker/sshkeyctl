//! Create a workstation identity interactively. OpenSSH owns all secret input.
use crate::{evidence, store};
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use ssh_key::{HashAlg, PublicKey};
use std::{
    fs::{self, File},
    io::IsTerminal,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::Path,
    process::Command,
};

pub fn generate(home: &Path, name: &str) -> Result<Value> {
    ensure!(
        evidence::token(name)
            && !name.ends_with(".pub")
            && !matches!(name, "config" | "authorized_keys" | "known_hosts")
            && name.starts_with("id_"),
        "choose a new id_ basename without a .pub suffix"
    );
    let dir = home.join(".ssh");
    ensure!(dir.is_absolute(), "expected absolute home");
    store::plain(&dir)?;
    let tty = File::options().read(true).write(true).open("/dev/tty")?;
    ensure!(tty.is_terminal(), "an interactive terminal is required");
    if !dir.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(&dir)?
    }
    let m = dir.symlink_metadata()?;
    ensure!(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "expected a private .ssh directory"
    );
    let private = dir.join(name);
    let public = dir.join(format!("{name}.pub"));
    for p in [&private, &public] {
        store::plain(p)?;
        ensure!(!p.try_exists()?, "identity path already exists");
    }
    let temp = tempfile::Builder::new()
        .prefix(".sshkeyctl-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in(&dir)?;
    let key = temp.path().join("identity");
    let status = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-C", name, "-f"])
        .arg(&key)
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(tty.try_clone()?)
        .stdout(tty.try_clone()?)
        .stderr(tty)
        .status()?;
    ensure!(status.success(), "key generation cancelled or failed");
    let pubkey = temp.path().join("identity.pub");
    let parsed = PublicKey::from_openssh(evidence::read(&pubkey)?.trim())?;
    // Same-filesystem hard links fail if either destination already exists.
    // Preserve a newly created private file even on a late publication error.
    File::open(&key)?.sync_all()?;
    File::open(&pubkey)?.sync_all()?;
    fs::hard_link(&key, &private)?;
    if fs::hard_link(&pubkey, &public).is_err() {
        anyhow::bail!("private identity created but public path unavailable. Review local files before retrying")
    }
    File::open(&dir)?.sync_all()?;
    Ok(
        json!({"fingerprint":parsed.fingerprint(HashAlg::Sha256).to_string(),"identity":format!("~/.ssh/{name}"),"next":"Run discover local --save to inventory the public key"}),
    )
}
