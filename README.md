# sshkeyctl

Review local evidence of SSH key use and prepare a migration checklist. This early Unix CLI works offline after installation. **No entry proves access.** It never connects to a server, changes an SSH configuration, or authorizes key removal.

## Downloads

[Latest release and checksums](https://github.com/wankdanker/sshkeyctl/releases/latest) · [All versions](https://github.com/wankdanker/sshkeyctl/releases)

| Platform | Choose |
| --- | --- |
| Linux x86-64 | Static musl archive ending in linux-x86_64.tar.gz |
| Linux ARM64 (aarch64) | Static musl archive ending in linux-arm64.tar.gz |
| Debian or Ubuntu ARM64 | arm64.deb |
| Rocky Linux or Fedora ARM64 | aarch64.rpm |
| Debian or Ubuntu x86-64 | amd64.deb |
| Rocky Linux or Fedora x86-64 | x86_64.rpm |
| macOS Apple Silicon | macos-arm64.tar.gz (unsigned) |

Download SHA256SUMS with your file. Run `sha256sum --ignore-missing -c SHA256SUMS` on Linux or `shasum -a 256 filename` on macOS and compare the digest. Extract the archive and run `./sshkeyctl --help`, or install the local package with apt or dnf. Windows users can try the Linux build inside x86-64 WSL with inventory data in the Linux filesystem.


## Quick start

Install Rust 1.90 or newer and Git. Clyops 0.14 is pinned to a Git revision in Cargo.toml.

```sh
cargo install --locked --path .
sshkeyctl discover local                 # preview only
sshkeyctl discover local --root ~/infra --save
sshkeyctl key list
sshkeyctl inventory list --format json
sshkeyctl inventory gaps
sshkeyctl export inventory --format csv
```

The default SSH directory is ~/.ssh. Supply --ssh-dir to inspect a fixture. The scanner reads regular *.pub files, simple concrete Host blocks in config and clear names from known_hosts. Public blobs are identified by OpenSSH SHA256 fingerprints. Comments are discarded. A matching filename suggests a key association. Host keys never become user identities. A config block contributes only its first IdentityFile. Global settings and simple Host * defaults apply to concrete aliases in file order. Other wildcard patterns, includes, Match evaluation, hashed names, agent keys, shell history, CI and dynamic inventories are outside this release.

An optional --root reads only hosts.ini, inventory.ini and .git/config directly under that directory. Use plain Ansible host lines with inline ansible_host, ansible_user, ansible_port and ansible_ssh_private_key_file. Git SSH URLs are service hints. Group inheritance, complex quoting and recursive discovery are unsupported. Use trusted local sources. Inputs are UTF-8 under 8 MiB. Parsing is deliberately partial and can miss or misinterpret OpenSSH syntax.

Use --import with a JSON array or CSV with headers. For example

```json
[{"host":"db.example.test","alias":"db","user":"ops","port":22,"key":"~/.ssh/id_ed25519"}]
```

Use a known fingerprint or a path corresponding to a public file. Omitted ports default to 22. Missing users and unknown keys remain unresolved. A locator hashes the source path for privacy. Line numbers for imports are record numbers. Repeated discoveries refresh matching claims and retain older ones. Gaps show reasons for missing account data, unresolved routes and account evidence older than 90 days. Host-only observations stay visible in inventory list and inventory gaps --include-hosts. A newer config observation for the same alias and source moves earlier rows into historical status. The summary now counts all records separately from complete candidates. Rescan after upgrading to refresh defaults. Check inventory summary for aggregate coverage. Timestamps are Unix seconds. Reports can expose local names and routes, so keep exports private.

## Check a public key before creating a plan

Use a trusted local copy of one account’s authorized_keys file. No remote connection is attempted.

```sh
sshkeyctl inspect check --key "$OLD" --file ./snapshot
```

Review the matched lines and unsupported line numbers. When you have a host-only record, confirm the username, route, port and fingerprint from your own records and import that relationship using the JSON example above. Host keys cannot identify a user credential.

## Prepare a replacement

If you already have a replacement, skip generation. Otherwise run the following in a terminal. OpenSSH prompts for a passphrase. Choose a unique name and keep the existing identity and recovery access intact.

```sh
sshkeyctl key generate --name id_ed25519_replacement
sshkeyctl discover local --save
sshkeyctl key list
```

Generation requires a private ~/.ssh directory and /usr/bin/ssh-keygen. The new files stay on this workstation. The tool never distributes a credential.

## Review a proposed change

Substitute the exact fingerprints and comma-separated evidence IDs from the reports.

```sh
sshkeyctl scope create --name personal --key "$OLD" --ids "$IDS"
sshkeyctl scope list
sshkeyctl rotation plan --scope personal --old "$OLD" --new "$NEW"
sshkeyctl rotation status --plan "$PLAN" --format json
sshkeyctl ssh-config preview --plan "$PLAN"
```

The plan snapshots the selected claims. Review authoritative sources, restrictions, recovery access and separate CI dependencies before any changes. Preview assumes the latest scanned directory corresponds to ~/.ssh, requires one safe filename per fingerprint and retains both keys. It cannot check effective OpenSSH settings or detect every conflict. Automatic verification, remote inspection, staging, approval, removal, recovery and config apply are unimplemented.

## Track externally managed changes

Set PLAN to the identifier from rotation plan and TARGET to one target_id from rotation status. For each target record a baseline before any deployment, then repeat inspect run with a fresh snapshot from each externally managed stage.

```sh
sshkeyctl rotation list
sshkeyctl rotation status --plan "$PLAN" --format json
sshkeyctl inspect run --plan "$PLAN" --target "$TARGET" --file ./snapshot --format json
sshkeyctl inspect history --plan "$PLAN" --format json
sshkeyctl rotation resume --plan "$PLAN" --format json
```

Resume reports the latest observations and outstanding checks. It performs no writes. For Ansible, review the owning role, exclusive tasks, CI dependencies and recovery access with the operator responsible for deployment.

* **old_present** establishes a baseline for this file. Option hashes distinguish different restrictions.
* **both_present** means both key entries match the baseline restriction hashes. Independent access checks and operator review are still required.
* **replacement_only** means the file contains only the replacement of this pair after a matching two-key observation. Other authorization sources can still exist.
* **drifted**, **blocked**, **baseline_missing**, **reconcile_required** and **stale** flag mismatches or incomplete evidence. Review the history with the source owner.

Observations contain file and option hashes, line numbers and import times. Option comparisons are byte-based and cannot validate OpenSSH semantics. CA markers or unparsed lines block assessment. A snapshot is flagged stale after 24 hours from import. Its origin and actual capture time cannot be verified. No file observation approves removal, proves authentication or establishes global revocation. Keep using your authorized management process for access checks, deployment, approvals and recovery.

## State and automation

Default state lives in ~/.local/share/sshkeyctl/inventory.json (Linux honors XDG_DATA_HOME) or ~/Library/Application Support/sshkeyctl/inventory.json (macOS). Set --inventory to a file in a dedicated 0700 directory. Writers serialize through a sibling .lock and atomically replace the 0600 snapshot after syncing a .bak of the previous revision. Use a trusted filesystem with stable parent directories. Stop writers and preserve a damaged file before manually restoring a checked backup. Unknown schemas are rejected. There is no migration from earlier formats.

Use --help, --help-json-schema and --completion bash on command leaves. JSON has schema_version, command, saved and results. CSV is available for export inventory. Exit codes are 0 for success, 1 for Clyops input errors and 4 for application errors.

For local stdio MCP install clyops-mcp 0.14 and put the installed sshkeyctl on a trusted PATH. Run `clyops-mcp --root "$PWD/mcp"` from this checkout. Only the summary wrapper belongs in this directory. Its reduced Clyops command tree accepts no inventory override and returns counts only. Restrict the agent to this tool. Shell access independently gives access to the workstation.

## Tests

Run `cargo build --locked` followed by `python3 -m unittest discover tests -v`. Tests use ssh-keygen and temporary directories. No real hosts or workstation keys are required.

## Release automation

GitHub Actions and GitLab CI run native Linux x86-64, Linux ARM64 and Apple Silicon tests before packaging. Push a version tag matching Cargo.toml (for example v0.2.0) to publish three archives, four packages and SHA256SUMS on that host. GitHub publishes a draft after all uploads finish. GitLab links its release to the generic package registry. Branch builds produce temporary CI artifacts only.

For GitLab, mirror this repo including tags, enable the package registry and supply a Linux x86-64 Docker runner for untagged jobs, a Linux ARM64 Docker runner tagged linux-arm64 and a native macOS shell runner tagged macos-arm64 with Xcode command line tools, Python 3, OpenSSH, rustup, stable Rust and rustfmt. Limit release tags and shell runners to trusted code. Open the project's Deploy → Releases page for downloads.
