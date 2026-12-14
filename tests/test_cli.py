import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

BIN = pathlib.Path("target/debug/sshkeyctl").resolve()


class Inventory(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name).resolve()
        self.db = self.root / "state" / "inventory.json"
        self.ssh = self.root / ".ssh"
        self.ssh.mkdir()
        for name in ("old", "new"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                            "-C", "secret-comment", "-f", self.ssh / name], check=True)
        (self.ssh / "config").write_text(
            "Host sample\n HostName example.test\n User alice\n Port 2200\n"
            " IdentityFile ~/.ssh/old\nHost *\n User ignored\n"
            f"Match exec \"touch {self.root}/executed\"\n User bob\n")
        (self.ssh / "known_hosts").write_text("[other.test]:2222 ssh-rsa xxx\n|1|abc|def ssh-rsa xxx\n")

    def call(self, args, fail=False):
        p = subprocess.run([BIN, *args.split(), "--inventory", self.db, "--format", "json"],
                           text=True, capture_output=True, env=dict(os.environ, HOME=str(self.root), SAVE="true"))
        if fail:
            self.assertNotEqual(p.returncode, 0)
        else:
            self.assertEqual(p.returncode, 0, p.stderr)
            return json.loads(p.stdout)["results"]

    def test_plan(self):
        self.call("discover local")
        self.assertFalse(self.db.exists())
        self.call("discover local --save")
        self.assertFalse((self.root / "executed").exists())
        self.assertNotIn("secret-comment", self.db.read_text())
        self.assertNotIn("PRIVATE KEY", self.db.read_text())
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.call("inventory gaps"), [])
        self.assertEqual(self.call("inventory gaps --include-hosts")[0]["status"], "host_only")
        rows = self.call("inventory list")
        self.assertEqual(len(rows), 2)
        c = next(r for r in rows if r["alias"] == "sample")
        old = c["key"]
        expected = subprocess.check_output(["ssh-keygen", "-lf", self.ssh / "old.pub"], text=True)
        self.assertEqual(expected.split()[1], old)
        new = next(r["fingerprint"] for r in self.call("key list") if r["fingerprint"] != old)
        self.call(f"scope create --name work --key {old} --ids {c['id']}")
        self.call(f"rotation plan --scope work --old {old} --new {old}", True)
        plan = self.call(f"rotation plan --scope work --old {old} --new {new}")[0]["plan"]
        self.assertFalse(self.call(f"rotation status --plan {plan}")[0]["removal_allowed"])
        content = self.call(f"ssh-config preview --plan {plan}")[0]["content"]
        self.assertLess(content.index("/new"), content.index("/old"))
        self.assertTrue(content.endswith("Host *\n"))

    def test_storage(self):
        with ThreadPoolExecutor(4) as pool:
            list(pool.map(self.call, ["discover local --save"] * 8))
        self.assertEqual(json.loads(self.db.read_text())["revision"], 8)
        backup = self.db.with_suffix(".json.bak")
        self.assertEqual(json.loads(backup.read_text())["revision"], 7)
        self.db.chmod(0o644)
        self.call("inventory list", True)
        self.db.chmod(0o600)
        self.db.write_text("{")
        self.call("discover local --save", True)
        self.assertEqual(self.db.read_text(), "{")
        self.db.unlink()
        self.db.symlink_to(backup)
        self.call("discover local --save", True)

    def test_sources(self):
        (self.root / "hosts.ini").write_text("[web]\napp ansible_user=ops ansible_password=secret\n")
        (self.root / ".git").mkdir()
        (self.root / ".git/config").write_text("url = git@forge.test:org/repo\n")
        f = self.root / "manual.csv"
        f.write_text("host,user\ndb.test,bob\n")
        self.call(f"discover local --root {self.root} --import {f} --save")
        self.assertEqual(len(self.call("inventory list")), 5)
        self.assertNotIn("secret", self.db.read_text())
        f.unlink()
        f.symlink_to(self.ssh / "old")
        self.call(f"discover local --import {f}", True)

    def test_contract(self):
        for path in ("discover local", "inventory list", "inventory gaps", "inventory summary",
                     "key list", "key generate", "inspect check", "scope create", "scope list", "rotation plan", "rotation status", "rotation list", "rotation resume", "inspect run", "inspect history", "ssh-config preview", "export inventory"):
            for opt in ("--help", "--help-json-schema", "--completion bash"):
                out = subprocess.check_output([BIN, *path.split(), *opt.split()])
                self.assertTrue(out)
                if opt.endswith("schema"):
                    json.loads(out)
        env = dict(os.environ, PATH=str(BIN.parent)+":"+os.environ["PATH"], HOME=str(self.root), XDG_DATA_HOME=str(self.root))
        subprocess.run([BIN,"discover","local","--save"], env=env,check=True,capture_output=True)
        out = subprocess.check_output(["mcp/sshkeyctl-summary"], env=env)
        self.assertEqual(json.loads(out)["results"][0]["candidates"], 1)
        self.assertNotIn(b"alice",out)
        self.assertNotEqual(subprocess.run(["mcp/sshkeyctl-summary","--inventory","bad"],env=env,capture_output=True).returncode,0)

    def test_account_gaps(self):
        config = self.ssh / "config"
        config.write_text("Host db\nHost web\n User alice\nHost *\n User ops\n IdentityFile ~/.ssh/old\n")
        self.call("discover local --save")
        rows = self.call("inventory list")
        self.assertEqual({r["alias"]: r["user"] for r in rows if r["key"]},
                         {"db": "ops", "web": "alice"})
        self.assertEqual(self.call("inventory gaps"), [])
        self.assertEqual(self.call("inventory summary")[0]["host_only"], 1)
        config.write_text("Host incomplete\n User alice\n")
        self.call("discover local --save")
        self.assertEqual(self.call("inventory gaps")[0]["reason"], "missing public key association")

    def test_snapshot_review(self):
        self.call("discover local --save")
        c = next(r for r in self.call("inventory list") if r["key"])
        old = c["key"]
        new = next(r["fingerprint"] for r in self.call("key list") if r["fingerprint"] != old)
        self.call(f"scope create --name audit --key {old} --ids {c['id']}")
        plan = self.call(f"rotation plan --scope audit --old {old} --new {new}")[0]["plan"]
        self.assertEqual(self.call("rotation list")[0]["plan"], plan)
        f = self.root / "snapshot"
        cmd = f"inspect run --plan {plan} --target {c['id']} --file {f}"
        old_line = (self.ssh / "old.pub").read_text()
        new_line = (self.ssh / "new.pub").read_text()
        opt = 'restrict,command="echo never-store-this" '

        def observe(text, expected):
            f.write_text(text)
            result = self.call(cmd)[0]
            self.assertEqual(result["status"], expected)
            self.assertFalse(result["removal_allowed"])
            self.assertFalse(result["access_verified"])
            self.assertEqual(f.read_text(), text)

        f.write_text(opt + old_line + new_line)
        result = self.call(f"inspect check --key {old} --file {f}")[0]
        self.assertEqual([r["line"] for r in result["matches"]], [1])
        self.assertTrue(result["matches"][0]["restricted"])
        observe(new_line, "baseline_missing")
        observe("cert-authority " + old_line, "blocked")
        observe(opt + old_line, "reconcile_required")
        observe(opt + old_line + new_line, "drifted")
        observe(opt + old_line + opt + new_line, "both_present")
        observe(opt + new_line, "replacement_only")
        self.assertEqual(self.call(f"rotation resume --plan {plan}")[0]["status"], "replacement_only")
        self.assertEqual(len(self.call(f"inspect history --plan {plan}")), 6)
        self.call(cmd.replace(c["id"], "invalid"), True)
        self.call(cmd.replace(str(f), str(self.ssh / "old")), True)
        for secret in ("never-store-this", "secret-comment", "PRIVATE KEY"):
            self.assertNotIn(secret, self.db.read_text())

    def test_config_history(self):
        config = self.ssh / "config"
        config.write_text("Host db\n")
        self.call("discover local --save")
        snapshot = json.loads(self.db.read_text())
        for record in snapshot["evidence"].values():
            record[1] -= 60
        self.db.write_text(json.dumps(snapshot))
        config.write_text("Host db\n User operator\n IdentityFile ~/.ssh/old\n")
        self.call("discover local --save")
        self.assertEqual(self.call("inventory gaps"), [])
        self.assertEqual(self.call("inventory summary")[0]["historical"], 1)
        self.call("key generate --name ../bad", True)
