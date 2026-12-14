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
        self.assertEqual(len(self.call("inventory gaps")), 1)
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
                     "key list", "scope create", "scope list", "rotation plan", "rotation status", "ssh-config preview", "export inventory"):
            for opt in ("--help", "--help-json-schema", "--completion bash"):
                out = subprocess.check_output([BIN, *path.split(), *opt.split()])
                self.assertTrue(out)
                if opt.endswith("schema"):
                    json.loads(out)
        env = dict(os.environ, PATH=str(BIN.parent)+":"+os.environ["PATH"], HOME=str(self.root), XDG_DATA_HOME=str(self.root))
        subprocess.run([BIN,"discover","local","--save"], env=env,check=True,capture_output=True)
        out = subprocess.check_output(["mcp/sshkeyctl-summary"], env=env)
        self.assertEqual(json.loads(out)["results"][0]["candidates"], 2)
        self.assertNotIn(b"alice",out)
        self.assertNotEqual(subprocess.run(["mcp/sshkeyctl-summary","--inventory","bad"],env=env,capture_output=True).returncode,0)
