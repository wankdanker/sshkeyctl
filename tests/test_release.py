import io
import json
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from ci import gitlab_release


class Release(unittest.TestCase):
    def test_manifest_and_registry(self):
        root = pathlib.Path.cwd()
        version = (root / "Cargo.toml").read_text().split('version="')[1].split('"')[0]
        with tempfile.TemporaryDirectory() as temp:
            os.chdir(temp)
            self.addCleanup(os.chdir, root)
            pathlib.Path("Cargo.toml").symlink_to(root / "Cargo.toml")
            pathlib.Path("ci").symlink_to(root / "ci")
            dist = pathlib.Path("dist")
            dist.mkdir()
            check = ["ci/checksums.sh", "v" + version]
            (dist / f"sshkeyctl_{version}-1_amd64.deb").write_bytes(b"fixture")
            for suffix in ("-linux-x86_64.tar.gz", "-macos-arm64.tar.gz", "-1.x86_64.rpm",
                           "-linux-arm64.tar.gz", "-1.aarch64.rpm"):
                (dist / f"sshkeyctl-{version}{suffix}").write_bytes(b"fixture")
            self.assertNotEqual(subprocess.run(check, capture_output=True).returncode, 0)
            (dist / f"sshkeyctl_{version}-1_arm64.deb").write_bytes(b"fixture")
            subprocess.run(check, capture_output=True, check=True)
            self.assertNotEqual(subprocess.run(check[:1] + ["v99"], capture_output=True).returncode, 0)
            env = dict(CI_COMMIT_TAG=check[1], CI_PROJECT_ID="1", CI_JOB_TOKEN="fixture",
                       CI_API_V4_URL="https://gitlab.example/api/v4")
            with patch.dict(os.environ, env), patch.object(gitlab_release, "urlopen") as send:
                send.side_effect = lambda *a, **kw: io.BytesIO(b'{"_links":{"self":"ok"}}')
                gitlab_release.publish()
                requests = [call.args[0] for call in send.call_args_list]
                self.assertEqual([r.method for r in requests], ["PUT"] * 8 + ["POST"])
                links = json.loads(requests[-1].data)["assets"]["links"]
                self.assertEqual([link["url"] for link in links], [r.full_url for r in requests[:-1]])
