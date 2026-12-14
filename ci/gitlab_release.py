"""Publish verified artifacts to the project's generic package registry."""
import json
import os
from pathlib import Path
from urllib.request import Request, urlopen


def publish():
    tag = os.environ["CI_COMMIT_TAG"]
    api = f"{os.environ['CI_API_V4_URL']}/projects/{os.environ['CI_PROJECT_ID']}"
    auth = {"JOB-TOKEN": os.environ["CI_JOB_TOKEN"]}
    links = []
    manifest = Path("dist/SHA256SUMS")
    files = [manifest] + [
        manifest.parent / line.split()[1] for line in manifest.read_text().splitlines()
    ]
    for path in files:
        url = f"{api}/packages/generic/sshkeyctl/{tag[1:]}/{path.name}"
        headers = {**auth, "Content-Type": "application/octet-stream"}
        with urlopen(Request(url, path.read_bytes(), headers, method="PUT"), timeout=180):
            links.append({"name": path.name, "url": url, "link_type": "package",
                          "direct_asset_path": f"/downloads/{path.name}"})

    data = {"tag_name": tag, "name": f"sshkeyctl {tag}",
            "description": Path("ci/notes.md").read_text(), "assets": {"links": links}}
    headers = {**auth, "Content-Type": "application/json"}
    with urlopen(Request(f"{api}/releases", json.dumps(data).encode(), headers,
                         method="POST"), timeout=60) as result:
        print(json.load(result)["_links"]["self"])


if __name__ == "__main__":
    publish()
