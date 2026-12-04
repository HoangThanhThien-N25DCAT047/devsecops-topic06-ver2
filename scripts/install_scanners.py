"""Cài CLI Linux x86_64 từ GitHub Releases, xác minh checksum do upstream công bố."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import tarfile
import urllib.request

TOOLS = {
    "gitleaks": {
        "repo": "gitleaks/gitleaks", "version": "8.30.1",
        "archive": "gitleaks_8.30.1_linux_x64.tar.gz",
        "checksums": "gitleaks_8.30.1_checksums.txt",
    },
    "trivy": {
        "repo": "aquasecurity/trivy", "version": "0.77.0",
        "archive": "trivy_0.77.0_Linux-64bit.tar.gz",
        "checksums": "trivy_0.77.0_checksums.txt",
    },
}


def download(url):
    headers = {"User-Agent": "topic06-lab"}
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def install(destination):
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise SystemExit("Run installer on Linux x86_64 / GitHub ubuntu runner")
    destination.mkdir(parents=True, exist_ok=True)
    for tool, config in TOOLS.items():
        base = f"https://github.com/{config['repo']}/releases/download/v{config['version']}/"
        checksum_text = download(base + config["checksums"]).decode("utf-8")
        checksum = None
        for line in checksum_text.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == config["archive"]:
                checksum = parts[0]
        if not checksum:
            raise ValueError(f"No upstream checksum for {tool}")
        archive = download(base + config["archive"])
        if hashlib.sha256(archive).hexdigest() != checksum:
            raise ValueError(f"Checksum mismatch for {tool}")
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
            member = next(item for item in package.getmembers()
                          if item.name.removeprefix("./") == tool and item.isfile())
            source = package.extractfile(member)
            if source is None:
                raise ValueError(f"No executable for {tool}")
            target = destination / tool
            target.write_bytes(source.read())
            target.chmod(0o755)
        print(f"Installed {tool} {config['version']}")
    path_file = os.environ.get("GITHUB_PATH")
    if path_file:
        with open(path_file, "a", encoding="utf-8") as stream:
            stream.write(str(destination.resolve()) + "\n")


if __name__ == "__main__":
    install(Path.home() / ".local/bin")
