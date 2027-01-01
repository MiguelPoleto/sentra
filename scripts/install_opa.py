"""Provision the repository's pinned OPA using only the Python standard library."""

import hashlib
import json
import platform
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    pin = json.loads((ROOT / "policies/reference_zt/v1/opa-pin.json").read_text())
    version = pin["version"]
    asset = "opa_linux_amd64"
    url = f"https://github.com/open-policy-agent/opa/releases/download/v{version}/{asset}"
    if (
        (platform.system(), platform.machine()) != ("Linux", "x86_64")
        or pin["platform"] != "linux/amd64"
        or pin["asset"] != asset
        or not re.fullmatch(r"\d+\.\d+\.\d+", version)
        or pin["source_url"] != url
    ):
        raise SystemExit("Unsupported OPA platform or release pin")

    destination = ROOT / ".tools" / "opa" / f"v{version}" / asset
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        binary = destination if destination.exists() else Path(tmp) / asset
        if binary != destination:
            subprocess.run(
                ["curl", "--disable", "--proto", "=https", "-fsSL", "--retry", "3",
                 "--max-time", "120", "--output", str(binary), url],
                check=True,
            )
        with binary.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        if digest != pin["sha256"]:
            raise SystemExit(f"OPA checksum mismatch for {binary}")
        if binary != destination:
            binary.chmod(0o755)
        lines = subprocess.check_output([binary, "version"], text=True).splitlines()
        if not {f"Version: {version}", "Platform: linux/amd64", "Rego Version: v1"} <= set(lines):
            raise SystemExit("Unexpected OPA runtime")
        if binary != destination:
            binary.replace(destination)
    print(destination)


if __name__ == "__main__":
    main()
