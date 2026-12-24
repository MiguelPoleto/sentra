import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

from sentra.contracts.decision import PolicyDecision

from .models import CanonicalAuthorizationRequest


class OpaPdpError(RuntimeError):
    """Raised when the pinned OPA process or its response is invalid."""


class OpaPdp:
    def __init__(
        self,
        binary_path: Path,
        policy_path: Path,
        *,
        expected_version: str,
        expected_binary_sha256: str,
        policy_version: str,
    ):
        self.binary_path = Path(binary_path).resolve()
        self.policy_path = Path(policy_path).resolve()
        self.expected_version = expected_version
        self.policy_version = policy_version
        if not self.binary_path.is_file() or not self.policy_path.is_file():
            raise OpaPdpError("pinned OPA binary or policy file is missing")
        self.binary_sha256 = "sha256:" + hashlib.sha256(
            self.binary_path.read_bytes()
        ).hexdigest()
        if self.binary_sha256 != expected_binary_sha256:
            raise OpaPdpError("OPA binary checksum does not match the repository pin")
        try:
            result = subprocess.run(
                [str(self.binary_path), "version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise OpaPdpError("unable to execute the pinned OPA binary") from exc
        version_line = next(
            (line for line in result.stdout.splitlines() if line.startswith("Version:")),
            "",
        )
        if version_line != f"Version: {expected_version}":
            raise OpaPdpError("OPA version does not match the repository pin")
        if "Rego Version: v1" not in result.stdout:
            raise OpaPdpError("pinned OPA does not report Rego v1 compatibility")
        self.policy_hash = "sha256:" + hashlib.sha256(
            self.policy_path.read_bytes()
        ).hexdigest()

    @property
    def version(self) -> str:
        return self.expected_version

    def evaluate(
        self, request: CanonicalAuthorizationRequest
    ) -> PolicyDecision:
        try:
            current_binary_sha256 = "sha256:" + hashlib.sha256(
                self.binary_path.read_bytes()
            ).hexdigest()
            current_policy_hash = "sha256:" + hashlib.sha256(
                self.policy_path.read_bytes()
            ).hexdigest()
        except OSError as exc:
            raise OpaPdpError("pinned OPA binary or policy became unavailable") from exc
        if current_binary_sha256 != self.binary_sha256:
            raise OpaPdpError("OPA binary changed after pin verification")
        if current_policy_hash != self.policy_hash:
            raise OpaPdpError("policy changed after pin verification")

        input_data = request.pdp_input(
            policy_hash=self.policy_hash,
            allowed_policy_version=self.policy_version,
        )
        try:
            result = subprocess.run(
                [
                    str(self.binary_path),
                    "eval",
                    "--format=json",
                    "--stdin-input",
                    "--data",
                    str(self.policy_path),
                    "data.sentra.authz.decision",
                ],
                input=json.dumps(input_data, sort_keys=True, separators=(",", ":")),
                check=True,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise OpaPdpError("OPA evaluation failed") from exc
        try:
            envelope: dict[str, Any] = json.loads(result.stdout)
            raw_decision = envelope["result"][0]["expressions"][0]["value"]
            decision = PolicyDecision.model_validate(raw_decision)
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise OpaPdpError("OPA returned an undefined or malformed decision") from exc
        if (
            decision.policy_hash != self.policy_hash
            or decision.policy_version != self.policy_version
            or decision.request_fingerprint != request.fingerprint
        ):
            raise OpaPdpError("OPA decision is not bound to the current request and policy")
        return decision
