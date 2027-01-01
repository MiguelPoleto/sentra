import hashlib
import json
import socket
import subprocess
import time
from urllib.parse import urlparse
from pathlib import Path
from typing import Any

import httpx

from sentra.contracts.decision import PolicyDecision

from .models import CanonicalAuthorizationRequest

_QUERY_TIMEOUT_SECONDS = 2.0
_SERVER_STARTUP_TIMEOUT_SECONDS = 5.0


class OpaPdpError(RuntimeError):
    """Raised when the pinned OPA process or its response is invalid."""


class OpaPdpTimeout(OpaPdpError):
    """Raised when a policy query exceeds the approved deadline."""


class OpaPdp:
    def __init__(
        self,
        binary_path: Path,
        policy_path: Path,
        *,
        expected_version: str,
        expected_binary_sha256: str,
        policy_version: str,
        server_url: str | None = None,
    ):
        self.binary_path = Path(binary_path).resolve()
        self.policy_path = Path(policy_path).resolve()
        self.expected_version = expected_version
        self.policy_version = policy_version
        self.server_url = server_url
        if server_url is not None and urlparse(server_url).hostname != "127.0.0.1":
            raise OpaPdpError("OPA server endpoint must use the loopback interface")
        if not self.binary_path.is_file() or not self.policy_path.is_file():
            raise OpaPdpError("pinned OPA binary or policy file is missing")
        try:
            self.binary_sha256 = "sha256:" + hashlib.sha256(
                self.binary_path.read_bytes()
            ).hexdigest()
            self.policy_hash = "sha256:" + hashlib.sha256(
                self.policy_path.read_bytes()
            ).hexdigest()
        except OSError as exc:
            raise OpaPdpError("pinned OPA binary or policy file is unreadable") from exc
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
        if self.server_url is not None:
            query_started = time.monotonic()
            try:
                with httpx.Client(
                    trust_env=False, timeout=httpx.Timeout(_QUERY_TIMEOUT_SECONDS)
                ) as client:
                    result = client.post(
                        f"{self.server_url}/v1/data/sentra/authz/decision",
                        json={"input": input_data},
                    )
                    result.raise_for_status()
                    envelope = result.json()
                if time.monotonic() - query_started > _QUERY_TIMEOUT_SECONDS:
                    raise OpaPdpTimeout("OPA evaluation timed out")
                raw_decision = envelope["result"]
            except httpx.TimeoutException as exc:
                raise OpaPdpTimeout("OPA evaluation timed out") from exc
            except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
                raise OpaPdpError("OPA evaluation failed or returned malformed data") from exc
        else:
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
                    timeout=_QUERY_TIMEOUT_SECONDS,
                )
            except subprocess.TimeoutExpired as exc:
                raise OpaPdpTimeout("OPA evaluation timed out") from exc
            except (OSError, subprocess.SubprocessError) as exc:
                raise OpaPdpError("OPA evaluation failed") from exc
            try:
                envelope: dict[str, Any] = json.loads(result.stdout)
                raw_decision = envelope["result"][0]["expressions"][0]["value"]
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                raise OpaPdpError("OPA returned an undefined or malformed decision") from exc
        try:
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


class OpaPdpServer:
    """Own one pinned loopback OPA server for a sequential batch."""

    def __init__(
        self,
        binary_path: Path,
        policy_path: Path,
        *,
        expected_version: str,
        expected_binary_sha256: str,
        policy_version: str,
    ):
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
        except OSError as exc:
            raise OpaPdpError("unable to reserve a loopback port for OPA") from exc
        self.server_url = f"http://127.0.0.1:{port}"
        self.pdp = OpaPdp(
            binary_path,
            policy_path,
            expected_version=expected_version,
            expected_binary_sha256=expected_binary_sha256,
            policy_version=policy_version,
            server_url=self.server_url,
        )
        try:
            self._process = subprocess.Popen(
                [
                    str(self.pdp.binary_path),
                    "run",
                    "--server",
                    "--addr",
                    f"127.0.0.1:{port}",
                    "--skip-version-check",
                    str(self.pdp.policy_path),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except OSError as exc:
            raise OpaPdpError("unable to start the pinned OPA server") from exc
        try:
            self._wait_until_ready()
        except BaseException:
            self.close()
            raise

    def _wait_until_ready(self) -> None:
        deadline = time.monotonic() + _SERVER_STARTUP_TIMEOUT_SECONDS
        with httpx.Client(trust_env=False, timeout=httpx.Timeout(0.25)) as client:
            while time.monotonic() < deadline:
                if self._process.poll() is not None:
                    raise OpaPdpError("pinned OPA server exited during startup")
                try:
                    response = client.get(f"{self.server_url}/health")
                    if response.status_code == 200:
                        return
                except httpx.HTTPError:
                    pass
                time.sleep(0.05)
        raise OpaPdpError("pinned OPA server health check timed out")

    def close(self) -> None:
        if self._process.poll() is None:
            self._process.terminate()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=5)

    def __enter__(self) -> "OpaPdpServer":
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        del exc_type, exc, traceback
        self.close()
