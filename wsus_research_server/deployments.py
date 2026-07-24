from __future__ import annotations

import base64
import os
import re
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Any, Protocol

from .config import Settings
from .store import Store


@dataclass(frozen=True)
class DeploymentExecutionResult:
    state: str
    exit_code: int | None = None
    error: str | None = None
    stdout: str | None = None
    stderr: str | None = None
    duration_ms: float = 0


class DeploymentProvider(Protocol):
    def readiness(self) -> dict[str, Any]: ...

    def execute(
        self,
        template: dict[str, Any],
        target: dict[str, Any],
        cancel: threading.Event,
    ) -> DeploymentExecutionResult: ...


class DisabledDeploymentProvider:
    def readiness(self) -> dict[str, Any]:
        return {
            "enabled": False,
            "provider": "disabled",
            "blocked_reasons": ["direct-deployment-provider-disabled"],
        }

    def execute(
        self,
        template: dict[str, Any],
        target: dict[str, Any],
        cancel: threading.Event,
    ) -> DeploymentExecutionResult:
        raise RuntimeError("direct deployment provider is disabled")


class PowerShellRemotingDeploymentProvider:
    def __init__(self, settings: Settings):
        self.settings = settings

    def readiness(self) -> dict[str, Any]:
        executable = self.settings.direct_deployment_powershell_executable
        available = os.path.isfile(executable)
        return {
            "enabled": available,
            "provider": "powershell-remoting-winrm-https",
            "execution_identity": "service-account",
            "port": self.settings.direct_deployment_winrm_port,
            "blocked_reasons": [] if available else ["powershell-executable-not-found"],
        }

    def execute(
        self,
        template: dict[str, Any],
        target: dict[str, Any],
        cancel: threading.Event,
    ) -> DeploymentExecutionResult:
        started = time.monotonic()
        fqdn = str(target.get("fqdn") or "").strip().lower()
        if not fqdn or not self._target_allowed(fqdn):
            return DeploymentExecutionResult(
                "unreachable",
                error="target FQDN is absent or outside the configured DNS suffix allowlist",
            )
        if cancel.is_set():
            return DeploymentExecutionResult("cancelled", error="cancelled before execution")
        try:
            with socket.create_connection(
                (fqdn, self.settings.direct_deployment_winrm_port), timeout=5
            ):
                pass
        except OSError:
            return DeploymentExecutionResult(
                "unreachable",
                error=f"WinRM HTTPS is not reachable on port {self.settings.direct_deployment_winrm_port}",
                duration_ms=(time.monotonic() - started) * 1000,
            )
        payload = base64.b64encode(str(template["script_text"]).encode("utf-8")).decode("ascii")
        wrapper = (
            "$ErrorActionPreference='Stop';"
            "$script=[ScriptBlock]::Create([Text.Encoding]::UTF8.GetString("
            "[Convert]::FromBase64String($env:WSUS_DEPLOYMENT_SCRIPT)));"
            "Invoke-Command -ComputerName $env:WSUS_DEPLOYMENT_TARGET "
            f"-Port {self.settings.direct_deployment_winrm_port} -UseSSL "
            "-Authentication Negotiate -ScriptBlock $script"
        )
        environment = os.environ.copy()
        environment["WSUS_DEPLOYMENT_SCRIPT"] = payload
        environment["WSUS_DEPLOYMENT_TARGET"] = fqdn
        process = subprocess.Popen(
            [
                self.settings.direct_deployment_powershell_executable,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                wrapper,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        timeout = min(
            int(template["timeout_seconds"]), self.settings.direct_deployment_max_timeout_seconds
        )
        deadline = time.monotonic() + timeout
        while process.poll() is None:
            if cancel.wait(0.2):
                process.kill()
                stdout, stderr = process.communicate()
                return self._result(
                    "cancelled",
                    process.returncode,
                    "cancellation requested",
                    stdout,
                    stderr,
                    template,
                    started,
                )
            if time.monotonic() >= deadline:
                process.kill()
                stdout, stderr = process.communicate()
                return self._result(
                    "failed",
                    process.returncode,
                    "execution timed out",
                    stdout,
                    stderr,
                    template,
                    started,
                )
        stdout, stderr = process.communicate()
        state = "successful" if process.returncode == 0 else "failed"
        error = None if state == "successful" else "remote task returned a non-zero exit code"
        return self._result(state, process.returncode, error, stdout, stderr, template, started)

    def _target_allowed(self, fqdn: str) -> bool:
        suffixes = self.settings.direct_deployment_allowed_dns_suffixes
        return bool(suffixes) and any(
            fqdn == suffix.lstrip(".").lower() or fqdn.endswith("." + suffix.lstrip(".").lower())
            for suffix in suffixes
        )

    def _result(
        self,
        state: str,
        exit_code: int | None,
        error: str | None,
        stdout: bytes,
        stderr: bytes,
        template: dict[str, Any],
        started: float,
    ) -> DeploymentExecutionResult:
        limit = min(
            int(template["max_output_bytes"]), self.settings.direct_deployment_max_output_bytes
        )
        return DeploymentExecutionResult(
            state=state,
            exit_code=exit_code,
            error=_redact(error),
            stdout=_bounded_redacted(stdout, limit),
            stderr=_bounded_redacted(stderr, limit),
            duration_ms=(time.monotonic() - started) * 1000,
        )


class DeploymentManager:
    def __init__(self, store: Store, provider: DeploymentProvider):
        self.store = store
        self.provider = provider
        self._lock = threading.Lock()
        self._workers: dict[int, threading.Thread] = {}
        self._cancellations: dict[int, threading.Event] = {}

    def submit(self, deployment_id: int) -> None:
        with self._lock:
            worker = self._workers.get(deployment_id)
            if worker and worker.is_alive():
                return
            cancel = self._cancellations.setdefault(deployment_id, threading.Event())
            cancel.clear()
            worker = threading.Thread(
                target=self._run,
                args=(deployment_id, cancel),
                name=f"wsus-deployment-{deployment_id}",
                daemon=True,
            )
            self._workers[deployment_id] = worker
            worker.start()

    def cancel(self, deployment_id: int) -> None:
        with self._lock:
            self._cancellations.setdefault(deployment_id, threading.Event()).set()

    def _run(self, deployment_id: int, cancel: threading.Event) -> None:
        deployment = self.store.get_deployment(deployment_id)
        if deployment is None:
            return
        template = self.store.get_deployment_task_template(
            str(deployment["template_id"]),
            int(deployment["template_revision"]),
            include_script=True,
        )
        if template is None:
            return
        for target in self.store.deployment_targets(deployment_id):
            if target["state"] not in {"pending", "queued"}:
                continue
            if cancel.is_set():
                self.store.request_deployment_cancellation(deployment_id)
                break
            active = self.store.start_deployment_target(int(target["id"]))
            try:
                result = self.provider.execute(template, active, cancel)
            except Exception as exc:
                result = DeploymentExecutionResult(
                    "failed", error=f"{type(exc).__name__}: {str(exc)[:1000]}"
                )
            self.store.finish_deployment_target(
                int(target["id"]),
                state=result.state,
                exit_code=result.exit_code,
                error=_bounded_text(_redact(result.error), 4000),
                stdout=_bounded_text(_redact(result.stdout), int(template["max_output_bytes"])),
                stderr=_bounded_text(_redact(result.stderr), int(template["max_output_bytes"])),
                duration_ms=result.duration_ms,
            )


def build_deployment_provider(settings: Settings) -> DeploymentProvider:
    if not settings.direct_deployment_enabled:
        return DisabledDeploymentProvider()
    return PowerShellRemotingDeploymentProvider(settings)


_SECRET_PATTERN = re.compile(
    r"(?i)(authorization|password|passwd|pwd|token|secret|credential)\s*[:=]\s*([^\s;,]+)"
)


def _redact(value: str | None) -> str | None:
    if value is None:
        return None
    return _SECRET_PATTERN.sub(lambda match: f"{match.group(1)}=[REDACTED]", value)


def _bounded_redacted(value: bytes, limit: int) -> str | None:
    if not value:
        return None
    suffix = b"\n[output truncated]" if len(value) > limit else b""
    return _redact(value[:limit].decode("utf-8", errors="replace") + suffix.decode("ascii"))


def _bounded_text(value: str | None, limit: int) -> str | None:
    if value is None or len(value.encode("utf-8")) <= limit:
        return value
    encoded = value.encode("utf-8")[:limit]
    return encoded.decode("utf-8", errors="ignore") + "\n[output truncated]"
