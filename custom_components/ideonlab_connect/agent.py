"""Run the release-bundled native agent without Supervisor or Docker API."""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import os
from pathlib import Path
import platform
import secrets
import signal

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)
ARCHES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
IDENTITY = ("controller.json", "transport.key", "transport.crt", "ca.crt", "credential")


class AgentError(Exception):
    """A safe error code, never raw subprocess output."""


def state_path(hass) -> Path:
    return Path(hass.config.path(".storage", DOMAIN))


def unsafe_auth(hass) -> bool:
    # Conservative: do not proxy installations with network-based login.
    return any(provider.type == "trusted_networks" for provider in hass.auth.auth_providers)


def enrolled(directory: Path) -> bool:
    return all((directory / name).is_file() for name in IDENTITY)


def prepare_binary() -> Path:
    arch = ARCHES.get(platform.machine().lower())
    if platform.system() != "Linux" or arch is None:
        raise AgentError("unsupported_platform")
    root = Path(__file__).parent / "bin"
    binary = root / f"ideonlab-agent-{arch}"
    try:
        checksums = json.loads((root / "sha256.json").read_text())
        with binary.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if not hmac.compare_digest(digest, checksums[binary.name]):
            raise AgentError("invalid_binary")
        binary.chmod(0o700)
    except (OSError, ValueError, KeyError, TypeError) as err:
        raise AgentError("missing_binary") from err
    return binary


def make_env(directory: Path, email: str, port: int) -> dict[str, str]:
    # No inherited IDEONLAB_* overrides, proxy variables or HA access token.
    env = {key: os.environ[key] for key in ("PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR") if key in os.environ}
    env.update(
        IDEONLAB_ENV="production",
        IDEONLAB_PROFILE="homeassistant",
        IDEONLAB_STATE_DIR=str(directory),
        IDEONLAB_API_URL="https://ha.ideonlab.ru",
        IDEONLAB_GATEWAY_NAME="tunnel.ha.ideonlab.ru",
        IDEONLAB_UPSTREAM=f"http://127.0.0.1:{port}",
        IDEONLAB_MANAGEMENT_ADDR="127.0.0.1:0",
        IDEONLAB_MANAGEMENT_TOKEN=secrets.token_hex(32),
        IDEONLAB_ACME_DIRECTORY="https://acme-v02.api.letsencrypt.org/directory",
        IDEONLAB_ACME_EMAIL=email,
        IDEONLAB_PARENT_PIPE="1",
        IDEONLAB_REQUIRE_PROXY_TRUST="1",
    )
    return env


async def terminate(proc: asyncio.subprocess.Process) -> None:
    """Close the parent pipe, terminate, then reap even if ACME is blocked."""
    if proc.stdin is not None:
        proc.stdin.close()
    if proc.returncode is None:
        try:
            proc.send_signal(signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=8)
        except TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            await proc.wait()
    else:
        await proc.wait()


async def spawn(binary: Path, command: str, env: dict[str, str]) -> asyncio.subprocess.Process:
    """Reap the child even if HA cancels while subprocess creation is in flight."""
    task = asyncio.create_task(asyncio.create_subprocess_exec(
        str(binary), command, env=env, stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL,
    ))
    try:
        return await asyncio.shield(task)
    except asyncio.CancelledError:
        try:
            proc = await task
        except OSError:
            pass
        else:
            await terminate(proc)
        raise


async def enroll(binary: Path, directory: Path, email: str, port: int, code: str) -> None:
    try:
        proc = await spawn(binary, "enroll", make_env(directory, email, port))
    except OSError as err:
        raise AgentError("cannot_execute") from err
    try:
        await asyncio.wait_for(proc.communicate(code.encode()), timeout=70)
        if proc.returncode != 0:
            raise AgentError("enrollment_failed")
    except TimeoutError as err:
        raise AgentError("enrollment_timeout") from err
    finally:
        await terminate(proc)


def read_snapshot(directory: Path) -> dict:
    try:
        raw = json.loads((directory / "status.json").read_text())
        return raw if isinstance(raw, dict) else {}
    except (OSError, ValueError):
        return {}


def clear_snapshot(directory: Path) -> None:
    (directory / "status.json").unlink(missing_ok=True)


class AgentRuntime:
    """Own exactly one child process and supervise unexpected exits."""
    def __init__(self, hass, binary: Path, directory: Path, email: str, port: int):
        self.hass = hass
        self.binary = binary
        self.directory = directory
        self.email = email
        self.port = port
        self.process: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task | None = None
        self.lock = asyncio.Lock()
        self.active = False
        self.error = ""
        self.coordinator = None

    async def _supervise(self) -> None:
        delay = 1
        while self.active:
            started = asyncio.get_running_loop().time()
            try:
                await self.hass.async_add_executor_job(clear_snapshot, self.directory)
                self.process = await spawn(self.binary, "run", make_env(self.directory, self.email, self.port))
                self.error = ""
                await self.process.wait()
                self.error = "agent_exited"
            except OSError:
                self.error = "cannot_execute"
            finally:
                if self.process is not None:
                    await terminate(self.process)
                    self.process = None
            if self.active:
                _LOGGER.warning("IdeonLab agent stopped (%s); retrying", self.error)
                if asyncio.get_running_loop().time() - started >= 60:
                    delay = 1
                await asyncio.sleep(delay)
                delay = min(delay * 2, 60)

    async def _stop_task(self) -> None:
        self.active = False
        if self.task is not None:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
            self.task = None

    async def start(self) -> None:
        async with self.lock:
            if not self.active:
                self.active = True
                self.task = self.hass.async_create_background_task(self._supervise(), "ideonlab-agent")

    async def stop(self, _event=None) -> None:
        async with self.lock:
            await self._stop_task()

    async def restart(self) -> None:
        async with self.lock:
            if not self.active:
                raise AgentError("not_running")
            await self._stop_task()
            self.active = True
            self.task = self.hass.async_create_background_task(self._supervise(), "ideonlab-agent")

    async def snapshot(self) -> dict:
        proc = self.process
        if proc is None or proc.returncode is not None:
            return {"tunnel_state": "starting" if not self.error else "agent_unavailable", "last_error_code": self.error}
        data = await self.hass.async_add_executor_job(read_snapshot, self.directory)
        if self.process is not proc or proc.returncode is not None:
            return {"tunnel_state": "starting"}
        return data or {"tunnel_state": "starting"}
