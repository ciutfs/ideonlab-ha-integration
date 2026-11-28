"""Exercise the Python subprocess contract without a running Home Assistant."""
import asyncio
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
# Import only the HA-independent module; the real integration __init__ requires HA.
name = "_test_ideonlab"
package = types.ModuleType(name)
package.__path__ = [str(ROOT / "custom_components/ideonlab_connect")]
sys.modules[name] = package
agent = importlib.import_module(name + ".agent")


class FakeHass:
    async def async_add_executor_job(self, func, *args):
        return await asyncio.to_thread(func, *args)

    def async_create_background_task(self, coro, name):
        return asyncio.create_task(coro, name=name)


class AgentTests(unittest.IsolatedAsyncioTestCase):
    async def test_atomic_transport_bundle_is_reused_without_legacy_projections(self):
        for name in ("controller.json", "ca.crt", "credential", "transport.pem"):
            (self.directory / name).write_text("fixture")
        self.assertTrue(agent.enrolled(self.directory))
        (self.directory / "transport.pem").unlink()
        self.assertFalse(agent.enrolled(self.directory))

    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp.name)
        self.binary = self.directory / "fake-agent"
        self.binary.write_text(f"#!{sys.executable}\n" + '''import json, os, sys
from pathlib import Path
p = Path(os.environ["IDEONLAB_STATE_DIR"])
if sys.argv[1] == "enroll":
    if sys.stdin.read() != "idl_enroll_example":
        sys.exit(1)
    for name in ("controller.json", "transport.key", "transport.crt", "ca.crt", "credential"):
        (p / name).write_text("dummy")
else:
    (p / "status.json").write_text(json.dumps({"tunnel_state":"connected", "pid": os.getpid()}))
    sys.stdin.read()
''')
        self.binary.chmod(0o700)
        self.runtime = agent.AgentRuntime(FakeHass(), self.binary, self.directory, "test@example.com", 8123)

    async def asyncTearDown(self):
        await self.runtime.stop()
        self.temp.cleanup()

    async def wait_connected(self):
        async with asyncio.timeout(5):
            while True:
                snapshot = await self.runtime.snapshot()
                if snapshot.get("tunnel_state") == "connected":
                    return snapshot["pid"]
                await asyncio.sleep(0.025)

    async def test_enroll_stdin_only(self):
        await agent.enroll(self.binary, self.directory, "test@example.com", 8123, "idl_enroll_example")
        self.assertTrue(agent.enrolled(self.directory))
        self.assertFalse((self.directory / "enrollment.token").exists())
        with self.assertRaisesRegex(agent.AgentError, "enrollment_failed"):
            await agent.enroll(self.binary, self.directory, "test@example.com", 8123, "wrong")

    async def test_restart_and_stop(self):
        await self.runtime.start()
        first_pid = await self.wait_connected()
        first = self.runtime.process
        await self.runtime.restart()
        self.assertIsNotNone(first.returncode)
        second_pid = await self.wait_connected()
        self.assertNotEqual(first_pid, second_pid)
        second = self.runtime.process
        await self.runtime.stop()
        self.assertIsNotNone(second.returncode)
        self.assertIsNone(self.runtime.process)
        self.assertNotEqual((await self.runtime.snapshot()).get("tunnel_state"), "connected")

    async def test_crash_recovery(self):
        await self.runtime.start()
        first_pid = await self.wait_connected()
        self.runtime.process.kill()
        await self.runtime.process.wait()
        self.assertNotEqual(await self.wait_connected(), first_pid)

    async def test_environment_restricts_access(self):
        with patch.dict(os.environ, {"SUPERVISOR_TOKEN": "secret", "IDEONLAB_DEV_TLS": "1", "IDEONLAB_UPSTREAM": "http://evil"}):
            env = agent.make_env(self.directory, "a@b.com", 80)
        self.assertNotIn("SUPERVISOR_TOKEN", env)
        self.assertNotIn("IDEONLAB_DEV_TLS", env)
        self.assertEqual(env["IDEONLAB_UPSTREAM"], "http://127.0.0.1:80")
        self.assertEqual(env["IDEONLAB_MANAGEMENT_ADDR"], "127.0.0.1:0")
        self.assertNotIn("IDEONLAB_REQUIRE_PROXY_TRUST", env)
        self.assertEqual(len(env["IDEONLAB_MANAGEMENT_TOKEN"]), 64)
        self.assertEqual(env["IDEONLAB_INTEGRATION_VERSION"], agent.VERSION)

    async def test_unsupported_platform(self):
        with patch.object(agent.platform, "machine", return_value="armv7l"):
            with self.assertRaisesRegex(agent.AgentError, "unsupported_platform"):
                agent.prepare_binary()

    async def test_binary_checksum(self):
        base = self.directory / "component"
        (base / "bin").mkdir(parents=True)
        binary = base / "bin/ideonlab-agent-amd64"
        binary.write_bytes(b"test")
        (base / "bin/sha256.json").write_text(json.dumps({binary.name: "0" * 64}))
        with patch.object(agent, "__file__", str(base / "agent.py")), patch.object(agent.platform, "machine", return_value="x86_64"), patch.object(agent.platform, "system", return_value="Linux"):
            with self.assertRaisesRegex(agent.AgentError, "invalid_binary"):
                agent.prepare_binary()

    async def test_parallel_starts_and_restarts_keep_one_child(self):
        await asyncio.gather(*(self.runtime.start() for _ in range(5)))
        await self.wait_connected()
        children = []
        for _ in range(3):
            children.append(self.runtime.process)
            await self.runtime.restart()
            await self.wait_connected()
        self.assertTrue(all(proc.returncode is not None for proc in children))
        await asyncio.gather(self.runtime.stop(), self.runtime.stop())
        self.assertFalse(self.runtime.active)

    async def test_start_failure_is_reported_and_can_retry(self):
        self.runtime.binary = self.directory / "missing"
        with self.assertRaisesRegex(agent.AgentError, "cannot_execute"):
            await self.runtime.start()
        self.assertFalse(self.runtime.active)
        self.assertIsNone(self.runtime.process)
        self.runtime.binary = self.binary
        await self.runtime.start()
        await self.wait_connected()

    async def test_cancelled_stop_still_reaps_before_returning(self):
        await self.runtime.start()
        await self.wait_connected()
        proc = self.runtime.process
        real_terminate = agent.terminate
        entered, release = asyncio.Event(), asyncio.Event()

        async def delayed_terminate(child):
            entered.set()
            await release.wait()
            await real_terminate(child)

        with patch.object(agent, "terminate", delayed_terminate):
            stop = asyncio.create_task(self.runtime.stop())
            await entered.wait()
            stop.cancel()
            await asyncio.sleep(0)
            stop.cancel()
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await stop
        self.assertIsNotNone(proc.returncode)
        self.assertIsNone(self.runtime.process)
        self.assertIsNone(self.runtime.task)

    async def test_cancel_during_spawn_reaps_the_created_child(self):
        real_create = asyncio.create_subprocess_exec
        created, release = asyncio.Event(), asyncio.Event()
        children = []

        async def delayed_create(*args, **kwargs):
            proc = await real_create(*args, **kwargs)
            children.append(proc)
            created.set()
            await release.wait()
            return proc

        with patch.object(agent.asyncio, "create_subprocess_exec", delayed_create):
            task = asyncio.create_task(agent.spawn(self.binary, "run", agent.make_env(self.directory, "a@b.com", 8123)))
            await created.wait()
            task.cancel()
            await asyncio.sleep(0)
            task.cancel()
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertIsNotNone(children[0].returncode)

    async def test_restart_preserves_identity_and_uses_new_settings(self):
        files = (*agent.IDENTITY, "public.pem", "acme.key", "acme.reg")
        before = {name: ("saved-" + name).encode() for name in files}
        for name, value in before.items():
            (self.directory / name).write_bytes(value)
        await self.runtime.start()
        await self.wait_connected()
        self.runtime.port = 80
        self.runtime.email = "new@example.com"
        await self.runtime.restart()
        await self.wait_connected()
        await self.runtime.stop()
        self.assertEqual(before, {name: (self.directory / name).read_bytes() for name in files})

    async def test_stale_snapshot_is_not_ready(self):
        path = self.directory / "status.json"
        path.write_text('{"tunnel_state":"connected"}')
        old = time.time() - agent.SNAPSHOT_MAX_AGE - 1
        os.utime(path, (old, old))
        self.assertEqual(agent.read_snapshot(self.directory)["last_error_code"], "stale_status")

    async def test_stop_kills_and_reaps_uncooperative_child(self):
        self.binary.write_text(f"#!{sys.executable}\n" + '''import json, os, signal, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path(os.environ["IDEONLAB_STATE_DIR"], "status.json").write_text(json.dumps({"tunnel_state":"connected", "pid":os.getpid()}))
while True:
    time.sleep(0.05)
''')
        await self.runtime.start()
        await self.wait_connected()
        proc = self.runtime.process
        with patch.object(agent, "STOP_TIMEOUT", 0.05):
            await self.runtime.stop()
        self.assertEqual(proc.returncode, -9)

    async def test_enrollment_timeout_and_safe_error_codes(self):
        self.binary.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(60)\n")
        with patch.object(agent, "ENROLL_TIMEOUT", 0.05):
            with self.assertRaisesRegex(agent.AgentError, "enrollment_timeout"):
                await agent.enroll(self.binary, self.directory, "a@b.com", 8123, "private-code")
        self.binary.write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write('ENROLLMENT_EXPIRED\\n')\nsys.exit(1)\n")
        with self.assertRaisesRegex(agent.AgentError, "expired_code"):
            await agent.enroll(self.binary, self.directory, "a@b.com", 8123, "private-code")
        self.binary.write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write('private-code')\nsys.exit(1)\n")
        with self.assertRaises(agent.AgentError) as raised:
            await agent.enroll(self.binary, self.directory, "a@b.com", 8123, "private-code")
        self.assertNotIn("private-code", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
