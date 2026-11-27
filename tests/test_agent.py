"""Exercise the Python subprocess contract without a running Home Assistant."""
import asyncio
import importlib
import json
import os
from pathlib import Path
import sys
import tempfile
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
        self.assertEqual(env["IDEONLAB_REQUIRE_PROXY_TRUST"], "1")
        self.assertEqual(len(env["IDEONLAB_MANAGEMENT_TOKEN"]), 64)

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


if __name__ == "__main__":
    unittest.main()
