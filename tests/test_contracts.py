"""Unit-test flow and entry contracts using API doubles, never a HA instance."""
import asyncio
import importlib
import importlib.util
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "custom_components/ideonlab_connect"


class EntryError(Exception):
    def __init__(self, *args, translation_key=None, **kwargs):
        self.translation_key = translation_key
        super().__init__(translation_key, *args)


class Flow:
    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__()

    async def async_set_unique_id(self, value):
        self.unique_id = value

    def _abort_if_unique_id_configured(self):
        pass

    def _async_current_entries(self):
        return []

    def async_show_form(self, **kwargs):
        return {"type": "form", **kwargs}

    def async_create_entry(self, **kwargs):
        return {"type": "create_entry", **kwargs}

    def async_abort(self, **kwargs):
        return {"type": "abort", **kwargs}


class Coordinator:
    def __init__(self, hass, logger, **kwargs):
        self.update_method = kwargs["update_method"]

    async def async_refresh(self):
        self.data = await self.update_method()


def module(name, **values):
    result = types.ModuleType(name)
    result.__dict__.update(values)
    return result


STUBS = {
    "homeassistant": module("homeassistant", config_entries=types.SimpleNamespace(ConfigFlow=Flow, OptionsFlow=Flow)),
    "homeassistant.core": module("homeassistant.core", callback=lambda f: f),
    "homeassistant.const": module("homeassistant.const", EVENT_HOMEASSISTANT_STOP="stop"),
    "homeassistant.exceptions": module("homeassistant.exceptions", ConfigEntryError=EntryError, ConfigEntryNotReady=EntryError),
    "homeassistant.helpers": module("homeassistant.helpers", selector=types.SimpleNamespace(
        TextSelector=lambda config: str,
        TextSelectorConfig=lambda **kwargs: kwargs,
        TextSelectorType=types.SimpleNamespace(EMAIL="email", PASSWORD="password"),
    )),
    "homeassistant.helpers.update_coordinator": module("homeassistant.helpers.update_coordinator", DataUpdateCoordinator=Coordinator),
}
with patch.dict(sys.modules, STUBS):
    spec = importlib.util.spec_from_file_location("_contract_connect", SOURCE / "__init__.py", submodule_search_locations=[str(SOURCE)])
    integration = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = integration
    spec.loader.exec_module(integration)
    flows = importlib.import_module(spec.name + ".config_flow")


class Entry:
    entry_id = "test-entry"
    version = 1
    minor_version = 1

    def __init__(self):
        self.data = {"acme_email": "old@example.com", "port": 8123}
        self.options = {}
        self.listeners = []
        self.cleanup = []

    def add_update_listener(self, listener):
        self.listeners.append(listener)
        return lambda: self.listeners.remove(listener)

    def async_on_unload(self, callback):
        self.cleanup.append(callback)


class ContractTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.hass = types.SimpleNamespace(
            data={}, auth=types.SimpleNamespace(auth_providers=[]), http=types.SimpleNamespace(server_port=80),
            config=types.SimpleNamespace(path=lambda *parts: str(Path(self.temp.name).joinpath(*parts))),
            bus=types.SimpleNamespace(async_listen_once=Mock(return_value=lambda: None)),
            config_entries=types.SimpleNamespace(
                async_forward_entry_setups=AsyncMock(), async_unload_platforms=AsyncMock(return_value=True),
                async_reload=AsyncMock(), async_update_entry=Mock(side_effect=lambda entry, **kw: entry.__dict__.update(kw)),
            ),
            async_add_executor_job=lambda f, *args: asyncio.to_thread(f, *args),
        )

    async def test_initial_flow_stores_only_public_settings_and_consent(self):
        flow = flows.IdeonLabConfigFlow()
        flow.hass = self.hass
        values = {"acme_email": " user@example.com ", "port": 80, "acme_consent": True, "code": "idl_enroll_" + "x" * 43}
        with patch.object(flows, "enrolled", side_effect=[False, True]), patch.object(flows, "prepare_binary", return_value=Path("agent")), patch.object(flows, "enroll", AsyncMock()) as enroll:
            result = await flow.async_step_user(values)
        self.assertEqual(result["type"], "create_entry")
        self.assertEqual(result["data"], {"acme_email": "user@example.com", "port": 80, "acme_consent": True})
        enroll.assert_awaited_once()

    async def test_reuse_and_validation_never_enroll_over_existing_identity(self):
        flow = flows.IdeonLabConfigFlow()
        flow.hass = self.hass
        with patch.object(flows, "enrolled", return_value=True), patch.object(flows, "prepare_binary", return_value=Path("agent")), patch.object(flows, "enroll", AsyncMock()) as enroll:
            result = await flow.async_step_user({"acme_email": "user@example.com", "port": 8123, "acme_consent": True})
            self.assertEqual(result["type"], "create_entry")
            enroll.assert_not_awaited()
            form = await flow.async_step_user({"acme_email": "bad", "port": 0, "acme_consent": False})
            self.assertEqual(set(form["errors"]), {"acme_email", "port", "acme_consent"})

    async def test_duplicate_and_unsafe_auth_are_rejected(self):
        flow = flows.IdeonLabConfigFlow()
        flow.hass = self.hass
        flow._async_current_entries = lambda: [Entry()]
        self.assertEqual((await flow.async_step_user())["reason"], "single_instance_allowed")
        flow._async_current_entries = lambda: []
        self.hass.auth.auth_providers = [types.SimpleNamespace(type="trusted_networks")]
        self.assertEqual((await flow.async_step_user())["reason"], "trusted_networks")

    async def test_options_override_data_without_credentials_and_request_reload(self):
        entry = Entry()
        entry.options = {"port": 80}
        flow = flows.IdeonLabOptionsFlow()
        flow.config_entry = entry
        form = await flow.async_step_init()
        self.assertEqual(form["type"], "form")
        self.assertEqual(form["data_schema"]({"acme_email": "new@example.com"})["port"], 80)
        result = await flow.async_step_init({"acme_email": "new@example.com", "port": 8124, "code": "discarded"})
        self.assertEqual(result["data"], {"acme_email": "new@example.com", "port": 8124})
        self.assertEqual(entry.data["acme_email"], "old@example.com")
        form = await flow.async_step_init({"acme_email": "bad", "port": True})
        self.assertEqual(set(form["errors"]), {"acme_email", "port"})
        await integration.async_update_options(self.hass, entry)
        self.hass.config_entries.async_reload.assert_awaited_once_with(entry.entry_id)

    def runtime(self):
        return types.SimpleNamespace(start=AsyncMock(), stop=AsyncMock(), snapshot=AsyncMock(return_value={"tunnel_state": "starting"}))

    async def test_setup_unload_and_options_use_same_identity(self):
        entry = Entry()
        entry.options = {"acme_email": "new@example.com", "port": 80}
        runtime = self.runtime()
        with patch.object(integration, "enrolled", return_value=True), patch.object(integration, "prepare_binary", return_value=Path("agent")), patch.object(integration, "AgentRuntime", return_value=runtime) as factory:
            self.assertTrue(await integration.async_setup_entry(self.hass, entry))
            self.assertEqual(factory.call_args.args[3:], ("new@example.com", 80))
            self.assertEqual(len(entry.listeners), 1)
            runtime.start.assert_awaited_once()
            with self.assertRaises(EntryError):
                await integration.async_setup_entry(self.hass, Entry())
            self.assertTrue(await integration.async_unload_entry(self.hass, entry))
            runtime.stop.assert_awaited_once()
            self.assertNotIn("ideonlab_connect", self.hass.data)

    async def test_setup_failure_reaps_and_releases_owner(self):
        runtime = self.runtime()
        self.hass.config_entries.async_forward_entry_setups.side_effect = RuntimeError("platform failed")
        with patch.object(integration, "enrolled", return_value=True), patch.object(integration, "prepare_binary", return_value=Path("agent")), patch.object(integration, "AgentRuntime", return_value=runtime):
            with self.assertRaises(RuntimeError):
                await integration.async_setup_entry(self.hass, Entry())
        runtime.stop.assert_awaited_once()
        self.assertNotIn("ideonlab_connect", self.hass.data)

    async def test_failed_platform_unload_keeps_owner_and_child(self):
        entry = Entry()
        entry.runtime_data = self.runtime()
        self.hass.data["ideonlab_connect"] = entry.runtime_data
        self.hass.config_entries.async_unload_platforms.return_value = False
        self.assertFalse(await integration.async_unload_entry(self.hass, entry))
        entry.runtime_data.stop.assert_not_awaited()
        self.assertIs(self.hass.data["ideonlab_connect"], entry.runtime_data)

    async def test_legacy_minor_migration_preserves_identity_files(self):
        entry = Entry()
        marker = Path(self.temp.name) / "credential"
        marker.write_bytes(b"private-fixture")
        self.assertTrue(await integration.async_migrate_entry(self.hass, entry))
        self.assertEqual(entry.minor_version, 2)
        self.assertTrue(entry.data["acme_consent"])
        self.assertEqual(marker.read_bytes(), b"private-fixture")

    async def test_invalid_code_never_spawns_an_agent(self):
        flow = flows.IdeonLabConfigFlow()
        flow.hass = self.hass
        with patch.object(flows, "enrolled", return_value=False), patch.object(flows, "enroll", AsyncMock()) as enroll:
            for code in (None, "", "idl_enroll_short", "private-invalid-code"):
                form = await flow.async_step_user({"acme_email": "a@example.com", "port": 8123, "acme_consent": True, "code": code})
                self.assertEqual(form["errors"]["code"], "invalid_code")
            enroll.assert_not_awaited()

    async def test_cancelled_unload_releases_owner_after_cleanup(self):
        runtime = self.runtime()
        runtime.stop.side_effect = asyncio.CancelledError
        self.hass.data["ideonlab_connect"] = runtime
        with self.assertRaises(asyncio.CancelledError):
            await integration.stop_owned_runtime(self.hass, runtime)
        self.assertNotIn("ideonlab_connect", self.hass.data)

    async def test_local_tls_is_rejected_from_config_without_probes(self):
        self.hass.config.api = types.SimpleNamespace(use_ssl=True)
        flow = flows.IdeonLabConfigFlow()
        flow.hass = self.hass
        self.assertEqual((await flow.async_step_user())["reason"], "local_tls")
        with self.assertRaises(EntryError) as raised:
            await integration.async_setup_entry(self.hass, Entry())
        self.assertEqual(raised.exception.translation_key, "local_tls")
