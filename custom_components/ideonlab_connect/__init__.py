"""Home Assistant lifecycle for the IdeonLab tunnel."""
from __future__ import annotations

from datetime import timedelta
import logging

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.exceptions import ConfigEntryError, ConfigEntryNotReady
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .agent import AgentError, AgentRuntime, enrolled, prepare_binary, state_path, unsafe_auth
from .const import CONF_CONSENT, CONF_EMAIL, CONF_PORT, DOMAIN, PLATFORMS
from .settings import entry_settings, local_tls_enabled, validate_settings

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass, entry) -> bool:
    if unsafe_auth(hass):
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key="trusted_networks")
    if local_tls_enabled(hass):
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key="local_tls")
    settings, errors = validate_settings(entry_settings(entry))
    if errors:
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key="invalid_settings")
    if hass.data.get(DOMAIN) is not None:
        raise ConfigEntryNotReady(translation_domain=DOMAIN, translation_key="agent_in_use")
    directory = state_path(hass)
    if not await hass.async_add_executor_job(enrolled, directory):
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key="missing_identity")
    try:
        binary = await hass.async_add_executor_job(prepare_binary)
    except AgentError as err:
        raise ConfigEntryError(translation_domain=DOMAIN, translation_key=str(err)) from err
    # Recheck after executor awaits before reserving process ownership.
    if hass.data.get(DOMAIN) is not None:
        raise ConfigEntryNotReady(translation_domain=DOMAIN, translation_key="agent_in_use")
    runtime = AgentRuntime(hass, binary, directory, settings[CONF_EMAIL], settings[CONF_PORT])
    hass.data[DOMAIN] = runtime
    entry.runtime_data = runtime
    try:
        coordinator = DataUpdateCoordinator(hass, _LOGGER, name=DOMAIN, update_interval=timedelta(seconds=10), update_method=runtime.snapshot, config_entry=entry)
        runtime.coordinator = coordinator
        await runtime.start()
        entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, runtime.stop))
        entry.async_on_unload(entry.add_update_listener(async_update_options))
        await coordinator.async_refresh()
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except AgentError as err:
        await stop_owned_runtime(hass, runtime)
        raise ConfigEntryNotReady(translation_domain=DOMAIN, translation_key=str(err)) from err
    except BaseException:
        await stop_owned_runtime(hass, runtime)
        raise
    return True


async def async_unload_entry(hass, entry) -> bool:
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    await stop_owned_runtime(hass, entry.runtime_data)
    return True


async def stop_owned_runtime(hass, runtime) -> None:
    """Release ownership after reaping, including a cancelled unload."""
    try:
        await runtime.stop()
    finally:
        if (getattr(runtime, "task", None) is None and getattr(runtime, "process", None) is None
                and hass.data.get(DOMAIN) is runtime):
            hass.data.pop(DOMAIN)


async def async_update_options(hass, entry) -> None:
    """Unload/reap the old child before setting up the new configuration."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_migrate_entry(hass, entry) -> bool:
    """The original flow already required CA consent; preserve its identity."""
    if entry.version != 1:
        return False
    if entry.minor_version < 2:
        data = {key: entry.data[key] for key in (CONF_EMAIL, CONF_PORT) if key in entry.data}
        data[CONF_CONSENT] = True
        hass.config_entries.async_update_entry(entry, data=data, minor_version=2)
    return True
