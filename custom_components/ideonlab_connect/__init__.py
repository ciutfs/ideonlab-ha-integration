"""Home Assistant lifecycle for the IdeonLab tunnel."""
from __future__ import annotations

from datetime import timedelta
import logging

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.exceptions import ConfigEntryError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .agent import AgentError, AgentRuntime, enrolled, prepare_binary, state_path, unsafe_auth
from .const import CONF_EMAIL, CONF_PORT, DOMAIN, PLATFORMS

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(hass, entry) -> bool:
    if unsafe_auth(hass):
        raise ConfigEntryError("IdeonLab Connect requires trusted_networks auth provider to be disabled")
    directory = state_path(hass)
    if not await hass.async_add_executor_job(enrolled, directory):
        raise ConfigEntryError("Local IdeonLab identity is missing; remove and configure the integration again")
    try:
        binary = await hass.async_add_executor_job(prepare_binary)
    except AgentError as err:
        raise ConfigEntryError(str(err)) from err
    runtime = AgentRuntime(hass, binary, directory, entry.data[CONF_EMAIL], entry.data[CONF_PORT])
    coordinator = DataUpdateCoordinator(hass, _LOGGER, name=DOMAIN, update_interval=timedelta(seconds=10), update_method=runtime.snapshot, config_entry=entry)
    runtime.coordinator = coordinator
    entry.runtime_data = runtime
    await runtime.start()
    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, runtime.stop))
    try:
        await coordinator.async_refresh()
        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    except BaseException:
        await runtime.stop()
        raise
    return True


async def async_unload_entry(hass, entry) -> bool:
    if not await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        return False
    await entry.runtime_data.stop()
    return True
