"""Restart the managed agent without restarting Home Assistant."""
from homeassistant.components.button import ButtonDeviceClass, ButtonEntity
from homeassistant.exceptions import HomeAssistantError
from .agent import AgentError
from .const import DOMAIN
from .entity import ConnectEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([Reconnect(entry)])


class Reconnect(ConnectEntity, ButtonEntity):
    _attr_device_class = ButtonDeviceClass.RESTART

    def __init__(self, entry):
        super().__init__(entry, "reconnect")
        self.runtime = entry.runtime_data

    async def async_press(self):
        try:
            await self.runtime.restart()
        except AgentError as err:
            raise HomeAssistantError(translation_domain=DOMAIN, translation_key=str(err)) from err
        await self.coordinator.async_request_refresh()
