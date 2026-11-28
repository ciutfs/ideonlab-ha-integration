"""Native status entities."""
from homeassistant.components.sensor import SensorEntity
from homeassistant.const import EntityCategory
from .entity import ConnectEntity

KEYS = ("tunnel_state", "upstream_state", "proxy_trust", "certificate_state", "url", "agent_version", "last_error_code")


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities(ConnectSensor(entry, key) for key in KEYS)


class ConnectSensor(ConnectEntity, SensorEntity):
    _attr_entity_category = EntityCategory.DIAGNOSTIC

    def __init__(self, entry, key):
        super().__init__(entry, key)
        self.key = key

    @property
    def native_value(self):
        return (self.coordinator.data or {}).get(self.key) or None

    @property
    def extra_state_attributes(self):
        data = self.coordinator.data or {}
        if self.key == "proxy_trust":
            return {"proxy_source": data.get("proxy_source"), "detail": data.get("proxy_detail")}
        if self.key == "certificate_state":
            return {"expires_at": data.get("certificate_expires_at")}
        if self.key == "last_error_code":
            return {"message": data.get("last_error")}
        return None
