"""Remote access readiness, not just an active gateway session."""
from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from .entity import ConnectEntity


async def async_setup_entry(hass, entry, async_add_entities):
    async_add_entities([RemoteReady(entry)])


class RemoteReady(ConnectEntity, BinarySensorEntity):
    _attr_device_class = BinarySensorDeviceClass.CONNECTIVITY

    def __init__(self, entry):
        super().__init__(entry, "remote_ready")

    @property
    def is_on(self):
        s = self.coordinator.data or {}
        return (s.get("tunnel_state") == "connected" and s.get("upstream_state") == "ok"
                and s.get("proxy_trust") == "ok" and s.get("certificate_state") in {"valid", "expiring"})
