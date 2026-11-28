"""Configure IdeonLab Connect using a one-time enrollment code."""
from __future__ import annotations

import probatio
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers import selector

from .agent import AgentError, enroll, enrolled, prepare_binary, state_path, unsafe_auth
from .const import CONF_CODE, CONF_CONSENT, CONF_EMAIL, CONF_PORT, DOMAIN
from .settings import entry_settings, local_tls_enabled, validate_initial, validate_settings


def settings_schema(defaults: dict) -> dict:
    """Never suggest an enrollment secret back to the frontend."""
    return {
        probatio.Required(CONF_EMAIL, default=defaults.get(CONF_EMAIL, "")): selector.TextSelector(
            selector.TextSelectorConfig(type=selector.TextSelectorType.EMAIL)
        ),
        probatio.Required(CONF_PORT, default=defaults.get(CONF_PORT, 8123)): probatio.Port(),
    }


class IdeonLabConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1
    MINOR_VERSION = 2

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        return IdeonLabOptionsFlow()

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        if unsafe_auth(self.hass):
            return self.async_abort(reason="trusted_networks")
        if local_tls_enabled(self.hass):
            return self.async_abort(reason="local_tls")
        directory = state_path(self.hass)
        reuse = await self.hass.async_add_executor_job(enrolled, directory)
        errors = {}
        if user_input is not None:
            settings, errors = validate_initial(user_input, reuse)
            code = str(user_input.get(CONF_CODE) or "").strip()
            if not errors:
                try:
                    binary = await self.hass.async_add_executor_job(prepare_binary)
                    if not reuse:
                        await enroll(binary, directory, settings[CONF_EMAIL], settings[CONF_PORT], code)
                    if not await self.hass.async_add_executor_job(enrolled, directory):
                        raise AgentError("enrollment_failed")
                except AgentError as err:
                    errors["base"] = str(err)
                else:
                    # Never persist the one-time code in the config entry.
                    return self.async_create_entry(title="IdeonLab Connect", data=settings)
        fields = {}
        if not reuse:
            fields[probatio.Required(probatio.Secret(CONF_CODE))] = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD))
        defaults = {CONF_PORT: getattr(getattr(self.hass, "http", None), "server_port", 8123) or 8123}
        if user_input:
            defaults.update({key: user_input[key] for key in (CONF_EMAIL, CONF_PORT) if key in user_input})
        fields.update(settings_schema(defaults))
        fields[probatio.Required(CONF_CONSENT, default=False)] = bool
        return self.async_show_form(step_id="user", data_schema=probatio.Schema(fields), errors=errors)


class IdeonLabOptionsFlow(config_entries.OptionsFlow):
    """Change local settings and let the entry listener reload the same identity."""

    async def async_step_init(self, user_input=None):
        errors = {}
        if user_input is not None:
            settings, errors = validate_settings(user_input)
            if not errors:
                return self.async_create_entry(title="", data=settings)
        defaults = entry_settings(self.config_entry)
        if user_input:
            defaults.update({key: user_input[key] for key in (CONF_EMAIL, CONF_PORT) if key in user_input})
        return self.async_show_form(
            step_id="init", data_schema=probatio.Schema(settings_schema(defaults)), errors=errors
        )
