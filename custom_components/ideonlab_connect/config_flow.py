"""Configure IdeonLab Connect using a one-time enrollment code."""
from __future__ import annotations

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.helpers import selector

from .agent import AgentError, enroll, enrolled, prepare_binary, state_path, unsafe_auth
from .const import CONF_CODE, CONF_CONSENT, CONF_EMAIL, CONF_PORT, DOMAIN


class IdeonLabConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()
        if self._async_current_entries():
            return self.async_abort(reason="single_instance_allowed")
        if unsafe_auth(self.hass):
            return self.async_abort(reason="trusted_networks")
        directory = state_path(self.hass)
        reuse = await self.hass.async_add_executor_job(enrolled, directory)
        errors = {}
        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            port = user_input[CONF_PORT]
            code = user_input.get(CONF_CODE, "").strip()
            if not email or "@" not in email or any(c.isspace() for c in email):
                errors[CONF_EMAIL] = "invalid_email"
            elif not user_input[CONF_CONSENT]:
                errors[CONF_CONSENT] = "consent_required"
            elif not reuse and (not code.startswith("idl_enroll_") or len(code) > 4096 or any(c.isspace() for c in code)):
                errors[CONF_CODE] = "invalid_code"
            else:
                try:
                    binary = await self.hass.async_add_executor_job(prepare_binary)
                    if not reuse:
                        await enroll(binary, directory, email, port, code)
                    if not await self.hass.async_add_executor_job(enrolled, directory):
                        raise AgentError("enrollment_failed")
                except AgentError as err:
                    errors["base"] = str(err)
                else:
                    # Never persist the one-time code in the config entry.
                    return self.async_create_entry(title="IdeonLab Connect", data={CONF_EMAIL: email, CONF_PORT: port})
        fields = {}
        if not reuse:
            fields[vol.Required(CONF_CODE)] = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.PASSWORD))
        fields[vol.Required(CONF_EMAIL)] = selector.TextSelector(selector.TextSelectorConfig(type=selector.TextSelectorType.EMAIL))
        fields[vol.Required(CONF_PORT, default=getattr(getattr(self.hass, "http", None), "server_port", 8123) or 8123)] = vol.All(vol.Coerce(int), vol.Range(min=1, max=65535))
        fields[vol.Required(CONF_CONSENT, default=False)] = bool
        return self.async_show_form(step_id="user", data_schema=vol.Schema(fields), errors=errors)
