"""Validate public settings without contacting Home Assistant or the cloud."""
from __future__ import annotations

import re

from .const import CONF_CONSENT, CONF_EMAIL, CONF_PORT

CODE_PATTERN = re.compile(r"idl_enroll_[A-Za-z0-9_-]{43}\Z")


def local_tls_enabled(hass) -> bool:
    """Read the public HTTP API config without sending a probe."""
    return bool(getattr(getattr(hass.config, "api", None), "use_ssl", False))


def validate_settings(values: dict) -> tuple[dict, dict[str, str]]:
    """Return only supported, non-secret settings and safe field errors."""
    errors = {}
    email = values.get(CONF_EMAIL, "")
    email = email.strip() if isinstance(email, str) else ""
    if len(email) > 254 or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        errors[CONF_EMAIL] = "invalid_email"
    port = values.get(CONF_PORT)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        errors[CONF_PORT] = "invalid_port"
    return {CONF_EMAIL: email, CONF_PORT: port}, errors


def entry_settings(entry) -> dict:
    """Options override legacy data; secrets never become process settings."""
    return {key: entry.options.get(key, entry.data.get(key)) for key in (CONF_EMAIL, CONF_PORT)}


def validate_initial(values: dict, reuse: bool) -> tuple[dict, dict[str, str]]:
    settings, errors = validate_settings(values)
    if values.get(CONF_CONSENT) is not True:
        errors[CONF_CONSENT] = "consent_required"
    if not reuse and not CODE_PATTERN.fullmatch(str(values.get("code", "")).strip()):
        errors["code"] = "invalid_code"
    settings[CONF_CONSENT] = True
    return settings, errors
