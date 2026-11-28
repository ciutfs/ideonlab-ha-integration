# Security Policy

## Supported versions

Security fixes are provided for the latest published release of IdeonLab
Connect (the current HACS release ZIP). Older versions receive fixes only as
part of a new release; please update before reporting.

| Version | Supported |
| --- | --- |
| Latest release (0.2.x) | Yes |
| Older releases | No — update first |

## Reporting a vulnerability

Please do **not** open public GitHub issues for security problems.

1. Preferred: use GitHub's private vulnerability reporting on this repository
   (**Security → Report a vulnerability**).
2. If that is unavailable, contact us through the support channel published
   in your account at <https://ha.ideonlab.ru/> and ask for a security
   contact; do not include exploit details in the first message.

Include: affected component (integration, native agent, or the hosted
service), version, reproduction steps, and impact. Logs with debug logging
enabled help; remove tokens, keys and personal data before attaching.

We aim to acknowledge reports within 7 days and to keep you informed about
the fix and release. Please give us a reasonable time to address the issue
before any public disclosure.

## Scope

- This repository: the Home Assistant integration and the bundled native
  agent.
- The hosted IdeonLab service (account, gateway): report through the same
  channels; do not test against other users' controllers or data.

Out of scope: findings that require a compromised Home Assistant host or
configuration directory, attacks against third-party services, and social
engineering.

## Operational security notes for users

- Keep Home Assistant and this integration updated.
- Protect access to the Home Assistant configuration directory and its
  backups: agent keys and credentials live in `.storage/ideonlab_connect/`.
- Trust only the exact local proxy address (`127.0.0.1/32`) in the HTTP
  settings; do not enable the `trusted_networks` auth provider.
- Revoke a controller from your account if you suspect its credentials are
  exposed; revocation stops remote access (active tunnels are re-authorized
  by the service on a short interval).