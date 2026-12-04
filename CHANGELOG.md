# Changelog

All notable changes to IdeonLab Connect are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions
follow the integration `manifest.json` and the published HACS release ZIP.

## [Unreleased]

## [0.2.4]

### Changed

- Native agent 0.2.4: dual-mode stream dispatch. The agent now serves both
  payload types on a gateway stream: a TLS handshake record (legacy path,
  user TLS terminates at the agent) and plaintext HTTP from the service's
  public HTTPS ingress (TLS terminates at the IdeonLab edge). This matches
  the current production routing; the previous bundled agent (0.2.3) only
  served the TLS path. Host check, visitor-IP policy, WebSocket handling and
  the local upstream are unchanged. No protocol, enrollment or certificate
  changes; updating requires no re-enrollment.
- The integration pins `GODEBUG=multipathtcp=0` for the agent process,
  matching the agent binary default (MPTCP is not used on the tunnel path).

### Documentation

- README (EN/RU): user terminology is now «подключение» / "connection";
  the Free/Plus/Business model is described (first connection free, extra
  connections by email request); security section and FAQ state honestly
  where TLS terminates in the current service mode (public HTTPS at the
  IdeonLab edge, mTLS tunnel to the agent, no end-to-end encryption claim);
  links to the website documentation and pricing added.

## [0.2.3]

### Fixed

- Agent status freshness: the native agent now rewrites its diagnostics
  snapshot (`status.json`) on every 30-second maintenance tick even when the
  content is unchanged. Previously a steady connected tunnel stopped
  refreshing the file, and Home Assistant reported
  `agent_unavailable` / `stale_status` with remote access marked not ready
  while the tunnel was actually up and passing traffic. The per-request
  write optimization is preserved; no protocol, enrollment or certificate
  changes. Updating requires no re-enrollment.

## [0.2.2]

### Added

- Options flow: change the ACME email and local Home Assistant port without
  re-enrollment; saving reloads the integration cleanly.
- Step-by-step RU/EN guidance in the setup and options forms: HTTP server
  UI configuration, exact `127.0.0.1/32` trusted proxy, merging existing
  settings, restart/confirm flow, and 400/502/503 explanations; a link to
  the current Home Assistant network settings.
- Config-entry migration 1.1 → 1.2 preserving email/port and identity.
- Professional English and Russian documentation (`README.md`,
  `README.ru.md`), security policy and issue templates.
- Third-party license notices for every open-source module compiled into the
  native agent (`THIRD_PARTY_NOTICES.md`, `licenses/`).
- Automated public-release gate (`scripts/check_public_release.py`): the
  final ZIP and the tracked repository tree are checked for composition,
  secrets, internal documents, version consistency and HACS compatibility
  before publication; wired into `make package` and CI.

### Changed

- The published Go source snapshot is now client-only: the package closure
  required to build and unit-test the native agent. Server-side components
  are no longer part of the public repository. Release binaries are
  functionally unchanged.
- Tunnel readiness now means connected transport plus a valid public
  certificate; Home Assistant availability is observed passively from real
  user requests instead of active local probes.
- Public certificates are reused while more than 30 days from expiry;
  transport, public and ACME account keys persist across restarts and
  updates; enrollment wakes certificate issuance immediately.
- Single agent runtime per Home Assistant, guarded by a state-directory
  lock; serialized start/stop/restart with cancellation-safe process
  cleanup and a fresh status snapshot.
- The custom integration is the primary Home Assistant client; the
  Supervisor add-on line (0.2.0) is archived.

### Removed

- Active HTTP/TCP health checks of the user's Home Assistant and the
  readiness gate that depended on them.

### Fixed

- Enrollment accepts the atomic `transport.pem` identity file alongside the
  legacy key/certificate pair.
- Release ZIP freshness: packaging rejects stale or replaced binaries and
  any divergence between the published sources and the build inputs.
- Setup guidance now accounts for Home Assistant 2026.11 ignoring HTTP YAML
  after the one-time migration.

### Security

- The agent management listener now fails closed to loopback-only access
  when its ingress allow-list is malformed; non-loopback management exposure
  requires an explicit, valid allow-list.

## [0.2.1] and earlier

First public releases of the custom integration: Config Flow with one-time
enrollment, managed native agent, mTLS tunnel, diagnostics entities and a
reconnect button, installation ZIP with prebuilt Linux agents. The legacy
Supervisor add-on line (0.2.0) is archived in `ciutfs/ideonlab-ha-addons`
and is not continued here.