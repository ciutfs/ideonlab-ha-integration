# IdeonLab Connect

Remote access to your Home Assistant — without port forwarding, without a public
("white") IP address, and without a VPN app on your phone.

IdeonLab Connect is a Home Assistant **custom integration**. It runs a small
native agent next to Home Assistant and connects it to the IdeonLab cloud service
over an outbound, mutually authenticated TLS tunnel. Your Home Assistant keeps
its normal login; visitors reach it through your personal HTTPS address.

> IdeonLab Connect depends on the hosted IdeonLab infrastructure (account service
> and tunnel gateway). The first connection is free; additional connections use
> the Plus plan. It is not a self-hosted replacement for a reverse proxy. Service
> availability depends on the IdeonLab service and your network connection; no
> uptime guarantee is made.

- Documentation: this README · [Русская версия](README.ru.md)
- Setup guide: <https://ha.ideonlab.ru/docs>
- Pricing: <https://ha.ideonlab.ru/pricing>
- Account & subscription: <https://ha.ideonlab.ru/>
- Issues: [GitHub Issues](https://github.com/ciutfs/ideonlab-ha-integration/issues)
- Security reports: [SECURITY.md](SECURITY.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)

## Features

- Outbound-only connectivity: no router configuration, no open inbound ports,
  no public IP required on your side.
- Personal HTTPS address with a publicly trusted Let's Encrypt certificate,
  issued and renewed automatically.
- Mutual TLS between your agent and the IdeonLab gateway; per-connection
  credentials that can be revoked from your account.
- Real visitor IP addresses are preserved end to end, so Home Assistant
  features such as IP bans keep working correctly.
- Native Go agent managed by the integration: no Supervisor, no Docker socket,
  no extra container.
- Tunnel status, certificate status and last-request diagnostics as Home
  Assistant entities; a reconnect button for manual recovery.
- English and Russian UI translations.

## Requirements

| Component | Requirement |
| --- | --- |
| Home Assistant | 2026.11.0 or newer (Core, Container, OS, Supervised) |
| Platform | Linux on `x86_64`/`amd64` or `aarch64`/`arm64` |
| Home Assistant HTTP | Plain HTTP reachable on IPv4 loopback (`127.0.0.1`), default port 8123 (some newer HA OS installations use port 80) |
| Account | IdeonLab Connect account at <https://ha.ideonlab.ru/> (first connection is free) |

Not supported: Home Assistant installations that serve **local TLS** on the
HTTP port, non-Linux hosts, and installations using the `trusted_networks`
auth provider (the integration refuses to set up while it is enabled).

## Installation via HACS

1. In HACS, open **Custom repositories** and add
   `https://github.com/ciutfs/ideonlab-ha-integration` with category
   **Integration**. (If your HACS version shows a Marketplace layout, use its
   "add repository by URL" section.)
2. Install **IdeonLab Connect** from the published release (not from a source
   branch). Restart Home Assistant if HACS asks you to.
3. Go to **Settings → Devices & services → Add integration → IdeonLab Connect**.

Adding the custom repository is not the same as being listed in the default
HACS catalog; the integration is distributed through this repository's releases.

## Connecting your Home Assistant

Before adding the integration, configure the HTTP server (step 1 below); it is
required for correct visitor IP handling and is easier to do first.

### 1. Trusted proxies and X-Forwarded-For

The request path is:

```text
Visitor → IdeonLab cloud (HTTPS) → outbound mTLS tunnel → local agent
        → http://127.0.0.1:<port> → Home Assistant
```

The agent connects to Home Assistant from `127.0.0.1` and passes the visitor's
real address in `X-Forwarded-For`. Tell Home Assistant to trust exactly that
one local proxy:

- **Settings → System → Network → HTTP server**, expand **Reverse proxy**:
  - enable **Trust X-Forwarded-For** (`use_x_forwarded_for`);
  - add `127.0.0.1/32` to **Trusted proxies**, keeping any existing entries
    you still need.
- Save, **restart Home Assistant**, and confirm the new HTTP configuration
  when Home Assistant asks (before its automatic rollback).

Notes:

- `127.0.0.1/32` trusts a single loopback address, not a network. This is trust
  in the forwarded IP header, not a login bypass: normal Home Assistant
  authentication still applies. Other local processes can also reach Home
  Assistant from loopback, so keep the host environment trusted. Do not add
  the cloud gateway address, whole Docker/local subnets, or `::1` unless you
  have verified that route yourself.
- Do **not** add the integration to `trusted_networks`; the integration blocks
  that auth provider on purpose.
- **Home Assistant 2026.11:** after the one-time HTTP migration, `http:` YAML
  is ignored. Use the HTTP server UI above; do not edit `.storage/http` by hand.
- For installations where HTTP is still configured via YAML (initial migration
  only — this does not extend support below 2026.11), merge into the existing
  `http:` block instead of creating a second one:

  ```yaml
  http:
    use_x_forwarded_for: true
    trusted_proxies:
      - 127.0.0.1/32
  ```

  Back up `configuration.yaml` first, validate, restart Home Assistant and
  confirm the imported configuration. Reconnecting the agent does not apply
  HTTP settings.

If you run the agent in a different way (standalone Docker agent, another
machine), the direct proxy address will differ. Check the Home Assistant log
after your own request and trust only the exact address you see (`/32` for
IPv4, `/128` for IPv6).

### 2. Add the integration

In the IdeonLab Connect setup form provide:

- **One-time enrollment code** — create it in your account at
  <https://ha.ideonlab.ru/>. The code is single-use and is not stored in the
  config entry.
- **Email for Let's Encrypt** — used for certificate issuance notices.
- **Local Home Assistant port** — usually `8123` (some newer HA OS
  installations use `80`).
- Accept the Let's Encrypt CA agreement.

The integration enrolls the connection, starts the agent and obtains the
public certificate. Your personal HTTPS address is shown in the integration
entities and in your account.

### 3. External URL

Open your personal HTTPS address yourself (for example from mobile data) and
log in to Home Assistant. The integration performs **no active probes** of
your Home Assistant: before the first real request the upstream state is
`unknown`. Optionally set the same address as Home Assistant's External URL
(**Settings → System → Network**) so links generated by Home Assistant use it.

The setup form links to your HA network settings via the official
[My Home Assistant redirect](https://my.home-assistant.io/redirect/network/);
your account page also offers "copy proxy IP" / "copy YAML" helpers. Home
Assistant settings are never changed automatically.

## Entities and controls

- Sensors: tunnel state, result of the last real user request to Home
  Assistant, proxy trust (observed, not probed), certificate state, public
  URL, agent version, last error code.
- Binary sensor **"TLS tunnel ready"** means the transport is connected and
  the public certificate is valid. It does **not** prove that Home Assistant
  itself is reachable.
- **Reconnect** button restarts the agent immediately (the previous process is
  stopped and reaped first).
- **Options** (integration settings): change the ACME email and local port.
  Saving reloads the entry; no re-enrollment or new connection is needed.
  Options override the original values; secrets are never part of options.

## Updating

1. Update IdeonLab Connect in HACS (published release ZIP).
2. Reload the integration or restart Home Assistant.

Updates replace `custom_components/ideonlab_connect` but never touch the agent
state in `.storage/ideonlab_connect/`: identity, keys and certificates survive
updates. To roll back, install the previous compatible release ZIP the same
way; state is preserved. Rolling back to 0.2.1 or older is not recommended
(those versions used active availability probes).

The legacy Supervisor add-on repository `ciutfs/ideonlab-ha-addons` is an
archive of 0.2.0. Before switching to this integration, stop the add-on and
disable its autostart. There is no automatic import of the add-on's `/data`
state; with a one-connection plan, revoke the old connection in your account
and enroll a new one.

## Security overview

- The agent opens an **outbound mTLS/Yamux tunnel**; each connection has its
  own credentials and certificates, revocable from your account. Revocation
  stops remote access without touching your local Home Assistant.
- The visitor's public HTTPS connection terminates at the IdeonLab edge
  (TLS 1.2, HTTP/2); requests reach the agent inside the outbound mTLS
  tunnel. The hop from the agent to Home Assistant is plain HTTP on loopback
  inside your own host. There is no end-to-end encryption between the
  browser and Home Assistant in this mode: the service infrastructure
  processes HTTP requests to route them. Normal Home Assistant authentication
  still applies. The agent also supports a legacy mode where visitor TLS
  terminates at the agent itself.
- The agent's management listener binds to loopback only, on a dynamic port
  with a random per-run token; it is not reachable through the tunnel.
- Private keys and credentials are stored in `.storage/ideonlab_connect/`
  with `0600` files inside a `0700` directory. Protect access to your Home
  Assistant configuration and its backups accordingly.
- Visitor IP addresses are transferred through the trusted-proxy chain; the
  gateway rejects connections without a valid PROXY header from its trusted
  front proxy, and spoofed `X-Forwarded-For` values from visitors are not
  accepted.
- No active HTTP/TCP health checks of your Home Assistant are performed;
  upstream state is observed passively from real user requests.
- Enrollment codes are single-use; subprocess output and secrets are not
  written to the integration's Python logs or UI.

This reduces exposure compared with port forwarding, but no remote-access
solution can be "absolutely secure": keep Home Assistant updated, use strong
credentials and MFA, and keep your host environment trusted.

## Known limitations

- Requires the hosted IdeonLab service; if the service or your uplink is
  down, remote access is unavailable. Local Home Assistant operation is
  unaffected. The first connection is free; additional connections require
  an active Plus plan.
- Linux `amd64`/`arm64` only; Home Assistant 2026.11.0+ only.
- Home Assistant must serve plain HTTP on IPv4 loopback; local-TLS setups are
  not supported by this version.
- One integration entry and one agent runtime per Home Assistant instance.
- `trusted_networks` auth provider is not supported.
- Subscriptions are purchased and renewed by email contact (see your account
  page); there is no automatic online payment or auto-renewal at this time.
- The tunnel status does not guarantee Home Assistant availability; see
  Troubleshooting.
- No automatic migration of the legacy add-on state.

## FAQ

**Do I need a public IP or router changes?**
No. The agent connects outbound; nothing is forwarded to your home network.

**Do I need a VPN on my phone?**
No. Visitors open your personal HTTPS address in a browser or the Companion
app; normal Home Assistant login applies.

**Does the service see my traffic?**
In the current mode the public HTTPS connection terminates at the IdeonLab
edge, so the service technically processes HTTP request content to route it;
no end-to-end encryption is claimed. Traffic between the edge and your agent
is protected by the mTLS tunnel. Account, subscription and connection
metadata are processed by the service; no active probes of your Home
Assistant are performed.

**What happens if my subscription expires?**
The free connection keeps working. Additional connections are suspended
until slots are restored; domains and settings are preserved. Renew by
contacting support from your account page; no integration reinstall is
needed.

**Can I move the integration to another Home Assistant?**
Enroll a new connection with a new one-time code. Revoke the old connection
in your account. Do not run two agents with the same identity.

**Where are the agent's files?**
In `.storage/ideonlab_connect/` inside your Home Assistant configuration
directory, not in `custom_components`. Removing the integration stops the
agent but deliberately keeps the identity for reinstallations; to fully
remove it, revoke the connection in your account first, then delete that
directory.

## Troubleshooting

- **"TLS tunnel ready" is on, but the site does not open.** The sensor only
  reflects transport + certificate. Check the local HTTP port, the agent
  state, and the Home Assistant log after your own request.
- **HTTP 400 from Home Assistant** usually means an untrusted proxy: verify
  `use_x_forwarded_for` and the exact `127.0.0.1/32` entry, then restart Home
  Assistant and confirm the configuration. The 400 code alone does not prove
  the cause.
- **HTTP 503** is not proof of a `trusted_proxies` problem; it can come from
  Home Assistant or another component on the path. Do not widen
  `trusted_proxies` to "fix" a 503.
- **HTTP 502** is returned by the agent when it cannot connect to the local
  Home Assistant upstream (wrong port, HA stopped, local TLS).
- **HTTP 401 from the API** means Home Assistant answered and wants a login;
  it is not an availability error.
- **Enrollment errors:** `invalid_code` (typo/format), `expired_code`
  (generate a new one), `used_code` (the code was already consumed).
- **Agent keeps restarting:** check the last-error sensor and the Home
  Assistant log; the integration retries with backoff.

### Debug logging for support requests

By default the integration logs at the standard production level. When
support asks for diagnostics, enable debug logging in Home Assistant
(`configuration.yaml`, then restart):

```yaml
logger:
  default: info
  logs:
    custom_components.ideonlab_connect: debug
```

The agent also maintains a local diagnostics snapshot
(`.storage/ideonlab_connect/status.json`). Request bodies, tokens and keys
are not logged. Attach the relevant log excerpts to your support request and
remove anything you consider private.

## Support

- Account, subscription and contact email: <https://ha.ideonlab.ru/>
- Bugs and feature requests:
  [GitHub Issues](https://github.com/ciutfs/ideonlab-ha-integration/issues)
- Vulnerabilities: follow [SECURITY.md](SECURITY.md) (do not open public
  issues for security problems).

## For developers

The repository contains the Python integration and a **client-only** Go
source snapshot (`go/`) used to build the bundled native agent. The snapshot
is generated from the canonical development workspace by
`scripts/sync_native_snapshot.py` strictly against the allowlist in
`scripts/native_source.py` (the `./agent` package closure and its
self-contained tests); server-side components are not published here.
Do not edit `go/` by hand.

```bash
python3.14 -m venv /tmp/ideonlab-unit-env
/tmp/ideonlab-unit-env/bin/python -m pip install -r tests/requirements.txt
make test PYTHON=/tmp/ideonlab-unit-env/bin/python      # Python + Go tests, vet
make package PYTHON=/tmp/ideonlab-unit-env/bin/python   # build agents + release ZIP + release gate
```

Requirements: Go 1.26.11+, Python 3.14 (Home Assistant 2026.11 requires
3.14.2+). `make check-native WORKSPACE_GO=<path>` verifies byte-for-byte
parity with a development workspace; standalone builds use the committed
snapshot.

The release ZIP (`dist/v<version>/ideonlab_connect.zip`) is assembled from an
explicit allowlist: integration files, translations, brand assets and the two
Linux agent binaries with pinned SHA-256 hashes (`bin/sha256.json`,
`bin/build.json`). `scripts/check_public_release.py` inspects the final ZIP
and the tracked repository tree (composition, secrets, internal documents,
version consistency, licenses, HACS compatibility) and blocks publication on
any violation; it runs as part of `make package` and in CI.

## License

No open-source license has been declared for this repository's own source
code yet; distribution terms are being finalized by IdeonLab. The integration
is distributed through HACS releases of this repository.

Third-party open-source components bundled in the native agent retain their
original licenses and authors — see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
and the [`licenses/`](licenses/) directory.