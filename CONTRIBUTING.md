# Contributing

Bug reports and feature requests are welcome through
[GitHub Issues](https://github.com/ciutfs/ideonlab-ha-integration/issues)
(use the templates). Security issues must follow [SECURITY.md](SECURITY.md).

Code contributions are coordinated with the maintainers first: open an issue
describing the change before starting work. The product is commercially
maintained, and larger changes may need to land in the internal development
workspace instead of this repository.

## Repository layout

- `custom_components/ideonlab_connect/` — the Python integration.
- `go/` — a **generated, client-only snapshot** of the native agent sources.
  Never edit it by hand and do not open pull requests against it; it is
  synchronized from the canonical development workspace and verified
  byte-for-byte by CI.
- `scripts/`, `tests/` — release tooling and its tests.
- `dist/` — local build output (git-ignored).

## Running the checks

```bash
python3.14 -m venv /tmp/ideonlab-unit-env
/tmp/ideonlab-unit-env/bin/python -m pip install -r tests/requirements.txt
make test PYTHON=/tmp/ideonlab-unit-env/bin/python
make package PYTHON=/tmp/ideonlab-unit-env/bin/python
```

Requires Go 1.26.11+ and Python 3.14. `make package` builds the Linux agents,
assembles the release ZIP and runs the public-release gate
(`scripts/check_public_release.py`); all checks must pass.

## Conventions

- Keep comments and documentation professional; English is the primary
  language, Russian user documentation lives in `README.ru.md` and the
  integration translations.
- Do not commit secrets, runtime state, logs, certificates or local
  development notes; `.gitignore` and the release gate enforce this.
- User-visible changes need a `CHANGELOG.md` entry in the `[Unreleased]`
  section.