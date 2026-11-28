.DEFAULT_GOAL := check
PYTHON ?= python3
.PHONY: check test native package sync-native check-native check-release

check: test

test:
	PYTHONDONTWRITEBYTECODE=1 $(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v
	go -C go test -race ./agent/... ./shared/...
	go -C go vet ./agent/... ./shared/...

sync-native:
	$(PYTHON) scripts/sync_native_snapshot.py $(if $(WORKSPACE_GO),--workspace-go "$(WORKSPACE_GO)")

check-native:
	$(PYTHON) scripts/sync_native_snapshot.py --check $(if $(WORKSPACE_GO),--workspace-go "$(WORKSPACE_GO)")

native:
	$(if $(WORKSPACE_GO),$(PYTHON) scripts/sync_native_snapshot.py --workspace-go "$(WORKSPACE_GO)")
	$(PYTHON) scripts/build_agents.py $(if $(WORKSPACE_GO),--workspace-go "$(WORKSPACE_GO)")

package: native
	$(PYTHON) scripts/package_release.py
	$(PYTHON) scripts/check_public_release.py

check-release:
	$(PYTHON) scripts/check_public_release.py $(if $(WORKSPACE_GO),--workspace-go "$(WORKSPACE_GO)")
