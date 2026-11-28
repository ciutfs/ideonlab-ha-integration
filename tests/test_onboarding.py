"""Verify user-facing proxy instructions against the native agent contract."""
import importlib
import ipaddress
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest

SOURCE = Path(__file__).resolve().parents[1] / "custom_components/ideonlab_connect"
name = "_onboarding_connect"
package = types.ModuleType(name)
package.__path__ = [str(SOURCE)]
sys.modules[name] = package
agent = importlib.import_module(name + ".agent")
YAML = "http:\n  use_x_forwarded_for: true\n  trusted_proxies:\n    - 127.0.0.1/32\n"


class OnboardingTests(unittest.TestCase):
    def test_translations_show_exact_single_host_config_in_both_flows(self):
        english = json.loads((SOURCE / "strings.json").read_text())
        self.assertEqual(english, json.loads((SOURCE / "translations/en.json").read_text()))
        for path in (SOURCE / "strings.json", SOURCE / "translations/en.json", SOURCE / "translations/ru.json"):
            texts = json.loads(path.read_text())
            for description in (
                texts["config"]["step"]["user"]["description"],
                texts["options"]["step"]["init"]["description"],
            ):
                with self.subTest(path=path.name, description=description[:40]):
                    snippet = description.split("```yaml\n")[1].split("```")[0]
                    self.assertEqual(snippet, YAML)
                    self.assertEqual(ipaddress.ip_network(snippet.split("- ")[1].strip()).num_addresses, 1)
                    for required in ("configuration.yaml", "!include", "trusted_networks", "503", "2026.11", "HTTP server", ".storage/http"):
                        self.assertIn(required, description)
            for field_help in (
                texts["config"]["step"]["user"]["data_description"]["port"],
                texts["options"]["step"]["init"]["data_description"]["port"],
            ):
                for required in ("(/config/network)", "127.0.0.1/32", "use_x_forwarded_for", "trusted_proxies", "Home Assistant", "Reverse proxy"):
                    self.assertIn(required, field_help)

    def test_upstream_is_ipv4_loopback_for_each_supported_port_without_file_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / "configuration.yaml"
            original = "http:\n  server_port: 8123\n"
            config.write_text(original)
            for port in (80, 8123, 8124):
                env = agent.make_env(root, "user@example.com", port)
                self.assertEqual(env["IDEONLAB_UPSTREAM"], f"http://127.0.0.1:{port}")
            self.assertEqual(config.read_text(), original)
            self.assertEqual(list(root.iterdir()), [config])
