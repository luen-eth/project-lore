"""Check the real Compose credential and network boundaries without containers.

Run with Python and PyYAML: python tests/compose-autoconfig.test.py
"""

from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
BASE = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
STACK = yaml.safe_load((ROOT / "docker-compose.agents.yml").read_text())
SERVICES = STACK["services"]
AGENTS = ("claude", "codex", "deepseek", "opencode", "gemini")


def mounts(service):
    result = {}
    for value in service.get("volumes", []):
        source, target, *options = value.split(":")
        result[target] = (source, options)
    return result


def networks(service):
    value = service.get("networks", {})
    return dict.fromkeys(value) if isinstance(value, list) else value


def dependencies(service):
    return set(service.get("depends_on", {}))


class ManagedConfiguration(unittest.TestCase):
    def test_credential_writer_has_no_network_or_application_data(self):
        init = SERVICES["secrets-init"]
        self.assertEqual(init["network_mode"], "none")
        self.assertTrue(init["read_only"])
        self.assertEqual(init["user"], "0:0")
        self.assertNotIn("networks", init)
        self.assertNotIn("ports", init)
        self.assertNotIn("env_file", init)
        self.assertNotIn("LORE_VAULT_KEY", init["environment"])
        self.assertEqual(set(init["cap_add"]), {"CHOWN", "DAC_OVERRIDE", "FOWNER"})
        for source, options in mounts(init).values():
            self.assertIn(source, STACK["volumes"])
            self.assertIn("secrets", source)
            self.assertFalse(options)
        self.assertEqual(len(mounts(init)), 7)

    def test_consumers_mount_only_their_own_read_only_credentials(self):
        seen = set()
        for name in AGENTS:
            service = SERVICES[f"agent-{name}"]
            file = service["environment"]["LORE_RUNNER_TOKEN_FILE"]
            volume, options = mounts(service)[str(Path(file).parent)]
            self.assertEqual(volume, f"agent-{name}-secrets")
            self.assertEqual(options, ["ro"])
            self.assertNotIn(volume, seen)
            seen.add(volume)
            self.assertNotIn("LORE_RUNNER_TOKEN", service["environment"])
            self.assertNotIn("env_file", service)
            self.assertEqual(
                {source for source, _ in mounts(service).values()},
                {volume, f"agent-{name}-state"},
            )
        for name, volume in [("lore", "lore-service-secrets"), ("browser", "browser-service-secrets")]:
            service = SERVICES[name]
            file = service["environment"]["LORE_BROWSER_TOKEN_FILE"]
            self.assertEqual(mounts(service)[str(Path(file).parent)], (volume, ["ro"]))
            self.assertEqual(service["environment"].get("LORE_BROWSER_TOKEN", ""), "")
        for name, service in SERVICES.items():
            if name == "secrets-init":
                continue
            for source, options in mounts(service).values():
                if "secrets" in source:
                    self.assertEqual(options, ["ro"], name)

    def test_initialization_is_a_required_acyclic_dependency(self):
        self.assertEqual(
            SERVICES["lore"]["depends_on"]["secrets-init"]["condition"],
            "service_completed_successfully",
        )

        def visit(name, ancestors=()):
            self.assertNotIn(name, ancestors)
            reached = {name}
            for dependency in dependencies(SERVICES[name]):
                self.assertIn(dependency, SERVICES)
                reached.update(visit(dependency, (*ancestors, name)))
            return reached

        for name in ["lore", "browser", *(f"agent-{agent}" for agent in AGENTS)]:
            self.assertIn("secrets-init", visit(name))

    def test_docker_allocates_addresses_without_joining_agent_networks(self):
        for name in [*(f"agent-{agent}" for agent in AGENTS), "browser"]:
            self.assertTrue(STACK["networks"][name]["internal"])
            self.assertNotIn("ipam", STACK["networks"][name])
        for name in AGENTS:
            self.assertEqual(set(networks(SERVICES[f"agent-{name}"])), {f"agent-{name}"})
        self.assertEqual(set(networks(SERVICES["browser"])), {"browser"})
        for service in SERVICES.values():
            self.assertNotIn("ports", service)
            for attachment in networks(service).values():
                self.assertNotIn("ipv4_address", attachment or {})

    def test_listener_and_proxy_aliases_match_their_own_network(self):
        lore = SERVICES["lore"]
        egress = SERVICES["egress"]
        binds = set(lore["environment"]["LORE_RUNNER_BIND"].split(","))
        self.assertEqual(len(binds), len(AGENTS))
        for name in AGENTS:
            network = f"agent-{name}"
            lore_aliases = networks(lore)[network]["aliases"]
            egress_aliases = networks(egress)[network]["aliases"]
            self.assertEqual(len(lore_aliases), 1)
            self.assertEqual(len(egress_aliases), 1)
            self.assertIn(f"{lore_aliases[0]}:8081", binds)
            policy = egress["environment"][f"LORE_PROXY_ALLOW_{name.upper()}"]
            self.assertEqual(policy.split(" ", 1)[0], f"@{egress_aliases[0]}")
        browser_aliases = networks(lore)["browser"]["aliases"]
        self.assertEqual(browser_aliases, [SERVICES["browser"]["environment"]["LORE_BROWSER_LORE_HOST"]])
        self.assertEqual(lore["environment"]["LORE_BROWSER_PROXY_BIND"], f"{browser_aliases[0]}:3128")
        self.assertEqual(lore["environment"]["LORE_BROWSER_SUBNET"], "")

    def test_standalone_lore_does_not_inherit_runner_credentials(self):
        env = BASE["services"]["lore"]["environment"]
        self.assertEqual(env["LORE_RUNNER_TOKENS"], "")
        self.assertEqual(env["LORE_RUNNER_TOKENS_FILE"], "")
        self.assertEqual(BASE["volumes"]["lore-data"]["external"], True)
        self.assertEqual(STACK["volumes"]["lore-data"], BASE["volumes"]["lore-data"])


if __name__ == "__main__":
    unittest.main()
