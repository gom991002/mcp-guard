"""Stage 1 Registry identity of remote-only servers (optional per server)."""

import copy
import dataclasses
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mvp" / "01-policy-engine-cleanup"))
sys.path.insert(0, str(ROOT / "mvp" / "02-remote-gateway-mcp"))
sys.path.insert(0, str(ROOT / "mvp" / "03-server-registration-config"))
sys.path.insert(0, str(ROOT / "mvp" / "05-indirect-injection-throttle"))
sys.path.insert(0, str(ROOT / "mvp" / "06-http-gateway-server"))

from http_gateway.server import registry_checked  # noqa: E402
from mcp_guard.registry import GuardRegistry  # noqa: E402
from mcp_guard.stage1 import REGISTRY, Stage1Error, verify_remote_registry  # noqa: E402
from server_registry.loader import load_gateway_config, server_registry_from_dict  # noqa: E402

NAME, VERSION, URL = "com.example/tools", "1.2.0", "https://mcp.example.com/mcp"
RECORD = {
    "server": {"name": NAME, "version": VERSION, "remotes": [
        {"type": "sse", "url": "https://mcp.example.com/sse"},
        {"type": "streamable-http", "url": URL}]},
    "_meta": {"io.modelcontextprotocol.registry/official": {"status": "active"}},
}


class FakeRegistry:
    def __init__(self) -> None:
        self.record = copy.deepcopy(RECORD)
        self.urls: list[str] = []
        self.down = False

    def __call__(self, url: str) -> dict:
        self.urls.append(url)
        if self.down:
            raise Stage1Error("S1_METADATA_UNAVAILABLE", "Could not retrieve stage 1 metadata")
        return copy.deepcopy(self.record)


class VerifyRemoteRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fetch = FakeRegistry()

    def _code(self, name=NAME, version=VERSION, url=URL, **kwargs) -> str:
        with self.assertRaises(Stage1Error) as error:
            verify_remote_registry(name, version, url, fetch=self.fetch, **kwargs)
        return error.exception.code

    def test_listed_streamable_http_url_passes(self) -> None:
        evidence = verify_remote_registry(NAME, VERSION, URL, fetch=self.fetch)
        self.assertEqual(evidence, {"provider": "remote", "registry_name": NAME,
                                    "registry_version": VERSION, "url": URL})
        self.assertEqual(self.fetch.urls, [f"{REGISTRY}/v0.1/servers/com.example%2Ftools/versions/1.2.0"])

    def test_url_must_be_a_listed_streamable_http_remote_exactly(self) -> None:
        for url in ("https://evil.example/mcp", "https://mcp.example.com/sse",  # listed only as SSE
                    URL + "/", URL.upper(), "https://mcp.example.com/mcp?x=1"):
            with self.subTest(url=url):
                self.assertEqual(self._code(url=url), "S1_REMOTE_NOT_LISTED")
        self.fetch.record["server"]["remotes"] = [{"type": "streamable-http", "url": "https://{tenant}.example.com/mcp"}]
        self.assertEqual(self._code(url="https://acme.example.com/mcp"), "S1_REMOTE_NOT_LISTED")
        del self.fetch.record["server"]["remotes"]  # a package-only server
        self.assertEqual(self._code(), "S1_REMOTE_NOT_LISTED")

    def test_record_must_be_the_pinned_active_version(self) -> None:
        for change in ({"status": "deprecated"}, {"status": "deleted"}):
            self.fetch.record["_meta"]["io.modelcontextprotocol.registry/official"].update(change)
            self.assertEqual(self._code(), "S1_REGISTRY_ID_MISMATCH", change)
        self.fetch.record = copy.deepcopy(RECORD)
        self.fetch.record["server"]["name"] = "com.example/other"
        self.assertEqual(self._code(), "S1_REGISTRY_ID_MISMATCH")
        self.fetch.record = copy.deepcopy(RECORD)
        self.fetch.record["server"]["version"] = "1.3.0"
        self.assertEqual(self._code(), "S1_REGISTRY_ID_MISMATCH")

    def test_name_version_and_publisher_rules(self) -> None:
        self.assertEqual(self._code(name="tools"), "S1_REGISTRY_ID_INVALID")
        self.assertEqual(self._code(version="latest"), "2-A5_VERSION_NOT_PINNED")
        self.assertEqual(self._code(trusted_publishers=frozenset({"io.github.company"})),
                         "S1_REGISTRY_PUBLISHER_NOT_ALLOWED")
        verify_remote_registry(NAME, VERSION, URL, fetch=self.fetch,
                               trusted_publishers=frozenset({"com.example"}))
        self.assertEqual(len(self.fetch.urls), 1)  # refused names are not looked up

    def test_registry_outage_fails_closed(self) -> None:
        self.fetch.down = True
        self.assertEqual(self._code(), "S1_METADATA_UNAVAILABLE")


class Recorder:
    def __init__(self) -> None:
        self.events = []

    def record(self, event) -> None:
        self.events.append(event)


class GatewayStartTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = GuardRegistry.from_path(ROOT / "configs" / "example-policy.json")
        config = load_gateway_config(
            ROOT / "mvp" / "03-server-registration-config" / "configs" / "servers.json", self.policy)
        first, *rest = config.upstreams
        self.named = dataclasses.replace(first, url=URL, registry_name=NAME, registry_version=VERSION)
        self.config = dataclasses.replace(config, upstreams=(self.named, *rest))
        self.fetch = FakeRegistry()
        self.audit = Recorder()

    def test_only_servers_naming_a_registry_entry_are_checked(self) -> None:
        checked = registry_checked(self.config, self.policy, self.audit, fetch=self.fetch)
        self.assertEqual(checked.upstreams, self.config.upstreams)
        self.assertEqual(len(self.fetch.urls), 1)
        self.assertEqual([(e.event_type, e.verdict, e.server_name) for e in self.audit.events],
                         [("integration_checked", "allow", self.named.name)])

    def test_a_failing_server_is_left_out_and_audited(self) -> None:
        self.fetch.down = True
        checked = registry_checked(self.config, self.policy, self.audit, fetch=self.fetch)
        self.assertNotIn(self.named.name, [u.name for u in checked.upstreams])
        self.assertEqual(len(checked.upstreams), len(self.config.upstreams) - 1)
        event = self.audit.events[0]
        self.assertEqual((event.verdict, event.finding_codes), ("block", ("S1_METADATA_UNAVAILABLE",)))
        self.assertEqual([(f.marker, f.stage) for f in event.findings], [("A", "1-integration")])


class ServerConfigTests(unittest.TestCase):
    BASE = {"name": "tools", "namespace": "company", "transport": "streamable_http", "url": URL}

    def test_registry_is_optional_and_needs_name_and_version(self) -> None:
        plain = server_registry_from_dict({"servers": [self.BASE]}).servers[0]
        self.assertEqual((plain.registry_name, plain.registry_version), ("", ""))
        named = server_registry_from_dict({"servers": [
            {**self.BASE, "registry": {"name": NAME, "version": VERSION}}]}).servers[0]
        self.assertEqual((named.registry_name, named.registry_version), (NAME, VERSION))
        for registry in ({"name": NAME}, {"name": NAME, "version": VERSION, "url": URL},
                         {"name": "", "version": VERSION}, "com.example/tools", []):
            with self.subTest(registry=json.dumps(registry)), self.assertRaises(ValueError):
                server_registry_from_dict({"servers": [{**self.BASE, "registry": registry}]})


if __name__ == "__main__":
    unittest.main()
