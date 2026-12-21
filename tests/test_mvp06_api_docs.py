import contextlib
import io
import json
import re
import sys
import unittest
from pathlib import Path
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "mvp" / "01-policy-engine-cleanup"))
sys.path.insert(0, str(ROOT / "mvp" / "02-remote-gateway-mcp"))
sys.path.insert(0, str(ROOT / "mvp" / "03-server-registration-config"))
sys.path.insert(0, str(ROOT / "mvp" / "05-indirect-injection-throttle"))
sys.path.insert(0, str(ROOT / "mvp" / "06-http-gateway-server"))

from http_gateway import HttpGatewayAdapter, HttpRequest  # noqa: E402
from http_gateway.api_docs import ApiDocs  # noqa: E402
from http_gateway.server import main  # noqa: E402
from mcp_guard.registry import GuardRegistry  # noqa: E402
from rule_sets.waf_gateway_rules import PROTOCOL_VERSION  # noqa: E402
from server_registry.loader import load_gateway_config  # noqa: E402


class ApiDocsTests(unittest.TestCase):
    def _adapter(self, **kwargs):
        policy = GuardRegistry.from_path(ROOT / "configs" / "example-policy.json")
        config = load_gateway_config(
            ROOT / "mvp" / "03-server-registration-config" / "configs" / "servers.json", policy)
        return HttpGatewayAdapter(config, **kwargs)

    def _get(self, adapter, path: str, method: str = "GET"):
        return adapter.handle(HttpRequest(method=method, path=path, headers={}, body=b"",
                                          client_ip="127.0.0.1"))

    def test_docs_are_not_served_by_default(self) -> None:
        adapter = self._adapter()
        for path in ("/docs", "/openapi.json", "/docs/init.js", "/docs/guide.css",
                     "/docs/flow.svg", "/docs/flow-mobile.svg"):
            response = self._get(adapter, path)
            self.assertEqual(response.status_code, 404, path)
            self.assertIn("S0_GATEWAY_PATH_NOT_ALLOWED", response.headers["mcp-guard-edge-findings"])

    def test_swagger_page_loads_pinned_files_with_integrity_and_no_inline_script(self) -> None:
        response = self._get(self._adapter(api_docs=ApiDocs()), "/docs")
        self.assertEqual(response.status_code, 200)
        page = response.body.decode("utf-8")
        self.assertIn("swagger-ui-dist@5.34.1/swagger-ui-bundle.js", page)
        self.assertEqual(page.count('integrity="sha384-'), 2)
        self.assertEqual(re.findall(r"<script>", page), [])  # every script has a src
        csp = response.headers["content-security-policy"]
        self.assertIn("script-src 'self' https://cdn.jsdelivr.net;", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertEqual(response.headers["content-length"], str(len(response.body)))

    def test_openapi_describes_mcp_endpoint(self) -> None:
        adapter = self._adapter(api_docs=ApiDocs())
        response = self._get(adapter, "/openapi.json")
        self.assertEqual(response.status_code, 200)
        spec = json.loads(response.body)
        self.assertEqual(spec["openapi"], "3.1.0")
        post = spec["paths"]["/mcp"]["post"]
        self.assertEqual({"200", "400", "403", "413", "415", "429"}, set(post["responses"]))
        example = post["requestBody"]["content"]["application/json"]["examples"]["tools/list"]["value"]
        self.assertEqual(example["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"],
                         PROTOCOL_VERSION)
        self.assertNotIn("security", post)
        self.assertEqual(self._get(adapter, "/docs/init.js").status_code, 200)

    def test_openapi_with_oauth_requires_bearer(self) -> None:
        spec = json.loads(self._get(self._adapter(api_docs=ApiDocs(auth=True)), "/openapi.json").body)
        post = spec["paths"]["/mcp"]["post"]
        self.assertEqual(post["security"], [{"bearer": []}])
        self.assertIn("401", post["responses"])
        names = [p["$ref"] for p in post["parameters"]]
        self.assertNotIn("#/components/parameters/SessionId", names)

    def test_edge_examples_match_what_the_gateway_answers(self) -> None:
        spec = json.loads(self._get(self._adapter(api_docs=ApiDocs()), "/openapi.json").body)
        responses = spec["paths"]["/mcp"]["post"]["responses"]
        body = json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
            "name": "company.search", "arguments": {},
            "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION}}}).encode()
        headers = {"content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
                   "mcp-method": "tools/call", "mcp-name": "helper.summarize"}
        adapter = self._adapter()
        for code, extra in (("400", {}),  # the name header says another tool than the body
                            ("403", {"origin": "https://evil.example", "mcp-name": "company.search"})):
            actual = adapter.handle(HttpRequest("POST", "/mcp", {**headers, **extra}, body, "127.0.0.1"))
            self.assertEqual(str(actual.status_code), code)
            example = next(iter(responses[code]["content"]["application/json"]["examples"].values()))
            self.assertEqual(example["value"], json.loads(actual.body), code)

    def test_b_example_only_signals(self) -> None:
        spec = json.loads(self._get(self._adapter(api_docs=ApiDocs()), "/openapi.json").body)
        held = spec["paths"]["/mcp"]["post"]["responses"]["200"]["content"]["application/json"][
            "examples"]["held_by_b"]["value"]
        decision = held["error"]["data"]["decision"]
        self.assertEqual(decision["verdict"], "review")
        self.assertTrue(all(f["marker"] == "B" and f["action"] == "signal" for f in decision["findings"]))

    def test_service_guide_leads_and_keeps_the_api_reference(self) -> None:
        adapter = self._adapter(api_docs=ApiDocs())
        page = self._get(adapter, "/docs").body.decode("utf-8")
        spec = json.loads(self._get(adapter, "/openapi.json").body)
        css = self._get(adapter, "/docs/guide.css")
        self.assertEqual(css.status_code, 200)
        self.assertIn("text/css", css.headers["content-type"])
        self.assertLess(page.index('id="paths"'), page.index('id="threats"'))
        self.assertLess(page.index('id="threats"'), page.index('id="swagger-ui"'))
        self.assertLess(page.index("swagger-ui.css"), page.index("/docs/guide.css"))
        for heading in ("진입 경로", "공격 유형별 검사·판정",
                        "HTTP 계약", "적용 범위·한계", "API 명세"):
            self.assertIn(heading, page)
        self.assertIn(PROTOCOL_VERSION, page)
        self.assertNotIn("{{PROTOCOL_VERSION}}", page)
        self.assertIn("error.data.decision.verdict", page)
        self.assertIn("원 서버 URL·로컬 서버 직접 사용 시 검사 우회", page)
        self.assertIn('srcset="/docs/flow-mobile.svg"', page)
        self.assertIn('src="/docs/flow.svg"', page)
        for path in ("/docs/flow.svg", "/docs/flow-mobile.svg"):
            graphic = self._get(adapter, path)
            self.assertEqual(graphic.status_code, 200)
            self.assertIn("image/svg+xml", graphic.headers["content-type"])
            self.assertEqual(ElementTree.fromstring(graphic.body).tag,
                             "{http://www.w3.org/2000/svg}svg")
        self.assertNotIn("검증 기록", page)
        description = spec["info"]["description"]
        self.assertIn("`POST /mcp`", description)
        self.assertIn("HTTP 200에도 JSON-RPC `error` 가능", description)
        self.assertNotIn("검증 기록", description)

    def test_docs_answer_get_only(self) -> None:
        response = self._get(self._adapter(api_docs=ApiDocs()), "/docs", method="POST")
        self.assertEqual(response.status_code, 405)

    def test_mcp_is_still_inspected_with_docs_on(self) -> None:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {
            "_meta": {"io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION}}}).encode()
        adapter = self._adapter(api_docs=ApiDocs())
        ok = adapter.handle(HttpRequest("POST", "/mcp", {
            "content-type": "application/json", "mcp-protocol-version": PROTOCOL_VERSION,
            "mcp-method": "tools/list"}, body, "127.0.0.1"))
        self.assertEqual(ok.status_code, 200)
        unknown_origin = adapter.handle(HttpRequest("POST", "/mcp", {
            "content-type": "application/json", "origin": "http://127.0.0.1:8765",
            "mcp-protocol-version": PROTOCOL_VERSION, "mcp-method": "tools/list"}, body, "127.0.0.1"))
        self.assertEqual(unknown_origin.status_code, 403)

    def test_server_refuses_api_docs_outside_local_development(self) -> None:
        for argv in (["--api-docs", "--host", "0.0.0.0", "--allow-unauthenticated"],
                     ["--api-docs", "--trusted-proxy", "10.0.0.0/8"],
                     ["--api-docs", "--public-url", "https://mcp.example.com"]):
            stderr = io.StringIO()
            with self.assertRaises(SystemExit) as raised, contextlib.redirect_stderr(stderr):
                main(argv)
            self.assertEqual(raised.exception.code, 2, argv)
            self.assertIn("--api-docs is for local development", stderr.getvalue(), argv)


if __name__ == "__main__":
    unittest.main()
