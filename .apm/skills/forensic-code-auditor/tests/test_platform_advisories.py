import http.server
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import platform_advisories as pa


class _MockHandler(http.server.BaseHTTPRequestHandler):
    routes = {}

    def log_message(self, format, *args):
        return

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        handler = self.routes.get(parsed.path)
        if callable(handler):
            status, body = handler(urllib.parse.parse_qs(parsed.query))
        elif handler is not None:
            status, body = handler
        else:
            status, body = (404, {"error": "not found"})
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class PlatformAdvisoriesTests(unittest.TestCase):
    def test_example_template_is_valid_json(self):
        tpl = json.loads((ROOT / "assets/templates/platform-advisories.example.json").read_text())
        self.assertEqual(tpl["schema_version"], 1)
        self.assertTrue(tpl["components"])
        self.assertTrue(tpl["advisories"])
        src_tpl = json.loads((ROOT / "assets/templates/advisory-sources.example.json").read_text())
        self.assertIn("Oracle Forms", src_tpl["platform_sources"])

    def test_platform_specific_and_custom_sources_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            platform_path = ws / "platform.json"
            inv_path = ws / "platform-advisories.json"
            sources_path = ws / "advisory-sources.json"
            platform_path.write_text(json.dumps({
                "components": [{"product": "Oracle Forms", "version": "14.1.2.0.0"}]
            }))
            sources_path.write_text(json.dumps({
                "schema_version": 1,
                "platform_sources": {
                    "Oracle Forms": [{
                        "source": "oracle_monthly_cpu_2026_09",
                        "kind": "web_advisory",
                        "url": "https://www.oracle.com/security-alerts/cspusep2026.html",
                        "query": "Oracle Forms cspusep2026",
                    }]
                },
            }))
            data = pa.init_from_platform(platform_path, inv_path, sources_config=sources_path)
            rec_names = [r["source"] for r in data["components"][0]["recommended_sources"]]
            self.assertIn("oracle_cpu_and_monthly_alerts", rec_names)
            self.assertIn("oracle_monthly_cpu_2026_09", rec_names)

    def test_add_preserves_adjudication_and_requires_source_complete(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            platform_path = ws / "platform.json"
            inv_path = ws / "platform-advisories.json"
            platform_path.write_text(json.dumps({
                "components": [{"product": "nginx", "version": "1.25.0"}]
            }))
            pa.main(["init", "--platform", str(platform_path), "--inventory", str(inv_path)])

            # Single-CVE add without --source-complete stays PARTIAL_MANUAL
            pa.main([
                "add", "--inventory", str(inv_path),
                "--advisory-id", "CVE-2026-10001",
                "--component", "nginx",
                "--component-version", "1.25.0",
                "--source", "nvd_api_v2",
                "--cvss-score", "7.5",
                "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                "--applicability", "CONFIRMED PRESENT",
            ])
            data = pa.load_inventory(inv_path)
            self.assertEqual(data["components"][0]["enumeration_status"], "ENUMERATION_INCOMPLETE")
            self.assertEqual(data["components"][0]["sources_queried"][0]["status"], "PARTIAL_MANUAL")

            # Subsequent enrichment without --applicability preserves CONFIRMED PRESENT and updates score+vector together
            pa.main([
                "add", "--inventory", str(inv_path),
                "--advisory-id", "CVE-2026-10001",
                "--component", "nginx",
                "--component-version", "1.25.0",
                "--source", "cisa_kev",
                "--cvss-score", "9.8",
                "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "--source-complete",
            ])
            adv = pa.load_inventory(inv_path)["advisories"][0]
            self.assertEqual(adv["applicability"], "CONFIRMED PRESENT")
            self.assertEqual(adv["cvss_score"], 9.8)
            self.assertEqual(adv["cvss_vector"], "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    def test_nvd_pagination_alias_matching_and_invalid_feed(self):
        def nvd_paged(qs):
            start = int(qs.get("startIndex", ["0"])[0])
            if start == 0:
                return 200, {
                    "totalResults": 2,
                    "vulnerabilities": [{
                        "cve": {
                            "id": "CVE-2026-00001",
                            "descriptions": [{"lang": "en", "value": "Page 1"}],
                            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "vectorString": "V1"}}]},
                        }
                    }],
                }
            return 200, {
                "totalResults": 2,
                "vulnerabilities": [{
                    "cve": {
                        "id": "CVE-2026-83108",
                        "descriptions": [{"lang": "en", "value": "Page 2"}],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "vectorString": "V2"}}]},
                    }
                }],
            }

        _MockHandler.routes = {
            "/nvd": nvd_paged,
            "/kev": (200, {
                "vulnerabilities": [{
                    "cveID": "CVE-2026-99999",
                    "vendorProject": "Oracle",
                    "product": "MySQL Server",
                    "shortDescription": "MySQL auth issue",
                    "dueDate": "2026-12-31",
                }]
            }),
            "/bad": (200, {}),
        }
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws = Path(tmp)
                platform_path = ws / "platform.json"
                inv_path = ws / "platform-advisories.json"
                platform_path.write_text(json.dumps({
                    "components": [{"product": "MariaDB / MySQL", "version": "8.0.0"}]
                }))

                data = pa.enumerate_inventory(
                    inv_path,
                    platform_path=platform_path,
                    nvd_url=f"http://127.0.0.1:{port}/nvd",
                    kev_url=f"http://127.0.0.1:{port}/kev",
                )
                self.assertEqual(data["components"][0]["enumeration_status"], "ENUMERATION_COMPLETE")
                ids = {a["advisory_id"] for a in data["advisories"]}
                self.assertEqual(ids, {"CVE-2026-00001", "CVE-2026-83108", "CVE-2026-99999"})
                # Queried version is NOT fabricated as source-established affected_versions
                self.assertEqual(data["advisories"][0]["affected_versions"], [])

                inv_bad = ws / "bad.json"
                data_bad = pa.enumerate_inventory(
                    inv_bad,
                    platform_path=platform_path,
                    nvd_url=f"http://127.0.0.1:{port}/bad",
                    kev_url=f"http://127.0.0.1:{port}/bad",
                )
                self.assertEqual(data_bad["components"][0]["enumeration_status"], "ENUMERATION_INCOMPLETE")
                statuses = {s["status"] for s in data_bad["components"][0]["sources_queried"]}
                self.assertEqual(statuses, {"INVALID_RESPONSE"})

                # Prematurely empty page (totalResults=10, vulnerabilities=[]) -> PARTIAL
                _MockHandler.routes["/nvd-empty"] = (200, {"totalResults": 10, "vulnerabilities": []})
                st_empty, _ = pa.query_nvd("Oracle Forms", "14.1.2.0.0", nvd_url=f"http://127.0.0.1:{port}/nvd-empty")
                self.assertEqual(st_empty, "PARTIAL")

                # Nested null item -> INVALID_RESPONSE without crashing
                _MockHandler.routes["/nvd-null"] = (200, {"totalResults": 1, "vulnerabilities": [None]})
                st_null, _ = pa.query_nvd("Oracle Forms", "14.1.2.0.0", nvd_url=f"http://127.0.0.1:{port}/nvd-null")
                self.assertEqual(st_null, "INVALID_RESPONSE")
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
