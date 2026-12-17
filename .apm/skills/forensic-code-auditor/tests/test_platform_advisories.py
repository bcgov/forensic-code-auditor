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


FORMS_CVES = {
    "CVE-2026-83099": 10.0,
    "CVE-2026-83098": 9.8,
    "CVE-2026-83094": 9.8,
    "CVE-2026-83095": 9.8,
    "CVE-2026-83100": 9.8,
}


def _forms_nvd(qs):
    """Mimic NVD: each Forms CVE lists only the evaluated versions as exact CPEs, no ranges."""
    vulns = []
    for cve_id, score in FORMS_CVES.items():
        vulns.append({"cve": {
            "id": cve_id,
            "descriptions": [{"lang": "en", "value": "Vulnerability in the Oracle Forms product of Oracle Fusion Middleware."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score, "vectorString": "CVSS:3.1/AV:N"}}]},
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:forms:12.2.1.19.0:*:*:*:*:*:*:*"},
                {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:forms:14.1.2.0.0:*:*:*:*:*:*:*"},
                {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:weblogic_server:12.2.1.4.0:*:*:*:*:*:*:*"},
            ]}]}],
        }})
    return 200, {"totalResults": len(vulns), "vulnerabilities": vulns}


class VersionAssessmentTests(unittest.TestCase):
    def test_older_release_in_same_line_is_presumed_affected(self):
        verdict, _ = pa.assess_version("12.2.1.3.0", ["12.2.1.19.0", "14.1.2.0.0"])
        self.assertEqual(verdict, "PRESUMED_AFFECTED_EARLIER_THAN_LISTED")

    def test_trailing_zero_equivalence_and_listed_match(self):
        self.assertEqual(pa.assess_version("14.1.2.0", ["14.1.2.0.0"])[0], "LISTED_AFFECTED")
        self.assertEqual(pa.assess_version("12.2.1.19.0", ["12.2.1.19.0"])[0], "LISTED_AFFECTED")

    def test_between_and_newer_and_other_lines_never_become_not_applicable(self):
        self.assertEqual(pa.assess_version("12.2.1.4.0", ["12.2.1.3.0", "12.2.1.19.0"])[0], "PRESUMED_AFFECTED_WITHIN_LISTED_SPAN")
        self.assertEqual(pa.assess_version("14.1.2.1.0", ["14.1.2.0.0"])[0], "UNKNOWN_NEWER_THAN_LISTED")
        self.assertEqual(pa.assess_version("11.1.2.4.0", ["12.2.1.19.0"])[0], "UNKNOWN_OLDER_PRODUCT_LINE")
        self.assertEqual(pa.assess_version("14.1.2.0.0", ["12.2.1.19.0"])[0], "UNKNOWN_DIFFERENT_PRODUCT_LINE")
        self.assertEqual(pa.assess_version("unknown", ["12.2.1.19.0"])[0], "UNKNOWN_DEPLOYED_VERSION")
        self.assertEqual(pa.assess_version("12.2.1.3.0", [])[0], "UNKNOWN_NO_AFFECTED_VERSIONS_PARSED")

    def test_ranges_and_non_oracle_semver_products(self):
        rng = [{"start": "1.25.0", "start_inclusive": True, "end": "1.25.5", "end_inclusive": False}]
        self.assertEqual(pa.assess_version("1.25.3", [], rng)[0], "LISTED_AFFECTED_RANGE")
        self.assertEqual(pa.assess_version("1.24.9", [], rng)[0], "UNKNOWN_OLDER_PRODUCT_LINE")
        self.assertTrue(pa.assess_version("1.24.9", ["1.24.12"], [])[0].startswith("PRESUMED_AFFECTED"))
        self.assertEqual(pa.assess_version("1.26.1", ["1.24.12"], [])[0], "UNKNOWN_DIFFERENT_PRODUCT_LINE")


class OracleForms12213RegressionTests(unittest.TestCase):
    def setUp(self):
        _MockHandler.routes = {"/nvd": _forms_nvd, "/kev": (200, {"vulnerabilities": []})}
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _enumerate(self, inv_path, **kw):
        return pa.enumerate_inventory(
            inv_path,
            nvd_url=f"http://127.0.0.1:{self.port}/nvd",
            kev_url=f"http://127.0.0.1:{self.port}/kev",
            **kw,
        )

    def test_all_five_critical_cves_flagged_for_12_2_1_3_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            pa.declare_component(
                inv, "Oracle Forms", "12.2.1.3.0", role="deployed", source_copy="OWNER STATEMENT",
                stack_versions={"Oracle WebLogic Server": "12.2.1.3.0"},
            )
            data = self._enumerate(inv, only="Oracle Forms")
            forms = [a for a in data["advisories"] if a["component"] == "Oracle Forms"]
            self.assertEqual({a["advisory_id"] for a in forms}, set(FORMS_CVES))
            for adv in forms:
                self.assertEqual(adv["queried_version"], "12.2.1.3.0")
                self.assertEqual(adv["version_assessment"]["verdict"], "PRESUMED_AFFECTED_EARLIER_THAN_LISTED")
                self.assertEqual(adv["applicability"], "POTENTIAL - VERSION UNVERIFIED")
                # WebLogic CPE on the same CVE must not pollute the Forms version list
                self.assertEqual(sorted(adv["affected_versions"]), ["12.2.1.19.0", "14.1.2.0.0"])
            result = pa.query_local_inventory(inv, severities=["CRITICAL"], version="12.2.1.3.0", verdict_prefix="PRESUMED")
            self.assertEqual({a["advisory_id"] for a in result["advisories"]}, set(FORMS_CVES))
            rows = pa.summarize_inventory(data, only="Oracle Forms")
            self.assertEqual(rows[0]["critical"], 5)
            self.assertEqual(rows[0]["critical_high_presumed_or_listed"], 5)

    def test_workbench_and_deployed_are_separate_and_verify_requires_deployed(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            pa.declare_component(inv, "Oracle Forms", "14.1.2.0.0", role="workbench", source_copy="LAB IMAGE", include_stack=False)
            errors = pa.verify_inventory(pa.load_inventory(inv))
            self.assertTrue(any("no deployed" in e for e in errors))
            pa.declare_component(inv, "Oracle Forms", "12.2.1.3.0", role="deployed", source_copy="OWNER STATEMENT", include_stack=False)
            data = pa.load_inventory(inv)
            versions = {(c["product"], c["version"], c["role"]) for c in data["components"]}
            self.assertEqual(versions, {("Oracle Forms", "14.1.2.0.0", "workbench"), ("Oracle Forms", "12.2.1.3.0", "deployed")})

    def test_unknown_stack_versions_and_zero_hits_keep_enumeration_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            pa.declare_component(inv, "Oracle Forms", "12.2.1.3.0", role="deployed", source_copy="OWNER STATEMENT")
            data = pa.load_inventory(inv)
            weblogic = next(c for c in data["components"] if c["product"] == "Oracle WebLogic Server")
            self.assertEqual(weblogic["version"], "unknown")
            errors = pa.verify_inventory(data)
            self.assertTrue(any("Oracle WebLogic Server" in e and "incomplete" in e for e in errors))
            _MockHandler.routes["/nvd"] = (200, {"totalResults": 0, "vulnerabilities": []})
            data = self._enumerate(inv, only="Oracle Forms")
            forms = next(c for c in data["components"] if c["product"] == "Oracle Forms")
            self.assertEqual(forms["enumeration_status"], "ENUMERATION_INCOMPLETE")
            self.assertIn("zero candidates", forms["enumeration_note"])

    def test_not_applicable_requires_absence_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            base = ["add", "--inventory", str(inv), "--advisory-id", "CVE-2026-83099", "--component", "Oracle Forms",
                    "--component-version", "12.2.1.3.0", "--source", "nvd_api_v2", "--affected-versions", "12.2.1.19.0",
                    "--applicability", "NOT APPLICABLE"]
            self.assertEqual(pa.main(base), 2)
            self.assertEqual(pa.main(base + ["--not-applicable-evidence", "Forms Services not installed per opatch lsinventory"]), 0)

    def test_other_technology_scans_alone_with_same_logic(self):
        def nginx_nvd(qs):
            return 200, {"totalResults": 1, "vulnerabilities": [{"cve": {
                "id": "CVE-2026-20001", "descriptions": [{"lang": "en", "value": "nginx flaw"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1, "vectorString": "V"}}]},
                "configurations": [{"nodes": [{"cpeMatch": [
                    {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionStartIncluding": "1.25.0", "versionEndExcluding": "1.25.5"},
                ]}]}],
            }}]}

        _MockHandler.routes["/nvd"] = nginx_nvd
        with tempfile.TemporaryDirectory() as tmp:
            inv = Path(tmp) / "platform-advisories.json"
            pa.declare_component(inv, "nginx", "1.25.3", role="deployed", source_copy="PRODUCTION", include_stack=False)
            data = self._enumerate(inv, only="nginx")
            adv = data["advisories"][0]
            self.assertEqual(adv["version_assessment"]["verdict"], "LISTED_AFFECTED_RANGE")
            self.assertEqual(pa.verify_inventory(data, only="nginx"), [])


JRE_CVE = {
    "id": "CVE-2026-30001",
    "descriptions": [{"lang": "en", "value": "Vulnerability in Java SE (Deployment / Java Web Start)."}],
    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "vectorString": "CVSS:3.1/AV:N"}}]},
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:jre:1.8.0:update_291:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:jre:1.8.0:update_301:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:a:oracle:jdk:1.8.0:update_291:*:*:*:*:*:*"},
    ]}]}],
}


def _forms_and_jre_nvd(qs):
    """Serve Forms CVEs for Forms queries and the JRE CVE for JRE / Java Web Start queries."""
    query = " ".join(v for values in qs.values() for v in values).lower()
    if "jre" in query or "web start" in query:
        return 200, {"totalResults": 1, "vulnerabilities": [{"cve": JRE_CVE}]}
    return _forms_nvd(qs)


class JnlpLauncherSharedWorkspaceTests(unittest.TestCase):
    """Test 2: JNLP launch of legacy Forms, written to the same workspace folder as the Forms 12.2.1.3.0 scan."""

    def setUp(self):
        _MockHandler.routes = {"/nvd": _forms_and_jre_nvd, "/kev": (200, {"vulnerabilities": []})}
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockHandler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _enumerate(self, inv, **kw):
        return pa.enumerate_inventory(
            inv, nvd_url=f"http://127.0.0.1:{self.port}/nvd", kev_url=f"http://127.0.0.1:{self.port}/kev", **kw
        )

    def test_forms_and_jnlp_launcher_scans_share_one_workspace(self):
        import subprocess

        launcher = "Java launcher (JNLP / Web Start)"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            inv = ws / "platform-advisories.json"

            # Scan 1: owner-stated Oracle Forms 12.2.1.3.0.
            pa.declare_component(inv, "Oracle Forms", "12.2.1.3.0", role="deployed", source_copy="OWNER STATEMENT", include_stack=False)
            self._enumerate(inv, only="Oracle Forms")

            # Scan 2: discover JNLP launch usage in the application source, same workspace folder.
            src = ws / "source"
            (src / "forms").mkdir(parents=True)
            (src / "forms" / "basejpi.jnlp").write_text('<jnlp>\n<j2se version="1.8+"/>\n</jnlp>\n', encoding="utf-8")
            (src / "forms" / "formsweb.cfg").write_text("[default]\nserverURL=/forms/lservlet\n", encoding="utf-8")
            script = ROOT / "scripts" / "inventory_platform.py"
            subprocess.run(
                [sys.executable, "-I", str(script), "--source-root", str(src), "--output", str(ws / "platform.json")],
                check=True, capture_output=True,
            )
            platform = json.loads((ws / "platform.json").read_text(encoding="utf-8"))
            self.assertIn(launcher, {c["product"] for c in platform["components"]})
            pa.init_from_platform(ws / "platform.json", inv)
            data = self._enumerate(inv, only="Java launcher")

            # JNLP says "1.8+": no update level, so it must not be called earlier/later than a listed update.
            jre = [a for a in data["advisories"] if a["advisory_id"] == "CVE-2026-30001" and a["queried_version"] == "1.8"]
            self.assertEqual(jre[0]["version_assessment"]["verdict"], "UNKNOWN_PATCH_LEVEL_NEEDED")
            self.assertEqual(sorted(jre[0]["affected_versions"]), ["1.8.0.291", "1.8.0.301"])  # jdk CPE excluded

            # Owner supplies the client JRE build actually installed; same folder, same inventory file.
            pa.declare_component(inv, launcher, "1.8.0_201", role="deployed", source_copy="OWNER STATEMENT", include_stack=False)
            data = self._enumerate(inv, only="Java launcher")
            earlier = [a for a in data["advisories"] if a["advisory_id"] == "CVE-2026-30001" and a["queried_version"] == "1.8.0_201"]
            self.assertEqual(earlier[0]["version_assessment"]["verdict"], "PRESUMED_AFFECTED_EARLIER_THAN_LISTED")
            patched = pa.assess_version("1.8.0_301", ["1.8.0.291", "1.8.0.301"])[0]
            self.assertEqual(patched, "LISTED_AFFECTED")
            self.assertEqual(pa.assess_version("1.8.0_333", ["1.8.0.291", "1.8.0.301"])[0], "UNKNOWN_NEWER_THAN_LISTED")

            # One file holds both technologies, and a single-technology scope still works.
            rows = pa.summarize_inventory(data)
            self.assertTrue({"Oracle Forms", launcher} <= {r["product"] for r in rows})
            forms_rows = pa.summarize_inventory(data, only="Oracle Forms")
            self.assertTrue(all(r["product"] == "Oracle Forms" for r in forms_rows))
            forms_12213 = next(r for r in forms_rows if r["version"] == "12.2.1.3.0")
            self.assertEqual(forms_12213["critical"], 5)
            self.assertEqual(sorted(p.name for p in ws.iterdir()), ["platform-advisories.json", "platform.json", "source"])


if __name__ == "__main__":
    unittest.main()
