import json
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "inventory_platform.py"


def run(tmp_path, files):
    src = tmp_path / "src"
    for name, text in files.items():
        p = src / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    out = tmp_path / "platform.json"
    subprocess.run([sys.executable, str(SCRIPT), "--source-root", str(src), "--output", str(out)], check=True)
    return json.loads(out.read_text())


def test_detects_weblogic_forms_and_versions(tmp_path):
    data = run(tmp_path, {
        "Dockerfile": "FROM x\n# Oracle WebLogic Server 14.1.1.0.0\nEXPOSE 7001\n",
        "forms/formsweb.cfg": "[default]\nserverURL=/forms/lservlet\n",
    })
    products = {c["product"] for c in data["components"]}
    assert {"Oracle WebLogic Server", "Oracle Forms"} <= products
    wl = next(c for c in data["components"] if c["product"] == "Oracle WebLogic Server")
    assert wl["version"] == "14.1.1.0.0" and wl["line"] == 2
    assert any(e["port"] == 7001 for e in data["endpoints"])


def test_empty_result_is_not_clean_and_cve_status_unverified(tmp_path):
    data = run(tmp_path, {"README.md": "nothing relevant\n"})
    assert data["components"] == []
    assert data["coverage"]["exhaustive"] is False
    assert data["advisory_status"] == "UNVERIFIED"


def test_detects_java_launcher_and_jnlp_versions(tmp_path):
    data = run(tmp_path, {
        "forms/basejpi.jnlp": '<jnlp>\n<j2se version="1.8+" java-vm-args="-Xmx512m"/>\n</jnlp>\n',
        "launch.sh": "javaws https://host/forms/frmservlet?config=jpi\n",
    })
    products = {c["product"] for c in data["components"]}
    assert "Java launcher (JNLP / Web Start)" in products
    jnlp = next(c for c in data["components"] if c["product"] == "Java launcher (JNLP / Web Start)" and c["version"])
    assert jnlp["version"] == "1.8"
