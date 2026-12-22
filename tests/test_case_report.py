import json

from centinela import attack, export, iocs, report
from centinela.case import Case, Finding


def make_case():
    c = Case(title="Prueba", analyst="Ana", tlp="TLP:RED")
    c.add_iocs(iocs.extract("hxxp://evil[.]top/x 185.220.101.4 CVE-2021-44228 T1566.002"))
    c.add_finding(Finding("Fuerza bruta", "Alta", "desc <script>", "test", ["T1110.001"], ["ev"]))
    c.add_finding(Finding("Fuerza bruta", "Alta", "duplicado", "test"))
    return c


def test_case_dedupe_and_severity():
    c = make_case()
    assert len(c.findings) == 1
    assert c.max_severity == "Alta"
    assert "T1110.001" in c.techniques and "T1566.002" in c.techniques
    assert c.add_iocs(iocs.extract("185.220.101.4")) == 0


def test_case_json_roundtrip():
    c = make_case()
    c2 = Case.from_dict(json.loads(c.to_json()))
    assert c2.title == "Prueba" and len(c2.iocs) == len(c.iocs) and c2.findings[0].techniques == ["T1110.001"]


def test_html_report_escapes_and_contains_sections():
    html = report.to_html(make_case())
    assert "<script>" not in html.split("<style>")[0] + html.split("</style>")[1]
    assert "TLP:RED" in html and "hxxp://evil[.]top/x" in html and "T1110.001" in html


def test_markdown_report():
    md = report.to_markdown(make_case())
    assert md.startswith("# Prueba") and "## Recomendaciones" in md


def test_stix_bundle():
    bundle = json.loads(export.to_stix(make_case().iocs))
    types = {o["type"] for o in bundle["objects"]}
    assert bundle["type"] == "bundle" and {"indicator", "vulnerability", "attack-pattern"} <= types


def test_navigator_layer():
    layer = json.loads(attack.navigator_json({"T1110.001": "x"}, "Prueba"))
    assert layer["domain"] == "enterprise-attack"
    assert layer["techniques"][0]["techniqueID"] == "T1110.001"
