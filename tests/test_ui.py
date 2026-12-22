"""Prueba de humo de la interfaz: cada página carga sin errores, también con un caso lleno."""

from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")
PAGES = ["iocs", "phishing", "logs", "files", "decoder", "enrich", "attack", "case"]


def run(page=None):
    at = AppTest.from_file(APP, default_timeout=60)
    at.run()
    if page:
        at.switch_page(f"ui/pages/{page}.py")
        at.run()
    return at


@pytest.mark.parametrize("page", [None, *PAGES])
def test_pages_load(page):
    assert not run(page).exception


def test_demo_case_flow():
    at = run()
    next(b for b in at.button if "incidente de ejemplo" in b.label).click()
    at.run()
    assert not at.exception
    case = at.session_state["case"]
    assert len(case.findings) > 10 and case.max_severity == "Crítica"
    for page in ("case", "attack", "enrich"):
        at.switch_page(f"ui/pages/{page}.py")
        at.run()
        assert not at.exception


@pytest.mark.parametrize(
    "page,label",
    [
        ("iocs", "boletín"),
        ("logs", "SSH"),
        ("logs", "Web"),
        ("logs", "Windows"),
        ("phishing", "phishing bancario"),
        ("files", "docm"),
        ("decoder", "ofuscado"),
    ],
)
def test_sample_buttons(page, label):
    at = run(page)
    next(b for b in at.button if label.lower() in b.label.lower()).click()
    at.run()
    assert not at.exception
    assert at.metric
