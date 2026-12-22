import pytest

from centinela import logs


def titles(rep):
    return " | ".join(f.title for f in rep.findings)


def test_detect_types(sample):
    assert logs.detect_type(sample("auth.log")) == "ssh"
    assert logs.detect_type(sample("access.log")) == "web"
    assert logs.detect_type(sample("windows_events.csv")) == "windows"
    assert logs.detect_type("hola mundo") == "desconocido"


def test_ssh(sample):
    rep = logs.analyze(sample("auth.log"))
    t = titles(rep)
    assert "Fuerza bruta" in t and "spraying" in t.lower()
    crit = [f for f in rep.findings if f.severity == "Crítica"]
    assert crit and "103.145.13.90" in crit[0].title


def test_ssh_threshold(sample):
    rep = logs.analyze(sample("auth.log"), threshold=50)
    assert not any("Fuerza bruta por SSH desde 185.220.101.4" in f.title for f in rep.findings)


def test_web(sample):
    t = titles(logs.analyze(sample("access.log")))
    for name in ("Inyección SQL", "XSS", "Path traversal", "web shell", "Log4Shell", "Escáner", "Enumeración"):
        assert name in t, name


def test_windows(sample):
    rep = logs.analyze(sample("windows_events.csv"))
    techs = set(rep.techniques)
    assert {"T1110.001", "T1078", "T1070.001", "T1136.001", "T1053.005", "T1543.003", "T1490", "T1105"} <= techs
    decoded = [f for f in rep.findings if "Comando decodificado" in f.description]
    assert decoded and "DownloadString" in decoded[0].description


def test_unknown_format():
    with pytest.raises(ValueError):
        logs.analyze("texto cualquiera")
