from centinela import phishing


def test_malicious_sample(sample):
    r = phishing.analyze(sample("phishing_bancolombia.eml", binary=True))
    assert r.verdict == "CRÍTICO"
    names = {c.name for c in r.checks}
    assert {"SPF", "DMARC", "Reply-To", "Dominio look-alike", "Enlaces", "Adjunto"} <= names
    assert "T1566.002" in r.techniques
    assert any("smuggling" in f for a in r.attachments for f in a.flags) or any("smuggling" in c.detail for c in r.checks)
    assert r.to_findings()[0].severity == "Crítica"
    assert r.to_dict()["veredicto"] == "CRÍTICO"


def test_legit_sample(sample):
    r = phishing.analyze(sample("correo_legitimo.eml", binary=True))
    assert r.verdict == "BAJO"
    assert r.score < 20


def test_lookalike_helpers():
    assert phishing.lookalike_brand("bancolombia-seguridad.top") == "bancolombia"
    assert phishing.lookalike_brand("bancolombia.com.co") is None
    assert phishing.base_domain("www.bancolombia.com.co") == "bancolombia.com.co"
