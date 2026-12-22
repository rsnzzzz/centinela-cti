from centinela import iocs


def values(text, **kw):
    return {(i.kind, i.value) for i in iocs.extract(text, **kw)}


def test_refang_and_kinds():
    found = values("C2 hxxps://evil[.]top/gate.php desde 185.220.101[.]4 y correo bad[@]evil[.]top")
    assert ("url", "https://evil.top/gate.php") in found
    assert ("ipv4", "185.220.101.4") in found
    assert ("email", "bad@evil.top") in found
    assert ("domain", "evil.top") in found


def test_hashes_cve_attack_btc():
    text = (
        "44d88612fea8a8f36de82e1278abb02f "
        "3f786850e387550fdab836ed7e6dc881de23001b0b77b9cd3a7b0a6a8d9b8a6e "
        "CVE-2021-44228 T1566.002 bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"
    )
    kinds = {k for k, _ in values(text)}
    assert {"md5", "sha256", "cve", "attack", "btc"} <= kinds


def test_private_ips_excluded_by_default():
    assert not any(k == "ipv4" for k, _ in values("servidor interno 10.0.0.5 y 192.168.1.1"))
    assert ("ipv4", "10.0.0.5") in values("10.0.0.5", include_private=True)


def test_no_false_positives_from_code_and_emails():
    found = values("a.click(); document.cookie; contacto operador.co[@]proton[.]me")
    assert ("domain", "a.click") not in found
    assert ("domain", "operador.co") not in found
    assert ("email", "operador.co@proton.me") in found


def test_time_is_not_ipv6():
    assert not any(k == "ipv6" for k, _ in values("a las 12:30:45 se registró"))


def test_benign_filter():
    assert ("domain", "google.com") not in values("visita google.com", include_benign=False)


def test_defang_roundtrip():
    assert iocs.defang("http://evil.top/a", "url") == "hxxp://evil[.]top/a"
    assert iocs.refang("hxxp://evil[.]top/a") == "http://evil.top/a"


def test_sample_report(sample):
    found = iocs.extract(sample("reporte_amenaza.txt"))
    assert len(found) >= 18
    assert not any(i.value.startswith("10.") for i in found)
