from centinela import files


def test_docm_macro(sample):
    r = files.analyze(sample("Factura_Diciembre.docm", binary=True), "Factura_Diciembre.docm")
    assert r.risk == "Crítica"
    assert any("macros" in f.lower() for f in r.flags)
    assert any("template" in f.lower() for f in r.flags)
    assert any(i.value == "http://91.92.248.10/plantilla.dotm" for i in r.iocs)
    assert not any("openxmlformats" in i.value for i in r.iocs)


def test_powershell_script(sample):
    r = files.analyze(sample("actualizar.ps1", binary=True), "actualizar.ps1")
    assert r.detected_type == "Script (PowerShell)"
    assert r.risk in {"Alta", "Crítica"}
    assert "T1490" in r.techniques


def test_disguised_executable():
    r = files.analyze(b"MZ\x90\x00" + b"\x00" * 256, "Factura.pdf.exe")
    assert any("Doble extensión" in f for f in r.flags)
    assert r.risk in {"Alta", "Crítica"}
    r2 = files.analyze(b"MZ\x90\x00" + b"\x00" * 256, "Comprobante.pdf")
    assert any("no coincide" in f for f in r2.flags)


def test_eml_not_flagged_as_mismatch(sample):
    r = files.analyze(sample("phishing_bancolombia.eml", binary=True), "correo.eml")
    assert r.detected_type.startswith("Correo")
    assert not r.flags


def test_hashes_and_entropy():
    r = files.analyze(b"hola", "a.txt")
    assert r.md5 == "4d186321c1a7f0f354b297e8914ab240"
    assert 0 <= r.entropy <= 8
    assert files.entropy(bytes(range(256)) * 4) > 7.9
