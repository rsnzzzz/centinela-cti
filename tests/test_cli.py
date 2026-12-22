from pathlib import Path

from centinela.cli import main

S = Path(__file__).resolve().parent.parent / "samples"


def test_iocs_cmd(capsys):
    assert main(["iocs", str(S / "reporte_amenaza.txt"), "--defang"]) == 0
    assert "91[.]92[.]248[.]10" in capsys.readouterr().out


def test_phishing_cmd_exit_code():
    assert main(["phishing", str(S / "phishing_bancolombia.eml")]) == 2
    assert main(["phishing", str(S / "correo_legitimo.eml")]) == 0


def test_triage(tmp_path):
    out = tmp_path / "informe.html"
    assert main(["triage", *map(str, S.iterdir()), "-o", str(out)]) == 0
    assert "Centinela CTI" in out.read_text(encoding="utf-8")
