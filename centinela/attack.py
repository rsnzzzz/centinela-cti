"""Referencia compacta de MITRE ATT&CK (Enterprise) y exportación a ATT&CK Navigator.

Incluye solo las técnicas que usan los módulos de detección de Centinela y las más
frecuentes en informes de CTI. Para la matriz completa consulte attack.mitre.org.
"""

from __future__ import annotations

import json

# id: (nombre, [tácticas])
TECHNIQUES: dict[str, tuple[str, list[str]]] = {
    "T1595": ("Active Scanning", ["reconnaissance"]),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", ["reconnaissance"]),
    "T1595.003": ("Active Scanning: Wordlist Scanning", ["reconnaissance"]),
    "T1583.001": ("Acquire Infrastructure: Domains", ["resource-development"]),
    "T1566": ("Phishing", ["initial-access"]),
    "T1566.001": ("Phishing: Spearphishing Attachment", ["initial-access"]),
    "T1566.002": ("Phishing: Spearphishing Link", ["initial-access"]),
    "T1190": ("Exploit Public-Facing Application", ["initial-access"]),
    "T1133": ("External Remote Services", ["initial-access", "persistence"]),
    "T1078": ("Valid Accounts", ["defense-evasion", "persistence", "privilege-escalation", "initial-access"]),
    "T1059": ("Command and Scripting Interpreter", ["execution"]),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", ["execution"]),
    "T1059.003": ("Command and Scripting Interpreter: Windows Command Shell", ["execution"]),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", ["execution"]),
    "T1204.001": ("User Execution: Malicious Link", ["execution"]),
    "T1204.002": ("User Execution: Malicious File", ["execution"]),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", ["execution", "persistence", "privilege-escalation"]),
    "T1136.001": ("Create Account: Local Account", ["persistence"]),
    "T1543.003": ("Create or Modify System Process: Windows Service", ["persistence", "privilege-escalation"]),
    "T1505.003": ("Server Software Component: Web Shell", ["persistence"]),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", ["persistence", "privilege-escalation"]),
    "T1055": ("Process Injection", ["defense-evasion", "privilege-escalation"]),
    "T1027": ("Obfuscated Files or Information", ["defense-evasion"]),
    "T1036": ("Masquerading", ["defense-evasion"]),
    "T1036.007": ("Masquerading: Double File Extension", ["defense-evasion"]),
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", ["defense-evasion"]),
    "T1140": ("Deobfuscate/Decode Files or Information", ["defense-evasion"]),
    "T1562.001": ("Impair Defenses: Disable or Modify Tools", ["defense-evasion"]),
    "T1656": ("Impersonation", ["defense-evasion"]),
    "T1110": ("Brute Force", ["credential-access"]),
    "T1110.001": ("Brute Force: Password Guessing", ["credential-access"]),
    "T1110.003": ("Brute Force: Password Spraying", ["credential-access"]),
    "T1003": ("OS Credential Dumping", ["credential-access"]),
    "T1046": ("Network Service Discovery", ["discovery"]),
    "T1083": ("File and Directory Discovery", ["discovery"]),
    "T1021.004": ("Remote Services: SSH", ["lateral-movement"]),
    "T1071.001": ("Application Layer Protocol: Web Protocols", ["command-and-control"]),
    "T1105": ("Ingress Tool Transfer", ["command-and-control"]),
    "T1132": ("Data Encoding", ["command-and-control"]),
    "T1041": ("Exfiltration Over C2 Channel", ["exfiltration"]),
    "T1567": ("Exfiltration Over Web Service", ["exfiltration"]),
    "T1486": ("Data Encrypted for Impact", ["impact"]),
    "T1490": ("Inhibit System Recovery", ["impact"]),
    "T1498": ("Network Denial of Service", ["impact"]),
}

TACTIC_LABELS = {
    "reconnaissance": "Reconocimiento",
    "resource-development": "Desarrollo de recursos",
    "initial-access": "Acceso inicial",
    "execution": "Ejecución",
    "persistence": "Persistencia",
    "privilege-escalation": "Escalada de privilegios",
    "defense-evasion": "Evasión de defensas",
    "credential-access": "Acceso a credenciales",
    "discovery": "Descubrimiento",
    "lateral-movement": "Movimiento lateral",
    "collection": "Recolección",
    "command-and-control": "Comando y control",
    "exfiltration": "Exfiltración",
    "impact": "Impacto",
}


def name(technique_id: str) -> str:
    return TECHNIQUES.get(technique_id, ("Técnica no catalogada", []))[0]


def tactics(technique_id: str) -> list[str]:
    return TECHNIQUES.get(technique_id, ("", []))[1]


def url(technique_id: str) -> str:
    return "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/"


def describe(technique_id: str) -> dict:
    return {
        "id": technique_id,
        "name": name(technique_id),
        "tactics": [TACTIC_LABELS.get(t, t) for t in tactics(technique_id)],
        "url": url(technique_id),
    }


def navigator_layer(technique_ids: dict[str, str] | list[str], title: str = "Centinela") -> dict:
    """Crea una capa para ATT&CK Navigator.

    `technique_ids` puede ser una lista de IDs o un diccionario {id: comentario}.
    """
    if isinstance(technique_ids, list):
        technique_ids = {t: "" for t in technique_ids}
    return {
        "name": title,
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Capa generada por Centinela CTI",
        "techniques": [
            {
                "techniqueID": tid,
                "score": 1,
                "color": "#e5534b",
                "comment": comment,
                "enabled": True,
            }
            for tid, comment in sorted(technique_ids.items())
        ],
        "gradient": {"colors": ["#ffffff", "#e5534b"], "minValue": 0, "maxValue": 1},
        "legendItems": [{"label": "Observada en el caso", "color": "#e5534b"}],
    }


def navigator_json(technique_ids, title: str = "Centinela") -> str:
    return json.dumps(navigator_layer(technique_ids, title), indent=2, ensure_ascii=False)
