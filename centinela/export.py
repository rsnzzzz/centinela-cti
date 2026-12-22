"""Exportación de IOCs a JSON, CSV, Markdown y STIX 2.1 (sin dependencias externas)."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone

from . import attack
from .iocs import IOC

_NS = uuid.UUID("6f1c2a5e-6b1f-4f4b-9a39-0c2b6c3e8d11")


def to_json(iocs: list[IOC]) -> str:
    return json.dumps([i.to_dict() for i in iocs], indent=2, ensure_ascii=False)


def to_csv(iocs: list[IOC]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["tipo", "valor", "desactivado", "apariciones", "etiquetas"])
    for i in iocs:
        writer.writerow([i.label, i.value, i.defanged, i.count, ";".join(i.tags)])
    return buf.getvalue()


def to_markdown(iocs: list[IOC], defanged: bool = True) -> str:
    lines = ["| Tipo | Indicador | Apariciones | Etiquetas |", "|---|---|---|---|"]
    for i in iocs:
        value = i.defanged if defanged else i.value
        lines.append(f"| {i.label} | `{value}` | {i.count} | {', '.join(i.tags)} |")
    return "\n".join(lines)


def _stix_id(kind: str, value: str) -> str:
    return f"{kind}--{uuid.uuid5(_NS, kind + ':' + value)}"


def _pattern(ioc: IOC) -> str | None:
    v = ioc.value.replace("\\", "\\\\").replace("'", "\\'")
    return {
        "ipv4": f"[ipv4-addr:value = '{v}']",
        "ipv6": f"[ipv6-addr:value = '{v}']",
        "domain": f"[domain-name:value = '{v}']",
        "url": f"[url:value = '{v}']",
        "email": f"[email-addr:value = '{v}']",
        "md5": f"[file:hashes.MD5 = '{v}']",
        "sha1": f"[file:hashes.'SHA-1' = '{v}']",
        "sha256": f"[file:hashes.'SHA-256' = '{v}']",
        "sha512": f"[file:hashes.'SHA-512' = '{v}']",
        "file": f"[file:name = '{v}']",
    }.get(ioc.kind)


def to_stix(iocs: list[IOC], *, name: str = "Centinela", now: str | None = None) -> str:
    """Genera un bundle STIX 2.1 con Indicators, Vulnerabilities y Attack-Patterns."""
    ts = now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    identity_id = _stix_id("identity", name)
    objects: list[dict] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": ts,
            "modified": ts,
            "name": name,
            "identity_class": "individual",
        }
    ]
    for ioc in iocs:
        if ioc.kind == "cve":
            objects.append(
                {
                    "type": "vulnerability",
                    "spec_version": "2.1",
                    "id": _stix_id("vulnerability", ioc.value),
                    "created": ts,
                    "modified": ts,
                    "created_by_ref": identity_id,
                    "name": ioc.value,
                    "external_references": [{"source_name": "cve", "external_id": ioc.value}],
                }
            )
        elif ioc.kind == "attack":
            objects.append(
                {
                    "type": "attack-pattern",
                    "spec_version": "2.1",
                    "id": _stix_id("attack-pattern", ioc.value),
                    "created": ts,
                    "modified": ts,
                    "created_by_ref": identity_id,
                    "name": attack.name(ioc.value),
                    "external_references": [{"source_name": "mitre-attack", "external_id": ioc.value, "url": attack.url(ioc.value)}],
                }
            )
        else:
            pattern = _pattern(ioc)
            if not pattern:
                continue
            objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": _stix_id("indicator", ioc.kind + ioc.value),
                    "created": ts,
                    "modified": ts,
                    "created_by_ref": identity_id,
                    "name": f"{ioc.label}: {ioc.defanged}",
                    "indicator_types": ["malicious-activity"],
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": ts,
                    "labels": list(ioc.tags),
                }
            )
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}
    return json.dumps(bundle, indent=2, ensure_ascii=False)
