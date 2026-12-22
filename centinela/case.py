"""Modelo de caso: reúne los hallazgos de todos los módulos para el informe final."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .iocs import IOC

SEVERITIES = ["Informativa", "Baja", "Media", "Alta", "Crítica"]


@dataclass
class Finding:
    title: str
    severity: str = "Media"
    description: str = ""
    source: str = ""
    techniques: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    @property
    def severity_rank(self) -> int:
        return SEVERITIES.index(self.severity) if self.severity in SEVERITIES else 2

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Case:
    title: str = "Caso sin título"
    analyst: str = ""
    tlp: str = "TLP:AMBER"
    summary: str = ""
    created: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
    iocs: list[IOC] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    # ----- IOCs -----
    def add_iocs(self, new: list[IOC]) -> int:
        """Agrega IOCs sin duplicados. Devuelve cuántos eran nuevos."""
        index = {(i.kind, i.value.lower()): i for i in self.iocs}
        added = 0
        for ioc in new:
            key = (ioc.kind, ioc.value.lower())
            if key in index:
                index[key].count += ioc.count
                for t in ioc.tags:
                    if t not in index[key].tags:
                        index[key].tags.append(t)
            else:
                copy = IOC(ioc.kind, ioc.value, ioc.count, list(ioc.tags))
                self.iocs.append(copy)
                index[key] = copy
                added += 1
        return added

    # ----- Hallazgos -----
    def add_finding(self, finding: Finding) -> bool:
        if any(f.title == finding.title and f.source == finding.source for f in self.findings):
            return False
        self.findings.append(finding)
        return True

    @property
    def techniques(self) -> dict[str, str]:
        """Técnicas ATT&CK del caso con el hallazgo que las originó."""
        out: dict[str, str] = {}
        for f in self.findings:
            for t in f.techniques:
                out.setdefault(t, f.title)
        for ioc in self.iocs:
            if ioc.kind == "attack":
                out.setdefault(ioc.value, "Mencionada en la evidencia")
        return out

    @property
    def max_severity(self) -> str:
        if not self.findings:
            return "Informativa"
        return max(self.findings, key=lambda f: f.severity_rank).severity

    def is_empty(self) -> bool:
        return not (self.iocs or self.findings or self.notes)

    # ----- Serialización -----
    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "analyst": self.analyst,
            "tlp": self.tlp,
            "summary": self.summary,
            "created": self.created,
            "iocs": [i.to_dict() for i in self.iocs],
            "findings": [f.to_dict() for f in self.findings],
            "notes": list(self.notes),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> Case:
        case = cls(
            title=data.get("title", "Caso sin título"),
            analyst=data.get("analyst", ""),
            tlp=data.get("tlp", "TLP:AMBER"),
            summary=data.get("summary", ""),
            created=data.get("created", datetime.now(timezone.utc).isoformat(timespec="seconds")),
            notes=list(data.get("notes", [])),
        )
        for i in data.get("iocs", []):
            case.iocs.append(IOC(i["kind"], i["value"], i.get("count", 1), list(i.get("tags", []))))
        for f in data.get("findings", []):
            case.findings.append(
                Finding(
                    title=f["title"],
                    severity=f.get("severity", "Media"),
                    description=f.get("description", ""),
                    source=f.get("source", ""),
                    techniques=list(f.get("techniques", [])),
                    evidence=list(f.get("evidence", [])),
                )
            )
        return case
