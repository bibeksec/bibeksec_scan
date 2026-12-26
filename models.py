from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(frozen=True)
class Resource:
    type: str
    name: str
    body: dict
    file: str
    line: int
    kind: str = "resource"

    @property
    def address(self) -> str:
        prefix = "data." if self.kind == "data" else ""
        return f"{prefix}{self.type}.{self.name}"


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    resource: str
    file: str
    line: int
    evidence: str
    remediation: str
