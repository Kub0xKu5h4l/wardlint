from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Finding:
    title: str
    category: str
    severity: str
    status: str
    description: str
    recommendation: str
    id: int | None = None
    evidence: str | None = None
    fix: str | None = None
    references: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> 'Finding':
        """Create a Finding from a dictionary, handling legacy keys."""
        # v1 used 'check_name' instead of 'title'
        title = data.get('title') or data.get('check_name', 'Unknown Check')

        return cls(
            title=title,
            category=data.get('category', 'General'),
            severity=data.get('severity', 'Info'),
            status=data.get('status', 'Unknown'),
            description=data.get('description', ''),
            recommendation=data.get('recommendation', ''),
            id=data.get('id'),
            evidence=data.get('evidence'),
            fix=data.get('fix'),
            references=data.get('references', [])
        )

    def to_dict(self) -> dict[str, Any]:
        """Convert Finding to a dictionary, including legacy 'check_name' for compatibility."""
        res = asdict(self)
        res['check_name'] = self.title
        return res

@dataclass
class ScanResult:
    url: str
    final_url: str
    status_code: int
    response_time: float
    server_header: str
    content_type: str
    https_enabled: str
    ssl_valid: str
    score: int
    risk_level: str
    findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert ScanResult to a dictionary."""
        res = asdict(self)
        res['findings'] = [f.to_dict() for f in self.findings]
        return res
