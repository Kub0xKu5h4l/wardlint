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
    fix: dict[str, str] | None = None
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
            evidence=data.get('evidence') or data.get('value'),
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


@dataclass(frozen=True)
class ScanSnapshot:
    success: bool
    target_url: str
    final_url: str
    status_code: int
    response_time: float
    server_header: str
    content_type: str
    page_size_bytes: int
    page_size_str: str
    redirect_count: int
    headers: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)
    body: bytes = b""
    hops: list = field(default_factory=list)
    error: str | None = None
    response_obj: Any | None = None

    def __getitem__(self, key):
        if key == 'response_obj':
            return self.response_obj
        if key == 'body':
            return self.body
        return getattr(self, key)

    def get(self, key, default=None):
        try:
            return self[key]
        except (KeyError, AttributeError):
            return default

    def to_dict(self) -> dict[str, Any]:
        """Convert ScanSnapshot to dict, excluding response_obj and body."""
        return {
            'success': self.success,
            'target_url': self.target_url,
            'final_url': self.final_url,
            'status_code': self.status_code,
            'response_time': self.response_time,
            'server_header': self.server_header,
            'content_type': self.content_type,
            'page_size_bytes': self.page_size_bytes,
            'page_size_str': self.page_size_str,
            'redirect_count': self.redirect_count,
            'headers': dict(self.headers),
            'cookies': dict(self.cookies),
            'hops': list(self.hops),
            'error': self.error
        }

