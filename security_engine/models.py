"""Hợp đồng dữ liệu thuộc TV2."""
from dataclasses import asdict, dataclass, field

TOOLS = ("bandit", "pip-audit", "gitleaks", "trivy")
LEVELS = ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass
class Finding:
    tool: str
    file: str
    line: int | None
    rule_id: str
    severity: str
    title: str
    aliases: list[str] = field(default_factory=list)
    component: str = ""
    version: str = ""
    ecosystem: str = ""
    scope: str = "application"
    sources: list[str] = field(default_factory=list)
    locations: list[dict] = field(default_factory=list)

    def __post_init__(self):
        if self.tool not in TOOLS or self.severity not in LEVELS:
            raise ValueError("Unsupported tool or severity")
        if not self.file or not self.rule_id:
            raise ValueError("Finding needs a file/target and rule ID")
        if self.line is not None and (type(self.line) is not int or self.line < 1):
            raise ValueError("Invalid line")
        if not self.sources:
            self.sources = [self.tool]
        if not self.locations:
            self.locations = [{"tool": self.tool, "file": self.file, "line": self.line,
                               "title": self.title, "severity": self.severity}]

    def to_dict(self):
        return asdict(self)
