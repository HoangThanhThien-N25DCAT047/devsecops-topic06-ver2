"""Gộp cùng advisory/gói/phiên bản/phạm vi, giữ đầy đủ nguồn."""
from dataclasses import replace
import json

from security_engine.models import LEVELS


def identity(finding):
    if finding.component and finding.version and finding.ecosystem:
        return ("package", finding.ecosystem, finding.component, finding.version, finding.scope)
    return ("source", finding.rule_id, finding.file, finding.line, finding.scope)


def advisory_ids(finding):
    return {finding.rule_id, *finding.aliases}


def deduplicate(findings):
    groups = []
    for finding in sorted(findings, key=lambda item: (
        repr(identity(item)), item.rule_id, item.tool, item.file,
    )):
        merged = replace(finding, aliases=list(finding.aliases), sources=list(finding.sources),
                         locations=[dict(item) for item in finding.locations])
        pending = list(groups)
        changed = True
        while changed:
            changed = False
            remaining = []
            for prior in pending:
                if identity(prior) == identity(merged) and advisory_ids(prior) & advisory_ids(merged):
                    ids = advisory_ids(prior) | advisory_ids(merged)
                    canonical = sorted(ids, key=lambda item: (not item.startswith("CVE-"), item))[0]
                    merged.rule_id = canonical
                    merged.aliases = sorted(ids - {canonical})
                    merged.sources = sorted(set(prior.sources + merged.sources))
                    locations = {json.dumps(item, sort_keys=True): item
                                 for item in prior.locations + merged.locations}
                    merged.locations = [locations[key] for key in sorted(locations)]
                    merged.severity = max(
                        (prior.severity, merged.severity), key=LEVELS.index,
                    )
                    changed = True
                else:
                    remaining.append(prior)
            pending = remaining
        pending.append(merged)
        groups = pending
    return sorted(groups, key=lambda item: (repr(identity(item)), item.rule_id))
