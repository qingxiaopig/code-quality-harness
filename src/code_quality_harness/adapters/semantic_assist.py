"""Optional second-opinion review for semantic issues.

Fully local and deterministic by default: without an explicitly configured
LLM endpoint the assist is inert and every issue passes through unchanged.
When enabled, a bounded and truncated evidence summary is sent to the
endpoint, and the parsed decision is attached as a `SemanticReview`. Any
failure keeps the original issue; the assist never fabricates a
confirmation and never downgrades evidence.
"""

import json
import os
import urllib.request
from collections.abc import Callable

from code_quality_harness.domain.semantic import SemanticIssue, SemanticReview

ENDPOINT_ENV = "CQH_SEMANTIC_LLM_ENDPOINT"
MAX_EVIDENCE_ITEMS = 3
MAX_EVIDENCE_CHARS = 300

Post = Callable[[str, dict[str, object]], str]
STATUSES = {"CONFIRMED", "SUSPECTED", "NEEDS_HUMAN_REVIEW"}
SEVERITIES = {"LOW", "MEDIUM", "HIGH"}


class SemanticAssist:
    """Apply an optional second-opinion review to semantic issues.

    The default path is local-only: without ``endpoint`` (or the
    ``CQH_SEMANTIC_LLM_ENDPOINT`` environment variable) ``review`` is a
    no-op, so enabling this feature is an explicit opt-in that also uploads
    a truncated evidence summary to a remote service.
    """

    def __init__(
        self,
        *,
        endpoint: str | None = None,
        post: Post | None = None,
    ) -> None:
        self.endpoint = endpoint or os.environ.get(ENDPOINT_ENV)
        self.post = post or self._default_post

    def review(self, issue: SemanticIssue) -> SemanticIssue:
        if not self.endpoint:
            return issue
        try:
            raw = self.post(self.endpoint, self._payload(issue))
            parsed = json.loads(raw)
            status = parsed["status"]
            severity = parsed["severity"]
            summary = str(parsed["summary"]).strip()
        except (KeyError, TypeError, ValueError, json.JSONDecodeError, OSError):
            return issue
        if status not in STATUSES or severity not in SEVERITIES or not summary:
            return issue
        return issue.model_copy(
            update={
                "status": status,
                "severity": severity,
                "summary": summary,
                "review": SemanticReview(
                    source="llm",
                    status=status,
                    severity=severity,
                    summary=summary,
                    note="LLM-assisted confirmation from configured endpoint",
                ),
            }
        )

    def _payload(self, issue: SemanticIssue) -> dict[str, object]:
        evidence = []
        for item in issue.evidence[:MAX_EVIDENCE_ITEMS]:
            detail = item.detail[:MAX_EVIDENCE_CHARS]
            if len(item.detail) > MAX_EVIDENCE_CHARS:
                detail += "…[truncated]"
            evidence.append(
                {
                    "kind": item.kind,
                    "location": item.location.model_dump(),
                    "detail": detail,
                }
            )
        return {
            "rule_id": issue.rule_id,
            "dimension": issue.dimension,
            "path": issue.path,
            "line": issue.line,
            "status": issue.status,
            "severity": issue.severity,
            "summary": issue.summary,
            "evidence": evidence,
            "instruction": (
                'Reply with JSON only: {"status": "CONFIRMED"|"SUSPECTED"|'
                '"NEEDS_HUMAN_REVIEW", "severity": "LOW"|"MEDIUM"|"HIGH", '
                '"summary": "one sentence"}'
            ),
        }

    def _default_post(self, endpoint: str, payload: dict[str, object]) -> str:
        request = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=30) as response:
            raw: bytes = response.read()
            return raw.decode("utf-8")
