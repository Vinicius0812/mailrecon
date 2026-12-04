"""Safe public-profile resolution helpers."""

from __future__ import annotations

import secrets
from dataclasses import replace
from datetime import UTC, datetime

import httpx

from mailrecon.core.i18n import msg
from mailrecon.core.models import EvidenceRecord, ProfilePivot
from mailrecon.core.site_catalog import BROWSER_HEADERS, MESSAGE, RESPONSE_URL, SiteRule, rule_for


class ProfileCheckService:
    """Checks only public profile URLs or simulated lab scenarios."""

    def __init__(self, timeout: float = 10.0, false_positive_guard: bool = False) -> None:
        self.timeout = timeout
        # When enabled, every "found" result is double-checked against a random
        # handle that cannot exist. Platforms that also "find" it are answering
        # success for everything, so their result is downgraded to ambiguous.
        self.false_positive_guard = false_positive_guard
        self._unreliable_platforms: dict[str, bool] = {}

    def check_public_profile(self, pivot: ProfilePivot) -> tuple[ProfilePivot, EvidenceRecord]:
        """Resolve a public profile URL conservatively.

        Real-world note:
        Keep this method limited to public pages or official documented APIs.
        Do not use login flows, password recovery, hidden endpoints, or any
        automated credential-related path to infer account existence.
        """
        checked_at = datetime.now(UTC).isoformat()
        rule = rule_for(pivot.platform)
        if rule is not None and not rule.automated:
            return self._skip_check(pivot, "manual_only", checked_at)
        if rule is not None and not rule.accepts(pivot.handle):
            return self._skip_check(pivot, "invalid_handle", checked_at)
        probe_url = rule.probe_for(pivot.handle) if rule is not None else pivot.profile_url
        try:
            response = self._fetch(probe_url)
        except httpx.TimeoutException:
            updated = replace(
                pivot,
                resolution_status="timeout",
                status="blocked_cannot_determine",
                checked_at=checked_at,
                http_status_code=None,
                final_url=None,
                confidence="low",
                confidence_scope="http_reachability",
                sources=list(dict.fromkeys(pivot.sources + [pivot.platform])),
                confidence_score=self._score_resolution_status("timeout", pivot.review_priority_score),
                review_priority_score=self._score_resolution_status("timeout", pivot.review_priority_score),
                evidence_strength=self._evidence_strength_for_resolution("timeout"),
                matched_fields=[],
                missing_fields=self._missing_fields_for_resolution("timeout"),
                ambiguity_reasons=pivot.ambiguity_reasons + ["timeout"],
                decision_reasons=pivot.decision_reasons + [msg("profile.error.timeout")],
                limitations=pivot.limitations + [msg("profile.limitation.timeout")],
                notes=pivot.notes + [msg("profile.error.timeout")],
            )
            return updated, self._build_evidence(updated, "timeout")
        except httpx.HTTPError as exc:
            updated = replace(
                pivot,
                resolution_status="request_error",
                status="blocked_cannot_determine",
                checked_at=checked_at,
                http_status_code=None,
                final_url=None,
                confidence="low",
                confidence_scope="http_reachability",
                sources=list(dict.fromkeys(pivot.sources + [pivot.platform])),
                confidence_score=self._score_resolution_status("request_error", pivot.review_priority_score),
                review_priority_score=self._score_resolution_status("request_error", pivot.review_priority_score),
                evidence_strength=self._evidence_strength_for_resolution("request_error"),
                matched_fields=[],
                missing_fields=self._missing_fields_for_resolution("request_error"),
                ambiguity_reasons=pivot.ambiguity_reasons + ["request_error"],
                decision_reasons=pivot.decision_reasons + [msg("profile.error.request", error=str(exc))],
                limitations=pivot.limitations + [msg("profile.limitation.request")],
                notes=pivot.notes + [msg("profile.error.request", error=str(exc))],
            )
            return updated, self._build_evidence(updated, "request_error")

        status = self._classify_response(rule, response)
        ambiguity_extra: list[str] = []
        if status == "public_match_possible" and rule is not None and self._platform_answers_any_handle(rule):
            status = "ambiguous"
            ambiguity_extra = ["platform_answers_any_handle"]
        confidence_score = self._score_resolution_status(status, pivot.review_priority_score)
        status_label = self._workflow_status_for_resolution(status)
        ambiguity_reasons = pivot.ambiguity_reasons + (
            ambiguity_extra or self._ambiguity_reasons_for_resolution(status, str(response.url))
        )
        updated = replace(
            pivot,
            status=status_label,
            resolution_status=status,
            http_status_code=response.status_code,
            final_url=str(response.url),
            checked_at=checked_at,
            confidence=self._confidence_label(status),
            confidence_scope="http_reachability",
            sources=list(dict.fromkeys(pivot.sources + [pivot.platform])),
            confidence_score=confidence_score,
            review_priority_score=confidence_score,
            evidence_strength=self._evidence_strength_for_resolution(status),
            ambiguity_reasons=ambiguity_reasons,
            matched_fields=self._matched_fields_for_resolution(status),
            missing_fields=self._missing_fields_for_resolution(status),
            decision_reasons=pivot.decision_reasons
            + self._decision_reasons_for_resolution(status)
            + ([msg("profile.reason.any_handle")] if ambiguity_extra else []),
            limitations=pivot.limitations + self._limitations_for_resolution(status),
        )
        return updated, self._build_evidence(updated, status)

    def _fetch(self, url: str) -> httpx.Response:
        with httpx.Client(timeout=self.timeout, follow_redirects=True, headers=BROWSER_HEADERS) as client:
            return client.get(url)

    def _classify_response(self, rule: SiteRule | None, response: httpx.Response) -> str:
        """Apply the platform rule (status code, error message or redirect URL)."""
        final_url = str(response.url)
        if rule is None or response.status_code in {401, 403, 404, 410, 429}:
            return self._map_http_status(response.status_code, final_url)
        if rule.detection == MESSAGE:
            body = self._response_text(response)
            if any(marker in body for marker in rule.error_markers):
                return "not_found"
        elif (
            rule.detection == RESPONSE_URL
            and rule.error_url is not None
            and final_url.rstrip("/").lower() == rule.error_url.rstrip("/").lower()
        ):
            return "not_found"
        return self._map_http_status(response.status_code, final_url)

    def _response_text(self, response: httpx.Response) -> str:
        try:
            return response.text
        except Exception:  # pragma: no cover - undecodable bodies are treated as empty
            return ""

    def _platform_answers_any_handle(self, rule: SiteRule) -> bool:
        """Probe a random, non-existent handle once per platform (false-positive guard)."""
        if not self.false_positive_guard:
            return False
        if rule.platform not in self._unreliable_platforms:
            control_handle = "zq" + secrets.token_hex(6)
            try:
                control = self._classify_response(rule, self._fetch(rule.probe_for(control_handle)))
            except httpx.HTTPError:
                control = "request_error"
            self._unreliable_platforms[rule.platform] = control == "public_match_possible"
        return self._unreliable_platforms[rule.platform]

    def _skip_check(self, pivot: ProfilePivot, status: str, checked_at: str) -> tuple[ProfilePivot, EvidenceRecord]:
        """Record why no request was sent (login-walled platform or impossible handle)."""
        manual = status == "manual_only"
        updated = replace(
            pivot,
            status="manual_review" if manual else "rejected_invalid_handle",
            resolution_status=status,
            checked_at=checked_at,
            http_status_code=None,
            final_url=None,
            confidence="low",
            confidence_scope="http_reachability",
            confidence_score=min(pivot.review_priority_score, 15) if manual else 0,
            review_priority_score=min(pivot.review_priority_score, 15) if manual else 0,
            evidence_strength="weak_inferred" if manual else "none",
            matched_fields=[],
            missing_fields=["deterministic_profile_state"] if manual else ["public_profile"],
            decision_reasons=pivot.decision_reasons
            + [msg("profile.reason.manual_only" if manual else "profile.reason.invalid_handle", platform=pivot.platform)],
            limitations=pivot.limitations + [msg("profile.limitation.ownership")],
        )
        return updated, self._build_evidence(updated, status)

    def simulate_profile_check(
        self,
        pivot: ProfilePivot,
        scenario: str,
    ) -> tuple[ProfilePivot, EvidenceRecord]:
        """Simulate profile checks in a controlled lab-only workflow.

        Real-world note:
        This is intentionally synthetic so you can study classification logic
        without probing real services beyond public pages.
        """
        scenario_map = {
            "found": ("public_match_possible", 200),
            "not-found": ("not_found", 404),
            "ambiguous": ("ambiguous", 302),
            "blocked": ("blocked_by_platform", 403),
            "rate-limited": ("rate_limited", 429),
        }
        status, http_status = scenario_map.get(scenario, ("ambiguous", 200))
        checked_at = datetime.now(UTC).isoformat()
        updated = replace(
            pivot,
            status=self._workflow_status_for_resolution(status),
            resolution_status=status,
            http_status_code=http_status,
            final_url=pivot.profile_url,
            checked_at=checked_at,
            confidence=self._confidence_label(status),
            confidence_scope="synthetic_http_reachability",
            sources=list(dict.fromkeys(pivot.sources + ["lab_simulation"])),
            confidence_score=self._score_resolution_status(status, pivot.review_priority_score),
            review_priority_score=self._score_resolution_status(status, pivot.review_priority_score),
            evidence_strength=self._evidence_strength_for_resolution(status),
            ambiguity_reasons=pivot.ambiguity_reasons + self._ambiguity_reasons_for_resolution(
                status,
                pivot.profile_url,
            ),
            matched_fields=self._matched_fields_for_resolution(status),
            missing_fields=self._missing_fields_for_resolution(status),
            decision_reasons=pivot.decision_reasons
            + self._decision_reasons_for_resolution(status)
            + [msg("profile.note.lab", scenario=scenario)],
            limitations=pivot.limitations + self._limitations_for_resolution(status)
            + [msg("confidence.profile.synthetic_limitation")],
            notes=pivot.notes + [msg("profile.note.lab", scenario=scenario)],
        )
        return updated, self._build_evidence(updated, status, method="lab_public_profile_check")

    def _build_evidence(
        self,
        pivot: ProfilePivot,
        status: str,
        method: str = "public_profile_check",
    ) -> EvidenceRecord:
        """Create a structured evidence record for one public profile check."""
        summary = msg(
            "confidence.profile.synthetic_summary" if method == "lab_public_profile_check" else "profile.evidence.summary",
            platform=pivot.platform,
            handle=pivot.handle,
            status=status,
        )
        observations = (
            msg("confidence.profile.observations", http_status=pivot.http_status_code, final_url=pivot.final_url)
            if pivot.http_status_code is not None
            else None
        )
        return EvidenceRecord(
            title=msg("profile.evidence.title"),
            category="public_profile",
            source=pivot.platform,
            reference=pivot.profile_url,
            collected_at=pivot.checked_at or datetime.now(UTC).isoformat(),
            method=method,
            confidence=pivot.confidence,
            confidence_score=pivot.confidence_score,
            confidence_scope=pivot.confidence_scope,
            sources=list(pivot.sources),
            summary=summary,
            observations=observations,
            evidence_strength=pivot.evidence_strength,
            risk_level=pivot.risk_level,
            decision_reasons=list(pivot.decision_reasons),
            limitations=list(pivot.limitations),
        )

    def _map_http_status(self, http_status: int, final_url: str = "") -> str:
        """Map an HTTP status to a conservative public-profile resolution state."""
        if http_status in {404, 410}:
            return "not_found"
        if http_status in {401, 403}:
            return "blocked_by_platform"
        if http_status == 429:
            return "rate_limited"
        if http_status in {200, 301, 302, 307, 308}:
            if self._looks_like_soft_block_or_search(final_url):
                return "ambiguous"
            return "public_match_possible"
        return "ambiguous"

    def _looks_like_soft_block_or_search(self, final_url: str) -> bool:
        """Detect common final URLs that are not strong public-profile evidence."""
        normalized = final_url.lower()
        ambiguous_markers = (
            "/auth",
            "/challenge",
            "/checkpoint",
            "/consent",
            "/error",
            "/explore",
            "/login",
            "/search",
            "/signin",
            "/unavailable",
        )
        return any(marker in normalized for marker in ambiguous_markers)

    def _score_resolution_status(self, status: str, base_score: int) -> int:
        """Return a conservative review-priority score for a profile resolution."""
        caps = {
            "public_match_possible": 45,
            "not_found": 0,
            "blocked_by_platform": 25,
            "rate_limited": 25,
            "timeout": 20,
            "request_error": 20,
            "ambiguous": 25,
            "manual_only": 15,
            "invalid_handle": 0,
        }
        return max(0, min(caps.get(status, 25), base_score))

    def _confidence_label(self, status: str) -> str:
        """Return a coarse confidence label for a profile resolution status."""
        if status == "public_match_possible":
            return "medium"
        if status in {"ambiguous", "blocked_by_platform", "rate_limited"}:
            return "low"
        return "low"

    def _workflow_status_for_resolution(self, status: str) -> str:
        """Map resolution states to explicit workflow states."""
        mapping = {
            "public_match_possible": "retained_for_manual_review",
            "not_found": "rejected_profile_not_found",
            "blocked_by_platform": "blocked_cannot_determine",
            "rate_limited": "blocked_cannot_determine",
            "timeout": "blocked_cannot_determine",
            "request_error": "blocked_cannot_determine",
            "ambiguous": "ambiguous_requires_review",
        }
        return mapping.get(status, "ambiguous_requires_review")

    def _evidence_strength_for_resolution(self, status: str) -> str:
        """Return evidence strength for a public-profile resolution."""
        if status == "public_match_possible":
            return "weak_public_http"
        return "none" if status == "not_found" else "weak_public_http"

    def _ambiguity_reasons_for_resolution(self, status: str, final_url: str) -> list[str]:
        """Return structured ambiguity reasons for profile checks."""
        if status == "ambiguous":
            if self._looks_like_soft_block_or_search(final_url):
                return ["login_search_or_challenge_redirect"]
            return ["http_success_without_profile_specific_evidence"]
        if status in {"blocked_by_platform", "rate_limited", "timeout", "request_error"}:
            return [status]
        return []

    def _matched_fields_for_resolution(self, status: str) -> list[str]:
        """Return fields that were weakly matched by the public check."""
        if status == "public_match_possible":
            return ["profile_url_resolved"]
        return []

    def _missing_fields_for_resolution(self, status: str) -> list[str]:
        """Return fields still missing after the public check."""
        if status == "public_match_possible":
            return ["independent_identity_correlation"]
        if status == "not_found":
            return ["public_profile"]
        return ["deterministic_profile_state"]

    def _decision_reasons_for_resolution(self, status: str) -> list[str]:
        """Explain the profile resolution decision."""
        mapping = {
            "public_match_possible": [
                msg("profile.reason.resolves"),
                msg("profile.reason.weak_http"),
            ],
            "not_found": [msg("profile.reason.not_found")],
            "blocked_by_platform": [msg("profile.reason.blocked")],
            "rate_limited": [msg("profile.reason.rate_limited")],
            "timeout": [msg("profile.error.timeout")],
            "request_error": [msg("profile.reason.request_error")],
            "ambiguous": [msg("profile.reason.ambiguous")],
        }
        return mapping.get(status, [msg("profile.reason.manual_review")])

    def _limitations_for_resolution(self, status: str) -> list[str]:
        """Explain why profile checks do not confirm identity ownership."""
        limitations = [
            msg("profile.limitation.no_login"),
            msg("profile.limitation.ownership"),
        ]
        if status == "public_match_possible":
            limitations.append(msg("profile.limitation.correlation"))
        return limitations
