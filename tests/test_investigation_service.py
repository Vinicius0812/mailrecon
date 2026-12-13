from mailrecon.core.models import DnsLookupResult, HibpResult, InvestigationInput, ReconResult
from mailrecon.services.investigation_service import InvestigationService


class FakeReconService:
    def analyze_email(self, email: str, progress_callback=None, *, use_hibp=True) -> ReconResult:
        domain = email.rsplit("@", maxsplit=1)[1]
        hibp_status = "breaches_found" if email.startswith("alice") else "no_breaches"
        if not use_hibp:
            hibp_status = "disabled"
        breaches = [{"Name": "ExampleBreach", "Title": "Example Breach"}] if hibp_status == "breaches_found" else []
        return ReconResult(
            email=email,
            domain=domain,
            is_valid=True,
            dns=DnsLookupResult(
                resolves=True,
                a_records=["93.184.216.34"],
                mx_records=["mx.example.com"],
            ),
            hibp=HibpResult(
                queried=use_hibp,
                status=hibp_status,
                breaches=breaches,
            ),
        )


class FakeDnsService:
    def lookup_domain(self, domain: str) -> DnsLookupResult:
        return DnsLookupResult(
            resolves=True,
            a_records=["93.184.216.34"],
            mx_records=["mx.example.com"],
        )


def test_investigation_service_builds_candidates_from_multiple_seeds() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )
    query = InvestigationInput(
        names=["Alice Smith"],
        emails=["alice@example.com"],
        usernames=["asmith"],
        domains=["example.com"],
        organizations=["Example Org"],
        contexts=["osint triage"],
    )

    result = service.investigate(query)

    emails = {candidate.email for candidate in result.candidate_emails}
    assert "alice@example.com" in emails
    assert "asmith@example.com" in emails
    assert "alice.smith@example.com" in emails
    assert result.overall_confidence_score > 0
    assert result.review_priority_score > 0
    assert result.confidence_breakdown
    assert result.confidence_breakdown["email_format_confidence"] == 100
    assert result.confidence_breakdown["profile_existence_confidence"] == 0
    assert result.confidence_breakdown["identity_correlation_confidence"] == 0
    assert all(candidate.sources for candidate in result.candidate_emails)
    assert all(candidate.confidence_score >= 0 for candidate in result.candidate_emails)
    assert result.profile_pivots
    assert all(pivot.confidence_score >= 0 for pivot in result.profile_pivots)
    assert any(pivot.platform == "LinkedIn" for pivot in result.profile_pivots)
    assert result.findings
    assert result.evidences
    assert result.pivot_suggestions
    assert result.limitations


def test_investigation_service_requires_at_least_one_seed() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )

    try:
        service.investigate(InvestigationInput())
    except ValueError as exc:
        assert "Provide at least one seed" in str(exc)
    else:
        raise AssertionError("Expected a ValueError for an empty investigation input.")


def test_investigation_service_rejects_whitespace_only_seeds() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )

    try:
        service.investigate(InvestigationInput(names=["  "], contexts=["\t"]))
    except ValueError as exc:
        assert "Provide at least one seed" in str(exc)
    else:
        raise AssertionError("Expected a ValueError for whitespace-only investigation input.")


def test_investigation_service_masks_invalid_candidate_email() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )
    query = InvestigationInput(candidate_emails=["bad email"])

    result = service.investigate(query)

    assert result.candidate_emails[0].status == "rejected_invalid_format"
    assert result.candidate_emails[0].notes
    assert result.candidate_emails[0].confidence == "low"
    assert result.candidate_emails[0].confidence_scope == "provided_address"
    assert result.confidence_breakdown["email_format_confidence"] == 0


def test_investigation_service_can_simulate_public_profile_checks() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )
    query = InvestigationInput(
        usernames=["asmith"],
        domains=["example.com"],
    )

    result = service.investigate(
        query,
        check_public_profiles=True,
        lab_profile_scenario="found",
    )

    assert result.profile_pivots
    assert all(pivot.resolution_status == "public_match_possible" for pivot in result.profile_pivots)
    assert any(evidence.category == "public_profile" for evidence in result.evidences)
    assert all(pivot.confidence_scope == "synthetic_http_reachability" for pivot in result.profile_pivots)
    assert result.confidence_breakdown["profile_existence_confidence"] == 0
    assert result.confidence_breakdown["identity_correlation_confidence"] == 0


def test_investigation_service_normalizes_usernames_before_building_pivots() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )
    query = InvestigationInput(
        usernames=[" @Alice/../Admin "],
        domains=["example.com"],
    )

    result = service.investigate(query)

    assert any(candidate.email == "alice.admin@example.com" for candidate in result.candidate_emails)
    assert result.profile_pivots
    assert all(pivot.handle == "alice.admin" for pivot in result.profile_pivots)
    assert all("/../" not in pivot.profile_url for pivot in result.profile_pivots)


def test_investigation_service_caps_role_and_disposable_candidates() -> None:
    service = InvestigationService(
        recon_service=FakeReconService(),
        dns_service=FakeDnsService(),
    )
    query = InvestigationInput(emails=["admin@mailinator.com"])

    result = service.investigate(query)

    candidate = result.candidate_emails[0]
    assert candidate.role_account_status == "role_account"
    assert candidate.disposable_status == "disposable"
    assert candidate.review_priority_score <= 25
    assert candidate.risk_level == "high"
    assert candidate.decision_reasons
    assert candidate.limitations


def test_seed_email_gets_gravatar_hash_pivot_without_exposing_address() -> None:
    from mailrecon.core.site_catalog import GRAVATAR_EMAIL_PLATFORM, gravatar_hash

    service = InvestigationService(recon_service=FakeReconService(), dns_service=FakeDnsService())
    result = service.investigate(InvestigationInput(emails=["Alice@Example.com"]))

    gravatar = [pivot for pivot in result.profile_pivots if pivot.platform == GRAVATAR_EMAIL_PLATFORM]
    assert len(gravatar) == 1
    assert gravatar[0].profile_url == f"https://gravatar.com/{gravatar_hash('alice@example.com')}"
    assert "alice" not in gravatar[0].profile_url.lower()


def test_inferred_candidates_do_not_get_email_bound_pivots() -> None:
    from mailrecon.core.site_catalog import GRAVATAR_EMAIL_PLATFORM

    service = InvestigationService(recon_service=FakeReconService(), dns_service=FakeDnsService())
    result = service.investigate(InvestigationInput(usernames=["asmith"], domains=["example.com"]))

    assert not any(pivot.platform == GRAVATAR_EMAIL_PLATFORM for pivot in result.profile_pivots)


def test_platforms_skip_handles_they_do_not_allow() -> None:
    service = InvestigationService(recon_service=FakeReconService(), dns_service=FakeDnsService())
    result = service.investigate(InvestigationInput(usernames=["first.last"]))

    platforms = {pivot.platform for pivot in result.profile_pivots}
    assert "GitHub" not in platforms  # GitHub usernames cannot contain dots
    assert "LinkedIn" in platforms
