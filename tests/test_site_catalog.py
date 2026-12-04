import pytest

from mailrecon.core.site_catalog import (
    MANUAL_ONLY,
    MESSAGE,
    RESPONSE_URL,
    SITE_RULES,
    STATUS_CODE,
    gravatar_hash,
    rule_for,
)


def test_rules_are_unique_and_well_formed():
    names = [rule.platform.casefold() for rule in SITE_RULES]
    assert len(names) == len(set(names))
    for rule in SITE_RULES:
        assert rule.detection in {STATUS_CODE, MESSAGE, RESPONSE_URL, MANUAL_ONLY}
        assert rule.profile_url.startswith("https://") and "{}" in rule.profile_url
        if rule.probe_url:
            assert rule.probe_url.startswith("https://") and "{}" in rule.probe_url
        if rule.detection == MESSAGE:
            assert rule.error_markers
        if rule.detection == RESPONSE_URL:
            assert rule.error_url


@pytest.mark.parametrize(
    ("platform", "handle", "accepted"),
    [("GitHub", "octocat", True), ("GitHub", "first.last", False), ("GitHub", "-bad", False),
     ("Telegram", "abc", False), ("Telegram", "abcd_1", True), ("LinkedIn", "first.last", True)],
)
def test_username_rules(platform, handle, accepted):
    assert rule_for(platform).accepts(handle) is accepted


def test_rule_lookup_is_case_insensitive_and_unknown_is_none():
    assert rule_for("github").platform == "GitHub"
    assert rule_for("Unknown Site") is None


def test_gravatar_hash_normalizes_case_and_spaces():
    assert gravatar_hash(" Alice@Example.com ") == gravatar_hash("alice@example.com")
    assert len(gravatar_hash("alice@example.com")) == 64
