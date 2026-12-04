"""Per-platform detection rules for public-profile checks.

Inspired by the site lists used by Mr. Holmes (Lucksi) and Sherlock: an HTTP
status alone is a poor signal because many platforms answer ``200 OK`` for any
path (soft 404) or redirect every visitor to a login wall. Each rule therefore
states *how* a missing profile looks on that platform:

- ``status_code``: a missing profile returns 404/410 (``200`` means found).
- ``message``: the page (or public API probe) contains a known "not found" text.
- ``response_url``: a missing profile redirects to a known URL.
- ``manual_only``: automated checks are unreliable (login wall or soft 404 for
  every handle). MailRecon only builds the link for a human to open.

Only public pages or documented public API endpoints are used. Rules can stop
working when a platform changes its pages; the false-positive guard in
``ProfileCheckService`` catches the most common breakage (a platform that
starts answering "found" for every handle).
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

STATUS_CODE = "status_code"
MESSAGE = "message"
RESPONSE_URL = "response_url"
MANUAL_ONLY = "manual_only"

# A realistic browser identity: several platforms serve error pages or block
# the default "python-httpx" agent, which turned real profiles into "blocked"
# results. Mr. Holmes and Sherlock send browser-like headers too.
BROWSER_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
    "Accept-Language": "en-US,en;q=0.9,pt-BR;q=0.8",
}


@dataclass(frozen=True, slots=True)
class SiteRule:
    """How to build and verify one platform's public profile URL."""

    platform: str
    profile_url: str
    detection: str
    probe_url: str | None = None
    error_markers: tuple[str, ...] = ()
    error_url: str | None = None
    username_regex: str | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)

    def url_for(self, handle: str) -> str:
        return self.profile_url.format(handle)

    def probe_for(self, handle: str) -> str:
        return (self.probe_url or self.profile_url).format(handle)

    def accepts(self, handle: str) -> bool:
        """Return whether the platform allows this handle format at all."""
        return self.username_regex is None or re.fullmatch(self.username_regex, handle) is not None

    @property
    def automated(self) -> bool:
        return self.detection != MANUAL_ONLY


# Order matters only for display: reliable, automatable platforms first.
SITE_RULES: tuple[SiteRule, ...] = (
    SiteRule(
        "GitHub",
        "https://github.com/{}",
        STATUS_CODE,
        username_regex=r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}",
        tags=("programming",),
    ),
    SiteRule(
        "GitLab",
        "https://gitlab.com/{}",
        MESSAGE,
        probe_url="https://gitlab.com/api/v4/users?username={}",
        error_markers=("[]",),
        tags=("programming",),
    ),
    SiteRule("Codeberg", "https://codeberg.org/{}", STATUS_CODE, tags=("programming",)),
    SiteRule(
        "DEV Community",
        "https://dev.to/{}",
        STATUS_CODE,
        username_regex=r"[A-Za-z][A-Za-z0-9_-]*",
        tags=("programming",),
    ),
    SiteRule(
        "Docker Hub",
        "https://hub.docker.com/u/{}",
        STATUS_CODE,
        probe_url="https://hub.docker.com/v2/users/{}/",
        tags=("programming",),
    ),
    SiteRule("Keybase", "https://keybase.io/{}", STATUS_CODE, tags=("identity",)),
    SiteRule("Gravatar", "https://gravatar.com/{}", STATUS_CODE, username_regex=r"[^.]+", tags=("identity",)),
    SiteRule(
        "Telegram",
        "https://t.me/{}",
        MESSAGE,
        error_markers=(
            "<title>Telegram Messenger</title>",
            'If you have <strong>Telegram</strong>, you can contact <a class="tgme_username_link"',
        ),
        username_regex=r"[A-Za-z0-9_]{4,32}",
        tags=("chat",),
    ),
    SiteRule(
        "Reddit",
        "https://www.reddit.com/user/{}",
        MESSAGE,
        error_markers=("Sorry, nobody on Reddit goes by that name.",),
        username_regex=r"[A-Za-z0-9_-]{3,20}",
        tags=("social",),
    ),
    SiteRule(
        "Bluesky",
        "https://bsky.app/profile/{}.bsky.social",
        STATUS_CODE,
        probe_url="https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={}.bsky.social",
        username_regex=r"[A-Za-z0-9-]{3,18}",
        tags=("social",),
    ),
    SiteRule(
        "Chess.com",
        "https://www.chess.com/member/{}",
        MESSAGE,
        probe_url="https://www.chess.com/callback/user/valid?username={}",
        error_markers=("Username is valid",),
        username_regex=r"[A-Za-z0-9_]{3,25}",
        tags=("games",),
    ),
    SiteRule("Lichess", "https://lichess.org/@/{}", STATUS_CODE, tags=("games",)),
    SiteRule(
        "Duolingo",
        "https://www.duolingo.com/profile/{}",
        MESSAGE,
        probe_url="https://www.duolingo.com/2017-06-30/users?username={}",
        error_markers=('{"users":[]}',),
        tags=("education",),
    ),
    # Login walls / soft 404s: a robot cannot tell "exists" from "missing".
    SiteRule("LinkedIn", "https://www.linkedin.com/in/{}/", MANUAL_ONLY, tags=("work",)),
    SiteRule("Instagram", "https://www.instagram.com/{}/", MANUAL_ONLY, tags=("social",)),
    SiteRule("Facebook", "https://www.facebook.com/{}", MANUAL_ONLY, tags=("social",)),
    SiteRule("X", "https://x.com/{}", MANUAL_ONLY, tags=("social",)),
    SiteRule("TikTok", "https://www.tiktok.com/@{}", MANUAL_ONLY, tags=("social",)),
)

_RULES_BY_PLATFORM = {rule.platform.casefold(): rule for rule in SITE_RULES}

# Platform name for the email-bound Gravatar lookup (hash of the address).
GRAVATAR_EMAIL_PLATFORM = "Gravatar (e-mail)"
GRAVATAR_EMAIL_RULE = SiteRule(
    GRAVATAR_EMAIL_PLATFORM,
    "https://gravatar.com/{}",
    STATUS_CODE,
    # d=404 makes Gravatar answer 404 instead of a default picture when no
    # avatar is registered for the hashed address. Public, documented API.
    probe_url="https://gravatar.com/avatar/{}?d=404",
    tags=("identity",),
)
_RULES_BY_PLATFORM[GRAVATAR_EMAIL_PLATFORM.casefold()] = GRAVATAR_EMAIL_RULE


def rule_for(platform: str) -> SiteRule | None:
    """Return the detection rule for a platform name, if one is known."""
    return _RULES_BY_PLATFORM.get(platform.casefold())


def gravatar_hash(email: str) -> str:
    """Gravatar identifies addresses by the SHA-256 of the trimmed, lowercased email."""
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
