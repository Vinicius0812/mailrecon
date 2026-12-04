"""Shared local lists used to classify email addresses without network access."""

ROLE_ACCOUNT_LOCAL_PARTS = frozenset({
    "abuse", "admin", "administrator", "billing", "compras", "comercial", "contact", "contato",
    "financeiro", "help", "hostmaster", "info", "jobs", "marketing", "no-reply", "noreply",
    "office", "postmaster", "rh", "sac", "sales", "security", "suporte", "support", "vendas", "webmaster",
})

# Well-known temporary/disposable inbox providers. Not exhaustive: a domain
# missing from this list is reported as "unknown", never as "not disposable".
DISPOSABLE_DOMAINS = frozenset({
    "10minutemail.com", "10minutemail.net", "burnermail.io", "dispostable.com", "emailfake.com",
    "emailondeck.com", "fakeinbox.com", "getnada.com", "grr.la", "guerrillamail.com",
    "guerrillamail.net", "guerrillamail.org", "inboxkitten.com", "mail.tm", "maildrop.cc",
    "mailinator.com", "mailnesia.com", "mintemail.com", "moakt.com", "mohmal.com",
    "sharklasers.com", "spamgourmet.com", "temp-mail.org", "tempail.com", "tempmail.com",
    "tempmailo.com", "throwawaymail.com", "trashmail.com", "yopmail.com", "yopmail.fr", "yopmail.net",
})
