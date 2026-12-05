"""Credential environment names shared by standalone and optional hosts.

``normalize_provider`` and ``provider_vault_env_key`` live here so core
discovery does not import the template package. Unknown providers still
raise :class:`aliaster.errors.TemplateTransitionError`.
"""

from aliaster.errors import TemplateTransitionError

PROVIDER_VAULT_ENV_KEYS: dict[str, str] = {
    "simplelogin": "SIMPLELOGIN_API_KEY",
    "addy": "ADDY_API_KEY",
    "cloudflare": "CLOUDFLARE_API_TOKEN",
}
TRANSPORT_VAULT_ENV_KEYS: dict[str, str] = {
    "gmail": "GMAIL_OAUTH_TOKEN_PATH",
    "graph": "ALIASTER_GRAPH_TOKEN",
    "imap_smtp": "ALIASTER_IMAP_SMTP_PASSWORD",
    "himalaya": "ALIASTER_HIMALAYA_CONFIG",
}
# Secret-bearing file paths and injected secret values.
ENCRYPTED_FILE_VAULT_ENV_NAMES: frozenset[str] = frozenset(
    {
        "GMAIL_OAUTH_TOKEN_PATH",
        "ALIASTER_HIMALAYA_CONFIG",
    }
)
ENCRYPTED_TEXT_VAULT_ENV_NAMES: frozenset[str] = (
    frozenset(PROVIDER_VAULT_ENV_KEYS.values())
    | frozenset({"ALIASTER_GRAPH_TOKEN", "ALIASTER_IMAP_SMTP_PASSWORD"})
)

_PROVIDER_INPUT_ALIASES: dict[str, str] = {
    "simplelogin": "simplelogin",
    "alias.simplelogin": "simplelogin",
    "addy": "addy",
    "addy.io": "addy",
    "alias.addy": "addy",
    "cloudflare": "cloudflare",
    "alias.cloudflare": "cloudflare",
}


def normalize_provider(provider: str) -> str:
    """Accept canonical ids or manifest component ids. Reject unknown names."""
    key = str(provider or "").strip().lower()
    normalized = _PROVIDER_INPUT_ALIASES.get(key)
    if normalized is None:
        raise TemplateTransitionError(
            "provider must be simplelogin, addy, or cloudflare"
        )
    return normalized


def provider_vault_env_key(provider: str) -> str:
    return PROVIDER_VAULT_ENV_KEYS[normalize_provider(provider)]
