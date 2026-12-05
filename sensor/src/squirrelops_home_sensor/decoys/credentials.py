"""Credential generator for decoy services.

Generates 7 types of realistic credentials planted across decoy services.
The generator retains optional DNS-hostname fields for legacy data and focused
unit tests, but current product factories always leave them disabled. All
credential values are guaranteed unique within a generator instance.
"""

from __future__ import annotations

import dataclasses
import re
import secrets
import string
from datetime import datetime

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from squirrelops_home_sensor.decoys.profile import EnvTemplate

_RNG = secrets.SystemRandom()


def is_parseable_ssh_key(value: str) -> bool:
    """Recognize usable PEM bait without accessing any real authorization store."""
    try:
        key = serialization.load_pem_private_key(value.encode("utf-8"), password=None)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return False
    return isinstance(key, rsa.RSAPrivateKey)

# Word lists for password generation (adjective + noun pattern)
_ADJECTIVES = [
    "happy", "brave", "quiet", "sharp", "swift", "lucky", "bold", "warm",
    "cool", "dark", "bright", "calm", "wild", "free", "soft", "deep",
    "fast", "slow", "rich", "pure", "rare", "safe", "wise", "keen",
]

_NOUNS = [
    "tiger", "river", "cloud", "stone", "flame", "ocean", "eagle", "cedar",
    "frost", "pearl", "maple", "delta", "prism", "ridge", "coral", "ember",
    "lotus", "haven", "crest", "forge", "grove", "nexus", "pulse", "vault",
]

_SYMBOLS = ["!", "@", "#", "$", "%", "&", "*"]

_USERNAMES = [
    "admin", "deploy", "backup", "jenkins", "ci-bot", "root", "svc-account",
    "dev", "staging", "dbadmin", "ops", "monitor", "scheduler", "automation",
    "build", "release", "infra", "platform", "service", "app",
]

_DB_HOSTS = [
    "db-prod-01.internal", "postgres.local", "mysql-primary.lan",
    "mongo-replica.internal", "redis-cache.local", "db.homelab.net",
]

_DB_NAMES = ["appdb", "production", "main", "homelab", "metrics", "logs"]

_ENV_VAR_TEMPLATES = [
    "DATABASE_URL={db_url}",
    "AWS_ACCESS_KEY_ID={aws_key}",
    "AWS_SECRET_ACCESS_KEY={aws_secret}",
    "API_KEY={api_key}",
    "SECRET_KEY={secret_key}",
    "REDIS_URL={redis_url}",
    "SMTP_PASSWORD={smtp_pass}",
    "GITHUB_TOKEN={gh_token}",
    "SENTRY_DSN=https://{sentry_key}@{sentry_path}",
    "JWT_SECRET={jwt_secret}",
]

# The values every .env shared before templates were drawn per decoy. Callers
# without a template (mimic decoys) still write these.
LEGACY_ENV_TEMPLATE = EnvTemplate(
    header="# Application environment configuration",
    db_user="app",
    db_name="prod",
    redis_url="redis://localhost:6379/0",
    sentry_path="sentry.io/123456",
)

_LEGACY_DATABASE_LINE = re.compile(
    r"^(?P<head>DATABASE_URL=postgresql://)app(?P<middle>:[^@\s]*@[^:/\s]+:5432/)prod$",
    re.MULTILINE,
)
_LEGACY_SENTRY_LINE = re.compile(
    r"^(?P<head>SENTRY_DSN=https://[0-9a-f]{32}@)sentry\.io/123456$",
    re.MULTILINE,
)


def has_legacy_env_template(content: str) -> bool:
    """True for a ``.env`` written with the shared template.

    Every such file starts with the shared header, which no drawn template
    uses, so the test does not mistake a drawn file for a legacy one.
    """
    return content.startswith(f"{LEGACY_ENV_TEMPLATE.header}\n")


def apply_env_template(content: str, template: EnvTemplate) -> str:
    """Replace a legacy ``.env``'s shared values with ``template``'s.

    Variables, secrets, the database host, and line order stay as they were,
    so the result is the file the generator would have written with this
    template. A file that is not legacy is returned unchanged.
    """
    if not has_legacy_env_template(content):
        return content
    legacy = LEGACY_ENV_TEMPLATE
    body = content.removeprefix(f"{legacy.header}\n\n").removeprefix(f"{legacy.header}\n")
    body = _LEGACY_DATABASE_LINE.sub(
        lambda match: (
            f"{match.group('head')}{template.db_user}{match.group('middle')}{template.db_name}"
        ),
        body,
    )
    body = re.sub(
        r"^REDIS_URL=redis://localhost:6379/0$",
        lambda _: f"REDIS_URL={template.redis_url}",
        body,
        flags=re.MULTILINE,
    )
    body = _LEGACY_SENTRY_LINE.sub(
        lambda match: f"{match.group('head')}{template.sentry_path}",
        body,
    )
    if template.header:
        return f"{template.header}\n\n{body}"
    return body


@dataclasses.dataclass(frozen=True)
class GeneratedCredential:
    """A single generated credential for planting in a decoy.

    Attributes:
        credential_type: One of 'password', 'aws_key', 'db_connection',
            'ssh_key', 'ha_token', 'env_file', 'github_pat'.
        credential_value: The credential content (may be multi-line for SSH keys/.env).
        planted_location: Where this credential is served (e.g. 'passwords.txt', '.env').
        canary_hostname: DNS canary hostname, if this credential type triggers DNS
            lookups when used. None for types that don't (DB strings, SSH keys).
        modified_at: When the served file was last written, for a file its
            server dates (the dev server's ``.env``). None until the
            orchestrator draws it.
    """

    credential_type: str
    credential_value: str
    planted_location: str
    canary_hostname: str | None = None
    modified_at: datetime | None = None


class CredentialGenerator:
    """Generates realistic credentials for decoy services.

    Each generator instance tracks emitted values to guarantee uniqueness.

    Parameters
    ----------
    password_filename:
        Filename used as ``planted_location`` for password-type credentials.
    canary_enabled:
        Legacy/internal option for generating DNS hostname metadata. Current
        product factories do not enable it.
    canary_domain:
        The domain suffix used when generating canary hostnames.
        Default ``"canary.local"``.  Only relevant when *canary_enabled* is
        ``True``.
    """

    def __init__(
        self,
        *,
        password_filename: str = "passwords.txt",
        canary_enabled: bool = False,
        canary_domain: str = "canary.local",
    ) -> None:
        self._password_filename = password_filename
        self._canary_enabled = canary_enabled
        self._canary_domain = canary_domain
        self._emitted_values: set[str] = set()
        self._emitted_hostnames: set[str] = set()

    def _ensure_unique(self, value: str) -> str:
        """Raise if value was already emitted, then track it."""
        if value in self._emitted_values:
            raise RuntimeError(f"Duplicate credential value generated: {value!r}")
        self._emitted_values.add(value)
        return value

    # -----------------------------------------------------------------
    # Canary hostname
    # -----------------------------------------------------------------

    def generate_canary_hostname(self) -> str | None:
        """Generate a unique DNS canary hostname, or ``None`` if disabled.

        Returns ``None`` when ``canary_enabled`` is ``False``.
        Format: {32 hex chars}.{canary_domain}
        Uses secrets.token_hex(16) for 32 hex characters.
        """
        if not self._canary_enabled:
            return None
        while True:
            hostname = f"{secrets.token_hex(16)}.{self._canary_domain}"
            if hostname not in self._emitted_hostnames:
                self._emitted_hostnames.add(hostname)
                return hostname

    # -----------------------------------------------------------------
    # passwords.txt (username:password pairs)
    # -----------------------------------------------------------------

    def generate_passwords_file(self) -> list[GeneratedCredential]:
        """Generate 8-12 username:password pairs for passwords.txt.

        Password format: adjective + noun + number(2-4 digits) + symbol.
        """
        count = _RNG.randint(8, 12)
        creds: list[GeneratedCredential] = []
        used_usernames: set[str] = set()

        for _ in range(count):
            # Pick a unique username
            available = [u for u in _USERNAMES if u not in used_usernames]
            if not available:
                # Fallback: append a number
                username = f"user{_RNG.randint(100, 999)}"
            else:
                username = _RNG.choice(available)
            used_usernames.add(username)

            # Generate password: adjective + noun + number + symbol
            adj = _RNG.choice(_ADJECTIVES).capitalize()
            noun = _RNG.choice(_NOUNS).capitalize()
            num = str(_RNG.randint(10, 9999))
            symbol = _RNG.choice(_SYMBOLS)
            password = f"{adj}{noun}{num}{symbol}"

            value = self._ensure_unique(f"{username}:{password}")
            creds.append(GeneratedCredential(
                credential_type="password",
                credential_value=value,
                planted_location=self._password_filename,
            ))

        return creds

    # -----------------------------------------------------------------
    # AWS access key
    # -----------------------------------------------------------------

    def generate_aws_key(self) -> GeneratedCredential:
        """Generate a realistic AWS access key ID.

        Format: AKIA + 16 uppercase alphanumeric characters.
        Gets a canary hostname (AWS key use triggers DNS).
        """
        charset = string.ascii_uppercase + string.digits
        suffix = "".join(secrets.choice(charset) for _ in range(16))
        value = self._ensure_unique(f"AKIA{suffix}")
        return GeneratedCredential(
            credential_type="aws_key",
            credential_value=value,
            planted_location=self._password_filename,
            canary_hostname=self.generate_canary_hostname(),
        )

    # -----------------------------------------------------------------
    # Database connection string
    # -----------------------------------------------------------------

    def generate_db_connection_string(self, db_type: str) -> GeneratedCredential:
        """Generate a realistic database connection string.

        Supported db_type values: postgresql, mysql, mongodb, redis.
        No canary hostname (DB connection strings don't trigger DNS lookups
        to canary domains).
        """
        user = _RNG.choice(["admin", "appuser", "dbuser", "root", "service"])
        password = secrets.token_urlsafe(16)
        host = _RNG.choice(_DB_HOSTS)
        db_name = _RNG.choice(_DB_NAMES)

        port_map = {
            "postgresql": 5432,
            "mysql": 3306,
            "mongodb": 27017,
            "redis": 6379,
        }
        port = port_map.get(db_type, 5432)
        value = self._ensure_unique(f"{db_type}://{user}:{password}@{host}:{port}/{db_name}")

        return GeneratedCredential(
            credential_type="db_connection",
            credential_value=value,
            planted_location=self._password_filename,
        )

    # -----------------------------------------------------------------
    # SSH key
    # -----------------------------------------------------------------

    def generate_ssh_key(self) -> GeneratedCredential:
        """Generate parseable synthetic RSA PEM bait, authorized nowhere.

        Keep the unencrypted legacy PEM presentation. Generating a real key
        does not install its public key on the host, guest, or any service.
        """
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ).decode("ascii").rstrip("\n")
        value = self._ensure_unique(pem)
        return GeneratedCredential(
            credential_type="ssh_key",
            credential_value=value,
            planted_location="id_rsa",
        )

    # -----------------------------------------------------------------
    # Home Assistant long-lived access token
    # -----------------------------------------------------------------

    def generate_ha_token(self) -> GeneratedCredential:
        """Generate a realistic Home Assistant long-lived access token.

        Real HA tokens are 183 characters of base64-like text.
        Gets a canary hostname (HA token use triggers DNS via integrations).
        """
        charset = string.ascii_letters + string.digits + "._-"
        token = "".join(secrets.choice(charset) for _ in range(183))
        value = self._ensure_unique(token)
        return GeneratedCredential(
            credential_type="ha_token",
            credential_value=value,
            planted_location="ha_config",
            canary_hostname=self.generate_canary_hostname(),
        )

    # -----------------------------------------------------------------
    # .env file
    # -----------------------------------------------------------------

    def generate_env_file(
        self,
        *,
        db_host: str | None = None,
        template: EnvTemplate | None = None,
    ) -> GeneratedCredential:
        """Generate a realistic multi-line .env file with API keys.

        Contains a mix of common environment variables with fake secrets.

        With ``db_host`` (a honey name), the file always carries a
        ``DATABASE_URL`` pointing at that host, and the credential records the
        host so a lookup of it can be traced back to this file. ``template``
        gives the file its decoy's own non-secret values. Without either the
        output is unchanged from earlier releases, for callers outside the
        honey-name scope.
        """
        env = template or LEGACY_ENV_TEMPLATE

        def _random_hex(n: int) -> str:
            return secrets.token_hex(n)

        replacements = {
            "{db_url}": (
                f"postgresql://{env.db_user}:{secrets.token_urlsafe(12)}"
                f"@{db_host or 'db.local'}:5432/{env.db_name}"
            ),
            "{aws_key}": f"AKIA{''.join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))}",
            "{aws_secret}": secrets.token_urlsafe(30),
            "{api_key}": f"sk-{_random_hex(24)}",
            "{secret_key}": secrets.token_urlsafe(32),
            "{smtp_pass}": secrets.token_urlsafe(16),
            "{gh_token}": f"ghp_{''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))}",
            "{sentry_key}": _random_hex(16),
            "{jwt_secret}": secrets.token_urlsafe(32),
            "{redis_url}": env.redis_url,
            "{sentry_path}": env.sentry_path,
        }

        # Pick 5-8 env vars
        count = _RNG.randint(5, 8)
        templates = _RNG.sample(_ENV_VAR_TEMPLATES, count)
        database_template = "DATABASE_URL={db_url}"
        if db_host is not None and database_template not in templates:
            # Keep the file's size and order distribution: swap one line out.
            templates[_RNG.randrange(len(templates))] = database_template

        lines = [env.header, ""] if env.header else []
        for tmpl in templates:
            line = tmpl
            for placeholder, val in replacements.items():
                line = line.replace(placeholder, val)
            lines.append(line)

        content = "\n".join(lines)
        value = self._ensure_unique(content)
        return GeneratedCredential(
            credential_type="env_file",
            credential_value=value,
            planted_location=".env",
            canary_hostname=db_host,
        )

    # -----------------------------------------------------------------
    # GitHub Personal Access Token
    # -----------------------------------------------------------------

    def generate_github_pat(self) -> GeneratedCredential:
        """Generate a realistic GitHub personal access token.

        Format: ghp_ + 36 alphanumeric characters.
        Gets a canary hostname (GitHub API calls trigger DNS).
        """
        charset = string.ascii_letters + string.digits
        suffix = "".join(secrets.choice(charset) for _ in range(36))
        value = self._ensure_unique(f"ghp_{suffix}")
        return GeneratedCredential(
            credential_type="github_pat",
            credential_value=value,
            planted_location=self._password_filename,
            canary_hostname=self.generate_canary_hostname(),
        )
