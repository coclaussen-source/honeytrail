"""Settings, read from environment variables.

On the server these come from /etc/honeytrail/env, which the bootstrap script
writes from AWS SSM Parameter Store. Nothing secret is ever committed to git.
"""
import os
from dataclasses import dataclass, field

DEV_SECRET = "dev-only-secret-do-not-use-in-production"


def _list(name, default):
    raw = os.environ.get(name)
    if not raw:
        return default
    return [x.strip() for x in raw.split(",") if x.strip()]


@dataclass
class Config:
    # Master secret. Every fake record, trap address and planted secret is
    # derived from it with HMAC, so the same secret always rebuilds the same
    # data, and someone reading this public code cannot predict any of it.
    secret: str = field(default_factory=lambda: os.environ.get("HT_SECRET", DEV_SECRET))

    # The fake business. Check the name is not a real company before launch.
    shop_name: str = os.environ.get("HT_SHOP_NAME", "Copperwick Candle Co.")
    # Base URL the fake site believes it lives at (the Elastic IP, or a domain).
    site_url: str = os.environ.get("HT_SITE_URL", "http://127.0.0.1:8080").rstrip("/")
    wp_version: str = os.environ.get("HT_WP_VERSION", "6.4.3")

    # Domain(s) you own for trap email addresses. All customer emails use them.
    trap_domains: list = field(default_factory=lambda: _list("HT_TRAP_DOMAINS", ["example.test"]))

    customers: int = int(os.environ.get("HT_CUSTOMERS", "10100"))
    control_addresses: int = int(os.environ.get("HT_CONTROL_ADDRESSES", "2000"))
    # Flood mode: every download holds this many fake people who exist nowhere
    # else, plus the canary accounts below. Small enough that a bot finishes the
    # file in seconds; the daily total depends on the byte cap, not on this.
    flood_per_dump: int = int(os.environ.get("HT_FLOOD_PER_DUMP", "10000"))
    # Most fake customer data generated per day (UTC). 3 GB a day is about 90 GB
    # a month, inside AWS's free 100 GB of outbound transfer.
    daily_bytes: int = int(os.environ.get("HT_DAILY_BYTES", "3000000000"))
    # Customer files one IP can take per day, so one bot can't use up the cap.
    downloads_per_ip: int = int(os.environ.get("HT_DOWNLOADS_PER_IP", "20"))
    canary_accounts: int = int(os.environ.get("HT_CANARY_ACCOUNTS", "100"))

    # Logins that "work". Any username in the first list with any password in
    # the other two gets into the fake admin area. The shop lists "shopmanager"
    # as a user; "shopmanage" is how many bots type it.
    weak_usernames: list = field(default_factory=lambda: _list(
        "HT_WEAK_USERNAMES", ["admin", "copperwick", "shopmanager", "shopmanage"]))
    weak_passwords: list = field(default_factory=lambda: _list(
        "HT_WEAK_PASSWORDS", ["admin123", "Password1", "copperwick2019", "candles123"]))
    # The passwords bots try most. Kept apart from the list above, because trying
    # one of those on the SSH server counts as reuse of a shop password, and
    # everybody tries these.
    common_passwords: list = field(default_factory=lambda: _list("HT_COMMON_PASSWORDS", ["password", "pass", "admin"]))

    # Optional Canarytokens.org AWS key, planted in the fake .env file.
    canary_aws_key_id: str = os.environ.get("HT_CANARY_AWS_KEY_ID", "")
    canary_aws_secret: str = os.environ.get("HT_CANARY_AWS_SECRET", "")
    # Optional secret path that Canarytokens' webhook calls when the key is used.
    canary_webhook_token: str = os.environ.get("HT_CANARY_WEBHOOK_TOKEN", "")

    event_log: str = os.environ.get("HT_EVENT_LOG", "./var/events.jsonl")
    state_db: str = os.environ.get("HT_STATE_DB", "./var/state.sqlite3")
    trust_proxy: bool = os.environ.get("HT_TRUST_PROXY", "0") == "1"
    # A new download from the same IP within this window reuses its dump, so a
    # scanner hammering /.env does not mint thousands of tracker sets.
    dump_reuse_seconds: int = int(os.environ.get("HT_DUMP_REUSE_SECONDS", "3600"))

    @property
    def is_dev_secret(self):
        return self.secret == DEV_SECRET


def load():
    return Config()
