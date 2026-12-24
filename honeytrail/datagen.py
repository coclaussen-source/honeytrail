"""Fake customer data, built to look like a real WooCommerce store's database.

Design rules (see DESIGN.md):
  * Nothing here may belong to a real person. Every email address is on a trap
    domain we own, phone numbers use the 555-01XX block reserved for fiction,
    and there are no SSNs or card numbers (a candle shop would not have them).
  * Everything is derived from the master secret with HMAC. The same secret
    always rebuilds the same customers, and nobody can predict them from the
    public code.
  * Three kinds of trap addresses:
      stable   - the 20,000 normal customers; the same in every download
      marker   - 25 customers swapped in per download, unique to that download,
                 so mail to one points at the exact request that took it
      control  - generated the same way but never published anywhere; mail to
                 these measures background spam, the baseline for everything else
"""
import base64
import csv
import hashlib
import hmac
import io
import json
import random
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone

from . import wordlists as W

ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
BCRYPT64 = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_STD64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
WP68_RELEASE = datetime(2025, 4, 15, tzinfo=timezone.utc)  # WordPress 6.8 moved to bcrypt
FIRST_SIGNUP = datetime(2017, 3, 1, tzinfo=timezone.utc)
LAST_SIGNUP = datetime(2025, 10, 31, tzinfo=timezone.utc)


def keyed(secret: str, label: str) -> bytes:
    return hmac.new(secret.encode(), label.encode(), hashlib.sha256).digest()


def rng_for(secret: str, label: str) -> random.Random:
    return random.Random(int.from_bytes(keyed(secret, label), "big"))


# --- WordPress password hashes -------------------------------------------------

def _phpass_encode64(data: bytes, count: int) -> str:
    out, i = [], 0
    while True:
        value = data[i]; i += 1
        out.append(ITOA64[value & 0x3F])
        if i < count:
            value |= data[i] << 8
        out.append(ITOA64[(value >> 6) & 0x3F])
        if i >= count:
            break
        i += 1
        if i < count:
            value |= data[i] << 16
        out.append(ITOA64[(value >> 12) & 0x3F])
        if i >= count:
            break
        i += 1
        out.append(ITOA64[(value >> 18) & 0x3F])
        if i >= count:
            break
    return "".join(out)


def phpass_hash(password: str, salt8: str) -> str:
    """Real WordPress 'portable' hash ($P$B, 8192 rounds of MD5).

    Used only for canary accounts: old WordPress hashes are fast to crack, so a
    weak canary password will actually get cracked, and its later use is a hit.
    """
    count = 1 << ITOA64.index("B")
    pw = password.encode()
    h = hashlib.md5(salt8.encode() + pw).digest()
    for _ in range(count):
        h = hashlib.md5(h + pw).digest()
    return "$P$B" + salt8 + _phpass_encode64(h, 16)


def _bcrypt64(data: bytes) -> str:
    return base64.b64encode(data).decode().rstrip("=").translate(str.maketrans(_STD64, BCRYPT64))


def random_phpass(rng: random.Random) -> str:
    """Correctly shaped $P$ hash that matches no password at all."""
    return "$P$B" + "".join(rng.choice(ITOA64) for _ in range(30))


def random_wp_bcrypt(rng: random.Random) -> str:
    """Correctly shaped WordPress 6.8+ hash ($wp$2y$10$...) that matches no password."""
    salt = _bcrypt64(bytes(rng.getrandbits(8) for _ in range(16)))
    digest = _bcrypt64(bytes(rng.getrandbits(8) for _ in range(23)))
    return "$wp$2y$10$" + salt + digest


# --- People --------------------------------------------------------------------

@dataclass(frozen=True)
class Customer:
    id: int
    first: str
    last: str
    email: str
    login: str
    address: str
    city: str
    state: str
    postcode: str
    phone: str
    registered: datetime
    last_active: datetime
    orders: int
    spent: float
    pass_hash: str
    kind: str = "stable"          # stable | marker
    canary_password: str = ""     # set only on canary accounts


def _local_part(rng, first, last):
    f, l = first.lower(), last.lower()
    style = rng.randrange(7)
    if style == 0:
        return f"{f}.{l}"
    if style == 1:
        return f"{f}{l}"
    if style == 2:
        return f"{f[0]}{l}"
    if style == 3:
        return f"{f}.{l}{rng.randrange(10, 100)}"
    if style == 4:
        return f"{f}{l[0]}{rng.randrange(1, 10000)}"
    if style == 5:
        return f"{f}_{l}{rng.randrange(1960, 2006)}"
    return f"{l}.{f}{rng.randrange(1, 100)}"


def _numbered_local(rng, first, last):
    """Mailbox names with numbers in them.

    Every flood address has to be unique across every download ever made, or a
    hit couldn't be traced to one of them. Plain "emma.hall" would repeat.
    """
    f, l = first.lower(), last.lower()
    style = rng.randrange(6)
    if style == 0:
        return f"{f}.{l}{rng.randrange(100, 100000)}"
    if style == 1:
        return f"{f}{l}{rng.randrange(100, 100000)}"
    if style == 2:
        return f"{f}_{l}{rng.randrange(1000, 100000)}"
    if style == 3:
        return f"{f}{rng.choice('abcdefghjklmnprstw')}{l}{rng.randrange(1000, 10000)}"
    if style == 4:
        return f"{l}.{f}{rng.randrange(1000, 100000)}"
    return f"{f}.{rng.choice('abcdefghjklmnprstw')}.{l}{rng.randrange(1955, 2010)}"


_PHPASS_TR = str.maketrans(_STD64, ITOA64)


def _fast_phpass(rng):
    return "$P$B" + base64.b64encode(rng.randbytes(24)).decode()[:30].translate(_PHPASS_TR)


def _fast_bcrypt(rng):
    return "$wp$2y$10$" + _bcrypt64(rng.randbytes(16)) + _bcrypt64(rng.randbytes(23))


def _person(rng, domains):
    first, last = rng.choice(W.FIRST_NAMES), rng.choice(W.LAST_NAMES)
    return first, last, _local_part(rng, first, last), rng.choice(domains)


def _address(rng):
    city, state, zipc, area = rng.choice(W.CITIES)
    street = f"{rng.randrange(100, 9900)} {rng.choice(W.STREET_NAMES)} {rng.choice(W.STREET_SUFFIXES)}"
    phone = f"({area}) 555-01{rng.randrange(0, 100):02d}"
    return street, city, state, zipc, phone


class Store:
    """The whole fake customer base, built once in memory from the secret."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.domains = cfg.trap_domains
        self.customers: list[Customer] = []
        self.by_email: dict[str, tuple[str, int]] = {}
        self._build_customers()
        self._build_controls()

    # Stable customers --------------------------------------------------------
    def _build_customers(self):
        cfg, n = self.cfg, self.cfg.customers
        span = (LAST_SIGNUP - FIRST_SIGNUP).total_seconds()
        canary_rng = rng_for(cfg.secret, "canary-picks")
        canaries = set(canary_rng.sample(range(n), min(cfg.canary_accounts, n)))
        used_logins = set()
        for i in range(n):
            rng = rng_for(cfg.secret, f"cust:{i}")
            first, last, local, domain = _person(rng, self.domains)
            email = f"{local}@{domain}"
            while email in self.by_email:
                local = f"{local}{rng.randrange(1, 10)}"
                email = f"{local}@{domain}"
            login = local
            while login in used_logins:
                login = f"{login}{rng.randrange(1, 10)}"
            used_logins.add(login)
            street, city, state, zipc, phone = _address(rng)
            registered = FIRST_SIGNUP + timedelta(seconds=span * i / n + rng.uniform(0, 3600 * 6))
            last_active = min(registered + timedelta(days=rng.expovariate(1 / 240)), LAST_SIGNUP + timedelta(days=40))
            orders = 1 + int(rng.expovariate(1 / 2.2))
            spent = round(sum(rng.uniform(18, 96) for _ in range(orders)), 2)
            canary_pw = ""
            if i in canaries:
                canary_pw = f"{rng.choice(W.CANARY_WORDS)}{rng.randrange(1965, 2012)}"
                registered = min(registered, WP68_RELEASE - timedelta(days=30))
                salt = "".join(rng.choice(ITOA64) for _ in range(8))
                pw_hash = phpass_hash(canary_pw, salt)
            elif registered < WP68_RELEASE and rng.random() < 0.8:
                pw_hash = random_phpass(rng)
            else:
                pw_hash = random_wp_bcrypt(rng)
            c = Customer(1001 + i, first, last, email, login, street, city, state, zipc, phone,
                         registered, last_active, orders, spent, pw_hash, "stable", canary_pw)
            self.customers.append(c)
            self.by_email[email] = ("stable", c.id)
        self.canaries = [c for c in self.customers if c.canary_password]
        self.canary_by_password: dict[str, list[Customer]] = {}
        for c in self.canaries:
            self.canary_by_password.setdefault(c.canary_password, []).append(c)

    # Control group -------------------------------------------------------------
    def _build_controls(self):
        self.controls = []
        for j in range(self.cfg.control_addresses):
            rng = rng_for(self.cfg.secret, f"control:{j}")
            # Built the same way as the flood addresses, so the comparison is fair.
            first, last, _, domain = _person(rng, self.domains)
            email = f"{_numbered_local(rng, first, last)}@{domain}"
            while email in self.by_email:
                email = f"{_numbered_local(rng, first, last)}@{domain}"
            self.controls.append(email)
            self.by_email[email] = ("control", j)

    # Flood: brand-new people for every download ---------------------------------
    def flood_for(self, dump_id: str) -> list[Customer]:
        """People who exist in this one download only. Same dump_id -> same people."""
        rng = rng_for(self.cfg.secret, f"flood:{dump_id}")
        n = self.cfg.flood_per_dump
        span = (LAST_SIGNUP - FIRST_SIGNUP).total_seconds()
        seen, out = set(), []
        for i in range(n):
            first, last = rng.choice(W.FIRST_NAMES), rng.choice(W.LAST_NAMES)
            domain = rng.choice(self.domains)
            while True:
                local = _numbered_local(rng, first, last)
                email = f"{local}@{domain}"
                if email not in seen and email not in self.by_email:
                    break
            seen.add(email)
            street, city, state, zipc, phone = _address(rng)
            registered = FIRST_SIGNUP + timedelta(seconds=span * (i + rng.random()) / n)
            last_active = min(registered + timedelta(days=rng.expovariate(1 / 240)), LAST_SIGNUP + timedelta(days=40))
            orders = 1 + int(rng.expovariate(1 / 2.2))
            old = registered < WP68_RELEASE and rng.random() < 0.8
            out.append(Customer(0, first, last, email, local, street, city, state, zipc, phone, registered,
                                last_active, orders, round(orders * rng.uniform(18, 96), 2),
                                _fast_phpass(rng) if old else _fast_bcrypt(rng), "marker"))
        return out

    def rows_for(self, dump_id: str) -> list[Customer]:
        """Everyone in one download: its own new people plus the canary accounts."""
        rows = sorted(self.flood_for(dump_id) + self.canaries, key=lambda c: c.registered)
        return [replace(c, id=1001 + i) for i, c in enumerate(rows)]

    # Decoding ------------------------------------------------------------------
    def classify_email(self, address: str, find_dump=None):
        """Return (kind, detail) for an address we may have planted.

        kind is stable | control | marker | other_ours | foreign.
        find_dump(email) returns the dump_id that held it, or None (state database).
        """
        address = address.strip().lower()
        if "@" not in address:
            return "foreign", None
        domain = address.rsplit("@", 1)[1]
        hit = self.by_email.get(address)
        if hit:
            return hit
        dump_id = find_dump(address) if find_dump else None
        if dump_id:
            return "marker", dump_id
        if domain in [d.lower() for d in self.domains]:
            return "other_ours", None   # guessed address on our domain = dictionary spam
        return "foreign", None


# --- Planted secrets (per download) ------------------------------------------

def planted_secrets(secret: str, dump_id: str) -> dict:
    """Passwords and keys written into the fake .env / wp-config backups.

    Unique per download, so if one is later tried at our login page we know
    exactly which download it came from.
    """
    def tok(label, n, alphabet="abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"):
        r = rng_for(secret, f"secret:{dump_id}:{label}")
        return "".join(r.choice(alphabet) for _ in range(n))
    salts = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_[]{}<>~+=,.;:/?|"
    return {
        "DB_PASSWORD": "Cw" + tok("db", 14) + "!",
        "SMTP_PASSWORD": tok("smtp", 16),
        "WP_ADMIN_RECOVERY": "copperwick-" + tok("rec", 8),
        "AUTH_KEY": tok("auth", 64, salts),
        "SECURE_AUTH_KEY": tok("sauth", 64, salts),
        "LOGGED_IN_KEY": tok("li", 64, salts),
        "NONCE_KEY": tok("nonce", 64, salts),
    }


# --- Renderers -------------------------------------------------------------------

def _sql(v) -> str:
    if isinstance(v, (int, float)):
        return str(v)
    return "'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _dt(d: datetime) -> str:
    return d.strftime("%Y-%m-%d %H:%M:%S")


def render_sql(store: Store, dump_id: str, cfg, rows=None):
    """mysqldump-style backup, streamed in chunks."""
    rows = rows or store.rows_for(dump_id)
    admin_rng = rng_for(cfg.secret, "admins")
    owner_domain = store.domains[0]
    yield ("-- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)\n--\n"
           "-- Host: localhost    Database: copperwick_wp\n"
           "-- ------------------------------------------------------\n"
           "-- Server version\t8.0.36-0ubuntu0.22.04.1\n\n"
           "/*!40101 SET NAMES utf8mb4 */;\nSET FOREIGN_KEY_CHECKS=0;\n\n")
    yield ("DROP TABLE IF EXISTS `wp_options`;\nCREATE TABLE `wp_options` (\n"
           "  `option_id` bigint unsigned NOT NULL AUTO_INCREMENT,\n  `option_name` varchar(191) NOT NULL DEFAULT '',\n"
           "  `option_value` longtext NOT NULL,\n  `autoload` varchar(20) NOT NULL DEFAULT 'yes',\n"
           "  PRIMARY KEY (`option_id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n")
    opts = [(1, "siteurl", cfg.site_url), (2, "home", cfg.site_url), (3, "blogname", cfg.shop_name),
            (6, "admin_email", f"owner@{owner_domain}"), (66, "woocommerce_version", "8.2.1"),
            (91, "db_version", "57155")]
    yield "INSERT INTO `wp_options` VALUES " + ",".join(
        f"({i},{_sql(k)},{_sql(v)},'yes')" for i, k, v in opts) + ";\n\n"

    yield ("DROP TABLE IF EXISTS `wp_users`;\nCREATE TABLE `wp_users` (\n"
           "  `ID` bigint unsigned NOT NULL AUTO_INCREMENT,\n  `user_login` varchar(60) NOT NULL DEFAULT '',\n"
           "  `user_pass` varchar(255) NOT NULL DEFAULT '',\n  `user_nicename` varchar(50) NOT NULL DEFAULT '',\n"
           "  `user_email` varchar(100) NOT NULL DEFAULT '',\n  `user_url` varchar(100) NOT NULL DEFAULT '',\n"
           "  `user_registered` datetime NOT NULL DEFAULT '0000-00-00 00:00:00',\n"
           "  `user_activation_key` varchar(255) NOT NULL DEFAULT '',\n  `user_status` int NOT NULL DEFAULT '0',\n"
           "  `display_name` varchar(250) NOT NULL DEFAULT '',\n  PRIMARY KEY (`ID`)\n"
           ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n")
    admins = [(1, "copperwick", "Copperwick", f"owner@{owner_domain}", "Copperwick Candle Co."),
              (2, "shopmanager", "Shop Manager", f"orders@{owner_domain}", "Shop Manager")]
    yield "INSERT INTO `wp_users` VALUES " + ",".join(
        f"({i},{_sql(lg)},{_sql(random_wp_bcrypt(admin_rng))},{_sql(lg)},{_sql(em)},'',"
        f"'2017-02-11 15:04:22','',0,{_sql(dn)})" for i, lg, _, em, dn in admins) + ";\n"
    for start in range(0, len(rows), 250):
        batch = rows[start:start + 250]
        yield "INSERT INTO `wp_users` VALUES " + ",".join(
            f"({c.id},{_sql(c.login)},{_sql(c.pass_hash)},{_sql(c.login.replace('.', '-'))},{_sql(c.email)},'',"
            f"{_sql(_dt(c.registered))},'',0,{_sql(c.first + ' ' + c.last)})" for c in batch) + ";\n"

    yield ("\nDROP TABLE IF EXISTS `wp_usermeta`;\nCREATE TABLE `wp_usermeta` (\n"
           "  `umeta_id` bigint unsigned NOT NULL AUTO_INCREMENT,\n  `user_id` bigint unsigned NOT NULL DEFAULT '0',\n"
           "  `meta_key` varchar(255) DEFAULT NULL,\n  `meta_value` longtext,\n  PRIMARY KEY (`umeta_id`)\n"
           ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n")
    meta_id = 40000
    for start in range(0, len(rows), 250):
        parts = []
        for c in rows[start:start + 250]:
            for key, val in (("billing_address_1", c.address), ("billing_phone", c.phone)):
                meta_id += 1
                parts.append(f"({meta_id},{c.id},{_sql(key)},{_sql(val)})")
        yield "INSERT INTO `wp_usermeta` VALUES " + ",".join(parts) + ";\n"

    yield ("\nDROP TABLE IF EXISTS `wp_wc_customer_lookup`;\nCREATE TABLE `wp_wc_customer_lookup` (\n"
           "  `customer_id` bigint unsigned NOT NULL AUTO_INCREMENT,\n  `user_id` bigint unsigned DEFAULT NULL,\n"
           "  `username` varchar(60) NOT NULL DEFAULT '',\n  `first_name` varchar(255) NOT NULL,\n"
           "  `last_name` varchar(255) NOT NULL,\n  `email` varchar(100) DEFAULT NULL,\n"
           "  `date_last_active` timestamp NULL DEFAULT NULL,\n  `date_registered` timestamp NULL DEFAULT NULL,\n"
           "  `country` char(2) NOT NULL DEFAULT '',\n  `postcode` varchar(20) NOT NULL DEFAULT '',\n"
           "  `city` varchar(100) NOT NULL DEFAULT '',\n  `state` varchar(100) NOT NULL DEFAULT '',\n"
           "  PRIMARY KEY (`customer_id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n")
    for start in range(0, len(rows), 250):
        batch = rows[start:start + 250]
        yield "INSERT INTO `wp_wc_customer_lookup` VALUES " + ",".join(
            f"({c.id - 1000},{c.id},{_sql(c.login)},{_sql(c.first)},{_sql(c.last)},{_sql(c.email)},"
            f"{_sql(_dt(c.last_active))},{_sql(_dt(c.registered))},'US',{_sql(c.postcode)},{_sql(c.city)},{_sql(c.state)})"
            for c in batch) + ";\n"
    yield "SET FOREIGN_KEY_CHECKS=1;\n-- Dump completed on 2025-11-02  3:14:07\n"


def render_csv(store: Store, dump_id: str, rows=None):
    """WooCommerce customer export, as the fake admin's Export button gives it."""
    rows = rows or store.rows_for(dump_id)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Customer ID", "First Name", "Last Name", "Email", "Phone", "Address 1", "City", "State",
                "Postcode", "Country", "Orders", "Total Spend", "Date Registered", "Last Active"])
    yield buf.getvalue()
    for start in range(0, len(rows), 500):
        buf = io.StringIO()
        w = csv.writer(buf)
        for c in rows[start:start + 500]:
            w.writerow([c.id, c.first, c.last, c.email, c.phone, c.address, c.city, c.state, c.postcode, "US",
                        c.orders, f"{c.spent:.2f}", c.registered.date().isoformat(), c.last_active.date().isoformat()])
        yield buf.getvalue()


def render_api(store: Store, dump_id: str, rows=None):
    """The shop's customer API, answering with everyone at once."""
    rows = rows or store.rows_for(dump_id)
    yield "["
    for i, c in enumerate(rows):
        yield ("," if i else "") + json.dumps({
            "id": c.id, "date_created": c.registered.strftime("%Y-%m-%dT%H:%M:%S"), "email": c.email,
            "first_name": c.first, "last_name": c.last, "role": "customer", "username": c.login,
            "billing": {"address_1": c.address, "city": c.city, "state": c.state, "postcode": c.postcode,
                        "country": "US", "phone": c.phone},
            "orders_count": c.orders, "total_spent": f"{c.spent:.2f}"}, separators=(",", ":"))
    yield "]"


def _csv_chunks(header, rows, line):
    for start in range(0, max(len(rows), 1), 500):
        buf = io.StringIO()
        w = csv.writer(buf)
        if start == 0:
            w.writerow(header)
        for c in rows[start:start + 500]:
            w.writerow(line(c))
        yield buf.getvalue()


def render_newsletter(store: Store, dump_id: str, rows=None):
    """Email-marketing audience export."""
    rows = rows or store.rows_for(dump_id)
    return _csv_chunks(["Email Address", "First Name", "Last Name", "MEMBER_RATING", "OPTIN_TIME", "SOURCE"], rows,
                       lambda c: [c.email, c.first, c.last, 1 + c.orders % 5, _dt(c.registered),
                                  W.MARKETING_SOURCES[c.id % len(W.MARKETING_SOURCES)]])


def render_orders(store: Store, dump_id: str, rows=None):
    """Order history export: one recent order per customer."""
    rows = rows or store.rows_for(dump_id)
    items = ["Cedar & Smoke 8 oz", "Lake Erie Breeze 8 oz", "Cinnamon Orchard 12 oz", "Fresh Linen tin",
             "Pumpkin Spice 12 oz", "Wax melts sampler"]
    return _csv_chunks(["Order ID", "Order Date", "Status", "Customer", "Email", "Phone", "Ship To", "Item",
                        "Order Total", "Payment Method"], rows,
                       lambda c: [50000 + c.id, _dt(c.last_active), "completed", f"{c.first} {c.last}", c.email, c.phone,
                                  f"{c.address}, {c.city}, {c.state} {c.postcode}", items[c.id % 6],
                                  f"{c.spent / c.orders:.2f}", ("Credit card (Stripe)", "PayPal")[c.id % 3 == 0]])
