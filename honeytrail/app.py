"""The fake WordPress / WooCommerce site.

It looks and answers like a small, badly maintained WordPress shop, but none of
it is real: no PHP, no database, nothing an attacker can actually take over.
Every request is logged; "stolen" data is fake and carries trackers.

Safety rules followed throughout:
  * Nothing the attacker sends is ever executed, saved to disk, or fetched.
    Uploads are hashed and thrown away. pingback URLs are logged, never called.
  * XML is parsed with defusedxml (no entity expansion or external entities).
  * Everything reflected back into a page goes through Jinja's autoescaping.
  * The process runs as a user that the host firewall blocks from making any
    outbound connection (see deploy/nftables.conf).
"""
import gzip
import hashlib
import io
import os
import re
import tarfile
import time
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape

from defusedxml import ElementTree as SafeET
from flask import (Flask, Response, abort, g, redirect, render_template, request, send_from_directory,
                   session)
from werkzeug.middleware.proxy_fix import ProxyFix

from . import attack
from .config import load as load_config
from . import shop
from .datagen import Store, planted_secrets, render_api, render_csv, render_newsletter, render_orders, render_sql
from .eventlog import EventLog, clean, password_fields
from .state import State
from stats.intent import canary_actions

BACKUP_GZ = "/wp-content/uploads/backups/copperwick-db-2025-11-02.sql.gz"
SQL_PATHS = {"/backup.sql", "/db.sql", "/database.sql", "/dump.sql", "/wp-content/backup.sql",
             "/wp-content/uploads/backup.sql", "/copperwick.sql", "/wordpress.sql", "/copperwickcandles.sql",
             "/wp-snapshots/database.sql", "/wp-content/database.sql", "/wp-content/mysql.sql", "/mysql.sql",
             "/backup/backup.sql", "/backups/backup.sql", "/sql/database.sql", "/db/backup.sql", "/dump/dump.sql",
             "/old/backup.sql", "/users.sql", "/data.sql", "/site.sql", "/wp.sql",
             "/wp-content/backup-db/1762053240_-_copperwick.sql"}
# The same database, packed the way people (and backup plugins) leave it lying around.
PACKED_SQL_PATHS = {
    BACKUP_GZ: "gz", "/backup.sql.gz": "gz", "/database.sql.gz": "gz", "/dump.sql.gz": "gz", "/db.sql.gz": "gz",
    "/backup.zip": "zip", "/dump.zip": "zip", "/database.zip": "zip", "/db.zip": "zip", "/site.zip": "zip",
    "/copperwickcandles.zip": "zip", "/wp-content/backup.zip": "zip", "/www.zip": "zip", "/public_html.zip": "zip",
    "/backup.tar.gz": "tgz", "/site.tar.gz": "tgz", "/backup.tar": "tar",
    # Where popular backup plugins keep their files, named the way they name them.
    "/wp-content/updraft/backup_2025-11-02-0314_Copperwick_Candle_Co_3f9a1c7be204-db.gz": "gz",
    "/wp-content/backups/copperwick-2025-11-02.zip": "zip",
    "/wp-content/backups-dup-lite/20251102_copperwick_8d1f3c5ab7e92046_20251102031400_archive.zip": "zip",
}
CSV_PATHS = {
    "/customers.csv": "csv", "/export.csv": "csv", "/users.csv": "csv", "/customer.csv": "csv",
    "/contacts.csv": "csv", "/clients.csv": "csv", "/members.csv": "csv", "/data.csv": "csv",
    "/exports/customers.csv": "csv", "/export/customers.csv": "csv", "/data/customers.csv": "csv",
    "/files/customers.csv": "csv", "/wp-content/uploads/customers.csv": "csv", "/emails.csv": "newsletter",
    "/wp-content/uploads/wc-exports/customer-export-2025-11-02.csv": "csv",
    "/subscribers.csv": "newsletter", "/newsletter.csv": "newsletter",
    "/wp-content/uploads/wc-exports/newsletter-audience-2025-10-28.csv": "newsletter",
    "/orders.csv": "orders",
    "/wp-content/uploads/wc-exports/orders-2025.csv": "orders",
}
PEOPLE_KINDS = {"sql": render_sql, "csv": render_csv, "newsletter": render_newsletter, "orders": render_orders,
                "api": render_api}
# Bots guess far more names than we can list, so any believable backup or export
# name works, in any folder: /old/site-2024.zip, /db_backup.sql.gz, /clients.csv.
# Nonsense names still get a 404, or the shop would obviously be a trap.
_NAME = (r"(?:backups?|bak|db|databases?|dump|mysqldump|mysql|sql|wordpress|wp|site|website|www|web|html|public_html|htdocs|"
         r"shop|store|woocommerce|copperwick(?:-?candles?)?(?:\.com)?|data|users?|customers?|clients?|members?|contacts?|"
         r"emails?|subscribers?|newsletter|orders?|exports?|full|old|new|latest|final|prod|production|live|archive|"
         r"admin|home|root|my|local|list|\d{1,8}(?!\d))")
GUESSED = re.compile(r"^(?:/[\w-]{1,40}){0,4}/" + _NAME + r"(?:[-_. ]?" + _NAME +
                     r"){0,5}\.(sql|csv|bak|sql\.gz|gz|zip|rar|7z|tar|tar\.gz|tgz)$", re.I)
# Names made only of digits are believable when they count or give a date: /1.zip,
# /2024.zip, /2025-11-02.sql. Any other number is somebody testing for a trap.
_NUMBER = re.compile(r"\d|20[12]\d(?:[-_.]?[01]\d(?:[-_.]?[0-3]\d)?)?")
# A .rar or .7z is really a zip inside. Unpackers go by the content, not the name.
PACKED_EXT = {"sql": None, "bak": None, "sql.gz": "gz", "gz": "gz", "zip": "zip", "rar": "zip", "7z": "zip",
              "tar": "tar", "tar.gz": "tgz", "tgz": "tgz"}


def guessed_file(path):
    """(kind, packing) for a believable customer file name, or None."""
    m = GUESSED.match(path) if len(path) <= 200 else None
    if not m:
        return None
    stem = path.rsplit("/", 1)[1][:-len(m.group(1)) - 1]
    if re.fullmatch(r"[\d._ -]+", stem) and not _NUMBER.fullmatch(stem):
        return None
    ext, name = m.group(1).lower(), path.rsplit("/", 1)[1].lower()
    if ext == "csv":
        return ("orders" if "order" in name else "newsletter" if re.search("mail|subscriber|newsletter", name) else "csv"), None
    return "sql", PACKED_EXT[ext]


SECRET_PATHS = {"/.env", "/.env.bak", "/.env.old", "/.env.production", "/.env.local", "/.env.backup", "/.env.prod",
                "/wp-config.php.bak",
                "/wp-config.php.old", "/wp-config.php.save", "/wp-config.php~", "/wp-config.php.orig",
                "/wp-config.bak", "/wp-config.old", "/wp-config.txt", "/wp-config.php.txt"}
BACKUP_DATE = "2025-11-02 03:14"
CUSTOMER_API = "/wc/v3/customers"   # left open "by mistake", and listed in /wp-json/
SQL_SIZE = "4.2M"
# Open folders. Every customer file listed here is really served (tested).
FOLDERS = {
    "/wp-content/uploads/": [("2024/", "2024-12-30 09:12", "-"), ("2025/", "2025-11-01 18:40", "-"),
                             ("backups/", BACKUP_DATE, "-"), ("wc-exports/", "2025-11-02 08:02", "-"),
                             ("customers.csv", "2025-11-02 08:02", "1.4M")],
    "/wp-content/uploads/backups/": [("copperwick-db-2025-11-02.sql.gz", BACKUP_DATE, "1.3M")],
    "/wp-content/uploads/wc-exports/": [("customer-export-2025-11-02.csv", "2025-11-02 08:02", "1.4M"),
                                        ("newsletter-audience-2025-10-28.csv", "2025-10-28 16:20", "805K"),
                                        ("orders-2025.csv", "2025-11-02 08:02", "1.8M")],
    "/wp-snapshots/": [("database.sql", BACKUP_DATE, SQL_SIZE)],
    "/backup/": [("backup.sql", BACKUP_DATE, SQL_SIZE)],
    "/backups/": [("backup.sql", BACKUP_DATE, SQL_SIZE)],
    "/old/": [("backup.sql", BACKUP_DATE, SQL_SIZE)],
    "/sql/": [("database.sql", BACKUP_DATE, SQL_SIZE)],
    "/db/": [("backup.sql", BACKUP_DATE, SQL_SIZE)],
    "/dump/": [("dump.sql", BACKUP_DATE, SQL_SIZE)],
    "/data/": [("customers.csv", "2025-11-02 08:02", "1.4M")],
    "/export/": [("customers.csv", "2025-11-02 08:02", "1.4M")],
    "/exports/": [("customers.csv", "2025-11-02 08:02", "1.4M")],
    "/files/": [("customers.csv", "2025-11-02 08:02", "1.4M")],
    "/wp-content/updraft/": [("backup_2025-11-02-0314_Copperwick_Candle_Co_3f9a1c7be204-db.gz", BACKUP_DATE, "1.3M")],
    "/wp-content/backups/": [("copperwick-2025-11-02.zip", BACKUP_DATE, "1.3M")],
    "/wp-content/backups-dup-lite/": [("20251102_copperwick_8d1f3c5ab7e92046_20251102031400_archive.zip", BACKUP_DATE, "1.3M")],
    "/wp-content/backup-db/": [("1762053240_-_copperwick.sql", BACKUP_DATE, SQL_SIZE)],
}
DEBUG_LOGS = {"/wp-content/debug.log", "/debug.log", "/error_log"}
PACKED_MIME = {"gz": "application/gzip", "tgz": "application/gzip", "zip": "application/zip",
               "tar": "application/x-tar"}
# WordPress calls that carry a username and password, which is all a bot needs to
# test a login. Bots pick many different ones, so every one here checks it.
XMLRPC_BLOGS = {"wp.getUsersBlogs", "metaWeblog.getUsersBlogs", "blogger.getUsersBlogs"}
XMLRPC_UPLOADS = {"wp.uploadFile", "metaWeblog.newMediaObject"}
XMLRPC_LOGINS = XMLRPC_BLOGS | XMLRPC_UPLOADS | {
    "wp.getProfile", "wp.getOptions", "wp.getPosts", "wp.newPost", "wp.getUsers", "wp.getUser", "wp.getAuthors",
    "wp.getCategories", "wp.getTags", "wp.getTaxonomies", "wp.getTerms", "wp.getComments", "wp.getCommentCount",
    "wp.getPages", "wp.getPageList", "wp.getPost", "wp.getPostTypes", "wp.getPostFormats", "wp.getMediaLibrary",
    "blogger.getUserInfo", "metaWeblog.getRecentPosts", "metaWeblog.getCategories", "metaWeblog.getPost",
    "mt.getCategoryList", "mt.getRecentPostTitles"}
MAX_UPLOAD_READ = 2 * 1024 * 1024


def people_span(data, kind):
    """The byte range in which every person in a file appears once, as "start-end".

    Lets the stats work out how many people a cut-off download still held. In a
    SQL dump that is the wp_users table; the later tables repeat the same people.
    """
    if kind != "sql":
        return f"0-{len(data)}"
    return f"{data.index(b'INSERT INTO `wp_users`')}-{data.index(b'DROP TABLE IF EXISTS `wp_usermeta`')}"


def pack(data, how):
    """Compress a dump, dated like the backups in the open folder."""
    if how == "gz":
        return gzip.compress(data, compresslevel=4)
    out = io.BytesIO()
    if how == "zip":
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=4) as z:
            z.writestr(zipfile.ZipInfo("database.sql", (2025, 11, 2, 3, 14, 0)), data, zipfile.ZIP_DEFLATED, 4)
    else:
        with (tarfile.open(fileobj=out, mode="w") if how == "tar" else
              tarfile.open(fileobj=out, mode="w:gz", compresslevel=4)) as t:
            info = tarfile.TarInfo("database.sql")
            info.size, info.mtime = len(data), 1762053240
            t.addfile(info, io.BytesIO(data))
    return out.getvalue()


def create_app(cfg=None):
    cfg = cfg or load_config()
    app = Flask(__name__, static_folder=None)  # no /static route: WordPress has none
    app.config.update(
        SECRET_KEY=hashlib.sha256(("flask-session:" + cfg.secret).encode()).hexdigest(),
        SESSION_COOKIE_NAME="wordpress_logged_in_" + hashlib.md5(cfg.site_url.encode()).hexdigest(),
        SESSION_COOKIE_HTTPONLY=True,
        MAX_CONTENT_LENGTH=MAX_UPLOAD_READ,
    )
    if cfg.trust_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    store = Store(cfg)
    log = EventLog(cfg.event_log)
    state = State(cfg.state_db)
    app.extensions["honeytrail"] = {"cfg": cfg, "store": store, "log": log, "state": state}
    if cfg.is_dev_secret:
        app.logger.warning("Using the development secret. Set HT_SECRET before going live.")

    canary_logins = {}
    for c in store.canaries:
        canary_logins[c.login.lower()] = c
        canary_logins[c.email.lower()] = c
    stable_logins = {c.login.lower() for c in store.customers} | {c.email.lower() for c in store.customers}

    # ---------------------------------------------------------------- helpers
    def ctx():
        return {
            "ip": request.remote_addr,
            "method": request.method,
            "host": clean(request.host, 128),
            "path": clean(request.path, 512),
            "query": clean(request.query_string.decode("latin-1"), 1024),
            "ua": clean(request.headers.get("User-Agent"), 512),
            "referer": clean(request.headers.get("Referer"), 256),
        }

    def tag(*techniques):
        for t in techniques:
            if t not in g.techniques:
                g.techniques.append(t)

    def emit(event, **fields):
        base = ctx()
        base.update(fields)
        return log.write(event, **base)

    def check_credential(username, password, source):
        """Did someone just use something we planted? Each match is a tracker hit."""
        user = (username or "").strip().lower()
        pw = password or ""
        hits = []
        secret_row = state.dump_for_secret(pw) if pw else None
        if secret_row:
            hits.append({"tracker": "planted_secret_reused", "dump_id": secret_row[0], "secret_name": secret_row[1],
                         "confidence": "high"})
        if pw in store.canary_by_password:
            c = canary_logins.get(user)
            if c and c.canary_password == pw:
                hits.append({"tracker": "cracked_canary_password", "customer_id": c.id, "confidence": "high"})
            else:
                hits.append({"tracker": "canary_password_only", "confidence": "low"})
        marker_dump = state.dump_for_marker(user) if "@" in user else None
        if marker_dump:
            hits.append({"tracker": "marker_account_used", "dump_id": marker_dump, "confidence": "high"})
        elif user in stable_logins and not any(h["tracker"] == "cracked_canary_password" for h in hits):
            hits.append({"tracker": "customer_account_used", "confidence": "medium"})
        for h in hits:
            if h.get("dump_id"):
                info = state.dump_info(h["dump_id"])
                if info:
                    h["issued_to_ip"] = info["ip"]
                    h["issued_at"] = datetime.fromtimestamp(info["ts"], timezone.utc).isoformat()
                    h["issued_path"] = info["path"]
            emit("tracker_hit", source=source, username=clean(username, 128), **h)
        return hits

    def is_weak_login(username, password):
        return (username or "").strip().lower() in [u.lower() for u in cfg.weak_usernames] and \
            password in (*cfg.weak_passwords, *cfg.common_passwords)

    def record_login(username, password, source, success):
        planted = bool(password and (state.dump_for_secret(password) or password in store.canary_by_password
                                     or password in cfg.weak_passwords))
        emit("login_attempt", source=source, username=clean(username, 128), success=success,
             **password_fields(cfg.secret, password, planted))

    def issue(kind):
        """Hand out a fake download and remember exactly what was in it."""
        dump_id, new = state.get_or_create_dump(request.remote_addr, kind, request.path, cfg.dump_reuse_seconds)
        fields = {"dump_id": dump_id, "kind": kind, "new_dump": new}
        rows = None
        if kind in PEOPLE_KINDS:
            rows = store.rows_for(dump_id)
            if new:
                state.record_people(dump_id, [c.email for c in rows if c.kind == "marker"])
            fields["rows"] = cfg.flood_per_dump
        if kind == "secrets":
            sec = planted_secrets(cfg.secret, dump_id)
            if new:
                state.record_secrets(dump_id, {k: v for k, v in sec.items() if not k.endswith("_KEY")})
        emit("loot_issued", **fields)
        tag("T1213" if kind in PEOPLE_KINDS else "T1552.001")
        return dump_id, rows

    def people_file(kind, mimetype, packed=None, filename=None):
        """Serve one customer file, unless today's transfer budget is used up."""
        if request.method == "HEAD":
            return Response("", mimetype=mimetype)   # nothing taken, so nothing issued
        total, mine = state.usage_today(request.remote_addr)
        if total >= cfg.daily_bytes or mine >= cfg.downloads_per_ip:
            emit("loot_capped", kind=kind, reason="daily" if total >= cfg.daily_bytes else "per_ip")
            return Response("Service Unavailable", 503, mimetype="text/plain", headers={"Retry-After": "86400"})
        dump_id, rows = issue(kind)
        args = (store, dump_id, cfg, rows) if kind == "sql" else (store, dump_id, rows)
        data = "".join(PEOPLE_KINDS[kind](*args)).encode()
        span = "" if packed else people_span(data, kind)   # half a zip can't be counted
        if packed:
            data = pack(data, packed)
        state.add_usage(request.remote_addr, len(data))
        resp = Response(data, mimetype=mimetype)
        # nginx logs these next to "did the whole file arrive", then hides them.
        resp.headers["X-Ht-People"] = str(cfg.flood_per_dump)
        resp.headers["X-Ht-Dump"] = dump_id
        resp.headers["X-Ht-Span"] = span
        if filename:
            resp.headers["Content-Disposition"] = f"attachment; filename={filename}"
        return resp

    @app.get("/robots.txt")
    def robots():
        # Real robots.txt files leak folders like these all the time. It also keeps
        # honest search engines out, so they aren't counted as thieves.
        return Response("User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n"
                        "Disallow: /wp-content/uploads/\nDisallow: /wp-content/uploads/backups/\n"
                        "Disallow: /wp-content/uploads/wc-exports/\nDisallow: /wp-content/debug.log\n"
                        "Disallow: /wp-json/wc/\nDisallow: /*rest_route=\n"
                        + "".join(f"Disallow: {f}\n" for f in FOLDERS if not f.startswith("/wp-content/uploads/"))
                        + "Disallow: /*.sql\nDisallow: /*.csv\nDisallow: /*.zip\nDisallow: /*.gz\nDisallow: /*.tgz\n"
                        "Disallow: /*.rar\nDisallow: /*.7z\nDisallow: /*.tar\nDisallow: /*.bak\n",
                        mimetype="text/plain")

    # ------------------------------------------------------------ middleware
    @app.before_request
    def start():
        g.t0 = time.time()
        body_preview = ""
        if request.method == "POST" and request.content_length and not request.files:
            try:
                body_preview = request.get_data(cache=True, as_text=True)[:1024]
            except Exception:
                body_preview = ""
        g.body_preview = body_preview
        g.techniques = attack.classify(request.path, request.query_string.decode("latin-1"),
                                       request.headers.get("User-Agent", ""), body_preview)
        for f in request.files.values():
            h, size = hashlib.sha256(), 0
            while chunk := f.stream.read(65536):
                h.update(chunk)
                size += len(chunk)
            name = f.filename or ""
            if name.lower().endswith((".php", ".phtml", ".php5", ".phar", ".zip")):
                tag("T1505.003")
            emit("upload_attempt", filename=clean(name, 200), size=size, sha256=h.hexdigest())

    @app.after_request
    def finish(resp):
        resp.headers["X-Powered-By"] = "PHP/8.1.27"
        resp.headers.setdefault("Link", f'<{cfg.site_url}/wp-json/>; rel="https://api.w.org/"')
        if g.get("skip_log"):
            return resp
        body = g.get("body_preview") or None
        emit("http_request", status=resp.status_code, ms=int((time.time() - g.get("t0", time.time())) * 1000),
             techniques=g.get("techniques") or None,
             body_len=request.content_length, body_preview=clean(body, 1024) if body else None)
        return resp

    @app.errorhandler(404)
    def not_found(_):
        return render_template("404.html", cfg=cfg), 404

    @app.errorhandler(413)
    def too_big(_):
        return render_template("404.html", cfg=cfg), 413

    # --------------------------------------------------------- public pages
    @app.get("/")
    def home():
        if request.args.get("author", "").isdigit():
            tag("T1589")
            slug = {"1": "copperwick", "2": "shopmanager"}.get(request.args["author"])
            return redirect(f"/author/{slug}/", 301) if slug else abort(404)
        if request.args.get("rest_route", "").startswith("/wp/v2/users"):
            return wp_users()
        if request.args.get("rest_route", "").rstrip("/") == CUSTOMER_API:
            return customer_api()
        return storefront("home")

    def storefront(view, title="", p=None):
        """Any storefront page. Handles ?add-to-cart= the way WooCommerce does."""
        cart = shop.parse_cart(request.cookies.get(shop.COOKIE))
        before, added = dict(cart), None
        pid = request.args.get("add-to-cart", "")
        if pid.isascii() and pid.isdigit() and len(pid) < 6 and int(pid) in shop.BY_ID:
            added = shop.BY_ID[int(pid)]
            qty = max(shop.quantity(request.args.get("quantity")), 1)
            cart[added["id"]] = min(cart.get(added["id"], 0) + qty, shop.MAX_QTY)
        if view == "cart":
            gone = request.args.get("remove_item", "")
            cart = {i: shop.quantity(request.args.get(f"qty_{i}"), q) for i, q in cart.items() if str(i) != gone}
            cart = {i: q for i, q in cart.items() if q > 0}
        lines, total = shop.cart_lines(cart)
        html = render_template("store.html", cfg=cfg, view=view, title=title, p=p, products=shop.PRODUCTS, added=added,
                               lines=lines, total=total, count=sum(cart.values()))
        resp = app.make_response(html)
        if cart != before:
            resp.set_cookie(shop.COOKIE, shop.dump_cart(cart), max_age=172800, httponly=True, samesite="Lax")
        return resp

    @app.get("/product/<slug>/")
    def product(slug):
        if slug.isascii() and slug.isdigit() and len(slug) < 3 and 1 <= int(slug) <= len(shop.PRODUCTS):
            return redirect(f"/product/{shop.PRODUCTS[int(slug) - 1]['slug']}/", 301)
        p = shop.BY_SLUG.get(slug)
        return storefront("product", p["name"], p) if p else abort(404)

    @app.get("/cart/")
    def cart_page():
        return storefront("cart", "Cart")

    @app.get("/checkout/")
    def checkout():
        return storefront("checkout", "Checkout")   # no form: never collect a real person's details

    @app.get("/my-account/")
    def my_account():
        return redirect("/wp-login.php", 302)

    @app.get("/shop/")
    def shop_page():
        return storefront("shop", "Shop")

    @app.get("/author/<slug>/")
    def author(slug):
        if slug not in ("copperwick", "shopmanager"):
            abort(404)
        return storefront("author", slug)

    @app.get("/readme.html")
    def readme():
        return render_template("readme.html", cfg=cfg)

    @app.get("/feed/")
    def feed():
        xml = (f'<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>{xml_escape(cfg.shop_name)}'
               f'</title><link>{xml_escape(cfg.site_url)}</link><generator>https://wordpress.org/?v={cfg.wp_version}'
               f'</generator></channel></rss>')
        return Response(xml, mimetype="application/rss+xml")

    @app.get("/wp-content/plugins/woocommerce/readme.txt")
    def woo_readme():
        return Response("=== WooCommerce ===\nContributors: automattic, woocommerce\nRequires at least: 6.2\n"
                        "Tested up to: 6.4\nRequires PHP: 7.4\nStable tag: 8.2.1\nLicense: GPLv3\n",
                        mimetype="text/plain")

    static_dir = os.path.join(os.path.dirname(__file__), "static")

    @app.get("/wp-content/themes/storefront/style.css")
    def theme_css():
        return send_from_directory(static_dir, "storefront.css", mimetype="text/css", max_age=86400)

    @app.get("/wp-content/plugins/woocommerce/assets/css/woocommerce.css")
    @app.get("/wp-admin/css/login.min.css")
    @app.get("/wp-admin/load-styles.php")
    def other_css():
        return Response("/* minified */\n", mimetype="text/css")

    @app.get("/wp-includes/js/jquery/jquery.min.js")
    @app.get("/wp-content/plugins/woocommerce/assets/js/frontend/woocommerce.min.js")
    def stub_js():
        return Response("/*! minified */\n", mimetype="application/javascript")

    @app.route("/wp-config.php", methods=["GET", "POST"])
    def wp_config():
        return Response("", mimetype="text/html")   # PHP runs and prints nothing, like a real site

    # -------------------------------------------------------- REST API / enum
    @app.get("/wp-json/")
    def wp_json():
        return {"name": cfg.shop_name, "description": "Hand-poured soy candles", "url": cfg.site_url,
                "home": cfg.site_url, "namespaces": ["oembed/1.0", "wp/v2", "wc/v3", "wc/store/v1", "wp-site-health/v1"],
                "routes": {r: {"namespace": r[1:].rsplit("/", 1)[0], "methods": ["GET"],
                               "_links": {"self": [{"href": f"{cfg.site_url}/wp-json{r}"}]}}
                           for r in ("/wp/v2/users", CUSTOMER_API)},
                "authentication": {"application-passwords": {"endpoints": {
                    "authorization": f"{cfg.site_url}/wp-admin/authorize-application.php"}}}}

    @app.get("/wp-json/wp/v2/users")
    def wp_users():
        tag("T1589")
        return [{"id": 1, "name": "Copperwick", "url": "", "description": "", "link": f"{cfg.site_url}/author/copperwick/",
                 "slug": "copperwick"},
                {"id": 2, "name": "Shop Manager", "url": "", "description": "",
                 "link": f"{cfg.site_url}/author/shopmanager/", "slug": "shopmanager"}]

    @app.get("/wp-json" + CUSTOMER_API)
    @app.get("/wp-json" + CUSTOMER_API + "/")
    def customer_api():
        page = request.args.get("page", "1")
        if page.isdigit() and int(page[:6]) > 1:
            return Response("[]", mimetype="application/json")   # everyone was on page 1
        return people_file("api", "application/json")

    @app.post("/wp-json/cw-hooks/v1/<token>")
    def canary_webhook(token):
        """Canarytokens calls this when the planted AWS key is used somewhere."""
        if not cfg.canary_webhook_token or token != cfg.canary_webhook_token:
            abort(404)
        g.skip_log = True   # Canarytokens is not a visitor
        data = request.get_json(silent=True) or {}
        if str(data.get("memo", "")).startswith("Congrats!"):
            return {"ok": True}   # the test message sent when a key is created
        emit("tracker_hit", tracker="aws_canary_key_used", confidence="high",
             canary_src_ip=clean(data.get("src_ip"), 64), canary_time=clean(data.get("time"), 64),
             canary_memo=clean(data.get("memo"), 128), canary_info=clean(data.get("additional_data"), 1024),
             canary_actions=canary_actions(data.get("additional_data")))
        return {"ok": True}

    # ------------------------------------------------------------ login
    @app.route("/wp-login.php", methods=["GET", "POST"])
    def wp_login():
        action = request.args.get("action", "login")
        if action == "lostpassword":
            if request.method == "POST":
                emit("password_reset_request", username=clean(request.form.get("user_login"), 128))
                return redirect("/wp-login.php?checkemail=confirm")
            return render_template("login.html", cfg=cfg, lost=True)
        if action == "logout":
            session.clear()
            return redirect("/wp-login.php?loggedout=true")
        if request.method == "GET":
            return render_template("login.html", cfg=cfg, info=request.args.get("checkemail"))
        username, password = request.form.get("log", ""), request.form.get("pwd", "")
        tag("T1110")
        ok = is_weak_login(username, password)
        record_login(username, password, "wp-login", ok)
        check_credential(username, password, "wp-login")
        if ok:
            tag("T1078")
            session["user"] = clean(username, 60)
            emit("login_success", source="wp-login", username=clean(username, 128))
            target = request.form.get("redirect_to") or "/wp-admin/"
            if not target.startswith("/") or target.startswith("//"):
                target = "/wp-admin/"   # no open redirects
            return redirect(target, 302)
        return render_template("login.html", cfg=cfg, error=True, username=username), 200

    # ------------------------------------------------------------ xmlrpc
    def xmlrpc_fault(code, msg):
        return (f'<?xml version="1.0" encoding="UTF-8"?><methodResponse><fault><value><struct>'
                f'<member><name>faultCode</name><value><int>{code}</int></value></member>'
                f'<member><name>faultString</name><value><string>{xml_escape(msg)}</string></value></member>'
                f'</struct></value></fault></methodResponse>')

    def xmlrpc_value(v):
        if isinstance(v, bool):
            return f"<boolean>{int(v)}</boolean>"
        if isinstance(v, int):
            return f"<int>{v}</int>"
        if isinstance(v, dict):
            return "<struct>" + "".join(f"<member><name>{xml_escape(k)}</name><value>{xmlrpc_value(x)}</value></member>"
                                        for k, x in v.items()) + "</struct>"
        if isinstance(v, list):
            return "<array><data>" + "".join(f"<value>{xmlrpc_value(x)}</value>" for x in v) + "</data></array>"
        return f"<string>{xml_escape(str(v))}</string>"

    def xmlrpc_ok(v):
        return (f'<?xml version="1.0" encoding="UTF-8"?><methodResponse><params><param><value>{xmlrpc_value(v)}'
                f'</value></param></params></methodResponse>')

    def param_values(node):
        out = []
        for v in node.findall("./params/param/value") if node.tag == "methodCall" else node:
            out.append(parse_value(v))
        return out

    def parse_value(v):
        if v is None:
            return None
        child = list(v)
        if not child:
            return v.text or ""
        c = child[0]
        if c.tag == "struct":
            return {m.findtext("name"): parse_value(m.find("value")) for m in c.findall("member")}
        if c.tag == "array":
            return [parse_value(x) for x in c.findall("./data/value")]
        return c.text or ""

    def xmlrpc_call(method, params, depth=0):
        """Returns (python result or None, fault tuple or None)."""
        if len(params) == 1 and isinstance(params[0], list) and method != "system.multicall":
            params = params[0]   # WordPress unwraps a lone list, and some bots send one
        if method in XMLRPC_LOGINS:
            if method in ("wp.getUsersBlogs", "metaWeblog.getUsersBlogs") and len(params) >= 2:
                user, pw = str(params[-2] or ""), str(params[-1] or "")
            elif len(params) >= 3:
                user, pw = str(params[1] or ""), str(params[2] or "")
            else:
                return None, (400, "Insufficient arguments passed to this XML-RPC method.")
            tag("T1110")
            ok = is_weak_login(user, pw)
            record_login(user, pw, f"xmlrpc:{method}", ok)
            check_credential(user, pw, f"xmlrpc:{method}")
            if not ok:
                return None, (403, "Incorrect username or password.")
            tag("T1078")
            emit("login_success", source=f"xmlrpc:{method}", username=clean(user, 128))
            if method in XMLRPC_UPLOADS:
                tag("T1505.003")
                emit("upload_attempt", filename=clean(str((params[3] or {}).get("name") if len(params) > 3 and
                                                          isinstance(params[3], dict) else ""), 200),
                     size=None, sha256=None, via="xmlrpc")
                return None, (500, "Could not write file.")
            if method == "wp.newPost":
                return None, (401, "Sorry, you are not allowed to post on this site.")
            if method in ("wp.getUsers", "wp.getAuthors"):
                return [{"user_id": "1", "user_login": "copperwick", "display_name": "Copperwick"},
                        {"user_id": "2", "user_login": "shopmanager", "display_name": "Shop Manager"}], None
            if method in ("wp.getProfile", "wp.getUser", "blogger.getUserInfo"):
                return {"user_id": "1", "username": clean(user, 60), "roles": ["administrator"]}, None
            if method == "wp.getOptions":
                return {"software_version": {"desc": "Software Version", "readonly": True, "value": cfg.wp_version}}, None
            if method not in XMLRPC_BLOGS:
                return [], None
            return [{"isAdmin": True, "url": cfg.site_url + "/", "blogid": "1", "blogName": cfg.shop_name,
                     "xmlrpc": cfg.site_url + "/xmlrpc.php"}], None
        if method == "system.listMethods":
            return ["system.multicall", "system.listMethods", *sorted(XMLRPC_LOGINS), "pingback.ping",
                    "demo.sayHello"], None
        if method == "demo.sayHello":
            return "Hello!", None
        if method == "pingback.ping":
            # Classic reflection / SSRF probe. Log the target, never fetch it.
            emit("pingback_attempt", source_url=clean(str(params[0]) if params else "", 512),
                 target_url=clean(str(params[1]) if len(params) > 1 else "", 512))
            return None, (0, "")
        if method == "system.multicall" and depth == 0:
            results = []
            calls = params[0] if params and isinstance(params[0], list) else []
            emit("xmlrpc_multicall", calls=len(calls))
            for call in calls[:500]:
                if not isinstance(call, dict):
                    continue
                r, fault = xmlrpc_call(str(call.get("methodName", "")), call.get("params") or [], depth + 1)
                results.append({"faultCode": fault[0], "faultString": fault[1]} if fault else [r])
            return results, None
        return None, (-32601, "server error. requested method does not exist.")

    @app.route("/xmlrpc.php", methods=["GET", "POST"])
    def xmlrpc():
        if request.method == "GET":
            return Response("XML-RPC server accepts POST requests only.", mimetype="text/plain")
        try:
            root = SafeET.fromstring(request.get_data(cache=True).lstrip())   # like WordPress
            method = root.findtext("methodName") or ""
            params = param_values(root)
        except Exception:
            return Response(xmlrpc_fault(-32700, "parse error. not well formed"), mimetype="text/xml")
        emit("xmlrpc_call", xml_method=clean(method, 100))
        result, fault = xmlrpc_call(method, params)
        if fault:
            if fault == (0, ""):
                return Response(xmlrpc_fault(0, ""), mimetype="text/xml")
            return Response(xmlrpc_fault(*fault), mimetype="text/xml")
        return Response(xmlrpc_ok(result), mimetype="text/xml")

    # ------------------------------------------------------------ bait files
    @app.route("/<path:anything>", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
    def catch_all(anything):
        path = "/" + anything
        if request.method not in ("GET", "HEAD"):
            abort(404)
        if path in SECRET_PATHS:
            dump_id, _ = issue("secrets")
            sec = planted_secrets(cfg.secret, dump_id)
            tpl = "env.txt" if path.startswith("/.env") else "wp-config.txt"
            body = render_template(tpl, cfg=cfg, s=sec, domain=store.domains[0])
            return Response(body, mimetype="text/plain")
        if path in SQL_PATHS:
            return people_file("sql", "application/sql")
        if path in PACKED_SQL_PATHS:
            how = PACKED_SQL_PATHS[path]
            return people_file("sql", PACKED_MIME[how], packed=how)
        if path in CSV_PATHS:
            return people_file(CSV_PATHS[path], "text/csv")
        if guess := guessed_file(path):
            kind, how = guess
            return people_file(kind, PACKED_MIME[how] if how else "application/sql" if kind == "sql" else "text/csv", packed=how)
        if path in DEBUG_LOGS:
            return Response(render_template("debug-log.txt", cfg=cfg), mimetype="text/plain")
        if path in FOLDERS:
            return render_template("index_of.html", path=path, entries=FOLDERS[path])
        if path + "/" in FOLDERS:
            return redirect(path + "/", 301)
        abort(404)

    # ------------------------------------------------------------ fake admin
    def require_login():
        if not session.get("user"):
            return redirect("/wp-login.php?redirect_to=" + request.full_path.rstrip("?") + "&reauth=1")
        return None

    @app.get("/wp-admin/")
    @app.get("/wp-admin/index.php")
    def admin_home():
        return require_login() or render_template("admin/dashboard.html", cfg=cfg, user=session["user"],
                                                  total=len(store.customers))

    @app.get("/wp-admin/users.php")
    def admin_users():
        if r := require_login():
            return r
        raw = request.args.get("paged", "1")
        pages = max(1, len(store.customers) // 20)
        page = min(max(int(raw), 1), pages) if raw.isdigit() and len(raw) < 7 else 1
        rows = store.customers[(page - 1) * 20: page * 20]
        emit("admin_browse", view="users", page=page)
        return render_template("admin/users.html", cfg=cfg, user=session["user"], rows=rows, page=page,
                               pages=pages, total=len(store.customers))

    @app.get("/wp-admin/admin.php")
    def admin_page():
        if r := require_login():
            return r
        if request.args.get("page") == "wc-customers" and request.args.get("action") == "export":
            return people_file("csv", "text/csv", filename="customer-export-2025-11-02.csv")
        return render_template("admin/customers.html", cfg=cfg, user=session["user"], total=len(store.customers))

    @app.route("/wp-admin/plugin-install.php", methods=["GET", "POST"])
    @app.route("/wp-admin/update.php", methods=["GET", "POST"])
    @app.route("/wp-admin/theme-editor.php", methods=["GET", "POST"])
    @app.route("/wp-admin/plugin-editor.php", methods=["GET", "POST"])
    def admin_dangerous():
        if r := require_login():
            return r
        if request.method == "POST":
            tag("T1505.003")
            emit("admin_code_change_attempt", form_keys=clean(",".join(sorted(request.form.keys())), 200))
            return render_template("admin/message.html", cfg=cfg, user=session["user"],
                                   msg="Installation failed: Could not create directory.")
        return render_template("admin/upload.html", cfg=cfg, user=session["user"])

    @app.route("/wp-admin/<path:rest>", methods=["GET", "POST"])
    def admin_other(rest):
        if r := require_login():
            return r
        if rest == "admin-ajax.php":
            return Response("0", mimetype="text/html")
        return redirect("/wp-admin/")

    return app


app = None


def get_app():
    global app
    if app is None:
        app = create_app()
    return app


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=8080, debug=False)
