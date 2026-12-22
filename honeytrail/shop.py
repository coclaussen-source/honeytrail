"""The storefront people see: six products, a working cart, and no checkout.

Checkout is switched off on purpose. The shop never asks a visitor for a name,
address or card number, so it can't collect a real person's details.

The cart lives in a plain cookie ("101:2,104:1"). Nothing in it is trusted:
unknown products are dropped, quantities are limited, prices come from here.
"""
PRODUCTS = [
    {"id": 101, "n": 1, "slug": "cedar-smoke", "name": "Cedar & Smoke — 8 oz", "price": 22, "burn": "about 45 hours",
     "text": "A wood-stove evening in a jar. Dry cedar and birch up front, with a little campfire underneath.",
     "notes": "Cedar, birch, soft smoke"},
    {"id": 102, "n": 2, "slug": "lake-erie-breeze", "name": "Lake Erie Breeze — 8 oz", "price": 22,
     "burn": "about 45 hours",
     "text": "Early morning at the marina before the boats go out. Clean, cool and a bit salty, even though we know "
             "the lake isn't.", "notes": "Sea grass, driftwood, bergamot"},
    {"id": 103, "n": 3, "slug": "cinnamon-orchard", "name": "Cinnamon Orchard — 12 oz", "price": 28,
     "burn": "about 65 hours", "text": "Baked apples and cinnamon bark. Our best seller every October.",
     "notes": "Apple, cinnamon, clove"},
    {"id": 104, "n": 4, "slug": "fresh-linen", "name": "Fresh Linen — tin", "price": 14, "burn": "about 20 hours",
     "text": "Sheets off the clothesline. Light enough for a small bathroom or a desk.",
     "notes": "Cotton, white tea, lavender"},
    {"id": 105, "n": 5, "slug": "pumpkin-spice", "name": "Pumpkin Spice — 12 oz", "price": 28,
     "burn": "about 65 hours", "text": "More pumpkin pie than latte. Warm, sweet and gone by Thanksgiving.",
     "notes": "Pumpkin, nutmeg, brown sugar"},
    {"id": 106, "n": 6, "slug": "wax-melts-sampler", "name": "Wax melts sampler", "price": 12,
     "burn": "about 8 hours per melt", "text": "Six melts, one of each house scent. A good way to pick a favorite.",
     "notes": "All six house scents"},
]
BY_ID = {p["id"]: p for p in PRODUCTS}
BY_SLUG = {p["slug"]: p for p in PRODUCTS}
MAX_QTY = 20
COOKIE = "woocommerce_cart_items"


def parse_cart(raw):
    cart = {}
    for part in (raw or "")[:200].split(","):
        pid, _, qty = part.partition(":")
        if pid.isascii() and pid.isdigit() and qty.isascii() and qty.isdigit() and int(pid) in BY_ID:
            q = min(int(qty[:4]), MAX_QTY)
            if q > 0:
                cart[int(pid)] = q
    return cart


def dump_cart(cart):
    return ",".join(f"{p}:{q}" for p, q in cart.items())


def quantity(raw, default=1):
    raw = (raw or "")[:4]
    return min(int(raw), MAX_QTY) if raw.isascii() and raw.isdigit() else default


def cart_lines(cart):
    lines = [{"p": BY_ID[i], "qty": q, "total": BY_ID[i]["price"] * q} for i, q in cart.items()]
    return lines, sum(x["total"] for x in lines)
