"""Follow stolen data from the theft to its first use, and pick what is safe to show.

Everything here is published, so it returns only counts, country names, rounded
times and fixed labels. No IP, session ID, exact time or path leaves this file,
and a typed command only when enough different IPs typed the same run of commands.
"""
from collections import Counter, defaultdict
from statistics import median

NETWORKS = {"Data Center/Web Hosting/Transit": "server", "Fixed Line ISP": "home", "Mobile ISP": "phone"}
LOOKING = ("Passwords and secret files", "Customer files and backups")


def first_uses(uses, dumps):
    """Group uses by the thief they trace back to.

    uses: dicts with ts (epoch), ip, tracker, goals, n, and dump_id when a planted
    secret names the exact file. The Amazon key is the same in every file, so that
    one is traced only when one IP both stole a file and used the key.
    Returns {thief ip: {"stolen": epoch, "uses": [use + minutes]}}.
    """
    by_ip = defaultdict(list)
    for d in dumps.values():
        if d["kind"] == "secrets":
            by_ip[d["ip"]].append(d)
    linked = defaultdict(list)
    for u in uses:
        if u.get("dump_id") in dumps:
            d = dumps[u["dump_id"]]
        else:
            before = [d for d in by_ip.get(u["ip"], ()) if d["ts"] <= u["ts"]]
            if u["tracker"] != "aws_canary_key_used" or not before:
                continue
            d = max(before, key=lambda x: x["ts"])
        if u["ts"] >= d["ts"]:
            linked[d["ip"]].append((d, u))
    out = {}
    for ip, pairs in linked.items():
        pairs.sort(key=lambda p: p[1]["ts"])
        stolen = pairs[0][0]["ts"]
        out[ip] = {"stolen": stolen, "kind": pairs[0][0]["kind"],
                   "uses": [{**u, "minutes": (u["ts"] - stolen) / 60} for _, u in pairs]}
    return out


def loop(aim_ips, dumps, uses, spam_addresses, chains):
    looked = set().union(*(aim_ips.get(a, set()) for a in LOOKING)) if aim_ips else set()
    mins = sorted(c["uses"][0]["minutes"] for c in chains.values())
    return {
        "looked_ips": len(looked),
        "took_ips": len({d["ip"] for d in dumps.values()}),
        "used_ips": len({u["ip"] for u in uses}),
        "spam_addresses": spam_addresses,
        "first_use": {"median_minutes": round(median(mins), 1), "matched": len(mins)} if mins else None,
    }


def incident(chains, geo, usage_of, date_of):
    """The one real case that shows the most, told without saying who or exactly when."""
    if not chains:
        return None
    ip, c = max(chains.items(), key=lambda kv: (len({u["tracker"] for u in kv[1]["uses"]}), kv[1]["stolen"]))
    steps = {}
    for u in c["uses"]:
        s = steps.setdefault(u["tracker"], {"what": u["tracker"], "minutes": round(u["minutes"], 1), "uses": 0, "goals": set(),
                                            "from": geo.lookup(u["ip"])["country_name"], "same_ip": u["ip"] == ip})
        s["uses"] += u.get("n", 1)
        s["goals"] |= set(u.get("goals") or ())
    return {"day": date_of(c["stolen"]), "country": geo.lookup(ip)["country_name"], "network": NETWORKS.get(usage_of(ip), "other"),
            "stole": "settings" if c["kind"] == "secrets" else "customers",
            "steps": [{**s, "goals": sorted(s["goals"])} for s in steps.values()][:4]}


def replay(commands_by_ip, min_ips, publish, goal_of, max_len=10):
    """The most telling run of commands that at least min_ips different IPs typed in the same order."""
    runs = defaultdict(set)
    for ip, cmds in commands_by_ip.items():
        for i in range(len(cmds)):
            for n in range(1, min(max_len, len(cmds) - i) + 1):
                runs[tuple(cmds[i:i + n])].add(ip)
    shared = {r: ips for r, ips in runs.items() if len(ips) >= min_ips}
    if not shared:
        return None
    best = max(shared, key=lambda r: (len({g for c in r for g in goal_of(c)}), len(r), len(shared[r]), r))
    return {"ips": len(shared[best]),
            "commands": [{"cmd": publish(c), "goals": goal_of(c)} for c in best]}
