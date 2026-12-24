"""Prepare customer lists for the fake SSH server, and note who took them.

Runs in the stats job, which has the master secret. The fake SSH server does not,
so it can only hand out the finished files (honeytrail/cowrie_bait.py).
"""
import os
import re
import secrets as pysecrets
import time

from .cowrie_bait import GIVEN, READY
from .datagen import render_csv

KEEP_READY = 24


def padded(text, size):
    """The same list at an exact size: spaces at line ends, where nobody looks."""
    lines, extra = text.split("\r\n"), size - len(text.encode())
    if not 0 <= extra < len(lines):
        return None
    return "\r\n".join(line + " " if 0 < i <= extra else line for i, line in enumerate(lines))


def top_up(store, folder, keep=KEEP_READY, now=time.time):
    """Fill the folder back up to `keep` lists. Lists given out days ago are removed."""
    ready, given = os.path.join(folder, READY), os.path.join(folder, GIVEN)
    if not (os.path.isdir(ready) and os.path.isdir(given)):
        return 0
    for name in os.listdir(given):
        path = os.path.join(given, name)
        if now() - os.stat(path).st_ctime > 2 * 86400:
            os.remove(path)
    have = [n for n in os.listdir(ready) if n.endswith(".csv")]
    if len(have) >= keep:
        return 0
    sample = "".join(render_csv(store, "size-sample"))
    size = len(sample.encode()) + sample.count("\n") // 2   # room for lists that come out a little longer
    group = os.stat(ready).st_gid
    for name in have:   # left over from older settings
        if os.path.getsize(os.path.join(ready, name)) != size:
            os.remove(os.path.join(ready, name))
    made, need = 0, keep - len([n for n in os.listdir(ready) if n.endswith(".csv")])
    for _ in range(need * 3):
        if made == need:
            break
        dump = pysecrets.token_hex(6)
        text = padded("".join(render_csv(store, dump)), size)
        if text is None:
            continue
        tmp = os.path.join(ready, dump + ".tmp")
        with open(tmp, "w", encoding="utf-8", newline="") as f:
            f.write(text)
        os.chmod(tmp, 0o640)
        try:
            os.chown(tmp, -1, group)
        except PermissionError:
            pass
        os.rename(tmp, os.path.join(ready, f"{dump}.{store.cfg.flood_per_dump}.csv"))
        made += 1
    return made


def record(state, store, dumps_state, opened):
    """Save who took which list, so its people can be traced like any web download."""
    for dump, (ts, ip, path) in opened.items():
        if dump in dumps_state or not re.fullmatch(r"[0-9a-f]{12}", dump):
            continue
        state.add_dump(dump, ts, ip, "csv", "ssh:" + path)
        state.record_people(dump, [c.email for c in store.flood_for(dump)])
        dumps_state[dump] = {"dump_id": dump, "ts": ts, "ip": ip, "kind": "csv", "path": "ssh:" + path}
