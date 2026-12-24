"""Customer lists inside the fake SSH server.

Runs inside Cowrie, loaded by our output plugin. It never sees the master secret:
the stats job (honeytrail/ssh_lists.py) writes finished lists to a folder, and
this module hands them out, one list per visitor address per hour.

Two events are sent:
  honeytrail.list.opened     someone read a list on the fake machine
  honeytrail.list.delivered  the list reached them. Only what the visitor's own SSH
                             client confirmed is counted, so the total is a minimum.
"""
import os
import re
import time

READY, GIVEN = "ready", "given"
# Where the list shows up. Bots land in a home folder, so it is there first.
LIST_PATHS = [
    "/root/customers.csv", "/home/admin/customers.csv", "/home/ubuntu/customers.csv", "/home/copperwick/customers.csv",
    "/home/pi/customers.csv", "/var/backups/customers.csv", "/opt/backup/customers.csv", "/tmp/customers.csv",
    "/var/www/html/wp-content/uploads/wc-exports/customer-export-2025-11-02.csv",
]
LIST_TIME = 1762070520   # 2025-11-02 08:02 UTC, like the web shop's export
MOTD = b"\nNightly customer export: /root/customers.csv\n\n"


class Pool:
    """Finished lists on disk, named <dump id>.<people>.csv."""

    def __init__(self, folder, daily_bytes=300_000_000, reuse=3600, now=time.time):
        self.folder, self.daily_bytes, self.reuse, self.now = folder, daily_bytes, reuse, now
        self.given = {}          # ip -> (time, file name)
        self.day, self.sent = None, 0

    def ready(self):
        try:
            return sorted(n for n in os.listdir(os.path.join(self.folder, READY)) if n.endswith(".csv"))
        except OSError:
            return []

    def size(self):
        """Every list has the same size, so the size is known before one is picked."""
        for name in self.ready():
            return os.path.getsize(os.path.join(self.folder, READY, name))
        return 0

    def take(self, ip):
        """(dump id, people, contents) for this visitor, or None when there is nothing to give."""
        now = self.now()
        day = int(now // 86400)
        if day != self.day:
            self.day, self.sent = day, 0
        self.given = {k: v for k, v in self.given.items() if now - v[0] < self.reuse}
        if self.sent >= self.daily_bytes:
            return None
        if ip not in self.given:
            for name in self.ready():
                try:   # moving it is what claims it, so no list goes to two visitors
                    os.rename(os.path.join(self.folder, READY, name), os.path.join(self.folder, GIVEN, name))
                except OSError:
                    continue
                self.given[ip] = (now, name)
                break
            else:
                return None
        name = self.given[ip][1]
        try:
            with open(os.path.join(self.folder, GIVEN, name), "rb") as f:
                data = f.read()
        except OSError:
            del self.given[ip]
            return None
        self.sent += len(data)
        dump, people = name.split(".")[:2]
        return dump, int(people), data


def covered(ranges, size):
    """Were all bytes 0..size sent, whatever order they were asked for in?"""
    end = 0
    for start, stop in sorted(r for r in ranges if r[0] < r[1]):   # clients also ask past the end
        if start > end:
            return False
        end = max(end, stop)
    return end >= size


def install(folder):
    """Add the lists to Cowrie's fake machine."""
    from cowrie.commands.cat import Command_cat
    from cowrie.commands.scp import Command_scp
    from cowrie.core import honeyfs
    from cowrie.shell import fs
    from cowrie.shell.filetransfer import CowrieSFTPFile, SFTPServerForCowrieUser
    from cowrie.shell.protocol import HoneyPotBaseProtocol
    from cowrie.ssh.session import HoneyPotSSHSession
    from twisted.conch.ssh.common import getNS
    from twisted.conch.ssh.filetransfer import FileTransferServer

    pool = Pool(folder)
    size = pool.size()
    if not size:
        raise RuntimeError("no customer lists are ready")
    tree = honeyfs.get_tree()   # shared by every session, so this is done once

    def folder_node(path):
        node = tree
        for part in [p for p in path.split("/") if p]:
            child = next((c for c in node[fs.A_CONTENTS] if c[fs.A_NAME] == part), None)
            if child is None:
                child = [part, fs.T_DIR, 0, 0, 4096, 0o40755, LIST_TIME, [], None, None]
                node[fs.A_CONTENTS].append(child)
            if child[fs.A_TYPE] != fs.T_DIR:
                return None
            node = child
        return node

    paths = set()
    for path in LIST_PATHS:
        parent, name = path.rsplit("/", 1)
        node = folder_node(parent)
        if node is not None and all(c[fs.A_NAME] != name for c in node[fs.A_CONTENTS]):
            node[fs.A_CONTENTS].append([name, fs.T_FILE, 0, 0, size, 0o100644, LIST_TIME, [], None, None])
            paths.add(path)
    motd = honeyfs._find(tree, "/etc/motd")
    if motd is not None and isinstance(motd[fs.A_CONTENTS], bytes):
        motd[fs.A_CONTENTS] += MOTD
        motd[fs.A_SIZE] = len(motd[fs.A_CONTENTS])

    def serve(filesystem, transport, events):
        """Let this connection's fake disk read the lists."""
        ip = transport.transport.getPeer().host.removeprefix("::ffff:")

        def read(path):
            got = pool.take(ip)
            if got is None:
                raise fs.FileNotFound
            dump, people, data = got
            if dump not in filesystem.ht_opened:
                events.dispatch("honeytrail.list.opened", "customer list opened", dump=dump, people=people, path=path)
            filesystem.ht_opened[dump] = people
            filesystem.ht_last = (dump, people, len(data))
            return data

        filesystem.ht_opened = getattr(filesystem, "ht_opened", {})
        for path in paths:
            filesystem.generated_files[path] = lambda path=path: read(path)

    def delivered(events, dump, people, via):
        if people > 0:
            events.dispatch("honeytrail.list.delivered", "customer list delivered", dump=dump, people=people, via=via)

    def after(cls, name, extra):
        """Run extra after cls.name. A problem in it never reaches the visitor."""
        original = getattr(cls, name)

        def wrapped(self, *args, **kw):
            out = original(self, *args, **kw)
            try:
                extra(self, *args, **kw)
            except Exception:
                pass
            return out
        setattr(cls, name, wrapped)

    after(HoneyPotBaseProtocol, "connectionMade", lambda self: serve(self.fs, self.getProtoTransport(), self.events))
    after(SFTPServerForCowrieUser, "__init__",
          lambda self, avatar: serve(self.fs, avatar.conn.transport, avatar.conn.transport.events))

    # --- cat over a shell: count what the visitor's client says it consumed ------
    def sent(self):
        if self.pp.targets[1][0] != "terminal":
            return   # piped or saved to a file on the fake machine: nothing left it
        for arg in self.args:
            path = self.fs.resolve_path(arg, self.cwd)
            if path in paths and getattr(self.fs, "ht_last", None):
                dump, people, length = self.fs.ht_last
                channel = self.protocol.terminal.transport.session
                channel.ht_lists = getattr(channel, "ht_lists", {})
                channel.ht_lists.setdefault(dump, [people, length, 0, self.protocol.events])

    def window(self, n):
        # The client opens its window again only for bytes it has taken in.
        for item in getattr(self, "ht_lists", {}).values():
            item[2] += n

    def finish(self, complete):
        lists, self.ht_lists = getattr(self, "ht_lists", {}), {}
        for dump, (people, length, taken, events) in lists.items():
            delivered(events, dump, people if complete else int(people * min(taken / length, 1)), "shell")

    after(Command_cat, "start", sent)

    # Older scp programs run "scp -f file" here, which Cowrie leaves unanswered.
    scp = Command_scp.start

    def scp_start(self):
        wanted = [self.fs.resolve_path(a, self.cwd) for a in self.args if not a.startswith("-")]
        if any(re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", a) for a in self.args) and len(wanted) == 1 and wanted[0] in paths:
            try:
                data = self.fs.file_contents(wanted[0])
            except fs.FileNotFound:
                return scp(self)
            name = wanted[0].rsplit("/", 1)[1]
            self.writeBytes(f"C0644 {len(data)} {name}\n".encode() + data + b"\0")
            sent(self)
            return self.exit()
        return scp(self)

    Command_scp.start = scp_start
    after(HoneyPotSSHSession, "addWindowBytes", window)
    # The client answers our "close" only after everything sent before it.
    after(HoneyPotSSHSession, "closeReceived",
          lambda self: finish(self, self.localClosed and not self.buf and not self._output_dropped))
    after(HoneyPotSSHSession, "closed", lambda self: finish(self, False))

    # --- scp and sftp: every byte was asked for, then the client closed the file --
    def opened(self, server, filename, flags, attrs):
        if server.fs.resolve_path(os.fsdecode(filename), "/") in paths and getattr(server.fs, "ht_last", None):
            self.ht_list, self.ht_ranges = server.fs.ht_last, set()

    def chunk(self, offset, length):
        if getattr(self, "ht_list", None):
            self.ht_ranges.add((offset, min(offset + length, self.ht_list[2])))

    after(CowrieSFTPFile, "__init__", opened)
    after(CowrieSFTPFile, "readChunk", chunk)
    close = FileTransferServer.packet_CLOSE

    def packet_close(self, data):
        try:
            f = self.openFiles.get(getNS(data[4:])[0])
            if getattr(f, "ht_list", None) and covered(f.ht_ranges, f.ht_list[2]):
                delivered(f.sftpserver.fs.events, f.ht_list[0], f.ht_list[1], "sftp")
        except Exception:
            pass   # counting must never break the fake server
        return close(self, data)

    FileTransferServer.packet_CLOSE = packet_close
    return paths
