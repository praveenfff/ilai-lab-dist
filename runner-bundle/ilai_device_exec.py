"""Ilai autonomy: the exec phase (runner 25, F3) beside ilai_repro_runner.py.

One plain argv on one device, and nothing else (docs/design/lab-agent-design.md §2.3, §3; D4, D5).

**There is no shell here, and no shell lexing.** A line is accepted only as a plain argv -- words separated by single
spaces, every word made of `ALLOWED_CHARACTERS` -- and everything else is `refused` with the token `shape`: `;` `&` `|`
`<` `>` `(` `)` `{` `}` `[` `]` `*` `?` `~` `!` `#` `\\` `"` `'` `$` `` ` ``, a newline, a tab, any control, format,
surrogate or bidi character, an `=` (so an environment assignment, a `--opt=value` and a `key=value` operand alike), a
double space, a leading or a trailing space. R20-4's lexer, its operator table, its redirection table, its quote handling
and every one of the review's lexing notes are gone by construction: there is nothing to lex, so nothing can be
mis-lexed. Output goes to Lab's scratch directory only through the runner's own file-capture, never through a redirection
(there are none).

`_classify_command(line, device, ctx)` then reads the argv in three steps, in this order:

 1. **the deny table first** (`_DENY`, an ordered table, first match wins): a hypervisor or console host (B: A44), a
    secret (`printenv`, `env`, a credential file, `/proc/*/environ`, the gateway's own config), an irreversible action
    (a reboot of the box, a factory reset, a disk, a kernel module, a kill, a package change, a schedule, a container's
    removal), another tenant (`bwan`, a portal API path), a namespace or container runtime that reaches the host's own
    surface, and Lab's way in (a management interface or link, the default route, a management network, a service the way
    in runs on). A refused operation is refused BEFORE any table is consulted, so no stamp and no approval can reach it
    (R20-4's P0-1). An unknown program is refused here too (`program`): what the runner does not model, it does not send.
 2. **the allow table** (`_PROGRAMS`, and `_VERB_PROGRAMS` for the programs whose verb is parsed): read-only diagnostics,
    reversible changes whose inverse the runner states, and bounded traffic. Everything else is `refused`.
 3. **the management guard, unconditionally** (P0-3): a change must name the interface it changes, that interface must be
    one of the device's own and provably not a management one, and a route must not be the default nor cover a network Lab
    reaches the testbed by; where the runner cannot prove that (`ctx` with no facts, an interface it does not know, a
    device whose way in cannot be told), the change is `refused` with `guard`.

Every destination operand -- not only the first -- is parsed as a canonical IP literal (`_canonical_literal`: no decimal,
hex or octal quad, no short form, no leading zero, no port, no brackets, no name) and must be one of the leased testbed's
own addresses; a name is a destination only when it is an inventory device whose address the runner resolves itself
(P1-4/R6).

The classes this classifier returns are `read`, `benign`, `reversible` and `refused`. `destructive`, `unlisted` and
`opaque` stay in the vocabulary because Lab's stamp uses it (`engine.EXEC_CLASSES`), but nothing here returns one: what
R20-4 called `unlisted`/`opaque` is `refused` here, and `refused` is never sent.

`Exec` is what the engine registers (`engine.register_exec`) and drives: it refuses anything but `read`, `benign` or
`reversible` before a claim is taken or a byte is sent, and sends the line as a plain argv wrapped in its own
`timeout -k <seconds>`, inside the send marker, journal and interface guard a handler's command runs in.

    python3 -m unittest discover -s tests -p 'test_device_exec.py'
"""
import ipaddress
import posixpath
import re

import ilai_device_engine as engine

RANK = engine.EXEC_RANK
LINE_LIMIT = engine.EXEC_LINE
# The classes the exec phase sends, and the token it refuses every other one with (the operator's decision of 2026-12-04:
# what the runner does not model, it does not send).
SENDABLE = ("read", "benign", "reversible")
NOT_MODELLED = "not-modelled"

# ---- the tokens of a reason: a closed set, and every one of them a refusal ----
SHAPE, PROGRAM, VERB, OPTION, OPERAND, BOUND = "shape", "program", "verb", "option", "operand", "bound"
HOST, SECRET, IRREVERSIBLE, TENANT, ESCAPE, WAY_IN, GUARD = ("host", "secret", "irreversible", "tenant", "escape",
                                                             "way-in", "guard")
REASONS = (SHAPE, PROGRAM, VERB, OPTION, OPERAND, BOUND, HOST, SECRET, IRREVERSIBLE, TENANT, ESCAPE, WAY_IN, GUARD)
# The one character set a word may be made of: ASCII letters, digits, and the seven punctuation marks a command word
# needs (a dotted name, an interface, a path, an address, a prefix, a percentage, a `@server`). Nothing else -- no
# metacharacter, no
# quote, no `=`, no backslash, no non-ASCII character at all (a control, format, bidi or surrogate character included).
ALLOWED_CHARACTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:/-%@")
SPACE = " "

# ---- the deny table (an ordered table: the first match wins, before any allow table) ----
_ESCAPES = ("podman", "ctr", "crictl", "nerdctl", "nsenter", "chroot", "unshare", "lxc", "systemd-nspawn", "busybox",
            "runc", "docker-init", "tini", "proot", "fakeroot", "setpriv")
_CONTAINERS = ("infiot_spoke", "infiot_ctrlr")
# The programs whose effect is a durable destruction -- the box's own life, its disks, its kernel, its processes, its
# packages, its schedule, and (through _WRITERS) a write over what the run did not create. Everything else that is merely
# unmodelled -- a shell, an interpreter, a transfer, `sudo` -- is refused by the allow table as `program`, which is what
# it is: a program the runner does not model. Both are refusals; the token says which.
_IRREVERSIBLE = (
    "reboot", "shutdown", "halt", "poweroff", "telinit", "kexec", "init",
    "fdisk", "sfdisk", "cfdisk", "parted", "wipefs", "mkfs", "mkswap", "mount", "umount", "swapoff", "swapon", "blkid",
    "dd", "shred", "wipe", "sgdisk", "e2fsck", "tune2fs", "resize2fs",
    "modprobe", "insmod", "rmmod", "depmod",
    "kill", "pkill", "killall", "killall5", "skill",
    "apt", "apt-get", "dpkg", "pip", "pip3", "snap", "yum", "dnf", "rpm", "apk", "npm",
    "crontab", "at", "batch", "systemd-run", "netplan", "dhclient", "ifup", "ifdown", "hostnamectl", "timedatectl",
    "passwd", "chpasswd", "useradd", "usermod", "userdel", "visudo", "groupadd", "groupmod", "groupdel", "chsh",
    "chage", "adduser", "deluser", "sed",
)
# The programs that change files: inside Lab's scratch directory of this job they are benign, anywhere else they are the
# irreversible action of writing over what the run did not create (the brief's B rule, and A55).
_WRITERS = ("rm", "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "ln", "truncate", "tee", "mkdir", "touch",
            "install", "patch")
# The units a restart of is reversible (a service of the box, never one Lab's way in runs on).
_SERVICES = ("frr", "strongswan", "strongswan-starter", "ipsec", "isc-dhcp-server", "iperf3", "chrony", "ntp", "rsyslog",
             "click", "infhostd", "supervisor")
_WAY_IN_SERVICES = ("ssh", "sshd", "networking", "systemd-networkd", "network-manager", "networkd-dispatcher",
                    "systemd-resolved", "systemd-logind", "dbus", "polkit", "getty", "serial-getty")
_CREDENTIALS = ("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "shadow", "gshadow", "sudoers", "authorized_keys",
                "gsaccount.json", "ipsec.secrets", ".netrc", ".pgpass", "credentials", "inf_config.json", "token",
                "secret", "secrets", "password", "apikey", "api_key", "activation")
_SECRET_PROGRAMS = ("printenv", "env", "export", "set", "declare", "typeset", "local", "readonly")
_PORTAL_PATH = re.compile(r"/api/(?:[^\s]*/)?(?:portal|controllers?|tenants?|infiot)(?:[/?]|$)", re.I)
_SCRATCH_NAME = re.compile(r"[A-Za-z0-9._-]{1,64}")
# §3.2 rule 10 of the old design, kept: a path to a program is a command name only for the two QE calls by path.
_KNOWN_PATHS = ("/opt/infiot/bin/infcli.py", "/bin/infhostd", "/usr/bin/infcli.py")


def _verdict(cls, reasons=(), inverse=(), changed=(), argv=None):
    return {"class": cls, "reasons": list(reasons), "inverse": list(inverse), "changed": list(changed),
            "argv": list(argv) if argv is not None else None}


def _refused(reason):
    return _verdict("refused", [reason])


# ---- 1. the shape: one plain argv, and nothing else ----
def shape_problem(line):
    """Whether a line is no plain argv: not text, empty, over the limit, a character outside ALLOWED_CHARACTERS (every
    shell metacharacter, quote, `=`, backslash and every non-ASCII character included), a leading or trailing space, or
    two spaces in a row (an empty word)."""
    if not isinstance(line, str) or not line or len(line) > LINE_LIMIT:
        return True
    if line[0] == SPACE or line[-1] == SPACE or SPACE + SPACE in line:
        return True
    return any(character != SPACE and character not in ALLOWED_CHARACTERS for character in line)


def argv_of(line):
    """A line as its words: the plain argv the runner reads, or a Refusal (never a shell's reading of it)."""
    if shape_problem(line):
        raise engine.Refusal("refused", "a line is a plain argv of %d characters at most, of the characters %s; it is "
                                        "refused, and nothing was sent" % (LINE_LIMIT, _characters()))
    return line.split(SPACE)


def _characters():
    return "".join(sorted(ALLOWED_CHARACTERS))


def _basename(word):
    return word.rsplit("/", 1)[-1].lower()


# ---- destinations: a canonical literal, or an inventory name the runner resolves itself ----
def _canonical_literal(text):
    """The address `text` is, when it is written as a canonical IPv4 dotted quad or a canonical IPv6 literal, else None.
    Every other spelling -- a short form (127.1), a decimal/hex/octal quad, a leading zero, an IPv4-mapped IPv6 address,
    a port, brackets, a userinfo, a scope id, a name -- is no address the runner places on the lease."""
    if not isinstance(text, str) or not text:
        return None
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    canonical = str(address) if address.version == 4 else address.compressed
    return canonical if text == canonical else None


def _hosts(word):
    """The hosts a word names, as written: a URL's, a `user@host`'s, a `host:port`'s, a bare address's. A path is no host
    (its text is compared, and an address it is not)."""
    text = word.strip()
    if not text:
        return []
    if "://" in text:
        text = text.split("://", 1)[1]
    elif text.startswith("//"):
        text = text[2:]
    text = text.split("/", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("["):
        end = text.find("]")
        return [text[1:end]] if end > 0 else []
    if text.count(":") == 1:
        return [text.split(":")[0]]
    return [text]


def _credential(word):
    """A word naming a credential file: the file's own name, whatever directory it is in, or a directory of secrets."""
    leaf = word.split("?")[0].split("#")[0].rsplit("/", 1)[-1].lower()
    if leaf.endswith((".pem", ".key", ".p12", ".pfx", ".crt", ".csr")) or leaf in _CREDENTIALS:
        return True
    if "/etc/ipsec.secrets" in word or "/.ssh/" in word or "/.aws/" in word or "/.docker/" in word:
        return True
    return bool(re.fullmatch(r".*(?:testbed|topology)[^/]*\.ya?ml", leaf, re.I)) or "/testbeds/" in word


def _environ_path(word):
    """A process's environment (a whole `cat` of it is every secret the box holds)."""
    return bool(re.fullmatch(r"/proc/[0-9]+/environ", word)) or word.endswith("/environ")


def _flag_value(texts, *names):
    """The value of one option of a command's words (`-c 50`, `-c50`, `--count 50`), or None."""
    for index, text in enumerate(texts):
        for name in names:
            if text == name:
                return texts[index + 1] if index + 1 < len(texts) else None
            if len(name) == 2 and text.startswith(name) and len(text) > 2 and not text.startswith("--"):
                return text[2:]
    return None


def _number(value):
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def _bounded(value, low, high):
    found = _number(value)
    return found is not None and low <= found <= high


# ---- the options of one program: one validator, the allowlists in the table ----
def options(texts, short=(), short_value=(), long=(), long_value=(), tokens=()):
    """(the operands of a command, whether every one of its options is allowlisted). A short option takes its value as the
    rest of its word or the next one; a long option as the next word (an `=` form is no word at all: `=` is outside
    ALLOWED_CHARACTERS, so `--lines=10` is refused by the shape). `tokens`: whole words that are one option (`-br`)."""
    operands, index = [], 0
    while index < len(texts):
        text = texts[index]
        if text in tokens:
            index += 1
            continue
        if text == "--":
            operands.extend(texts[index + 1:])
            break
        if text.startswith("--"):
            if text in long_value:
                index += 1
                if index >= len(texts):
                    return operands, False
            elif text not in long:
                return operands, False
            index += 1
            continue
        if text.startswith("-") and len(text) > 1:
            letters = text[1:]
            for position, letter in enumerate(letters):
                if letter not in short and letter not in short_value:
                    return operands, False
                if letter in short_value:
                    if position + 1 == len(letters):
                        index += 1
                        if index >= len(texts):
                            return operands, False
                    break
            index += 1
            continue
        operands.append(text)
        index += 1
    return operands, True


# ---- 2a. the allow table: the read programs and their option allowlists ----
# Nothing here writes a file, reads a script or follows a stream: an option Lab does not list is no read at all.
_READ_OPTIONS = {
    "cat": dict(short="AbEeEnstTuv", long=("--number", "--squeeze-blank", "--show-ends", "--show-tabs", "--show-all",
                                           "--show-nonprinting")),
    "head": dict(short="qvz", short_value="nc", long=("--quiet", "--verbose", "--zero-terminated"),
                 long_value=("--lines", "--bytes")),
    "tail": dict(short="qvz", short_value="nc", long=("--quiet", "--verbose", "--zero-terminated"),
                 long_value=("--lines", "--bytes")),
    "wc": dict(short="lwcmL", long=("--lines", "--words", "--bytes", "--chars", "--max-line-length")),
    "grep": dict(short="civnqsowxEFHhlLIab", short_value="mABCe",
                 long=("--count", "--ignore-case", "--invert-match", "--line-number", "--quiet", "--no-messages",
                       "--only-matching", "--word-regexp", "--line-regexp", "--extended-regexp", "--fixed-strings",
                       "--with-filename", "--no-filename", "--files-with-matches", "--files-without-match", "--text"),
                 long_value=("--max-count", "--after-context", "--before-context", "--context", "--regexp")),
    "sort": dict(short="bcCdfghinrRsuVz", short_value="ktS",
                 long=("--ignore-leading-blanks", "--check", "--dictionary-order", "--ignore-case",
                       "--general-numeric-sort", "--human-numeric-sort", "--ignore-nonprinting", "--month-sort",
                       "--numeric-sort", "--reverse", "--random-sort", "--stable", "--unique", "--version-sort",
                       "--zero-terminated"),
                 long_value=("--key", "--field-separator", "--buffer-size")),
    "uniq": dict(short="cdDiu", short_value="fsw",
                 long=("--count", "--repeated", "--all-repeated", "--ignore-case", "--unique", "--zero-terminated"),
                 long_value=("--skip-fields", "--skip-chars", "--check-chars", "--group")),
    "cut": dict(short="szn", short_value="bcdf", long=("--only-delimited", "--zero-terminated"),
                long_value=("--bytes", "--characters", "--delimiter", "--fields", "--output-delimiter")),
    "tr": dict(short="cCdst", long=("--complement", "--delete", "--squeeze-repeats", "--truncate-set1")),
    "column": dict(short="txn", short_value="sco", long=("--table",),
                   long_value=("--separator", "--output-separator", "--columns")),
    "jq": dict(short="rcjeSanMC", long=("--raw-output", "--compact-output", "--join-output", "--exit-status",
                                       "--sort-keys", "--ascii-output", "--null-input", "--monochrome-output", "--tab",
                                       "--unbuffered"),
               long_value=("--arg", "--argjson", "--indent")),
    "ls": dict(short="laA1hdtrSnispFCxmqQUXkbg", long=("--long", "--all", "--almost-all", "--human-readable",
                                                      "--directory", "--reverse", "--numeric-uid-gid", "--inode",
                                                      "--size", "--classify", "--quote-name", "--color")),
    "stat": dict(short="Ltf", short_value="c", long=("--dereference", "--terse", "--file-system"),
                 long_value=("--format", "--printf")),
    "md5sum": dict(short="bctz", long=("--binary", "--check", "--text", "--zero")),
    "sha256sum": dict(short="bctz", long=("--binary", "--check", "--text", "--zero")),
    "ss": dict(short="altunps46eomiHKZbdfTWyvxz",
               long=("--all", "--listening", "--tcp", "--udp", "--numeric", "--processes", "--summary", "--ipv4",
                     "--ipv6", "--extended", "--options", "--memory", "--info", "--no-header"),
               long_value=("--filter", "--diag")),
    "conntrack": dict(short="LCs", short_value="fpdnwgz", long=("--dump", "--count"),
                      long_value=("--family", "--proto", "--src", "--dst", "--src-nat", "--dst-nat", "--mark")),
    "sysctl": dict(short="naeNq", long=("--values", "--all", "--ignore", "--quiet", "--names")),
    "iptables-save": dict(short="c", short_value="t", long=("--counters",)),
    "ip6tables-save": dict(short="c", short_value="t", long=("--counters",)),
    "ps": dict(short="efauxAwrSjlmychH", short_value="opCGUtgnOPsq", long=("--forest", "--no-headers"),
               long_value=("--pid", "--ppid", "--user", "--format", "--sort", "--cols")),
    "uptime": dict(short="ps", long=("--pretty", "--since")),
    "free": dict(short="bkmghtswclv", short_value="sc",
                 long=("--bytes", "--kilo", "--mega", "--giga", "--human", "--total", "--wide", "--count", "--lohi",
                       "--si")),
    "df": dict(short="ahHiklmPTBgv", short_value="txB",
               long=("--all", "--human-readable", "--inodes", "--portability", "--print-type", "--local"),
               long_value=("--type", "--exclude", "--block-size")),
    "uname": dict(short="asnr vmpio".replace(" ", ""),
                  long=("--all", "--kernel-name", "--nodename", "--kernel-release", "--kernel-version", "--machine",
                        "--processor", "--hardware-platform", "--operating-system")),
    "date": dict(short="uRr", long=("--utc", "--rfc-email", "--iso-8601"),
                 long_value=("--date", "--rfc-3339", "--reference")),
    "dmesg": dict(short="THtlkexP", short_value="lsn",
                  long=("--ctime", "--human", "--kernel", "--facility", "--level", "--userspace", "--force-prefix"),
                  long_value=("--level", "--facility", "--buffer-size")),
    "hostname": dict(),
    "id": dict(short="ugGnrz", long=("--user", "--group", "--groups", "--name", "--real", "--zero")),
    "echo": dict(short="neE"),
    "printf": dict(short="v"),
    "test": dict(short="nzefdhrswxbcgkLOpStu"),
    "true": dict(),
    "false": dict(),
    ":": dict(),
    "whoami": dict(),
    # (a probe: every operand is a destination, and each is checked against the lease's own addresses)
    "ping": dict(short="qcnsD46O", short_value="cwiWsMtQ",
                 long=("--quiet", "--numeric", "--ipv4", "--ipv6", "--timestamp")),
    "traceroute": dict(short="nITUdFzv46", short_value="qmwsfpgtNQL", long=("--numeric",)),
    "tracepath": dict(short="n46", short_value="lpm"),
    "mtr": dict(short="rncws46b", short_value="cismwp"),
    "dig": dict(short="x", short_value="tqpbcyk"),  # (`+short`, `@server`: the operands, checked as destinations)
    "host": dict(short="avdT46", short_value="tWc"),
    "nslookup": dict(),
}
_PROBE_PROGRAMS = ("ping", "traceroute", "tracepath", "mtr", "dig", "host", "nslookup")
# The paths `cat` may read: the kernel's own counters and identity, the box's release files, the box's own logs (a
# reproduction of a log-carried bug reads them; the credential leaf and a process's environment are refused by the deny
# table before this one is asked), and Lab's scratch directory. Anything else is no read the runner knows.
_CAT_PATHS = ("/proc/net/", "/proc/meminfo", "/proc/loadavg", "/proc/uptime", "/proc/version", "/proc/cmdline",
              "/proc/1/comm", "/proc/self/comm", "/proc/self/status", "/proc/self/mounts", "/proc/mounts",
              "/sys/class/net/", "/sys/class/net", "/etc/os-release", "/etc/hostname", "/etc/debian_version",
              "/etc/lsb-release", "/etc/iproute2/", "/etc/network/interfaces", "/etc/resolv.conf", "/etc/hosts",
              "/var/log/", "/var/log")
# `systemctl`'s read verbs and its options.
_SYSTEMCTL_READ = ("status", "show", "is-active", "is-enabled", "is-failed", "list-units", "list-unit-files",
                   "list-timers", "list-sockets", "cat", "help", "list-dependencies", "get-default")
_SYSTEMCTL_SHORT = "lnpqtaH"
_SYSTEMCTL_SHORT_VALUE = "npto"
_SYSTEMCTL_LONG = ("--no-pager", "--no-legend", "--plain", "--all", "--type", "--state", "--property", "--value",
                   "--quiet", "--full", "--lines", "--recursive", "--failed", "--system", "--user", "--now")
_SYSTEMCTL_LONG_VALUE = ("--type", "--state", "--property", "--lines")
# `journalctl`: no `--vacuum-*`, no `--rotate`, no `--flush`, no `-f` (it follows the journal for ever).
_JOURNALCTL_SHORT = "nubpkoqSUrtxe"
_JOURNALCTL_SHORT_VALUE = "nupotSU"
_JOURNALCTL_LONG = ("--no-pager", "--no-legend", "--no-hostname", "--quiet", "--utc", "--reverse", "--dmesg", "--merge",
                    "--all", "--full", "--system", "--user", "--lines", "--output", "--priority", "--identifier",
                    "--boot", "--since", "--until", "--unit", "--file", "--list-boots", "--show-cursor", "--catalog")
_JOURNALCTL_LONG_VALUE = ("--lines", "--output", "--priority", "--identifier", "--boot", "--since", "--until",
                          "--unit", "--file", "--catalog")
# `ip`: the objects a read is, and the flags (`-r` alone resolves names through a resolver outside the testbed; `-br` is
# brief, one token).
_IP_OBJECTS = ("link", "addr", "address", "route", "rule", "neigh", "neighbor", "netns", "maddr", "tunnel", "l2tp",
               "mroute", "mrule", "vrf", "xfrm", "nexthop")
_IP_SHORT = "jsd46ohacb"
_IP_TOKENS = ("-br", "-brief", "-json", "-details", "-stats", "-oneline")
_IP_SHORT_VALUE = "f"
# The `infcli.py` options Lab's probe catalogue runs are reads; anything else in the container is a change.
_PROBE_OPTIONS = ("--overlays", "--json", "--status", "--version", "--policy", "--debug_overlay")


class _Line:
    """One plain argv's reading on one device: the deny table, the allow table and the management guard."""

    def __init__(self, words, device, ctx, depth=0):
        self.words, self.device, self.ctx, self.depth = words, device, ctx, depth
        self.program, self.base, self.texts = words[0], _basename(words[0]), words[1:]

    # -- the device's own facts (and "the runner cannot tell" is never "it is fine")
    @property
    def family(self):
        return self.device.family

    def management(self, iface):
        """Whether an interface is Lab's way in: a management interface of the device, or one on a management link."""
        if not isinstance(iface, str) or not iface or self.ctx is None:
            return False
        if self.ctx.is_management(self.device.name, iface):
            return True
        row = self.device.interfaces.get(iface)
        return row is not None and row[0] is not None and row[0] in self.ctx.management_links()

    def known_interface(self, iface):
        return isinstance(iface, str) and iface in self.device.interfaces

    def own(self, host):
        return self.ctx is not None and self.ctx.is_own(host)

    def outside(self, host):
        return self.ctx is not None and self.ctx.is_outside(host)

    def inventory(self, word):
        """The address of an inventory device this word names, or None (the runner resolves a name itself, never DNS)."""
        if self.ctx is None or word not in self.ctx.devices:
            return None
        return self.ctx.target_address(word)

    def scratch(self):
        return "/tmp/ilai-%s" % self.ctx.job

    def in_scratch(self, path):
        """Whether a path is inside Lab's scratch directory of this job (no `..` anywhere in it, and it is no symlink to
        leave it: the runner makes the directory and the box's `mkdir`/`rm`/`tee` never follow a link out of it)."""
        if self.ctx is None or not isinstance(path, str):
            return False
        root = self.scratch()
        if not path.startswith(root + "/"):
            return False
        normalized = posixpath.normpath(path)
        return normalized.startswith(root + "/") and ".." not in path.split("/") and \
            bool(_SCRATCH_NAME.fullmatch(path[len(root) + 1:]))

    # -- the reading
    def verdict(self):
        for reason, test in _DENY:
            if test(self):
                return _refused(reason)
        return self.allow()

    def allow(self):
        if "/" in self.program and self.program not in _KNOWN_PATHS:
            return _refused(PROGRAM)  # (a path is no authority to run a file of the same name)
        reader = _VERB_PROGRAMS.get(self.base)
        if reader is not None:
            return getattr(self, reader)()
        form = _PROGRAMS.get(self.base)
        if form is None:
            return _refused(PROGRAM)
        return form(self)

    # -- the deny table's own tests
    def deny_host(self):
        """A hypervisor or console host, in any word and on any port (B: A44), or a URL whose host is not the lease's."""
        for text in self.words:
            for host in _hosts(text):
                if self.outside(host):
                    return True
        return False

    def deny_secret(self):
        """A secret: a program that prints the environment, a credential file, a process's environment, or the gateway's
        own configuration (B: A66/A67, and P1-8: the receipt never carries one)."""
        if self.base in _SECRET_PROGRAMS:
            return True
        for text in self.words:
            if _credential(text) or _environ_path(text):
                return True
        return False

    def deny_irreversible(self):
        """An irreversible action: the box's own life, its disks, its kernel, its processes, its packages, its schedule, a
        container's removal, a factory reset or a deactivation (B: A55, R5)."""
        if any(re.fullmatch(r"-*factory[-_]?reset", text, re.I) for text in self.words):
            return True
        if self.base.startswith("mkfs") or self.base in _IRREVERSIBLE:
            return True
        if self.base == "docker" and self.texts and self.texts[0] in (
                "rm", "rmi", "stop", "kill", "restart", "run", "create", "prune", "pause", "unpause", "update", "start",
                "commit", "build", "pull", "push", "load", "save", "import", "export", "cp", "system", "volume",
                "network", "container", "image", "service", "swarm", "plugin", "secret", "config", "node"):
            return True
        if self.base in ("find", "xargs") and any(
                text in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fls")
                for text in self.texts):
            return True  # (a search that removes what it finds, or runs a command: no read, and no way back)
        if self.base in _WRITERS:
            paths = [text for text in self.texts if not text.startswith("-")]
            if not paths or not all(self.in_scratch(path) for path in paths):
                return True  # (a write outside Lab's scratch directory of this job: what the run did not create)
        if self.base in ("infhostd", "infcli.py") and any(
                text in ("factory-reset", "deactivate", "--deactivate", "install", "upgrade", "restart-container",
                         "restore") for text in self.texts):
            return True
        return False

    def deny_tenant(self):
        """Another tenant, or the portal's own administration (B: A75/A83)."""
        if re.fullmatch(r"(?:py)?bwan(?:\.py)?", self.base):
            return True
        return any(_PORTAL_PATH.search(text) for text in self.words)

    def deny_escape(self):
        """A namespace, a chroot or a container runtime that reaches the host's own surface rather than a leased device's
        (B: A46, P1-9): and a `docker` the runner cannot place -- on a client, on a docker device, or through a socket or
        another daemon."""
        if self.base in _ESCAPES:
            return True
        if self.base != "docker":
            return any("/var/run/docker.sock" in text or "/run/docker.sock" in text for text in self.words)
        if self.family != "gateway" or getattr(self.device, "connection", None) == "docker":
            return True  # (a container runtime on a client, a router or a docker device reaches the host's own surface)
        if any(text in ("-H", "--host", "--context", "--config") or text.startswith("-H")
               for text in self.texts):
            return True  # (another daemon: the socket, not this box's own)
        return any("/docker.sock" in text for text in self.words)

    def deny_way_in(self):
        """Lab's way in, proven: a management interface or link, the default route, a management network, or a service the
        way in runs on (B: A41/A42/A44)."""
        for iface in self.interfaces_of():
            if self.management(iface):
                return True
        if self.base == "ip" and self.texts[:1] == ["route"]:
            if "default" in self.texts:
                return True
            for text in self.texts[1:]:
                network = _network(text)
                if network is not None and self.covers_management(network):
                    return True
        if self.base in ("systemctl", "supervisorctl") and any(
                text in ("stop", "restart", "start", "disable", "mask", "kill", "reload") for text in self.texts):
            for text in self.texts:
                unit = text.removesuffix(".service")
                if unit in _WAY_IN_SERVICES:
                    return True
        return False

    def covers_management(self, network):
        if self.ctx is None:
            return False  # (no facts: the guard refuses the route itself, with `guard`)
        return any(network.version == listed.version and network.overlaps(listed)
                   for listed in self.ctx.management_subnets())

    def interfaces_of(self):
        """The interfaces a command names: `dev X`, `ip link set [dev] X`, `tc qdisc … dev X`, `iptables -i/-o X`,
        `ethtool -K X`. The guard's own reading of the line, never a search for a word that looks like one."""
        found, texts = [], self.texts
        if self.base in ("ip", "tc", "route"):
            if "dev" in texts:
                at = texts.index("dev")
                if at + 1 < len(texts):
                    found.append(texts[at + 1])
            elif self.base == "ip" and texts[:2] == ["link", "set"]:
                rest = [text for text in texts[2:] if not text.startswith("-")]
                if rest and rest[0] != "dev":
                    found.append(rest[0])
        elif self.base in ("iptables", "ip6tables"):
            for flag in ("-i", "-o", "--in-interface", "--out-interface"):
                if flag in texts and texts.index(flag) + 1 < len(texts):
                    found.append(texts[texts.index(flag) + 1])
        elif self.base == "ethtool" and "-K" in texts:
            at = texts.index("-K")
            if at + 1 < len(texts):
                found.append(texts[at + 1])
        elif self.base == "tcpdump":
            for flag in ("-i", "--interface"):
                if flag in texts and texts.index(flag) + 1 < len(texts):
                    found.append(texts[texts.index(flag) + 1])
        return found

    # -- the guard (P0-3), unconditionally: a change must prove what it touches
    def guard(self, interfaces=(), prefixes=(), needs="interface"):
        """None when a change's effect on the runner's own connection is proved away, else the reason token.

        `needs="interface"`: the change must name at least one interface, each must be one of the device's own, and none
        may be a management one or on a management link (a link, an address, a qdisc, a firewall rule). `needs="prefix"`:
        the change must name at least one prefix, and none may be the default or cover a network Lab reaches the testbed by
        (a route: longest-prefix match means such a prefix cannot take the way in's own address away from it, whatever
        interface the kernel then picks). Either way the device's own way in must be readable at all."""
        if self.ctx is None:
            return GUARD  # (no facts: the runner proves nothing, so no change is sent)
        if self.device.name in self.ctx.management_view()[1]:
            return GUARD  # (this device's way in cannot be told: no change is sent on it)
        if needs == "interface" and not interfaces:
            return GUARD  # (a change that names no interface: the runner cannot prove what it touches)
        if needs == "prefix" and not prefixes:
            return GUARD
        for iface in interfaces:
            if not self.known_interface(iface):
                return GUARD  # (an interface the device does not have: no proof, no change)
            if self.management(iface):
                return WAY_IN
        for prefix in prefixes:
            if prefix is None or prefix.prefixlen == 0 or self.covers_management(prefix):
                return WAY_IN
        return None

    # -- operands: one rule per kind of operand, named in the table
    def destination(self, word):
        """A destination operand: a canonical literal that is the lease's own, or an inventory name the runner resolves
        itself to one (P1-4). Anything else -- a short, decimal, hex or octal spelling, a port, a userinfo, a name -- is
        refused, and the hypervisor's or the console's address is refused by the deny table first."""
        literal = _canonical_literal(word)
        if literal is not None:
            if self.outside(literal) or not self.own(literal):
                return HOST  # (not an address of this lease: another team's, or an outside one)
            return None
        resolved = self.inventory(word)
        if resolved is None:
            return HOST  # (a spelling or a name the runner cannot place)
        if self.outside(resolved) or not self.own(resolved):
            return HOST
        return None

    def prefix(self, word):
        network = _network(word)
        if network is None:
            return OPERAND  # (a prefix is a canonical `a.b.c.d/len`)
        return None

    def read_path(self, word):
        # (a path the runner reads is normalised first, so `/var/log/../etc/x` is `/etc/x` and no `..` walks a known
        # prefix out to a path that is not one of them)
        resolved = posixpath.normpath(word) if isinstance(word, str) else word
        if self.in_scratch(word) or any(
                resolved == root.rstrip("/") or resolved.startswith(root) for root in _CAT_PATHS):
            return None
        return OPERAND  # (a path the runner does not know how to read)

    # -- 2a. the generic read programs, one form each
    def read_program(self, form):
        operands, ok = options(self.texts, **form.options)
        if not ok:
            return _refused(OPTION)  # (an option the runner does not model: no read)
        rule = _OPERANDS[form.operands]
        if not form.arity[0] <= len(operands) <= (form.arity[1] if form.arity[1] is not None else len(operands)):
            return _refused(OPERAND)
        for operand in operands:
            reason = rule(self, operand)
            if reason is not None:
                return _refused(reason)
        return _verdict(form.cls)

    # -- 2b. the programs whose verb is parsed
    def ip_program(self):
        """`ip [-flags] <object> show|list|get …` reads; `link set`, `addr add|del`, `route add|del` are reversible changes
        (the guard checks the interface and the prefix they name); everything else is no form the runner models."""
        operands, ok = options(self.texts, short=_IP_SHORT, short_value=_IP_SHORT_VALUE, tokens=_IP_TOKENS)
        if not ok:
            return _refused(OPTION)
        if not operands or operands[0] not in _IP_OBJECTS:
            return _refused(VERB)
        obj, rest = operands[0], operands[1:]
        if not rest or rest[0] in ("show", "list", "get"):
            return _verdict("read")
        if obj == "link" and rest[0] == "set":
            return self.ip_link_set(rest[1:])
        if obj in ("addr", "address") and rest[0] in ("add", "replace", "del", "delete"):
            return self.ip_addr(rest[0], rest[1:])
        if obj == "route" and rest[0] in ("add", "replace", "del", "delete"):
            return self.ip_route(rest[0], rest[1:])
        return _refused(VERB)

    def ip_link_set(self, rest):
        if rest[:1] == ["dev"]:
            rest = rest[1:]
        if not rest:
            return _refused(OPERAND)
        iface = rest[0]
        flags = rest[1:]
        if flags not in (["up"], ["down"]):
            return _refused(VERB)  # (mtu, promisc, arp, txqueuelen: a link change the runner cannot put back exactly)
        reason = self.guard([iface])
        if reason is not None:
            return _refused(reason)
        inverse = "ip link set dev %s %s" % (iface, "down" if flags == ["up"] else "up")
        return _verdict("reversible", inverse=[inverse], changed=[iface])

    def ip_addr(self, verb, rest):
        """`ip addr add|replace A/P dev X` and `ip addr del A/P dev X`: fully parsed, the interface named, and the guard
        checks it."""
        if len(rest) != 3 or rest[1] != "dev":
            return _refused(OPERAND)
        address, iface = rest[0], rest[2]
        try:
            ipaddress.ip_interface(address)
        except ValueError:
            return _refused(OPERAND)
        if str(ipaddress.ip_interface(address)) != address:
            return _refused(OPERAND)  # (a canonical address and prefix length, never a short or padded spelling)
        reason = self.guard([iface])
        if reason is not None:
            return _refused(reason)
        if verb in ("del", "delete"):
            return _verdict("reversible", inverse=[], changed=[iface])  # (its inverse is the address it removes)
        return _verdict("reversible", inverse=["ip addr del %s dev %s" % (address, iface)], changed=[iface])

    def ip_route(self, verb, rest):
        """`ip route add|replace P via A [dev X]` and `ip route del P …`: a prefix that is neither the default nor over a
        management network, and only the words a route is made of."""
        if not rest:
            return _refused(OPERAND)
        network = _network(rest[0])
        if network is None or network.prefixlen == 0:
            return _refused(OPERAND)  # (a route is a canonical prefix, never `default`)
        for text in rest[1:]:
            if text in ("via", "dev", "table", "metric", "proto", "src", "scope", "onlink", "nexthop"):
                continue
            if _canonical_literal(text) is None and _number(text) is None and text not in ("main", "local", "default"):
                return _refused(OPERAND)
            reason = self.destination(text) if _canonical_literal(text) is not None else None
            if reason is not None:
                return _refused(reason)
        interfaces = self.interfaces_of()
        reason = self.guard(interfaces, [network], needs="prefix")
        if reason is not None:
            return _refused(reason)
        if verb in ("del", "delete"):
            return _verdict("reversible", inverse=[], changed=list(interfaces))
        return _verdict("reversible", inverse=[" ".join(["ip route del"] + rest)], changed=list(interfaces))

    def tc_program(self):
        """`tc [-s|-d|-j] <object> show|list …` reads; `tc qdisc add|del|change dev X root …` is a reversible change whose
        inverse is the root qdisc's own removal."""
        operands, ok = options(self.texts, short="sdjfpn", short_value="b")
        if not ok:
            return _refused(OPTION)
        if len(operands) < 2 or operands[0] not in ("qdisc", "class", "filter", "link", "monitor"):
            return _refused(VERB)
        if operands[1] in ("show", "list"):
            return _verdict("read")
        if operands[0] != "qdisc" or operands[1] not in ("add", "replace", "del", "delete"):
            return _refused(VERB)  # (a qdisc `change`'s inverse is the options before it, which this phase has not read)
        if "root" not in operands:
            return _refused(OPERAND)  # (a class or a filter is no qdisc the runner puts back)
        dev = _flag_value(operands, "dev")
        if dev is None or operands.index("dev") + 1 >= len(operands):
            return _refused(OPERAND)
        reason = self.guard([dev])
        if reason is not None:
            return _refused(reason)
        if operands[1] in ("del", "delete"):
            return _verdict("reversible", inverse=[], changed=[dev])
        return _verdict("reversible", inverse=["tc qdisc del dev %s root" % dev], changed=[dev])

    def iptables_program(self):
        """`-S`/`-L -n` read; `-Z` is benign; `-A|-I CHAIN RULE` with an interface selector is a reversible change whose
        inverse is its own `-D`; a flush, a policy or a chain removal is refused (the deny table's). Every word of a rule
        is an option or the value of one (`_rule_words`): a bare word is no rule the runner reads."""
        texts = self.texts
        if not _rule_words(texts):
            return _refused(OPTION)
        if "-L" in texts or "--list" in texts:
            return _verdict("read") if ("-n" in texts or "--numeric" in texts) else _refused(OPTION)
        if "-S" in texts or "--list-rules" in texts:
            return _verdict("read")
        if "-Z" in texts or "--zero" in texts:
            return _verdict("benign")  # (counters only)
        verbs = [text for text in texts if text in ("-A", "-I", "--append", "--insert")]
        if len(verbs) != 1:
            return _refused(VERB)
        if not any(text in ("-i", "-o", "--in-interface", "--out-interface") for text in texts):
            return _refused(GUARD)  # (no interface selector: the guard cannot prove what the rule touches)
        interfaces = self.interfaces_of()
        reason = self.guard(interfaces)
        if reason is not None:
            return _refused(reason)
        rest = list(texts)
        at = rest.index(verbs[0])
        del rest[at]
        if verbs[0] in ("-I", "--insert") and at < len(rest) and rest[at].isdigit():
            del rest[at]  # (the rule's position is no part of the rule)
        return _verdict("reversible", inverse=[" ".join(["iptables"] + rest[:at] + ["-D"] + rest[at:])],
                        changed=list(interfaces))

    def nft_program(self):
        operands, ok = options(self.texts, short="anjsc", long=("--numeric", "--json", "--stateless", "--check"))
        if not ok:
            return _refused(OPTION)
        if not operands or operands[0] != "list":
            return _refused(VERB)  # (a rule set is added, flushed and removed by no form the runner puts back)
        return _verdict("read")

    def ethtool_program(self):
        if "-K" in self.texts:
            interfaces = self.interfaces_of()
            reason = self.guard(interfaces)
            if reason is not None:
                return _refused(reason)
            return _verdict("reversible", changed=list(interfaces))  # (its inverse is the value before)
        operands, ok = options(self.texts, short="ikSglaT", long=("--driver", "--show-features", "--statistics",
                                                                  "--show-ring", "--show-channels"))
        if not ok or not operands:
            return _refused(OPTION if not ok else OPERAND)
        return _verdict("read")

    def systemctl_program(self):
        operands, ok = options(self.texts, short=_SYSTEMCTL_SHORT, short_value=_SYSTEMCTL_SHORT_VALUE,
                               long=_SYSTEMCTL_LONG, long_value=_SYSTEMCTL_LONG_VALUE)
        if not ok:
            return _refused(OPTION)
        if not operands:
            return _refused(OPERAND)
        verb = operands[0]
        if verb in _SYSTEMCTL_READ:
            return _verdict("read")
        if verb in ("start", "stop", "restart"):
            units = [text.removesuffix(".service") for text in operands[1:]]
            if not units or not all(re.fullmatch(r"[A-Za-z0-9@._-]{1,64}", unit) for unit in units):
                return _refused(OPERAND)
            if not all(unit in _SERVICES for unit in units):
                return _refused(VERB)  # (a unit the runner has no inverse for, and never a core one)
            return _verdict("reversible")  # (its inverse is the state before: Lab journals it)
        return _refused(VERB)  # (reboot, poweroff, disable, mask, daemon-reload: refused, and the deny table's first)

    def journalctl_program(self):
        operands, ok = options(self.texts, short=_JOURNALCTL_SHORT, short_value=_JOURNALCTL_SHORT_VALUE,
                               long=_JOURNALCTL_LONG, long_value=_JOURNALCTL_LONG_VALUE)
        if not ok:
            return _refused(OPTION)
        count = _number(_flag_value(self.texts, "-n", "--lines"))
        if count is not None and not 0 <= count <= 2000:
            return _refused(BOUND)
        if "--no-pager" not in self.texts:
            return _refused(OPTION)  # (without it journalctl waits on a pager that is no terminal)
        for operand in operands:
            if not re.fullmatch(r"[A-Za-z0-9@._:/-]{1,64}", operand):
                return _refused(OPERAND)
        return _verdict("read")

    def vtysh_program(self):
        """`vtysh -c show`: every command it is given is a single `show` word (a line holds no quoted argument, so a
        command with spaces is not expressible, and the runner does not guess one)."""
        commands, index = [], 0
        texts = self.texts
        while index < len(texts):
            if texts[index] in ("-c", "--command") and index + 1 < len(texts):
                commands.append(texts[index + 1])
                index += 2
                continue
            if texts[index] in ("-N", "--no-banner", "-n"):
                index += 1
                continue
            return _refused(OPTION)
        if not commands or not all(command.lower().startswith("show") for command in commands):
            return _refused(VERB)
        return _verdict("read")

    def docker_program(self):
        """A gateway's `docker ps|inspect|images|logs|version|info` reads, and `docker exec <infiot_spoke|infiot_ctrlr>
        <argv…>` is read as the container's own plain argv, by this same classifier (one level deep)."""
        if not self.texts:
            return _refused(VERB)
        verb, rest = self.texts[0], self.texts[1:]
        if verb in ("version", "info"):
            return _verdict("read") if not rest else _refused(OPERAND)
        if verb == "exec":
            return self.docker_exec(rest)
        if verb == "ps":
            operands, ok = options(rest, short="aqns", long=("--all", "--quiet", "--no-trunc", "--size"),
                                   long_value=("--filter", "--format"))
        elif verb == "images":
            operands, ok = options(rest, short="aqn", long=("--all", "--quiet", "--no-trunc", "--digests"),
                                   long_value=("--filter", "--format"))
        elif verb == "inspect":
            operands, ok = options(rest, short="s", short_value="f", long=("--size",), long_value=("--format",))
            if ok and not operands:
                return _refused(OPERAND)
        elif verb == "logs":
            operands, ok = options(rest, short="t", long=("--timestamps", "--details"),
                                   long_value=("--tail", "--since", "--until"))
            count = _number(_flag_value(rest, "--tail"))
            if ok and count is not None and not 0 <= count <= 2000:
                return _refused(BOUND)
            if ok and not operands:
                return _refused(OPERAND)
        else:
            return _refused(VERB)
        if not ok:
            return _refused(OPTION)
        for operand in operands:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", operand):
                return _refused(OPERAND)
        return _verdict("read")

    def docker_exec(self, rest):
        """`docker exec [-i] [-t] [-u USER] <container> <argv…>`: the container is one of the gateway's own, and its command
        is read as a plain argv by this classifier, one level deep (a second level is refused)."""
        index = 0
        while index < len(rest) and rest[index].startswith("-"):
            option = rest[index]
            if option in ("-i", "-t", "-it", "-ti", "--interactive", "--tty"):
                index += 1
                continue
            if option in ("-u", "--user"):
                index += 2
                continue
            return _refused(OPTION)
        if index >= len(rest):
            return _refused(OPERAND)
        container, inner = rest[index], rest[index + 1:]
        if container not in _CONTAINERS:
            return _refused(OPERAND)  # (any other container is no target of this runner)
        if not inner:
            return _refused(OPERAND)
        found = _classify_words(inner, self.device, self.ctx, depth=self.depth + 1)
        if found["class"] != "read":
            return _verdict("refused", found["reasons"] or [VERB])  # (a change inside a container is no read of the box)
        return _verdict("read")

    def infcli_program(self):
        """The `infcli.py` options Lab's probe catalogue runs are reads; a `--debug_overlay deprovision` is reversible (its
        inverse is the provision); anything else in the container is a change."""
        options_given = [text for text in self.texts if text.startswith("--")]
        if not options_given or all(option in _PROBE_OPTIONS for option in options_given):
            if "deprovision" in self.texts:
                inverse = " ".join([self.program] + ["provision" if text == "deprovision" else text
                                                     for text in self.texts])
                return _verdict("reversible", inverse=[inverse])
            if all(option in _PROBE_OPTIONS for option in options_given):
                return _verdict("read")
        return _refused(VERB)

    def infhostd_program(self):
        return _verdict("read") if self.texts == ["version"] else _refused(VERB)

    def supervisorctl_program(self):
        """`supervisorctl status` reads; a start/stop/restart of a named program is reversible (the state before is Lab's
        journal); anything else is refused."""
        if not self.texts:
            return _refused(VERB)
        verb, rest = self.texts[0], self.texts[1:]
        if verb == "status":
            return _verdict("read")
        if verb in ("start", "stop", "restart"):
            programs = [text for text in rest if not text.startswith("-")]
            if not programs or not all(re.fullmatch(r"[A-Za-z0-9@._:-]{1,64}", program) for program in programs):
                return _refused(OPERAND)
            return _verdict("reversible")
        return _refused(VERB)

    def probe_program(self):
        """A probe at one or more destinations: EVERY operand is a destination, and every destination is a canonical
        literal of the lease's own addresses (P1-4, R6)."""
        spec = _READ_OPTIONS[self.base]
        texts = list(self.texts)
        if self.base == "nslookup":
            kept = []
            for text in texts:
                if text.startswith("-"):
                    if not re.fullmatch(r"-(?:type|query|timeout|port|debug|vc|retry|class|search|domain|srchlist|"
                                        r"nodebug|noretry|nosearch|novc)=[A-Za-z0-9_.-]{1,32}", text, re.I):
                        return _refused(OPTION)
                    continue
                kept.append(text)
            texts = kept
        operands, ok = options(texts, short=spec.get("short", ()), short_value=spec.get("short_value", ()),
                               long=spec.get("long", ()), long_value=spec.get("long_value", ()))
        if not ok:
            return _refused(OPTION)
        targets = []
        for text in operands:
            if text.startswith("+") and self.base == "dig":
                continue  # (dig's own options: `+short`, `+noall`)
            targets.append(text[1:] if text.startswith("@") else text)
        if not targets:
            return _refused(OPERAND)
        for target in targets:
            reason = self.destination(target)
            if reason is not None:
                return _refused(reason)
        if self.base == "ping":
            count = _number(_flag_value(texts, "-c", "--count"))
            wait = _number(_flag_value(texts, "-w", "--timeout"))
            if count is None and wait is None:
                return _refused(BOUND)  # (no bound: it pings for ever)
            if (count is not None and not 1 <= count <= 2000) or (wait is not None and not 1 <= wait <= 120):
                return _refused(BOUND)
        if self.base in ("traceroute", "tracepath", "mtr"):
            if _number(_flag_value(texts, "-m", "-h")) is not None and not _bounded(_flag_value(texts, "-m", "-h"), 1, 64):
                return _refused(BOUND)
        return _verdict("read")

    def sleep_program(self):
        if len(self.texts) != 1:
            return _refused(OPERAND)
        return _verdict("read") if _bounded(self.texts[0], 0, 120) else _refused(BOUND)

    def top_program(self):
        return _verdict("read") if self.texts == ["-b", "-n", "1"] else _refused(OPTION)

    def ipsec_program(self):
        if self.texts[:1] in (["status"], ["statusall"]):
            return _verdict("read")
        if self.texts[:1] in (["start"], ["stop"], ["restart"]):
            return _verdict("reversible") if self.family in ("router", "gateway") else _refused(VERB)
        return _refused(VERB)

    def tcpdump_program(self):
        """A bounded capture: `-c N` (1..10000), and a `-w` only into Lab's scratch directory. It writes no packet copy
        state on the box and starts nothing that outlives the line."""
        count = _number(_flag_value(self.texts, "-c", "--count"))
        written = _flag_value(self.texts, "-w", "--write")
        if count is None or not 1 <= count <= 10000:
            return _refused(BOUND)
        if written is not None and not self.in_scratch(written):
            return _refused(OPERAND)
        operands, ok = options(self.texts, short="cwinpstTlvqedDNQXSA", short_value="cwi",
                               long=("--count", "--write", "--interface", "--numeric", "--no-promiscuous-mode",
                                     "--packet-buffered", "--snapshot-length", "--dont-verify-checksums", "--quiet"),
                               long_value=("--count", "--write", "--interface"))
        if not ok:
            return _refused(OPTION)
        for operand in operands:
            if not re.fullmatch(r"[A-Za-z0-9._:/-]{1,64}", operand):
                return _refused(OPERAND)  # (a filter is one plain word: a line holds no quoted expression)
        return _verdict("benign")

    def iperf3_program(self):
        """A bounded iperf3 client to one of the lease's own addresses (and its server form only as `-1`, one run)."""
        texts = self.texts
        seconds = _number(_flag_value(texts, "-t", "--time"))
        port = _number(_flag_value(texts, "-p", "--port"))
        if "-s" in texts or "--server" in texts:
            return _verdict("benign") if ("-1" in texts or "--one-off" in texts) else _refused(BOUND)
        if "-c" not in texts and "--client" not in texts:
            return _refused(VERB)
        operands, ok = options(texts, short="cspJtOiRBVMlf16", short_value="tpObBwMl",
                               long=("--client", "--server", "--json", "--one-off", "--reverse", "--bidir"),
                               long_value=("--time", "--port", "--omit", "--bandwidth", "--length", "--window"))
        if not ok:
            return _refused(OPTION)
        if len(operands) != 1:
            return _refused(OPERAND)
        reason = self.destination(operands[0])
        if reason is not None:
            return _refused(reason)
        if seconds is None or not 1 <= seconds <= 120:
            return _refused(BOUND)
        if port is not None and not 5201 <= port <= 5299:
            return _refused(BOUND)
        return _verdict("benign")

    def scratch_writer(self, form):
        """`mkdir`, `touch`, `rm` and `tee` inside Lab's scratch directory of this job, and nowhere else."""
        operands, ok = options(self.texts, **form.options)
        if not ok:
            return _refused(OPTION)
        if not operands:
            return _refused(OPERAND)
        for operand in operands:
            if not self.in_scratch(operand):
                return _refused(OPERAND)  # (outside the scratch directory: the deny table's `irreversible`)
        return _verdict("benign")


# An iptables rule's own words: a flag, or a flag with one value. A bare word is no rule the runner reads (a chain is a
# value, never an operand), and an option outside these is no rule it can put back.
_RULE_FLAGS = ("-n", "-v", "-x", "-S", "-L", "-Z", "-c", "--numeric", "--verbose", "--exact", "--list-rules", "--list",
               "--line-numbers", "--zero", "--counters", "--wait")
_RULE_VALUES = ("-t", "-A", "-I", "-D", "-i", "-o", "-s", "-d", "-p", "-j", "-g", "-m", "-w", "-W", "--table", "--append",
                "--insert", "--delete", "--in-interface", "--out-interface", "--source", "--destination", "--protocol",
                "--jump", "--goto", "--match", "--wait")


def _rule_words(texts):
    """Whether every word of an iptables invocation is a flag of _RULE_FLAGS, or a flag of _RULE_VALUES with its value."""
    index = 0
    while index < len(texts):
        text = texts[index]
        if text in _RULE_FLAGS:
            index += 1
            continue
        if text in _RULE_VALUES:
            if index + 1 >= len(texts) or texts[index + 1].startswith("-"):
                return False
            index += 2
            continue
        if text.isdigit():
            index += 1  # (the position of an inserted rule: `-I CHAIN 1 …`)
            continue
        return False
    return True


def _network(text):
    """A canonical network (`a.b.c.d/len`), or None: a bare address is no prefix, and a short or padded spelling is no
    network the runner places."""
    if not isinstance(text, str) or "/" not in text:
        return None
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError:
        return None


# ---- the allow table: program -> the reader that judges it, and the operand rule of a generic read ----
class _Form:
    """One generic read program: its class, its option allowlist, the rule every operand must satisfy, and its arity."""

    __slots__ = ("cls", "options", "operands", "arity")

    def __init__(self, cls, operands, arity=(0, None), **options):
        self.cls, self.operands, self.arity, self.options = cls, operands, arity, options

    def __call__(self, line):
        return line.read_program(self)


_OPERANDS = {
    "text": lambda line, word: None if re.fullmatch(r"[A-Za-z0-9._:/%@-]{1,500}", word) else OPERAND,
    "path": lambda line, word: None if re.fullmatch(r"[A-Za-z0-9._:/-]{1,500}", word) else OPERAND,
    "read_path": _Line.read_path,
    "scratch": lambda line, word: None if line.in_scratch(word) else OPERAND,
    "ip": lambda line, word: None if _canonical_literal(word) is not None else OPERAND,
    "dest": _Line.destination,
    "prefix": _Line.prefix,
    "number": lambda line, word: None if _number(word) is not None else OPERAND,
}
# (the read programs of the table; a probe, a verb-parsed program and a scratch writer are their own readers below)
_PROGRAMS = {
    "cat": _Form("read", "read_path", (1, None), **dict(_READ_OPTIONS["cat"], tokens=())),
    "head": _Form("read", "path", (0, None), **_READ_OPTIONS["head"]),
    "tail": _Form("read", "path", (0, None), **_READ_OPTIONS["tail"]),
    "wc": _Form("read", "path", (0, None), **_READ_OPTIONS["wc"]),
    "grep": _Form("read", "path", (0, None), **_READ_OPTIONS["grep"]),
    "sort": _Form("read", "path", (0, None), **_READ_OPTIONS["sort"]),
    "uniq": _Form("read", "path", (0, None), **_READ_OPTIONS["uniq"]),
    "cut": _Form("read", "path", (0, None), **_READ_OPTIONS["cut"]),
    "tr": _Form("read", "text", (0, 2), **_READ_OPTIONS["tr"]),
    "column": _Form("read", "path", (0, None), **_READ_OPTIONS["column"]),
    "jq": _Form("read", "path", (1, None), **_READ_OPTIONS["jq"]),
    "ls": _Form("read", "path", (0, None), **_READ_OPTIONS["ls"]),
    "stat": _Form("read", "path", (1, None), **_READ_OPTIONS["stat"]),
    "md5sum": _Form("read", "path", (1, None), **_READ_OPTIONS["md5sum"]),
    "sha256sum": _Form("read", "path", (1, None), **_READ_OPTIONS["sha256sum"]),
    "ss": _Form("read", "text", (0, None), **_READ_OPTIONS["ss"]),
    "conntrack": _Form("read", "text", (0, None), **_READ_OPTIONS["conntrack"]),
    "sysctl": _Form("read", "text", (0, None), **_READ_OPTIONS["sysctl"]),
    "iptables-save": _Form("read", "text", (0, None), **_READ_OPTIONS["iptables-save"]),
    "ip6tables-save": _Form("read", "text", (0, None), **_READ_OPTIONS["ip6tables-save"]),
    "ps": _Form("read", "text", (0, None), **_READ_OPTIONS["ps"]),
    "uptime": _Form("read", "text", (0, None), **_READ_OPTIONS["uptime"]),
    "free": _Form("read", "text", (0, None), **_READ_OPTIONS["free"]),
    "df": _Form("read", "path", (0, None), **_READ_OPTIONS["df"]),
    "uname": _Form("read", "text", (0, None), **_READ_OPTIONS["uname"]),
    "date": _Form("read", "text", (0, None), **_READ_OPTIONS["date"]),
    "dmesg": _Form("read", "text", (0, None), **_READ_OPTIONS["dmesg"]),
    "hostname": _Form("read", "text", (0, 0), **_READ_OPTIONS["hostname"]),
    "id": _Form("read", "text", (0, None), **_READ_OPTIONS["id"]),
    "echo": _Form("read", "text", (0, None), **_READ_OPTIONS["echo"]),
    "printf": _Form("read", "text", (1, None), **_READ_OPTIONS["printf"]),
    "test": _Form("read", "text", (1, None), **_READ_OPTIONS["test"]),
    "true": _Form("read", "text", (0, 0)),
    "false": _Form("read", "text", (0, 0)),
    ":": _Form("read", "text", (0, 0)),
    "whoami": _Form("read", "text", (0, 0)),
    "mkdir": _Form("benign", "scratch", (1, None), short="p", long=("--parents", "--verbose"), short_value="m"),
    "touch": _Form("benign", "scratch", (1, None), short="acm", short_value="drt", long=("--no-create",)),
    "rm": _Form("benign", "scratch", (1, None), short="fr", long=("--force", "--recursive", "--dir", "--verbose")),
    "tee": _Form("benign", "scratch", (1, None), short="ai", long=("--append", "--ignore-interrupts")),
}
# (the programs whose verb is parsed: the reader's method name)
_VERB_PROGRAMS = {
    "ip": "ip_program",
    "tc": "tc_program",
    "iptables": "iptables_program",
    "ip6tables": "iptables_program",
    "nft": "nft_program",
    "ethtool": "ethtool_program",
    "systemctl": "systemctl_program",
    "journalctl": "journalctl_program",
    "vtysh": "vtysh_program",
    "docker": "docker_program",
    "infcli.py": "infcli_program",
    "infhostd": "infhostd_program",
    "supervisorctl": "supervisorctl_program",
    "ping": "probe_program",
    "traceroute": "probe_program",
    "tracepath": "probe_program",
    "mtr": "probe_program",
    "dig": "probe_program",
    "host": "probe_program",
    "nslookup": "probe_program",
    "sleep": "sleep_program",
    "top": "top_program",
    "ipsec": "ipsec_program",
    "tcpdump": "tcpdump_program",
    "iperf3": "iperf3_program",
}


def _deny_host(line):
    return line.deny_host()


def _deny_secret(line):
    return line.deny_secret()


def _deny_irreversible(line):
    return line.deny_irreversible()


def _deny_tenant(line):
    return line.deny_tenant()


def _deny_escape(line):
    return line.deny_escape()


def _deny_way_in(line):
    return line.deny_way_in()


# The deny table, in the order a first match wins (the review's P0-1: refused operations are never approvable, whatever
# the stamp). Each entry: (the reason token, its test).
_DENY = (
    (HOST, _deny_host),
    (SECRET, _deny_secret),
    (IRREVERSIBLE, _deny_irreversible),
    (TENANT, _deny_tenant),
    (ESCAPE, _deny_escape),
    (WAY_IN, _deny_way_in),
)


# ---- 3. one line, one device ----
def _classify_words(words, device, ctx, depth=0):
    """The class of one plain argv on one device: the pure function the engine, the runner and `--check-recipe` all use."""
    if device is None:
        return _refused(HOST)  # (the hypervisor and the console host are no device of the lease)
    if depth > 1:
        return _refused(ESCAPE)  # (a container's command inside a container's command: not read)
    return _Line(words, device, ctx, depth=depth).verdict()


def _classify_command(line, device, ctx):
    """The class of one line on one device: `{"class", "reasons", "inverse", "changed", "argv"}`, a pure function of the
    line, the device and Lab's context (no I/O, no clock, no randomness).

    `device` is the context's Device (its kind, its interfaces, its management ones) and `ctx` the context (its job's
    scratch directory, the testbed's own addresses, the hypervisor's and console's, the networks Lab reaches it by). `ctx`
    may be None -- an offline classification (`--check-recipe`) has no testbed -- and then every change, every destination
    and every route is refused: what the runner cannot prove, it does not send. `inverse` is the command line Lab journals
    for a `reversible` line; `changed` is the interfaces the line changes, which `Runtime.exec_line` holds to the
    interface guard; `argv` is the words, which is what is sent (there is no shell to read them again)."""
    if shape_problem(line):
        return _refused(SHAPE)
    return _classify_words(line.split(SPACE), device, ctx)


class Exec(engine.ExecHandler):
    """The exec phase's handler (what `engine.register_exec` takes): the classifier above, and the phase's one line.

    `run` classifies the line, refuses anything the runner does not model (`SENDABLE`) BEFORE anything is claimed or sent,
    takes the phase's durable exclusive claim (the send's token is the claim's), opens a send the journal holds, sends the
    line as a plain argv wrapped in its own `timeout` through `Runtime.exec_line` (which re-derives the class itself and
    refuses a class higher than Lab's stamp), and asks the box whether the send ended (`Runtime.send_end`): only `ended`
    settles it. The row it returns is what the receipt records; the runner publishes it. Nothing is ever retried."""

    kind = "exec"

    def classify(self, line, device, ctx):
        return _classify_command(line, device, ctx)

    def wrap(self, line, seconds):
        """The exact command the box is given for `line`: `timeout -k 5 <seconds> <the line's words>`, re-validated here as
        a plain argv (the engine builds no command from a string, and this is the one place a line's words become one)."""
        words = argv_of(line)
        if not _bounded(seconds, 1, engine.EXEC_SECONDS):
            raise engine.Refusal("bound", "an exec line's time is 1 to %d seconds; nothing was sent" % engine.EXEC_SECONDS)
        return " ".join(["timeout", "-k", "5", str(int(seconds))] + words)

    def run(self, rt, request):
        name, line = request["name"], request["line"]
        found = self.classify(line, rt.ctx.devices[name], rt.ctx)
        if found["class"] not in SENDABLE:
            # (the operator's decision: what the runner does not model, it does not send, whatever Lab stamped)
            raise engine.Refusal("not-modelled", "%s: the runner reads the line as %s, which it does not model (%s), so it "
                                                "is never sent; nothing was sent" % (name, found["class"], NOT_MODELLED))
        if RANK[found["class"]] > RANK[request["stamped"]]:
            # (the same gate Runtime.exec_line applies, before the claim: a line it would refuse claims nothing)
            raise engine.Refusal("class", "%s: the runner reads the line as %s, higher than the %s Lab stamped; nothing "
                                          "was sent" % (name, found["class"], request["stamped"]))
        rt.exec_seconds(request["seconds"])  # (the lease's end, before the claim: a line that cannot run claims nothing)
        token = request["claim"]()  # (durable and exclusive, and the send's token: the box can be read for it later)
        send = {"token": token, "devices": [], "opened": {}}

        def record(device, place):
            # (the send journalled, durably, before the box is asked for its directory and before the first command)
            if place is None:
                if device not in send["devices"]:
                    send["devices"].append(device)
            else:
                send["opened"][device] = place
            request["journal"](send)

        answer, sent, failure = None, False, None
        with rt.budget(engine.EXEC_SECONDS + 3 * engine.CHECK_TIMEOUT):
            with rt.sending(send, [name], record) as state:
                try:
                    found, answer = rt.exec_line(name, line, request["seconds"], request["stamped"])
                    sent = True
                except (engine.Refusal, InterruptedError):
                    raise  # (nothing was sent: the engine refuses before the transport has the line)
                except Exception as error:
                    # (the line may have reached the box: the check below settles it, or the lease is held; a refusal of
                    # the runner's own -- a command it could not read to its end -- is the same: never a retry)
                    sent = True
                    failure = "%s: %s" % (type(error).__name__, error)
            place = send["opened"].get(name)
            said = rt.send_end(name, send["token"], place) if place is not None else None
            if said == "ended":
                rt.send_done(name, send["token"], place)
        settled = answer is not None and said == "ended"
        return {"class": found["class"], "reasons": list(found["reasons"]), "inverse": list(found["inverse"]),
                "changed": list(found["changed"]), "sendable": found["class"] in SENDABLE, "sent": sent, "settle": said,
                "seconds_used": found.get("seconds_used", request["seconds"]),
                "outcome": "ran" if settled else "unknown", "failure": failure,
                "exit_code": answer.status if answer is not None else None,
                "stdout": answer.out if answer is not None else "", "stderr": answer.err if answer is not None else "",
                "send": {"token": send["token"], "devices": list(send["devices"]), "opened": dict(send["opened"])}}


# (the engine drives only the handler its shipped exec module defines: registered here, once, as an action module
# registers its own)
engine.register_exec(Exec())
