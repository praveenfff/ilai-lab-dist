"""Ilai autonomy: runner 19's `gateway` portal kind, beside ilai_repro_runner.py and ilai_portal_engine.py.

The gateway kind is every row of docs/design/portal-config.md §1.3 that is not delegated: the REST v2 gateway object's
own members (labels, config_updates_enabled, managed) and the sections of its device_config_raw, which the portal
replaces whole on every PATCH (F1). The engine runs the transaction. This module describes each field (its path in the
portal object and in the gateway's active configuration, its value grammar, classes, secret proof and outside
destinations) and answers the engine's hooks for this kind:

  affected       the gateway itself: the one whose active configuration the write changes, so the engine proves
                 delivery there. A site write notifies only its own site (svc/site/handler.go:1128) and
                 site-impact-worker takes no site event (siw/cmd/main.go:152-216), so no other gateway's version
                 advances for it
  preconditions  what else the change reaches (§2.4 step 4): every gateway whose assigned policy lists this hub, and
                 for an HA field the pair. Each must be leased, fetch configuration and have one readable active one;
                 and before a path change, the controller sessions of the gateway and of each of them (§2.16)
  guards         QE is never locked out of a gateway (§2.15), the management path is never touched (§2.16), outside
                 destinations come only from the operator's list (§2.17), and the few shapes a restore could not put
                 back exactly are refused
  check          what the version proof cannot show: values the portal or dplaneapi reshape, a completed refresh
                 with the portal after an interface or route change, the controller sessions back on every gateway
                 the change reaches, and fetching resumed after config_updates_enabled (§2.16)

The hooks take the step's fields from step.ops, which a resumed transaction (undo-write, check-write) has too.

A key that names an element inside an element (a RADIUS server of an interface, an IKE entry of a tunnel) is the parts
joined by "|", outermost first: "GE3|rad1". Software versions are delegated to lab_upgrade (§2.11). Every hook only
reads, through the engine's Context, and every gateway read is one of the fixed commands below over the runner's private
SSH path. No secret's value is ever put in a message, a memo or a shown value.
"""
import copy
import datetime
import ipaddress
import json
import re
import time
from collections.abc import Mapping

import ilai_portal_engine as engine

ABSENT = engine.ABSENT

# The proofs this kind makes after the engine's delivery proof share the WAN probe's bounds (R:4083-4084).
WAIT = 300  # s
POLL = 15  # s
PROBE_READS = 3  # reads of a delivered value before it counts as not shown (an unreadable read is inconclusive)

# The gateway's path to the portal (§2.16): the host its activation configuration names (only that member is printed,
# never its token or keys), the route to each address of the host, and the resolver's name servers with their routes.
PATH_READ = r"""set --
for f in /infroot/workdir/activation_config.json /infgw/activation_config.json; do
  test -f "$f" && set -- "$@" "$f"; done
test $# -eq 1 || exit 3
host=$(jq -r '.activation_uri // empty' "$1" \
  | sed -e 's|^[A-Za-z][A-Za-z0-9+.-]*://||' -e 's|^[^/@]*@||' -e 's|[/:?#].*$||')
case "$host" in ''|*[!A-Za-z0-9.-]*) exit 4;; esac
printf 'portal %s\n' "$host"
for a in $(getent ahostsv4 "$host" | awk '{print $1}' | sort -u); do
  printf 'route %s %s\n' "$a" "$(ip -4 -o route get "$a" 2>/dev/null | head -n 1)"
  printf 'fib %s %s\n' "$a" "$(ip -4 -o route get "$a" fibmatch 2>/dev/null | head -n 1)"; done
for a in $(getent ahosts "$host" | awk '$1 ~ /:/ {print $1}' | sort -u); do
  printf 'route6 %s %s\n' "$a" "$(ip -6 -o route get "$a" 2>/dev/null | head -n 1)"; done
r=/etc/resolv.conf; test -f /run/systemd/resolve/resolv.conf && r=/run/systemd/resolve/resolv.conf
for n in $(awk '$1 == "nameserver" {print $2}' "$r"); do
  printf 'dns %s %s\n' "$n" "$(ip -4 -o route get "$n" 2>/dev/null | head -n 1)"
  printf 'fib %s %s\n' "$n" "$(ip -4 -o route get "$n" fibmatch 2>/dev/null | head -n 1)"; done
echo ILAI_PORTAL_PATH_OK"""
# The legacy FRR CLI file (frrcmds-user.json, beside the active configuration): infhostd runs it instead of the portal's
# FRR command sets unless dcfg_ignore_legacy_cli (hostd/infhostd_hostconfig_linux.go handleFrrCliConfiguration,
# gencfglib/frrcfgviavtysh.go). Only its route and aggregate lines are printed (never a neighbor's password).
LEGACY_FRR_READ = r"""set --
for f in /infroot/workdir/inf_config.json /infgw/inf_config.json; do test -f "$f" && set -- "$@" "${f%/*}"; done
test $# -eq 1 || exit 3
f="$1/frrcmds-user.json"
if test -e "$f"; then
  echo ILAI_LEGACY_FRR_FILE
  jq -r '.frrCmdSets | if type == "array" then .[] else error("sets") end | .frrCmds
    | if type == "array" then .[] else error("cmds") end | strings
    | select(test("^\\s*(ip route|aggregate-address)\\s"))' "$f" || exit 5
fi
echo ILAI_LEGACY_FRR_OK"""
# The controller sessions (R:3657, R:6457): FRR's BGP summary and the overlay paths, read in the dataplane container.
BGP_READ = "docker exec infiot_spoke vtysh --config_dir /etc/frr -c 'show ip bgp summary json'"
OVERLAY_READ = "docker exec infiot_spoke /opt/infiot/bin/infcli.py --json --overlays"
# infhostd's refresh log (hostd/infhostd_hostconfig_linux.go:5948-6020) and the gateway's own clock.
REFRESH_READ = ("date +%s; journalctl -u infhost --no-pager -o short-unix -n 4000 2>/dev/null"
                " | grep -E 'CONFIG_REFRESH (Begin|failed|counts:)' | tail -n 200; echo ILAI_REFRESH_READ_OK")
_REFRESH_LINE = re.compile(r"^(\d{9,11})(?:\.\d+)?\s.*\bCONFIG_REFRESH (Begin|failed|counts:)")
CONTROLLERS = engine.Path("device_config.iss_controllers")
VERSION = engine.Path("device_config.dcfg_config_version")

DELEGATED = "ILAI: software versions change through lab_upgrade, which restores them at release."
SESSION_TAGS = frozenset(("interface", "route", "routing", "overlay", "pbr", "ha"))
# (routing: FRR's own routes and the BGP/OSPF it learns; pbr: a segment's PBR rules; ha: high availability, P2-c)
PATH_TAGS = frozenset(("interface", "route", "routing", "pbr", "ha"))
# The gateway's active interfaces (inf_config.json): infhostd rewrites intf_name to the device name and keeps the
# portal's name in intf_name_logical (QE: hostd/infhostd_hostconfig_linux.go fixupInterfaceConfig, interface_mappings).
ACTIVE_INTERFACES = engine.Path("device_config.dcfg_interfaces")

# Member names that hold a secret anywhere in a gateway object. A literal value never carries one (each has a secret
# field of its own, or none); every shown value masks them; the scanner gets their values (§2.14).
SECRET_MEMBER = re.compile(
    r"(?:^|_)(?:psk|passphrase|passw(?:or)?d|pass|pwd|secret|keystring|token|private|credentials?|snmpt?_community)"
    r"(?:_|$)|(?:^|_)key$")  # (pass: VRRP's vrrp_auth_pass; an SNMP community, never a BGP one)
_MEMBER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# Where a declared structured value would carry a portal id (T3: none comes from a declaration): a member named id,
# *_id or *_ids, or a string shaped as one. A provider's POP (destination_id) and a BGP router id are not.
_PORTAL_ID = re.compile(r"[0-9a-f]{24}")
_NOT_PORTAL_IDS = frozenset(("destination_id", "router_id"))


# ---- value grammars (runner-side and before any call; the portal checks its own schema again) ----
def _ipv4(value):
    if isinstance(value, str) and len(value) <= 15:
        try:
            ipaddress.IPv4Address(value)
            return value
        except ValueError:
            pass
    raise ValueError("expected an IPv4 address")


def _prefix(value):
    """An IPv4 address or network, as a static route's destination."""
    if isinstance(value, str) and len(value) <= 18:
        try:
            ipaddress.IPv4Network(value, strict=False)
            return value
        except ValueError:
            pass
    raise ValueError("expected an IPv4 address or prefix")


def _network(value):
    if isinstance(value, str) and "/" in value:
        return _prefix(value)
    raise ValueError("expected an IPv4 prefix")


def _clean(value, exclude, depth=0):
    """No secret and no member with a field of its own, anywhere in a structured literal."""
    if depth > engine.MAX_VALUE_DEPTH:
        raise ValueError("a value nested too deeply")
    if isinstance(value, dict):
        for name, item in value.items():
            if not isinstance(name, str) or not _MEMBER.fullmatch(name):
                raise ValueError("a member name is not a plain name")
            if SECRET_MEMBER.search(name):
                raise ValueError("member %s holds a secret, which is set by reference in a field of its own" % name)
            if name in exclude:
                raise ValueError("member %s is set in a field of its own" % name)
            _clean(item, exclude, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _clean(item, exclude, depth + 1)
    elif isinstance(value, str) and engine.CONTROL.search(value):
        raise ValueError("a string holds a control character")


def _record(required=(), exclude=(), **members):
    """An object: no secret members, the required members present, the named members in their grammars."""

    def parse(value):
        if not isinstance(value, dict):
            raise ValueError("expected an object")
        _clean(value, exclude)
        for name in required:
            if name not in value:
                raise ValueError("member %s is required" % name)
        for name, grammar in members.items():
            if name in value:
                grammar(value[name])
        return value

    return parse


def _items(item, limit=engine.MAX_VALUE_ITEMS):
    def parse(value):
        if not isinstance(value, list) or len(value) > limit:
            raise ValueError("expected a list of at most %d elements" % limit)
        for element in value:
            item(element)
        return value

    return parse


def _nullable(grammar):
    return lambda value: None if value is None else grammar(value)


BOOL = engine.boolean()
NAME = engine.scalar(r"[A-Za-z0-9_][A-Za-z0-9 _.:@/+()#-]{0,127}")
TEXT = engine.scalar(r"[^\x00-\x1f\x7f-\x9f]{0,128}")
LABEL = engine.scalar(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}(?:=[A-Za-z0-9._-]{1,95})?", nullable=True)
COMMUNITY = engine.scalar(r"(?:\d{1,5}:\d{1,5})?")
PORT = engine.integer(0, 65535)
ANY = _record()
ROUTE = _record(("rt_destination",), rt_destination=_prefix, rt_nhop=_ipv4, rt_cost=engine.integer(0, 2 ** 31 - 1),
                rt_advertise=BOOL, rt_install_local=BOOL, persistent=BOOL)
ROUTES = _items(ROUTE)
BGP_PEER = _record(("neighbor", "remote_as", "local_as"), neighbor=_ipv4, router_id=_ipv4, bgp_bfd=BOOL,
                   bgp_shutdown=BOOL, bgp_default_originate=BOOL)
AGGREGATE = _record(("network",), network=_network, as_set=BOOL, summary_only=BOOL)
INBOUND_NAT = _items(_record(("inat_public_ip", "inat_lan_ip"), inat_public_ip=_ipv4, inat_lan_ip=_ipv4,
                             inat_public_port=PORT, inat_lan_port=PORT, inat_bidirectional=BOOL))
VPN_NAT = _items(_record(("rule_name",), rule_name=NAME, nat_port_start=PORT, nat_port_end=PORT))
LOCATION = _record(dloc_ip_location=BOOL, dloc_lat=lambda v: _number(v, -90, 90),
                   dloc_lng=lambda v: _number(v, -180, 180))
VRRP = _record(("vrrp_state", "vrrp_virtual_ip"), vrrp_state=engine.scalar(choices=("master", "backup")),
               vrrp_virtual_ip=_ipv4)
ADDRESSES = _items(_record(("intf_proto", "intf_family"), intf_family=engine.scalar(choices=("ipv4", "ipv6"))), 16)
RADIUS = _items(_record(("rad_name", "rad_server_ip"), rad_name=NAME, rad_server_ip=_ipv4, rad_port=PORT,
                        rad_accounting_port=PORT), 8)
SIG_IPSEC = _record(("destination_id", "cfg"), ("ipsec_endpoints",), destination_id=NAME)
SIG_GRE = _record(("destination_id", "cfg"), ("gre_endpoints",), destination_id=NAME)
# A tunnel names its peer by the peer's portal name (peer), never by its id: no portal id, and so no path, comes from a
# declaration (T3). _tunnels gives the portal's id.
VPN_TUNNELS = _items(_record(("intf_name", "vtep", "peer_vtep", "peer"), ("peer_vpngw", "peer_vpngw_id"),
                             vtep=_ipv4, peer_vtep=_ipv4, vtep_mask=_ipv4, enabled=BOOL, peer=NAME), 32)
SUBINTERFACE = _record(("intf_name", "intf_type", "intf_subif_parent_name"),
                       intf_type=engine.scalar(choices=("subinterface",)), intf_name=NAME, intf_subif_parent_name=NAME,
                       intf_radius_inline=RADIUS)  # (its servers' addresses and ids: _subinterface, as interface_radius)
TAG_VALUES = _items(engine.scalar(r"[^\x00-\x1f\x7f-\x9f]{1,96}"), 32)


def _number(value, lo, hi):
    if type(value) not in (int, float) or not lo <= value <= hi:
        raise ValueError("expected a number from %s to %s" % (lo, hi))
    return value


def _frr(text):
    """FRR command sets as text: one command per line, one blank line between sets (§2.3). A command never holds a
    password or a key (review 4, P2-3: T2, T3): the declaration, the plan and the chat would hold it."""
    if text == "":
        return text
    blocks = text.split("\n\n")
    lines = [line for block in blocks for line in block.split("\n")]
    # R27b (A29): a larger block of configuration (256 sets, 2048 commands, 512 characters a line); the format itself
    # -- printable lines, one blank line between sets -- is how the sets are told apart, so it stays.
    if len(blocks) > 256 or len(lines) > 2048:
        raise ValueError("at most 256 command sets and 2048 commands")
    if not all(_FRR_LINE.fullmatch(line) and len(line) <= 512 for line in lines):
        raise ValueError("each command is one printable line of at most 512 characters, and exactly one blank line "
                         "separates two command sets")
    if any(_frr_secret(line) for line in lines):
        raise ValueError("a command gives a value after password, md5, authentication-key, message-digest-key, "
                         "key-string or another *-password, after a word vtysh would complete to one of them, or "
                         "after a RIP, NHRP or OSPFv3 authentication keyword: a secret is never written into a "
                         "declaration, and FRR command sets have no secret field. A route-map, prefix-list or "
                         "description that is such a word or the start of one (a, p, pass, auth, key, area) is "
                         "refused too: names and descriptions count too; spell keywords in full or rename")
    return text


_FRR_LINE = re.compile(r"[\x20-\x7e\t]*[\x21-\x7e][\x20-\x7e\t]*")
# The words after which an FRR command gives a password or a key: BGP's neighbor ... password, OSPF's
# authentication-key and message-digest-key ... md5, a key chain's key-string, IS-IS's area- and domain-password.
_FRR_SECRET_WORDS = ("password", "md5", "authentication-key", "message-digest-key", "key-string", "area-password",
                     "domain-password")
# vtysh -c takes any unambiguous prefix of a keyword (review 5, P2-D: passw, key-str, area-pass, me ... m), so every
# start of one of _FRR_SECRET_WORDS gives a secret too, but for these whole keywords, each with what may follow it:
# OSPF's area and its id; a key chain and its key's id (in a key's own node, `key <value>` completes to key-string);
# vtysh's do; and an authentication that names no secret (RIP's `authentication string <secret>`, NHRP's
# `authentication <secret>` and OSPFv3's `authentication key-id ... key <secret>` stay refused).
# The limits of that (review 6, P3-D1; the README says them): a secret that is itself one of these keywords passes, an
# all-digit key (`key 12345678`, which is no different from a key chain's `key <id>`) and an NHRP authentication string
# that is `null`, `mode` or `key-id`; and a name or a description that is the start of a secret word is refused,
# although it is none (`route-map a permit 10`, `description key to the lab`): spell the keyword in full, or rename.
_FRR_KEYWORDS = {
    "area": lambda after: bool(re.fullmatch(r"\d+|\d+\.\d+\.\d+\.\d+", after)),
    "key": lambda after: after.isdigit() or "chain".startswith(after),
    "do": lambda after: True,
    "authentication": lambda after: after in ("message-digest", "null", "mode", "key-chain", "keychain", "key-id"),
}


def _frr_secret(line):
    """Whether an FRR command gives a value after one of _FRR_SECRET_WORDS (or another *-password), or after a word
    vtysh would complete to one: any start of one but the whole keywords of _FRR_KEYWORDS, each in its own use."""
    words = line.lower().split()
    for word, after in zip(words, words[1:]):
        if word in _FRR_SECRET_WORDS or word.endswith("-password"):
            return True
        if any(keyword.startswith(word) for keyword in _FRR_SECRET_WORDS) and not (
                word in _FRR_KEYWORDS and _FRR_KEYWORDS[word](after)):
            return True
    return False


def _frr_sets(text):
    return [] if text == "" else [{"cmds": block.split("\n")} for block in text.split("\n\n")]


def _frr_text(sets):
    """The text a list of command sets is exactly, or None when the text cannot hold it."""
    if not isinstance(sets, list):
        return None
    blocks = []
    for item in sets:
        if not (isinstance(item, dict) and set(item) == {"cmds"} and isinstance(item["cmds"], list) and item["cmds"]):
            return None
        if not all(isinstance(line, str) and _FRR_LINE.fullmatch(line) for line in item["cmds"]):
            return None
        blocks.append("\n".join(item["cmds"]))
    return "\n\n".join(blocks)


# ---- shown values and secrets ----
def _masked(value):
    """A copy for the public receipt: every secret member shows only whether it is set (S2)."""
    if isinstance(value, dict):
        return {name: ({"secret": "set" if item else "unset"} if isinstance(name, str) and SECRET_MEMBER.search(name)
                       and isinstance(item, str) else _masked(item)) for name, item in value.items()}
    if isinstance(value, list):
        return [_masked(item) for item in value]
    return value


def _secret_values(value, found, depth=0):
    if depth > 16 or len(found) > 1024:
        return
    if isinstance(value, dict):
        for name, item in value.items():
            if isinstance(name, str) and SECRET_MEMBER.search(name) and isinstance(item, str):
                if item:
                    found.append(item)
            else:
                _secret_values(item, found, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _secret_values(item, found, depth + 1)


# ---- carrying members a declared value never holds ----
def _carry_path(text):
    """"cfg.ike[ike_id_fqdn].passphrase": members, list elements matched by a member ([m]) or by position ([#])."""
    return tuple(("index",) if piece == "[#]" else ("match", piece[1:-1]) if piece.startswith("[") else piece
                 for piece in re.findall(r"\[[^\]]*\]|[^.\[\]]+", text))


def _carry(old, new, parts):
    """Copy what `parts` selects in `old` into `new` wherever `new` lacks it (secrets, outside endpoints)."""
    if not parts or old is ABSENT:
        return
    head, rest = parts[0], parts[1:]
    if isinstance(head, tuple):
        if isinstance(old, list) and isinstance(new, list):
            for position, element in enumerate(new):
                if head[0] == "index":
                    source = old[position] if position < len(old) else None
                else:
                    source = next((item for item in old if isinstance(item, dict) and isinstance(element, dict)
                                   and head[1] in element and item.get(head[1]) == element[head[1]]), None)
                if source is not None:
                    _carry(source, element, rest)
        return
    if not isinstance(old, dict) or not isinstance(new, dict) or head not in old:
        return
    if not rest:
        new.setdefault(head, copy.deepcopy(old[head]))
    elif head in new:
        _carry(old[head], new[head], rest)


def _zero(value):
    """Whether `value` is a Go zero value: what an `omitempty` member holds when the gateway's configuration, which is
    Go-marshalled, does not carry it at all (nil, false, "", 0, an empty list or an empty object). A bool is never a
    number here (True is 1 to Python)."""
    if value is None or value is False:
        return True
    if isinstance(value, bool):
        return False
    if isinstance(value, (int, float)):
        return value == 0
    if isinstance(value, (str, list, dict)):
        return len(value) == 0
    return False


def _subset(expected, actual):
    """Every member `expected` has, `actual` has with the same value (a gateway adds the members it hydrates), or does
    not have at all where `expected` holds a Go zero value: the gateway's configuration drops its `omitempty` members
    when they are zero, so a member the portal keeps as false or 0 is one the gateway shows nowhere (infcfg's
    InterfaceOverlay, infcfgex_types.go:1211-1229 at infiot tag R7.0.166). A list keeps its length rule."""
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            _subset(item, actual[name]) if name in actual else _zero(item) for name, item in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(actual) == len(expected) and all(
            _subset(item, other) for item, other in zip(expected, actual))
    return engine.canonical(expected) == engine.canonical(actual) if expected is not ABSENT else actual is ABSENT


def _same(expected, actual, subset=False):
    if expected in ([], ABSENT) and actual in ([], ABSENT):
        return True  # (an emptied list and an absent one are the same delivered state)
    if subset:
        return _subset(expected, actual)
    if expected is ABSENT or actual is ABSENT:
        return expected is actual
    return engine.canonical(expected) == engine.canonical(actual)


# ---- fields ----
class SiteField(engine.Field):
    """A field of the gateway kind, with what this module's hooks need besides the engine's Field:

      reach    which gateways a change reaches: "self", "hub" (and every gateway whose assigned policy lists it) or
               "pair" (and the HA peers)
      tags     which guards and proofs apply: interface, route, routing, overlay (§2.16), lockout (§2.15), updates
      carried  members a declared value never holds, kept from the current element when the field is written:
               secrets with fields of their own, outside endpoints (_carry_path's grammar)
      probe    the gateway path this module reads itself after delivery, where the gateway shows the value reshaped
               (the engine's `gateway` path is then None)
      subset   the gateway shows the declared members among the members it hydrates
      guard    a guard of this field: guard(kind, ctx, step, field, key), raising Refusal
      expected what the probe must find, when it is not the portal's value: expected(field, ctx, step, key, document)
    An add may leave out its value only where the key is the element (the engine's key_is_value: a label).
    """

    def __init__(self, portal=None, *, reach="self", tags=(), carried=(), probe=None, subset=False, guard=None,
                 expected=None, **options):
        super().__init__(portal, **options)
        self.reach, self.tags, self.carried = reach, frozenset(tags), tuple(carried)
        self.probe_text, self.subset, self.guard, self._expected = probe, subset, guard, expected
        self.probe = self.carry_paths = None

    def compile(self, name):
        super().compile(name)
        if self.reach not in ("self", "hub", "pair"):
            raise ValueError("field %s: reach is self, hub or pair" % name)
        self.probe = engine.Path(self.probe_text) if self.probe_text else None
        self.carry_paths = tuple(_carry_path(text) for text in self.carried)
        self.items = None
        if self.portal is not None and self.portal.segments[-1][1] is not None:
            outer = re.sub(r"\[[^\]]*\]$", "", self.portal.text)
            self.items = engine.Path(outer) if "$key" not in outer else None
        return self

    def add(self, document, key, value):
        """Add the element; the list must exist already, since the restore of an add into a list the add made would
        leave an empty list behind instead of none."""
        if self.items is not None and not isinstance(self.items.get(document), list):
            raise engine.Refusal("shape", "ILAI: there is no %s list here to add to, and one made by Ilai could not be "
                                 "taken away again exactly" % self.name)
        engine.Field.add(self, document, key, value)

    def put(self, document, key, value):
        if self.carry_paths and value is not ABSENT and value is not None:
            value = copy.deepcopy(value)
            old = self.get(document, key)
            for parts in self.carry_paths:
                _carry(old, value, parts)
        self.write(document, key, value)

    def write(self, document, key, value):
        engine.Field.put(self, document, key, value)

    def show(self, value):
        return _masked(engine.Field.show(self, value))

    def expected(self, ctx, step, key, document):
        """What the probe must find on the gateway once `document` (the portal object) is delivered."""
        if self._expected is not None:
            return self._expected(self, ctx, step, key, document)
        return self.get(document, key)

    def view(self, node):
        """The gateway's node as the probe compares it."""
        return node

    def gateway_node(self, ctx, name, key):
        """The probe's node in the gateway's active configuration: (readable, node)."""
        values = ctx.gateway_values(name, [(self.probe, key)])["values"][0]
        return True, values[0] if len(values) == 1 else ABSENT


def _parts(key, count):
    if not isinstance(key, str):
        return None
    parts = key.split("|", count - 1)
    return parts if len(parts) == count and all(parts) else None


_NESTED_SEGMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:\[(?:([A-Za-z_][A-Za-z0-9_]*)=\$([1-3])|#\$([1-3]))\])?")


class Nested(SiteField):
    """A field that selects more than one list element, its key the parts joined by "|" (e.g. "GE3|rad1").

    The engine's path grammar takes one key, so the engine is given the outer selection (part 1) as the field's portal
    path, and every Field method here walks the whole path:
      dcfg_interfaces[intf_name=$1].intf_radius_inline[rad_name=$2].rad_secret
      dcfg_sig_ipsec[destination_id=$1].cfg.ipsec_endpoints[#$2]           ([#$n]: the element at the index part n)
    `probe` is the same walk in the gateway's active configuration (device_config.…).
    """

    def __init__(self, nested, **options):
        self.segments = []
        for text in nested.split("."):
            match = _NESTED_SEGMENT.fullmatch(text)
            if not match:
                raise ValueError("nested path %r has a malformed segment %r" % (nested, text))
            member, attribute, by_member, by_index = match.groups()
            select = None if not (by_member or by_index) else (
                ("member", attribute, int(by_member)) if by_member else ("index", int(by_index)))
            self.segments.append((member, select))
        self.count = max(select[-1] for _, select in self.segments if select)
        first = next(i for i, (_, select) in enumerate(self.segments) if select)
        member, select = self.segments[first]
        if select[0] != "member" or select[2] != 1 or self.count < 2:
            raise ValueError("nested path %r starts with a member selection by part 1" % nested)
        outer = [m for m, _ in self.segments[:first]] + ["%s[%s=$key]" % (member, select[1])]
        self.inner = tuple(self.segments[first + 1:])
        probe = options.pop("probe", False)
        super().__init__(".".join(outer), **options)
        self.probe_outer = None
        if probe:
            if outer[0] != "device_config_raw":
                raise ValueError("a probed nested path starts in device_config_raw")
            self.probe_outer = ".".join(["device_config"] + outer[1:])

    def compile(self, name):
        super().compile(name)
        self.probe = engine.Path(self.probe_outer) if self.probe_outer else None
        return self

    @staticmethod
    def _walk(start, segments, parts):
        nodes = [(None, None, start)]
        for member, select in segments:
            found = []
            for _, _, value in nodes:
                if not isinstance(value, dict) or member not in value:
                    continue
                child = value[member]
                if select is None:
                    found.append((value, member, child))
                elif isinstance(child, list) and select[0] == "member":
                    found.extend((child, i, e) for i, e in enumerate(child)
                                 if isinstance(e, dict) and e.get(select[1]) == parts[select[2] - 1])
                elif isinstance(child, list):
                    index = parts[select[1] - 1]
                    if re.fullmatch(r"\d{1,3}", index) and int(index) < len(child):
                        found.append((child, int(index), child[int(index)]))
            nodes = found
        return nodes

    def _nodes(self, document, key, segments=None):
        parts = _parts(key, self.count)
        return [] if parts is None else self._walk(document, self.segments if segments is None else segments, parts)

    def get(self, document, key=None):
        found = self._nodes(document, key)
        if len(found) > 1:
            raise ValueError("field %s selects more than one node" % self.name)
        return found[0][2] if found else ABSENT

    def write(self, document, key, value):
        found = self._nodes(document, key)
        if len(found) > 1:
            raise ValueError("field %s selects more than one node" % self.name)
        if found:
            parent, slot, _ = found[0]
            if value is ABSENT:
                del parent[slot]
            else:
                parent[slot] = value
            return
        if value is ABSENT:
            return
        member, select = self.segments[-1]
        parents = self._nodes(document, key, self.segments[:-1])
        if select is not None or len(parents) != 1 or not isinstance(parents[0][2], dict):
            raise engine.Refusal("shape", "ILAI: field %s has nothing to set here" % self.name)
        parents[0][2][member] = value

    def add(self, document, key, value):
        """Append the element (a member selection), or insert it at its index (an index selection, the inverse of a
        remove); the list must exist already (SiteField.add)."""
        member, select = self.segments[-1]
        parents = self._nodes(document, key, self.segments[:-1])
        if select is None or len(parents) != 1 or not isinstance(parents[0][2], dict) or (
                select[0] == "member" and self._nodes(document, key)):
            raise engine.Refusal("shape", "ILAI: field %s cannot add that element here" % self.name)
        items = parents[0][2].get(member)
        if not isinstance(items, list):
            raise engine.Refusal("shape", "ILAI: there is no %s list here to add to, and one made by Ilai could not be "
                                 "taken away again exactly" % self.name)
        if select[0] == "index":
            index = int(_parts(key, self.count)[select[1] - 1])
            if index > len(items):
                raise engine.Refusal("shape", "ILAI: field %s adds at the end of the list or before an element" %
                                     self.name)
            items.insert(index, value)
        else:
            items.append(value)

    def remove(self, document, key):
        found = self._nodes(document, key)
        if len(found) != 1:
            raise ValueError("field %s selects no single element to remove" % self.name)
        parent, slot, _ = found[0]
        del parent[slot]

    def erase(self, document, key):
        for parent, slot, _ in sorted(self._nodes(document, key), key=lambda node: node[1] if isinstance(node[1], int)
                                      else -1, reverse=True):
            del parent[slot]

    def all(self, document):
        found = [((), document)]
        for member, select in self.segments:
            following = []
            for parts, value in found:
                if not isinstance(value, dict) or member not in value:
                    continue
                child = value[member]
                if select is None:
                    following.append((parts, child))
                elif isinstance(child, list):
                    for index, element in enumerate(child):
                        if select[0] == "index":
                            following.append((parts + (str(index),), element))
                        elif isinstance(element, dict) and isinstance(element.get(select[1]), str):
                            following.append((parts + (element[select[1]],), element))
            found = following
        return [("|".join(parts), value) for parts, value in found]

    def element(self, document, key):
        """The element the last selection picks (the RADIUS server, the tunnel), or ABSENT."""
        last = max(i for i, (_, select) in enumerate(self.segments) if select)
        found = self._nodes(document, key, self.segments[:last + 1])
        return found[0][2] if len(found) == 1 else ABSENT

    def gateway_node(self, ctx, name, key):
        parts = _parts(key, self.count)
        values = ctx.gateway_values(name, [(self.probe, parts[0])])["values"][0]
        if len(values) != 1:
            return True, ABSENT
        found = self._walk(values[0], self.inner, parts)
        return True, found[0][2] if len(found) == 1 else ABSENT


class PolicyField(SiteField):
    """A segment's policy: vpol_name and vpol_id inside vnet_policy, set as QE assigns it and emptied as QE removes it
    (B:workflow/sites/site_workflow_rest.py:101-194); the other members of vnet_policy stay."""

    MEMBERS = ("vpol_name", "vpol_id")

    def __init__(self, **options):
        options.setdefault("assigns", "policy")  # (the policy it names: the object assign_created gates, and the
        #                                          field a created policy's restore reads to find its gateways)
        super().__init__("device_config_raw.dcfg_virtual_networks[vnet_name=$key].vnet_policy", **options)

    def get(self, document, key=None):
        node = self.portal.get(document, key)
        return {m: node[m] for m in self.MEMBERS if m in node} if isinstance(node, dict) else node

    def write(self, document, key, value):
        node = self.portal.get(document, key)
        if value is ABSENT:
            if isinstance(node, dict):
                for member in self.MEMBERS:
                    node.pop(member, None)
                if not node:
                    self.portal.put(document, key, ABSENT)
            return
        if not isinstance(node, dict):
            self.portal.put(document, key, dict(value))
            return
        for member in self.MEMBERS:
            if member in value:
                node[member] = value[member]
            else:
                node.pop(member, None)

    def erase(self, document, key):
        self.write(document, key, ABSENT)

    def show(self, value):
        return (value.get("vpol_name") or None) if isinstance(value, dict) else None

    def resolve(self, ctx, step, key, value):
        if value is None:
            return {"vpol_name": "", "vpol_id": ""}
        created = ctx.created.get(("policy", value))
        found = [created] if created is not None else [
            p for p in ctx.list("/v2/policies") if isinstance(p, dict) and p.get("name") == value]
        if len(found) != 1 or not isinstance(found[0].get("id"), str):
            raise engine.Refusal("shape", "ILAI: no single policy named %s on this portal" % ctx.label(value))
        engine.assign_created(ctx, "policy", found[0]["id"], value, step, self)  # (R26: the restore gate)
        return {"vpol_name": found[0]["name"], "vpol_id": found[0]["id"]}



class FrrField(SiteField):
    """FRR command sets as free text (_frr's grammar), on the dcfg_frr_cli_configuration object. Its value is ABSENT
    (no object), None (an object without command sets), the text, or the stored list when no text can hold it exactly,
    so every state comes back as it was. The gateway gets no command sets while `enabled` is false
    (dp/site.utils.go:177-180)."""

    def get(self, document, key=None):
        node = self.portal.get(document, key)
        if not isinstance(node, dict):
            return node
        if "cmd_sets" not in node:
            return None
        text = _frr_text(node["cmd_sets"])
        return node["cmd_sets"] if text is None else text

    def write(self, document, key, value):
        node = self.portal.get(document, key)
        if value is ABSENT:
            self.portal.put(document, key, ABSENT)
            return
        if not isinstance(node, dict):
            node = {}
            self.portal.put(document, key, node)
        if value is None:
            node.pop("cmd_sets", None)
        else:
            node["cmd_sets"] = _frr_sets(value) if isinstance(value, str) else copy.deepcopy(value)

    def erase(self, document, key):
        node = self.portal.get(document, key)
        if isinstance(node, dict):
            node.pop("cmd_sets", None)
            if not node:
                self.portal.put(document, key, ABSENT)

    def show(self, value):
        return value if not isinstance(value, list) else {"cmd_sets": len(value)}

    def expected(self, ctx, step, key, document):
        node = self.portal.get(document, key)
        if not isinstance(node, dict):
            return ABSENT
        return [] if node.get("enabled") is False else node.get("cmd_sets", ABSENT)


class TagField(SiteField):
    """An edge tag and its values (dcfg_tags). The portal keeps tags apart and gives each value an id, which policies
    match (dp/site.utils.go:410-418), so ids never travel in a value: a write keeps the id of every value that stays,
    and a tag's value is never removed (it could not come back under its id)."""

    def get(self, document, key=None):
        node = self.portal.get(document, key)
        if not isinstance(node, dict):
            return node
        view = {name: item for name, item in node.items() if name != "inftag_values"}
        view["inftag_values"] = [{name: item for name, item in value.items() if name != "inftag_id"}
                                 if isinstance(value, dict) else value for value in node.get("inftag_values") or []]
        return view

    def write(self, document, key, value):
        node = self.portal.get(document, key)
        if isinstance(value, dict) and isinstance(node, dict):
            ids = {item.get("inftag_value"): item.get("inftag_id") for item in node.get("inftag_values") or []
                   if isinstance(item, dict) and item.get("inftag_id")}
            value = copy.deepcopy(value)
            for item in value.get("inftag_values") or []:
                if isinstance(item, dict) and item.get("inftag_value") in ids:
                    item["inftag_id"] = ids[item["inftag_value"]]
        engine.Field.put(self, document, key, value)

    def resolve(self, ctx, step, key, value):
        if not isinstance(value, list):
            raise engine.Refusal("shape", "ILAI: an edge tag is set with its values")
        return {"inftag_name": key, "inftag_values": [{"inftag_value": item} for item in value]}

    def show(self, value):
        return [item.get("inftag_value") for item in value.get("inftag_values") or [] if isinstance(item, dict)] \
            if isinstance(value, dict) else value

    def view(self, node):
        if not isinstance(node, dict):
            return node
        return {"inftag_name": node.get("inftag_name"), "inftag_values": [
            {"inftag_value": item.get("inftag_value")} for item in node.get("inftag_values") or []
            if isinstance(item, dict)]}


# ---- value resolution (the portal's form of a declared value; a remove carries none) ----
def _removing(step, field, key):
    return any(op.get("op") == "remove" and op.get("field") == field and op.get("key") == key for op in _patch(step))


def _same_as_key(member, field):
    def resolve(ctx, step, key, value):
        if _removing(step, field, key):
            return value
        if not isinstance(value, dict):
            raise engine.Refusal("shape", "ILAI: an add or replace of %s gives the whole element" % field)
        if value.get(member) != key:
            raise engine.Refusal("shape", "ILAI: the element's %s must be its key" % member)
        return value
    return resolve


def _label(ctx, step, key, value):
    if value not in (None, key):
        raise engine.Refusal("shape", "ILAI: a label's value is its key")
    return None if _removing(step, "labels", key) else key


def _ntp(ctx, step, key, value):
    if value is None:
        return ""
    found = [n for n in ctx.list("/v2/ntp-configs") if isinstance(n, dict) and n.get("name") == value]
    if len(found) != 1 or not isinstance(found[0].get("id"), str):
        raise engine.Refusal("shape", "ILAI: no single NTP configuration named %s on this portal" % ctx.label(value))
    return found[0]["id"]


def _user(ctx, step, key, value):
    if value not in (None, key):
        raise engine.Refusal("shape", "ILAI: a user binding is named by the user's name")
    if _removing(step, "auth_binding_users", key):
        return None
    created = ctx.created.get(("user", key))
    found = [created] if created is not None else [
        u for u in ctx.list("/v2/users") if isinstance(u, dict) and u.get("name") == key]
    if len(found) != 1 or not isinstance(found[0].get("id"), str):
        raise engine.Refusal("shape", "ILAI: no single user named %s on this portal" % ctx.label(key))
    return {"dcfga_entity_id": found[0]["id"], "dcfga_entity_name": key}


def _tunnels(ctx, step, key, value):
    """VPN tunnels name their peer by its portal name (peer); the portal stores its id (peer_vpngw_id)."""
    peers = None
    tunnels = []
    for tunnel in value:
        tunnel = dict(tunnel)
        if "peer" in tunnel:
            name = tunnel.pop("peer")
            created = ctx.created.get(("vpn_peer", name))
            if created is None:
                peers = peers if peers is not None else ctx.list("/v2/vpnpeers")
                found = [p for p in peers if isinstance(p, dict) and p.get("name") == name]
                created = found[0] if len(found) == 1 and isinstance(found[0].get("id"), str) else None
            if created is None:
                raise engine.Refusal("shape", "ILAI: no single VPN peer named %s on this portal" % ctx.label(name))
            tunnel["peer_vpngw_id"] = created["id"]
        if not isinstance(tunnel.get("peer_vpngw_id"), str):
            raise engine.Refusal("shape", "ILAI: each VPN tunnel names its peer")
        tunnels.append(tunnel)
    return tunnels


def _testbed_addresses(ctx):
    return {address for addresses in (ctx.addresses or {}).values() for address in addresses or ()
            if isinstance(address, str)}


def _endpoint(members):
    """An outside endpoint (§2.17): a destination the operator listed, or an address of a device of this testbed. The
    engine gives a destination reference as the listed value, and refuses a literal that is not a testbed address
    before this; the address is checked again here."""

    def resolve(ctx, step, key, value):
        if value is None:
            return None  # (a remove)
        address = value
        listed = {entry.get("value") for entry in (ctx.destinations or {}).values() if isinstance(entry, dict)
                  and entry.get("kind") == "host"}
        if address not in _testbed_addresses(ctx) | listed:
            raise engine.Refusal("destination", "ILAI: an endpoint outside the testbed must be a destination the "
                                 "operator listed")
        try:
            _ipv4(address)
        except ValueError:
            raise engine.Refusal("destination", "ILAI: the endpoint is not an IPv4 address") from None
        return {member: address for member in members} if members else address

    return resolve


def _radius_inline(ctx, step, key, value):
    """§2.17: an interface's RADIUS servers are outside destinations (802.1X goes to them). A server address the
    interface does not have yet must be a device of this testbed or a host the operator listed (_endpoint). A server
    with an id takes the tenant RADIUS object's address and secret (_radius_servers), so an id comes only from the
    server of that rad_name the interface has already (T3: no portal id from a declaration; T6: no unchecked address)."""
    servers = [server for interface in _interfaces((step.current or {}).get("device_config_raw"))
               if interface["intf_name"] == key for server in _list(interface.get("intf_radius_inline"))
               if isinstance(server, dict)]
    before = {server.get("rad_server_ip") for server in servers}
    ids = {server.get("rad_name"): server.get("id") for server in servers if server.get("id")}
    for server in _list(value):
        address = server.get("rad_server_ip") if isinstance(server, dict) else None
        if isinstance(server, dict) and "id" in server and (server.get("rad_name") not in ids or ids[
                server.get("rad_name")] != server["id"]):
            raise engine.Refusal("shape", "ILAI: a RADIUS server of %s names a tenant RADIUS object by a portal id the "
                                 "interface does not give it; a declaration never gives a portal id" %
                                 ctx.label(step.device))
        if address is not None and address not in before:
            _endpoint(())(ctx, step, key, address)
    return value


def _radius_lists(value, path=()):
    """The paths of every member below `value` whose name says it holds RADIUS servers (an interface's
    intf_radius_inline, a Wi-Fi network's wencr_radius_inline)."""
    found = []
    if isinstance(value, dict):
        for name, item in value.items():
            if isinstance(name, str) and "radius" in name.lower():
                found.append(path + (name,))
            found.extend(_radius_lists(item, path + (name,)))
    elif isinstance(value, list):
        for item in value:
            found.extend(_radius_lists(item, path))
    return found


def _subinterface(ctx, step, key, value):
    """A new sub-interface, whose element is its own key, is a whole interface: its inline RADIUS servers pass the
    checks interface_radius makes (_radius_inline: each new address a testbed device or a listed host, and an id only
    as the interface already gives it, which a new one never does). A RADIUS list anywhere else in it (a Wi-Fi
    network's) is checked by no field, so it is refused."""
    value = _same_as_key("intf_name", "sub_interfaces")(ctx, step, key, value)
    if _removing(step, "sub_interfaces", key) or not isinstance(value, dict):
        return value
    lists = _radius_lists(value)
    if any(path != ("intf_radius_inline",) for path in lists) or not isinstance(
            value.get("intf_radius_inline", []), list):
        raise engine.Refusal("shape", "ILAI: a sub-interface's RADIUS servers are its intf_radius_inline list; set "
                             "any other in a field of its own")
    _radius_inline(ctx, step, key, value.get("intf_radius_inline"))
    return value


# ---- guards of single fields ----
def _credentials(device):
    """QE's passwords for a testbed device (its pyATS credentials), in memory only."""
    found, sources = set(), []
    connections = getattr(device, "connections", None)
    if isinstance(connections, Mapping):
        sources.extend(c.get("credentials") for c in connections.values() if isinstance(c, Mapping))
    sources.append(getattr(device, "credentials", None))
    for credentials in sources:
        if isinstance(credentials, Mapping):
            for credential in credentials.values():
                password = credential.get("password") if isinstance(credential, Mapping) else None
                password = getattr(password, "plaintext", password)
                if isinstance(password, str) and password:
                    found.add(password)
    return found


def _lockout(kind, ctx, step, field, key):
    """§2.15: never change a password QE reaches the gateway with, compared in memory with the portal's value, or the
    one the gateway derives from its overlay key while no password is configured."""
    credentials = _credentials((ctx.gateways or {}).get(step.device))
    if not credentials:
        return
    general = ((step.current or {}).get("device_config_raw") or {}).get("dcfg_general") or {}
    label = ctx.label(step.device)
    which = {"ssh_password": ("ssh",), "localui_password": ("localui",), "overlay_psk": ("ssh", "localui")}[field.name]
    for name in which:
        what = "SSH" if name == "ssh" else "local UI"
        configured = general.get("dcfg_ssh_password" if name == "ssh" else "dcfg_localui_password")
        if isinstance(configured, str) and configured:
            if field.name != "overlay_psk" and configured in credentials:
                raise engine.Refusal("lockout", "ILAI: QE reaches %s with its %s password; Ilai does not change it" %
                                     (label, what))
            continue
        status, data = ctx.get("/v2/gateways/%s/%s-password" % (step.id, name))
        calculated = data.get("calculated") if status == 200 and isinstance(data, dict) else None
        if not isinstance(calculated, str):
            raise engine.Refusal("lockout", "ILAI: %s's %s password is derived from its overlay key and could not be "
                                 "read to prove QE does not use it" % (label, what))
        if calculated in credentials:
            raise engine.Refusal("lockout", "ILAI: QE reaches %s with the %s password derived from its overlay key; "
                                 "Ilai does not change it" % (label, what))


def _identity(kind, ctx, step, field, key):
    current = step.current or {}
    pubkey = field.get(current, key)
    if current.get("is_activated") or (isinstance(pubkey, str) and pubkey):
        raise engine.Refusal("management-path", "ILAI: the overlay public key is %s's activated identity; changing it "
                             "cuts its path to the portal" % ctx.label(step.device))


def _radius_object(kind, ctx, step, field, key):
    server = field.element(step.current or {}, key)
    if isinstance(server, dict) and server.get("id"):
        raise engine.Refusal("shape", "ILAI: this RADIUS server of %s takes its secret from the tenant's RADIUS "
                             "server object (dp/site.utils.go:601-683); change that object instead" %
                             ctx.label(step.device))


def _whole_interface(kind, ctx, step, field, key):
    """A whole interface element is proved by comparing the gateway's with the portal's. A gateway that names its
    interfaces by their devices (intf_name_logical holds the portal's name: fixupInterfaceConfig) shows a different
    element, so such a change could never be proved there; refused before the write (as when its interfaces cannot
    be read)."""
    try:
        nodes = ctx.gateway_values(step.device, [(ACTIVE_INTERFACES, None)])["values"][0]
    except InterruptedError:
        raise
    except Exception:
        nodes = None
    active = nodes[0] if nodes and len(nodes) == 1 and isinstance(nodes[0], list) else None
    if active is None or any(isinstance(i, dict) and isinstance(i.get("intf_name_logical"), str) and i[
            "intf_name_logical"] and i["intf_name_logical"] != i.get("intf_name") for i in active):
        raise engine.Refusal("shape", "ILAI: %s names its interfaces by their devices (or they could not be read), so "
                             "a whole interface element could not be proved on it" % ctx.label(step.device))


# ---- a field the gateway takes from another setting (BWAN-22753) ----
OVERLAID = frozenset(("interface_bandwidth_tx", "interface_bandwidth_rx"))
# R27 (R1 part b): the overlay member each of them is taken from, which is what the refusal points at.
OVERLAID_MEMBER = {"interface_bandwidth_tx": "ovly_tx_bw_kbps", "interface_bandwidth_rx": "ovly_rx_bw_kbps"}


def _overlaid(kind, ctx, step, fields):
    """BWAN-22753 (live, 6 Dec, proved): on an interface that carries an overlay, infhostd overwrites
    intf_bandwidth_tx_kbps and intf_bandwidth_rx_kbps with the overlay's ovly_tx_bw_kbps and ovly_rx_bw_kbps
    (hostd/infhostd_hostconfig_linux.go, infiot tag R7.0.166: `if oneIntf.IntfOverlay != nil { oneIntf.IntfBandwidthRxKbps
    = oneIntf.IntfOverlay.OvlyRxBwKbps; oneIntf.IntfBandwidthTxKbps = oneIntf.IntfOverlay.OvlyTxBwKbps }`; a LAG master's
    with applyLagOverlay). So a change to either member is acknowledged by the portal and never shown on the gateway: the
    engine polled "mismatch" every 16 s until the stage timed out. Refused before any write, from the portal's own
    configuration -- the condition infhostd tests, IntfOverlay != nil: an object, even an empty one, and not a null
    member -- and the change is the overlay's to make. An interface without one keeps today's behaviour."""
    for field, _, key in fields:
        if field.name not in OVERLAID:
            continue
        interface = next((i for i in _interfaces((step.current or {}).get("device_config_raw"))
                          if i["intf_name"] == key), None)
        if not isinstance((interface or {}).get("intf_overlay"), dict):
            continue
        raise engine.Refusal("overridden-field", "ILAI: %s carries an overlay: the gateway takes its bandwidth from "
                             "the overlay (intf_overlay ovly_tx_bw_kbps/ovly_rx_bw_kbps), so %s would not change it; "
                             "change interface_overlay member %s instead" % (
                                 ctx.label(key), field.name, OVERLAID_MEMBER[field.name]))


def _brought_ids(value, found=None, name=None):
    """The strings of a declared value where a portal id would be (_PORTAL_ID, _NOT_PORTAL_IDS)."""
    found = [] if found is None else found
    if isinstance(value, dict):
        for member, item in value.items():
            _brought_ids(item, found, member)
    elif isinstance(value, list):
        for item in value:
            _brought_ids(item, found, name)
    elif isinstance(value, str) and value and (_PORTAL_ID.fullmatch(value) or (
            isinstance(name, str) and name not in _NOT_PORTAL_IDS and re.search(r"(?:^|_)ids?$", name))):
        found.append(value)
    return found


def _mentions(value, needle):
    """Whether a string leaf of `value` is `needle`."""
    if isinstance(value, dict):
        return any(_mentions(item, needle) for item in value.values())
    if isinstance(value, list):
        return any(_mentions(item, needle) for item in value)
    return value == needle


def _tag_values(kind, ctx, step, field, key):
    before, after = field.get(step.current or {}, key), field.get(step.desired or {}, key)
    if isinstance(before, dict) and not set(field.show(before)) <= set(field.show(after) or ()):
        raise engine.Refusal("unprovable-restore", "ILAI: removing a value of an edge tag loses the portal's id that "
                             "policies match, so it cannot be put back exactly")


def _clients(kind, ctx, step, field, key):
    """§2.15: every client a change reaches is a testbed device or created in the transaction."""
    own = set(ctx.addresses or {}) | set(ctx.gateways or {})
    created = {name for (kind_name, name) in (ctx.created or {}) if kind_name == "client"}
    outside = [c for c in ctx.list("/v2/clients") if isinstance(c, dict) and c.get("name") not in own | created]
    if outside:
        raise engine.Refusal("blast-radius", "ILAI: %s's client address settings reach %d BWAN client(s) outside "
                             "this testbed" % (ctx.label(step.device), len(outside)))


def _peers(kind, ctx, step, field, key):
    """§2.17: a VPN tunnel's peer is a testbed device, or a destination the operator listed."""
    before = {t.get("peer_vpngw_id") for t in _list(field.get(step.current or {}, key)) if isinstance(t, dict)}
    allowed = _testbed_addresses(ctx) | {e.get("value") for e in (ctx.destinations or {}).values()
                                         if isinstance(e, dict) and e.get("kind") == "host"}
    for tunnel in _list(field.get(step.desired or {}, key)):
        ident = tunnel.get("peer_vpngw_id") if isinstance(tunnel, dict) else None
        if ident in before:
            continue
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", ident):
            raise engine.Refusal("shape", "ILAI: a VPN tunnel's peer has no portal id")
        status, peer = ctx.get("/v2/vpnpeers/%s" % ident)
        if status != 200 or not isinstance(peer, dict):
            raise engine.Refusal("shape", "ILAI: a VPN tunnel's peer is not on this portal")
        if peer.get("ip_address") not in allowed:
            raise engine.Refusal("destination", "ILAI: the VPN peer %s is outside this testbed and not a destination "
                                 "the operator listed" % ctx.label(peer.get("name") or ident))


def _list(value):
    return value if isinstance(value, list) else []


# ---- the gateway's paths (§2.16) ----
def _route_member(route, member):
    found = re.search(r"\b%s (\S+)" % member, route or "")
    return found.group(1) if found else None


def portal_path(text):
    """PATH_READ's answer: {"host", "routes": {address: {dev, src, via, proto}}, "resolvers": {...}}, or None when it
    does not map the path: no portal address, a route without its device, an IPv6 route to the portal (the map follows
    IPv4 only), or a resolver whose upstream servers are unknown (an IPv6 one, or one the gateway answers itself, on
    loopback or through lo). A hop's proto is its FIB entry's protocol ("boot" when iproute2 prints none), None when
    that entry could not be read (an iproute2 without fibmatch)."""
    lines = (text or "").replace("\r", "").splitlines()
    if not lines or lines[-1].strip() != "ILAI_PORTAL_PATH_OK":
        return None
    path, hops = {"host": None, "routes": {}, "resolvers": {}}, {}
    for line in lines[:-1]:
        kind, _, rest = line.partition(" ")
        if kind == "portal":
            path["host"] = rest.strip()
        elif kind == "route6":
            address, _, route = rest.partition(" ")
            try:
                ipaddress.IPv6Address(address)
            except ValueError:
                return None
            if route.strip():
                return None  # (the gateway may reach the portal over IPv6)
            path.setdefault("ipv6", []).append(address)  # (no route to it yet: an IPv6 change could give one)
        elif kind == "fib":
            address, _, entry = rest.partition(" ")
            if address in hops and entry.strip():
                hops[address]["proto"] = _route_member(entry, "proto") or "boot"
        elif kind in ("route", "dns"):
            address, _, route = rest.partition(" ")
            try:
                parsed = ipaddress.IPv4Address(address)
            except ValueError:
                return None
            hop = {"dev": _route_member(route, "dev"), "src": _route_member(route, "src"),
                   "via": _route_member(route, "via"), "proto": None}
            local = hop["dev"] == "lo" or route.lstrip().startswith("local ")
            if not hop["dev"] or (kind == "dns" and (parsed.is_loopback or local)):
                literal = _is_ipv4(path["host"])
                if kind == "route" or not literal:
                    return None
                continue
            path["routes" if kind == "route" else "resolvers"][address] = hops[address] = hop
    if not path["host"] or not path["routes"]:
        return None
    if _is_ipv4(path["host"]):
        path["resolvers"] = {}
    return path


def legacy_frr(text):
    """LEGACY_FRR_READ's answer: the route and aggregate lines of the gateway's legacy FRR CLI file, None when it has
    none, or False when the file could not be read."""
    lines = (text or "").replace("\r", "").splitlines()
    if not lines or lines[-1].strip() != "ILAI_LEGACY_FRR_OK":
        return False
    if len(lines) == 1:
        return None
    return lines[1:-1] if lines[0].strip() == "ILAI_LEGACY_FRR_FILE" else False


def _is_ipv4(text):
    try:
        ipaddress.IPv4Address(text)
        return True
    except (ValueError, TypeError):
        return False


def _interfaces(config):
    return [i for i in ((config or {}).get("dcfg_interfaces") or []) if isinstance(i, dict)
            and isinstance(i.get("intf_name"), str)]


def _owns(interface, address):
    return bool(address) and address in {a.get("intf_address") for a in interface.get("intf_addresses") or []
                                         if isinstance(a, dict)}


def _made_over(device, name):
    """Whether the kernel device is the interface `name` or made over it: a VLAN sub-interface (name.N) or its PPPoE
    session (infpppoe's ifname <device>_ppp). Names compare without regard to case."""
    device, name = device.lower(), name.lower()
    return device == name or device.startswith(name + ".") or device == name + "_ppp"


def on_path(current, path, active=None):
    """(the portal interfaces that carry the path, in lower case; the hops' devices that map to none). A hop maps to
    the interface its device is or is made over, by the portal's name or, through the gateway's active configuration
    `active` (dcfg_interfaces), by its device name; and to the interface that owns its source address. Then the
    members of an on-path bridge or LAG and the parent of an on-path sub-interface. Only the loopback device is known
    not to be the portal's (§2.16: a path that does not map refuses)."""
    interfaces = _interfaces((current or {}).get("device_config_raw"))
    applied = [(i["intf_name"], i.get("intf_name_logical") if isinstance(i.get("intf_name_logical"), str)
                else i["intf_name"], i) for i in (active if isinstance(active, list) else [])
               if isinstance(i, dict) and isinstance(i.get("intf_name"), str)]
    names, unmapped = set(), []
    for hop in list(path["routes"].values()) + list(path["resolvers"].values()):
        found = {i["intf_name"].lower() for i in interfaces
                 if _made_over(hop["dev"], i["intf_name"]) or _owns(i, hop["src"])}
        found.update(logical.lower() for device, logical, interface in applied if _made_over(hop["dev"], device)
                     or _made_over(hop["dev"], logical) or _owns(interface, hop["src"]))
        if not found and hop["dev"] != "lo":
            unmapped.append(hop["dev"])
        names |= found
    while True:
        more = set()
        for interface in interfaces:
            if interface["intf_name"].lower() in names:
                more.update(m.lower() for m in interface.get("binf_bridge_members") or [] if isinstance(m, str))
                lag = interface.get("intf_lag_config") if isinstance(interface.get("intf_lag_config"), dict) else {}
                more.update(m.lower() for m in lag.get("members") or [] if isinstance(m, str))
                if isinstance(interface.get("intf_subif_parent_name"), str):
                    more.add(interface["intf_subif_parent_name"].lower())
        if more <= names:
            return names, unmapped
        names |= more


_FRR_ROUTE = re.compile(r"\s*(?:ip route|aggregate-address)\s+(\d+\.\d+\.\d+\.\d+)(?:/(\d+)|\s+(\d+\.\d+\.\d+\.\d+))?")


def _frr_prefixes(value):
    """The destinations of FRR's own routes in command sets (text or stored list): `ip route` (a static route) and BGP's
    `aggregate-address` (installed locally too). A prefix that cannot be read covers everything."""
    if isinstance(value, str):
        lines = value.split("\n")
    else:
        lines = [line for item in _list(value) for line in _list(item.get("cmds") if isinstance(item, dict) else None)]
    found = []
    for line in lines:
        match = _FRR_ROUTE.match(line) if isinstance(line, str) else None
        if match:
            address, length, mask = match.groups()
            found.append(address + "/" + (length or mask or "32"))
    return found


def _covers(prefix, addresses):
    try:
        network = ipaddress.IPv4Network(prefix, strict=False)
    except (ValueError, TypeError):
        return True  # (a destination that cannot be read is not proved to miss the path)
    return any(ipaddress.IPv4Address(address) in network for address in addresses)


def _on_path_prefix(peer, documents, carrying):
    """Review 4, P2-6: whether IPv4 address `peer` lies inside a connected prefix of an interface that carries the path
    (`carrying`, in lower case) in one of `documents` (gateway objects), or such an interface has an IPv4 address whose
    prefix its configuration does not give (DHCP, PPPoE, or one that cannot be read: not proved to miss the peer)."""
    try:
        peer = ipaddress.IPv4Address(peer)
    except (ValueError, TypeError):
        return True
    for document in documents:
        for interface in _interfaces((document or {}).get("device_config_raw")):
            if interface["intf_name"].lower() not in carrying:
                continue
            for record in interface.get("intf_addresses") or []:
                if not isinstance(record, dict) or (record.get("intf_family") or "ipv4") != "ipv4":
                    continue
                if record.get("intf_proto") not in _STATIC_PROTOS:
                    return True
                try:
                    network = ipaddress.IPv4Network("%s/%s" % (record.get("intf_address"), record.get("intf_mask")),
                                                    strict=False)
                except (ValueError, TypeError):
                    return True
                if peer in network:
                    return True
    return False


def _covers6(address, mask, addresses):
    """Whether IPv6 address/mask (a prefix length, or a mask in address form) covers one of `addresses`; True when it
    cannot be read."""
    try:
        mask = str(mask)
        length = int(mask) if mask.isdigit() else bin(int(ipaddress.IPv6Address(mask))).count("1")
        network = ipaddress.IPv6Network("%s/%d" % (address, length), strict=False)
    except (ValueError, TypeError):
        return True
    return any(ipaddress.IPv6Address(other) in network for other in addresses)


def _dns_values(value, inside=False):
    """Every value under a member whose name mentions dns (IPv4 or IPv6, or a name), in an interface's addresses."""
    if isinstance(value, dict):
        return {found for name, item in value.items() for found in _dns_values(item, inside or "dns" in str(name))}
    if isinstance(value, list):
        return {found for item in value for found in _dns_values(item, inside)}
    return {value} if inside and isinstance(value, str) and value.strip() else set()


def _prefixes(value):
    routes = value if isinstance(value, list) else [value]
    return [route.get("rt_destination") for route in routes if isinstance(route, dict)]


# A FIB entry's protocols that FRR never installs (iproute2's names: a connected route, ip route without a protocol,
# systemd-networkd's static and DHCP routes, an IPv6 RA, an ICMP redirect). FRR's are bgp, ospf, zebra, a number...
_NOT_LEARNED = ("kernel", "boot", "static", "dhcp", "ra", "redirect")
_STATIC_PROTOS = ("static", "dhcp_server", "dhcp_relay")  # (an address and a mask given; infcfgex_types.go INTF_PROTO_*)
_FOOTPRINT = ("intf_family", "intf_proto", "intf_address", "intf_mask", "intf_gateway")


def _l3(config, name):
    """What interface `name` of a gateway configuration puts into its routing table (geninterfaceconfig.go), or None
    for nothing (absent, disabled, or switched: no L3): (its metric class, whether OSPF runs on it, its addresses'
    family, protocol, address, mask and gateway). A static address (static, dhcp_server, dhcp_relay) gives its
    connected prefix, and its gateway a default route (never a DHCP relay's); a DHCP or PPPoE address learns both at run
    time. A default route's metric is the next of its class: metered (ovly_ismetered, ovly_isbackup, a usb name) or
    not, in the order of the interfaces."""
    for interface in _interfaces(config):
        if interface["intf_name"].lower() == name.lower():
            break
    else:
        return None
    if interface.get("intf_disabled") is True or interface.get("intf_mode") == "switched":
        return None
    overlay = interface.get("intf_overlay") if isinstance(interface.get("intf_overlay"), dict) else {}
    metered = bool(overlay.get("ovly_ismetered") or overlay.get("ovly_isbackup") or "usb" in name.lower())
    ospf = isinstance(interface.get("intf_ospf_inline"), dict) and bool(interface["intf_ospf_inline"])
    addresses = frozenset(tuple(json.dumps(a.get(member), sort_keys=True) for member in _FOOTPRINT)
                          for a in interface.get("intf_addresses") or [] if isinstance(a, dict))
    return metered, ospf, addresses, frozenset(_dns_values(interface.get("intf_addresses")))


def _takes_path(current, desired, name, addresses, ipv6=()):
    """Why a change to interface `name`, which carries none of the path, could still take the gateway's path to the
    portal (§2.16), or None. Only when what it puts into the routing table or its resolvers change: then a connected
    prefix that covers a portal address or a resolver (or one that cannot be read), a default route that is new or of
    a new metric class (a gateway; a DHCP or PPPoE address), OSPF newly on it (the routes it learns cannot be mapped),
    or a new DNS server (the gateway may resolve the portal's name through it). An IPv6 record counts only while the
    portal's name has an IPv6 address (`ipv6`, none of it routed yet): an IPv6 default route, or a connected prefix
    that covers one, could move the gateway's connection there."""
    before = _l3((current or {}).get("device_config_raw"), name)
    after = _l3((desired or {}).get("device_config_raw"), name)
    if after is None or after == before:
        return None
    metered, ospf, records, servers = after
    old = before[2] if before is not None and before[0] == metered else frozenset()
    moved = " (of a new metric class)" if before is not None and before[0] != metered else ""
    for record in sorted(records):
        family, proto, address, mask, gateway = (json.loads(member) for member in record)
        family = family or "ipv4"  # (devicecfgschema.yaml: intf_family defaults to ipv4, P2-b review 3)
        if family == "ipv6" and ipv6:
            if proto in _STATIC_PROTOS:
                if not isinstance(address, str) or _covers6(address, mask, ipv6):
                    return "a connected IPv6 prefix of it covers the portal"
                if gateway not in (None, "") and proto != "dhcp_relay" and record not in old:
                    return "its IPv6 default route" + moved
            elif record not in old:
                return "the IPv6 address and default route it learns at run time (DHCP or autoconfiguration)" + moved
            continue
        if family != "ipv4":
            continue
        if proto in _STATIC_PROTOS:
            if not (isinstance(address, str) and isinstance(mask, str)) or _covers("%s/%s" % (address, mask),
                                                                                   addresses):
                return "a connected prefix of it covers the portal or a resolver"
            if gateway not in (None, "") and proto != "dhcp_relay" and record not in old:
                return "its default route" + moved
        elif record not in old:
            return "the address and default route it learns at run time (DHCP or PPPoE)" + moved
    if ospf and not (before is not None and before[1]):
        return "the routes OSPF learns on it"
    new = sorted(servers - (before[3] if before is not None else frozenset()))
    if new:
        return "new DNS servers on it, which could resolve the portal's name (%s)" % ", ".join(new[:2])
    return None


def _dns_servers(value, found=None, inside=False):
    """Every IPv4 address under a member whose name mentions dns, in an interface's addresses."""
    found = set() if found is None else found
    if isinstance(value, dict):
        for name, item in value.items():
            _dns_servers(item, found, inside or "dns" in str(name))
    elif isinstance(value, list):
        for item in value:
            _dns_servers(item, found, inside)
    elif inside and isinstance(value, str) and _is_ipv4(value):
        found.add(value)
    return found


# ---- the gateway's own reads ----
def _command(ctx, name, command):
    try:
        return ctx.gateway_command(name, command, timeout=20)
    except InterruptedError:
        raise
    except Exception:
        return None


def _last_json(text, kind):
    for line in reversed((text or "").replace("\r", "").splitlines()):
        line = line.strip()
        if line[:1] in ("{", "["):
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, kind):
                return value
    text = (text or "").strip()
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, kind) else None


def sessions(ctx, name):
    """The controller sessions of one gateway: {"bgp": [overlay IPs established], "overlay": [overlay IPs with a path
    up]}, or None when they could not be read."""
    try:
        nodes = ctx.gateway_values(name, [(CONTROLLERS, None)])["values"][0]
    except InterruptedError:
        raise
    except Exception:
        return None
    controllers = nodes[0] if len(nodes) == 1 and isinstance(nodes[0], list) else []
    ips = sorted({c["ovlay_ipv4"] for c in controllers if isinstance(c, dict) and isinstance(c.get("ovlay_ipv4"), str)})
    if not ips:
        return {"bgp": [], "overlay": []}
    summary = _last_json(_command(ctx, name, BGP_READ), dict)
    rows = _last_json(_command(ctx, name, OVERLAY_READ), list)
    if summary is None or rows is None:
        return None
    peers = (summary.get("ipv4Unicast") or {}).get("peers") if isinstance(summary.get("ipv4Unicast"), dict) else {}
    peers = peers if isinstance(peers, dict) else {}
    return {"bgp": [ip for ip in ips if isinstance(peers.get(ip), dict) and peers[ip].get("state") == "Established"],
            "overlay": [ip for ip in ips if any(isinstance(row, dict) and row.get("dsps_overlay_ip") == ip
                                                and _up(row.get("dsps_local_up")) and _up(row.get("dsps_remote_up"))
                                                for row in rows)]}


def _up(flag):
    return flag is True or flag == 1 or str(flag).lower() in ("true", "up")


def refresh_state(text):
    """REFRESH_READ's answer: (the gateway's clock, [(at, "Begin" | "failed" | "counts:")]), or None."""
    lines = (text or "").replace("\r", "").splitlines()
    if len(lines) < 2 or lines[-1].strip() != "ILAI_REFRESH_READ_OK" or not re.fullmatch(r"\d{9,11}",
                                                                                         lines[0].strip()):
        return None
    events = [(int(m.group(1)), m.group(2)) for m in (_REFRESH_LINE.match(line) for line in lines[1:-1]) if m]
    return int(lines[0].strip()), events


def refreshed(events, since):
    """A refresh began after `since` and completed, with no failure after it."""
    began = done = None
    for at, what in events:
        if at <= since:
            continue
        if what == "Begin":
            began, done = at, None
        elif what == "failed":
            began = done = None
        elif began is not None:
            done = at
    return done is not None


def _instant(text):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", text) \
        if isinstance(text, str) else None
    if not match:
        return None
    zone = "+00:00" if match.group(3) == "Z" else match.group(3)
    moment = datetime.datetime.fromisoformat(match.group(1) + zone).astimezone(datetime.timezone.utc)
    return moment.replace(tzinfo=None), match.group(2) or ""


def at_or_after(version, written):
    """`version` is the same instant as `written` or later, compared at the coarser precision of the two (Q10)."""
    a, b = _instant(version), _instant(written)
    if a is None or b is None:
        return False
    digits = min(len(a[1]), len(b[1]))
    return (a[0], (a[1] + "0" * 9)[:digits]) >= (b[0], (b[1] + "0" * 9)[:digits])


def _patch(step):
    return [op for op in (step.entry or {}).get("patch") or () if isinstance(op, dict)]


# ---- the kind ----
class GatewayKind(engine.Kind):
    """The REST v2 gateway (F1): GET and PATCH /v2/gateways/{id}, named by the leased gateway (§2.2)."""

    resource = "/v2/gateways"
    graphql = "gateway"
    served = True  # (a serving tenant's MTHub fetches the site: getMTHubServedSite)
    actions = {"update": "gateway:update"}
    delivery = "site"
    named_by = "device"
    # site-impact-worker's stamp on each gateway a changed object reaches (siw/internal/processor.go; the configuration
    # version takes it when it is newer, dp/site.utils.go): metadata, never a change of the gateway (P2-8)
    volatile = ("dep_obj_changed_at",)

    def __init__(self):
        super().__init__(fields=_fields())

    def resolve(self, ctx, obj):
        name = ctx.device_name(obj["device"])
        found = [g for g in ctx.list(ctx.resource(self)) if isinstance(g, dict) and g.get("name") == name]
        if len(found) != 1 or not isinstance(found[0].get("id"), str):
            raise engine.Refusal("shape", "ILAI: no single portal gateway named %s" % ctx.label(name))
        raw = found[0].get("device_config_raw")
        if not isinstance(raw, dict) or raw.get("dcfg_name") != name:
            raise engine.Refusal("shape", "ILAI: the portal's gateway %s names a different site in its configuration" %
                                 ctx.label(name))
        return found[0]

    def _fields_of(self, step):
        """[(field, op, key)] of the step's operations (step.ops: built by the plan, kept by a resumed transaction)."""
        return [(field, op, key) for field, op, key, _ in step.ops if isinstance(field, SiteField)]

    def _tags(self, step):
        return frozenset().union(*(field.tags for field, _, _ in self._fields_of(step)))

    def affected(self, ctx, current, step):
        if step is None:
            return [current["name"]] if isinstance(current, dict) and isinstance(current.get("name"), str) else []
        return [step.device] if isinstance(step.device, str) else []

    def reached(self, ctx, step):
        """The other gateways the change reaches (§2.4 step 4): for a hub, every gateway whose assigned policy lists it
        in ovlay_hublist (B:workflow/policies/policy_workflow_rest.py:486-496); for an HA field, every other gateway
        with HA configured (the pair)."""
        reaches = {field.reach for field, _, _ in self._fields_of(step)}
        names = set()
        if reaches - {"self"}:
            gateways = [g for g in ctx.list(ctx.resource(self)) if isinstance(g, dict)]
            gateway = step.current or {}
            if "hub" in reaches:
                names |= _hub_users(ctx, gateway, gateways)
            if "pair" in reaches:
                names |= {g.get("name") for g in gateways if g.get("id") != gateway.get("id") and _has_ha(g)}
        return sorted(name for name in names - {step.device} if isinstance(name, str))

    def unlisted(self, ctx, step, phase, name):
        """R-FIX11 P2-1: a policy this step takes off the gateway's segments (a removal, or one policy replaced by
        another; in the restore, what the change assigned) must also be gone from its active configuration's
        activated_policies once it has the configuration, unless another segment of the gateway still holds it (the
        gateway lists the policies its own segments are assigned, dplaneapi sitePolicies; not its client policy). A
        gateway that keeps one is BWAN-22358. Only the gateway the step wrote is concerned: a site's new configuration
        goes to that site alone."""
        if name != step.device or not any(field.name == "segment_policy" for field, _, _ in self._fields_of(step)):
            return {}
        before, after = (step.current, step.desired) if phase == "change" else (step.desired, step.current)
        kept = _policy_ids(after)
        return {ident: label for ident, label in _policy_ids(before).items() if ident not in kept}

    def preconditions(self, ctx, step):
        reached = self.reached(ctx, step)
        outside = [name for name in reached if name not in (ctx.gateways or {})]
        if outside:
            raise engine.Refusal("blast-radius", "ILAI: the change to gateway %s reaches %s, which this lease does not "
                                 "hold" % (ctx.label(step.object), ", ".join(ctx.label(name) for name in outside[:4])))
        step.memo["reached"] = reached
        ctx.default_preconditions(step)
        if reached:
            _fetch_preconditions(self, ctx, reached)
        if self._tags(step) & SESSION_TAGS:
            found = {}
            for name in [step.device] + reached:
                found[name] = sessions(ctx, name)
                if found[name] is None:
                    raise engine.Refusal("unprovable-restore", "ILAI: %s's controller sessions could not be read, so "
                                         "their return after the restore could not be proved" % ctx.label(name))
            step.memo["sessions"] = found

    def guards(self, ctx, step):
        for op in (step.entry or {}).get("patch") or []:  # (T3: a portal id the gateway does not have yet)
            for ident in _brought_ids(op.get("value")):
                if not _mentions(step.current or {}, ident):
                    raise engine.Refusal("shape", "ILAI: a value for %s names a portal id that %s does not have; a "
                                         "declaration never gives a portal id" % (
                                             ctx.label(op.get("field")), ctx.label(step.device)))
        for field, _, key in self._fields_of(step):
            if field.guard is not None:
                field.guard(self, ctx, step, field, key)
        if self._tags(step) & PATH_TAGS:
            self._management(ctx, step)
        # (§2.16 is the stronger rule and comes first: an interface on the path is refused as that, as it always was)
        _overlaid(self, ctx, step, self._fields_of(step))

    def _management(self, ctx, step):
        """§2.16: a change to an object on the gateway's path to the portal is refused, and every interface, route, DNS
        and routing change when the path cannot be mapped: PATH_READ fails, or a hop's device maps to no interface (a
        PPPoE or LTE device, a renamed one the active configuration does not name). Routing: FRR's own routes and BGP
        aggregates that cover the path (the legacy FRR CLI's too, when frr_ignore_legacy_cli switches it), and every
        BGP/OSPF change while the path is learned over them (a FIB entry FRR installed, or whose protocol is not known;
        a next hop that is a BGP neighbor; an interface on it running OSPF)."""
        label = ctx.label(step.device)
        path = portal_path(_command(ctx, step.device, PATH_READ))
        if path is None:
            raise engine.Refusal("management-path", "ILAI: %s's path to the portal could not be mapped; interface, "
                                 "route, DNS and routing changes on it are refused" % label)
        try:
            nodes = ctx.gateway_values(step.device, [(ACTIVE_INTERFACES, None)])["values"][0]
            active = nodes[0] if len(nodes) == 1 and isinstance(nodes[0], list) else None
        except InterruptedError:
            raise
        except Exception:
            active = None  # (only the portal's names and addresses map the path then)
        carrying, unmapped = on_path(step.current, path, active)
        if unmapped:
            raise engine.Refusal("management-path", "ILAI: %s reaches the portal over %s, which no interface of its "
                                 "configuration names; interface, route, DNS and routing changes on it are refused" % (
                                     label, ctx.label(unmapped[0])))
        addresses = set(path["routes"]) | set(path["resolvers"])
        tags = self._tags(step)
        if "routing" in tags:
            raw_config = (step.current or {}).get("device_config_raw") or {}
            neighbors = {n.get("neighbor") for document in (step.current, step.desired) for n in _list(
                ((document or {}).get("device_config_raw") or {}).get("dcfg_bgp")) if isinstance(n, dict)}
            hops = list(path["routes"].values()) + list(path["resolvers"].values())
            via = {hop.get("via") for hop in hops} - {None}
            if any(hop.get("proto") is None for hop in hops):
                raise engine.Refusal("management-path", "ILAI: %s's path to the portal could not be mapped (the "
                                     "protocol of its routes is not known); BGP, OSPF and FRR changes on it are "
                                     "refused" % label)
            learned = sorted({hop["proto"] for hop in hops} - set(_NOT_LEARNED))
            if learned:
                raise engine.Refusal("management-path", "ILAI: %s's path to the portal is learned over FRR (a route "
                                     "of protocol %s, as BGP and OSPF install them); BGP, OSPF and FRR changes on it "
                                     "are refused" % (label, ctx.label(learned[0])))
            ospf = [i["intf_name"] for i in _interfaces(raw_config) if i["intf_name"].lower() in carrying
                    and i.get("intf_ospf_inline")]
            if via & neighbors or ospf:
                raise engine.Refusal("management-path", "ILAI: %s's path to the portal is learned over %s; BGP, OSPF "
                                     "and FRR changes on it are refused" % (label, "BGP neighbor %s" % ctx.label(
                                         sorted(via & neighbors)[0]) if via & neighbors else "OSPF on %s" % ctx.label(
                                             ospf[0])))
        for field, _, key in self._fields_of(step):
            before, after = field.get(step.current or {}, key), field.get(step.desired or step.current or {}, key)
            if "interface" in field.tags:
                interface = key.split("|", 1)[0] if isinstance(key, str) else key
                parents = {interface, interface.split(".", 1)[0]} | {
                    v.get("intf_subif_parent_name") for v in (before, after) if isinstance(v, dict)}
                for name in sorted(p for p in parents if isinstance(p, str) and p.lower() in carrying):
                    raise engine.Refusal("management-path", "ILAI: %s carries %s's path to the portal" %
                                         (ctx.label(name), label))
                if _dns_servers([before, after]) & set(path["resolvers"]):
                    raise engine.Refusal("management-path", "ILAI: %s's DNS servers resolve %s's portal" %
                                         (ctx.label(interface), label))
                taken = _takes_path(step.current, step.desired or step.current, interface, addresses,
                                    path.get("ipv6") or ()) if isinstance(interface, str) else None
                if taken:
                    raise engine.Refusal("management-path", "ILAI: %s could take %s's path to the portal: %s" % (
                        ctx.label(interface), label, taken))
            if "pbr" in field.tags:  # (genpbrcfg.go: what a rule matches goes to its next hop)
                rules = [rule for value in (before, after) for rule in _list(
                    value.get("pbr_rules") if isinstance(value, dict) else None)]
                if any(_covers(rule.get("pbr_dst_ipv4") if isinstance(rule, dict) else None, addresses)
                       for rule in rules):
                    raise engine.Refusal("management-path", "ILAI: a PBR rule of %s matches its path to the portal (a "
                                         "destination that covers the portal or a resolver, or none it names)" % label)
            if "ha" in field.tags:  # (a tracked WAN interface that goes down fails the gateway over; genhasynccfg.go)
                for value in (before, after):
                    value = value if isinstance(value, dict) else {}
                    tracked = sorted(t["wan_intf_name"] for t in _list(value.get("dha_wan_intf_tracking_list"))
                                     if isinstance(t, dict) and isinstance(t.get("wan_intf_name"), str)
                                     and t["wan_intf_name"].lower() in carrying)
                    if tracked:
                        raise engine.Refusal("management-path", "ILAI: %s's high availability tracks %s, which carries "
                                             "its path to the portal: a failover could take it" % (
                                                 label, ctx.label(tracked[0])))
                    peer = value.get("dha_sync_peer_ip")
                    if peer not in (None, "") and (_covers(peer, addresses) or _on_path_prefix(
                            peer, (step.current, step.desired), carrying)):
                        raise engine.Refusal("management-path", "ILAI: %s's high availability sync peer is on its path "
                                             "to the portal (the portal's or a resolver's address, or inside a "
                                             "connected prefix of an interface that carries the path, or one it "
                                             "learns at run time)" % label)
                synced = sorted({i["intf_name"] for document in (step.current, step.desired) for i in _interfaces(
                    (document or {}).get("device_config_raw")) if i.get("intf_dedicated_to_ha_sync") not in (
                        None, False) and i["intf_name"].lower() in carrying})
                if synced:  # (HA sync binds to it and talks to the peer over it, genhasynccfg.go)
                    raise engine.Refusal("management-path", "ILAI: %s's high availability sync interface %s carries "
                                         "its path to the portal" % (label, ctx.label(synced[0])))
            if "route" in field.tags and any(_covers(p, addresses) for p in _prefixes(before) + _prefixes(after)):
                raise engine.Refusal("management-path", "ILAI: a static route of %s covers its path to the portal" %
                                     label)
            if "routing" in field.tags:
                prefixes = [n.get("network") for v in (before, after) for n in (v if isinstance(v, list) else [v])
                            if isinstance(n, dict) and "network" in n] if field.name == "bgp_aggregate_routes" else []
                if isinstance(field, FrrField) or field.name in ("frr_enabled", "frr_ignore_legacy_cli"):
                    frr = self.fields["frr_commands"]
                    prefixes = _frr_prefixes(frr.get(step.current or {}, None)) + _frr_prefixes(
                        frr.get(step.desired or step.current or {}, None))
                if field.name == "frr_ignore_legacy_cli" and before != after:
                    prefixes += self._legacy_prefixes(ctx, step, label)
                if any(_covers(p, addresses) for p in prefixes):
                    raise engine.Refusal("management-path", "ILAI: a route of %s's FRR or BGP configuration covers its "
                                         "path to the portal" % label)

    def _legacy_prefixes(self, ctx, step, label):
        """What frr_ignore_legacy_cli switches when the gateway has a legacy FRR CLI file: its routes, and the BGP
        aggregates infhostd drops while it runs (handleIgnoreLegacyCli). None when there is no such file."""
        lines = legacy_frr(_command(ctx, step.device, LEGACY_FRR_READ))
        if lines is False:
            raise engine.Refusal("management-path", "ILAI: %s's legacy FRR CLI file could not be read; switching "
                                 "it is refused" % label)
        if lines is None:
            return []
        raw = (step.current or {}).get("device_config_raw") or {}
        aggregates = _list(raw.get("dcfg_bgp_aggregate_routes")) + [
            a for vnet in _list(raw.get("dcfg_virtual_networks")) if isinstance(vnet, dict)
            for a in _list(vnet.get("vnet_bgp_aggregate_routes"))]
        return _frr_prefixes("\n".join(lines)) + [a.get("network") for a in aggregates if isinstance(a, dict)]

    def check(self, ctx, step, phase):
        document = step.desired if phase == "change" else step.current
        for field, _, key in self._fields_of(step):
            if field.probe is not None and field.secret is None:
                self._shown(ctx, step, field, key, document)
        tags = self._tags(step)
        if tags & PATH_TAGS:
            self._refreshed(ctx, step, phase)
        if step.memo.get("sessions") is not None and (phase == "restore" or not getattr(ctx, "trigger", False)):
            self._sessions_back(ctx, step, phase)
        if "updates" in tags and phase == "restore":
            self._fetching(ctx, step)

    def _shown(self, ctx, step, field, key, document):
        """The gateway shows the field as the portal object `document` has it (once its delivery is proved)."""
        expected = field.expected(ctx, step, key, document)
        for attempt in range(PROBE_READS):
            try:
                readable, node = field.gateway_node(ctx, step.device, key)
            except InterruptedError:
                raise
            except Exception:
                readable, node = False, ABSENT  # (inconclusive, never evidence of absence)
            if readable and _same(expected, field.view(node), field.subset):
                return
            if attempt + 1 < PROBE_READS:
                time.sleep(POLL)
        raise engine.Conflict("delivery", "ILAI: %s's active configuration does not show %s%s as the portal has it" % (
            ctx.label(step.device), field.name, "" if key is None else " " + ctx.label(key)))

    def _refreshed(self, ctx, step, phase):
        """§2.16 liveness: after an interface, route or routing change, and after its restore, the gateway completes a
        refresh with the portal (a CONFIG_REFRESH Begin and its success, no failure after it) within the delivery
        bound. It is what catches a path a BGP or OSPF peer moves later: no read before the write can."""
        since = None
        deadline = time.monotonic() + WAIT
        while True:
            state = refresh_state(_command(ctx, step.device, REFRESH_READ))
            if state is not None:
                if since is None:
                    since = state[0]
                elif refreshed(state[1], since):
                    return
            if time.monotonic() + POLL > deadline:
                break
            time.sleep(POLL)
        raise engine.Conflict("liveness", "ILAI: %s did not complete a configuration refresh with the portal after the "
                              "%s" % (ctx.label(step.device), "change" if phase == "change" else "restore"))

    def _sessions_back(self, ctx, step, phase):
        """§2.16: the controller sessions recorded before, on the gateway and on each gateway the change reaches, stay
        up after a change that is not a trigger, and are all established again after the restore, within the delivery
        bound."""
        pending = dict(step.memo["sessions"])
        deadline = time.monotonic() + (0 if phase == "change" else WAIT)
        while True:
            for name, before in sorted(pending.items()):
                now = sessions(ctx, name)
                if now is not None and all(set(before[k]) <= set(now[k]) for k in ("bgp", "overlay")):
                    del pending[name]
            if not pending:
                return
            if time.monotonic() + POLL > deadline:
                break
            time.sleep(POLL)
        raise engine.Conflict("controller", "ILAI: %s's controller sessions are not all established %s" % (
            ", ".join(ctx.label(name) for name in sorted(pending)[:4]),
            "after the change" if phase == "change" else "again after the restore"))

    def _fetching(self, ctx, step):
        """config_updates_enabled back on: the gateway fetches its configuration again (dp/query.resolvers.go:56-60)."""
        deadline = time.monotonic() + WAIT
        while True:
            current = ctx.get_object(self, step.id)
            try:
                values = ctx.gateway_values(step.device, [(VERSION, None)])
            except InterruptedError:
                raise
            except Exception:
                values = None
            if isinstance(current, dict) and values is not None and at_or_after(values.get("version"),
                                                                                current.get("modified_at")):
                return
            if time.monotonic() + POLL > deadline:
                break
            time.sleep(POLL)
        raise engine.Conflict("delivery", "ILAI: %s did not fetch its configuration again after config_updates_enabled "
                              "was put back" % ctx.label(step.device))

    def secrets(self, obj):
        found = []
        _secret_values(obj, found)
        return found


def _segments(gateway):
    raw = gateway.get("device_config_raw") if isinstance(gateway, dict) else None
    return [s for s in (raw or {}).get("dcfg_virtual_networks") or [] if isinstance(s, dict)]


def _policy_ids(gateway):
    """{policy id: its name} of every policy a gateway object's segments are assigned: the policies its active
    configuration lists in activated_policies. Its client policy is none of them (dplaneapi site.utils.go
    sitePolicies reads the segments alone: R-FIX12 P3-1). R30b, P0-1: the segment members are validated before any id
    is taken from them -- one of the wrong shape is no answer (NoAnswer), never "no policy"."""
    raw = gateway.get("device_config_raw") if isinstance(gateway, dict) else None
    assigned, _ = engine.gateway_holds(raw)
    if assigned is engine.UNKNOWN:
        raise engine.NoAnswer("the portal's gateway configuration could not be read",
                              "a segment member is not the shape the schema gives it")
    names = {}
    for segment in _segments(gateway):
        policy = segment.get("vnet_policy")
        if isinstance(policy, dict) and isinstance(policy.get("vpol_id"), str) and policy["vpol_id"]:
            names[policy["vpol_id"]] = policy.get("vpol_name") if isinstance(policy.get("vpol_name"), str) else ""
    return {ident: names.get(ident, "") for ident in assigned}


def _hub_users(ctx, hub, gateways):
    """Every gateway whose assigned policy lists `hub` in its hub list (B:workflow/policies/policy_workflow_rest.py:
    486-496)."""
    listing = set()
    for policy in ctx.list("/v2/policies"):
        destinations = policy.get("destinations_config_raw") if isinstance(policy, dict) else None
        hubs = destinations.get("ovlay_hublist") if isinstance(destinations, dict) else None
        if isinstance(hubs, list) and any(isinstance(h, dict) and (h.get("ovlay_id") == hub.get("id")
                                                                   or h.get("ovlay_name") == hub.get("name"))
                                          for h in hubs):
            listing.add(policy.get("id"))
    return {g.get("name") for g in gateways if any(isinstance(s.get("vnet_policy"), dict) and s["vnet_policy"].get(
        "vpol_id") in listing for s in _segments(g))}


def _fetch_preconditions(kind, ctx, names):
    """§2.4 step 5 on gateways the change reaches besides its own: each fetches configuration and has one readable
    active configuration with a configuration version (the engine's own checks, for gateways it does not deliver to)."""
    portal = {g.get("name"): g for g in ctx.list(ctx.resource(kind)) if isinstance(g, dict)}
    for name in names:
        if (portal.get(name) or {}).get("config_updates_enabled") is not True:
            raise engine.Refusal("precondition", "ILAI: gateway %s does not fetch configuration (config updates are "
                                 "off)" % ctx.label(name))
        try:
            version = ctx.gateway_values(name, [])["version"]
        except InterruptedError:
            raise
        except Exception as error:  # (runner 26: the read's own fixed reason, never its text)
            version, reason = None, engine.gateway_read_reason(error)
        else:
            reason = ("no-version", None)
        if _instant(version) is None:
            raise engine.Refusal("precondition", "ILAI: gateway %s has no single readable active configuration with a "
                                 "configuration version (reason: %s)" % (
                                     ctx.label(name), engine.reason_text(*reason)))


def _has_ha(gateway):
    raw = gateway.get("device_config_raw") or {}
    return bool(((raw.get("dcfg_general") or {}).get("dcfg_high_availability"))) or any(
        isinstance(i, dict) and (i.get("intf_vrrp") or i.get("intf_dedicated_to_ha_sync"))
        for i in raw.get("dcfg_interfaces") or [])


def _nat_rules(field, ctx, step, key, document):
    """A NAT list as the gateway gets it: emptied while its _enabled flag is false, the flag taken from the list's
    length when it is absent (dp/site.utils.go:161-175)."""
    rules = field.get(document, key)
    flag = engine.Path(field.portal_text + "_enabled").get(document)
    return rules if (flag if flag is not ABSENT else bool(rules)) is True else []


def _ntp_expect(ctx, step, key, value):
    """While no NTP configuration is set the gateway gets the default one's id (dp/site.utils.go:685-725)."""
    if value not in ("", ABSENT):
        return value
    found = [n for n in ctx.list("/v2/ntp-configs") if isinstance(n, dict) and n.get("is_default") is True]
    return found[0].get("id") if len(found) == 1 else value


def _radius_servers(field, ctx, step, key, document):
    """The interface's RADIUS servers as the gateway shows them, compared member by member: a server that names a
    tenant RADIUS object gets that object's name, port, address and secret (dp/site.utils.go:601-683), and no inline
    secret is compared (each is proved by portal-hash in interface_radius_secret)."""
    servers = field.get(document, key)
    if not isinstance(servers, list):
        return servers
    return [({"id": s["id"]} if s.get("id") else {k: v for k, v in s.items() if k != "rad_secret"})
            if isinstance(s, dict) else s for s in servers]


def _policy_expect(ctx, step, key, value):
    """What the gateway's vnet_policy.vpol_id shows for the segment's policy `value`. infhostd writes vnet_policy from
    infcfg's Policy, whose members are all omitempty (infcfgex_types.go:1371-1375), so no policy ("", None, {}, or the
    portal's {"vpol_name": "", "vpol_id": ""}) shows as no vpol_id node at all."""
    ident = value.get("vpol_id", ABSENT) if isinstance(value, dict) else value
    return ABSENT if ident is None or ident == "" else ident


def _fields():
    """The compiled field schema of the gateway kind (§2.3), row by row of §1.3."""
    raw, gw = "device_config_raw.", "device_config."
    segment, interface = "dcfg_virtual_networks[vnet_name=$key].", "dcfg_interfaces[intf_name=$key]."

    def member(where, grammar, classes, *, probe=False, **options):
        """A member of device_config_raw, proved at the same member of the active configuration: by the engine, or
        by this module's probe where the gateway reshapes it."""
        options["probe" if probe else "gateway"] = gw + where
        return SiteField(raw + where, classes=classes, value=grammar, proof="site", **options)

    def seg(where, grammar, classes=("safe",), **options):
        return member(segment + where, grammar, classes, key="segment", optional=True, reach="hub", **options)

    def intf(where, grammar, *, classes=("careful", "path"), reach="hub", **options):
        return member(interface + where, grammar, classes, key="interface", optional=True, path="management",
                      tags=("interface",), reach=reach, **options)

    def routing(where, grammar, **options):
        return member(where, grammar, ("careful", "path"), path="controller", tags=("routing",), reach="hub", **options)

    def secret(where, *, nested=False, classes=("secret",), **options):
        options.update(classes=classes, secret="readable", proof="portal-hash")
        return Nested(raw + where, **options) if nested else SiteField(raw + where, **options)

    def endpoint(where, members, **options):
        return Nested(raw + where, classes=("external",), external=True, destinations=("host",), value=_ipv4,
                      proof="site", reach="hub", resolve=_endpoint(members), probe=True, **options)

    return {
        # 1. labels (a gateway field; nddb_labels on the gateway)
        "labels": SiteField("labels[=$key]", classes=("safe",), key="label", ops=("add", "remove"), value=LABEL,
                            resolve=_label, gateway="device_config.nddb_labels[=$key]", proof="site",
                            key_is_value=True),
        # 2. the segment's policy: BWAN-22358 removes and assigns it on hubs; 3-7. segment fields
        "segment_policy": PolicyField(classes=("safe", "careful"), key="segment", value=_nullable(NAME), proof="site",
                                      reach="hub", expect=_policy_expect,
                                      gateway=gw + segment + "vnet_policy.vpol_id"),
        "segment_icmp_probes": seg("vnet_icmp_probes", ANY),
        "segment_bandwidth": seg("vnet_min_gu_bandwidth", lambda v: _number(v, 0, 10 ** 9)),
        "segment_bgp_transit_community": seg("vnet_bgp_transit_community", COMMUNITY),
        "segment_pbr_rules": seg("vnet_pbr_rules", ANY, classes=("safe", "path"), path="management", tags=("pbr",)),
        "segment_client_pool": seg("client_ip_pool", ANY, classes=("careful",), guard=_clients),
        # 8. static routes (path: a route that covers the portal or its resolver, §2.16)
        "static_routes": member("dcfg_static_routes[rt_destination=$key]", ROUTE, ("safe", "path"), key="prefix",
                                ops=("replace", "add", "remove"), path="management", tags=("route",), reach="hub",
                                resolve=_same_as_key("rt_destination", "static_routes")),
        "segment_static_routes": seg("vnet_static_routes", ROUTES, classes=("safe", "path"), path="management",
                                     tags=("route",)),
        # 9. edge tags (the gateway's tags, which policies match by their values' ids)
        "edge_tags": TagField(raw + "dcfg_tags[inftag_name=$key]", classes=("safe",), key="tag", ops=("replace", "add"),
                              value=TAG_VALUES, proof="site", probe=gw + "dcfg_tags[inftag_name=$key]",
                              guard=_tag_values),
        # 10. NAT: port forwarding and 1:1 NAT (a list is emptied on the gateway while it is disabled), overlay NAT
        "port_forwarding_enabled": member("dcfg_port_forwarding_rules_enabled", BOOL, ("safe",), optional=True,
                                          reach="hub"),
        "port_forwarding_rules": member("dcfg_port_forwarding_rules", INBOUND_NAT, ("safe",), optional=True,
                                        reach="hub", probe=True, expected=_nat_rules),
        "one_to_one_nat_enabled": member("dcfg_1_to_1_nat_rules_enabled", BOOL, ("safe",), optional=True, reach="hub"),
        "one_to_one_nat_rules": member("dcfg_1_to_1_nat_rules", INBOUND_NAT, ("safe",), optional=True, reach="hub",
                                       probe=True, expected=_nat_rules),
        "overlay_nat_enabled": member("dcfg_vpnnat_enabled", BOOL, ("safe",), optional=True, reach="hub"),
        "overlay_nat_rules": member("dcfg_vpnnat_rules", VPN_NAT, ("safe",), optional=True, reach="hub"),
        # 11. location; 12. NTP
        "location": member("dcfg_general.dcfg_location", LOCATION, ("safe",), optional=True),
        "ntp_config": member("dcfg_general.dcfg_ntp_servers.ntp_servers_id", _nullable(NAME), ("safe",), optional=True,
                             resolve=_ntp, expect=_ntp_expect, show=lambda v: v or None),
        # 13. routing, and 5. the global transit community (path: the controllers' BGP sessions)
        "bgp_peers": routing("dcfg_bgp[neighbor=$key]", BGP_PEER, key="neighbor", ops=("replace", "add", "remove"),
                             resolve=_same_as_key("neighbor", "bgp_peers")),
        "bgp_route_maps": routing("dcfg_routemap", _items(ANY), optional=True),
        "ospf_areas": routing("dcfg_ospf", _items(ANY), optional=True),
        "ospf_to_bgp": routing("dcfg_ospf2bgp_redis", ANY, optional=True),
        "bgp_to_ospf": routing("dcfg_bgp2ospf_redis", ANY, optional=True),
        "bgp_ecmp": routing("dcfg_bgp_ecmp_enable", BOOL, optional=True),
        "bgp_aggregate_routes": routing("dcfg_bgp_aggregate_routes[network=$key]", AGGREGATE, key="network",
                                        ops=("replace", "add", "remove"),
                                        resolve=_same_as_key("network", "bgp_aggregate_routes")),
        "bgp_transit_community": routing("dcfg_bgp_transit_community", COMMUNITY, optional=True),
        # 14. interfaces (path: management, §2.16)
        "interface_disabled": intf("intf_disabled", BOOL),
        "interface_mtu": intf("intf_mtu", engine.integer(576, 9216)),
        "interface_nat": intf("intf_nat", BOOL),
        "interface_mgmt_services": intf("intf_allow_mgmt_services", BOOL),
        "interface_mode": intf("intf_mode", engine.scalar(choices=("routed", "switched"))),
        "interface_zone": intf("intf_zone", engine.scalar(r"[a-z][a-z0-9_-]{0,31}")),
        "interface_description": intf("intf_description", TEXT, reach="self"),
        "interface_bandwidth_rx": intf("intf_bandwidth_rx_kbps", engine.integer(1, 10 ** 8)),
        "interface_bandwidth_tx": intf("intf_bandwidth_tx_kbps", engine.integer(1, 10 ** 8)),
        "interface_enhanced": intf("intf_enable_high_perf_mode", BOOL),
        "interface_addresses": intf("intf_addresses", ADDRESSES, carried=("[#].intf_pppoe.pppoe_password",)),
        # 14 (R27, R1 part b): a replace may name one member of the overlay -- its bandwidths are what infhostd takes
        # the interface's own bandwidth from (BWAN-22753), so they are the members Ilai may change here.
        "interface_overlay": intf("intf_overlay", ANY, probe=True, subset=True,
                                  members={"ovly_tx_bw_kbps": engine.integer(1, 10 ** 8),
                                           "ovly_rx_bw_kbps": engine.integer(1, 10 ** 8)}),
        "interface_ospf": intf("intf_ospf_inline", ANY, carried=("intf_ospf_md5_attrs.intf_ospf_md5_keystring",),
                               fills=(raw + interface + "intf_ospf_inline.intf_ospf_md5_attrs.intf_ospf_md5_keyid",)),
        "interface_ospf_md5_key": secret(interface + "intf_ospf_inline.intf_ospf_md5_attrs.intf_ospf_md5_keystring",
                                         classes=("secret", "path"), path="management", key="interface", optional=True,
                                         tags=("interface",), reach="hub", length=16,
                                         fills=(raw + interface + "intf_ospf_inline.intf_ospf_md5_attrs."
                                                "intf_ospf_md5_keyid",)),
        "interface_vlan": intf("intf_vlan", engine.integer(0, 4094)),
        "interface_switch_type": intf("intf_switch_type", engine.scalar(choices=("access", "trunk"))),
        "interface_allowed_vlans": intf("intf_allowed_vlans", _items(engine.integer(1, 4094), 64)),
        "sub_interfaces": SiteField(raw + "dcfg_interfaces[intf_name=$key]", classes=("careful", "path"),
                                    key="interface", ops=("add", "remove"), value=SUBINTERFACE, proof="site",
                                    path="management", tags=("interface",), reach="hub",
                                    resolve=_subinterface, guard=_whole_interface,
                                    gateway=gw + "dcfg_interfaces[intf_name=$key]"),
        # 15. high availability (careful: the pair)
        "high_availability": member("dcfg_general.dcfg_high_availability", ANY, ("careful", "path"), optional=True,
                                    reach="pair", path="management", tags=("ha",)),
        "interface_vrrp": intf("intf_vrrp", VRRP, reach="pair"),
        "interface_ha_sync": intf("intf_dedicated_to_ha_sync", BOOL, reach="pair"),
        "interface_crosslink": intf("intf_iscrosslink", BOOL, reach="pair"),
        # 16. config_updates_enabled (a gateway field): alone; nothing reaches the gateway while it is off
        "config_updates_enabled": SiteField("config_updates_enabled", classes=("path",), path="management",
                                            value=BOOL, alone=True, proof="object", tags=("updates",)),
        # 17. dot1x: the interface's 802.1x mode, its RADIUS servers, and each server's secret
        "interface_authentication": intf("intf_authentication", engine.scalar(choices=("802.1x", "None", "")),
                                         reach="self"),
        "interface_radius": intf("intf_radius_inline", RADIUS, reach="self", carried=("[rad_name].rad_secret",),
                                 probe=True, subset=True, expected=_radius_servers, resolve=_radius_inline),
        "interface_radius_secret": secret("dcfg_interfaces[intf_name=$1].intf_radius_inline[rad_name=$2].rad_secret",
                                          nested=True, classes=("secret", "path"), path="management",
                                          key="interface and server", tags=("interface",), guard=_radius_object),
        # 18. cloud security gateway tunnels: endpoints outside the testbed (§2.17) and PSKs (§2.14)
        "sig_ipsec": member("dcfg_sig_ipsec[destination_id=$key]", SIG_IPSEC, ("careful",), key="destination",
                            ops=("replace", "add", "remove"), reach="hub",
                            resolve=_same_as_key("destination_id", "sig_ipsec"),
                            carried=("cfg.ipsec_endpoints", "cfg.ike[ike_id_fqdn].passphrase")),
        "sig_ipsec_endpoint": endpoint("dcfg_sig_ipsec[destination_id=$1].cfg.ipsec_endpoints[#$2]", ("public_ipv4",),
                                       key="destination and index", ops=("replace", "add", "remove")),
        "sig_ipsec_psk": secret("dcfg_sig_ipsec[destination_id=$1].cfg.ike[ike_id_fqdn=$2].passphrase", nested=True,
                                key="destination and ike id", reach="hub"),
        "sig_gre": member("dcfg_sig_gre[destination_id=$key]", SIG_GRE, ("careful",), key="destination",
                          ops=("replace", "add", "remove"), reach="hub",
                          resolve=_same_as_key("destination_id", "sig_gre"),
                          carried=("cfg.gre_endpoints",)),
        "sig_gre_endpoint": endpoint("dcfg_sig_gre[destination_id=$1].cfg.gre_endpoints[#$2]",
                                     ("public_ipv4", "probe_ipv4"), key="destination and index",
                                     ops=("replace", "add", "remove")),
        "sig_gre_probe": endpoint("dcfg_sig_gre[destination_id=$1].cfg.gre_endpoints[#$2].probe_ipv4", (),
                                  key="destination and index"),
        # 19. VPN peer tunnels (each peer a testbed device or a listed destination) and their PSKs
        "segment_vpn_tunnels": seg("vnet_ipsec_tunnels", VPN_TUNNELS, classes=("careful",), resolve=_tunnels,
                                   carried=("[peer_vtep].psk",), guard=_peers),
        "segment_vpn_tunnel_psk": secret("dcfg_virtual_networks[vnet_name=$1].vnet_ipsec_tunnels[peer_vtep=$2].psk",
                                         nested=True, key="segment and peer", reach="hub"),
        # 20. local UI password; 26. SSH password (never one QE reaches the gateway with, §2.15)
        "localui_password": secret("dcfg_general.dcfg_localui_password", optional=True, tags=("lockout",),
                                   guard=_lockout),
        "ssh_password": secret("dcfg_general.dcfg_ssh_password", optional=True, tags=("lockout",), guard=_lockout),
        # 21. overlay keys (path: the overlay to peers and controllers; the public key is the activated identity)
        "overlay_psk": secret("dcfg_overlay.ovlay_auth.ovlay_auth_psk", classes=("secret", "path"), path="controller",
                              reach="hub", tags=("overlay", "lockout"), guard=_lockout),
        "overlay_pubkey": SiteField(raw + "dcfg_overlay.ovlay_auth.ovlay_auth_pubkey", classes=("path",),
                                    path="management", text=True, value=engine.text(), proof="site",
                                    tags=("overlay",), reach="hub", guard=_identity),
        # 22. a user bound to the gateway (identity)
        "auth_binding_enabled": member("dcfg_auth_binding.dcfga_auth_enabled", BOOL, ("identity",), optional=True),
        "auth_binding_users": member("dcfg_auth_binding.dcfga_auth_params[dcfga_entity_name=$key]", _nullable(NAME),
                                     ("identity",), key="user", ops=("add", "remove"), resolve=_user),
        # 23. FRR command sets: free text (path: the controllers' BGP sessions)
        "frr_commands": FrrField(raw + "dcfg_frr_cli_configuration", classes=("careful", "path"), path="controller",
                                 text=True, value=engine.text(_frr, nullable=True), proof="site", optional=True,
                                 tags=("routing",), reach="hub", probe=gw + "dcfg_frr_cli_configuration.cmd_sets"),
        "frr_enabled": routing("dcfg_frr_cli_configuration.enabled", BOOL, optional=True),
        "frr_ignore_legacy_cli": routing("dcfg_ignore_legacy_cli", BOOL, optional=True),
        # 24. software versions: delegated to lab_upgrade (§2.11)
        "sw_version": SiteField(classes=("delegated",), refusal=DELEGATED),
        "sw_manifest_url": SiteField(classes=("delegated",), refusal=DELEGATED),
        # 25. managed (a gateway field): which right portal exec needs on this gateway (F11)
        "managed": SiteField("managed", classes=("careful",), value=BOOL, proof="object"),
    }


KIND = engine.register("gateway", GatewayKind())
