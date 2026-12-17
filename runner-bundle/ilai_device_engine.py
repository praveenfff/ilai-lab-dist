"""Ilai autonomy: the device engine (runner 20), beside ilai_repro_runner.py.

One engine serves every caller of a typed client or router action (docs/design/lab-agent-design.md §5): a recipe's
`traffic`, `impair`, `router_link` and `router_op` in a run (a setup step, or a trigger), its `traffic` observations, a
chat's held action (`managed-write` with `{"device": DeviceStep}`), their `undo-write` and `check-write`, and the
read-only `device-read` phase.

The engine owns what every action shares: the D1 grammar and its verdicts, the device kinds and the pairs by link, the
device fingerprint (the restore proof of a client or router), the journal and the receipt (D2), the order of a change
(journalled before it is sent, read back after, undone last first and read back again), the quarantine rules, the
manifest (D3) and the registry the action modules fill. The actions themselves live in modules beside it
(`ilai_device_traffic`, `ilai_device_router`): each registers a handler with `register_action`, and the engine drives
it. The devices are reached only through a `Transport` (the runner's verified SSH, or, for a docker testbed's recipe run,
the runner's own `docker exec`), so the tests need no network, and are sent only the engine's fixed templates
(`Template`: argv's and the engine's own reads; R20-1 fix 9), never a raw command line.

The runner hands the engine itself as `host` (redaction, durable records, refusals), so this module never imports a
second copy of the runner.
"""
import contextlib
import copy
import datetime
import fcntl
import hashlib
import importlib.util
import ipaddress
import json
import math
import os
import re
import shlex
import sys
import time

# ---- D1: the bounds (§5.1) ----
ACTION_KINDS = ("traffic", "impair", "router_link", "router_op")
# (R27: the recipe envelope is a count and a time, not a design decision: a real reproduction needs more steps and more
# traffic than a small script did. The lease's end, the phase's deadline and the traffic handler's own bounds still hold.)
MAX_STEPS = 64  # device steps (setup and trigger) in a recipe
MAX_TRAFFIC_OBSERVATIONS = 32
TRAFFIC_SECONDS = 3600  # of traffic observations, in all
MAX_SECONDS = 1800
PING_INTERVAL_DEFAULT_MS = 1000
# ---- F10 (runner 26): a link cycle's own bounds, the D1 grammar's `cycles`, `down_s` and `up_s` ----
LINK_CYCLES = 50  # `cycles`: 1 to 50 down-up pairs (one sequence's edges are twice this)
LINK_DWELL = 300  # `down_s` and `up_s`: whole seconds 1 to 300 each. The whole sequence is inside `seconds`.
LINK_SETTLE_SECONDS = 10  # one edge's read-back: the admin state is immediate, the carrier's is not (an up edge's is
#                           the slow one). It is part of what `seconds` must cover (link_sequence_seconds), so a
#                           sequence always finishes inside the time its guard reserved.
LINK_COMMAND_SECONDS = 5  # (F12, L6: one edge's OWN work besides its settle bound -- the live guard's reads, the change
#                           itself and the read-back's reads. The grammar's `seconds` does not count it (D1 is unchanged);
#                           the device-side timer's own lifetime does, or it could fire inside the sequence it bounds.)
PATH_LENGTH = 128
SAFE_INTEGER = 2 ** 53 - 1
# ---- G4: the time a step needs, every part of it bounded by the Runtime (budgets) so that the sum is the guard's ----
FINGERPRINT_BUDGET_SECONDS = 60  # all the reads of one device fingerprint (each read is also cut to FINGERPRINT_TIMEOUT)
HANDLER_SECONDS = 60  # one call of a handler (plan, apply, undo or probe); a traffic apply holds its own seconds besides
IPSEC_SECONDS = 120  # what an ipsec_* operation holds: its read-back waits at most this for the tunnels (§5.5)
STEP_DEVICES = 2  # the most devices one step touches (a traffic step: both ends)
# Settling one send (an apply's or an undo's commands): each device asked whether its commands have ended, and asked
# again while one still runs. A send that is not known to have ended by then is unsettled, and quarantines.
SETTLE_SECONDS = 60
# From the guard to a change that is read back: plan, the first fingerprints, apply, its send settled, read-back.
START_BOUND_SECONDS = 3 * HANDLER_SECONDS + SETTLE_SECONDS + STEP_DEVICES * FINGERPRINT_BUDGET_SECONDS
# From the undo's first read to the last fingerprint: the last send settled, read before, undo, its send settled,
# read-back, the fingerprints again.
UNDO_BOUND_SECONDS = 3 * HANDLER_SECONDS + 2 * SETTLE_SECONDS + STEP_DEVICES * FINGERPRINT_BUDGET_SECONDS
# The phases' own ends. device-read: one device's reads (two reads of 30 s, four tool reads of 15 s, the preflight's reads,
# a fingerprint), and all of them; a device the total leaves no time for is reported, not read.
PREFLIGHT_BUDGET_SECONDS = 60  # every preflight read of one device (each also cut to PREFLIGHT_TIMEOUT)
PREFLIGHT_TIMEOUT = 15
DEVICE_READ_ONE_SECONDS = 2 * 30 + 4 * 15 + PREFLIGHT_BUDGET_SECONDS + FINGERPRINT_BUDGET_SECONDS
DEVICE_READ_SECONDS = 600

# ---- R20-4/F3: the exec phase (design §3, D5, Q3), one plain argv on one device ----
# The one relaxation of R20-1 fix 9's standing rule: a device is sent only the engine's fixed templates, except the one
# line of an `exec` phase, which the runner's own classifier re-derives before it is sent (Runtime.exec_line) and which
# is never `refused` (whatever its stamp), never a hypervisor or console target, and never higher than the class Lab
# stamped. The line is a plain argv -- no shell, no lexing (ilai_device_exec's ALLOWED_CHARACTERS) -- and the engine sends
# it wrapped in its own `timeout`, never through `sh -c`.
EXEC_MODULE = "ilai_device_exec"  # (beside this file: the classifier and the phase's handler)
EXEC_LINE = 500  # characters of one line (§2.6)
EXEC_SECONDS = 120  # one line's bound (§2.6)
EXEC_CLASSES = ("read", "benign", "reversible", "destructive", "unlisted", "opaque", "refused")
# The classes the exec phase sends, and nothing else (the operator's decision of 2026-12-04: the runner can only be as
# safe as what it models, so `destructive`, `unlisted` and `opaque` are never sent, whatever Lab stamped).
EXEC_SENDABLE = ("read", "benign", "reversible")
# `read < benign < reversible < destructive = unlisted < opaque < refused` (§3.1): the two tier-2 classes are one rank.
EXEC_RANK = {"read": 0, "benign": 1, "reversible": 2, "destructive": 3, "unlisted": 3, "opaque": 4, "refused": 5}
# The exec phase's own refusals: EXEC_REFUSALS (a line never sent, whoever approves: DEVICE_EXEC_REFUSED at the runner),
# `not-modelled` (a class the runner does not model: never sent either, DEVICE_EXEC_REFUSED with the token), `class` (a
# line the runner's own classifier puts higher than Lab's stamp: DEVICE_EXEC_CLASS there) and `replay` (a line this lease,
# fence and job has already claimed: DEVICE_EXEC_REPLAY there). They are not in CODES: those are the D1 grammar's
# problems, and every one of them is in device_step_cases.json (a code no parser can produce would break that parity).
EXEC_REFUSALS = ("refused",)  # (F3: `opaque` and `unlisted` are gone -- what is not modelled is `refused`)
EXEC_CODES = EXEC_REFUSALS + ("not-modelled", "class", "replay", "time", "bound", "phase", "send", "exec")
_EXEC = None  # (the handler the exec module registers: register_exec)
_EXEC_PROBLEM = None  # (why the exec module is not the one this engine was released with: no line is sent then)
# (the exact command a send may carry, by the send's own token and its sha256: one at a time, dropped after it)
_EXEC_PERMIT = set()
# (the sha256 of ilai_device_exec.py, the PINS line: an exec module whose bytes differ is not the one this engine was
# released with, so it is not imported and `exec` is not advertised)
EXEC_SHA256 = "aba3f48634333e19573273e59d4195f4ace8b505dae70cfff12a33968afd2b85"


def link_sequence_seconds(cycles, down_s, up_s):
    """The time one link cycle's sequence needs (F10): every edge's dwell and one settle bound per edge. The grammar
    checks `seconds` against this and the handler reads it for the device-side timer, so both count the same time."""
    return cycles * (down_s + up_s + 2 * LINK_SETTLE_SECONDS)


def link_hold_seconds(cycles, down_s, up_s):
    """The most a link cycle's sequence can take on the box (F12, L6): every dwell and settle bound the grammar counts
    (link_sequence_seconds) plus one command's own time per edge, and the restore's own after the last one. The
    device-side timer is armed for this plus the handler's margin -- never for the grammar's minimum alone, which a slow
    box would run past."""
    return (link_sequence_seconds(cycles, down_s, up_s) + 2 * cycles * LINK_COMMAND_SECONDS
            + LINK_SETTLE_SECONDS + LINK_COMMAND_SECONDS)  # (and the restore's own settle and command, after the last edge)


def params_of(kind, spec):
    """The `params` a step's receipt row publishes: the step's own operands, without the NAMES of the things they point at
    (a router, a link, a source and a destination, a tool -- the row names those itself). One expression, so that a
    recovery's record is held to exactly what the receipt published (F20, N6)."""
    params = {key: value for key, value in spec.items() if key not in ("router", "link", "from", "to", "tool")}
    if kind == "traffic":
        params["tool"] = spec["tool"]
    return params


def cleanup_seconds(actions, devices):
    """The most the undo of `actions` changes on `devices` devices takes: each read before, undone and read back, then each
    device's fingerprint once (the Runtime holds every part to this). UNDO_BOUND_SECONDS is one action on two devices."""
    return actions * (3 * HANDLER_SECONDS + 2 * SETTLE_SECONDS) + devices * FINGERPRINT_BUDGET_SECONDS

# The codes of a verdict (device_step_cases.json). `where` is an RFC 6901 pointer into the input as given.
CODES = (
    "shape", "unknown-action", "unknown-member", "required", "type", "bound", "value", "role", "device", "kind",
    "management", "link", "address", "hypervisor", "segment", "combination", "empty", "default-route", "too-many-steps",
    "too-many-traffic", "traffic-budget", "duplicate-name", "name", "placement", "expectation", "observe-unknown",
)

# ---- the device kinds (§1.2) ----
GATEWAY_KINDS = ("gateway", "controller")
CLIENT_KINDS = ("client", "bwan_client", "internet_host", "ipsec_host")
ROUTER_KINDS = ("core_router", "management_router", "mpls_router", "wan_emulator", "l3_switch")
KINDS = GATEWAY_KINDS + CLIENT_KINDS + ROUTER_KINDS + ("link_monitor", "unknown")
FAMILIES = {"gateway": GATEWAY_KINDS, "client": CLIENT_KINDS, "router": ROUTER_KINDS}
CONNECTIONS = ("ssh", "docker")

DEVICE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,80}")
PLAIN_ID = re.compile(r"[A-Za-z0-9._-]{1,80}")
IFACE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")
LINK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
SEGMENT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")
OBSERVATION_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+ -]{0,127}")  # (R27: a label, spaces and + included)
FIELD_NAME = re.compile(r"[a-z][a-z0-9_]+")  # (the runner's FIELD)
URL_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,%d}" % PATH_LENGTH)
SHA256 = re.compile(r"[a-f0-9]{64}")


class Refusal(ValueError):
    """Nothing was changed: the step, the context or a guard refuses (an `ILAI:` line, never a value)."""

    def __init__(self, code, message):
        self.code = code
        super().__init__("ILAI: " + message)


class Unknown(Refusal):
    """A change whose completion cannot be settled by a read-back: the testbed is quarantined, never a retry."""


class Conflict(Refusal):
    """A device that differs from what the journal says it must be: the testbed is quarantined."""


class DeclarationError(ValueError):
    """A step out of the grammar (D1): its code, the pointer into the input, and why."""

    def __init__(self, code, where, message):
        self.code, self.where = code, where
        super().__init__(message)


# ---- the context (D5): what Lab knows of the leased testbed's devices, read from its YAML (§1.5) ----
class Device:
    """One device of the context: its kind, how it is reached, its management interfaces and its interfaces."""

    def __init__(self, name, kind, connection, management, reach, interfaces):
        self.name, self.kind, self.connection = name, kind, connection
        self.management = frozenset(management) | ({reach} if reach else frozenset())
        self.reach = reach
        self.interfaces = interfaces  # {iface: (link or None, "a.b.c.d/len" or None)}

    @property
    def family(self):
        return next((family for family, kinds in FAMILIES.items() if self.kind in kinds), None)


class Context:
    """The leased testbed as the runner is told it (ILAI_REPRO_DEVICE_CONTEXT, a 0600 file): its job, lease and fence
    (G5), its devices with their kinds and interfaces, its links and segments, the addresses that are the testbed's own
    (never the hypervisor's or the console's: F10) and the ones no operand may name (G1)."""

    def __init__(self, job, lease, fence, devices, links, segments, own, outside, until):
        self.job, self.lease, self.fence = job, lease, fence
        self.devices, self.links, self.segments = devices, links, segments
        self.own, self.outside, self.until = own, outside, until
        self.outside_entries = [outside_entry(entry) for entry in outside]
        if any(entry is None for entry in self.outside_entries):
            _fail("context", "the device context has an `outside` entry that is no IP address")

    def kind(self, name):
        device = self.devices.get(name)
        return device.kind if device is not None else None

    def is_management(self, name, iface):
        return iface in self.devices[name].management

    def management_links(self):
        """The links that carry a management interface of any device: Lab's way in (F6)."""
        return {link for device in self.devices.values() for iface, (link, _) in device.interfaces.items()
                if link is not None and iface in device.management}

    def management_view(self):
        """(networks, blind): the networks Lab reaches the testbed by, and the devices whose way in cannot be told.

        A management interface's network is its link's `subnet`; a link without one is derived from the addresses of
        the interfaces on it (their prefix length); and the interface's own address's network is one too, whatever its
        link's subnet says (a management address outside its link's subnet is still Lab's way in). A
        management interface that is not among the device's interfaces, or that gives no network, makes its device
        *blind*, and so does an SSH device with no management interface at all: a route could cut a way in nobody can
        name, so the route operations refuse it (G1). Nothing is skipped silently."""
        networks, blind = set(), set()
        for name, device in sorted(self.devices.items()):
            if not device.management and device.connection == "ssh":
                blind.add(name)
            for iface in sorted(device.management):
                row = device.interfaces.get(iface)
                if row is None:
                    blind.add(name)
                    continue
                link, address = row
                found = set()
                subnet = self.links.get(link, {}).get("subnet") if link is not None else None
                if subnet:
                    found.add(ipaddress.ip_network(subnet))
                elif link is not None:
                    for other in self.devices.values():
                        for alias, ipv4 in other.interfaces.values():
                            if alias == link and ipv4:
                                found.add(ipaddress.ip_interface(ipv4).network)
                if address:
                    found.add(ipaddress.ip_interface(address).network)  # (its own, even where the link's subnet says another)
                if not found:
                    blind.add(name)
                networks |= found
        return sorted(networks, key=lambda network: (network.version, network.network_address, network.prefixlen)), blind

    def management_subnets(self):
        return self.management_view()[0]

    def management_addresses(self):
        """The addresses of every device's management interfaces (Lab's way in, F6), without their prefix length."""
        return sorted({address.split("/")[0] for device in self.devices.values()
                       for iface, (_, address) in device.interfaces.items() if address and iface in device.management})

    def is_management_address(self, value):
        return _same_address(value, self.management_addresses())

    def link_interfaces(self, name, link):
        """The device's interfaces on `link`, by name."""
        return sorted(iface for iface, (alias, _) in self.devices[name].interfaces.items() if alias == link)

    def target_address(self, name):
        """The address of a device when it is named as a target by its role: its lowest address on a non-management link
        (F12; R27: a device with several of them is no longer refused, the one the plan names is the one used), or None
        when it has none. An explicit {"address": ...} still names another."""
        device = self.devices[name]
        found = sorted(address.split("/")[0] for iface, (link, address) in device.interfaces.items()
                       if address and link is not None and iface not in device.management)
        return found[0] if found else None

    def is_outside(self, value):
        """Whether an operand names the hypervisor or the console host, on any port (G1)."""
        return _same_address(value, [host for host, _ in self.outside_entries])

    def is_outside_endpoint(self, host, port):
        """Whether `host:port` is the hypervisor's or the console's: an entry without a port is every port of its host, and
        a port that is not known is any port."""
        return any(_same_address(host, [name]) and (entry_port is None or port is None or entry_port == port)
                   for name, entry_port in self.outside_entries)

    def is_own(self, value):
        return _same_address(value, self.own)


def _plain(address):
    """An address as the kernel sees it: an IPv4-mapped IPv6 address (::ffff:a.b.c.d) is the IPv4 address."""
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped if mapped is not None else address


def _same_address(value, listed):
    text = str(value).strip().lower()
    try:
        wanted = _plain(ipaddress.ip_address(text))
    except ValueError:
        return text in {str(item).lower() for item in listed}
    for item in listed:
        try:
            if _plain(ipaddress.ip_address(str(item))) == wanted:
                return True
        except ValueError:
            continue
    return False


def _covers(network, listed):
    """Whether `network` holds an address of `listed` (IPv4-mapped IPv6 addresses count as the IPv4 they map)."""
    for item in listed:
        try:
            found = _plain(ipaddress.ip_address(str(item).strip()))
        except ValueError:
            continue
        if found.version == network.version and found in network:
            return True
    return False


def _fail(code, message):
    raise Refusal(code, message)


IPV4_INTERFACE = re.compile(r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}/[0-9]{1,2}")
INSTANT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
CONTEXT_KEYS = ("job", "lease", "fence", "devices", "links", "segments", "own_addresses", "outside", "until")
DEVICE_KEYS = ("kind", "connection", "management", "reach", "interfaces")
MAX_OUTSIDE = 64


def outside_entry(entry):
    """(address, port or None) of one `outside` entry, or None when it is none: an IP address with an optional `:port` (an
    IPv6 address in brackets then), the way the hypervisor and the console host are named (G1). NEVER a host name: Lab
    resolves names before it writes the context, so that every comparison of an operand (via, neighbor, prefix, address,
    QE's SSH ip) is a comparison of addresses and a name cannot hide the hypervisor. The address is normalized as the
    library prints it."""
    if not isinstance(entry, str) or not 1 <= len(entry) <= 260 or re.search(r"[\s\x00-\x1f\x7f/%]", entry):
        return None
    port = None
    name = entry
    if entry.startswith("["):
        name, _, rest = entry[1:].partition("]")
        if rest and not rest.startswith(":"):
            return None
        port = rest[1:] if rest else None
        if not entry.endswith("]") and port is None:
            return None
        try:
            if ipaddress.ip_address(name).version != 6:
                return None
        except ValueError:
            return None
    elif entry.count(":") == 1:
        name, port = entry.split(":")
    elif entry.count(":") > 1:
        try:
            return str(_plain(ipaddress.ip_address(entry))), None
        except ValueError:
            return None
    if port is not None:
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            return None
        port = int(port)
    try:
        return str(_plain(ipaddress.ip_address(name))), port
    except ValueError:
        return None  # (a host name, or a dotted quad that is none)


def _no_repeat(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise Refusal("context", "the device context repeats a key")
        found[key] = value
    return found


def _no_constant(name):
    raise Refusal("context", "the device context is not strict JSON")


def _strict_no_repeat(pairs):
    """A JSON object's members, a repeated one refused (the runner's own duplicate-rejecting loader, ilai_repro_runner.py's
    `_exec_no_repeat`: a lenient parse keeps the LAST of two members, so `"flags"` twice is a row whose absent bits prove a
    state nothing on the box showed)."""
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a repeated member")
        found[key] = value
    return found


def _strict_no_constant(name):
    raise ValueError("not strict JSON")


def strict_json(text):
    """A device read's JSON answer, parsed strictly: no member twice anywhere, no NaN or Infinity, and no other shape than
    one JSON value. None when it is not that -- a read that said nothing this engine can identify (F20, N9). One loader,
    used by every answer the runner decides a state on."""
    try:
        return json.loads(text, object_pairs_hook=_strict_no_repeat, parse_constant=_strict_no_constant)
    except (ValueError, RecursionError, TypeError):
        return None


def load_context(text):
    """The validated Context of a context file's text: strict JSON (no repeated key, no NaN or Infinity), then
    `parse_context`. Anything else is a Refusal."""
    try:
        data = json.loads(text, object_pairs_hook=_no_repeat, parse_constant=_no_constant)
    except Refusal:
        raise
    except (ValueError, RecursionError):
        raise Refusal("context", "the device context is not strict JSON") from None
    return parse_context(data)


def parse_context(data):
    """The validated Context of a context file's JSON, or a Refusal. Every key is present (nothing is defaulted), names
    are plain, every number a JSON number, an `ipv4` an IPv4 address with its prefix length."""
    if not isinstance(data, dict) or set(data) != set(CONTEXT_KEYS):
        _fail("context", "the device context is not the object Lab writes: exactly %s" % ", ".join(CONTEXT_KEYS))
    for key in ("job", "lease"):
        if not isinstance(data[key], str) or not PLAIN_ID.fullmatch(data[key]):
            _fail("context", "the device context has no plain %s" % key)
    if type(data["fence"]) is not int or not 1 <= data["fence"] <= SAFE_INTEGER:
        _fail("context", "the device context has no positive fence")
    devices = {}
    raw = data["devices"]
    if not isinstance(raw, dict) or not 1 <= len(raw) <= 64:
        _fail("context", "the device context names one to 64 devices")
    for name, entry in raw.items():
        if (not isinstance(name, str) or not DEVICE_NAME.fullmatch(name) or not isinstance(entry, dict)
                or set(entry) != set(DEVICE_KEYS) or entry["kind"] not in KINDS or entry["connection"] not in CONNECTIONS):
            _fail("context", "the device context has a device out of shape")
        management, reach, interfaces = entry["management"], entry["reach"], entry["interfaces"]
        if (not isinstance(management, list) or not all(isinstance(i, str) and IFACE_NAME.fullmatch(i) for i in management)
                or (reach is not None and not (isinstance(reach, str) and IFACE_NAME.fullmatch(reach)))
                or not isinstance(interfaces, dict) or len(interfaces) > 64):
            _fail("context", "the device context has a device out of shape")
        parsed = {}
        for iface, row in interfaces.items():
            if (not isinstance(iface, str) or not IFACE_NAME.fullmatch(iface) or not isinstance(row, dict)
                    or set(row) != {"link", "ipv4"} or not (row["link"] is None or (
                        isinstance(row["link"], str) and LINK_NAME.fullmatch(row["link"])))):
                _fail("context", "the device context has an interface out of shape")
            address = row["ipv4"]
            if address is not None:
                try:
                    if not isinstance(address, str) or not IPV4_INTERFACE.fullmatch(address):
                        raise ValueError()
                    ipaddress.IPv4Interface(address)
                except ValueError:
                    _fail("context", "the device context has an address that is not an IPv4 address with its prefix length")
            parsed[iface] = (row["link"], address)
        devices[name] = Device(name, entry["kind"], entry["connection"], management, reach, parsed)
    links = data["links"]
    if not isinstance(links, dict) or len(links) > 256 or not all(
            isinstance(alias, str) and LINK_NAME.fullmatch(alias) and isinstance(row, dict)
            and set(row) <= {"subnet", "gateway"} for alias, row in links.items()):
        _fail("context", "the device context has links out of shape")
    for row in links.values():
        for key in ("subnet", "gateway"):
            if row.get(key) is not None:
                try:
                    (ipaddress.ip_network if key == "subnet" else ipaddress.ip_address)(row[key])
                except (ValueError, TypeError):
                    _fail("context", "the device context has links out of shape")
    segments = data["segments"]
    if not isinstance(segments, list) or len(segments) > 64 or not all(
            isinstance(s, str) and SEGMENT_NAME.fullmatch(s) for s in segments):
        _fail("context", "the device context has segments out of shape")
    own, outside = data["own_addresses"], data["outside"]
    if not isinstance(own, list) or not isinstance(outside, list) or len(own) > 1024 or len(outside) > MAX_OUTSIDE:
        _fail("context", "the device context has addresses out of shape")
    for address in own:
        try:
            if not isinstance(address, str):
                raise ValueError()
            ipaddress.ip_address(address)
        except ValueError:
            _fail("context", "the device context has addresses out of shape")
    entries = [outside_entry(entry) for entry in outside]
    if any(entry is None for entry in entries):
        _fail("context", "the device context has an `outside` entry that is no IP address (a name is refused: Lab resolves it; an optional port)")
    if any(_same_address(address, [host for host, _ in entries]) for address in own):
        _fail("context", "the device context lists the hypervisor or console among the testbed's own addresses")
    until = data["until"]
    try:
        if not isinstance(until, str) or not INSTANT.fullmatch(until):
            raise ValueError()
        until = datetime.datetime.strptime(until, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        _fail("context", "the device context's `until` is not an RFC 3339 instant in UTC")
    return Context(data["job"], data["lease"], data["fence"], devices, dict(links), set(segments), own, outside, until)


def kind_from_qe(device_type, role, management_router=False):
    """The kind of a QE device by its `type` and `role` (§1.2): Lab's topology derives the same, so Lab and QE never
    disagree on which device is which. An unknown pair is `unknown`, which Lab never writes to."""
    if device_type == "InfiotRouter":
        if role in ("spoke", "hub", "mthub"):
            return "gateway"
        return "controller" if role == "controller" else "unknown"
    if device_type in ("LinuxClient", "LinuxTraffic"):
        return {"client": "client", "server": "internet_host", "ipsec_host": "ipsec_host"}.get(role, "unknown")
    if device_type == "BwanClient":
        return "bwan_client"
    if device_type == "LinuxRouter":
        if role in ("router", "core_router"):
            return "management_router" if management_router else "core_router"
        return {"mpls_router": "mpls_router", "wan_emulator": "wan_emulator", "l3_switch": "l3_switch"}.get(role, "unknown")
    return "unknown"


def pairs(ctx):
    """The pairs Lab derives from shared links (F12): each client with the gateway on its LAN link, each gateway with
    the router on each WAN link. A management interface pairs with nothing. [{role, link, a, b}] in a stable order."""
    by_link = {}
    for name, device in sorted(ctx.devices.items()):
        for iface, (link, _) in sorted(device.interfaces.items()):
            if link is not None and iface not in device.management:
                by_link.setdefault(link, []).append((name, iface, device.family))
    found = []
    for link, members in sorted(by_link.items()):
        for role, left, right in (("lan", "client", "gateway"), ("wan", "gateway", "router")):
            for a in [m for m in members if m[2] == left]:
                for b in [m for m in members if m[2] == right]:
                    found.append({"role": role, "link": link, "a": {"device": a[0], "iface": a[1]},
                                  "b": {"device": b[0], "iface": b[1]}})
    return found


# ---- D1: the grammar, as data (the manifest is made from the same tables) ----
# A member's rule: ("int", lo, hi) | ("num", lo, hi) | ("enum", (...)) | ("role", family, management) | ("target", family) |
# ("link",) | ("segment",) | ("path",) | ("prefix",) | ("ip",) | ("integer-seconds", lo, hi) is an int.
_CLIENT, _CLIENT_OR_ROUTER, _ANY, _ROUTER, _ROUTER_OR_IPSEC = "client", "client_or_router", "any", "router", "router_or_ipsec"
_KIND_SETS = {
    _CLIENT: CLIENT_KINDS, _CLIENT_OR_ROUTER: CLIENT_KINDS + ROUTER_KINDS, _ANY: KINDS, _ROUTER: ROUTER_KINDS,
    _ROUTER_OR_IPSEC: ROUTER_KINDS + ("ipsec_host",),
}
_SECONDS = ("int", 1, MAX_SECONDS)
_SEGMENT = ("segment",)
_DIRECTION = ("enum", ("toward_gateway", "both"))
# R32 (D25-04, D25B-05): an impairment is netem on a device's interface, not only on a router's -- a gateway's or a
# client's own interface toward the other end is how the reverse direction is impaired, and `direction: both` needs it.
_KIND_SETS["device"] = GATEWAY_KINDS + CLIENT_KINDS + ROUTER_KINDS

TRAFFIC_TOOLS = {
    "iperf3": {
        "required": ("from", "to", "proto", "seconds"),
        "members": {
            "from": ("role", _CLIENT, False), "to": ("target", _CLIENT), "proto": ("enum", ("tcp", "udp")),
            "seconds": ("int", 1, 120), "rate_mbps": ("num", 0.1, 1000), "streams": ("int", 1, 8),
            "direction": ("enum", ("up", "down", "both")), "length": ("int", 64, 1460), "segment": _SEGMENT,
        },
    },
    "ping": {
        "required": ("from", "to", "count"),
        "members": {
            "from": ("role", _CLIENT_OR_ROUTER, False), "to": ("target", _ANY), "count": ("int", 1, 2000),
            "interval_ms": ("int", 200, 1000), "size": ("int", 16, 1472), "segment": _SEGMENT,
        },
    },
    "curl": {
        "required": ("from", "to", "scheme", "seconds"),
        "members": {
            "from": ("role", _CLIENT, False), "to": ("target", _ANY), "scheme": ("enum", ("http", "https")),
            "port": ("int", 1, 65535), "path": ("path",), "seconds": ("int", 1, 60), "segment": _SEGMENT,
        },
    },
}
IMPAIR = {
    "required": ("router", "link", "seconds"),
    "members": {
        "router": ("role", "device", True), "link": ("link",), "loss_pct": ("num", 0, 100),
        "delay_ms": ("int", 0, 2000), "jitter_ms": ("int", 0, 2000), "rate_kbit": ("int", 64, 10000000),
        "direction": _DIRECTION, "seconds": _SECONDS,
    },
}
ROUTER_LINK = {
    # (F10: one change (`state`), or a down-up sequence (`cycles` with its `down_s` and `up_s`): exactly one of them, which
    # `_router_link` checks. `seconds` is the step's own time: a sequence must fit inside it.)
    "required": ("router", "link", "seconds"),
    "members": {"router": ("role", _ROUTER, True), "link": ("link",), "state": ("enum", ("down", "up")),
                "cycles": ("int", 1, LINK_CYCLES), "down_s": ("int", 1, LINK_DWELL),
                "up_s": ("int", 1, LINK_DWELL), "seconds": _SECONDS},
}
_IPSEC = {"required": ("router", "op"), "members": {"router": ("role", _ROUTER_OR_IPSEC, True), "op": ("enum", ())}}
_ROUTE = {
    "required": ("router", "op", "prefix", "seconds"),
    "members": {"router": ("role", _ROUTER, True), "op": ("enum", ()), "prefix": ("prefix",), "via": ("ip",),
                "link": ("link",), "seconds": _SECONDS},
}
ROUTER_OPS = {
    "ipsec_restart": _IPSEC, "ipsec_stop": _IPSEC, "ipsec_start": _IPSEC, "route_add": _ROUTE, "route_del": _ROUTE,
    "bgp_neighbor_shutdown": {
        "required": ("router", "op", "neighbor", "seconds"),
        "members": {"router": ("role", _ROUTER, True), "op": ("enum", ()), "neighbor": ("ip",), "seconds": _SECONDS},
    },
}
ROUTE_OPS = ("route_add", "route_del")


class _Checker:
    """One walk of an input: its roles, the context (or None, offline) and the problems found, in order."""

    def __init__(self, roles, ctx):
        self.roles, self.ctx, self.problems = roles, ctx, []

    def add(self, code, parts, message):
        self.problems.append((code, pointer(*parts), message))

    # -- the members
    def number(self, parts, value, rule, name):
        kind, low, high = rule
        if not finite_number(value) or (kind == "int" and value != int(value)):
            self.add("type", parts, "%s must be %s" % (name, "a whole number" if kind == "int" else "a number"))
            return None
        if not low <= value <= high:
            self.add("bound", parts, "%s must be %s to %s" % (name, _show(low), _show(high)))
            return None
        return int(value) if kind == "int" else value

    def member(self, parts, value, rule, name):
        """The checked (normalized) value of one member, or None after a problem."""
        kind = rule[0]
        if kind in ("int", "num"):
            return self.number(parts, value, rule, name)
        if kind == "enum":
            if not isinstance(value, str):
                self.add("type", parts, "%s must be text" % name)
            elif value not in rule[1]:
                self.add("value", parts, "%s is one of %s" % (name, ", ".join(rule[1])))
            else:
                return value
            return None
        if kind == "role":
            return self.role(parts, value, rule[1], rule[2], name)
        if kind == "target":
            return self.target(parts, value, rule[1], name)
        if kind == "segment":
            if not isinstance(value, str):
                self.add("type", parts, "%s must be text" % name)
            elif not SEGMENT_NAME.fullmatch(value):
                self.add("value", parts, "%s is not a segment name" % name)
            elif self.ctx is not None and value not in self.ctx.segments:
                self.add("segment", parts, "%s is no segment of this testbed" % name)
            else:
                return value
            return None
        if kind == "path":
            if not isinstance(value, str):
                self.add("type", parts, "%s must be text" % name)
            elif not URL_PATH.fullmatch(value):
                self.add("value", parts, "%s is a / followed by at most %d of A-Z a-z 0-9 . _ ~ / -" % (name, PATH_LENGTH))
            else:
                return value
            return None
        if kind == "ip":
            return self.ip(parts, value, name)
        if kind == "prefix":
            return self.prefix(parts, value, name)
        if kind == "link":
            if not isinstance(value, str):
                self.add("type", parts, "%s must be text" % name)
            elif not LINK_NAME.fullmatch(value):
                self.add("value", parts, "%s is not a link name" % name)
            else:
                return value  # (checked against the router's interfaces once the router is known)
            return None
        raise AssertionError(kind)  # (a rule of this module's own tables)

    def ip(self, parts, value, name):
        """An address of a route's `via` or a BGP `neighbor`: an IP, and with the context never the hypervisor's or the
        console's, nor a management address (G1)."""
        if not isinstance(value, str):
            self.add("type", parts, "%s must be text" % name)
            return None
        try:
            if "%" in value or "/" in value:
                raise ValueError()
            ipaddress.ip_address(value)
        except ValueError:
            self.add("value", parts, "%s is not an IP address" % name)
            return None
        if self.ctx is not None and self.ctx.is_outside(value):
            self.add("hypervisor", parts, "%s is the hypervisor or console host, which no step may address" % name)
            return None
        if self.ctx is not None and self.ctx.is_management_address(value):
            self.add("management", parts, "%s is a management address, Lab's way in" % name)
            return None
        return value

    def prefix(self, parts, value, name):
        if not isinstance(value, str):
            self.add("type", parts, "%s must be text" % name)
            return None
        try:
            # CIDR digits only: no netmask (/255.255.255.0), no hostmask (/0.0.0.255), no %zone: Lab reads the same text
            if not re.fullmatch(r"[0-9A-Fa-f:.]+/[0-9]{1,3}", value):
                raise ValueError()
            network = ipaddress.ip_network(value, strict=True)
        except ValueError:
            self.add("value", parts, "%s is not a network (address/length, no host bits)" % name)
            return None
        if network.prefixlen == 0:
            self.add("default-route", parts, "%s is the default route, which a step never changes" % name)
            return None
        if self.ctx is not None and any(network.version == m.version and network.overlaps(m)
                                        for m in self.ctx.management_subnets()):
            self.add("management", parts, "%s covers a management subnet, Lab's way in" % name)
            return None
        if self.ctx is not None and _covers(network, [host for host, _ in self.ctx.outside_entries]):
            self.add("hypervisor", parts, "%s covers the hypervisor or console host, which no step may route" % name)
            return None
        return value

    def address(self, parts, value, name):
        """An Addr (§5.1): an address of the testbed's own devices, never the hypervisor's or the console's (G1)."""
        if not isinstance(value, str):
            self.add("type", parts, "%s must be text" % name)
            return None
        if self.ctx is not None and self.ctx.is_outside(value):
            self.add("hypervisor", parts, "%s is the hypervisor or console host, which no step may address" % name)
            return None
        try:
            if "%" in value or "/" in value:
                raise ValueError()
            ipaddress.ip_address(value)
        except ValueError:
            self.add("value", parts, "%s is not an IP address" % name)
            return None
        if self.ctx is not None and not self.ctx.is_own(value):
            self.add("address", parts, "%s is not an address of this testbed's own devices" % name)
            return None
        if self.ctx is not None and self.ctx.is_management_address(value):
            self.add("management", parts, "%s is a management address, Lab's way in (derived from the context, whatever its "
                                          "own list says)" % name)
            return None
        return value

    def role(self, parts, value, family, management, name):
        """A role of the recipe whose device is of the right kind: (role, device name) or None after a problem."""
        if not isinstance(value, str):
            self.add("type", parts, "%s must be a role of the recipe" % name)
            return None
        if value not in self.roles or not isinstance(self.roles[value], str):
            self.add("role", parts, "%s names no role of the recipe's devices" % name)
            return None
        device = self.roles[value]
        if self.ctx is None:
            return value
        kind = self.ctx.kind(device)
        if kind is None:
            self.add("device", parts, "%s's device %s is no device of the leased testbed" % (name, device))
            return None
        if kind not in _KIND_SETS[family]:
            self.add("kind", parts, "%s is %s, a %s, not %s" % (name, device, kind, family.replace("_", " ")))
            return None
        if kind == "management_router" and not management:
            self.add("management", parts, "%s is the management router: only actions on a declared WAN link" % name)
            return None
        return value

    def target(self, parts, value, family, name):
        """`to`: a role, whose address is its one on a non-management link, or {"address": Addr}."""
        if isinstance(value, dict):
            for key in value:
                if key != "address":
                    self.add("unknown-member", parts + [key], "%s has no member %s" % (name, key))
                    return None
            if "address" not in value:
                self.add("required", parts + ["address"], "%s needs an address" % name)
                return None
            address = self.address(parts + ["address"], value["address"], name + " address")
            return {"address": address} if address is not None else None
        if not isinstance(value, str):
            self.add("type", parts, "%s must be a role or {\"address\": ...}" % name)
            return None
        found = self.role(parts, value, family, False, name)
        if found is None:
            return None
        if self.ctx is not None and self.ctx.target_address(self.roles[found]) is None:
            self.add("address", parts, "%s has no address on a non-management link; give {\"address\": ...}" % name)
            return None
        return found

    def link(self, parts, value, router_role, name):
        """A Link the router has exactly one interface on (F12), which is not a management interface (G1)."""
        if self.ctx is None or value is None or router_role is None:
            return
        device = self.roles[router_role]
        if value not in self.ctx.links:
            self.add("link", parts, "%s is no link of this testbed" % name)
            return
        found = self.ctx.link_interfaces(device, value)
        if len(found) != 1:
            self.add("link", parts, "%s has %s on link %s: a step needs exactly one" % (
                device, "no interface" if not found else "%d interfaces" % len(found), value))
            return
        if self.ctx.is_management(device, found[0]) or value in self.ctx.management_links():
            self.add("management", parts, "link %s is a management link, Lab's way in" % value)

    # -- one object
    def obj(self, parts, value, members, required, name):
        """Each member of an object by its rule: {member: value} of those that passed, with every problem recorded."""
        if not isinstance(value, dict):
            self.add("shape", parts, "%s must be an object" % name)
            return None
        for key in value:
            if key not in members:
                self.add("unknown-member", parts + [key], "%s has no member %s" % (name, key))
        for key in required:
            if key not in value:
                self.add("required", parts + [key], "%s needs %s" % (name, key))
        out = {}
        for key, rule in members.items():
            if key in value:
                checked = self.member(parts + [key], value[key], rule, key)
                if checked is not None:
                    out[key] = checked
        return out


def _show(number):
    return str(int(number)) if float(number) == int(number) else str(number)


def pointer(*parts):
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


class Step:
    """A parsed DeviceStep: its kind, its normalized spec (numbers whole where the member is an integer) and the
    devices of the testbed it touches, in the order it uses them."""

    __slots__ = ("kind", "spec", "devices")

    def __init__(self, kind, spec, devices):
        self.kind, self.spec, self.devices = kind, spec, devices

    def declaration(self):
        return {self.kind: copy.deepcopy(self.spec)}

    def __repr__(self):
        return "Step(%s, %r)" % (self.kind, self.spec)


def _walk_step(c, parts, value, name="step"):
    """Check one DeviceStep at `parts`, appending to c.problems; the Step when it is whole, else None."""
    if not isinstance(value, dict) or len(value) != 1:
        c.add("shape", parts, "a device step is one object with one action: %s" % ", ".join(ACTION_KINDS))
        return None
    kind = next(iter(value))
    if kind not in ACTION_KINDS:
        c.add("unknown-action", parts + [kind], "%s is no device action (%s)" % (kind, ", ".join(ACTION_KINDS)))
        return None
    before = len(c.problems)
    body = value[kind]
    here = parts + [kind]
    spec = None
    if kind == "traffic":
        spec = _traffic(c, here, body)
    elif kind in ("impair", "router_link"):
        spec = _router_step(c, here, body, IMPAIR if kind == "impair" else ROUTER_LINK, kind)
    else:
        spec = _router_op(c, here, body)
    if spec is None or len(c.problems) > before:
        return None
    return Step(kind, spec, _devices_of(c, kind, spec))


def _flag(value):
    """A boolean member as the recipe may spell it: true/false, or the strings "true"/"false" and the numbers 1/0 (R27: a
    recipe written by hand or by a UI often spells it). None when it is none of those."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return value.strip().lower() == "true"
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def _walk_entry(c, parts, value):
    """Every Step of one setup or trigger entry: the entry is one action or several, each its own step (its own journal
    entry and its own inverse), in the entry's order. A key that is no action is left to the runner's own checks."""
    if not isinstance(value, dict) or not value:
        c.add("shape", parts, "a device step is one object with one action: %s" % ", ".join(ACTION_KINDS))
        return []
    kinds = [key for key in value if key in ACTION_KINDS]
    if not kinds:
        first = next(iter(value))
        c.add("unknown-action", parts + [first], "%s is no device action (%s)" % (first, ", ".join(ACTION_KINDS)))
        return []
    steps = []
    for kind in kinds:
        step = _walk_step(c, parts, {kind: value[kind]})
        if step is not None:
            steps.append(step)
    return steps


def _traffic(c, here, body):
    if not isinstance(body, dict):
        c.add("shape", here, "traffic must be an object")
        return None
    if "tool" not in body:
        c.add("required", here + ["tool"], "traffic needs a tool")
        return None
    tool = body["tool"]
    if not isinstance(tool, str) or tool not in TRAFFIC_TOOLS:
        c.add("type" if not isinstance(tool, str) else "value", here + ["tool"], "tool is one of %s" % ", ".join(TRAFFIC_TOOLS))
        return None
    table = TRAFFIC_TOOLS[tool]
    members = dict(table["members"], tool=("enum", tuple(TRAFFIC_TOOLS)))
    rest = {key: value for key, value in body.items() if key != "tool"}
    out = c.obj(here, dict(rest, tool=tool), members, table["required"], "traffic")
    return out


def _router_step(c, here, body, table, kind):
    out = c.obj(here, body, table["members"], table["required"], kind)
    if out is None:
        return None
    router = out.get("router")
    if "link" in out:
        c.link(here + ["link"], out["link"], router, "link")
    if kind == "impair":
        given = [key for key in ("loss_pct", "delay_ms", "rate_kbit") if key in body]
        if not given:
            c.add("empty", here, "an impairment needs at least one of loss_pct, delay_ms and rate_kbit")
        if "jitter_ms" in body and isinstance(body["jitter_ms"], (int, float)) and not isinstance(body["jitter_ms"], bool):
            if "delay_ms" not in body:
                c.add("required", here + ["delay_ms"], "jitter_ms needs delay_ms")
            elif "jitter_ms" in out and "delay_ms" in out and out["jitter_ms"] > 0 and out["delay_ms"] == 0:
                # (R32, D25-06: the kernel drops a jitter with no delay, so the read-back could never prove one. A
                # jitter ABOVE the delay is what netem itself takes and prints, so it is no bound of this grammar.)
                c.add("bound", here + ["jitter_ms"], "jitter_ms needs a delay_ms above 0: the kernel drops a jitter with "
                                                     "no delay, so the read-back could not prove it")
    elif kind == "router_link":
        _router_link(c, here, body, out)
    return out


def _router_link(c, here, body, out):
    """F10: a router_link is one change (`state`) or a down-up sequence (`cycles` with its `down_s` and `up_s`), exactly
    one of them, and a sequence's `seconds` covers the whole of it -- every edge's dwell and one settle bound per edge,
    the time the guard reserves from the lease, so a sequence that could not finish inside it is no step. Which members
    were GIVEN is read from the body, so a member that is there but out of its own grammar is that one problem alone."""
    if "state" in body and "cycles" in body:
        c.add("combination", here, "router_link takes state (one change) or cycles (a down-up sequence), not both")
        return
    if "state" in body:
        if "down_s" in body or "up_s" in body:
            # (a dwell is a sequence's: one change has none, and a member with no meaning in its mode is a recipe error,
            # never a member this step ignores)
            c.add("combination", here, "down_s and up_s belong to a sequence (cycles): state is one change")
        return
    if "cycles" not in body:
        c.add("required", here + ["state"], "router_link needs state (one change) or cycles (a down-up sequence)")
        return
    for name in ("down_s", "up_s"):
        if name not in body:
            c.add("required", here + [name], "a cycle needs %s: the time the link stays in that state" % name)
            return
    if all(name in out for name in ("cycles", "down_s", "up_s", "seconds")):
        needed = link_sequence_seconds(out["cycles"], out["down_s"], out["up_s"])
        if out["seconds"] < needed:
            c.add("bound", here + ["seconds"], "seconds must cover the whole sequence: cycles x (down_s + up_s + 2 x %d "
                                                "s of settle per edge) = %d s" % (LINK_SETTLE_SECONDS, needed))


def _router_op(c, here, body):
    if not isinstance(body, dict):
        c.add("shape", here, "router_op must be an object")
        return None
    if "op" not in body:
        c.add("required", here + ["op"], "router_op needs an op")
        return None
    op = body["op"]
    if not isinstance(op, str) or op not in ROUTER_OPS:
        c.add("type" if not isinstance(op, str) else "value", here + ["op"], "op is one of %s" % ", ".join(ROUTER_OPS))
        return None
    table = ROUTER_OPS[op]
    members = dict(table["members"], op=("enum", (op,)))
    out = c.obj(here, body, members, table["required"], "router_op")
    if out is None:
        return None
    router = out.get("router")
    if op in ROUTE_OPS:
        if router is not None and c.ctx is not None and c.roles.get(router) in c.ctx.devices \
                and c.roles[router] in c.ctx.management_view()[1]:
            c.add("management", here + ["router"], "%s has a management interface whose network cannot be told: a route could "
                                                   "cut Lab's way in" % c.roles[router])
        if "link" in out:
            c.link(here + ["link"], out["link"], router, "link")
        if op == "route_add" and ("via" in body) == ("link" in body):
            c.add("combination", here, "route_add needs exactly one of via and link")
        elif op == "route_del" and "via" in body and "link" in body:
            c.add("combination", here, "route_del takes at most one of via and link")
    if (router is not None and c.ctx is not None and c.ctx.kind(c.roles[router]) == "management_router"
            and not (op in ROUTE_OPS and "link" in body)):
        c.add("management", here + ["router"], "router is the management router: only actions on a declared WAN link")
    return out


def address_devices(ctx, address):
    """Every device of the lease that holds `address` on one of its own interfaces (F26: an explicit `{"address": ...}`
    traffic target names no role, so the device behind it -- the one a step would OPEN -- is resolved from the context.
    Every holder, never the first: a guard that sees one device of two sees neither. An address no device holds is no
    device, and the plan refuses it later (`data_addresses`)."""
    if ctx is None or not isinstance(address, str):
        return []
    found = []
    for name in sorted(ctx.devices):
        for iface, (link, held) in sorted(ctx.devices[name].interfaces.items()):
            if held and _same_address(str(held).split("/")[0], [address]):
                found.append(name)
                break
    return found


def _devices_of(c, kind, spec):
    """The testbed's devices a step touches: a traffic step both ends (the server is a device, an address is not), an
    impairment of both directions the other end's device too (its interface is the reverse direction's, R32)."""
    roles = [spec.get("from"), spec.get("to")] if kind == "traffic" else [spec.get("router")]
    names = []
    for role in roles:
        if isinstance(role, str) and role in c.roles and c.roles[role] not in names:
            names.append(c.roles[role])
    if kind == "impair" and spec.get("direction") == "both":
        router = spec.get("router")
        device = c.roles[router] if isinstance(router, str) else None
        peer = peer_device(c.roles, c.ctx, device, spec.get("link"))
        if peer is not None and peer not in names:
            names.append(peer)
    return names


def peer_device(roles, ctx, device, link):
    """The other end of `link` (R32, D25-04): the device Lab pairs with `device` on that link (a gateway with the router
    on a WAN link, a client with the gateway on a LAN one: `pairs`), when the recipe names it as a role -- so a
    both-direction impairment only ever touches a device the recipe declared -- or None when there is none."""
    if ctx is None or not isinstance(device, str) or not isinstance(link, str) or not isinstance(roles, dict):
        return None
    declared = {name for name in roles.values() if isinstance(name, str)}
    for pair in pairs(ctx):
        if pair["link"] != link:
            continue
        for near, far in ((pair["a"], pair["b"]), (pair["b"], pair["a"])):
            if near["device"] == device and far["device"] in declared:
                return far["device"]
    return None


def role_of(roles, device):
    """A role of the recipe naming `device`, the lowest-named one, or None: what a `direction: both` impairment's other
    side is declared by (R32)."""
    if not isinstance(roles, dict) or not isinstance(device, str):
        return None
    return next((role for role in sorted(roles) if roles[role] == device), None)


def sides(step, roles, ctx):
    """The Steps one impairment is made of (R32, D25-04, D25B-05): its own, and with `direction: both` the other end's
    as a Step of its own -- its own device, its own interface, its own journal row, its own inverse, its own deadman and
    its own read-back. One Step when the direction is `toward_gateway`, and one when the other end is no role of the
    recipe (the handler then refuses it by name, before anything is read)."""
    if step.kind != "impair" or step.spec.get("direction") != "both":
        return [step]
    mine = step.spec.get("router")
    peer = peer_device(roles, ctx, roles.get(mine) if isinstance(mine, str) else None, step.spec.get("link"))
    role = role_of(roles, peer)
    if role is None or role == mine:
        return [step]
    own = Step("impair", dict(step.spec, direction="toward_gateway"), step.devices)
    other = Step("impair", dict(step.spec, router=role, direction="toward_gateway"), [peer])
    return [own, other]


def step_problems(value, roles, ctx=None):
    """Every problem of one DeviceStep, [(code, pointer, message)], against the recipe's `roles` (role -> device name)
    and, when given, the testbed's context."""
    c = _Checker(roles if isinstance(roles, dict) else {}, ctx)
    _walk_step(c, [], value)
    return c.problems


def parse_step(value, roles, ctx=None):
    """The Step of a DeviceStep, or the DeclarationError of its first problem (nothing is touched either way)."""
    c = _Checker(roles if isinstance(roles, dict) else {}, ctx)
    step = _walk_step(c, [], value)
    if c.problems or step is None:
        code, where, message = c.problems[0]
        raise DeclarationError(code, where, message)
    return step


def step_list_problems(value, roles, ctx=None):
    """Every problem of one setup or trigger entry, [(code, pointer, message)]: the entry is one action or several (R27),
    each a step of its own."""
    c = _Checker(roles if isinstance(roles, dict) else {}, ctx)
    _walk_entry(c, [], value)
    return c.problems


def parse_steps(value, roles, ctx=None):
    """The Steps of one setup or trigger entry (one, or one per action it declares), or the DeclarationError of its first
    problem. Each step is journalled, read back and undone on its own, whatever entry it was written in."""
    c = _Checker(roles if isinstance(roles, dict) else {}, ctx)
    steps = _walk_entry(c, [], value)
    if c.problems or not steps:
        code, where, message = c.problems[0] if c.problems else (
            "shape", "", "a device step is one object with one action: %s" % ", ".join(ACTION_KINDS))
        raise DeclarationError(code, where, message)
    return steps


def _seconds_of(spec):
    """Seconds of traffic of an observation: iperf3 and curl's `seconds`, ping's count x interval."""
    if spec["tool"] == "ping":
        return spec["count"] * spec.get("interval_ms", PING_INTERVAL_DEFAULT_MS) / 1000.0
    return spec["seconds"]


def _observation(c, parts, value):
    """An observe item `{"name", "traffic"}`: (name, Step) or None after a problem."""
    if not isinstance(value, dict):
        c.add("shape", parts, "an observation must be an object")
        return None
    before = len(c.problems)
    name = value.get("name")
    if "name" not in value:
        c.add("required", parts + ["name"], "an observation needs a name")
    elif not isinstance(name, str):
        c.add("type", parts + ["name"], "name must be text")
    elif not OBSERVATION_NAME.fullmatch(name):
        c.add("name", parts + ["name"], "name is letters, digits, space, . _ - + (at most 128)")
    for key in value:
        if key not in ("name", "traffic"):
            c.add("unknown-member", parts + [key], "a traffic observation has no member %s" % key)
    if "traffic" not in value:
        c.add("required", parts + ["traffic"], "an observation needs its traffic")
        return None
    step = _walk_step(c, parts, {"traffic": value["traffic"]})
    if step is None or len(c.problems) > before:
        return None
    return name, step


def observation_problems(value, roles, ctx=None):
    c = _Checker(roles if isinstance(roles, dict) else {}, ctx)
    _observation(c, [], value)
    return c.problems


NUMERIC_MATCHERS = ("at_least", "at_most")


def finite_number(value):
    """Whether `value` is a number (an int or a float, never a bool) that a finite float holds: not nan nor an infinity,
    and not an int too large for a float (math.isfinite(10 ** 400) raises OverflowError: R20-3b 3)."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _numeric_expectation(item):
    return isinstance(item, dict) and any(key in item for key in NUMERIC_MATCHERS)


def expectation_problems(item, observed):
    """The shape of a baseline_fail / candidate_pass item that has a numeric matcher (§5.7): [(code, pointer,
    message)]. Items with any other matcher are the runner's own (`_expect_problem`). R27: one bound or both (a range:
    each is checked on its own), a field, and an observation of the recipe."""
    if not _numeric_expectation(item):
        return []
    found = [key for key in NUMERIC_MATCHERS if key in item]
    if (set(item) - {"observe", "field", *NUMERIC_MATCHERS} or not 1 <= len(found) <= 2 or len(item) != 2 + len(found)
            or "observe" not in item or not isinstance(item.get("field"), str) or not FIELD_NAME.fullmatch(item["field"])
            or not all(finite_number(item[key]) for key in found)):
        return [("expectation", "", "a numeric expectation is {observe, field, at_least and/or at_most: a number}")]
    if item["observe"] not in observed:
        return [("observe-unknown", pointer("observe"), "observe must name one of the recipe's observations")]
    return []


_DEVICE_ITEM = ACTION_KINDS


def has_device_items(recipe):
    """Whether a recipe holds any device step or traffic observation (what makes the engine look at it at all)."""
    if not isinstance(recipe, dict):
        return False
    for key in ("setup", "trigger", "observe", "cleanup", "preconditions"):
        items = recipe.get(key)
        if any(isinstance(item, dict) and set(item) & set(ACTION_KINDS) for item in (items if isinstance(items, list) else [])):
            return True
    return "expect_portal_loss" in recipe or any(
        _numeric_expectation(item) for key in ("baseline_fail", "candidate_pass")
        for item in (recipe.get(key) if isinstance(recipe.get(key), list) else []))


def recipe_problems(recipe, ctx=None):
    """Every device problem of a recipe, [(code, pointer, message)], in the order of its parts (setup, trigger,
    observe, expectations). Only what concerns the device grammar: the recipe's other checks are the runner's."""
    parsed = parse_recipe(recipe, ctx)
    return parsed[0]


class Plan:
    """A recipe's parsed device items: the steps of setup and trigger in order, the traffic observations by name."""

    def __init__(self, setup, trigger, observations, expect_portal_loss):
        self.setup, self.trigger, self.observations = setup, trigger, observations
        self.expect_portal_loss = expect_portal_loss

    @property
    def steps(self):
        return [step for _, step in self.setup + self.trigger]

    def devices(self):
        names = []
        for step in self.steps + [step for _, _, step in self.observations]:
            names.extend(n for n in step.devices if n not in names)
        return names


def parse_recipe(recipe, ctx=None):
    """(problems, Plan or None) of a recipe's device items."""
    c = _Checker({}, ctx)
    if not isinstance(recipe, dict):
        c.add("shape", [], "a recipe is an object")
        return c.problems, None
    roles = recipe.get("devices")
    if not isinstance(roles, dict):
        c.add("shape", ["devices"], "devices maps each role to a testbed device")
        return c.problems, None
    c.roles = roles
    setup, trigger, observations = [], [], []
    count = 0
    for key, sink in (("setup", setup), ("trigger", trigger)):
        items = recipe.get(key)
        if items is None:
            continue
        if not isinstance(items, list):
            c.add("shape", [key], "%s must be a list" % key)
            continue
        for index, item in enumerate(items):
            if not isinstance(item, dict) or not set(item) & set(ACTION_KINDS):
                continue
            parts = [key, index]
            # (R27: an entry may declare several actions: each is a step of its own, with its own journal entry and its
            # own inverse, in the entry's order. One action per entry is still the plain form.)
            for step in _walk_entry(c, parts, item):
                count += 1
                if count > MAX_STEPS:
                    c.add("too-many-steps", parts, "a recipe has at most %d device steps" % MAX_STEPS)
                    continue
                sink.append((index, step))
    for key in ("cleanup", "preconditions"):
        items = recipe.get(key)
        for index, item in enumerate(items if isinstance(items, list) else []):
            if isinstance(item, dict) and set(item) & set(ACTION_KINDS):
                c.add("placement", [key, index], "a device step is a setup or trigger step: its undo is the engine's")
    items = recipe.get("observe")
    traffic_seconds, traffic_count, names = 0, 0, []
    for index, item in enumerate(items if isinstance(items, list) else []):
        parts = ["observe", index]
        if isinstance(item, dict) and "traffic" not in item and set(item) & set(ACTION_KINDS):
            c.add("placement", parts, "only a traffic observation is a device item of observe")
            continue
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            names.append((index, item["name"], "traffic" in item))
        if not isinstance(item, dict) or "traffic" not in item:
            continue
        traffic_count += 1
        if traffic_count > MAX_TRAFFIC_OBSERVATIONS:
            c.add("too-many-traffic", parts, "a recipe has at most %d traffic observations" % MAX_TRAFFIC_OBSERVATIONS)
            continue
        found = _observation(c, parts, item)
        if found is not None:
            traffic_seconds += _seconds_of(found[1].spec)
            if traffic_seconds > TRAFFIC_SECONDS:
                c.add("traffic-budget", parts, "the traffic observations run at most %d s in all" % TRAFFIC_SECONDS)
                continue
            observations.append((index, found[0], found[1]))
    if traffic_count:
        seen = set()
        for index, name, _ in names:
            if name in seen:
                c.add("duplicate-name", ["observe", index, "name"], "observation names are unique")
            seen.add(name)
    observed = {name for _, name, _ in names}
    for key in ("baseline_fail", "candidate_pass"):
        items = recipe.get(key)
        for index, item in enumerate(items if isinstance(items, list) else []):
            for code, where, message in expectation_problems(item, observed):
                c.problems.append((code, pointer(key, index) + where, message))
    loss = _flag(recipe.get("expect_portal_loss")) if "expect_portal_loss" in recipe else False
    if "expect_portal_loss" in recipe and loss is None:
        c.add("type", ["expect_portal_loss"], "expect_portal_loss is true or false")
    plan = Plan(setup, trigger, observations, loss is True)
    return c.problems, plan


def operands(plan_or_step):
    """Every text operand of a step or plan (roles, devices, links, addresses, segments, paths): what the runner checks
    against the loaded credentials before anything is sent."""
    steps = [plan_or_step] if isinstance(plan_or_step, Step) else plan_or_step.steps + [
        step for _, _, step in plan_or_step.observations]
    found = []
    for step in steps:
        for value in step.spec.values():
            if isinstance(value, str):
                found.append(value)
            elif isinstance(value, dict):
                found.extend(v for v in value.values() if isinstance(v, str))
        found.extend(step.devices)
    return found


# ---- the device fingerprint (§1.4): the restore proof of every client or router ----
FINGERPRINT_VERSION = 1
FINGERPRINT_TIMEOUT = 30
SYSCTL_KEYS = ("net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", "net.ipv4.conf.all.rp_filter",
               "net.ipv4.conf.default.rp_filter")
# The flags of a link that follow its carrier, and the first port of the ephemeral range: they change by themselves.
VOLATILE_FLAGS = frozenset(("LOWER_UP", "LOWER_DOWN", "NO-CARRIER", "DORMANT"))
EPHEMERAL_PORT = 32768
class Template(str):
    """A command the engine made (R20-1 fix 9, F2): built word by word by `argv`, or one of the engine's own fixed reads
    (`fixed`). The only commands a device is sent: Runtime.run refuses any other, and so does the runner's transport, so
    a raw command line (a recipe's, a handler's string, an exec line) never reaches a device. Anything made from one
    (a concatenation, a format, a replace, str()) is a plain string again, and refused."""

    __slots__ = ()


_SEALED = False  # (True once this module is loaded: no fixed command is made after)
_FIXED = set()  # (the text of every fixed command: FINGERPRINT_READS, TOOL_READS and the reads beside them)


def fixed(text):
    """One of the engine's own fixed commands, as a Template: only while this module is being loaded (its constants),
    never after (R20-1 fix 10 T2: _SEALED). The text is kept in _FIXED, which is what makes it a fixed read: a Template
    made any other way is held to the shapes of TEMPLATES."""
    if _SEALED:
        raise Refusal("template", "a fixed command is one of the engine's own constants; none is made later")
    _FIXED.add(text)
    return Template(text)


# (part, the one fixed read, whether the part is required). A required read that fails refuses the fingerprint; the
# others are None when the box lacks the tool (the same absence before and after is no difference).
FINGERPRINT_READS = tuple((part, fixed(command), required) for part, command, required in (
    ("link", "ip -j link", True),
    ("addr", "ip -j addr", True),
    ("route", "ip -j route show table all", True),
    ("rule", "ip -j rule", True),
    ("qdisc", "tc -j qdisc show", True),
    ("iptables", "iptables-save", False),
    ("ip6tables", "ip6tables-save", False),
    ("sysctl", "sysctl -n " + " ".join(SYSCTL_KEYS), False),
    ("ipsec", "ipsec status", False),
    ("sockets", "ss -H -ltun", False),
    ("services", "systemctl list-units --type=service --state=running --no-legend --plain", False),
    # (Lab's scratch directories, and the units of the runner's own prefixes: a fingerprint holds their absence, so one
    # left behind differs. T2: the two listings are joined with `&&`, never with `;` -- the second command does not run
    # when the first failed, and the read's one status is non-zero then, so neither failure can be masked by the other's
    # success (with `;` a failed `ls` printed nothing and the successful `systemctl` answered rc 0: a listing nobody read
    # was a baseline). `find` answers 0 with no output when nothing matches, so "no leftover" is told apart from "the read
    # failed"; `ls -d` answered 2 for no match, which is what the old read silenced. Both must succeed, or the part -- and
    # so the fingerprint -- is no baseline at all.)
    ("leftovers", "find /tmp -maxdepth 1 -name 'ilai-*' -print && "
                  "systemctl list-units --all --no-legend --plain 'ilai-*'", True),
))


def _dump(text):
    rows = json.loads(text)
    if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
        raise ValueError("not a list of objects")
    return rows


def _keep(row, names):
    return {name: row[name] for name in names if name in row and row[name] is not None}


def _by_text(rows):
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def _normal_link(text):
    rows = []
    for row in _dump(text):
        kept = _keep(row, ("ifname", "mtu", "qdisc", "txqlen", "link_type", "address", "master", "group"))
        kept["flags"] = sorted(flag for flag in row.get("flags", []) if flag not in VOLATILE_FLAGS)
        kind = (row.get("linkinfo") or {}).get("info_kind")
        if kind:
            kept["kind"] = kind
        rows.append(kept)
    return sorted(rows, key=lambda row: str(row.get("ifname")))


def _normal_addr(text):
    rows = []
    for row in _dump(text):
        found = []
        for info in row.get("addr_info", []):
            if info.get("temporary") or info.get("dynamic") or info.get("deprecated"):
                continue  # (a privacy or autoconfigured address comes and goes by itself)
            found.append(_keep(info, ("family", "local", "prefixlen", "scope", "label", "peer")))
        rows.append({"ifname": row.get("ifname"), "addresses": _by_text(found)})
    return sorted(rows, key=lambda row: str(row["ifname"]))


def _text_rows(text):
    """The plain-text form of an `ip`/`tc` answer, normalised and sorted: what an image whose tools print no JSON gives
    (iproute2 before the `-j` support, e.g. iproute2-ss180129 on Ubuntu 18.04). The fingerprint only has to be stable
    for one device on one image, and it is never compared across images."""
    return {"lines": sorted(" ".join(line.split()) for line in (text or "").splitlines() if line.strip())}


def _normal_route(text):
    try:
        rows = []
        for row in _dump(text):
            kept = _keep(row, ("type", "dst", "gateway", "dev", "table", "protocol", "scope", "metric", "prefsrc", "src",
                               "via", "weight"))
            kept["flags"] = sorted(row.get("flags", []))
            if row.get("nexthops"):
                kept["nexthops"] = _by_text([_keep(hop, ("gateway", "dev", "weight")) for hop in row["nexthops"]])
            rows.append(kept)  # (never expires, used, age, cacheinfo: they change by themselves)
        return _by_text(rows)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _text_rows(text)  # (this image prints no JSON for it: its text form, kept as it answers)


def _normal_rule(text):
    try:
        return _by_text([_keep(row, ("priority", "src", "srclen", "dst", "dstlen", "table", "iif", "oif", "fwmark", "fwmask",
                                     "action", "not", "l3mdev")) for row in _dump(text)])
    except (ValueError, TypeError, KeyError, AttributeError):
        return _text_rows(text)


def _qdisc_rows(text):
    """The rows of a `tc -j qdisc show` answer, each one a real qdisc of a named interface (R32, D25B-01): its `dev` and
    `kind` are text and its `handle` a string. An answer that is blank, is not JSON, is not a list of objects, holds a row
    with nothing in it (`[{}]`) or holds a row that names no interface is a ValueError: it is no listing of the box's
    qdiscs, so it can neither be compared nor hashed."""
    if not (text or "").strip():
        raise ValueError("an empty answer is no qdisc listing")
    rows = _dump(text)
    kept = []
    for row in rows:
        if (not isinstance(row.get("dev"), str) or not row["dev"] or not isinstance(row.get("kind"), str)
                or not row["kind"] or not isinstance(row.get("handle"), str) or not row["handle"]):
            raise ValueError("a qdisc row names no interface, kind or handle")
        kept.append(_keep(row, ("dev", "kind", "handle", "parent", "root", "options")))
    if not kept:
        raise ValueError("a box has at least one qdisc")
    return sorted(kept, key=lambda row: (str(row.get("dev")), str(row.get("handle")), str(row.get("parent"))))


def _normal_qdisc(text):
    """The `qdisc` part of a whole-device fingerprint: every row's dev, kind, handle, parent and OPTIONS, the counters
    and the refcount dropped. An image whose iproute2 prints no JSON for it answers in its own text form (`_text_rows`),
    which is stable for one image and never compared across images; an empty answer is no listing at all and is refused."""
    if not (text or "").strip():
        raise ValueError("an empty answer is no qdisc listing")
    try:
        return _qdisc_rows(text)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _text_rows(text)


def _normal_iptables(text):
    # (no comment: a dump's timestamps; no counter: [packets:bytes] of a chain)
    return [re.sub(r"\s*\[\d+:\d+\]", "", line).rstrip() for line in text.splitlines()
            if line.strip() and not line.startswith("#")]


def _normal_sysctl(text):
    values = text.split()
    return dict(zip(SYSCTL_KEYS, values)) if len(values) == len(SYSCTL_KEYS) else None


def _normal_sockets(text):
    found = set()
    for line in text.splitlines():
        columns = line.split()
        if len(columns) >= 5 and ":" in columns[4]:
            port = columns[4].rsplit(":", 1)[1]
            if port.isdigit() and int(port) >= EPHEMERAL_PORT:
                continue  # (an ephemeral listener is no part of the box's state)
            found.add("%s %s" % (columns[0], columns[4]))
    return sorted(found)


def _first_columns(text):
    return sorted({line.split()[0] for line in text.splitlines() if line.strip()})


# (T2: a leftover this runner can leave -- its own scratch directory in /tmp (the `find -print` listing's path), or a
# unit of one of its own prefixes (the `systemctl list-units` listing's unit). A first column that is neither is no
# listing of this read's, so the read is unknown rather than an empty one.)
LEFTOVER = re.compile(r"(?:/tmp/ilai-[^\s]{0,200}|ilai-[A-Za-z0-9_.:@\\-]{1,200})")


def _leftover_names(text):
    """The leftovers a listing names, from the first column of each line (`find -print`'s path, `systemctl list-units`'
    unit), each one a leftover this runner could leave. A line that is no leftover raises ValueError: the answer is not
    this read's, so it is no baseline (T2)."""
    found = set()
    for line in text.splitlines():
        if not line.strip():
            continue
        name = line.split()[0]
        if not LEFTOVER.fullmatch(name):
            raise ValueError(name)
        found.add(name)
    return sorted(found)


_TUNNEL = re.compile(r"^\s*([A-Za-z0-9_.:-]+?)(?:\[\d+\])?:\s+ESTABLISHED\b", re.M)


def fingerprint_parts(answers):
    """The normalized parts of a fingerprint from the answers of FINGERPRINT_READS ({part: (stdout, status)}); a part
    whose answer is not what its read gives is a Refusal when required, else None."""
    parts = {"version": FINGERPRINT_VERSION}
    for part, command, required in FINGERPRINT_READS:
        text, status = answers[part]
        if part == "leftovers":
            # (T2: a listing that failed, or that answered something that is no listing of its own, is NO baseline. A
            # listing prints nothing when it cannot run, and a hash of nothing compares equal to a hash of nothing: the
            # part is required -- its ONE status is both listings', and `&&` means the second did not run when the first
            # failed -- so a box that cannot answer either has no fingerprint at all, and two failures never compare
            # equal.)
            if status != 0:
                raise Refusal("fingerprint", "the device fingerprint could not be read: the leftovers listing did not "
                                             "answer")
            try:
                parts[part] = _leftover_names(text)
            except (ValueError, TypeError, AttributeError):
                raise Refusal("fingerprint", "the device fingerprint could not be read: the leftovers listing is not "
                                             "one this runner can leave") from None
            continue
        if part == "ipsec":
            if status == 0:
                parts[part] = {"running": True, "tunnels": sorted(set(_TUNNEL.findall(text)))}
            elif status == 3:
                parts[part] = {"running": False, "tunnels": []}
            else:
                parts[part] = None
            continue
        if status != 0:
            if required:
                raise Refusal("fingerprint", "the device fingerprint could not be read: %s failed" % command.split()[0])
            parts[part] = None
            continue
        try:
            parts[part] = {
                "link": _normal_link, "addr": _normal_addr, "route": _normal_route, "rule": _normal_rule,
                "qdisc": _normal_qdisc, "iptables": _normal_iptables, "ip6tables": _normal_iptables,
                "sysctl": _normal_sysctl, "sockets": _normal_sockets, "services": _first_columns,
            }[part](text)
        except (ValueError, TypeError, KeyError, AttributeError):
            if required:
                raise Refusal("fingerprint", "the device fingerprint could not be read: %s did not answer as it does" %
                              command.split()[0]) from None
            parts[part] = None
    return parts


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


# ---- the gateway's own restore proof (R32, D25-02, D25B-01) ----
# A GATEWAY is not read whole -- its links, routes and services are not the runner's to compare -- but an impairment may
# shape any of its interfaces (R32: any device Lab writes to), so its qdiscs are fingerprinted: every interface's qdisc,
# its kind, handle, parent and its stable options (where a netem's loss, delay, jitter and rate live), the counters and
# the refcount dropped. A blank, malformed or short answer, `[{}]` or a row that names no interface is a REFUSAL: it is
# never hashed as text, because a hash of nothing compares equal to a hash of nothing and would prove a restore that never
# happened. An unreadable answer fails closed, as every other fingerprint read does.
GATEWAY_FINGERPRINT_VERSION = 1
QDISC_FINGERPRINT_READ = fixed("tc -j qdisc show")


def qdisc_fingerprint(run):
    """(sha256, parts) of every qdisc of a device, through `run(command, timeout) -> (stdout, stderr, status)`. The
    restore proof of a device whose whole configuration is not the runner's to compare (a gateway). Refuses (a Refusal)
    when the answer cannot be read: nothing is fingerprinted, so nothing is proved."""
    out, _, status = run(QDISC_FINGERPRINT_READ, FINGERPRINT_TIMEOUT)
    if status != 0:
        raise Refusal("fingerprint", "the qdisc fingerprint could not be read: tc failed")
    try:
        rows = _qdisc_rows(out)
    except (ValueError, TypeError, KeyError, AttributeError):
        raise Refusal("fingerprint", "the qdisc fingerprint could not be read: tc did not answer as it does") from None
    parts = {"version": GATEWAY_FINGERPRINT_VERSION, "qdisc": rows}
    return hashlib.sha256(canonical(parts).encode("utf-8")).hexdigest(), parts


def fingerprint(run):
    """(sha256, parts) of a device read through `run(command, timeout) -> (stdout, stderr, status)`. The fingerprint is
    the SHA-256 of the parts' canonical JSON; the parts are kept privately, only the hash is published."""
    answers = {}
    for part, command, _ in FINGERPRINT_READS:
        out, _, status = run(command, FINGERPRINT_TIMEOUT)
        answers[part] = (out, status)
    parts = fingerprint_parts(answers)
    return hashlib.sha256(canonical(parts).encode("utf-8")).hexdigest(), parts


# ---- the transport and what a handler is given ----
# The fixed templates (R20-1 fix 10 T2): every command a device is sent is one of these shapes, word for word, or one of
# the engine's fixed reads (_FIXED). An executable not listed here is refused, whatever builds it; so is a listed one in
# a form not listed (another subcommand, another option, an operand out of its grammar). No handler ships in R20-1
# (ilai_device_traffic and ilai_device_router come with R20-2 to R20-4), and the list is what R20-1 needs (fix 11 U1):
# READ_TEMPLATES, the reads; CHANGE_TEMPLATES, `tc` qdisc's netem add and root del by handle, sent only inside a send its
# journal holds (Runtime.run) and never on the interface of the runner's own session (Runtime._send_one); and, since F10
# (runner 26), `ip link set dev IF up|down`, the typed `router_link` step's one change. `ip route add|del` are not on it:
# the unit whose handler needs them adds them, with a guard bound to its argv's own operand, its module and its tests.
# ENGINE_TEMPLATES are the reads and the engine's own, which no handler may build:
# the preflight's reads and its no-op scope, and the send's scripts (`sh -c` of OPEN, SEND, CHECK, DONE and VOID, DAEMON
# inside a send only), each with its exact arguments. A change is never one of them: it reaches a device only as a
# send's command, inside SEND_SCRIPT.
# (F11: the properties a unit's own state is read by -- `unit_state` reads exactly these, each once; the tuple itself is
# defined below with the one grammar of its values. F20, N4: `SubState` is what proves a unit QUIESCENT -- a service that
# is `inactive` may still be `deactivating`/`stop-sigterm` with a process left -- so it is read with the rest.
# F23: ONE read of every unit of every action -- an impairment's, a link cycle's and a traffic flow's are the same command
# and the same answer, so the traffic module's own seven-property read of a `.service` (a second implementation of this
# one idea, with its own property list and its own parse) is gone: a unit of any name is `unit_state`'s or nothing. Each
# type prints the members it has -- systemd prints no timer property for a `.service` and no main PID for a `.timer` -- so
# what a read must ANSWER is per type (UNIT_PRINTED), and a member a type does not print is absent, never empty.)
UNIT_PROPERTIES = ("Id", "LoadState", "ActiveState", "SubState", "Result", "Description", "MainPID",
                   "NextElapseUSecMonotonic")
# What a unit of each type PRINTS of them, and so what a read of one must answer: `SubState` (quiescence, F20 N4), a
# timer's `NextElapseUSecMonotonic` (its lifetime), and a service's `Result` (what a stop service that has run says),
# `Description` (the token the arm wrote: N1 -- a name is not ownership) and `MainPID` (the process its listener belongs
# to: N5).
UNIT_PRINTED = {"service": ("Id", "LoadState", "ActiveState", "SubState", "Result", "Description", "MainPID"),
                "timer": ("Id", "LoadState", "ActiveState", "SubState", "NextElapseUSecMonotonic")}
# (systemd 250 and later print `Result` for a timer as well -- `Result` is a unit's, not only a service's -- so a timer's
# read may carry it, and one that does not is no less a timer. A service never prints a timer's elapse at all.)
UNIT_OPTIONAL = {"service": (), "timer": ("Result", "Description")}


def _properties():
    """The `--property=` words a unit's own state is read by (UNIT_PROPERTIES), each exactly once."""
    return " ".join("--property=" + name for name in UNIT_PROPERTIES)


# (runner 26's traffic, `ilai_device_traffic.py`: the unit that serves a test, and the device-side timer that ends it. The
# ids are here because the server's own state is one of the engine's READS -- a probe reads it outside any send.)
TRAFFIC_ID = r"ilai-traffic-[A-Za-z0-9_.:-]{1,90}"
TRAFFIC_UNDO_ID = r"ilai-traffic-undo-[A-Za-z0-9_.:-]{1,90}"
_IF = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}"  # (IFACE_NAME: never a leading `-`)
_NUMBER = r"(?:0|[1-9][0-9]{0,8})(?:\.[0-9]{1,3})?"
_HOST = r"[0-9A-Fa-f.:]{2,45}"  # (an address a template names a second time: one named group per pattern)
_ADDRESS = r"(?P<address>%s)" % _HOST  # (checked again by ipaddress)
# (F26/T4: what a sending end is bound to -- ping's `-I` and curl's `--interface` take an interface's NAME, and every
# client that has one is bound to the device the checked route leaves by; iperf3's `-B` takes an address, which is the
# source's own, and is `_HOST` where it is used.)
_IF_OR_HOST = r"(?:%s|%s)" % (_IF, _HOST)
_PREFIX = r"(?P<prefix>[0-9A-Fa-f.:]{2,45}/[0-9]{1,3})"  # (a network, checked again by ipaddress)
_OPERAND = r"[0-9A-Fa-f.:]{2,45}"  # (an address operand of a form that names its group once: ipaddress checks it)
_PORT = r"[1-9][0-9]{0,4}"  # (a TCP port, 1 to 65535: iproute2 takes it as one)
READ_TEMPLATES = {
    "tc": (r"tc -j qdisc show(?: dev %s(?: root)?)?" % _IF,),
    "ip": (r"ip -j (?:link|addr|rule)",
           r"ip -j (?:link|addr) show dev %s" % _IF,
           # (F20, N1: the DETAILED table -- `-d` is what prints `linkinfo.info_kind`, the one member that tells a stacked
           # interface's PORT (`link`) from a veth's PEER, so the dependency graph cannot be read without it)
           r"ip -j -d link show(?: dev %s)?" % _IF,
           r"ip -j route show(?: table all| dev %s| %s(?: table (?:[1-9][0-9]{0,9}|main|local))?)?" % (_IF, _PREFIX),
           r"ip -j route get %s" % _ADDRESS,
           # (T4/F26: the BOUND flow -- the path a flow with THIS source address really leaves by, which a source-policy
           # route can send out of another interface than the destination's own route names. The kernel prints `from` for
           # it (and no `prefsrc`), which is what the handler reads the answer by.)
           r"ip -j route get %s from %s" % (_ADDRESS, _OPERAND),
           # (T4/N4, F28: the flow's own path as the kernel resolves it for a PROTOCOL AND A PORT -- `ip route get` takes
           # `ipproto` with `sport`/`dport`, and a policy route can answer by DESTINATION PORT: both lookups above can
           # select the data interface while the connection really leaves by the management one. A traffic step proves the
           # tuple its iperf3 flow really uses with it -- the client's connection by its destination port, the server's
           # replies by their source port.)
           r"ip -j route get %s from %s ipproto (?:tcp|udp) (?:sport|dport) %s" % (_ADDRESS, _OPERAND, _PORT),
           # (F20, N2: the interface of the runner's own session, resolved by its WHOLE TCP tuple -- the box's own source
           # address and the session's two ports -- so a source-policy route that answers the session out of another
           # interface than the destination's own route is what the guard reads: `ip route get` takes these selectors)
           r"ip -j route get %s from %s ipproto tcp sport %s dport %s" % (_OPERAND, _OPERAND, _PORT, _PORT)),
    "cat": (r"cat /proc/(?:1/comm|loadavg|uptime|[1-9][0-9]{0,9}/cmdline)",),
    # (runner 26's traffic: the listener a test's own server holds -- the same read the fingerprint takes -- and the unit
    # that server is, read by its exact name with the engine's own unit read (T2: `systemctl is-active`'s text is no
    # verdict -- it exits 4 for a unit the box does not know -- so a server's state is `unit_state`'s, exactly as a
    # deadman's is; and `systemctl cat` is the payload that proves a unit of this name runs THIS action's command. A read
    # of them changes nothing; the deadman's own reads are TRAFFIC_TEMPLATES' (F11: `_deadman_templates`))
    # (N5: the listener a test's own server holds, WITH the processes that hold it (`-p`, which a root login reads for
    # every socket), so a port another process took after the free read is never this action's server)
    "ss": (r"ss -H -ltun", r"ss -H -ltnp"),
    # (T4/N4, F28: the version of the box's own iperf3, read BEFORE a flow is planned: `--bind-dev` is 3.12's, and a box
    # whose tool is older cannot bind its socket to the device that was verified -- so its flow is never sent on an address
    # binding alone. A read: it changes nothing, and a probe sends none.)
    "iperf3": (r"iperf3 --version",),
    # (F23: a traffic unit's `.service` is read by the engine's ONE unit read -- the command below, built by `unit_read`
    # for ANY unit, so the same read an impairment's deadman and a link cycle's get: one property list, one form, one
    # answer. The traffic module's own seven-property read, and the second `systemctl show` form it needed, are gone.)
    "systemctl": (r"systemctl show %s -- %s\.service" % (_properties(), TRAFFIC_ID),
                  r"systemctl cat -- %s\.service" % TRAFFIC_ID),
}
# The two forms are the ones the kernel itself checks (R20-3b; net/sched/sch_api.c): `add` (NLM_F_CREATE|NLM_F_EXCL, no
# NLM_F_REPLACE) over a root that is not a default one (handle 0:) is EEXIST, "NLM_F_REPLACE needed to override", so it
# never replaces what someone else put there since the handler read it; `del ... root handle H:` is EINVAL, "Invalid
# handle", when the root's handle is not H, so it never deletes another qdisc. H is never 0: (with 0: the kernel checks no
# handle), and has no leading zero. `replace` and the bare `del ... root` are not on the list.
_QDISC_HANDLE = r"[1-9a-f][0-9a-f]{0,3}:"
CHANGE_TEMPLATES = {  # (each with its interface as its 5th word: `tc qdisc <verb> dev <name> ...`, `ip link set dev <name> ...`)
    "tc": (r"tc qdisc add dev %s root handle %s netem(?: loss random %s%%)?(?: delay %sms(?: %sms)?)?"
           r"(?: rate [1-9][0-9]{0,9}kbit)?" % (_IF, _QDISC_HANDLE, _NUMBER, _NUMBER, _NUMBER),
           r"tc qdisc del dev %s root handle %s" % (_IF, _QDISC_HANDLE)),
    # (F10: a link cycle's own change, one of two fixed words and nothing else -- no free text, no second form. It is the
    # same form the exec phase's allow table names for an interface's state, and the kernel checks it as it sets it.)
    "ip": (r"ip link set dev %s (?:up|down)" % _IF,),
    # (F25, N7: the SAME change, bounded on the box by the seconds the device's own timer has left less a guard -- so a
    # write the kernel is slow about cannot land after the timer that puts the interface back has fired. `timeout` is the
    # box's own (coreutils), the interface is one word later (`CHANGE_TIMEOUT_INTERFACE_WORD`), and 0 is never its bound
    # (a `timeout 0` waits for ever).)
    "timeout": (r"timeout [1-9][0-9]{0,4} ip link set dev %s (?:up|down)" % _IF,),
}
# The word of a change's own argv that names the interface it changes (R20-1 fix 11 U1's guard reads it, and the engine
# refuses a change outside a send): every form of CHANGE_TEMPLATES puts it here, which `test_the_forms...` holds -- the
# bounded form one word later, after `timeout <seconds>` (F25, N7).
CHANGE_INTERFACE_WORD = 4
CHANGE_TIMEOUT_INTERFACE_WORD = 6
# R32 (D25-05, D25B-03): an impairment's own lifetime is a timer on the DEVICE, armed before the netem and running the
# exact inverse the handler journalled (`tc qdisc del dev IF root handle H:`: the kernel refuses it for any other handle,
# so a qdisc someone else put there since is never deleted). It fires whether or not the runner is alive, which is what a
# SIGKILL, a lost session or a run that never comes back cannot defeat. The id is the job's and the action's own
# (`<job>-<n>`), so a recovery finds the timer of the action it is undoing. F11 (runner 26) fixed this class of command --
# see UNIT_PROPERTIES below and `deadman_proof` -- because two reviews found it could not work on a real box:
#   arm   `systemd-run --quiet --collect --on-active=<n>s --timer-property=AccuracySec=1s --unit=<id> -- <the inverse>`
#   read  `systemctl show --property=Id --property=LoadState --property=ActiveState --property=SubState
#          --property=Result --property=Description --property=MainPID --property=NextElapseUSecMonotonic -- <id>.timer`
#          (the unit is a POSITIONAL operand: `show` has no `--unit=`, and real systemd answers "unrecognized option" and
#          exits 1, which the old read took for `gone`; F23: ONE property list for every unit of every action, and the
#          members a type does not print are simply not answered)
#   cat   `systemctl cat -- <id>.service`  (the one command the timer runs: this action's inverse, and no other's)
#   stop  `systemctl stop <id>.timer`
IMPAIR_UNIT = r"ilai-impair-undo-[A-Za-z0-9_.:-]{1,90}"
# (F10: a link cycle's own timer, named apart from an impairment's so that a recovery of one action reads and stops the
# timer THAT action armed, never the other's. Its inverse is `ip link set dev IF <the state the interface was found in>`.)
LINK_UNIT = r"ilai-link-undo-[A-Za-z0-9_.:-]{1,90}"
DEADMAN_SECONDS = r"[1-9][0-9]{0,4}"
# (F11: UNIT_PROPERTIES, above with the read templates. `NextElapseUSecMonotonic` is a TIMER's property: systemd prints
# no timer property for a `.service` at all -- not even `infinity` -- so a service is read by the members every unit has
# (UNIT_PRINTED), and the elapse is required exactly where it exists.)
# A transient timer's own accuracy: the slack between its elapse and the moment it runs. The arm sets it explicitly
# (`--timer-property=AccuracySec=1s`; `-p` is a SERVICE property and real systemd refuses `-p AccuracySec=1s` with
# "Unknown assignment"), because systemd's default adds up to a minute, which no deadman's budget could account for. Every
# deadman's lifetime keeps this much of the lease's end to itself, so the timer never fires past the lease.
DEADMAN_ACCURACY_SECONDS = 1
# (F25, N4/L3: the time a stop is given to settle before its read-back is judged. A stop that races the timer's own
# expiry leaves a service that is still starting the inverse, and the box is asked again for this long; a service that
# still does not settle is unknown, never a proved stop.)
DEADMAN_STOP_SECONDS = 10
DEADMAN_REREAD_SECONDS = 0.5  # (how often the box is asked again while a stop settles)


def _deadman_templates(unit):
    """The forms a deadman's own unit is read, cat'd and stopped in, for the unit-name pattern `unit` (`show` takes the
    unit as a positional operand, and the properties are the ones asked, each exactly: `unit_state` reads them)."""
    return (r"systemctl show %s -- %s\.timer" % (_properties(), unit),
            r"systemctl show %s -- %s\.service" % (_properties(), unit),
            r"systemctl cat -- %s\.service" % unit,
            r"systemctl stop %s\.timer" % unit)


DEADMAN_TEMPLATES = {
    "systemd-run": (r"systemd-run --quiet --collect --on-active=%ss --timer-property=AccuracySec=1s --unit=%s -- "
                     r"tc qdisc del dev %s root handle %s" % (DEADMAN_SECONDS, IMPAIR_UNIT, _IF, _QDISC_HANDLE),
                     r"systemd-run --quiet --collect --on-active=%ss --timer-property=AccuracySec=1s --unit=%s -- "
                     r"ip link set dev %s (?:up|down)" % (DEADMAN_SECONDS, LINK_UNIT, _IF)),
    "systemctl": _deadman_templates(IMPAIR_UNIT) + _deadman_templates(LINK_UNIT),
}
# Runner 26's traffic (F9, `ilai_device_traffic.py`): a sustained client flow between two devices of the lease, and the
# test's own server on the far end. These are the forms that START or STOP something, so they are a HANDLER's alone
# (never the engine's, and never sent outside a send: Runtime._send_one holds them to ENGINE_TEMPLATES, which does not
# hold them). Each is what the traffic module builds with `argv`, and each names its operands, never a free word:
#   server   `systemd-run --quiet --collect --description=ilai-traffic-<token> --unit=ilai-traffic-<id>
#            -p RuntimeMaxSec=<n>s -p StandardOutput=null -p StandardError=null --
#            iperf3 -s -1 -B <addr> -p <port> --bind-dev <iface>`
#            (its output goes nowhere: T8; its bound is the SERVICE's own runtime limit, so the unit's MainPID is the
#            server itself -- F26: a `timeout` wrapper would be the MainPID, and readiness could never be passed. T4/N4,
#            F28: its socket is bound to the DEVICE its address was verified on as well as to that address)
#   deadman  `systemd-run --quiet --collect --on-active=<n>s --timer-property=AccuracySec=1s
#            --unit=ilai-traffic-undo-<id> -- systemctl stop <unit>.service`
#            (the same device-side lifetime an impairment has: the server cannot outlive it, whatever the runner does)
#   stop     `systemctl stop ilai-traffic-<id>.service`, `systemctl stop ilai-traffic-undo-<id>.timer`
#   client   `timeout -k 5 <n>s ping|iperf3|curl ...` (the box's own bound around the tool, besides the runner's wait)
# None of them is an interface change: `_changed_interface` finds none of them in CHANGE_TEMPLATES, so none is held to the
# runner's own session's interface (a traffic step shapes nothing).
# (TRAFFIC_ID and TRAFFIC_UNDO_ID are defined above, with the reads)
# (F11: a traffic flow's deadman is the same unit proof an impairment's is -- the same read, cat and stop -- so its forms
# join DEADMAN_TEMPLATES, which is the engine's own as well: a probe reads them outside any send.)
# (T10: the traffic deadman's reads, cat and payload are the engine's own -- a probe reads a timer outside any send -- but
# its STOP is the traffic handler's alone (`TRAFFIC_TEMPLATES["systemctl"]`), so nothing of the traffic section starts or
# stops a unit outside a send the engine journals.)
DEADMAN_TEMPLATES["systemctl"] += _deadman_templates(TRAFFIC_UNDO_ID)[:3]
TRAFFIC_TIMEOUT = r"timeout -k 5 [1-9][0-9]{0,4}s"
# (T9: the traffic module's own bounded range, written ONCE (`TRAFFIC_PORT_RANGE`) and read here -- the templates below
# and the module's one port validator are the same bounds, never two spellings of them.)
TRAFFIC_PORT_RANGE = (5201, 5299)
TRAFFIC_PORT = "(?:%s)" % "|".join(str(port) for port in range(TRAFFIC_PORT_RANGE[0], TRAFFIC_PORT_RANGE[1] + 1))
# (N1: the description both units of a traffic action are made with -- the transaction's own token -- and the token's own
# grammar (the engine's `origin`: 16 hex characters, one per transaction). A unit of this action's name is proved this
# transaction's by it, never by its name.)
TRAFFIC_TOKEN = r"[a-f0-9]{16}"
TRAFFIC_DESCRIPTION = r"ilai-traffic-%s" % TRAFFIC_TOKEN
# (N4: every sending end is bound to the source the checked route named -- the client by `-B`/`-I`/`--interface`, and the
# server by its own `-B`, which it already had. T4/N4 (F28): an ADDRESS is not a DEVICE -- a policy route keyed on a port
# can still send a `-B`-bound socket out of another interface -- so both iperf3 ends carry `--bind-dev <iface>` too, the
# device their own route was verified on (iperf3 3.12's option; the version is read before the step is planned).)
TRAFFIC_TEMPLATES = {
    # (each client command is the box's own `timeout` around its tool: the wrapper is what the line's first word is)
    "timeout": (r"%s ping -q -n -c [1-9][0-9]{0,3} -i (?:0\.[0-9]{3}|1\.000) -s [0-9]{1,4} -w [1-9][0-9]{0,4} "
                r"-I %s %s" % (TRAFFIC_TIMEOUT, _IF_OR_HOST, _ADDRESS),
                r"%s iperf3 -c %s -p %s -t [0-9]{1,3} -i 0 --json -B %s --bind-dev %s(?: -P [1-8])?(?: -u)?"
                r"(?: -b (?:0\.[1-9][0-9]{0,2}|[1-9][0-9]{0,3}(?:\.[0-9]{1,3})?)M)?(?: -l [0-9]{2,4})?"
                r"(?: -R| --bidir)?" % (TRAFFIC_TIMEOUT, _ADDRESS, TRAFFIC_PORT, _HOST, _IF),
                # (T5: `-q` is the curl command's FIRST argument -- no `.curlrc` is read, so none can add a transfer or a
                # redirect -- `--noproxy '*'` so no proxy of the box's own environment answers for the target, and
                # `--max-redirs 0` so a redirect is never followed. The url's host is not the engine's `address` group: an
                # IPv4 address and its port are one run of the same characters, so the host is taken shortest-first, and
                # the port is the group after it)
                r"%s curl -q --noproxy \* -s -S -o /dev/null -w %%\{http_code\}:%%\{time_total\}:%%\{size_download\} "
                r"--max-redirs 0 --max-time [0-9]{1,2} --interface %s https?://\[?(?P<host>[0-9A-Fa-f.:]{2,45}?)\]?"
                r"(?::[0-9]{1,5})?/[A-Za-z0-9._~/-]{0,128}" % (TRAFFIC_TIMEOUT, _IF_OR_HOST)),
    # (T8: the server's own unit sends its output nowhere -- `--quiet` silences the launcher, never the service, whose
    # stdout and stderr would otherwise reach the device's journal. F26: the server is launched DIRECTLY, under the
    # service's own runtime limit -- a `timeout` wrapper would be the unit's MainPID, and the socket its child's, so a
    # healthy server never passed readiness)
    "systemd-run": (r"systemd-run --quiet --collect --description=%s --unit=%s -p RuntimeMaxSec=[1-9][0-9]{0,4}s "
                    r"-p StandardOutput=null -p StandardError=null -- iperf3 -s -1 -B %s -p %s --bind-dev %s"
                    % (TRAFFIC_DESCRIPTION, TRAFFIC_ID, _ADDRESS, TRAFFIC_PORT, _IF),
                    r"systemd-run --quiet --collect --on-active=%ss --timer-property=AccuracySec=1s "
                    r"--description=%s --unit=%s -- systemctl stop %s\.service"
                    % (DEADMAN_SECONDS, TRAFFIC_DESCRIPTION, TRAFFIC_UNDO_ID, TRAFFIC_ID)),
    # (T10: the traffic SERVER's start and stop are a handler's alone -- never the engine's, so nothing of them is sent
    # outside a send. The deadman's stop is a handler's too (its reads are the engine's: a probe reads a timer outside any
    # send), which is what makes the traffic section's claim about its own commands true.)
    "systemctl": (r"systemctl stop %s\.service" % TRAFFIC_ID,
                  r"systemctl stop %s\.timer" % TRAFFIC_UNDO_ID),
}
HANDLER_TEMPLATES = {name: READ_TEMPLATES.get(name, ()) + CHANGE_TEMPLATES.get(name, ())
                     + DEADMAN_TEMPLATES.get(name, ()) + TRAFFIC_TEMPLATES.get(name, ())
                     for name in set(READ_TEMPLATES) | set(CHANGE_TEMPLATES) | set(DEADMAN_TEMPLATES)
                     | set(TRAFFIC_TEMPLATES)}
ENGINE_TEMPLATES = {
    name: READ_TEMPLATES.get(name, ()) + DEADMAN_TEMPLATES.get(name, ())
    for name in set(READ_TEMPLATES) | set(DEADMAN_TEMPLATES)
}
ENGINE_TEMPLATES.update({
    "stat": (r"stat -fc %T /sys/fs/cgroup",),
    "systemd-run": ENGINE_TEMPLATES.get("systemd-run", ())
                   + (r"systemd-run --quiet --scope --collect --unit=ilai-preflight-[0-9a-f]{16} -- true",),
    # (the deadman's own read and stop are the engine's too: a probe reads the timer outside any send)
    "systemctl": ENGINE_TEMPLATES.get("systemctl", ())
                 + (r"systemctl is-active -- ilai-preflight-[0-9a-f]{16}\.scope",),
})
_COMPILED = {}
# The runner's own session as the device sees it (R20-1 fix 11 U1): the peer of $SSH_CONNECTION, read in that session.
# A root login's command has it in its own environment; under `sudo -n sh -c` (every other login: _VerifiedSSH.run),
# whose environment sudo resets, it is the one of the sudo that runs the command, its parent, which the session gave it.
# A session that has none (a docker device's `docker exec`, no SSH) answers an empty line. The peer's interface is then
# the `dev` of `ip -j route get <peer> from <own address> ipproto tcp sport <own port> dport <peer port>` (F20, N2: the
# session's whole TCP tuple, READ_TEMPLATES) -- the interface the box answers the runner on, whatever address the runner
# has on its own side (a console host's port forward, a NAT: the device's own view, never Lab's).
SESSION_PEER_READ = fixed('p=${SSH_CONNECTION-}; test -n "$p" || p=$(tr "\\0" "\\n" < /proc/$PPID/environ 2>/dev/null | '
                          'sed -n "s/^SSH_CONNECTION=//p"); printf "%s\\n" "$p"')


# ---- Runner 26's light read (F4): the eight reads it sends a gateway, as the engine's own fixed commands ----
# A light read sends a gateway exactly the snapshot's seven reads and the diagnose's own leftover image-tag read, and it
# asks THIS table before anything is sent (the runner's `_light_read_commands`): a line that is not registered here is
# refused, never sent, and a missing engine refuses the read instead of falling back to a private copy. The texts are the
# runner's own (`SNAPSHOT`, `DIAGNOSE_IMAGES`, `CONTROLLERS_READ`), byte for byte: a test holds the two tables equal, so a
# read that changes on one side fails there rather than being sent unregistered. Each in-container read is QE's own
# `docker exec <container> bash -c '<read>'` (infiotqe/dplane/infiot/containers/docker.py:25-37), the same text the
# snapshot phase sends through QE.
LIGHT_READ_CONTAINERS = ("infiot_spoke", "infiot_ctrlr")
LIGHT_READ_INF_CONFIG = "/infroot/workdir/inf_config.json"
_LIGHT_READ_CONTROLLERS_JQ = ("if .device_config.iss_controllers | type == \"array\" then "
                              "(if all(.device_config.iss_controllers[]; type == \"object\") then "
                              "[.device_config.iss_controllers[] | {id, ovlay_ipv4, public_ipv4}] "
                              "else error(\"an iss_controllers row is not an object\") end) "
                              "else error(\"iss_controllers is not an array\") end")
_LIGHT_READ_CONTROLLERS_PY = (
    "import json, sys; c = (json.load(open(%r)).get('device_config') or {}).get('iss_controllers'); "
    "sys.exit(3) if not (isinstance(c, list) and all(isinstance(x, dict) for x in c)) else print("
    "json.dumps([{k: x.get(k) for k in ('id', 'ovlay_ipv4', 'public_ipv4')} for x in c], separators=(',', ':')))"
) % LIGHT_READ_INF_CONFIG
LIGHT_READ_CONTROLLERS = "sh -c %s" % shlex.quote(
    "if command -v jq >/dev/null 2>&1; then jq -c %s %s; else python3 -c %s; fi"
    % (shlex.quote(_LIGHT_READ_CONTROLLERS_JQ), LIGHT_READ_INF_CONFIG, shlex.quote(_LIGHT_READ_CONTROLLERS_PY))
)
# (name: (the read on the gateway's host, or None, the read inside its dataplane container))
LIGHT_READ_READS = {
    "infhostd": ("/bin/infhostd version 2>/dev/null", None),
    "manifest": ("cat /infroot/workdir/swmanifest.json && echo", None),
    "image": ("docker images infiot_image:latest --format {{.ID}}", None),
    "arch": ("uname -m", None),
    "gitsha": (None, "cat /etc/build-gitsha"),
    "click_md5": (None, "md5sum /opt/infiot/sbin/click"),
    "controllers": (LIGHT_READ_CONTROLLERS, None),
    "images": ("docker images --no-trunc --format '{{json .}}' infiot_image", None),
}


def _light_read_table():
    """The exact text of every command a light read may send: the host read, or a container read in each container QE
    names. Made here, at import, from constants alone, and every one of them registered as a fixed command."""
    table = {}
    for what, (command, in_container) in LIGHT_READ_READS.items():
        if in_container is None:
            table[what] = (fixed(command),)
        else:
            table[what] = tuple(fixed("docker exec %s bash -c '%s'" % (container, in_container))
                                for container in LIGHT_READ_CONTAINERS)
    return table


LIGHT_READ_TABLE = _light_read_table()


def _changed_interface(command):
    """The interface a change names (`tc qdisc <verb> dev <name> ...`, `ip link set dev <name> up|down`: CHANGE_TEMPLATES,
    each with it as its CHANGE_INTERFACE_WORD, and the bounded `timeout <seconds> ip link set dev <name> up|down` one word
    later) when `command` is one of CHANGE_TEMPLATES' forms, else None."""
    if not isinstance(command, str) or command in _FIXED:
        return None
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    if _shape_problem(words, CHANGE_TEMPLATES) is not None:
        return None
    return words[CHANGE_TIMEOUT_INTERFACE_WORD if words[0] == "timeout" else CHANGE_INTERFACE_WORD]


def _prewrapped_send(command):
    """True when `command` is SEND_SCRIPT around a command (`sh -c SEND_SCRIPT ...`): only Runtime._marked wraps one, after
    the journal's check and the interface guard, so none is ever handed to Runtime.run (R20-1 fix 12 P1-a)."""
    try:
        return shlex.split(command)[:3] == ["sh", "-c", SEND_SCRIPT]
    except ValueError:
        return False


def _engine_script(command):
    """The engine's script `command` runs (`sh -c <script> ...`: OPEN, SEND, CHECK, DONE, VOID or DAEMON), else None."""
    try:
        words = shlex.split(command)
    except ValueError:
        return None
    return words[2] if len(words) > 2 and words[:2] == ["sh", "-c"] else None


def _way_in_read(peer_line):
    """The read that resolves the interface of the runner's own session, for an $SSH_CONNECTION line
    (`<peer> <port> <own address> <port>`: the box's view of the runner's session), or None.

    F20 (N2): it is the session's WHOLE TCP tuple -- `ip -j route get <peer> from <own address> ipproto tcp sport <own
    port> dport <peer port>`, the reply's own direction, as `ip route get` takes those selectors -- and never the
    destination-only form. A box whose reply path is source-policy routed answers a destination-only lookup with ANOTHER
    interface (the destination's own route), and a guard reading that one would permit a cycle of the interface Lab's way in
    actually comes back on. A line that is not four words, an address that is none and a port that is none are all no
    route: the caller refuses (fail closed), never a lookup of the destination alone."""
    words = peer_line.split()
    if len(words) != 4:
        return None
    peer, peer_port, own, own_port = words
    try:
        for address in (peer, own):
            ipaddress.ip_address(address)
        for port in (peer_port, own_port):
            if not re.fullmatch(_PORT, port) or not 1 <= int(port) <= 65535:
                return None
        return argv("ip", "-j", "route", "get", peer, "from", own, "ipproto", "tcp", "sport", own_port,
                    "dport", peer_port)
    except (Refusal, ValueError):
        return None


def _way_in_dev(route_json):
    """The `dev` of `ip -j route get`'s one route, or None (F20, N9: through the one strict loader, so a member given
    twice is no answer at all)."""
    rows = strict_json(route_json)
    if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) and isinstance(rows[0].get("dev"), str):
        return rows[0]["dev"]
    return None


def _way_in(read):
    """The interface the device answers the runner's own session on, from the session's own two reads: `read(command)`
    answers one command as the box did, `(stdout, exit status)`. The peer of the session (`$SSH_CONNECTION`), then its
    route by the WHOLE TCP tuple (`_way_in_read`), then that route's `dev` (`_way_in_dev`) -- None when any of them cannot
    be read, which refuses a change too (fail closed).

    F23: ONE sequence. The engine's guard (`Runtime.way_in`, which every change of every action is held to) and
    `router_link`'s own fresh read (`router._session_iface`, before its timer is armed and again before each change) were
    two copies of it, and a copy is what let a destination-only lookup survive beside the tuple read F20 fixed."""
    out, status = read(SESSION_PEER_READ)
    if status != 0:
        return None
    route = _way_in_read(out)
    if route is None:
        return None
    out, status = read(route)
    return _way_in_dev(out) if status == 0 else None


def _quoted(words):
    """One command line from its words, each quoted for the shell (shlex.join): a name, an interface, a path or an address
    of the context or of a step is one word of the line, whatever it holds, never a second command. A word is a string or
    a whole number without a control character (a newline would end the line)."""
    found = []
    for word in words:
        if isinstance(word, bool) or not isinstance(word, (str, int)) or (
                isinstance(word, str) and re.search(r"[\x00-\x1f\x7f]", word)):
            raise Refusal("argument", "a command word is a string or a whole number without a control character")
        found.append(str(word))
    return found, shlex.join(found)


def _shape_problem(words, table):
    """None when `words` are one of `table`'s forms, else why not (never the words themselves: they are a handler's)."""
    if not words or words[0] not in table:
        return "its executable is not one of the engine's fixed templates (%s)" % ", ".join(sorted(table))
    if any(not word or re.search(r"\s", word) for word in words):
        return "a word of a fixed template is never empty and holds no space"
    line = " ".join(words)
    for pattern in table[words[0]]:
        compiled = _COMPILED.get(pattern) or _COMPILED.setdefault(pattern, re.compile(pattern))
        found = compiled.fullmatch(line)
        if found is None:
            continue
        try:
            if found.groupdict().get("address") is not None:
                ipaddress.ip_address(found["address"])
            if found.groupdict().get("prefix") is not None:
                ipaddress.ip_network(found["prefix"], strict=True)
        except ValueError:
            continue
        return None
    return "it is not one of the forms the engine builds %s in" % words[0]


def _script_problem(words, inner):
    """None when `words` are `sh -c <one of the engine's scripts> <its name> <its arguments>`, exactly; DAEMON only as a
    send's command (`inner`). Read at call time: a test's PROC is the engine's."""
    if len(words) < 4 or words[:2] != ["sh", "-c"]:
        return "sh is run only with one of the engine's own scripts"
    script, name, args = words[2], words[3], words[4:]
    token = lambda w: bool(SEND_TOKEN.fullmatch(w))  # noqa: E731
    place = lambda w: bool(SEND_PLACE.fullmatch(w))  # noqa: E731
    seq = lambda w: bool(re.fullmatch(r"[1-9][0-9]{0,6}", w))  # noqa: E731
    # (`a[4]`: a handler's command, one of the engine's fixed templates, or the one line Runtime.exec_line has just
    # permitted for THIS send, by its token and the line's sha256 (_EXEC_PERMIT: R20-4, the exec phase's alone))
    forms = {
        OPEN_SCRIPT: ("ilai-open", lambda a: len(a) == 1 and token(a[0])),
        CHECK_SCRIPT: ("ilai-check", lambda a: len(a) == 4 and token(a[0]) and a[1] == PROC and place(a[2])
                       and all(seq(w) for w in a[3].split(" ") if a[3])),
        DONE_SCRIPT: ("ilai-done", lambda a: len(a) == 2 and token(a[0]) and place(a[1])),
        VOID_SCRIPT: ("ilai-void", lambda a: len(a) == 1 and token(a[0])),
        SEND_SCRIPT: ("ilai-send", lambda a: len(a) == 5 and token(a[0]) and a[1] == PROC and seq(a[2]) and place(a[3])
                      and ((a[0], _digest(a[4])) in _EXEC_PERMIT or template_problem(a[4], inner=True) is None)),
    }
    if inner:
        forms = {DAEMON_SCRIPT: ("ilai-daemon", lambda a: len(a) >= 2 and re.fullmatch(
            r"[a-f0-9]{32}-[1-9][0-9]{0,6}", a[0]) is not None and _shape_problem(a[1:], READ_TEMPLATES) is None)}
    form = forms.get(script)
    if form is None:
        return ("sh runs a daemon's launch only as a send's command, journalled first" if script == DAEMON_SCRIPT
                else "sh is run only with one of the engine's own scripts, in its place")
    if name != form[0] or not form[1](args):
        return "the engine's script is not given its own arguments"
    return None


def template_problem(command, inner=False):
    """None when `command` is one of the fixed templates (R20-1 fix 10 T2): a fixed read (_FIXED), or a line that is
    exactly shlex.join of its own words (so the shell reads those words and no others) in one of ENGINE_TEMPLATES'
    shapes, or one of the engine's scripts with its own arguments. `inner`: the command a send's marker runs, which is a
    handler's (HANDLER_TEMPLATES, a fixed read, or a daemon's launch). Else why not. The engine asks before every
    command it sends, and the runner asks again before its transport has it."""
    if not isinstance(command, str):
        return "a command is a line of text"
    if command in _FIXED:
        return None
    try:
        words = shlex.split(command)
    except ValueError:
        return "it is not a line of words"
    if not words or shlex.join(words) != command:
        return "it is not a line of words joined as the engine joins them"
    if words[0] == "sh":
        return _script_problem(words, inner)
    return _shape_problem(words, HANDLER_TEMPLATES if inner else ENGINE_TEMPLATES)


def argv(*words):
    """A handler's command from its words (every command of an action is built with this, never by formatting,
    concatenation or an f-string), each quoted for the shell (_quoted), and held to HANDLER_TEMPLATES (R20-1 fix 10 T2): an
    executable not listed (sh, systemd-run, an absolute path, anything else) or a form not listed is refused here, before
    anything is sent."""
    found, line = _quoted(words)
    problem = _shape_problem(found, HANDLER_TEMPLATES)
    if problem is not None:
        raise Refusal("template", "a handler's command is one of the engine's fixed templates: %s; nothing was sent" % problem)
    return Template(line)


def _own(*words):
    """The engine's own command (its scripts, the preflight's reads), held to ENGINE_TEMPLATES and the scripts' forms."""
    found, line = _quoted(words)
    problem = template_problem(line)
    if problem is not None:
        raise Refusal("template", "the engine's own command is not one of its fixed templates: %s" % problem)
    return Template(line)


# ---- the device-side unit proof (F11, runner 26) ----
# What a deadman is proved by, in the box's own words: `systemctl show` for the unit's state, `systemctl cat` for the one
# command its service runs. Three handlers read it (an impairment's, a link cycle's and a traffic flow's), and each used
# to carry its own copy of a read real systemd refuses: `--unit=` is not an option of `show` (it answers "unrecognized
# option" and exits 1, which the old read took for "gone": a LIVE timer taken for an absent one), and
# `NextElapseUSecMonotonic` prints as a TIMESPAN ("2d 15h 31min 48.363127s", or `infinity`), never as the decimal the
# old parsers required. One read, one grammar, one verdict, and a read that is not exactly it is None (unknown), never
# gone. F23: the same read is what a traffic flow's SERVER is read by, so the seven properties it used to ask for on its
# own are this list's, and its own parser is gone. Real outputs (systemd 259; older systemd prints the same shapes):
#   `show ... -- nosuch.timer`   -> rc 0: Id=nosuch.timer / LoadState=not-found / ActiveState=inactive /
#                                   NextElapseUSecMonotonic=infinity
#   an armed transient timer     -> rc 0: LoadState=loaded / ActiveState=active / NextElapseUSecMonotonic=2d 15h ...
#   a `.service`                 -> the state every unit has, and its own `Result`, `Description` and `MainPID` (a
#                                   timer's property is not printed for it at all)
#   `cat -- <unit>.service`      -> rc 0 with `ExecStart="<absolute path>" "<word>" ...` (the executable resolved)
#   `is-active -- <unit>`        -> prints `inactive`, rc 4: an exit status alone is never a verdict
UNIT_TIMEOUT = 30  # (one unit read: the Runtime cuts it to the handler's budget, as every command)
# systemd's own sets (unit.h's LoadState and ActiveState string tables). A state outside them is no state this runner
# reads, whatever a box printed -- and a unit in one of them is no unit an armed timer of this runner is in.
LOAD_STATES = frozenset(("stub", "loaded", "error", "merged", "masked", "not-found", "bad-setting"))
ACTIVE_STATES = frozenset(("inactive", "active", "reloading", "activating", "deactivating", "failed", "maintenance"))
# `NextElapseUSecMonotonic` as a box prints it: `infinity`, a decimal (the older spelling, and what a fake box may say),
# or a systemd timespan -- `(<number><unit> )+`, the units of format_timespan, longest first (`month` before `min`,
# `min` before `ms`). One grammar, and no other form: a value outside it is no elapse, so no verdict.
UNIT_DECIMAL = re.compile(r"(?:0|[1-9][0-9]{0,19})")
TIMESPAN_UNITS = "month|min|ms|us|s|h|d|w|y"
TIMESPAN_PART = r"[0-9]{1,9}(?:\.[0-9]{1,9})?(?:%s)" % TIMESPAN_UNITS
TIMESPAN = re.compile(r"%s(?: %s)*" % (TIMESPAN_PART, TIMESPAN_PART))


def next_elapse(value):
    """True when `value` is a `NextElapseUSecMonotonic` a box prints: `infinity`, a decimal, or a systemd timespan."""
    return isinstance(value, str) and (value == "infinity" or bool(UNIT_DECIMAL.fullmatch(value))
                                       or bool(TIMESPAN.fullmatch(value)))


# systemd's own units, in seconds (time-util.c: USEC_PER_YEAR is 365.25 days, USEC_PER_MONTH is a twelfth of it).
TIMESPAN_SECONDS = {"y": 31557600.0, "month": 2629800.0, "w": 604800.0, "d": 86400.0, "h": 3600.0, "min": 60.0,
                    "s": 1.0, "ms": 1e-3, "us": 1e-6}


def elapse_seconds(value):
    """A `NextElapseUSecMonotonic` as the number of seconds it is on the box's monotonic clock, or None: a systemd
    timespan (its parts summed, in systemd's own units) or the older decimal spelling (microseconds). `infinity` and
    anything outside the grammar are None -- no instant, so no arithmetic (F25, N7)."""
    if not next_elapse(value) or value == "infinity":
        return None
    if UNIT_DECIMAL.fullmatch(value):
        return int(value) / 1e6
    total = 0.0
    for part in value.split(" "):
        number, unit = re.fullmatch(r"([0-9]{1,9}(?:\.[0-9]{1,9})?)(%s)" % TIMESPAN_UNITS, part).groups()
        total += float(number) * TIMESPAN_SECONDS[unit]
    return total


def uptime(rt, device):
    """The device's own monotonic clock in seconds since boot, as `cat /proc/uptime` prints it (`<uptime> <idle>`), or
    None when the box did not answer with that. It is what a timer's `NextElapseUSecMonotonic` -- an instant on the same
    clock -- is measured against (F25, N7)."""
    answer = rt.run(device, _own("cat", "/proc/uptime"), UNIT_TIMEOUT)
    if answer.status != 0:
        return None
    words = answer.out.split()
    if len(words) != 2 or not all(re.fullmatch(r"(?:0|[1-9][0-9]{0,11})\.[0-9]{1,2}", word) for word in words):
        return None
    return float(words[0])


def timer_remaining(rt, device, unit):
    """The seconds the ARMED timer named `unit` (its name, no suffix) has left, by the box's OWN clock (F25, N7): its
    `NextElapseUSecMonotonic` (an instant on the box's monotonic clock) less the box's uptime (`cat /proc/uptime`). None
    when the timer is not loaded and active with an elapse, or when either read is not one this runner can use -- never a
    number the runner's own clock made, and never a guess."""
    state = unit_state(rt, device, unit + ".timer")
    if state is None or state["active"] != "active" or state["next"] in (None, "infinity"):
        return None
    elapse = elapse_seconds(state["next"])
    up = uptime(rt, device)
    if elapse is None or up is None:
        return None
    return elapse - up


# `SubState` as a box prints it (F20, N4): a lowercase word of systemd's own tables -- a service's is one of dead,
# condition, start-pre, start, start-post, running, running-revalidating, exited, reload, stop, stop-watchdog,
# stop-sigterm, stop-sigkill, stop-post, final-watchdog, final-sigterm, final-sigkill, failed,
# dead-before-auto-restart, failed-before-auto-restart, auto-restart, auto-restart-queued, cleaning,
# dead-resources-pinned; a timer's one of dead, waiting, running, elapsed. It is read by that GRAMMAR and not by a closed
# set: systemd's tables grow across versions (`running-revalidating` is recent), and a value the runner does not know is
# no state to refuse a box's own unit for. The quiescence proof needs exactly `dead`.
SUB_STATE = re.compile(r"[a-z][a-z-]{0,31}")
QUIESCENT_SUB = "dead"
# `Result` as a box prints it (N2): a lowercase word of systemd's own table (success, exit-code, signal, core-dump,
# watchdog, start-limit-hit, oom-kill, timeout, ...), read by that grammar and not by a closed set, for the same reason
# `SubState` is: systemd's tables grow, and a value this runner does not know is no state to refuse a box's own unit for.
UNIT_RESULT = re.compile(r"[a-z][a-z-]{0,31}")
# `Description` as systemd holds it: printable ASCII, no control character, at most 255 bytes (`[systemd-run] <command>`
# for a unit made without `--description=`, the arm's token for one made with it: N1).
UNIT_DESCRIPTION = re.compile(r"[\x20-\x7e]{0,255}")
# `MainPID` as systemd prints it: a whole number, `0` for a unit that runs no process (N5).
UNIT_MAIN_PID = re.compile(r"(?:0|[1-9][0-9]{0,9})")


def unit_quiescent(state):
    """True when a unit's own state is one that will not run again (F20, N4): a unit the box does not have at all, or one
    that is `inactive` with its own `SubState` `dead`. Anything else -- `inactive` while `deactivating`, a `failed` unit
    whose final SIGKILL has not been reaped, a unit that cannot be read -- is NOT quiescent, and no stop of a timer is
    proved by it."""
    return state is not None and (state["load"] == "not-found"
                                  or (state["active"] == "inactive" and state["sub"] == QUIESCENT_SUB))


def consistent(load, active):
    """T2: the ONE consistency rule of a unit's own read, whatever reads it (the engine's `unit_state`, and a handler's
    own read of a service): `LoadState=not-found` is a unit the box does not HAVE, and a unit it does not have is never
    `active` -- a read that says both is no state this runner reads (a live unit taken for an absent one, which is a stop
    aimed at nothing and a restore proved on nothing). Anything outside systemd's own two sets is no state either."""
    if load not in LOAD_STATES or active not in ACTIVE_STATES:
        return False
    return not (load == "not-found" and active != "inactive")


# The engine's own command builders (F11): a command a handler or the engine sends is `argv`'s, `_own`'s, or one of
# these four, each of which is `argv`'s at its own end (so each is held to the template table before it exists). The lint
# that refuses a command formatted by hand (`CommandLines.command_sites`) reads this set: nothing can hide behind a
# builder that is not on it.
COMMAND_BUILDERS = ("argv", "_own", "unit_read", "unit_payload_read", "unit_stop", "deadman_arm")


def unit_read(unit):
    """The read of one unit's own state (with its suffix), as systemd's `show` takes it: the unit is a POSITIONAL
    operand -- `show` has no `--unit=` option, and real systemd refuses one with "unrecognized option" and exit 1."""
    return argv("systemctl", "show", *["--property=" + name for name in UNIT_PROPERTIES], "--", unit)


def unit_payload_read(unit):
    """The read of the one command a transient unit's service runs (`systemctl cat`): what proves a timer of this name
    is THIS action's, and not one someone else armed under the same name."""
    return argv("systemctl", "cat", "--", unit)


def unit_stop(unit):
    """The stop of one unit, by its exact name."""
    return argv("systemctl", "stop", unit)


def deadman_arm(unit, seconds, words, description=None):
    """The arm of a device-side timer named `unit`, running `words` (the action's own inverse, never a free line) when
    its lifetime is over. Its accuracy is set explicitly: systemd's default adds up to a minute of slack to every
    elapse, which the deadman's own budget must not have to guess. `description`: the token the unit is described by,
    which a read-back proves it by (N1: a unit whose name alone is not ownership); the timer's and its service's own
    description, as systemd prints it in `systemctl show` and in `systemctl cat`'s fragment."""
    described = ["--description=" + description] if description is not None else []
    return argv("systemd-run", "--quiet", "--collect", "--on-active=%ds" % seconds,
                "--timer-property=AccuracySec=1s", *described, "--unit=" + unit, "--", *words)


def _read_answer(rt, device, command, timeout):
    """One read of a unit, as the box answers it -- or None when the read itself did not complete (F39, NEW P0): the SSH
    adapter's own refusal (`_RunnerRefusal("SSH_COMPLETION_UNKNOWN")`, which a read capped to what is left of a stop's
    seconds raises when its reply never comes), a timeout, any other failure of the read. A read that raised is a read
    that did not say, and every caller of `unit_state` and `unit_payload` reads None as unknown -- so a handler's own
    `Unknown` stands after its send settles, instead of an exception it never saw bypassing that conversion and being
    overruled by the engine's later probe (a stop nobody read, read back as a restore). NOT asked again: the box is asked
    once, and the only read `deadman_stopped` re-asks is the ONE settling case. An interrupt is not a read failure: a STOP
    still propagates, to the caller's cleanup."""
    try:
        return rt.run(device, command, timeout)
    except InterruptedError:
        raise
    except Exception:
        return None


def unit_state(rt, device, unit, timeout=UNIT_TIMEOUT):
    """What the device's own systemd says of the one unit `unit` (with its suffix), as ONE shape for every unit of every
    action (F23) -- {"load", "active", "sub", "next", "result", "description", "pid"}, a member its type does not
    print being None -- or None when the box did not say it. Strict: exactly the properties asked, each once, the unit's
    own `Id`, a `LoadState` and an `ActiveState` of systemd's sets, the ONE consistency rule (`consistent`), a `SubState`
    of systemd's grammar (F20, N4: it is what proves a unit quiescent), every member its type PRINTS (UNIT_PRINTED: a
    timer's elapse, a service's result, description and main PID) and no member its type does not (UNIT_OPTIONAL), each
    of its one grammar. Anything else -- another exit, a missing or doubled property, another unit's `Id`, a value out of
    its grammar -- is None: unknown, never a verdict. `timeout`: how long the read may take (F35: a stop caps it to what is
    left of the seconds it is given; `Runtime` cuts it to the phase's own budget as every command)."""
    answer = _read_answer(rt, device, unit_read(unit), timeout)
    if answer is None or answer.status != 0:
        return None
    fields = {}
    for line in answer.out.splitlines():
        if not line.strip():
            continue
        name, sep, value = line.partition("=")
        if not sep or name not in UNIT_PROPERTIES or name in fields:
            return None
        fields[name] = value
    kind = "timer" if unit.endswith(".timer") else "service"
    if not set(UNIT_PRINTED[kind]) <= set(fields) <= set(UNIT_PRINTED[kind]) | set(UNIT_OPTIONAL[kind]):
        return None
    if fields["Id"] != unit or fields["LoadState"] not in LOAD_STATES or fields["ActiveState"] not in ACTIVE_STATES:
        return None
    if not consistent(fields["LoadState"], fields["ActiveState"]):
        return None
    if not SUB_STATE.fullmatch(fields["SubState"]):
        return None  # (no state systemd prints: no verdict on the unit either)
    if "NextElapseUSecMonotonic" in fields and not next_elapse(fields["NextElapseUSecMonotonic"]):
        return None
    if "Result" in fields and not UNIT_RESULT.fullmatch(fields["Result"]):
        return None
    if "Description" in fields and not UNIT_DESCRIPTION.fullmatch(fields["Description"]):
        return None
    if "MainPID" in fields and not UNIT_MAIN_PID.fullmatch(fields["MainPID"]):
        return None
    return {"load": fields["LoadState"], "active": fields["ActiveState"], "sub": fields["SubState"],
            "next": fields.get("NextElapseUSecMonotonic"), "result": fields.get("Result"),
            "description": fields.get("Description"),
            "pid": int(fields["MainPID"]) if "MainPID" in fields else None}


def unit_payload(rt, device, unit, timeout=UNIT_TIMEOUT):
    """The one command a transient unit's service runs, as systemd prints it: `systemctl cat`'s `ExecStart=` line, its
    words as systemd quotes them. None when the box did not show exactly one -- a unit that is not there, a file that is
    no transient unit's, a second `ExecStart=`, a line that is no word list. `timeout`: as `unit_state`'s (F35)."""
    answer = _read_answer(rt, device, unit_payload_read(unit), timeout)
    if answer is None or answer.status != 0:
        return None
    words = None
    for line in answer.out.splitlines():
        if not line.startswith("ExecStart="):
            continue
        rest = line[len("ExecStart="):]
        if not rest.strip():
            words = []  # (the empty assignment that resets the list, as systemd writes it before the real one)
            continue
        if words:
            return None  # (a second command: not the one this action armed)
        try:
            words = shlex.split(rest)
        except ValueError:
            return None
    return words or None


def same_command(shown, armed):
    """True when `shown` (the words systemd prints) is the command `armed` (the words a handler armed): its first word
    may be the executable's absolute path (systemd resolves it), and every other word is exactly the armed one."""
    if not isinstance(shown, (list, tuple)) or not isinstance(armed, (list, tuple)) or not armed \
            or len(shown) != len(armed):
        return False
    head = shown[0]
    if head != armed[0] and not (isinstance(head, str) and head.startswith("/")
                                 and head.rsplit("/", 1)[-1] == armed[0]):
        return False
    return list(shown[1:]) == list(armed[1:])


def deadman_proof(rt, device, unit, words):
    """What the box proves of the device-side timer named `unit` (its own name, without a suffix) and the command it was
    armed with, as one verdict:

      "armed"               the timer is loaded and active with a next elapse that is not `infinity`, AND its own service
                            runs exactly `words` (so a same-name timer someone else armed is never this action's)
      "gone"                the timer is `not-found` AND its service is QUIESCENT (`not-found`, or `inactive` with
                            `SubState=dead`: F20, N4 -- an `inactive` service may still be deactivating with a process
                            left): it fired and was collected, or it never was armed
      "inactive"/"failed"  the timer is loaded, reads that, its own service runs exactly `words`, AND that service is
                            QUIESCENT (F25, N4/L3: the timer is `inactive` because a stop raced its expiry while its
                            service is STARTING the inverse -- a device-side write that is still on its way is not a
                            stopped timer, and `activating`/`active`/`deactivating` are never a proof of a stop)
      None                  anything else -- the box did not say, or it said something no verdict holds. Never "gone".

    The engine's one pair of reads is what every handler's deadman read is (an impairment's, a link cycle's, a traffic
    flow's): `systemctl show` with the unit as a positional operand, and `systemctl cat` for the payload. Every verdict
    but "gone" is the PAYLOAD's too: a same-name unit someone else armed is never taken for this action's, and never
    stopped on its words (F20, N4)."""
    return _deadman_read(rt, device, unit, words)[0]


def _deadman_read(rt, device, unit, words, end=None):
    """`deadman_proof`'s one read, and WHETHER it positively identified the units and found only a service still settling
    (F31, NEW P0): `(verdict, settling)`. `settling` is True for ONE case -- BOTH units were read and are this action's
    (their own `Id`, a state of systemd's sets, a `SubState` of its grammar), and the only reason there is no verdict is
    that the SERVICE is not quiescent: the stop that raced the timer's expiry, whose inverse is still on its way. That is
    the only read `deadman_stopped` waits for. Every other no-verdict read -- a property twice, a `SubState` outside
    systemd's grammar, another unit's `Id`, another action's payload, an exit that said nothing -- is a read this runner
    could not identify, and is never asked again into a verdict. F35: "this action's" is the service's PAYLOAD too in the
    case where the timer is already collected (`systemctl cat` of its service, the same proof the loaded case makes), so a
    service of that name the box has for its own reasons is never waited for, and never proved stopped.

    F35: `end` is the instant a stop's own budget runs out, and every read this one makes is capped to what is left of it
    (none is started with nothing left). None outside a stop: a proof is not on a clock."""

    def room():
        """What one read of this may take: its own timeout, capped to what is left of the stop's budget, and nothing at all
        when the budget is spent (no read is started then)."""
        return UNIT_TIMEOUT if end is None else min(UNIT_TIMEOUT, end - rt.clock.time())

    timeout = room()
    timer = unit_state(rt, device, unit + ".timer", timeout=timeout) if timeout > 0 else None
    if timer is None:
        return None, False
    timeout = room()
    service = unit_state(rt, device, unit + ".service", timeout=timeout) if timeout > 0 else None
    if service is None:
        return None, False
    if timer["load"] == "not-found":
        if not unit_quiescent(service):
            # (a service of that name is there and still running: not a timer the box collected -- and a stop-sigterm
            # service of that name is a stop still on its way, which is waited for, bounded, as the loaded case is)
            # (F35: and it is waited for only once its own payload is proved to be THIS action's -- the one command it
            # runs, the same proof every verdict but `gone` is. A service the box has for its own reasons is nobody's of
            # this runner's, and a pass that took it for `settling` proved a STOP for it as soon as the box collected it.)
            timeout = room()
            payload = unit_payload(rt, device, unit + ".service", timeout=timeout) if timeout > 0 else None
            if not same_command(payload, words):
                return None, False
            return None, True
        return "gone", False
    if timer["load"] != "loaded":
        return None, False  # (masked, error, bad-setting, stub, merged: no state an armed timer of this runner is in)
    timeout = room()
    payload = unit_payload(rt, device, unit + ".service", timeout=timeout) if timeout > 0 else None
    if not same_command(payload, words):
        return None, False  # (not this action's command: a same-name unit someone else armed, whatever its state)
    if timer["active"] == "active":
        if timer["next"] in (None, "infinity"):
            return None, False  # (an active timer with no next elapse will not fire: no lifetime, so no proof)
        return "armed", False
    if timer["active"] in ("inactive", "failed"):
        if not unit_quiescent(service):
            return None, True  # (F25, N4/L3: not armed, and its own service is still running the inverse)
        return timer["active"], False
    return None, False


def deadman_stopped(rt, device, unit, words, wait=DEADMAN_STOP_SECONDS):
    """Whether the box proves the device-side timer named `unit` will not fire any more: True when the timer is `gone` (it
    and its service collected, the service quiescent), or `inactive`/`failed` and this action's by its payload and its
    service quiescent; False while it is `armed`; None when the box did not say -- which is no proof either way (a stop
    whose read-back is unknown is never a proved stop).

    F25 (N4/L3): ONE rule, everywhere a timer's stop is judged. A service that is `activating`, `active` or `deactivating`
    is NOT stopped -- a stop can race the timer's own expiry, and the service that runs the inverse is then still on its
    way -- so the box is asked again for the `wait` seconds a stop is given to settle (`rt.clock.sleep`, so a test's clock
    spends it at once), and a service that still does not settle is None: unknown, quarantined, never a silent True.

    F31 (NEW P0): and the box is asked again for THAT case alone. The retry used to be for every read that gave no verdict,
    so a `systemctl show` that answered malformed once and then reported both units gone became a proved stop. Only a read
    that positively identified the timer as this action's and found its service still settling is waited for; anything
    else that is no verdict is None at once.

    F35 (NEW P1): and the budget is the verdict's too. It used to be checked BETWEEN reads, so a read started inside the
    `wait` and answered after it (a box slow about one `systemctl show`) was a verdict: a stop proved by a read taken past
    the time a stop is given. Every read is now capped to what is left of it, none is started with nothing left, and an
    answer that comes back after the deadline is None -- unknown, quarantined, never a proved stop."""
    end = rt.clock.time() + wait if wait else None
    while True:
        if end is not None and end - rt.clock.time() <= 0:
            return None  # (F35: nothing is left of the stop's budget, so no read of it is started)
        state, settling = _deadman_read(rt, device, unit, words, end)
        late = end is not None and rt.clock.time() > end
        if state is not None:
            return None if late else state != "armed"  # (F35: a verdict read past the deadline is no verdict)
        if not settling or late:
            return None  # (unreadable, or another unit's -- or a read that came back after the deadline: no proof either way,
            #               and never a retry into a stop)
        left = None if end is None else end - rt.clock.time()
        if left is not None and left <= 0:
            return None
        rt.clock.sleep(DEADMAN_REREAD_SECONDS if left is None else min(DEADMAN_REREAD_SECONDS, left))


# ---- a send whose end can be read on the box ----
# Every command of an action's apply or undo runs on its box inside a marker, in a directory of the send's own: one per send
# and device, made with `mkdir` (atomic: never one that is there already) in the trusted base SEND_BASE, /run/ilai-send. A
# device's commands run as root (the runner's verified SSH runs each through `sudo -n sh -c` unless the login is root), so
# the base is root's: made by root, mode 0700, on a tmpfs no other user can write to, and checked on EVERY use (an open, a
# send, a check, a done) to be a real directory, not a symlink, of uid 0 (SEND_OWNER) and mode 0700, nothing more. No
# $HOME and nothing in /tmp. Every script `cd`s first and checks `.` (stat -c of the directory it is in, never of a path
# it then uses): a path swapped after the check cannot redirect what follows, which is relative to that directory. Every
# `cd` is `cd -P` (a shell's logical `cd` resolves through $PWD, a path, and would follow the swap).
# OPEN_SCRIPT makes the send's directory and prints its device and inode (`opened <dev>:<inode>`), which the engine
# journals before any command is sent there; every later script of the send is given them and checks `.` against them.
# A command (SEND_SCRIPT) claims its own entry, `e<seq>` (mkdir: one per command, never one that is there), writes its
# shell's pid and the start time /proc/<pid>/stat gives it (`shell`, staged and renamed), and then runs the command only
# when the send is not closed. The shell is the command's parent and waits for it; with SIGHUP and SIGPIPE ignored, a lost
# connection does not cut it short. It then writes its exit record as `exit.tmp` and renames it to `exit` (`mv -T`, into
# a name it has checked is absent, inside its own entry): `<token> <status>\n`, nothing else. A command of a closed send
# never runs (its record says 125). The command runs in a process tree of its own: a systemd scope,
# `systemd-run --scope --unit=ilai-send-<token>-<seq>` (one per command of the send), which holds every process it starts,
# whatever they do to their environment or however they detach. A box without that containment (no systemd as pid 1, no
# systemd-run or systemctl) is refused at the open, before anything is made or sent
# (`refused contain`): the step is refused, "this gateway can't contain a step's processes". What the scope holds, and what
# it does not (R20-1 fix 6 S5): every ordinary descendant of the command (a child, a setsid, a double fork, a process that
# clears its environment: all stay in the scope's cgroup); NOT a unit a root command asks systemd for (systemd-run, a
# `systemctl start` or restart of an installed service, a container's scope): systemd starts that outside the scope.
# A step sends only the engine's fixed templates (R20-1 fix 9, F2: Template, refused otherwise at the engine and at the
# runner), which ask systemd for no unit but each command's scope and Runtime.daemon's units, so the check covers those
# alone (R20-1 fix 9: no snapshot of the box's units): each scope of the send gone or empty, and each daemon the journal
# holds readable by its exact name (_DAEMON). The box's own units (its timers, its services, what else its systemd runs
# during the step) are not the step's to judge.
# The check (CHECK_SCRIPT) closes the send first, with `mkdir closed` (atomic, and a directory is never moved, so nothing
# nests), and writes the send's token in it, so that a `closed` it did not make is told apart; it answers one line:
# `ended` only when every entry that started has its exit record, complete (exactly `<token> <status>\n`, the status
# 0-255), and no process is left in any of its scopes (the unit is gone, or its cgroup says `populated 0`); `running`
# while an entry's shell is alive (its pid with the
# start time it recorded); `unknown <why>` for anything else (an unreadable /proc, a base or directory that is not root's
# own 0700 one, another device or inode, a `closed` that is not the check's own, a shell that is gone without its exit, an
# exit record that is missing, partial, of another token or has a byte more, a process left in a scope of the send, a
# scope whose state cannot be read, or a journalled daemon whose unit cannot be read: `unknown unit`), which quarantines. An entry with no `shell` never ran its command: it was made
# after the close (its shell finds `closed` and writes 125). A process a handler leaves running on purpose is started
# through Runtime.daemon (DAEMON_SCRIPT): a unit of its own (`systemd-run --unit=ilai-daemon-<token>-<seq>`), outside the scope.
# A settled send's directory is retired (DONE_SCRIPT: renamed away, `closed` in it, then removed) only once the journal has
# let it go; a command of the send that reaches its gate later (one the check never saw: it had no `shell` yet) finds the
# send closed or retired, and runs nothing.
SEND_BASE = "/run/ilai-send"
SEND_OWNER = 0  # (root: the trusted base and every directory of a send are root's own, mode 0700)
SEND_TOKEN = re.compile(r"[a-f0-9]{32}")
SEND_PLACE = re.compile(r"[0-9]{1,20}:[0-9]{1,20}")  # (a send directory's device and inode: stat -c %d:%i)
PROC = "/proc"  # (the scripts take it as an argument: the tests point it at a directory that cannot be read)
SYSTEMD = "/run/systemd/system"  # (there only when systemd is pid 1: sd_booted)
CGROUP = "/sys/fs/cgroup"
_ST = ('st() { s=$(cat "$P/$1/stat" 2>/dev/null) || return 1; s=${s##*") "}; set -- $s; test $# -ge 20 || return 1; '
       'test "$1" = Z && echo Z && return 0; shift 19; echo "$1"; }; ')  # (a process's start time; a zombie runs nothing: Z)
# k PATH: a real directory (lstat: not a symlink) of the owner, mode 0700. b: `cd` into the base, then the base is checked
# on `.` and its path is still that directory. q DEV:INODE: `.` is the send's own directory.
_TRUST = ('B=@BASE@; k() { test "$(stat -c %F:%u:%a -- "$1" 2>/dev/null)" = directory:@OWNER@:700; }; '
          'b() { ! test -L "$B" && cd -P -- "$B" 2>/dev/null && k . && k "$B" && '
          'test "$(stat -c %d:%i -- "$B" 2>/dev/null)" = "$(stat -c %d:%i -- .)"; }; '
          'q() { test "$(stat -c %F:%u:%a:%d:%i -- . 2>/dev/null)" = "directory:@OWNER@:700:$1"; }; ')
_OPEN = ('umask 077; ' + _TRUST + 'test -d @SYSTEMD@ && command -v systemd-run > /dev/null && command -v systemctl > '
         '/dev/null || { echo refused contain; exit 4; }; test -e "$B" || test -L "$B" || mkdir -m 0700 -- "$B" 2>/dev/null; '
         'b || { echo refused base; exit 3; }; mkdir -m 0700 -- "$1" 2>/dev/null || { echo refused exists; exit 3; }; '
         'cd -P -- "$1" && k . || { echo refused; exit 3; }; echo "opened $(stat -c %d:%i -- .)"')
# g TOKEN DEV:INODE: the dispatch gate, in the command's own entry, after its `shell` record is written (R20-1 fix 6 S1).
# It passes only while all of it holds, in this order: the entry still has its own `shell` record, `..` is the send's own
# directory (root's, 0700, the journal's device and inode), the send is not closed (no `../closed`), and the send's
# directory is still the base's `<token>` (not retired by DONE_SCRIPT). `closed` is never removed while the directory has
# its name: DONE_SCRIPT first renames it away (the fence goes with it), and only then removes it. So a `closed` found absent
# means either the check has not yet closed the send (then the check finds this entry's `shell` and waits for its exit) or
# the directory is already retired, which the name test after it sees. A gate that fails runs nothing (125).
_GATE = ('g() { test -f shell && ! test -L shell && test "$(stat -c %F:%u:%a:%d:%i -- .. 2>/dev/null)" = '
         '"directory:@OWNER@:700:$2" && ! test -e ../closed && ! test -L ../closed && '
         'test "$(stat -c %d:%i -- "$B/$1" 2>/dev/null)" = "$2"; }; ')
_SEND = ('trap "" HUP PIPE; umask 077; P=$2; ' + _ST + _TRUST + _GATE + 'o=$PWD; b && cd -P -- "$1" 2>/dev/null && q "$4" || exit 125; '
         'mkdir -m 0700 -- "e$3" 2>/dev/null && cd -P -- "e$3" || exit 125; '
         't=$(st $$) && echo "$$ $t" > shell.tmp && mv -T -- shell.tmp shell || exit 125; '
         'if g "$1" "$4"; then (cd -- "$o" && exec systemd-run --quiet --scope --collect --unit="ilai-send-$1-$3" -- sh -c "$5"); c=$?; else c=125; fi; '
         'printf "%s %s\\n" "$1" "$c" > exit.tmp && ! test -e exit && ! test -L exit && mv -T -- exit.tmp exit; exit $c')
# l TOKEN SEQ: no process is left in the command's scope: its unit is gone (inactive: a scope is collected once empty),
# or systemd has not yet seen it empty and its cgroup (v2, or v1's unified hierarchy) says `populated 0`. Anything else,
# a state that cannot be read included, is a process left.
_LEFT = ('l() { a=$(systemctl is-active -- "ilai-send-$1-$2.scope" 2>/dev/null); test "$a" = inactive && return 0; '
         'g=$(systemctl show --property=ControlGroup --value -- "ilai-send-$1-$2.scope" 2>/dev/null) && test -n "$g" '
         '|| return 1; for r in @CGROUP@ @CGROUP@/unified; do test -f "$r$g/cgroup.events" && '
         '{ grep -qx "populated 0" "$r$g/cgroup.events"; return; }; done; return 1; }; ')
# d TOKEN SEQ: a daemon Runtime.daemon launched in the send, by the seq the journal holds for it (R20-1 fix 8 V3), read
# by its EXACT unit name, `ilai-daemon-<token>-<seq>.service`: systemd answers for it (`systemctl show --property=Id`, its
# Id that name). A daemon whose unit cannot be read so is `unknown unit`. The check looks at no other unit (R20-1 fix 9,
# F2): a step sends only the engine's fixed templates, which start no unit but the command's scope and these daemons;
# what else the box's systemd runs (its timers, its services) is not the step's.
_DAEMON = ('d() { y=$(systemctl show --property=Id -- "ilai-daemon-$1-$2.service" 2>/dev/null) && '
           'test "$y" = "Id=ilai-daemon-$1-$2.service"; }; ')
# An exit record is complete only as exactly `<token> <status>\n` (R20-1 fix 6 S6): its bytes, read whole (`cat`, the
# `.` keeps the end's newline), are compared with the record they must be, never split by `read` (whose IFS would take a
# tab for the space, and drop a space at the end): one space, the status 0-255 without a leading zero, one newline, no
# other byte (a tab, a second space, a space at the end, a CR, a NUL: unknown). N is a newline (no control character
# goes into a command word).
_CHECK = ('P=$2; N=$(printf "\\nx"); N=${N%x}; ' + _ST + _TRUST + _LEFT + _DAEMON +
          'x() { echo "unknown $1"; exit 0; }; '
          'b || x base; cd -P -- "$1" 2>/dev/null || x directory; q "$3" || x inode; st $$ > /dev/null || x proc; '
          'if ! test -e closed && ! test -L closed; then mkdir -m 0700 closed 2>/dev/null && '
          'printf "%s\\n" "$1" > closed/token.tmp && mv -T -- closed/token.tmp closed/token || x closed; fi; '
          'k closed && test -f closed/token && ! test -L closed/token && read -r a < closed/token && test "$a" = "$1" '
          '&& test $(wc -c < closed/token) -eq 33 || x closed; '
          'n=; for e in e*; do test -e "$e" || test -L "$e" || continue; k "$e" || x entry; '
          'test -e "$e/shell" || test -L "$e/shell" || continue; '
          'test -f "$e/shell" && ! test -L "$e/shell" && read p t < "$e/shell" || x shell; '
          'if ! test -e "$e/exit" && ! test -L "$e/exit"; then test "$(st "$p")" = "$t" && { echo running; exit 0; }; '
          'test -e "$e/exit" || test -L "$e/exit" || x gone; fi; '
          'test -f "$e/exit" && ! test -L "$e/exit" && r=$(cat -- "$e/exit" && echo .) || x exit; r=${r%.}; '
          'c=${r#"$1 "}; test "$c" != "$r" || x exit; v=${c%"$N"}; test "$v" != "$c" || x exit; '
          'case $v in [0-9]|[1-9][0-9]|1[0-9][0-9]|2[0-4][0-9]|25[0-5]) ;; *) x exit;; esac; '
          'test "$r" = "$1 $v$N" && test $(wc -c < "$e/exit") -eq $((${#1} + ${#v} + 2)) || x exit; n="$n ${e#e}"; done; '
          'for s in $n; do l "$1" "$s" || x left; done; for s in $4; do d "$1" "$s" || x unit; done; '
          'echo ended')
# DONE TOKEN DEV:INODE retires a settled send (R20-1 fix 6 S1): its directory, `closed` and all, is first renamed to
# `.retired-<token>` (a name no token is, into one checked absent), so that no command of the send can pass its gate any
# more (the gate wants the directory at its name), and only then removed. A done cut short leaves a retired directory, its
# `closed` in it, which a done run again removes. The fence is never removed from a directory that still has its name.
_DONE = (_TRUST + 'b || exit 3; s=$(stat -c %d:%i -- .); r=".retired-$1"; if test -e "$1" || test -L "$1"; then '
         'cd -P -- "$1" 2>/dev/null && q "$2" && k closed && cd -P .. && test "$(stat -c %d:%i -- .)" = "$s" && '
         '! test -e "$r" && ! test -L "$r" && mv -T -- "$1" "$r" || exit 3; fi; '
         'cd -P -- "$r" 2>/dev/null && q "$2" && cd -P .. && test "$(stat -c %d:%i -- .)" = "$s" && rm -rf -- "$r"')
# VOID TOKEN only says what the box shows of a send's device whose open was journalled and whose `opened` never came back
# (a lost reply, a kill), for the report (R20-1 fix 11 U4): `absent` (no base, or a base, root's own 0700, without
# `<token>`), `present` (a `<token>` is there) or `unknown base`. It reads and removes nothing, and nothing is decided by
# it: the open may still be on its way (a reply lost is no open that ended), so such a send is never let go: its journal
# entry stays, unknown, and the lease is quarantined.
_VOID = (_TRUST + 'test -e "$B" || test -L "$B" || { echo absent; exit 0; }; b || { echo unknown base; exit 0; }; '
         'if test -e "$1" || test -L "$1"; then echo present; else echo absent; fi')


def send_scripts(base=SEND_BASE, owner=SEND_OWNER, systemd=SYSTEMD, cgroup=CGROUP):
    """{"open", "send", "check", "done"}: the marker's scripts for a trusted base of `owner` (the engine's own are
    SEND_BASE's, uid 0; the tests make the same scripts for a scratch base of their own user, to run them on a real sh),
    with systemd's run directory `systemd` (there when systemd is pid 1) and the cgroup root `cgroup`."""
    if (not isinstance(owner, int) or isinstance(owner, bool) or owner < 0
            or not all(isinstance(path, str) and path.startswith("/") for path in (base, systemd, cgroup))):
        raise ValueError("a send base is an absolute path of a uid")
    fill = lambda text: (text.replace("@BASE@", shlex.quote(base)).replace("@OWNER@", str(owner))  # noqa: E731
                         .replace("@SYSTEMD@", shlex.quote(systemd)).replace("@CGROUP@", shlex.quote(cgroup)))
    return {"open": fill(_OPEN), "send": fill(_SEND), "check": fill(_CHECK), "done": fill(_DONE), "void": fill(_VOID)}


_SCRIPTS = send_scripts()
OPEN_SCRIPT, SEND_SCRIPT, CHECK_SCRIPT, DONE_SCRIPT, VOID_SCRIPT = (_SCRIPTS[part] for part in (
    "open", "send", "check", "done", "void"))
# What a handler leaves running on purpose (a server, a watchdog) is started only through Runtime.daemon: a transient unit of
# its own, ilai-daemon-<token>-<seq> inside a send (named after the send and the command that starts it, so that the
# send's check reads it by its exact name: _DAEMON), ilai-daemon-<id> outside one (systemd-run without --scope: it runs
# under systemd, outside the send's scope), its output
# nowhere, not waited for. Anything else a command leaves running stays in the command's scope, and its check says
# `unknown left`: the action quarantines.
DAEMON_SCRIPT = 'u=$1; shift; exec systemd-run --quiet --collect --unit="ilai-daemon-$u" -- "$@" < /dev/null > /dev/null 2>&1'
CHECK_TIMEOUT = 15
# The exec phase's own end (R20-4): its one line, the send's open, the check that settles it and its done.
EXEC_PHASE_SECONDS = EXEC_SECONDS + 3 * CHECK_TIMEOUT
# (of the lease: the line's own seconds never run past the lease's end less this, as a device step's do not)
EXEC_MARGIN_SECONDS = 2 * CHECK_TIMEOUT
SETTLE_POLL = 2  # (seconds between two checks of a send that still runs)
CHECK_ANSWER = re.compile(r"ended|running|unknown [a-z]+")


def _digest(text):
    """The sha256 of one command's text, as the permit of an exec send is keyed."""
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def send_token(token):
    if not isinstance(token, str) or not SEND_TOKEN.fullmatch(token):
        raise Refusal("send", "a send's token is 32 hexadecimal digits")
    return token


def send_place(place):
    if not isinstance(place, str) or not SEND_PLACE.fullmatch(place):
        raise Refusal("send", "a send's directory is its device and inode, <dev>:<inode>")
    return place


class Answer(tuple):
    """(stdout, stderr, status) of one command, as the runner's verified SSH answers it."""

    __slots__ = ()

    def __new__(cls, out, err, status):
        return super().__new__(cls, (out, err, status))

    out = property(lambda self: self[0])
    err = property(lambda self: self[1])
    status = property(lambda self: self[2])


class MonotonicClock:
    """The engine's clock: time.monotonic() (no wall-clock step moves a deadline), its sleep, and `from_wall(instant)`,
    which maps a wall-clock instant (the lease's end, `until`) onto it."""

    @staticmethod
    def time():
        return time.monotonic()

    @staticmethod
    def sleep(seconds):
        time.sleep(seconds)

    @staticmethod
    def from_wall(instant):
        return time.monotonic() + (instant - time.time())


CLOCK = MonotonicClock()


class Runtime:
    """What an action handler is given: the context, the recipe's roles, a session to each device it reaches (opened on
    first use through the `transport`, dropped after a failure so the next command opens another, and closed when the
    action that opened it ends: Transaction._own_sessions) and the job's scratch
    directory. `transport.session(name, deadline=, setup=)` is a context manager yielding an object with `run(command,
    timeout)`: `deadline` is the phase's end (no request of the session outlives it), `setup` the end of the budget that
    opened it (the session's setup is cut to it); both instants of `clock`, or None."""

    def __init__(self, host, ctx, transport, roles=None, clock=CLOCK, phase="run", expect_portal_loss=False, deadline=None):
        self.host, self.ctx, self.transport, self.clock, self.phase = host, ctx, transport, clock, phase
        self._until = None
        self.roles = dict(roles) if roles is not None else {name: name for name in ctx.devices}
        self.expect_portal_loss = expect_portal_loss
        self.deadline = deadline  # (an instant of `clock`: no command is sent after it, whatever asks)
        self.stop = None  # (the runner's: true once the job has been told to stop; nothing more is sent, as for a SIGTERM)
        self._ends = []
        self._stacks = {}
        self._send = None  # (an apply's or an undo's send in progress: every command of it runs inside its marker)
        self._reading = 0  # (inside a plan or a probe: no send is opened there, so no change is sent: R20-1 fix 11 U1)
        # (R32: the number the action being planned will have in the receipt, so that a handler can name a device-side
        # watchdog's unit after it (`ilai-impair-undo-<job>-<n>`). Set for the one plan call that reads it.)
        self.n = None
        # (F12: the writer of the journal this runtime belongs to, installed by the Transaction. A handler whose evidence
        # grows as it runs -- a link cycle's edges, journalled as each one settles -- writes its own record with it.)
        self._checkpoint = None
        # (F19/F20: this transaction's own token -- the receipt's `origin`, which the Transaction installs here (and a recovery
        # installs from the view it resumes). A handler that makes a unit on a device names it by this token and writes it
        # into the unit's description, so a unit is proved this transaction's and no other's; a runtime with no
        # transaction yet has one of its own.)
        self.origin = os.urandom(8).hex()

    # -- time
    @property
    def until(self):
        """The lease's end on `clock` (mapped from the wall clock once per clock and end), or None when there is none."""
        if self.ctx.until is None:
            return None
        if self._until is None or self._until[:2] != (self.clock, self.ctx.until):
            self._until = (self.clock, self.ctx.until, self.clock.from_wall(self.ctx.until))
        return self._until[2]

    @contextlib.contextmanager
    def budget(self, seconds):
        """No command sent inside waits past `seconds` from now (nor past an enclosing budget): each is cut to what is
        left and refused when nothing is. A handler that spends it all in commands that hang still ends in time."""
        end = self.clock.time() + seconds
        if self._ends:
            end = min(end, self._ends[-1])
        self._ends.append(end)
        try:
            yield end
        finally:
            self._ends.pop()

    def end(self):
        """The instant (of `clock`) of the tightest of the deadline and the budgets in force, or None when there is none."""
        limits = ([self.deadline] if self.deadline is not None else []) + self._ends[-1:]
        return min(limits) if limits else None

    def remaining(self):
        """Seconds left of the tightest of the deadline and the budgets in force, or None when there is none."""
        end = self.end()
        return end - self.clock.time() if end is not None else None

    def checkpoint(self, required=False):
        """Write the action's own record as it stands now, durably (F12): a step whose evidence grows as it runs -- a link
        cycle's edges, journalled as each one settles -- so that a runner killed mid-step leaves what it had already
        proved. A write that fails quarantines (the engine's journal); outside a Transaction there is nothing to write.
        With `required` (F20, N5: an edge's intent, which must be on disk BEFORE the edge is sent) a failed write is a
        Refusal: the caller sends nothing further, and the lease stays held."""
        if self._checkpoint is not None:
            self._checkpoint(required)

    # -- devices
    def device(self, role):
        """The testbed device a role names."""
        return self.roles[role]

    def kind(self, name):
        return self.ctx.kind(name)

    def scratch(self):
        return "/tmp/ilai-%s" % self.ctx.job

    argv = staticmethod(argv)  # (every command of a handler is built with it)

    @contextlib.contextmanager
    def reading(self):
        """A plan's or a probe's commands (Transaction): no send is opened inside, so no change is sent (R20-1 fix 11 U1)."""
        self._reading += 1
        try:
            yield
        finally:
            self._reading -= 1

    @contextlib.contextmanager
    def sending(self, send, devices, journal):
        """The commands sent inside are one send of an action (its apply, or one undo): each runs on its box inside the
        send's marker (SEND_SCRIPT), so that whether it has ended can be read on the box later, whatever became of its
        answer (a lost reply, a killed runner). `send` is the journal's {"token", "devices", "opened"}; `journal(name,
        place)` journals a device before its directory is made (place None) and the directory's `<dev>:<inode>` before
        the first command is sent there. Only the action's own `devices` are reached. Yields the send's state: its `refused` is the
        line of a marker the box refused or a journal write that failed; after it nothing more of the send is sent, and
        the caller quarantines."""
        if self._reading:
            raise Refusal("send", "a plan or a probe never opens a send: it reads, and changes nothing")
        if self._send is not None:
            raise Refusal("send", "one send at a time")
        state = self._send = {"record": send, "devices": set(devices), "journal": journal, "seq": {}, "refused": None,
                              "uncontained": None}
        try:
            yield state
        finally:
            self._send = None

    def _journal_send(self, send, name, place, **daemon):
        try:
            send["journal"](name, place, **daemon)
        except InterruptedError:
            raise
        except Exception:
            send["refused"] = "the device journal could not be written before a command was sent; nothing more is sent"
            raise Refusal("journal", send["refused"]) from None

    def _marked(self, name, command, timeout, daemon=None):
        send = self._send
        if send["refused"] is not None:
            raise Refusal("send", send["refused"])
        if name not in send["devices"]:
            raise Refusal("device", "%s is no device this action changes: its send reaches only those" % name)
        record = send["record"]
        token = send_token(record["token"])
        if name not in record["opened"]:
            if name in record["devices"]:  # (its directory's answer was lost: no command of the send goes there)
                raise Refusal("send", "%s: the send's directory is not known to be made; nothing of it is sent there" % name)
            self._journal_send(send, name, None)  # (journalled before the box is asked: a recovery checks every device it names)
            answer = self._send_one(name, _own("sh", "-c", OPEN_SCRIPT, "ilai-open", token), timeout)
            found = re.fullmatch(r"opened (%s)" % SEND_PLACE.pattern, answer.out.strip()) if answer.status == 0 else None
            if found is None and answer.status == 4 and answer.out.strip() == "refused contain":
                # (nothing of the send was made there: the box cannot hold a command's processes in a scope of its own)
                send["uncontained"] = name
                send["refused"] = "%s: this gateway can't contain a step's processes; nothing of it was sent" % name
                raise Refusal("contain", send["refused"])
            if found is None:
                send["refused"] = ("%s: the send's directory could not be made, new, in root's own 0700 %s; nothing of "
                                   "it was sent" % (name, SEND_BASE))
                raise Refusal("send", send["refused"])
            self._journal_send(send, name, found.group(1))  # (its device and inode, before any command is sent there)
            timeout = self._cut(name, timeout)
        seq = send["seq"].get(name, 0) + 1
        if daemon is not None:
            # (Runtime.daemon's launch: its unit is named after this seq, and the journal records it, durably, before the
            # command is sent; the check reads the units of journalled seqs, by their exact names: R20-1 fix 8 V3)
            if daemon != seq or len(record.get("daemons", {}).get(name, [])) >= DAEMON_SEQS:
                raise Refusal("send", "%s: the daemon's unit is not this command's, or the send has its most daemons; "
                                      "nothing of it is sent" % name)
            self._journal_send(send, name, record["opened"][name], daemon=seq)
        send["seq"][name] = seq
        return _own("sh", "-c", SEND_SCRIPT, "ilai-send", token, PROC, seq, record["opened"][name], command), timeout

    def run(self, name, command, timeout=30, *, _daemon=None, _engine=False):
        """One command on a device: Answer(stdout, stderr, status). Never retried; an error (the session's, a deadline's)
        leaves the session dropped and propagates, for the caller to settle by a read. Inside `sending`, the command runs
        inside its send's marker on the box. A handler's command is one of HANDLER_TEMPLATES or a fixed read, refused
        otherwise before anything is sent (R20-1 fix 10 T2). (`_daemon`: Runtime.daemon's own, the seq its unit is named
        after, inside a send; `_engine`: the engine's own command, ENGINE_TEMPLATES or its scripts.)"""
        if name not in self.ctx.devices:  # (G1: the hypervisor and the console host are no device of the lease's context)
            raise Refusal("device", "%s is no device of the leased testbed" % name)
        if not isinstance(command, Template):  # (F2: only the engine's fixed templates reach a device)
            raise Refusal("template", "%s: only the engine's fixed command templates are sent to a device; a raw command "
                                      "line is refused, and nothing was sent" % name)
        if _prewrapped_send(command):  # (R20-1 fix 12 P1-a: it would skip the journal's check and the interface guard)
            raise Refusal("send", "%s: a send's command is wrapped only by the send that journals it, never handed in "
                                  "wrapped; nothing was sent" % name)
        script = _engine_script(command)
        if script == OPEN_SCRIPT or (script is not None and self._reading):
            # (R20-3b 4: an open no journal names would leave a send directory nothing settles or removes; a plan or a
            # probe ends or reads no send either)
            raise Refusal("send", "%s: a send's directory is made only by the send that journals it, and a plan or a probe "
                                  "runs none of the engine's scripts; nothing was sent" % name)
        problem = template_problem(command, inner=not _engine)
        if problem is None and not _engine and command.startswith("sh ") and (_daemon is None or self._send is None):
            problem = "a daemon is launched only by Runtime.daemon, inside a send that journals it first"
        if problem is not None:
            raise Refusal("template", "%s: only the engine's fixed command templates are sent to a device: %s; nothing was "
                                      "sent" % (name, problem))
        changed = None if _engine else _changed_interface(command)
        if changed is not None and self._send is None:  # (R20-1 fix 11 U1: a plan and a probe never have one)
            raise Refusal("send", "%s: a change is sent only inside a send its journal holds before it; nothing was sent"
                          % name)
        if self.stop is not None and self.stop():
            raise InterruptedError("the runner was stopped")
        timeout = self._cut(name, timeout)
        if self._send is not None:
            command, timeout = self._marked(name, command, timeout, daemon=_daemon)
        return self._send_one(name, command, timeout, changed=changed)

    def way_in(self, name, session=None):
        """The interface the device answers the runner's own session on, as the device sees it (R20-1 fix 11 U1):
        SESSION_PEER_READ, then `ip -j route get <peer> from <own> ipproto tcp sport <own port> dport <peer port>` (F20,
        N2: the session's WHOLE TCP tuple), read in that same session -- the engine's ONE sequence (`_way_in`). None when
        it cannot be read, which refuses a change too. `session` is the session to read it in (the one the change then
        goes over); without one, the device's own is opened and kept for the change that follows."""
        def read(session):
            def ask(command):
                # (the command is the call's own second argument, which is what the lint that refuses a hand-built
                # command reads)
                left = self._cut(name, CHECK_TIMEOUT)
                out, _, status = session.run(command, left)
                return out, status

            return _way_in(ask)

        if session is not None:
            try:
                return read(session)
            except BaseException:
                self._drop(name)
                raise
        stack = self._stack(name)[0]
        try:
            return read(stack.session)
        except BaseException:
            self._drop(name)
            raise

    def check_way_in(self, name, iface):
        """A change's `dev <name>` is never the interface of the runner's own session: a Refusal when it is, or when that
        interface cannot be read (nothing of the change is sent). The engine asks this right before every change, and
        once for every side of a two-sided impairment before the first of them (R32, D25-04)."""
        way_in = self.way_in(name)
        if way_in is None:
            raise Refusal("management", "%s: the interface of the runner's own session cannot be read, so no change is "
                                        "sent; nothing was sent" % name)
        if way_in == iface:
            raise Refusal("management", "%s: %s is the interface of the runner's own session, as the device sees it; "
                                        "nothing was sent" % (name, iface))
        return way_in

    def _not_the_way_in(self, name, session, iface):
        """The same check in the session the change then goes over, right before it."""
        way_in = self.way_in(name, session)
        if way_in is None:
            raise Refusal("management", "%s: the interface of the runner's own session cannot be read, so no change is "
                                        "sent; nothing was sent" % name)
        if way_in == iface:
            raise Refusal("management", "%s: %s is the interface of the runner's own session, as the device sees it; "
                                        "nothing was sent" % (name, iface))

    def _stack(self, name):
        """The device's session stack, opened on first use (the session lives to the phase's deadline; its setup ends with
        what asked for it: a handler's budget). Yields (stack, opened)."""
        stack = self._stacks.get(name)
        if stack is not None:
            return stack, False
        stack = self._stacks[name] = contextlib.ExitStack()
        try:
            # (the session lives to the phase's deadline; its setup ends with what asked for it: a handler's budget)
            session = stack.enter_context(self.transport.session(name, deadline=self.deadline, setup=self.end()))
        except BaseException:
            self._stacks.pop(name, None)
            raise
        stack.session = session
        left = self.remaining()
        if left is not None and left <= 0:  # (opening a session takes time too: none is left, so no command is sent)
            self._drop(name)
            raise Refusal("deadline", "%s: the time allowed for this is used up; nothing more is sent" % name)
        return stack, True

    def _send_one(self, name, command, timeout, changed=None):
        problem = template_problem(command)  # (what goes to the transport, as it goes: the last check before it)
        if problem is not None:
            raise Refusal("template", "%s: only the engine's fixed command templates are sent to a device: %s; nothing was "
                                      "sent" % (name, problem))
        stack, opened = self._stack(name)
        if opened:
            try:
                timeout = self._cut(name, timeout)  # (opening a session takes time too)
            except Refusal:
                self._drop(name)
                raise
        if changed is not None:
            # (the interface guard: `changed` is the one interface a change names, or the ones an exec line names)
            for iface in ([changed] if isinstance(changed, str) else changed):
                self._not_the_way_in(name, stack.session, iface)
            timeout = self._cut(name, timeout)
        try:
            started = self.clock.time()
            out, err, status = stack.session.run(command, timeout)
        except BaseException:
            self._drop(name)
            raise
        if self.clock.time() - started > timeout:
            # (F47, the fault sweep: an answer that came back AFTER the bound the command was given is no answer this runner
            # may read. A verified SSH session's own timeout ends the command there and raises, so a reply later than its
            # bound is the reply of a transport that did not do that -- and using it would publish a measurement, a state
            # or a change's success from an answer that arrived too late to be one. The session is dropped and the failure
            # is the one a timeout is, so the handler settles it as it settles any read that did not answer: `unknown`, the
            # row kept, the lease quarantined -- never a claim made of it.)
            self._drop(name)
            raise TimeoutError("%s: the command did not complete in the %gs it was given; nothing was read" % (name, timeout))
        return Answer(out, err, status)

    def _cut(self, name, timeout):
        left = self.remaining()
        if left is None:
            return timeout
        if left <= 0:
            raise Refusal("deadline", "%s: the time allowed for this is used up; nothing more is sent" % name)
        return min(timeout, left)

    def daemon(self, name, *words, timeout=30):
        """Start `words` on `name` as a process left running on purpose (an iperf3 server, a watchdog): through
        DAEMON_SCRIPT, a transient unit of its own, outside the send's scope, not waited for. The one way a handler
        leaves anything running: whatever else a send leaves behind stays in its scope, and quarantines. Inside a send its
        unit is ilai-daemon-<token>-<seq>, the send's token and the seq the command that starts it gets, and that seq is
        journalled as a daemon's, durably, before the command is sent (R20-1 fix 8 V3): the send's check reads the units of
        journalled seqs, by those exact names (R20-1 fix 9); outside one, ilai-daemon-<id>."""
        if not words:
            raise Refusal("argument", "a daemon is a command")
        send = self._send
        if send is None:  # (R20-1 fix 10 T2: a launch no journal records is one the check could not read: refused)
            raise Refusal("template", "%s: a daemon is launched only inside a send, which journals it before it is sent; "
                                      "nothing was sent" % name)
        seq = send["seq"].get(name, 0) + 1  # (the seq _marked gives it, which journals it before it is sent)
        unit = "%s-%d" % (send_token(send["record"]["token"]), seq)
        found, line = _quoted(("sh", "-c", DAEMON_SCRIPT, "ilai-daemon", unit) + words)
        problem = template_problem(line, inner=True)  # (its words one of HANDLER_TEMPLATES: never sh nor systemd-run)
        if problem is not None:
            raise Refusal("template", "%s: a daemon's command is one of the engine's fixed templates: %s; nothing was "
                                      "sent" % (name, problem))
        return self.run(name, Template(line), timeout, _daemon=seq)

    def read(self, name, command, timeout=30):
        """stdout of a command that must exit 0, else a Refusal (a read that fails decides nothing)."""
        answer = self.run(name, command, timeout)
        if answer.status != 0:
            raise Refusal("read", "%s: %s failed" % (name, command.split()[0]))
        return answer.out

    # -- the exec phase's one raw line (R20-4, Q3)
    def exec_line(self, name, line, seconds, stamped):
        """The one way a raw command line reaches a device, and the exec phase's alone: the relaxation of R20-1 fix 9 is
        this method and nothing else. It first re-derives the line's class itself (the exec module's
        `_classify_command`, on this device and context) and refuses, before anything is sent, a line that is `refused`
        or `opaque` whatever Lab stamped (Refusal code `refused`/`opaque`), a line of a class the runner does not model
        (`not-modelled`: only EXEC_SENDABLE is sent), and a class higher than Lab's stamp (`class`); the hypervisor and the
        console host are refused by the classifier itself (host) and are no device of the context besides. The line is then
        sent as the plain argv it is, wrapped in its own `timeout -k 5 <its seconds>` (the exec module's `wrap`: there is
        no shell on either side) -- bounded on the box, not only by the runner's wait, and never past the lease's end --
        inside the same send marker, journal and interface guard a handler's command uses, and returns (its own
        classification, Answer). It is reachable from no other phase (`phase` must be `exec`) and from no recipe (a
        Transaction's runtime is phase `run`)."""
        if self.phase != "exec":
            raise Refusal("phase", "%s: a raw command line is sent by the exec phase alone; this phase is %s, so nothing "
                                   "was sent" % (name, self.phase))
        handler = exec_handler()
        if handler is None:
            raise Refusal("exec", "%s: no exec module is installed beside the engine%s, so a raw command line is refused; "
                                   "nothing was sent" % (name, ": " + _EXEC_PROBLEM if _EXEC_PROBLEM else ""))
        device = self.ctx.devices.get(name)
        if device is None:  # (G1: the hypervisor and the console host are no device of the lease's context)
            raise Refusal("device", "%s is no device of the leased testbed; nothing was sent" % name)
        if not isinstance(line, str) or not 1 <= len(line) <= EXEC_LINE:
            raise Refusal("refused", "%s: an exec line is one line of up to %d characters; nothing was sent" % (
                name, EXEC_LINE))
        if type(seconds) is not int or not 1 <= seconds <= EXEC_SECONDS:
            raise Refusal("bound", "%s: an exec line's time is 1 to %d seconds; nothing was sent" % (name, EXEC_SECONDS))
        if stamped not in EXEC_CLASSES:
            raise Refusal("class", "%s: the class Lab stamped is one of %s; nothing was sent" % (
                name, ", ".join(EXEC_CLASSES)))
        found = handler.classify(line, device, self.ctx)
        if not isinstance(found, dict) or found.get("class") not in EXEC_CLASSES:
            raise Refusal("exec", "%s: the runner's own classifier gave no class; nothing was sent" % name)
        if found["class"] in EXEC_REFUSALS:
            raise Refusal(found["class"], "%s: the line is %s, and is never sent, whoever approved it; nothing was sent" % (
                name, found["class"]))
        if found["class"] not in EXEC_SENDABLE:
            raise Refusal("not-modelled", "%s: the runner reads the line as %s, which it does not model, so it is never "
                                          "sent; nothing was sent" % (name, found["class"]))
        if EXEC_RANK[found["class"]] > EXEC_RANK[stamped]:
            raise Refusal("class", "%s: the runner reads the line as %s, higher than the %s Lab stamped; nothing was sent" % (
                name, found["class"], stamped))
        if self._send is None:
            raise Refusal("send", "%s: an exec line is sent only inside a send its journal holds before it; nothing was "
                                   "sent" % name)
        if self.stop is not None and self.stop():
            raise InterruptedError("the runner was stopped")
        effective = self.exec_seconds(seconds)
        found["seconds_used"] = effective  # (what the box is given: never past the lease's end)
        command = Template(handler.wrap(line, effective))  # (the plain argv, and its own bound: no shell reads it again)
        timeout = self._cut(name, effective + CHECK_TIMEOUT)
        token = send_token(self._send["record"]["token"])
        _EXEC_PERMIT.add((token, _digest(command)))  # (the one word of the marker that is no fixed template: this send's)
        try:
            marked, timeout = self._marked(name, command, timeout)
            answer = self._send_one(name, marked, timeout, changed=found.get("changed") or None)
        finally:
            _EXEC_PERMIT.discard((token, _digest(command)))
        return found, answer

    def exec_seconds(self, seconds):
        """The seconds the line gets on the box: its own, never past the lease's end less EXEC_MARGIN_SECONDS (as a device
        step is held to the lease). None left is a Refusal."""
        left = None if self.until is None else self.until - self.clock.time()
        effective = seconds if left is None else min(seconds, int(left - EXEC_MARGIN_SECONDS))
        if effective <= 0:
            raise Refusal("time", "the lease ends within %d seconds, so no line is started" % EXEC_MARGIN_SECONDS)
        return effective

    def send_end(self, name, token, place, daemons=()):
        """What the box says of a send's end (CHECK_SCRIPT): "ended", "running", "unknown" (of `unknown <why>`), or None
        when it did not say. A read: it decides nothing by itself, and the caller quarantines on anything but `ended`."""
        seqs = " ".join(str(seq) for seq in daemons)
        try:
            answer = self.run(name, _own("sh", "-c", CHECK_SCRIPT, "ilai-check", send_token(token), PROC,
                                         send_place(place), seqs), CHECK_TIMEOUT, _engine=True)
        except InterruptedError:
            raise
        except Refusal as error:
            if error.code == "deadline":
                raise
            return None
        except Exception:
            return None
        said = answer.out.strip() if answer.status == 0 else ""
        return said.split()[0] if CHECK_ANSWER.fullmatch(said) else None

    def send_done(self, name, token, place):
        """Retire a settled send's directory on the box (DONE_SCRIPT), best effort: a directory left behind proves
        nothing, and the send's own check has already read it."""
        try:
            self.run(name, _own("sh", "-c", DONE_SCRIPT, "ilai-done", send_token(token), send_place(place)),
                     CHECK_TIMEOUT, _engine=True)
        except InterruptedError:
            raise
        except Exception:
            pass

    def _drop(self, name):
        stack = self._stacks.pop(name, None)
        if stack is not None:
            with contextlib.suppress(BaseException):
                stack.close()

    def close(self):
        for name in list(self._stacks):
            self._drop(name)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def _daemon_seqs(daemons, devices):
    """Whether a journalled send's `daemons` is what Runtime.daemon journals: {device of the send: [seq, ...]}, each seq a
    whole number from 1, at most DAEMON_SEQS of them a device."""
    return isinstance(daemons, dict) and all(
        name in devices and isinstance(seqs, list) and len(seqs) <= DAEMON_SEQS and all(
            type(seq) is int and 1 <= seq <= 10 ** 6 for seq in seqs) for name, seqs in daemons.items())


DAEMON_SEQS = 64

# ---- the registry (D1's actions) and the manifest (D3) ----
ACTION_MODULES = ("ilai_device_traffic", "ilai_device_router")
_HANDLERS = {}
STATES = ("planned", "dispatching", "applied", "undoing", "undone", "unknown")
# (T7: why a traffic measurement is none -- a bounded name the handler gives, never a line of a tool's output)
REASON = re.compile(r"[a-z][a-z0-9_]{0,31}")
# What a handler's read-back says (R32): `applied` (the change is in place), `undone` (the device is as before, by this
# pass's own inverse), `ended` (the change was made and is off the device again with nothing left to remove: an
# impairment whose own device-side lifetime took it off, or whose inverse ran in an earlier pass) or `unknown` (anything
# else). `undone` and `ended` are both "restored"; they differ in whether an inverse is still this pass's to send.
PROBES = ("applied", "undone", "ended", "unknown")
# ---- F10 (runner 26): what a handler publishes of its own read-back into its receipt row ----
# A link cycle is a SEQUENCE of edges inside one action: the row's `edges` are what it saw at each one (its number, which
# edge it was, the monotonic milliseconds since the sequence began and the state the box showed), and `restored` whether
# the interface is back in the state it was found in. Numbers and names only, as bounded as a plan's public record is.
LINK_EDGES = 2 * LINK_CYCLES  # (one per edge: a sequence's two per cycle)
PUBLISHED = {"router_link": ("edges", "restored", "interrupted")}  # (the row members a kind may publish, no others)


def _edge_ok(edge):
    """One edge of a link cycle as the receipt shows it, and nothing else."""
    return (isinstance(edge, dict) and sorted(edge) == ["at", "edge", "n", "observed"]
            and type(edge["n"]) is int and 1 <= edge["n"] <= LINK_EDGES
            and edge["edge"] in ("down", "up")
            and type(edge["at"]) is int and 0 <= edge["at"] <= SAFE_INTEGER
            and isinstance(edge["observed"], dict) and sorted(edge["observed"]) == ["admin", "carrier"]
            and edge["observed"]["admin"] in ("down", "up") and isinstance(edge["observed"]["carrier"], bool))


def _published_ok(name, value):
    """Whether a published member is in its grammar: `restored` and `interrupted` booleans, `edges` at most LINK_EDGES
    edges, each one `_edge_ok`. Anything else is dropped, never written into a receipt."""
    if name in ("restored", "interrupted"):
        return isinstance(value, bool)
    return isinstance(value, list) and len(value) <= LINK_EDGES and all(_edge_ok(edge) for edge in value)


def _restored_proof(action):
    """F31 (a): whether this row's `undone` needs a FRESH positive `restored` -- the handler's own read of the box after its
    inverse. It is a link cycle's row (its sequence restored the port itself), and it is the ONLY proof there is: the
    device fingerprint cannot see a carrier (its flags are volatile), so nothing else would catch a port that lost one.
    The handler says which of its plans that is (`proves_restore`); a kind that publishes no `restored` needs none."""
    return "restored" in PUBLISHED.get(action.plan.kind, ()) and action.handler.proves_restore(action.plan)


class ActionHandler:
    """What an action module registers (`register_action(kind, handler)`), one handler per kind. The engine owns the
    order of a change and its journal; the handler owns the device commands and their read-backs.

      (every command a handler sends is built with `rt.argv(word, ...)`: never formatted, concatenated or an f-string)
      plan(rt, spec, step)   reads the device (never changes it) and returns the plan: a dict with `device` (the main
                             device), `devices` (every device it changes: default [device]), `public` (what the
                             receipt shows: iface, link, handle, watchdog...: text, numbers and booleans), `private`
                             (what its undo needs: any JSON, kept only in the private recovery record) and `holds`
                             ([(device, interface)] it holds, G3). It raises Refusal when a guard refuses it. `rt.n` is
                             the action's number in the receipt (R32: a device-side watchdog's unit is named after it).
      apply(rt, plan)        sends the change once, never again. A traffic handler returns its record
                             {completed, exit_code, fields, to?}; the others return None.
      undo(rt, plan)         the inverse, guarded so that it only undoes this action's own change.
      probe(rt, plan)        what the device shows now: "applied" (this change is in place), "undone" (the device is as
                             before), "ended" (the change was made and is off the device again, with nothing left to
                             remove: R32) or "unknown" (anything else). Apply's read-back, undo's read-back, and what
                             settles a change whose completion was lost.
      published(rt, plan, answer)
                             (F10) what the handler publishes of its own read-back into its receipt row after its send,
                             however that send ended (`answer` is what apply returned): a dict of the members PUBLISHED
                             names for its kind, or None. It reads and never sends a change (the engine calls it inside
                             rt.reading). The default publishes nothing.

    `completes` is the ONE read-back verdict that makes a step of this kind complete, when `applied` is a state the
    handler's own change can be in mid-step: a traffic flow is in place while its server runs under its deadman, so its
    step is over only when the box proves it `ended` (T3: `applied` is a recovery state there, never a completed step).
    None: any of `applied`, `undone` and `ended` completes a step, as every change's do.

    `completes_for(plan)` is that verdict for ONE plan, when the same kind can be either (F31: a link cycle's SEQUENCE
    puts the interface back itself, so only `ended` completes it, while its one-change form is `applied` as any change
    is). `proves_restore(plan)` says whether this plan's restore is published as `restored`, and so whether a row's
    `undone` needs a fresh positive proof of it (F31: a cycle's, whose port state the device fingerprint cannot prove).
    """

    kind = None
    completes = None

    def completes_for(self, plan):
        """The read-back verdict that completes THIS step, when a kind's own `completes` is not the whole answer (F31: a
        link cycle's sequence is completed only by `ended`, while its one-change form is `applied` as any change is)."""
        return self.completes

    def proves_restore(self, plan):
        """Whether this plan's restore is one the handler publishes as `restored` -- so that the engine can require a
        FRESH positive one before a row is called undone (F31). The default publishes none."""
        return False

    def plan(self, rt, spec, step):
        raise NotImplementedError

    def apply(self, rt, plan):
        raise NotImplementedError

    def undo(self, rt, plan):
        raise NotImplementedError

    def probe(self, rt, plan):
        raise NotImplementedError

    def published(self, rt, plan, answer):
        return None

    def receipt(self, plan, declared):
        """(F25, N6) Whether this action's private record is the one the step's own DECLARATION describes (`declared` is
        the step's spec, `{"kind": <spec>}`'s member): the operands a record was planned with are the declaration's,
        member for member. Read only, by a recovery, before anything is read or sent (`_bound_to_receipt`): the default is
        that the record carries nothing the declaration names, so there is nothing to bind."""
        return True


_REGISTRY_SCOPES = []  # (the tests' fresh registries open now: registry())


def _shipped(handler):
    """Whether a handler is a shipped one (R20-1 fix 10 T2): its class is defined in one of ACTION_MODULES, the action
    modules a release installs beside the engine; inside a test's registry() its own handlers are the registry's."""
    return bool(_REGISTRY_SCOPES) or type(handler).__module__ in ACTION_MODULES


def register_action(kind, handler):
    """An action module's one call per kind. Registering the same handler twice is a no-op; a second, different one for
    a kind is refused, and so is a handler that is no shipped one (_shipped)."""
    if kind not in ACTION_KINDS or not isinstance(handler, ActionHandler) or handler.kind != kind:
        raise ValueError("register_action(kind, handler) takes one of %s and its ActionHandler" % ", ".join(ACTION_KINDS))
    if not _shipped(handler):
        raise ValueError("register_action takes the handlers of the shipped action modules (%s) only" % ", ".join(
            ACTION_MODULES))
    if _HANDLERS.get(kind) is handler:
        return handler
    if kind in _HANDLERS:
        raise ValueError("action %s is already registered" % kind)
    _HANDLERS[kind] = handler
    return handler


def handlers():
    return dict(_HANDLERS)


def _dispatch(kind):
    """The registered handler of `kind`, when it is a shipped one (_shipped), else None: the engine drives no other."""
    handler = _HANDLERS.get(kind)
    return handler if handler is not None and _shipped(handler) else None


@contextlib.contextmanager
def registry(entries=None):
    """A fresh registry for tests: only `entries` ({kind: handler}), the previous one restored afterwards."""
    global _HANDLERS
    previous = _HANDLERS
    _HANDLERS = {}
    scope = object()
    _REGISTRY_SCOPES.append(scope)
    try:
        for kind, handler in (entries or {}).items():
            register_action(kind, handler)
        yield _HANDLERS
    finally:
        _HANDLERS = previous
        _REGISTRY_SCOPES.remove(scope)


def _module(name):
    """A module beside this file, loaded by path once (never a second copy), or None when it is not installed."""
    if name in sys.modules:
        return sys.modules[name]
    sys.modules.setdefault("ilai_device_engine", sys.modules[__name__])  # (the one engine its modules import)
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return module


def load_actions():
    """Import every installed action module (each registers its handlers) and the exec module, when it is installed AND
    its bytes are the ones this engine was released with (EXEC_SHA256, the PINS line: R20-4). A module that is not
    installed is absent from the manifest; one that fails to import is a broken release and raises."""
    sys.modules.setdefault("ilai_device_engine", sys.modules[__name__])
    for name in ACTION_MODULES:
        _module(name)
    _exec_module()
    return handlers()


def _exec_module():
    """The exec module, when its bytes are the ones this engine was released with (EXEC_SHA256): the same file PINS lists.
    A module that differs is not kept, is not registered, and `exec` is not advertised (`exec_handler` is None), so a
    swapped or edited exec module cannot send a raw line at all."""
    global _EXEC, _EXEC_PROBLEM
    module = _module(EXEC_MODULE)
    if module is None:
        _EXEC_PROBLEM = None
        return None
    digest = None
    try:
        with open(getattr(module, "__file__", ""), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    except (OSError, TypeError):
        digest = None
    if digest != EXEC_SHA256:
        sys.modules.pop(EXEC_MODULE, None)
        _EXEC = None
        _EXEC_PROBLEM = "the exec module beside it is not the one this runner was released with"
        return None
    _EXEC_PROBLEM = None
    return module


# ---- the exec phase's registry (R20-4): one handler, the exec module's own ----
class ExecHandler:
    """What the exec module registers (`register_exec(handler)`): the classifier and the phase's one line.

      classify(line, device, ctx)  the line's class, its reasons, its inverse, the interfaces it changes and its words:
                                   a pure function of the line and the device (design §3), never I/O
      wrap(line, seconds)          the exact command the box is given for the line: the plain argv, in its own bound. The
                                   one place a line's words become a command, and the engine sends no other
      run(rt, request)             the phase's one line, in a send the journal holds, settled on the box afterwards:
                                   {name, line, stamped, seconds, journal}; the receipt row, or a Refusal before
                                   anything was sent
    """

    kind = "exec"

    def classify(self, line, device, ctx):
        raise NotImplementedError

    def wrap(self, line, seconds):
        raise NotImplementedError

    def run(self, rt, request):
        raise NotImplementedError


def _shipped_exec(handler):
    """Whether the exec handler is a shipped one: its class is defined in EXEC_MODULE, the module a release installs
    beside the engine."""
    return type(handler).__module__ == EXEC_MODULE


def register_exec(handler):
    """The exec module's one call. Registering the same handler twice is a no-op; a second, different one is refused,
    and so is a handler that is no shipped one (_shipped_exec)."""
    global _EXEC
    if not isinstance(handler, ExecHandler) or handler.kind != "exec" or not _shipped_exec(handler):
        raise ValueError("register_exec(handler) takes the exec module's (%s) own ExecHandler" % EXEC_MODULE)
    if _EXEC is handler:
        return handler
    if _EXEC is not None:
        raise ValueError("the exec handler is already registered")
    _EXEC = handler
    return handler


def exec_handler():
    """The registered exec handler, when it is the shipped module's (_shipped_exec) and that module is the one this engine
    was released with (EXEC_SHA256), else None: the engine drives no other, and a runner with none sends no raw line."""
    if _EXEC_PROBLEM is not None:
        return None
    return _EXEC if _EXEC is not None and _shipped_exec(_EXEC) else None


def _rule(rule):
    kind = rule[0]
    if kind in ("int", "num"):
        return {"type": "integer" if kind == "int" else "number", "min": rule[1], "max": rule[2]}
    if kind == "enum":
        return {"type": "string", "values": list(rule[1])}
    if kind == "role":
        return {"type": "role", "kinds": list(_KIND_SETS[rule[1]]), "management_router": bool(rule[2])}
    if kind == "target":
        return {"type": "target", "kinds": list(_KIND_SETS[rule[1]])}
    return {"type": {"link": "link", "segment": "segment", "path": "path", "prefix": "cidr", "ip": "address"}[kind],
            **({"max": PATH_LENGTH} if kind == "path" else {})}


def _variant(table, **extra):
    return {"required": sorted(table["required"]), "members": {name: _rule(rule) for name, rule in sorted(
        table["members"].items())}, **extra}


def manifest(runner):
    """D3: every action, field and bound of the grammar, the kinds, and which actions this runner has a handler for."""
    ops = {name: _variant(table) for name, table in sorted(ROUTER_OPS.items())}
    for name, table in ROUTER_OPS.items():
        ops[name]["members"]["op"] = {"type": "string", "values": [name]}
    return {
        "runner": runner, "grammar": 1,
        "actions": {
            "traffic": {"tools": {tool: _variant(table, record=TRAFFIC_RECORDS[tool]) for tool, table in sorted(
                TRAFFIC_TOOLS.items())}},
            "impair": _variant(IMPAIR), "router_link": _variant(ROUTER_LINK), "router_op": {"ops": ops},
        },
        "bounds": {"steps": MAX_STEPS, "traffic_observations": MAX_TRAFFIC_OBSERVATIONS,
                   "traffic_seconds": TRAFFIC_SECONDS, "seconds": MAX_SECONDS, "undo_seconds": UNDO_BOUND_SECONDS,
                   "start_seconds": START_BOUND_SECONDS, "handler_seconds": HANDLER_SECONDS,
                   "fingerprint_seconds": FINGERPRINT_BUDGET_SECONDS, "ipsec_seconds": IPSEC_SECONDS,
                   "settle_seconds": SETTLE_SECONDS, "step_devices": STEP_DEVICES,
                   # (F10: a link cycle's own settle bound, part of what its `seconds` must cover)
                   "link_settle_seconds": LINK_SETTLE_SECONDS,
                   "device_read_seconds": DEVICE_READ_SECONDS, "device_read_one_seconds": DEVICE_READ_ONE_SECONDS,
                   "ping_interval_default_ms": PING_INTERVAL_DEFAULT_MS},
        "kinds": {"client": list(CLIENT_KINDS), "router": list(ROUTER_KINDS), "gateway": list(GATEWAY_KINDS)},
        "matchers": list(NUMERIC_MATCHERS), "recipe": ["expect_portal_loss"], "states": list(STATES),
        "codes": list(CODES), "available": [kind for kind in ACTION_KINDS if kind in _HANDLERS],
        # (R20-1 fix 9's one relaxation, R20-4 Q3: a raw line is sent only by the exec phase, through Runtime.exec_line,
        # which re-derives its class itself; without the exec module installed there is no such line. No new member: D3's
        # `exec` is the whole of it, and EXEC_CODES are the phase's own refusals, not the grammar's)
        "exec": exec_handler() is not None,
    }


# The fields each tool's record holds (D2, §5.2), for the manifest and for what a handler may return.
# The executables of the fixed templates each traffic tool's step runs (F9), for `--check-recipe`'s `device` member: what a
# typed step does on a box, without a value, a device or a command line of it.
TRAFFIC_COMMANDS = {
    # (what a step of each tool runs, by executable: the egress path every one of them reads on its `from` device first
    # (F13's T4), then iperf3's listener read, its server's unit and its deadman's reads and stops, and the box's own
    # `timeout` around the tool)
    "iperf3": ("ip", "ss", "systemd-run", "systemctl", "timeout", "iperf3"),
    "ping": ("ip", "timeout", "ping"),
    "curl": ("ip", "timeout", "curl"),
}


TRAFFIC_RECORDS = {
    "iperf3": ["throughput_mbps", "sent_bytes", "received_bytes", "seconds", "retransmits", "loss_pct", "jitter_ms",
               "up_*", "down_*"],
    "ping": ["transmitted", "received", "loss_pct", "rtt_min_ms", "rtt_avg_ms", "rtt_max_ms", "rtt_mdev_ms"],
    "curl": ["http_code", "time_total_ms", "bytes"],
}


def manifest_line(runner):
    """`--device-fields`: one line whose sha256 the pin records (D3), so its bytes are canonical."""
    return "ILAI_DEVICE_FIELDS " + json.dumps(manifest(runner), sort_keys=True, separators=(",", ":"))


# Runner 27 (R1 part a): the named reads the runner has, as this one capabilities line advertises them. The runner's
# own table is READ_COMMANDS in ilai_repro_runner.py, where each name's command lives; this is that table's names, and
# a test holds the two equal so the pin cannot drift from the runner it pins.
NAMED_READS = ("bgp", "flows", "ha", "interfaces", "links", "nat", "nht", "overlays", "paths", "pathstats", "pfkey",
               "policy", "qoe", "routes", "wan")


def capabilities(runner):
    """What Ilai's pin advertises (D3): the actions this runner has, whether it has `exec`, and the manifest's hash.
    `upgradeSites` (runner 26) is the upgrade phase's: the runner moves a NAMED LIST of gateways of one lease, each to
    its own release, through the lease's tenant (runner 26's `upgrade` and `restore-upgrade`). It is advertised here
    because this is the runner's one capabilities line (the portal engine has none of its own); it is no field of a
    manifest, so the device manifest and its hash are unchanged by it.

    `lightRead` (Runner 26): the runner has the read-only light read — the phase, the `--light-read` entry point and the
    `--check-light-read` validator — so Lab may read a testbed's gateways without QE's per-device setup."""
    line = manifest_line(runner)
    # (Runner 27, R1 part b: memberPatch -- a portal change's replace may name one member of an object-valued field
    # the portal manifest says takes them, so the overlay's bandwidths, BWAN-22753, change without the whole object
    # being read and rewritten by hand.)
    # (Runner 27, R1 part a: namedReads -- the fixed read-only commands a recipe may name instead of writing shell --
    # and dryRun, which reads every one of them once before setup's first write.)
    # (Runner 28: uploadFanout -- runner-owned artifacts cross the VPN once to crwan1, then the lab LAN, with md5
    # verification and the ordinary per-gateway SFTP upload as each gateway's fallback.)
    return {"deviceActions": [kind for kind in ACTION_KINDS if kind in _HANDLERS], "exec": exec_handler() is not None,
            "upgradeSites": True, "keepUpgrade": runner >= 30, "lightRead": True, "memberPatch": True,
            "namedReads": list(NAMED_READS), "dryRun": True, "uploadFanout": True,
            "deviceManifest": hashlib.sha256(line.encode("utf-8")).hexdigest()}


# ---- G3: one holder per interface, whoever holds it, for the whole lease ----
class HoldStore:
    """The interfaces the lease's device actions hold (G3), kept on disk beside the lease's other private state, so that
    every transaction of the lease sees them: a held action and the next, a held action and a run, a run killed and its
    recovery. `directory`: a Lab-owned directory only the runner's user can enter (the runner checks it). An action takes
    its holds before it is journalled and gives them back when it is undone; an action the read-back cannot settle keeps
    them. The file is read and changed under a lock, and made durable by the runner's own record writer."""

    LEAF = "device-holds.json"

    def __init__(self, host, directory, lease):
        self.host, self.directory, self.lease = host, directory, lease
        self.path = os.path.join(directory, self.LEAF)

    @contextlib.contextmanager
    def _locked(self):
        try:
            fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            raise Refusal("holds", "the lease's hold directory cannot be opened") from None
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)

    def _read(self):
        try:
            raw = self.host._private_read_record(self.path)
        except FileNotFoundError:
            return {}
        except OSError:
            raise Refusal("holds", "the lease's holds cannot be read") from None
        try:
            state = json.loads(raw)
            holds = state["holds"]
            if (set(state) != {"lease", "holds"} or not isinstance(holds, dict)
                    or not all(isinstance(key, str) and key.count("/") == 1 and isinstance(row, dict)
                               and set(row) == {"job", "origin", "n"} and isinstance(row["job"], str)
                               and isinstance(row["origin"], str) and ORIGIN.fullmatch(row["origin"])
                               and type(row["n"]) is int for key, row in holds.items())):
                raise ValueError()
        except (ValueError, KeyError, TypeError, RecursionError):
            raise Refusal("holds", "the lease's holds are not in the shape the runner writes; keep the lease quarantined") from None
        if state["lease"] != self.lease:
            raise Refusal("holds", "the holds on disk belong to another lease; keep the lease quarantined")
        return holds

    def _write(self, holds):
        self.host._durable_runner_record(self.path, json.dumps({"lease": self.lease, "holds": holds}, sort_keys=True,
                                                               separators=(",", ":")))

    def acquire(self, wanted, job, origin, n):
        """Hold each (device, interface) of `wanted` for action `n` of the transaction `origin` of `job`, all or none (Refusal
        `busy`, naming the holder). A holder is the (job, origin, n): two transactions of one job (a run and a held action, two
        held actions) are two holders. Holding what the same action holds already is no conflict."""
        with self._locked():
            holds = self._read()
            keys = ["%s/%s" % tuple(hold) for hold in wanted]
            for key in keys:
                row = holds.get(key)
                if row is not None and (row["job"], row["origin"], row["n"]) != (job, origin, n):
                    device, iface = key.split("/")
                    raise Refusal("busy", "%s on %s is already held by %s's action %d" % (iface, device, row["job"], row["n"]))
            if keys:
                holds.update({key: {"job": job, "origin": origin, "n": n} for key in keys})
                self._write(holds)

    def release(self, job, origin, n):
        """Give back what action `n` of the transaction `origin` of `job` holds (nothing is no error)."""
        with self._locked():
            holds = self._read()
            kept = {key: row for key, row in holds.items() if (row["job"], row["origin"], row["n"]) != (job, origin, n)}
            if kept != holds:
                self._write(kept)

    def release_stale(self, job, origin, live):
        """Give back every hold of the transaction `origin` of `job` whose action is not in `live` (the numbers of the
        actions that still change a device): a kill between a hold and its action's plan, or between the action's `undone`
        and its release, left them. Other transactions' holds, of the same job or not, stay."""
        with self._locked():
            holds = self._read()
            kept = {key: row for key, row in holds.items()
                    if (row["job"], row["origin"]) != (job, origin) or row["n"] in live}
            if kept != holds:
                self._write(kept)


ORIGIN = re.compile(r"[a-f0-9]{16}")  # (one transaction of a job: its receipt's own random name)


# ---- the transaction: the order of a change, its journal and its receipt (D2) ----
_PRIVATE = {}  # job -> {n: the action's private record}: what the recovery record holds beside the public receipt
RESERVED = ("n", "kind", "device", "state", "readback", "params")
PUBLIC_VALUE = (str, int, float, bool, type(None))
# What a receipt and its recovery record may hold. The runner refuses to write a record over its input limit, so the
# engine keeps every part of one inside it: before a step is sent, never after.
PRIVATE_ACTION_LIMIT = 16 * 1024  # one action's private record (JSON)
PUBLIC_ENTRIES, PUBLIC_KEY, PUBLIC_STRING = 16, 40, 128  # what a plan shows in its receipt row
PUBLIC_NAME = re.compile(r"[a-z][a-z0-9_]{0,%d}" % (PUBLIC_KEY - 1))
PUBLIC_NUMBER = 10 ** 15  # a number in a receipt: finite, at most this
FIELD_COUNT, FIELD_STRING, FIELDS_BYTES = 32, 128, 4096  # a traffic measurement's fields
TARGET_NAME = re.compile(r"[A-Za-z0-9._:\[\]-]{1,80}")  # what a handler may call the far end of a measurement
JOURNAL_LINES, JOURNAL_LINE = 16, 300  # the receipt's error lines


def input_limit(host):
    """The most the runner's recovery record may be (its phase input limit)."""
    return getattr(host, "_PHASE_INPUT_LIMIT", 128 * 1024)


def private_limit(host):
    """The most the private records of one job may total: half the input limit, the rest being the receipt, the fingerprints
    and the measurements."""
    return input_limit(host) // 2


def recovery_limit(host):
    """The most the engine's part of the recovery record may be: three quarters of the input limit (the runner's own
    fields and the host keys are the rest)."""
    return input_limit(host) * 3 // 4


def _bytes(value):
    return len(canonical(value).encode("utf-8"))


def _public_ok(value):
    if isinstance(value, bool) or value is None:
        return True
    if isinstance(value, str):
        return len(value) <= PUBLIC_STRING and value.isprintable()
    if isinstance(value, int):
        return abs(value) <= SAFE_INTEGER
    return isinstance(value, float) and math.isfinite(value) and abs(value) <= PUBLIC_NUMBER


class ActionPlan:
    """What a handler's plan() gave, checked: the action's number, its devices, what its receipt row shows and what its
    undo needs."""

    def __init__(self, n, kind, data):
        self.n, self.kind = n, kind
        if not isinstance(data, dict) or not isinstance(data.get("device"), str):
            raise ValueError("a handler's plan names its device")
        self.device = data["device"]
        self.devices = list(data.get("devices") or [self.device])
        self.public = dict(data.get("public") or {})
        self.private = data.get("private")
        self.holds = [list(hold) for hold in data.get("holds") or []]
        try:
            size = _bytes(self.private)  # (JSON, strictly: it is kept in the recovery record)
        except (TypeError, ValueError):
            size = None
        if (not all(isinstance(d, str) for d in self.devices) or self.device not in self.devices
                or len(self.devices) > STEP_DEVICES or len(set(self.devices)) != len(self.devices)
                or len(self.public) > PUBLIC_ENTRIES
                or not all(isinstance(k, str) and PUBLIC_NAME.fullmatch(k) and k not in RESERVED and isinstance(v, PUBLIC_VALUE)
                           and _public_ok(v) for k, v in self.public.items())
                or not all(len(hold) == 2 and isinstance(hold[0], str) and DEVICE_NAME.fullmatch(hold[0])
                           and isinstance(hold[1], str) and IFACE_NAME.fullmatch(hold[1]) for hold in self.holds)
                or size is None or size > PRIVATE_ACTION_LIMIT):
            raise ValueError("a handler's plan is out of shape")

    def record(self):
        return {"device": self.device, "devices": self.devices, "public": self.public, "private": self.private,
                "holds": self.holds}


class _Action:
    def __init__(self, handler, plan, row, spec, declaration, sends=None):
        self.handler, self.plan, self.row, self.spec, self.declaration = handler, plan, row, spec, declaration
        self.sends = sends if sends is not None else []  # (its sends not yet known to have ended: [{"token", "devices"}])

    @property
    def n(self):
        return self.plan.n

    @property
    def state(self):
        return self.row["state"]


def _line(text):
    return text if text.startswith("ILAI: ") else "ILAI: " + text


def seconds_of_step(step):
    """The seconds a step holds a device: its `seconds`, a ping's count x interval, and for an ipsec_* operation (which
    has none: it changes the tunnels and waits for them) the engine's IPSEC_SECONDS. Never 0."""
    if step.kind == "traffic":
        return _seconds_of(step.spec)
    if step.kind == "router_op" and step.spec["op"].startswith("ipsec_"):
        return IPSEC_SECONDS
    return step.spec["seconds"]


def window_seconds(step):
    """G4: the time from the guard to the last fingerprint of the undo: starting it, holding it, putting it back."""
    return START_BOUND_SECONDS + seconds_of_step(step) + UNDO_BOUND_SECONDS


def step_seconds(step):
    """The time a step's own apply SPENDS on the box, besides the handler's fixed bound (F25, c): a traffic flow's
    measurement and a link cycle's sequence of edges -- the two kinds that take their `seconds` by design. An
    impairment's `seconds` are its TIMER's lifetime and an ipsec operation's are its own bound (`seconds_of_step`), and
    neither is spent inside its apply. ONE rule, read by the handler's own budget below and by the runner's outer
    deadline (`ilai_repro_runner._device_managed_write`), so a phase that must hold a step cannot be shorter than the
    step itself."""
    return seconds_of_step(step) if step.kind in ("traffic", "router_link") else 0


def handler_seconds(step):
    """The time one apply may spend inside its handler (F10): the handler's own bound, and on top of it the step's own
    `seconds` for the kinds that spend it -- a traffic measurement, and a link cycle's sequence of edges, which takes its
    `seconds` by design (the guard has reserved that time from the lease, `window_seconds`)."""
    return HANDLER_SECONDS + step_seconds(step)


def check_scope(ctx, job, lease, fence):
    """G5: the job, lease and fence of a phase are the context's own, or no device is touched."""
    if (ctx.job, ctx.lease, ctx.fence) != (job, lease, fence):
        raise Refusal("fence", "the device context belongs to another job, lease or fence: no device is touched")


# A receipt-level unknown (R20-1 fix 7 U3), the ledger's `{"receipt": <why>}`: a final fingerprint that could not be read
# (R20-1 fix 9: no SSH teardown is left unended any more). Final for the receipt: only Lab's free.
RECEIPT_UNKNOWNS = ("fingerprint",)


class Transaction:
    """The changes of one job on clients and routers: each journalled before it is sent, read back after, and undone last
    first with a read-back and the device fingerprint. `config`: out (the runner's result dict, whose `device` is the
    receipt), runtime, phase, job, lease and fence (G5: they must be the context's own)."""

    def __init__(self, host, config):
        self.host, self.out, self.rt, self.phase = host, config["out"], config["runtime"], config["phase"]
        self.ctx, self.clock = self.rt.ctx, self.rt.clock
        self.job, self.lease, self.fence = config["job"], config["lease"], config["fence"]
        self.journal = config.get("journal")  # (a recovery's own journal: called with the recovery view at every sync)
        self.holds = config.get("holds")  # (the lease's HoldStore: G3 across the transactions of the lease)
        # (a recovery's unknowns ledger, `unknowns(n, token)`: every unknown this phase finds, an action's (token None) or
        # one of its sends', appended durably to what every later recovery of the receipt reads; R20-1 fix 6 S2)
        self.unknowns = config.get("unknowns")
        # (receipt-level unknowns, R20-1 fix 7 U3: RECEIPT_UNKNOWNS met by this phase or carried from the ledger, where
        # an earlier recovery appended them; a carried one is final: no later recovery proves the receipt)
        self.carried = frozenset(config.get("receipt_unknowns") or ())
        self.unknown_receipt = set(self.carried)
        self._ledgered = set()
        self.receipt, self.actions, self.quarantined = None, [], False
        self.rt._checkpoint = self._checkpoint  # (F12/F20: a handler's own record, written as it runs)
        self._unwritten = False  # (a journal write failed after a send: what the box shows is not proved on disk)
        self._unreleased = False  # (a hold could not be given back: the lease's next transaction would find it held)

    # -- the journal
    def begin(self):
        """G5: the job, lease and fence of the phase are the context's. The receipt is then made and synced."""
        check_scope(self.ctx, self.job, self.lease, self.fence)
        self.receipt = {"job": self.job, "lease": self.lease, "fence": self.fence, "origin": os.urandom(8).hex(),
                        "runner": self.host.RUNNER_VERSION,
                        "actions": [], "fingerprints": {}, "traffic": [], "restored": False, "errors": []}
        self.rt.origin = self.receipt["origin"]  # (F19/F20: the token every unit this transaction makes is named and proved by)
        self.sync()
        return self

    def _checkpoint(self, required=False):
        """A handler's own record, written as it runs (F12). A write that fails while `required` -- an edge's intent,
        which must be on disk before the edge is sent -- stops the step (nothing further is sent) and HOLDS the lease:
        the box may already be ahead of the record on disk, so nothing about it is proved (F20, N5)."""
        try:
            self.sync(required)
        except Refusal:
            if required:
                self.quarantined = self._unwritten = True
                self.receipt.setdefault("quarantine", "ILAI: the action's own record could not be written before a "
                                                      "change; nothing further is sent and the lease is held")
            raise

    def sync(self, required=True):
        """Journal the receipt and, beside it, the private recovery record (the runner's _write fsyncs both). Before
        anything is sent (`required`) a journal that cannot be written is a Refusal, and nothing is sent. After a send it
        never stops what follows (an undo above all): the failure is recorded once, and the lease is held, as the proof of
        the box is no longer on disk. A stop is still a stop."""
        self.out["device"] = self.receipt
        _PRIVATE[self.job] = {action.n: dict(action.plan.record(), kind=action.plan.kind, spec=action.declaration,
                                             sends=copy.deepcopy(action.sends)) for action in self.actions}
        try:
            self._ledger()
            self.host._write(self.out)
            if self.journal is not None:
                self.journal(recovery_view(self.receipt))
        except InterruptedError:
            raise
        except Exception:
            if required:
                raise Refusal("journal", "the device journal could not be written: nothing is sent") from None
            line = "ILAI: the device journal could not be written; keep the lease quarantined"
            if line not in self.receipt["errors"] and len(self.receipt["errors"]) < JOURNAL_LINES:
                self.receipt["errors"].append(line)
            self.receipt.setdefault("quarantine", line)
            self.quarantined = self._unwritten = True

    def _found_unknowns(self):
        found = []
        for action in self.actions:
            if action.state == "unknown":
                found.append((action.n, None))
            found.extend((action.n, send["token"]) for send in action.sends if send.get("unknown"))
        found.extend((None, why) for why in sorted(self.unknown_receipt))  # (the receipt's own: n None)
        return found

    def receipt_unknown(self, why):
        """The receipt itself is unknown (R20-1 fix 7 U3): its final fingerprint could not be read ("fingerprint"). (R20-1
        fix 9: a verified SSH session's teardown is a socket's shutdown and close, so none is left unended.) In a recovery
        it goes into the ledger with the next sync, before the receipt says it, and every later recovery of the receipt carries it."""
        if why not in RECEIPT_UNKNOWNS:
            raise ValueError("no receipt-level unknown: %r" % (why,))
        self.unknown_receipt.add(why)

    def _carried_or_quarantine(self):
        """A receipt-level unknown an earlier recovery left is never cleared: this phase still does what it does, but it
        proves nothing. True when none is carried."""
        if not self.carried:
            return True
        self.quarantine("the device receipt was left unknown by an earlier recovery (%s); it is left as it is, for Lab's "
                        "free" % ", ".join(sorted(self.carried)))
        return False

    def _ledger(self):
        """Append every unknown not yet in the recovery's ledger, each durably before the receipt says it: a later phase (an
        undo-write after a check-write, a check after either) reads them back as unknown, final for the job, whatever its
        own journal or the box says then. Append-only: nothing in it is ever taken back, and no send's proof is consumed."""
        if self.unknowns is None:
            return
        for key in self._found_unknowns():
            if key not in self._ledgered:
                self.unknowns(*key)
                self._ledgered.add(key)

    def quarantine(self, line):
        """The first `ILAI:` line stays the receipt's quarantine; the testbed stays booked."""
        line = _line(line)[:JOURNAL_LINE]
        self.receipt.setdefault("quarantine", line)
        if line not in self.receipt["errors"] and len(self.receipt["errors"]) < JOURNAL_LINES:
            self.receipt["errors"].append(line)
        self.quarantined = True
        self.sync(required=False)

    def _mark(self, action, state, required=False, **readback):
        action.row["state"] = state
        action.row["readback"].update(readback)
        self.sync(required)

    # -- one change
    def _guard(self, step, count=1, devices=None):
        opened = list(devices or step.devices)
        for name in opened:
            device = self.ctx.devices.get(name)
            if device is None or device.kind in ("unknown", "link_monitor"):
                raise Refusal("kind", "%s is a device of a kind Lab never writes to" % name)
            if device.connection == "docker" and self.phase != "run":
                raise Refusal("docker", "%s is a docker device: typed steps run inside a recipe only" % name)
        # (F26/NEW P1: an iperf3 step's far end is a device the step OPENS -- its server runs there -- and the explicit
        # `{"address": ...}` form names no role, so `step.devices` does not hold it and the Docker-client guard passed on
        # a step whose plan then added the docker client and whose transport opened it. The device that holds the address
        # is resolved here, before the first device read.)
        if step.kind == "traffic" and step.spec.get("tool") == "iperf3" and isinstance(step.spec.get("to"), dict):
            for name in address_devices(self.ctx, step.spec["to"].get("address")):
                device = self.ctx.devices[name]
                if name not in opened and device.connection == "docker" and self.phase != "run":
                    raise Refusal("docker", "%s is a docker device: typed steps run inside a recipe only" % name)
        if self.ctx.until is None:  # (parse_context refuses a context without one: no step is started without a lease end)
            raise Refusal("time", "the lease's end is not known: no step is started")
        live = [a for a in self.actions if a.state != "undone"]
        held = {name for a in live for name in a.plan.devices} | set(devices or step.devices)
        # (`count`: the changes this guard covers. One step, or the sides of a two-sided impairment -- whose undos are
        # reserved BEFORE the first of them is sent: R32, D25-04.)
        need = max(window_seconds(step),  # (and the undo of everything held with it: each read, undone, read back; each device once)
                   START_BOUND_SECONDS + seconds_of_step(step) + cleanup_seconds(len(live) + count, len(held)))
        if self.clock.time() + need > self.rt.until:
            raise Refusal("time", "the step, its start and its undo would run past the lease's end")

    def _plan(self, handler, step, n):
        try:
            with self.rt.budget(HANDLER_SECONDS):
                with self.rt.reading():
                    self.rt.n = n  # (R32: the action's number, for a device-side watchdog's unit name)
                    try:
                        plan = ActionPlan(n, step.kind, handler.plan(self.rt, step.spec, step))
                    finally:
                        self.rt.n = None
        except ValueError as error:
            if isinstance(error, Refusal):
                raise
            raise Refusal("plan", "the %s action's plan is out of shape" % step.kind) from None
        for name in plan.devices:
            if name not in self.ctx.devices:
                raise Refusal("device", "%s is no device of the leased testbed" % name)
        # (G1 under every handler: a management interface is never planned for a change, however it was computed)
        shown = [(plan.device, plan.public.get("iface"))] + [tuple(hold) for hold in plan.holds]
        if any(isinstance(iface, str) and device in self.ctx.devices and self.ctx.is_management(device, iface)
               for device, iface in shown):
            raise Refusal("management", "the %s action would change a management interface, Lab's way in" % step.kind)
        held = {tuple(hold): action.n for action in self.actions if action.state != "undone" for hold in action.plan.holds}
        for hold in plan.holds:
            if tuple(hold) in held:
                raise Refusal("busy", "%s on %s is already held by action %d" % (hold[1], hold[0], held[tuple(hold)]))
        return plan

    def _fingerprint(self, name):
        """Read a device's fingerprint: a client's or router's whole one, a gateway's qdiscs alone (R32, D25-02: an
        impairment may shape any of a gateway's interfaces, and nothing else of a gateway is the runner's to compare).
        None for a device of no such family."""
        family = self.ctx.devices[name].family
        with self.rt.budget(FINGERPRINT_BUDGET_SECONDS):
            if family in ("client", "router"):
                sha, _ = fingerprint(lambda command, timeout: self.rt.run(name, command, timeout))
                return sha
            if family == "gateway":
                sha, _ = qdisc_fingerprint(lambda command, timeout: self.rt.run(name, command, timeout))
                return sha
            return None

    def _before(self, plan):
        found = self.receipt["fingerprints"]
        for name in plan.devices:
            if name not in found:
                sha = self._fingerprint(name)
                if sha is not None:
                    found[name] = {"before": sha}
            else:
                found[name].pop("after", None)  # (a new change: its undo reads the fingerprint again)

    @contextlib.contextmanager
    def _own_sessions(self):
        """One owner per session (R20-1 fix 9): the sessions an action's apply (or its undo, a check's read of it, a
        fingerprint's read) opens are its own, closed when it ends, however it ends. Two actions on one device run one
        after the other, each on sessions of its own, never two on one; a session whose command did not complete is closed
        for good at once (Runtime drops it), and the next command opens another."""
        try:
            yield
        finally:
            self.rt.close()

    def apply(self, step, name=None):
        """Plan, journal, send once and read back one step. A traffic step returns its record (also in the receipt's
        `traffic`); the others None. A guard that refuses, before anything is journalled, is a Refusal; a change whose
        completion the read-back cannot settle is an Unknown, and the testbed is quarantined.

        R32 (D25-04, D25B-05): an impairment of BOTH directions is two sides, and each is a Step of its own -- its own
        journal row, its own plan, its own hold, its own send, its own deadman, its own read-back and its own inverse.
        Both are planned, held and preflighted (the live own-session check on each) BEFORE either is sent, and if the
        second side is refused or fails, the first is put back through its own proved inverse."""
        sides_ = sides(step, self.rt.roles, self.ctx)
        with self._own_sessions():
            if len(sides_) == 1:
                return self._apply(step, name)
            return self._apply_sides(sides_, name)

    def _apply(self, step, name):
        handler, plan, action = self._prepare(step)
        return self._dispatch(handler, plan, action, step, name)

    def _prepare(self, step, count=1, devices=None):
        """Guard, plan, hold and journal one step: everything that comes before its first send. Returns
        (handler, plan, action); a Refusal or a Conflict leaves nothing held and nothing journalled."""
        handler = _dispatch(step.kind)
        if handler is None:
            raise Refusal("action", "this runner has no %s action installed" % step.kind)
        self._guard(step, count, devices)
        n = len(self.actions) + 1
        plan = self._plan(handler, step, n)
        if plan.holds:
            if self.holds is None:
                raise Refusal("holds", "no hold store: one interface cannot be held by one action without the lease's holds")
            self.holds.acquire(plan.holds, self.job, self.receipt["origin"], n)  # (on disk before any device is read for it: a kill leaves them held)
        action = None
        try:
            declaration = step.declaration()
            row = {"n": n, "kind": step.kind, "device": plan.device, "params": params_of(step.kind, step.spec),
                   "state": "planned", "readback": {"applied": None, "undone": None}}
            row.update(plan.public)
            self._fits(plan, row, declaration)
            self._before(plan)
            action = _Action(handler, plan, row, step.spec, declaration)
            self.receipt["actions"].append(row)
            self.actions.append(action)
            self.sync()  # (planned: the plan and the fingerprints are on disk before anything is sent)
        except BaseException:
            if action is not None:  # (nothing was sent: nothing is held, nothing is recorded)
                self.actions.remove(action) if action in self.actions else None
                self.receipt["actions"].remove(row) if row in self.receipt["actions"] else None
            if plan.holds and self.holds is not None:
                with contextlib.suppress(Exception):
                    self.holds.release(self.job, self.receipt["origin"], n)
            raise
        return handler, plan, action

    def _dispatch(self, handler, plan, action, step, name):
        """Send one prepared action once, settle its send, read it back and record what the box says. A handler's own
        `Unknown` is FINAL once its send has settled (F43): the row is `unknown`, the lease is quarantined and its hold
        stays, before any read-back of the box decides the step."""
        n = plan.n
        send = self._new_send(action)
        self._mark(action, "dispatching", required=True)
        label = "action %d (%s on %s)" % (n, step.kind, plan.device)
        state = {"refused": None}
        try:
            with self.rt.budget(handler_seconds(step)):
                with self.rt.sending(send, plan.devices, self._journaller(send, required=True)) as state:
                    answer = handler.apply(self.rt, plan)
        except InterruptedError:
            raise  # (a stop: the run's cleanup settles this action's send, then its read-back)
        except Exception as error:
            answer, failed, failure = None, True, error
        else:
            failed, failure = False, None
        if state.get("uncontained") and not send["opened"]:
            # The box refused containment at the send's first open: nothing of the action was made or sent anywhere.
            # The step is refused (no quarantine), its hold given back.
            action.sends.remove(send)
            self._mark(action, "undone", applied=False, undone=True)
            self._release(action)
            raise Refusal("contain", "%s: %s: this gateway can't contain a step's processes (no systemd scope); nothing "
                                     "was sent" % (label, state["uncontained"]))
        self._refused_or_quarantine(action, label, state)
        self._settled_or_quarantine(action, label)
        if isinstance(failure, Unknown):
            # (F43, NEW P0: ONE rule, for every kind and BEFORE any read-back decides the step: once a handler raised
            # `Unknown` -- the box said it cannot say -- its row is `unknown`, the lease is quarantined and its hold stays,
            # and NO probe may turn that into `applied`, `ended` or `undone`. F35 made it final in the undo and for a kind
            # that only `ended` completes (a flow); the same handler's `Unknown` from its APPLY was still overruled by the
            # probe that followed it, so a no-edge cleanup's timer nobody could read was settled by a read taken after it.
            # What the handler PUBLISHES of its own record is written first, as everywhere: evidence is never a verdict.)
            self._publish(handler, action, answer)
            self._mark(action, "unknown")
            line = "%s: %s; keep the lease quarantined" % (label, _reason(failure))
            self.quarantine(line)
            raise failure
        if handler.completes == "ended":
            # (T3: a step of this kind is over only when the box proves it ended. `applied` is a recovery state -- something
            # of the flow is still there -- never a completed step, and no measurement is published for one.)
            seen = self._probe(action)
            fresh = self._publish(handler, action, answer)  # (F35: after the read-back that decides, never before it)
            if seen != "ended":
                self._mark(action, "unknown")
                line = "action %d (%s on %s) is not ended by its read-back (%s); keep the lease quarantined" % (
                    n, step.kind, plan.device, "still applied" if seen == "applied" else "no answer")
                self.quarantine(line)
                raise Unknown("action", line)
            self._proved_restore(action, label, fresh)  # (F35: a row that publishes a restore proof needs a fresh one)
            if failed:
                # (the flow is over and nothing of it is left, but its handler did not finish: the reason it gave is the
                # step's, and a step that never completed publishes no measurement. Anything that is no refusal is the
                # step's own failure, named and not carried out of the engine.)
                self._mark(action, "undone", applied=False, undone=True)
                self._release(action)
                if isinstance(failure, Refusal):
                    raise failure
                raise Refusal("readback", "action %d (%s on %s) did not complete: %s" % (
                    n, step.kind, plan.device, type(failure).__name__)) from failure
            self._mark(action, "undone", applied=True, undone=True, ended=True)
            self._release(action)
            return self._record(step, name, plan, answer)
        seen = self._probe(action)
        # (F10: what a handler publishes of its own read-back -- a link cycle's edges and whether the link is back -- is
        # written into its row from the read it takes now. F35: AFTER the read-back that decides the step, never before it:
        # the publication is the row's restore PROOF (`restored`), and one taken before the read-back that calls a step
        # undone is a proof of a box nobody asked the deciding question about -- a publication whose own read timed out
        # left no proof at all, and the row was still called undone and its hold given back.)
        fresh = self._publish(handler, action, answer)
        if seen == "applied":
            if handler.completes_for(plan) == "ended":
                # (F31, NEW P1: a step that only `ended` completes -- a link cycle's SEQUENCE, which puts the interface back
                # itself -- is never completed by `applied`. That is a recovery state (a timer still armed, the port in the
                # state it was found in: an arm whose read-back failed and a disarm that could not read the port either),
                # and a sequence that sent no edge is no step at all.)
                self._mark(action, "unknown")
                line = "action %d (%s on %s) is not ended by its read-back (still applied); keep the lease quarantined" % (
                    n, step.kind, plan.device)
                self.quarantine(line)
                raise Unknown("action", line)
            self._mark(action, "applied", applied=True)
        elif seen == "ended":
            # (R32: the change was made and is already off the device again -- an impairment whose own device-side
            # lifetime took it off inside this very step. The step happened, so it is not a refusal; its hold is given
            # back and its undo has nothing to do.)
            self._proved_restore(action, label, fresh)  # (F35: a sequence's restore, on this pass's own fresh proof)
            if failed:
                self._mark(action, "undone", applied=False, undone=True)
                self._release(action)
                raise Refusal("readback", "action %d (%s on %s) was not applied; nothing was changed" % (
                    n, step.kind, plan.device))
            self._mark(action, "undone", applied=True, undone=True, ended=True)
            self._release(action)
        elif seen == "undone":
            self._mark(action, "undone", applied=False, undone=True)
            self._release(action)
            raise Refusal("readback", "action %d (%s on %s) %s; nothing was changed" % (
                n, step.kind, plan.device, "was not applied" if failed else "did not show its change"))
        else:
            self._mark(action, "unknown")
            line = "action %d (%s on %s) is not settled by its read-back; keep the lease quarantined" % (
                n, step.kind, plan.device)
            self.quarantine(line)
            raise Unknown("action", line)
        if step.kind == "traffic":
            return self._record(step, name, plan, answer)
        return None

    def _apply_sides(self, steps, name):
        """The sides of one impairment (R32, D25-04): every side planned, held and preflighted before the first send;
        then each sent in order. A side that is refused or fails after an earlier side was applied puts the earlier side
        back through its own proved inverse (its own guarded delete, read back), and the earlier side's hold is given
        back only when its restore is proved; a side whose read-back is unknown is left as it is, and quarantines."""
        prepared = []
        try:
            devices = [name for step in steps for name in step.devices]
            for step in steps:
                handler, plan, action = self._prepare(step, count=len(steps), devices=devices)
                prepared.append((step, handler, plan, action))
            # (both sides' own-session interface, read live on each, before anything is sent)
            for step, handler, plan, action in prepared:
                iface = plan.public.get("iface")
                if isinstance(iface, str) and plan.device in self.ctx.devices:
                    self.rt.check_way_in(plan.device, iface)
        except BaseException:
            # (nothing was sent: the holds are given back and the planned rows removed, as one action's would be)
            for step, handler, plan, action in reversed(prepared):
                self.actions.remove(action) if action in self.actions else None
                if action.row in self.receipt["actions"]:
                    self.receipt["actions"].remove(action.row)
                if plan.holds and self.holds is not None:
                    with contextlib.suppress(Exception):
                        self.holds.release(self.job, self.receipt["origin"], plan.n)
            raise
        done = []
        for position, (step, handler, plan, action) in enumerate(prepared):
            try:
                record = self._dispatch(handler, plan, action, step, name)
            except InterruptedError:
                raise  # (a stop: the run's cleanup undoes every side, each its own proved inverse)
            except BaseException as error:
                self._roll_back(done)
                raise error
            done.append((step, handler, plan, action, record))
        return done[-1][4]

    def _roll_back(self, done):
        """The sides an impairment already made, put back each through its own proved inverse, in reverse order. One that
        cannot be proved quarantines (its hold stays); the original error is what the caller raises."""
        for step, handler, plan, action, record in reversed(done):
            with contextlib.suppress(InterruptedError):
                try:
                    self._undo_one(action)
                except Refusal:
                    pass  # (Unknown or Conflict: _undo_one quarantined, and the hold stays)

    # -- a send's end
    def _new_send(self, action):
        """A send of the action (its apply, or one undo), journalled with the state that comes before it."""
        send = {"token": os.urandom(16).hex(), "devices": [], "opened": {}}
        action.sends.append(send)
        return send

    def _journaller(self, send, required):
        def journal(name, place, daemon=None):
            if daemon is not None:  # (a daemon's launch, before it is sent: its seq, which names its unit)
                send.setdefault("daemons", {}).setdefault(name, []).append(daemon)
            elif place is None:
                if name not in send["devices"]:
                    send["devices"].append(name)
            else:
                send["opened"][name] = place
            self.sync(required)
        return journal

    def _ended(self, name, token, place, daemons=()):
        """What the box says of the send `token` on `name` (CHECK_SCRIPT): "ended", "running", "unknown", or None when it
        did not say (no answer, or not one of those). A Refusal for the deadline propagates: the settle is out of time.
        `daemons`: the seqs the journal holds as Runtime.daemon's launches on `name` (the check reads their units by their
        exact names)."""
        seqs = " ".join(str(seq) for seq in daemons)
        try:
            answer = self.rt.run(name, _own("sh", "-c", CHECK_SCRIPT, "ilai-check", send_token(token), PROC,
                                            send_place(place), seqs), CHECK_TIMEOUT, _engine=True)
        except InterruptedError:
            raise
        except Refusal as error:
            if error.code == "deadline":
                raise
            return None
        except Exception:
            return None
        said = answer.out.strip() if answer.status == 0 else ""
        return said.split()[0] if CHECK_ANSWER.fullmatch(said) else None

    def _settle(self, action, consume=True):
        """Every open send of the action is known to have ended on each device it reached: the box says `ended` (each
        command's exit is there and nothing carries the send), asked again every SETTLE_POLL seconds while it says
        `running`, within SETTLE_SECONDS. Until then nothing is decided by a read-back: a probe could read the box before
        the command has done what it does. Only `running` is asked again: a box that says `unknown`, a check that gets
        no reply, or one whose reply is not one of the three lines (missing, cut, malformed), is unknown at once and for
        good (R20-1 fix 5 Q2: no retry may turn it into `ended`). A device whose directory was never journalled had no
        command of the send. True when settled (each settled send leaves the journal, and then its directories the
        boxes); False when it is not known. A check-write's settle does not `consume`: it reads and never deletes, so the
        recovery whose journal holds the send (undo-write's) still finds its proof on the box; only an undo or a finish
        lets a send go, once its own journal has recorded that durably."""
        if not action.sends:
            return True
        if any(send.get("unknown") for send in action.sends):
            return False  # (an unknown send is final for the job: never asked again, whatever the box shows later)
        send = None
        try:
            with self.rt.budget(SETTLE_SECONDS):
                for send in list(action.sends):
                    for name in send["devices"]:
                        if name not in send["opened"]:
                            # (journalled, and its open's answer never came back: R20-1 fix 11 U4. The open may still be
                            # on its way, so no read lets the send go: it stays in the journal, unknown, and quarantines;
                            # VOID_SCRIPT only says what the box shows now, for the report. The send is marked unknown
                            # and the lease quarantined, durably, before that read: a stop or a deadline during it
                            # changes nothing: R20-1 fix 12 P1-c)
                            send["unknown"] = True
                            self.quarantine("%s: the reply of a send's open was lost, so the open may still land; keep "
                                            "the lease quarantined" % name)
                            self.quarantine("%s: the box shows %s now of the send whose open's reply was lost" % (
                                name, self._void(name, send["token"]) or "nothing readable"))
                            raise Unknown("send", "an open whose answer was lost")
                        while True:
                            said = self._ended(name, send["token"], send["opened"][name],
                                               send.get("daemons", {}).get(name, ()))
                            if said == "ended":
                                break
                            left = self.rt.remaining()
                            if said != "running" or left is None or left <= SETTLE_POLL:
                                raise Unknown("send", "not known to have ended")
                            self.clock.sleep(SETTLE_POLL)
                    if not consume:
                        continue
                    action.sends.remove(send)
                    self.sync(required=False)
                    if not self._unwritten:  # (the journal has let it go: its directories are no proof any more)
                        self._done(send)
        except Refusal:
            if send is not None and send in action.sends:
                send["unknown"] = True
                self.sync(required=False)
            return False
        return True

    def _void(self, name, token):
        """What the box shows of a journalled device of the send `token` that has no `opened` (VOID_SCRIPT, which reads
        only): "absent", "present" or "unknown base", or None when it did not say. For the report; it decides nothing.
        A Refusal for the deadline propagates."""
        try:
            answer = self.rt.run(name, _own("sh", "-c", VOID_SCRIPT, "ilai-void", send_token(token)), CHECK_TIMEOUT,
                                 _engine=True)
        except InterruptedError:
            raise
        except Refusal as error:
            if error.code == "deadline":
                raise
            return None
        except Exception:
            return None
        said = answer.out.strip() if answer.status == 0 else ""
        return said if said in ("absent", "present", "unknown base") else None

    def _done(self, send):
        """Remove a settled send's directories (a directory left by a failure here is no proof of anything: harmless)."""
        for name in sorted(send["opened"]):
            try:
                self.rt.run(name, _own("sh", "-c", DONE_SCRIPT, "ilai-done", send_token(send["token"]),
                                       send_place(send["opened"][name])), CHECK_TIMEOUT, _engine=True)
            except InterruptedError:
                raise
            except Exception:
                pass

    def _refused_or_quarantine(self, action, label, state):
        """A send whose marker the box refused, or whose journal could not be written, sent nothing more after it; what
        it sent before is not settled by a check (the box itself was not as the engine makes it): the action quarantines."""
        if state["refused"] is None:
            return
        for send in action.sends:
            send["unknown"] = True
        self._mark(action, "unknown")
        line = "%s: %s; keep the lease quarantined" % (label, state["refused"])
        self.quarantine(line)
        raise Unknown("send", line)

    def _settled_or_quarantine(self, action, label):
        if self._settle(action):
            return
        self._mark(action, "unknown")
        line = "%s sent a command that is not known to have ended on the box; keep the lease quarantined" % label
        self.quarantine(line)
        raise Unknown("send", line)

    def _fits(self, plan, row, declaration):
        """The job's private records and its recovery record stay inside what the runner will write, with this step in
        them: or the step is refused, before anything is read for it or sent."""
        private = sum(_bytes(a.plan.private) for a in self.actions) + _bytes(plan.private)
        if private > private_limit(self.host):
            raise Refusal("size", "the private records of this job would be over their %d bytes" % private_limit(self.host))
        record = dict(plan.record(), kind=plan.kind, spec=declaration, sends=[])
        sends = 2 * _bytes({"token": "0" * 32, "devices": plan.devices,  # (at most two open: the last settles first)
                            "opened": {name: "%d:%d" % (2 ** 64, 2 ** 64) for name in plan.devices}, "unknown": True})
        total = _bytes(recovery_view(self.receipt)) + _bytes(row) + _bytes(record) + sends + 128
        if total > recovery_limit(self.host):
            raise Refusal("size", "the device receipt of this job would be over its %d bytes" % recovery_limit(self.host))

    HOLD_TRIES = 3

    def _hold_write(self, write, line):
        """A write to the lease's hold store, tried HOLD_TRIES times. One that never lands is no restore: the holds on disk
        would refuse the lease's next transaction, so the testbed is quarantined (never a stop). True when it landed."""
        for _ in range(self.HOLD_TRIES):
            try:
                write()
                return True
            except InterruptedError:
                raise
            except Exception:
                continue
        self._unreleased = True
        self.quarantine(line)
        return False

    def _release(self, action):
        """Give the interfaces of an action that is undone back to the lease."""
        if self.holds is None or not action.plan.holds:
            return True
        return self._hold_write(lambda: self.holds.release(self.job, self.receipt["origin"], action.n),
                                "the interfaces of action %d could not be given back to the lease; keep the lease "
                                "quarantined" % action.n)

    def _release_stale(self):
        """Once every action of this transaction is undone and proved: whatever it still holds on the lease is a hold with no
        live action (a kill between the hold and the plan, or between `undone` and the release)."""
        if self.holds is None:
            return True
        live = {a.n for a in self.actions if a.state != "undone"}
        return self._hold_write(lambda: self.holds.release_stale(self.job, self.receipt["origin"], live),
                                "the stale holds of this job could not be given back to the lease; keep the lease quarantined")

    def _record(self, step, name, plan, answer):
        """The measurement of a traffic step (D2): its fields as the handler read them, completed only when it says so and
        every part of it is in bounds (a count, a length, a magnitude, an exit status of a process). A measurement out of
        bounds is not a measurement: the record is `completed: false` with nothing in it -- and, when the handler named
        one (T7: an answer that is no measurement says why, so an absent number and an invalid one are never the same
        thing), with that reason as `reason`, a bounded name and no free text."""
        answer = answer if isinstance(answer, dict) else {}
        fields, code = answer.get("fields"), answer.get("exit_code")
        ok = (isinstance(fields, dict) and len(fields) <= FIELD_COUNT and all(
            isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,%d}" % (PUBLIC_KEY - 1), k) and (
                isinstance(v, bool) or (isinstance(v, int) and abs(v) <= SAFE_INTEGER)
                or (isinstance(v, float) and math.isfinite(v) and abs(v) <= PUBLIC_NUMBER)
                or (isinstance(v, str) and len(v) <= FIELD_STRING and v.isprintable()))
            for k, v in fields.items()) and _bytes(fields) <= FIELDS_BYTES
              and type(code) is int and 0 <= code <= 255)
        far = answer.get("to")
        record = {"name": name or "traffic", "tool": step.spec["tool"], "from": self.rt.device(step.spec["from"]),
                  "to": (far if isinstance(far, str) and TARGET_NAME.fullmatch(far)
                         else step.spec["to"]["address"] if isinstance(step.spec["to"], dict) else self.rt.device(step.spec["to"])),
                  "completed": ok and answer.get("completed") is True, "exit_code": None, "fields": {}}
        if record["completed"]:
            record.update(exit_code=code, fields=dict(fields))
            if _bytes(recovery_view(self.receipt)) + _bytes(record) + 128 > recovery_limit(self.host):
                record.update(completed=False, exit_code=None, fields={})  # (no room: not a measurement, as one out of bounds)
        reason = answer.get("reason")
        if not record["completed"] and isinstance(reason, str) and REASON.fullmatch(reason):
            record["reason"] = reason
        self.receipt["traffic"].append(record)
        self.sync(required=False)
        return record

    def _probe(self, action):
        try:
            with self.rt.budget(HANDLER_SECONDS):
                with self.rt.reading():
                    seen = action.handler.probe(self.rt, action.plan)
        except InterruptedError:
            raise
        except Exception:
            return "unknown"
        return seen if seen in PROBES else "unknown"

    def _publish(self, handler, action, answer):
        """F10: the members a handler publishes of its own read-back into its receipt row, each in the grammar PUBLISHED
        names for its kind and no other: a member out of shape is dropped (never a receipt the runner's own writer could
        refuse), and what would put the receipt over its limit is dropped with a line saying so. It runs inside rt.reading:
        a handler's `published` may read the box, and never send a change.

        F31 (a): it returns the members THIS call wrote fresh. A member an earlier pass left in the row is not this pass's
        proof, and a read that raised or did not fit wrote none -- which is what a row whose `undone` needs a positive
        restore proof is held to (`_proved_restore`)."""
        names = PUBLISHED.get(action.plan.kind)
        if not names:
            return {}
        try:
            with self.rt.budget(HANDLER_SECONDS):
                with self.rt.reading():
                    found = handler.published(self.rt, action.plan, answer)
        except InterruptedError:
            raise
        except Exception:
            found = None
        if not isinstance(found, dict):
            return {}
        written = {}
        for name in names:
            if name in found and _published_ok(name, found[name]):
                action.row[name] = copy.deepcopy(found[name])
                written[name] = copy.deepcopy(found[name])
        if not written:
            return {}
        # (a receipt over its limit is one the runner refuses to write, so what does not fit is dropped and said: the
        # edges first -- they are the big member and they are evidence, never a proof -- and the summary after them. The
        # read-back that follows still decides the step.)
        dropped = False
        for name in ("edges", "interrupted", "restored"):
            if name not in names or _bytes(recovery_view(self.receipt)) <= recovery_limit(self.host):
                continue
            action.row.pop(name, None)
            written.pop(name, None)
            dropped = True
        if dropped:
            line = "action %d (%s on %s): what its read-back published did not fit the receipt" % (
                action.n, action.plan.kind, action.plan.device)
            if line not in self.receipt["errors"] and len(self.receipt["errors"]) < JOURNAL_LINES:
                self.receipt["errors"].append(line)
        return written

    # -- undo
    def undo_all(self):
        """Every action undone, last first, each read back; then every touched client's or router's fingerprint against
        its first. True when all of it is proved; otherwise the testbed is quarantined (QR1/QR5), and the actions that
        could be put back were."""
        proved = self._carried_or_quarantine()
        for action in reversed(self.actions):
            try:
                self._undo(action)
            except Refusal:
                proved = False  # (Unknown or Conflict: _undo quarantined)
        for name, row in sorted(self.receipt["fingerprints"].items()):
            if row.get("after") is None and all(a.state == "undone" for a in self.actions if name in a.plan.devices):
                proved = self._compare(name, row, put=True) and proved
        # (a journal that could not be written holds the lease whatever the box shows; so does a hold not given back)
        proved = proved and not self._unwritten and not self._unreleased
        if proved:
            proved = self._release_stale()
        return proved

    def _compare(self, name, row, put):
        with self._own_sessions():
            return self._compare_one(name, row, put)

    def _compare_one(self, name, row, put):
        try:
            sha = self._fingerprint(name)
        except InterruptedError:
            raise
        except Exception:
            sha = None
        if put:
            row["after"] = sha
        if sha is None:
            self.receipt_unknown("fingerprint")  # (not read: unknown, and final for every later recovery of the receipt)
        if sha is None or sha != row.get("before"):
            self.quarantine("%s differs from its first fingerprint%s; keep the lease quarantined" % (
                name, "" if sha is not None else " (it could not be read)"))
            return False
        if put:
            self.sync(required=False)
        return True

    def _undo(self, action):
        with self._own_sessions():
            return self._undo_one(action)

    def _reprove(self, action, label):
        """F25 (a): a row an EARLIER pass marked `undone` is not skipped -- the box is read once more (read only: nothing
        is sent), and a change that no longer reads back as undone (or ended), or whose handler's own fresh proof says the
        interface is not back, quarantines the lease: the row's `undone` is only ever as good as the last proof of it. A
        handler whose read-back publishes `restored` is the one with a proof to re-take (a link cycle's admin AND carrier
        on the pinned ifindex); the others have none, and are left as their own last read-back left them.

        F31 (a): and a row of that kind is re-proved whether or not the receipt HAS a `restored` to look at -- a receipt
        with no room for the proof, or one written before it, has no proof at all, and that is not the same thing as a
        row with nothing to prove. The fresh proof is the answer, never the one already in the row."""
        if not _restored_proof(action):
            return  # (no restore proof is ever published for this row: its own last read-back is all it has)
        seen = self._probe(action)
        fresh = self._publish(action.handler, action, None)  # (the FRESH proof, read now: admin, carrier, pinned ifindex)
        if seen in ("undone", "ended") and fresh.get("restored") is True:
            return
        self._mark(action, "unknown", undone=False)
        line = "%s was undone by an earlier pass and no longer reads back as undone; keep the lease quarantined" % label
        self.quarantine(line)
        raise Unknown("readback", line)

    def _proved_restore(self, action, label, fresh):
        """F31 (a): a row whose restore the handler publishes (`_restored_proof`) is `undone` only on a FRESH positive proof
        of it. The device fingerprint is not that proof: a carrier is one of its volatile flags, so a port that lost its
        carrier differs in nothing the fingerprint reads. A publication whose own read timed out, one the receipt had no
        room for, and one an EARLIER pass wrote are all no proof this pass took -- so anything but a fresh `True`
        quarantines, and never `undone` on a reading nobody took."""
        if not _restored_proof(action) or fresh.get("restored") is True:
            return
        self._mark(action, "unknown", undone=False)
        line = "%s was not proved back: its own fresh read of the interface is %s; keep the lease quarantined" % (
            label, "not restored" if fresh.get("restored") is False else "no answer")
        self.quarantine(line)
        raise Unknown("readback", line)

    def _contradicted(self, action, label, seen):
        """F25 (a): the handler's `published` members are read from the box AFTER the read-back that decided the step
        (`_publish`), and one of them is the handler's own fresh proof of the restore. A row that says the interface is not
        back while the read-back says the change is undone (or ended) is two reads of one box that disagree -- so neither is
        a restore: quarantine, and never `undone` (on a gateway the fingerprint is its qdiscs alone, and nothing else would
        ever catch it)."""
        if "restored" not in PUBLISHED.get(action.plan.kind, ()) or seen not in ("undone", "ended"):
            return
        if action.row.get("restored") is not False:
            return
        self._mark(action, "unknown", undone=False)
        line = "%s reads back as %s and its own fresh proof says it is not back; keep the lease quarantined" % (label, seen)
        self.quarantine(line)
        raise Unknown("readback", line)

    def _undo_one(self, action):
        n, label = action.n, "action %d (%s on %s)" % (action.n, action.plan.kind, action.plan.device)
        if action.state == "undone":
            self._reprove(action, label)  # (F25 (a): an earlier pass's `undone` is re-proved, read only, never taken)
            return
        if any(send.get("unknown") for send in action.sends):
            # A send that was not known to have ended is final for the job: no later pass (this job's cleanup, its own
            # managed-write undo, a recovery) settles it, reads it back, undoes it or gives back its hold, whatever the box
            # shows now. The lease stays quarantined until a person's Lab "free".
            self._mark(action, "unknown")
            line = "%s sent a command that was not known to have ended on the box; it is left as it is, for Lab's free" % label
            self.quarantine(line)
            raise Unknown("send", line)
        if action.state == "unknown":
            # So is an action whose read-back did not settle (R20-1 fix 5 Q2), with or without a send: no later pass reads
            # it again into "settled", and its hold stays, whatever the box shows now.
            line = "%s was not settled by its read-back; it is left as it is, for Lab's free" % label
            self.quarantine(line)
            raise Unknown("action", line)
        # Nothing is read before every command an earlier send left on the box has ended (a lost reply, a killed runner: the
        # change, or its inverse, may still be on its way).
        self._settled_or_quarantine(action, label)
        # The box is read before anything is sent, in every state (`applied` too): a send, or an earlier undo's, may or
        # may not have happened (a recovery that was killed after its inverse landed leaves the journal as it found it),
        # and an inverse is sent only to a change that is still there. A read-back decides; nothing is sent blindly.
        seen = self._probe(action)
        # (F12, F20/N10: what a handler publishes of its own record -- a link cycle's edges, whether its sequence was cut,
        # and whether the interface is back -- is written into this receipt's row from the read-back just taken, AFTER the
        # inverse this pass sent: a recovery that put the port back itself reports `restored: true`, never the state it
        # found before its own restore.)
        fresh = self._publish(action.handler, action, None)
        self._contradicted(action, label, seen)  # (F25 (a): a fresh proof that parts ways with the read-back)
        if seen in ("undone", "ended"):
            # (R32: `ended` is the change's own device-side lifetime having put it back -- a proved end, read now, not
            # a cached hash; the fingerprint comparison that follows is what proves the box is as it was.)
            self._proved_restore(action, label, fresh)  # (F31 (a): a cycle's restore, on this pass's own read)
            self._mark(action, "undone", undone=True, **({"ended": True} if seen == "ended" else {}))
            self._release(action)
            return
        if seen == "unknown" or action.state == "planned":
            self._mark(action, "unknown")
            line = "%s is not settled by its read-back; keep the lease quarantined" % label
            self.quarantine(line)
            raise Unknown("action", line)
        # The undo's send is journalled, durably, before anything of it is dispatched (as the apply's is): a write that
        # fails sends nothing, and quarantines (a kill after it then leaves the box as the journal says).
        send = self._new_send(action)
        previous = action.state
        try:
            self._mark(action, "undoing", required=True)
        except Refusal:
            action.sends.remove(send)
            action.row["state"] = previous
            line = "%s was not undone: the device journal could not be written before its inverse; keep the lease " \
                   "quarantined" % label
            self.quarantine(line)
            raise Unknown("journal", line) from None
        state = {"refused": None}
        failure = None
        try:
            with self.rt.budget(HANDLER_SECONDS):
                with self.rt.sending(send, action.plan.devices, self._journaller(send, required=True)) as state:
                    action.handler.undo(self.rt, action.plan)
        except InterruptedError:
            raise
        except Exception as error:
            failure = error  # (what the device shows decides, below, once the inverse has ended -- unless it is an Unknown)
        self._refused_or_quarantine(action, label, state)
        self._settled_or_quarantine(action, label)
        if isinstance(failure, Unknown):
            # (F35, NEW P0: the handler's undo could not READ something it must read -- a stop's read-back above all -- and
            # the old undo threw that away and read the box again, so a malformed stop read followed by a box that reported
            # both units gone became a proved restore. An `Unknown` is final: the send is settled (above), the row keeps it,
            # and the lease is quarantined -- never re-probed into a stop.)
            self._mark(action, "unknown", undone=False)
            line = "%s was not put back: %s; keep the lease quarantined" % (label, _reason(failure))
            self.quarantine(line)
            raise failure
        seen = self._probe(action)
        fresh = self._publish(action.handler, action, None)  # (the FINAL read-back: the inverse above is what this pass sent)
        self._contradicted(action, label, seen)  # (F25 (a): a fresh proof that parts ways with the read-back)
        if seen not in ("undone", "ended"):
            self._mark(action, "unknown", undone=False)
            line = "%s was not put back: its read-back %s; keep the lease quarantined" % (
                label, "differs" if seen == "applied" else "does not settle")
            self.quarantine(line)
            raise Conflict("undo", line) if seen == "applied" else Unknown("undo", line)
        self._proved_restore(action, label, fresh)  # (F31 (a): a cycle's restore, on this pass's own read)
        self._mark(action, "undone", undone=True)
        self._release(action)

    def finish(self):
        """Close the receipt: `restored` is true only when every action is undone and every fingerprint is its first."""
        pending = [a for a in self.actions if a.state != "undone"]
        if pending and not self.quarantined:
            self.quarantine("%d device action(s) were not put back; keep the lease quarantined" % len(pending))
        self.receipt["restored"] = not pending and not self.quarantined and all(
            row.get("after") == row.get("before") and row.get("after") for row in self.receipt["fingerprints"].values())
        self.sync(required=False)
        if self.receipt["restored"] and not self._release_stale():  # (its holds still on disk: no restore; it quarantined)
            self.receipt["restored"] = False
            self.sync(required=False)
        if self.quarantined and self.receipt["restored"]:  # (the write that closes the receipt failed: nothing is proved)
            self.receipt["restored"] = False
            self.sync(required=False)
        return self.receipt["restored"]

    def verify(self):
        """check-write: prove without writing to a device that every action reads back as undone and every client or
        router has its first fingerprint. True when it does."""
        proved = self._carried_or_quarantine()
        for action in self.actions:
            final = action.state == "unknown" or any(send.get("unknown") for send in action.sends)
            with self._own_sessions():
                seen = "unsettled" if final else self._probe(action) if self._settle(action, consume=False) else "unsettled"
                # (F20, N10: check-write publishes the record's own evidence too -- the edges a killed sequence
                # checkpointed, and whether the interface is back, from the read it just took -- so the phase that proves
                # a run reports what the run did, not only the state the box is in.)
                fresh = self._publish(action.handler, action, None)
                if _restored_proof(action) and fresh.get("restored") is not True:
                    # (F25 (a): its own fresh proof contradicts the read-back -- or there is none at all (F31 (a): a read
                    # that failed, or a receipt with no room for it): nothing is identified either way)
                    seen = "unknown"
            gone = seen in ("undone", "ended")  # (R32: a lifetime that put the change back is undone too)
            action.row["readback"]["undone"] = gone
            if gone:
                action.row["state"] = "undone"  # (this receipt says what the box shows now)
            else:
                if seen == "unknown":  # (a read-back that cannot tell: unknown, and final for the later phases too)
                    action.row["state"] = "unknown"
                self.quarantine("action %d (%s on %s) reads back as %s, not undone; keep the lease quarantined" % (
                    action.n, action.plan.kind, action.plan.device, "applied" if seen == "applied" else "unsettled"))
                proved = False
        for name, row in sorted(self.receipt["fingerprints"].items()):
            proved = self._compare(name, row, put=True) and proved
        return proved


def _reason(error):
    """A refusal's own message, without the `ILAI: ` prefix a receipt's free text never carries."""
    text = str(error)
    return text.split("ILAI: ", 1)[-1] if text.startswith("ILAI: ") else text


def recovery_view(receipt):
    """The private recovery record's copy of a receipt: the same, without the engine's free text, with the exact private
    records of its actions, and whether it quarantined."""
    view = {key: copy.deepcopy(value) for key, value in receipt.items() if key not in ("errors", "quarantine")}
    private = _PRIVATE.get(receipt.get("job"), {})
    return {"receipt": view, "quarantined": bool(receipt.get("quarantine")),
            "private": {str(n): copy.deepcopy(record) for n, record in sorted(private.items())}}


def _bound_to_holds(txn):
    """R20-3b 2: a recovery record is the runner's own 0600 file, and still never trusted alone. The lease's hold store
    (another file, written as each hold was taken) names the holder of every interface an action holds: (job, transaction,
    n). Each action of the record is taken only while the store gives exactly it exactly the holds its record names, or,
    once it is undone, nothing (its holds given back). Else the record names what its action never held (another
    interface, another router of the lease): a Refusal before anything is read or sent, the lease's holds kept."""
    with txn.holds._locked():
        held = txn.holds._read()
    for action in txn.actions:
        want = {"%s/%s" % tuple(hold) for hold in action.plan.holds}
        given = {key for key, row in held.items()
                 if (row["job"], row["origin"], row["n"]) == (txn.job, txn.receipt["origin"], action.n)}
        if given == want or (action.state == "undone" and not given):
            continue
        raise Refusal("holds", "action %d's recovery record names holds the lease's hold store does not give it; nothing "
                               "was sent; keep the lease quarantined" % action.n)


def _bound_to_receipt(txn):
    """F20 (N6): a recovery's private record is bound to the RECEIPT it is published with -- two parts of one runner's own
    journal, and neither trusted alone. For every action: the public members the record carries are the row's (its device,
    its interface, the admin state and carrier it was found in), the kind and the device are the row's, and the step's own
    declaration is the row's `params`, member for member. A record whose `before` was rewritten -- the carrier of an
    admin-up port turned to false, so that a box with no carrier reads back as "the state it was found in" -- parts ways
    with the row published beside it, and a sequence that was rewritten parts ways with its `params`: both are a Refusal
    before anything is read or sent.

    F25 (N6/L5): the record's OWN operands are the declaration's too, by the handler's own rule (`ActionHandler.receipt`):
    a private `up_s: 1` turned to 2 while the declaration and the row's `params` still say 1 passed every check above,
    because the declaration was only ever compared with `params`. And the record's identity (`ifindex`) is a public member
    now, so it is the row's as every other preimage member is."""
    for action in txn.actions:
        row, record = action.row, action.plan.record()
        published = record.get("public")
        declared = action.declaration.get(row["kind"], {}) if isinstance(action.declaration, dict) else None
        if (not isinstance(published, dict) or not isinstance(row.get("params"), dict)
                or action.plan.kind != row.get("kind") or action.plan.device != row.get("device")
                or any(name not in row or row[name] != value for name, value in published.items())
                or params_of(row["kind"], declared if isinstance(declared, dict) else {}) != row["params"]
                # (F26/N6: a private record that carries its step's own operands must carry the DECLARATION's, member for
                # member. The two are one journal's halves: a `private.spec` rewritten alone -- a longer flow, with the
                # longer bound to match -- parts ways with the declaration the receipt row publishes, and the recovery
                # would act on numbers no step of this receipt ever declared.)
                or (isinstance(action.plan.private, dict) and "spec" in action.plan.private
                    and action.plan.private["spec"] != action.declaration.get(action.plan.kind))
                # (F25/N6: and the handler's own part of the receipt: a link step's operands, identity and sequence.)
                or not action.handler.receipt(action.plan, declared)):
            raise Refusal("receipt", "action %d's recovery record is not the one its receipt row publishes; nothing was "
                                     "sent; keep the lease quarantined" % action.n)


def resume(host, config, view):
    """The Transaction of a recovery view (undo-write, check-write): its actions with their handlers and private records,
    its fingerprints as the first change found them. A view out of shape, or one of another job, lease or fence, is a
    Refusal."""
    try:
        receipt, private = view["receipt"], view["private"]
        rows = receipt["actions"]
        same = (receipt["job"], receipt["lease"], receipt["fence"]) == (config["job"], config["lease"], config["fence"])
        if (not isinstance(rows, list) or not isinstance(private, dict) or not isinstance(receipt["fingerprints"], dict)
                or not same or not isinstance(receipt.get("origin"), str) or not ORIGIN.fullmatch(receipt["origin"])
                or sorted(private) != sorted(str(row["n"]) for row in rows)
                or [row["n"] for row in rows] != list(range(1, len(rows) + 1))
                or not all(row["state"] in STATES and row["kind"] in ACTION_KINDS for row in rows)):
            raise ValueError()
        txn = Transaction(host, config)
        txn.receipt = copy.deepcopy(receipt)
        txn.rt.origin = txn.receipt["origin"]  # (F19/F20: a recovery names and proves the units of the transaction that made them)
        txn.receipt.setdefault("errors", [])
        txn.quarantined = bool(view.get("quarantined"))
        # R32 (D25B-02): a recovery proves the box by the readings IT takes, never by a hash an earlier phase wrote. A
        # fingerprint's `after` recorded by an undo that was killed after its inverse landed would otherwise be trusted
        # for a box that has changed since (a leftover qdisc, a watchdog unit, another writer), and a restore that was
        # never read would be called proved. Dropping it makes undo_all read every fingerprint again and compare it.
        for row in txn.receipt.get("fingerprints", {}).values():
            if isinstance(row, dict):
                row.pop("after", None)
        for row in txn.receipt["actions"]:
            record = private[str(row["n"])]
            handler = _dispatch(row["kind"])
            if handler is None:
                raise Refusal("action", "this runner has no %s action installed to undo action %d" % (row["kind"], row["n"]))
            plan = ActionPlan(row["n"], row["kind"], record)
            sends = record.get("sends", [])
            if not isinstance(sends, list) or len(sends) > 2 or not all(
                    isinstance(send, dict) and set(send) - {"unknown", "daemons"} == {"token", "devices", "opened"}
                    and _daemon_seqs(send.get("daemons", {}), send["devices"])
                    and send.get("unknown", True) is True and isinstance(send["token"], str)
                    and SEND_TOKEN.fullmatch(send["token"]) and isinstance(send["devices"], list)
                    and all(name in plan.devices for name in send["devices"]) and isinstance(send["opened"], dict)
                    and all(name in send["devices"] and isinstance(place, str) and SEND_PLACE.fullmatch(place)
                            for name, place in send["opened"].items()) for send in sends):
                raise ValueError()
            txn.actions.append(_Action(handler, plan, row, record.get("spec", {}).get(row["kind"]), record.get("spec"),
                                       copy.deepcopy(sends)))
        txn._ledgered = set(txn._found_unknowns())  # (the view's unknowns came from a journal or the ledger already)
        _bound_to_receipt(txn)  # (F20, N6: the record and the row it is published with are one journal's two parts)
        if txn.holds is not None:
            _bound_to_holds(txn)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        if isinstance(error, Refusal):
            raise
        raise Refusal("receipt", "the device receipt is not one of this lease, fence and job") from None
    return txn


# ---- device-read: kinds, pairs and fingerprints, read-only (D5) ----
TOOL_READS = tuple((tool, fixed(command)) for tool, command in (
    ("iperf3", "iperf3 --version 2>&1 | head -n 1"), ("ip", "ip -V 2>&1 | head -n 1"),
    ("tc", "tc -V 2>&1 | head -n 1"), ("systemd-run", "systemd-run --version 2>&1 | head -n 1")))
ADDR_READ, QDISC_READ = fixed("ip -j addr"), fixed("tc -j qdisc show")
_NOT_FOUND = re.compile(r"not found|no such file|command not found", re.I)


def read_device(rt, name, qe=None):
    """What one device is, read without a change: its context kind against QE's (`qe`: {type, role}), each interface
    the context names against the box, its default root qdiscs, the versions of the tools the actions use (the L0
    settle of §7.5) and, for a client or router, its fingerprint. A gateway's row holds its kind alone: its restore is
    its own flow."""
    with rt.budget(DEVICE_READ_ONE_SECONDS):
        return _read_device(rt, name, qe)


def _read_device(rt, name, qe):
    device = rt.ctx.devices[name]
    row = {"kind": device.kind, "connection": device.connection, "qe_kind": None, "kind_ok": None}
    if qe is not None:
        row["qe_kind"] = kind_from_qe(qe.get("type"), qe.get("role"), device.kind == "management_router")
        # (the same family: a core router and the management router are one family, told apart by the port QE reaches
        # them on, which only Lab's topology knows)
        row["kind_ok"] = next((f for f, kinds in FAMILIES.items() if row["qe_kind"] in kinds), None) == device.family
    if device.family not in ("client", "router"):
        return row
    live = {entry["ifname"]: entry for entry in json.loads(rt.read(name, ADDR_READ))}
    qdiscs = {}
    for entry in json.loads(rt.read(name, QDISC_READ)):
        if entry.get("root") is True:  # (a child qdisc is no interface's root)
            qdiscs[entry.get("dev")] = entry.get("kind")
    interfaces, mismatches = {}, []
    for iface, (link, address) in sorted(device.interfaces.items()):
        found = live.get(iface)
        have = sorted("%s/%s" % (i["local"], i["prefixlen"]) for i in (found or {}).get("addr_info", []) if i.get("family") == "inet")
        match = found is not None and (address is None or address in have)
        interfaces[iface] = {"present": found is not None, "link": link, "addresses": have, "expected": address,
                             "management": iface in device.management, "match": match}
        if not match:
            mismatches.append("%s: %s" % (iface, "absent" if found is None else "address %s is not there" % address))
    row.update(interfaces=interfaces, mismatches=mismatches, qdisc_roots={k: v for k, v in sorted(qdiscs.items())})
    tools = {}
    for tool, command in TOOL_READS:
        answer = rt.run(name, command, 15)
        text = answer.out.strip().splitlines()[0][:200] if answer.out.strip() else ""
        tools[tool] = None if not text or _NOT_FOUND.search(text) else text
    row["tools"] = tools
    row["preflight"] = preflight(rt, name, sorted(device.interfaces))
    row["fingerprint"] = fingerprint(lambda command, timeout: rt.run(name, command, timeout))[0]
    return row


PREFLIGHT_PID1 = "systemd"
# (R31, the operator's decision: these testbeds are for testing and are isolated. The cgroup mode is PUBLISHED and
# refuses nothing: what the gate is for is containment, and the transient scope below is what proves it -- on the images
# whose cgroup is v1 (tmpfs: systemd 237, Ubuntu 18.04) that scope runs and settles as it does anywhere else.)
PREFLIGHT_CGROUP = {"cgroup2fs": "cgroup v2", "tmpfs": "cgroup v1 (hybrid)"}
PREFLIGHT_SCOPE = "ilai-preflight-"


def preflight(rt, name, interfaces):
    """What a live check needs to hold on a box before any write there (R20-1 fix 8 V5), read without a change, each part
    reported on its own with its `ok`, and `ok` when every part that gates a write holds (README: the preflight must pass
    before any write):
      root_qdisc  each named interface's ROOT qdisc (`tc -j qdisc show`: the row with `root: true`), None
                  where it cannot be read; ok when every one was read
      pid1        PID 1's name (/proc/1/comm); ok when it is systemd (a step's containment is a systemd scope)
      cgroup      the cgroup hierarchy (`stat -fc %T /sys/fs/cgroup`), published in words -- "cgroup v2", "cgroup v1
                  (hybrid)", or "unknown" when it cannot be read: informational, no part of `ok` (R31: the mode a box
                  runs says nothing about whether the runner can contain a step there; the scope below does)
      scope       a no-op scope (`systemd-run --scope --collect -- true`, a unit of its own name) that ran and settled:
                  its unit gone (`systemctl is-active` says inactive) once it has ended
    Every read is cut to PREFLIGHT_TIMEOUT and all of them to PREFLIGHT_BUDGET_SECONDS."""
    found = {}
    with rt.budget(PREFLIGHT_BUDGET_SECONDS):
        roots = {}
        # (one `tc -j qdisc show`, which these images answer in JSON: `tc -j qdisc show dev <if> root` gives TEXT on the
        # older iproute2 the images ship (iproute2-ss180129), which the preflight would then report as a null root)
        answer = rt.run(name, _own("tc", "-j", "qdisc", "show"), PREFLIGHT_TIMEOUT, _engine=True)
        seen = {}
        if answer.status == 0:
            try:
                for row in json.loads(answer.out):
                    if not isinstance(row, dict) or row.get("root") is not True:
                        continue  # (a child qdisc is no interface's root)
                    kind, dev = row.get("kind"), row.get("dev")
                    if isinstance(kind, str) and isinstance(dev, str):
                        seen[dev] = kind[:64]
            except (ValueError, TypeError, AttributeError):
                seen = {}
        for iface in interfaces:
            roots[iface] = seen.get(iface)
        found["root_qdisc"] = {"ok": all(kind is not None for kind in roots.values()), "interfaces": roots}
        answer = rt.run(name, _own("cat", "/proc/1/comm"), PREFLIGHT_TIMEOUT, _engine=True)
        comm = answer.out.strip()[:64] if answer.status == 0 and answer.out.strip() else None
        found["pid1"] = {"ok": comm == PREFLIGHT_PID1, "name": comm}
        answer = rt.run(name, _own("stat", "-fc", "%T", "/sys/fs/cgroup"), PREFLIGHT_TIMEOUT, _engine=True)
        mode = answer.out.strip()[:64] if answer.status == 0 and answer.out.strip() else None
        found["cgroup"] = {"mode": mode, "hierarchy": PREFLIGHT_CGROUP.get(mode, "unknown")}
        unit = PREFLIGHT_SCOPE + os.urandom(8).hex()
        ran = rt.run(name, _own("systemd-run", "--quiet", "--scope", "--collect", "--unit=" + unit, "--", "true"),
                     PREFLIGHT_TIMEOUT, _engine=True)
        settled = False
        if ran.status == 0:
            after = rt.run(name, _own("systemctl", "is-active", "--", unit + ".scope"), PREFLIGHT_TIMEOUT, _engine=True)
            settled = after.out.strip() == "inactive"
        found["scope"] = {"ok": ran.status == 0 and settled, "ran": ran.status == 0, "settled": settled}
    found["ok"] = all(found[part]["ok"] for part in ("root_qdisc", "pid1", "scope"))
    return found


_SEALED = True  # (every fixed command is made: R20-1 fix 10 T2)
