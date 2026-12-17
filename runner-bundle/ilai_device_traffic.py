"""Runner 26's `traffic` action (F9; F13 closed the review of it), beside the device engine (ilai_device_engine.py),
which loads this module and drives its handler. A `traffic` step is a sustained client flow from one device of the leased
testbed to an address of another, with the numbers it measured as its read-back (lab-agent-design.md §5.2, D2). Three
tools, and nothing else:

  iperf3  the client runs on the step's `from` device; the runner starts the SERVER on the far device as a process it
          owns, bound to that device's own address and to the one interface that holds it, in a transient unit of its own
          whose name carries the whole identity of
          the action -- the lease, its fence, the job, the action's number, its port and the TRANSACTION's own token
          (`ilai-traffic-<job>-<n>-<port>-<tag>`) -- under its own unit's runtime limit (`-p RuntimeMaxSec=`, so the
          unit's `MainPID` IS the server: F26), with its output sent nowhere, and with a device-side deadman armed first
          (a transient timer, `ilai-traffic-undo-...`, that stops the server when its lifetime is over, whether or not the
          runner is still alive). Both units carry the token as their
          description (`--description=`), and it is read back before the client starts: a name is not ownership (N1). One
          test per step: `streams` parallel streams, tcp or udp, up, down or both.
  ping    `ping -q -n -c <count> -i <interval> -s <size> -w <bound> -I <dev>` on the `from` device, to the far address
          (`-q`: the summary lines alone, so a `count` of 2000 is one bounded answer; `-I`: the DEVICE the checked route
          leaves by, so the socket is bound to the interface that was verified).
  curl    `curl -q --noproxy '*' -s -S -o /dev/null -w '<code>:<time>:<bytes>' --max-redirs 0 --max-time <seconds>
          --interface <dev>` on the `from` device, to the far address's url (`scheme://address[:port][/path]`): `-q` is
          its FIRST argument, so no `.curlrc` is read; no proxy of the box's environment answers for the target; no
          redirect is followed; `--interface` is the DEVICE the route was verified on; and the body is discarded on the
          box, so no file is made.

  plan   checks the operands against this module's own bounds (below), resolves the far end by ONE rule
         (`data_addresses`: a declared device's own interface, never its own management, never on a link that is any
         device's way into the testbed, never an address Lab reaches it by, and only an address the lease's own list holds
         -- a role's lowest such address, or an explicit `{"address": ...}` that is one of them), refuses a destination
         outside the testbed or one that is Lab's way in, verifies the EGRESS path on the `from` device
         (`ip -j route get <target>`: exactly one route, out of a data interface of that box and not a management one, not
         the interface the runner's own session arrives on, the interface of the target's own link where the source has
         one, and a `prefsrc` it MUST name that is that interface's own address -- a path that cannot be read, or that is
         not this, refuses the step), reads the BOUND flow's own path too (`ip -j route get <target> from <source>`: the
         route a source-policy rule answers for the address the client leaves from must select that very interface, or a
         bound client could leave by one nobody verified: T4), and, for iperf3, reads the box's own tool's version
         (`iperf3 --version`: `--bind-dev` is 3.12's, so a tool that cannot bind its socket to its device refuses the
         step), picks the first free port of this module's
         bounded range on the far device (a read of its listeners) and works out the lifetime the server and its deadman
         are given: min(the flow's own seconds, the lease's end less the time its undo needs). The interface the route
         leaves by and the source it named are kept: every sending end is bound to the device (ping `-I`, curl
         `--interface`) or to the source AND the device (iperf3 `-B <source> --bind-dev <dev>`: an address alone is moved
         by a policy route keyed on a port, T4/N4), the flow's own path is proved for its TUPLE where it has one
         (`ipproto tcp|udp dport <port>` for the client's connection, `sport <port>` for the server's replies; and for curl
         `ipproto tcp dport <port>`, the URL's own port -- libcurl binds the interface's ADDRESS when the kernel refuses
         `SO_BINDTODEVICE`, and an address binding is what a port rule moves), and the far
         end's own path back is checked for EVERY direction (an `up` test's replies come back too), from the address the
         server serves from and for its own tuple. T11 (runner 26 round 8): and a curl step's own interface must hold
         exactly ONE address of the destination's family, the source the route named (`ip -j addr show dev <iface>`):
         libcurl's fallback binds the FIRST of the family, so a second address on that interface is one whose own path was
         never verified, and the step is refused before the client runs. NEW P1 (runner 26 round 9): each `local` there is
         parsed as a BARE address of the entry's own family, and a mismatch names no field of the box's.
  apply  one journalled send: the egress path read again (its source AND its interface must still be the ones the step
         was planned on), the curl step's one address read again (T11), and
         for iperf3 the port read again, the server's own name read strictly FREE (a unit already there is never adopted),
         the deadman armed and read back as armed with its payload AND its description checked (an arm that failed armed
         nothing, so nothing of that name is stopped), the server started by its exact unit name and its listener proved --
         this action's own address and port, held by the unit's own `MainPID` (N5) -- then the client's own command
         (inside the send's scope, under `timeout`), then the server stopped (only while the box shows the unit runs THIS
         action's command and carries this transaction's token) and the deadman disarmed -- and the deadman only once the
         server is proved gone or its stop was taken (an exit status of 0 or 5): a stop the box refused leaves the
         watchdog ARMED, so the box still ends a listener the runner could not. Then the END is proved, by
         `probe`'s own verdict: a leftover that is this action's to end (its lifetime still armed, or its own server
         running with no lifetime left) is attempted once more through the owned inverse, and a read that FAILED is never
         retried into a proof (one cleanup decision is one read): a flow that cannot be proved over is
         Unknown -- the step quarantines, and no measurement is published for it. The measurement is the client's own output, parsed into D2's fixed set of
         numbers for the tool (one numeric schema per tool: a value outside its own domain is NO measurement), and an
         answer that is not the tool's is no measurement either (`completed: false`, no fields)
  probe  iperf3: `ended` once nothing of the action is left (its deadman will not fire -- its timer gone, or its stop
         service there and dead -- its server is gone, its listener is gone); `applied` while its lifetime is still armed
         -- the flow is in place, or it is armed for a server that is already gone: this action's to end, so a recovery's
         state, never a completed step (the handler declares `ended` as the one verdict that completes it); `unknown` for
         anything else
         (an unreadable unit, listener or timer, a listener that is not this action's server, a unit of this action's name
         that runs another command, or a server left with no lifetime to end it: the engine quarantines). ping and curl
         leave nothing behind: their commands run in the send's own scope, which the send's check proves empty before any
         read-back, and the clients' fingerprints prove the boxes as they were
  undo   iperf3: the server's unit stopped only while its payload is this action's own (`systemctl cat`'s `ExecStart=`,
         compared with the command the runner started) AND its description is this transaction's token, then the deadman
         stopped -- only while the box proves it is this transaction's -- and read back as stopped; ping and curl have no
         inverse (nothing of them is on a box). The cleanup is `_take_off` for every caller: a failure that is no verdict
         of this module's (a lost reply, `SSH_COMPLETION_UNKNOWN`, a session's deadline) is an `Unknown` kept on the plan,
         a cancellation is re-raised, and the deadman is not taken off while the server is unproved.

Every read is strict (F11's one unit primitive, this module's own grammars and the engine's one consistency rule): a
service or a timer is `unit_state`'s answer or nothing (a unit the box does not have is never `active`, and a
`.service`'s description, result and main PID are read with its state, by the same one read), `ss -H -ltun`'s and
`ss -H -ltnp`'s listings are ss's own
lines or nothing, and a read that failed or answered something else is UNKNOWN -- never `gone`, never an empty set of
ports, never a baseline (a reply that never came included: the `ss` reads are reads like the units' are). And the
ownership checks a cleanup makes are reads of that kind: a payload or a description the box did not answer is an
`Unknown` kept on the plan, and only a read that PROVES another command or another transaction's token refuses.

Bounds (this module's own, checked again whatever parsed the step, a recovery record's included):
`seconds` iperf3 1 to 120 and curl 1 to 60 (the grammar's), ping's `count` 1 to 2000 and `interval_ms` 200 to 1000,
`size` 16 to 1472 bytes, iperf3's `streams` 1 to 8, `length` 64 to 1460 and `rate_mbps` 0.1 to 1000 (udp only), `scheme`
http or https, `port` 1 to 65535 (curl only), and the iperf3 server's port only ever one of this module's own range
(5201 to 5299: above 1024 and under EPHEMERAL_PORT, so the kernel never hands it to a client of its own, and the runner
never takes a port a testbed's own service could hold) -- ONE validator (`_port`), which planning chooses a port with and
a recovery record must still hold. A port in use on the far device refuses the step before anything is started, and one
traffic step per (far device, port) at a time: the port is held for the lease (G3) as `iperf3-<port>`, so a second step
-- of this run, of a later one, of a held action -- is refused `busy` before a device is read. A recovery record is
checked again as the step was: its source role must still be the box the step ran on, and an iperf3 far end a client of
the lease.

Safety (the B rules, unchanged): a destination is only a DATA address of a device of the leased testbed -- ONE validator
for both forms of a target (`data_addresses`): never the hypervisor's or the console host's: code `hypervisor`, never a
management address or one on a link that is a device's way in: code `management`, never an address that is no device's own
or one the lease's own list does not hold: code `address`; and the source's own path to it must leave by a data interface,
from a source the route names and that interface owns, and never by the interface the device answers the runner's own
session on (code `route` or `management`). The flow's OWN path -- looked up from the address the sending end is bound to --
must leave by that same interface -- and, for an iperf3 flow, whose socket is bound to an address and not to a device on
its own, and for a curl flow, whose device binding libcurl falls back to an ADDRESS binding when the kernel refuses it, for
its own TUPLE (`ipproto tcp|udp dport|sport <port>`: a policy route can answer by port). Every sending end is
bound to that device or that source (`-I <dev>`, `--interface <dev>`, `-B <source> --bind-dev <dev>`), and the far end's
path back is checked for every direction. An iperf3 server is started only on a device of the lease, bound to that
device's own address (`-B`) and to the one interface that holds it (`--bind-dev`), so it listens nowhere else; no command
of either side is
free text (every one is built with
`engine.argv` and is one of the engine's fixed templates, and every one is sent inside a send the engine journals before
it); and nothing outlives the step -- the client is under `timeout`, the server is under its unit's own runtime limit
(`-p RuntimeMaxSec=`) AND a device-side deadman, and the read-back proves both gone, with no listener left and no file
made.

What a step leaves in the receipt is numbers: `{name, tool, from, to, completed, exit_code, fields}` -- and `reason`, a
bounded name, on an incomplete one -- `fields` being the tool's own (D2's `TRAFFIC_RECORDS`). No output of a tool reaches
the receipt, the journal or a log -- not a line of it.
"""
import hashlib
import ipaddress
import json
import re

import ilai_device_engine as engine

TIMEOUT = 30  # (one read, or one control command: the engine cuts it to the handler's budget)
# The iperf3 server's own range: above 1024 and under EPHEMERAL_PORT (32768), so the kernel never hands one of these to a
# client of its own, and narrow enough that a testbed's own services are not in it (iperf3's own default, 5201, is the
# first). A port is never a member of a step: the runner picks it, reads it free on the far device and holds it. T9: the
# range is written ONCE, in the engine (`TRAFFIC_PORT_RANGE`), which the fixed templates' own port pattern is built from:
# this module's one validator and the templates cannot drift apart.
PORT_RANGE = engine.TRAFFIC_PORT_RANGE
# The bounds of this module's own (the grammar's, checked again here whatever parsed the step).
SECONDS = {"iperf3": (1, 120), "curl": (1, 60)}
COUNT = (1, 2000)
INTERVAL_MS = (200, 1000)
SIZE = (16, 1472)
STREAMS = (1, 8)
LENGTH = (64, 1460)
RATE_MBPS = (0.1, 1000)
SCHEMES = ("http", "https")
CLIENT_PORT = (1, 65535)
DEFAULT_INTERVAL_MS = engine.PING_INTERVAL_DEFAULT_MS
# (T4/N4, F28: iperf3's `--bind-dev` -- the option that binds a SOCKET to an INTERFACE (SO_BINDTODEVICE), which an address
# (`-B`) alone does not -- is 3.12's. The box's own version is read before a step is planned, and a tool that cannot bind
# its device (or whose version cannot be read) refuses the step: a flow nobody could bind is never sent on its address
# binding alone.)
IPERF_VERSION = re.compile(r"iperf ([0-9]{1,2})\.([0-9]{1,3})")
BIND_DEV_VERSION = (3, 12)
CLIENT_MARGIN = 10  # (seconds a client's own command is given over the flow's own: its login and its report)
SERVER_MARGIN = 15  # (seconds the server outlives the client's bound: the client's own end is what stops it, usually)
PING_MARGIN = 10  # (a ping's own `-w` deadline over its declared count x interval)
# (NEW P1, runner 26 round 7: the seconds the box's own `timeout` is given OVER a ping's `-w` deadline. The two used to be
# ONE number, and the wrapper starts a few milliseconds before ping does -- so on a silent blackhole the wrapper killed ping
# just before its own deadline and the summary (the record) was never printed. A separate slack is what lets the tool report
# what it measured before the box ends it.)
PING_REPORT = 5
LISTEN_WAIT = (1, 20)  # (seconds between two reads of a server's own listener while it comes up, and how many)
DEADMAN_SECONDS = 86400  # (the longest a deadman may be armed for; the flow's 120 s is far under it)
# The unit names this action's server and its deadman are, and the prefixes are this module's own: never an impairment's,
# never a link cycle's. A name carries the whole identity of the action (`unit_of`: the lease, its fence, the job, the
# action's number and its port, the last as a digest), so a recovery of that action names the very unit it started -- and
# no other action's, of this job or of any other run of that name.
UNIT_PREFIX = "ilai-traffic-"
UNDO_PREFIX = "ilai-traffic-undo-"
# (N1: the description both units are made with -- the transaction's own token -- and the token's own grammar (the
# engine's `origin`: 16 hex characters, one per transaction). It is what a read-back proves a unit of this action's name
# by, so a unit someone else made under that name is never taken for this action's.)
DESCRIPTION_PREFIX = "ilai-traffic-"
TOKEN = re.compile(r"[a-f0-9]{16}")
UNIT = re.compile(r"ilai-traffic-[A-Za-z0-9_.:-]{1,90}")
UNDO = re.compile(r"ilai-traffic-undo-[A-Za-z0-9_.:-]{1,90}")
# What each tool's record holds (D2, §5.2: the engine's own TRAFFIC_RECORDS), for the manifest and for what apply returns.
FIELDS = {"iperf3": ("throughput_mbps", "sent_bytes", "received_bytes", "seconds", "retransmits", "loss_pct", "jitter_ms"),
          "ping": ("transmitted", "received", "loss_pct", "rtt_min_ms", "rtt_avg_ms", "rtt_max_ms", "rtt_mdev_ms"),
          "curl": ("http_code", "time_total_ms", "bytes")}
REQUIRED = {"iperf3": ("proto", "seconds"), "ping": ("count",), "curl": ("scheme", "seconds")}
MEMBERS = {"iperf3": ("tool", "from", "to", "proto", "seconds", "rate_mbps", "streams", "direction", "length", "segment"),
           "ping": ("tool", "from", "to", "count", "interval_ms", "size", "segment"),
           "curl": ("tool", "from", "to", "scheme", "port", "path", "seconds", "segment")}
TOOLS = ("iperf3", "ping", "curl")
PRIVATE_MEMBERS = ("spec", "address", "to", "port", "unit", "deadman", "bound", "source", "dev", "far_dev",
                   "description")
# The commands a step of each tool runs, by executable -- what `--check-recipe` prints of it offline (never a value): the
# engine's own list, which the manifest and the offline classification read.
COMMANDS = engine.TRAFFIC_COMMANDS
CURL_FORMAT = "%{http_code}:%{time_total}:%{size_download}"


def _refuse(code, message):
    raise engine.Refusal(code, "traffic: %s; nothing was sent" % message)


def _real(value):
    """A number a finite float holds (engine.finite_number: never a bool, nan, an infinity or an int too large for a float)."""
    return engine.finite_number(value)


def _port(value):
    """The ONE port validator (T9): a whole number of this module's own range. Planning chooses a port with it, and a
    recovery record must still hold one of its ports -- one rule, so a record of 5200 (which the old private regex
    `52[0-9]{2}` took) is refused rather than acted on."""
    if isinstance(value, bool) or not isinstance(value, int) or not PORT_RANGE[0] <= value <= PORT_RANGE[1]:
        _refuse("port", "the test's server runs on a port of %d to %d" % PORT_RANGE)
    return value


def _whole(value, name, bounds):
    if not _real(value) or value != int(value):
        _refuse("type", "%s must be a whole number" % name)
    if not bounds[0] <= value <= bounds[1]:
        _refuse("bound", "%s must be %s to %s" % (name, bounds[0], bounds[1]))
    return int(value)


def _number(value, name, bounds):
    if not _real(value):
        _refuse("type", "%s must be a number" % name)
    if not bounds[0] <= value <= bounds[1]:
        _refuse("bound", "%s must be %s to %s" % (name, bounds[0], bounds[1]))
    return value


def operands(spec, ctx=None):
    """The step's operands, checked: every member of its tool in this module's bounds, the far end an address of the
    leased testbed (never the hypervisor's, the console's or a management one), and `segment` a segment of it. A dict of
    what was checked (the same members, whole where they are whole), or a Refusal before any device is read."""
    if not isinstance(spec, dict) or not all(isinstance(key, str) for key in spec):
        _refuse("shape", "the step is an object")
    tool = spec.get("tool")
    if not isinstance(tool, str) or tool not in TOOLS:
        _refuse("value", "tool is one of %s" % ", ".join(TOOLS))
    extra = sorted(set(spec) - set(MEMBERS[tool]))
    if extra:
        _refuse("value", "a %s step has no member %s" % (tool, extra[0]))
    for key in ("from", "to") + REQUIRED[tool]:
        if key not in spec:
            _refuse("required", "a %s step needs its %s" % (tool, key))
    out = {"tool": tool}
    if not isinstance(spec["from"], str):
        _refuse("type", "from must be a role of the recipe")
    out["from"] = spec["from"]
    _target(ctx, spec["to"])  # (checked before anything else is read: the destination is the B rule)
    out["to"] = spec["to"]
    if tool == "ping":
        out["count"] = _whole(spec.get("count"), "count", COUNT)
        if "interval_ms" in spec:
            out["interval_ms"] = _whole(spec["interval_ms"], "interval_ms", INTERVAL_MS)
        if "size" in spec:
            out["size"] = _whole(spec["size"], "size", SIZE)
    if tool in ("iperf3", "curl"):
        out["seconds"] = _whole(spec.get("seconds"), "seconds", SECONDS[tool])
    if tool == "iperf3":
        if spec.get("proto") not in ("tcp", "udp"):
            _refuse("value", "proto is tcp or udp")
        out["proto"] = spec["proto"]
        if "streams" in spec:
            out["streams"] = _whole(spec["streams"], "streams", STREAMS)
        if "direction" in spec:
            if spec["direction"] not in ("up", "down", "both"):
                _refuse("value", "direction is up, down or both")
            out["direction"] = spec["direction"]
        if "length" in spec:
            out["length"] = _whole(spec["length"], "length", LENGTH)
        if "rate_mbps" in spec:
            # (the grammar's own relaxation: a udp test needs no rate -- iperf3's default is 1 Mbit/s -- and a tcp test may
            # pace its sender with one. The bound is this module's)
            out["rate_mbps"] = _number(spec["rate_mbps"], "rate_mbps", RATE_MBPS)
    if tool == "curl":
        if spec.get("scheme") not in SCHEMES:
            _refuse("value", "scheme is http or https")
        out["scheme"] = spec["scheme"]
        if "port" in spec:
            out["port"] = _whole(spec["port"], "port", CLIENT_PORT)
        if "path" in spec:
            if not isinstance(spec["path"], str) or not engine.URL_PATH.fullmatch(spec["path"]):
                _refuse("value", "path is a / followed by at most %d of A-Z a-z 0-9 . _ ~ / -" % engine.PATH_LENGTH)
            out["path"] = spec["path"]
    if "segment" in spec:
        if not isinstance(spec["segment"], str) or not engine.SEGMENT_NAME.fullmatch(spec["segment"]):
            _refuse("value", "segment is not a segment name")
        if ctx is not None and spec["segment"] not in ctx.segments:
            _refuse("value", "%s is no segment of this testbed" % spec["segment"])
        out["segment"] = spec["segment"]
    return out


def _same(held, address):
    """Whether a context interface's address (`a.b.c.d/len`) is `address`."""
    try:
        return ipaddress.ip_address(str(held).split("/")[0]) == ipaddress.ip_address(address)
    except ValueError:
        return False


def data_addresses(ctx, name):
    """The addresses a device of the lease can be a traffic target at (T4, N3: ONE rule, for a role and for an explicit
    address alike): its interfaces on a link that is not a management one AND that is no device's way into the testbed
    (`ctx.management_links`), never an interface of the device's own management, never an address Lab reaches the testbed
    by (`ctx.is_outside`), and only an address the lease's own list holds (`ctx.is_own`). Sorted: the lowest is what a
    role resolves to (F12's rule, R27)."""
    device = ctx.devices.get(name)
    if device is None:
        return []
    links = ctx.management_links()
    found = []
    for iface, (link, address) in device.interfaces.items():
        if not address or link is None or iface in device.management or link in links:
            continue
        plain = address.split("/")[0]
        if ctx.is_management_address(plain) or ctx.is_outside(plain) or not ctx.is_own(plain):
            continue
        found.append(plain)
    return sorted(found)


def owner(ctx, address):
    """(the device of the lease an address is a DATA address of, the link it is on), the lowest-named device, or
    (None, None) when no device holds it -- one rule with `data_addresses`."""
    for name in sorted(ctx.devices):
        if address not in data_addresses(ctx, name):
            continue
        for iface, (link, held) in sorted(ctx.devices[name].interfaces.items()):
            if held and link is not None and _same(held, address):
                return name, link
    return None, None


def _bound_device(ctx, device, source):
    """The ONE interface of `device` whose own address is `source` (T4, F26): the interface the checked route leaves by, and
    the one every sending end of that box is bound to -- ping's `-I` and curl's `--interface` take its name. Exactly one,
    an interface of that device's own, never a management one and never on a link that is a way into the testbed; anything
    else (none, two, an ineligible one) is None: no path this action could have verified."""
    row = ctx.devices.get(device)
    if row is None or not isinstance(source, str) or source not in data_addresses(ctx, device):
        return None
    links = ctx.management_links()
    found = [iface for iface, (link, address) in sorted(row.interfaces.items())
             if address and link is not None and iface not in row.management and link not in links
             and _same(address, source)]
    return found[0] if len(found) == 1 else None


def _link(ctx, address):
    """The link the address's own interface is on (the one `owner` finds it on), or None."""
    return owner(ctx, address)[1]


def _address(ctx, address):
    """(address, the device that holds it, the link it is on) of an explicit `{"address": ...}` -- the same validator a
    role's own address goes through (`data_addresses`), plus the lease's own list -- or a Refusal."""
    if not isinstance(address, str):
        _refuse("type", "to.address must be text")
    if ctx is None:
        return address, None, None
    if ctx.is_outside(address):
        _refuse("hypervisor", "%s is the hypervisor or console host, which no step may address" % address)
    try:
        if "%" in address or "/" in address:
            raise ValueError()
        ipaddress.ip_address(address)
    except ValueError:
        _refuse("value", "%s is not an IP address" % address)
    if not ctx.is_own(address):
        _refuse("address", "%s is not an address of this testbed's own devices" % address)
    if ctx.is_management_address(address):
        _refuse("management", "%s is a management address, Lab's way in" % address)
    device, link = owner(ctx, address)
    if device is None:
        _refuse("address", "%s is not a data address of this testbed's own devices" % address)
    return address, device, link


def _target(ctx, to):
    """(address, the device that holds it, the link it is on) of a step's `to`, or a Refusal: a role (its own address on a
    data link, resolved by `resolve`) or an explicit {"address": ...} (`_address`)."""
    if isinstance(to, dict):
        if set(to) != {"address"}:
            _refuse("shape", "to is a role or {\"address\": ...}")
        return _address(ctx, to["address"])
    if isinstance(to, str):
        return None, None, None  # (a role: resolved against the context by `resolve`)
    _refuse("type", "to must be a role or {\"address\": ...}")


def resolve(ctx, roles, spec):
    """(address, far device or None) of a checked step: the role's own lowest DATA address, or the explicit address and
    the device that holds it -- both by the one rule (`data_addresses`). A Refusal when the role names no device of the
    lease or the device has no data address to be reached at."""
    to = spec["to"]
    address, far, _ = _target(ctx, to)
    if address is not None:
        return address, far
    device = roles.get(to) if isinstance(roles, dict) else None
    if not isinstance(device, str) or device not in ctx.devices:
        _refuse("device", "%s is no device of the leased testbed" % device)
    found = data_addresses(ctx, device)
    if not found:
        _refuse("address", "%s has no data address (one no device's management is on); give {\"address\": ...}" % device)
    return found[0], device


def _egress(rt, device, address, link, bound=None, flow=None):
    """The source's own path to the target, read on the box BEFORE the first byte (T4, N4): `ip -j route get <address>`
    must answer exactly one route, whose `dev` is an interface of the source's own, is not a management one (nor an
    interface of a link Lab reaches the testbed by), and -- where the source has an interface on the target's own link --
    IS that interface; whose `prefsrc` IS PRINTED (N4: a route that names no source is no path this runner can bind) and
    is an address of that interface and no management address; and whose `dev` is not the interface the device answers the
    runner's own session on (the live read `router_link` guards a change by: a flow must not leave by Lab's way in). A
    route that cannot be read, or one that is not this, refuses the step: an allowed data address reached over the
    management path is no traffic this runner sends.

    T4 (F26): the destination's own route is not the path a BOUND flow takes -- a source-policy route can answer another
    interface for the address the flow leaves from. So the flow's own path is read too (`ip -j route get <address> from
    <source>`: the sending end's source address) and it must leave by the very interface the checks above verified. When
    the sending end is already bound to an address (`bound`: the server serves from its own address), that address is the
    one the route must name; else the route's own `prefsrc` is, and it is what the caller binds its client to.

    Returns (the interface, the source address) every sending end of this box is bound to (the interface by its name, the
    address by its value). F23: each answer is parsed by the engine's ONE strict loader (`engine.strict_json`, as
    `router_link` parses its own route reads): a member given twice is no route at all, never the last of two."""
    answer = rt.run(device, rt.argv("ip", "-j", "route", "get", address), TIMEOUT)
    if answer.status != 0:
        _refuse("route", "%s: the path to %s could not be read; nothing was sent" % (device, address))
    rows = engine.strict_json(answer.out)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        _refuse("route", "%s: the path to %s is not one route; nothing was sent" % (device, address))
    route = rows[0]
    ctx = rt.ctx
    dev = route.get("dev")
    interfaces = ctx.devices[device].interfaces
    if not isinstance(dev, str) or dev not in interfaces:
        _refuse("route", "%s: the path to %s leaves by no interface of that box (%s); nothing was sent" % (
            device, address, dev if isinstance(dev, str) else "none"))
    link_of = interfaces[dev][0]
    if dev in ctx.devices[device].management or link_of in ctx.management_links():
        _refuse("management", "%s: the path to %s leaves by %s, Lab's way in; nothing was sent" % (device, address, dev))
    intended = ctx.link_interfaces(device, link)
    if intended and dev not in intended:
        _refuse("route", "%s: the path to %s leaves by %s, not %s (the interface of its link); nothing was sent" % (
            device, address, dev, " or ".join(intended)))
    source = route.get("prefsrc")
    if not isinstance(source, str) or not source:
        _refuse("route", "%s: the path to %s names no source address, so no sending end can be bound to it; nothing was "
                         "sent" % (device, address))
    if ctx.is_management_address(source):
        _refuse("management", "%s: the path to %s would leave from %s, a management address; nothing was sent" % (
            device, address, source))
    held = interfaces[dev][1]
    if not held or not _same(held, source):
        _refuse("route", "%s: the path to %s would leave from %s, which is not %s's own address; nothing was sent" % (
            device, address, source, dev))
    session = _session(rt, device)
    if session is not None and session == dev:
        _refuse("management", "%s: the path to %s leaves by %s, the interface the device answers the runner's own session "
                              "on, Lab's way in; nothing was sent" % (device, address, dev))
    if bound is not None and not _same(source, bound):
        _refuse("route", "%s: the path to %s leaves from %s, not from %s, the address its sending end is bound to; "
                         "nothing was sent" % (device, address, source, bound))
    _bound_route(rt, device, address, dev, bound if bound is not None else source, flow)
    return dev, source


def _far_egress(rt, far, source, address, flow=None):
    """The far end's own path back to the client's source (T4, N4), read before anything is started and again before the
    server is: the server serves from its own address (`-B <address>`), so the route THAT flow takes must leave from it, by
    an interface of the far device's own and no way-in one. Read for every direction -- an `up` test's replies come back
    too. Returns (the interface, the far end's source address), which must be the address the server serves from."""
    dev, held = _egress(rt, far, source, _link(rt.ctx, address), bound=address, flow=flow)
    return dev, held


def _flow(spec, port, client):
    """The tuple a flow's own path is proved by (T4/N4, F28): (the protocol, the source port or None, the destination port
    or None), or None for a tool whose sending end is bound to its DEVICE alone (`ping -I`: an ICMP probe's socket cannot be
    moved by a route lookup at all). An iperf3 socket is bound to an ADDRESS (`-B`), which a policy route keyed on a PORT
    can still send out of another interface -- so the client's own connection is proved by its DESTINATION port and the
    server's replies by their SOURCE port, on the protocol the step declares.

    NEW P0 (runner 26 round 7): a curl flow is proved the same way, and for the same reason. `--interface` binds a socket
    to a DEVICE, but libcurl FALLS BACK to binding the interface's ADDRESS when the kernel refuses `SO_BINDTODEVICE` (every
    version through master does: `Curl_if2ip` runs after the refused option), and an address binding is what a policy
    route keyed on a destination PORT can move -- while both lookups that name no port still select the data interface. The
    port is the URL's own: the step's `port`, else the scheme's (443 for https, 80 for http)."""
    if spec["tool"] == "ping":
        return None
    if spec["tool"] == "curl":
        return ("tcp", None, spec["port"] if "port" in spec else (443 if spec["scheme"] == "https" else 80))
    return (spec["proto"], None, port) if client else (spec["proto"], port, None)


def _bindable(rt, *devices):
    """The box's own iperf3 can bind a SOCKET to an INTERFACE (`--bind-dev`, 3.12's), or the step is refused: an iperf3
    flow is the one sending end an address binding alone holds, and a tool that cannot bind its device is a flow nobody
    could prove (T4/N4, F28). Read on every box the flow runs on, once each; a version that cannot be read -- a failed
    read, or an answer that is not iperf3's own -- refuses too (a read that does not say is no proof of the capability)."""
    for device in sorted(set(devices)):
        answer = rt.run(device, rt.argv("iperf3", "--version"), TIMEOUT)
        found = IPERF_VERSION.match((answer.out or "").strip()) if answer.status == 0 else None
        if found is None:
            _refuse("version", "%s: the version of the box's own iperf3 could not be read; a flow whose socket is not "
                               "bound to its device is not sent" % device)
        version = (int(found.group(1)), int(found.group(2)))
        if version < BIND_DEV_VERSION:
            _refuse("version", "%s: iperf3 %d.%d cannot bind a socket to its device (`--bind-dev` is %d.%d's); nothing was "
                               "sent" % ((device,) + version + BIND_DEV_VERSION))


def _bound_route(rt, device, address, dev, source, flow=None):
    """T4 (F26): the path the flow with this SOURCE really takes (`ip -j route get <address> from <source>`), read after
    the destination's own route and required to leave by the very interface that route was verified as: a source-policy
    route that answers another interface for this address would send the first byte out of an interface nobody checked
    (management included), which is what binding the sending end to `dev` cannot prevent on its own. Exactly one route,
    whose `dev` is `dev` and whose `from` is the source asked, or a Refusal -- a box that does not answer, or answers
    another path, is no path this runner vouches for.

    T4/N4 (F28): for an iperf3 flow the lookup is the flow's own TUPLE (`flow`: `ipproto <proto> dport <port>` for the
    client's connection, `ipproto <proto> sport <port>` for the server's replies), because a policy route can answer by
    DESTINATION PORT: both lookups above can select the data interface while the connection really leaves by the
    management one. One more word in the same read, and the box answers the path this flow takes.
    """
    words = ["ip", "-j", "route", "get", address, "from", source]
    if flow is not None:
        proto, sport, dport = flow
        words += ["ipproto", proto, "sport" if sport is not None else "dport", str(sport if sport is not None else dport)]
    answer = rt.run(device, rt.argv(*words), TIMEOUT)
    if answer.status != 0:
        _refuse("route", "%s: the path to %s from %s could not be read; nothing was sent" % (device, address, source))
    rows = engine.strict_json(answer.out)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict):
        _refuse("route", "%s: the path to %s from %s is not one route; nothing was sent" % (device, address, source))
    route = rows[0]
    if route.get("dev") != dev or route.get("from") != source:
        _refuse("route", "%s: the path to %s from %s leaves by %s, not %s (the interface its own route was verified as); "
                         "nothing was sent" % (device, address, source, route.get("dev"), dev))


def _one_address(rt, device, dev, address, source):
    """The ONE address of the destination's family the interface `dev` holds, read on the box -- or a Refusal (T11, runner
    26 round 8).

    `--interface <dev>` is the one sending end of this module whose DEVICE binding libcurl itself undoes: when the kernel
    refuses `SO_BINDTODEVICE` (a login without CAP_NET_RAW), curl binds the interface's ADDRESS instead, and `Curl_if2ip`
    takes the FIRST address of the family `getifaddrs` lists -- not necessarily the source the flow's own path was proved
    from. On an interface with two addresses of that family the other one's source-policy route can be Lab's way in, while
    every lookup the runner makes (the destination's own, the flow's tuple, both bound to the verified source) still
    selects the data interface. So a curl step is sent only while `dev` holds exactly ONE address of the destination's
    family AND it is `source`; another, none, or a read that does not say refuses the step before the client runs -- the
    one thing this runner can enforce on a client that falls back on its own. Read at plan and again before the send: an
    address can be added between the two, and the second read is the one the first byte follows.

    Strictly (`engine.strict_json`): one interface's own row, whose `ifname` is `dev`, and an `addr_info` list whose every
    entry is an object with a `family` and -- for the family this step's destination is of -- a local address. An entry of
    another family (the link layer's own, or IPv6 for an IPv4 target) is not one the fallback for THIS destination can
    bind, and is not counted; and EVERY address of the destination's family counts, a temporary or a deprecated one
    included -- `getifaddrs` lists them, so the fallback can bind one. NEW P1 (runner 26 round 9): each `local` is parsed
    as a BARE address of the entry's own family (which is what iproute2 prints there), the PARSED addresses are compared,
    and a mismatch names no field of the box's own -- so no string the box printed reaches the receipt's `errors`."""
    answer = rt.run(device, rt.argv("ip", "-j", "addr", "show", "dev", dev), TIMEOUT)
    if answer.status != 0:
        _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
    rows = engine.strict_json(answer.out)
    if not isinstance(rows, list):
        _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
    if len(rows) != 1 or not isinstance(rows[0], dict):
        _refuse("route", "%s: the addresses of %s are not one interface's answer; nothing was sent" % (device, dev))
    if rows[0].get("ifname") != dev:
        _refuse("route", "%s: the addresses read are %s's, not %s's; nothing was sent" % (
            device, rows[0].get("ifname"), dev))
    held = rows[0].get("addr_info")
    if not isinstance(held, list):
        _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
    family = "inet6" if ":" in address else "inet"
    version = 6 if family == "inet6" else 4
    found = []
    for entry in held:
        if not isinstance(entry, dict) or not isinstance(entry.get("family"), str):
            _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
        if entry["family"] != family:
            continue  # (another family's address is not one curl's fallback for this destination can bind)
        if not isinstance(entry.get("local"), str) or not entry["local"]:
            _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
        # (NEW P1, runner 26 round 9: iproute2 prints `local` as a BARE address of the entry's own family, and it is parsed
        # as one here. The old compare stripped everything after a `/`, so `10.10.1.10/not-an-address` passed as
        # `10.10.1.10` -- a value the box never prints, taken for the source the flow was proved from.)
        try:
            parsed = ipaddress.ip_address(entry["local"])
        except ValueError:
            _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
        if parsed.version != version:
            _refuse("route", "%s: the addresses of %s could not be read; nothing was sent" % (device, dev))
        found.append(parsed)
    if not found:
        _refuse("route", "%s: %s holds no address of the destination's family; a curl client the kernel refuses "
                         "`SO_BINDTODEVICE` binds one of the interface's own, so there is none to prove; nothing was sent"
                % (device, dev))
    try:
        wanted = ipaddress.ip_address(source)
    except ValueError:
        _refuse("route", "%s: the address %s's flow was proved from could not be read; nothing was sent" % (
            device, dev))
    if len(found) != 1 or found[0] != wanted:
        # (NEW P1, runner 26 round 9: the mismatch is reported WITHOUT echoing what the box printed of its own: the count,
        # the interface and the verified source are this module's, and no `local` string reaches the receipt's `errors`)
        _refuse("route", "%s: %s holds %d addresses of the destination's family, not the one address %s the flow "
                         "was proved from; a curl client the kernel refuses `SO_BINDTODEVICE` binds one of them, and the "
                         "path of any other was never verified; nothing was sent" % (
                             device, dev, len(found), source))
    return str(found[0])  # (the address the box holds, in its one spelling: it IS the source the flow was proved from)


def _session(rt, device):
    """The interface the device answers the runner's own session on, as the device sees it (N4: the same live read
    `router_link` guards a change by, the engine's own `Runtime.way_in`), or None when the box cannot be asked (a docker
    device has no session of its own): the flow is then held to the context's management interfaces alone, which every
    check above already refuses."""
    return rt.way_in(device)


def _flow_seconds(spec):
    """The seconds of traffic a step asks for: a ping's count x interval, iperf3's and curl's `seconds`."""
    if spec["tool"] == "ping":
        return spec["count"] * spec.get("interval_ms", DEFAULT_INTERVAL_MS) / 1000.0
    return spec["seconds"]


def client_seconds(spec):
    """The seconds the client's own TOOL is given on the box -- a ping's own `-w` deadline, and the seconds iperf3 or curl
    is given for its transfer -- : what the step asks for, plus the margin its login and its report take."""
    if spec["tool"] == "ping":
        return int(_flow_seconds(spec)) + PING_MARGIN
    return spec["seconds"] + CLIENT_MARGIN


def box_seconds(spec):
    """The seconds the BOX's own `timeout` wrapper is given: the tool's own bound (`client_seconds`) plus the report it
    prints after it. NEW P1: a ping's `-w` deadline and the wrapper's bound must not be one number -- the wrapper is
    started first, so it would end ping a few milliseconds before ping's own deadline, and the summary the record is read
    from would never be printed (a silent blackhole then produced no measurement at all). iperf3 and curl have no deadline
    of their own to report after, so their wrapper is their one bound."""
    return client_seconds(spec) + (PING_REPORT if spec["tool"] == "ping" else 0)


def server_seconds(spec):
    """The seconds the server is given on the box, and its deadman is armed for: the client's bound plus a margin (the
    client's own end is what stops it, usually), never past the lease's end less the time the undo needs."""
    return client_seconds(spec) + SERVER_MARGIN


def lifetime(rt, seconds):
    """This action's own lifetime in seconds: its server's bound, or less when the lease ends sooner -- the deadman must
    never outlive the lease, and the runner's own undo needs the time the engine reserves for it, plus the timer's own
    accuracy (F11: the arm sets it to DEADMAN_ACCURACY_SECONDS, and it fires that much after its elapse). A lease with no
    time left for a single second refuses the step before anything is read."""
    deadline = float(seconds)
    until = rt.until
    if until is not None:
        deadline = min(deadline, until - rt.clock.time() - engine.UNDO_BOUND_SECONDS - engine.DEADMAN_ACCURACY_SECONDS)
    if deadline < 1:
        _refuse("time", "the lease's end leaves no time for a %d s flow and its undo" % seconds)
    return int(deadline)


def _tag(ctx, n, port, token):
    """The digest that makes a unit name THIS TRANSACTION's alone (N1): the lease, its fence, the job, the action's own
    number, its port, and the transaction's own token (the engine's `origin`, `Runtime.origin`: 64 random bits, one per
    transaction). A job's name outlives its lease, and two runs of one job's name -- another lease, another fence,
    another action, or two transactions of the same job with the same action number and port -- would otherwise name one
    unit between them: a server of one, and a deadman of the other, on the same name. The name is bounded (the engine's
    own unit grammar), so the identity is a digest, not a longer name -- and the digest is READ BACK as the description
    the arm writes (`description`), so a unit of this name is never taken for this action's on its name alone."""
    text = "%s/%s/%s/%s/%s/%s" % (ctx.lease, ctx.fence, ctx.job, n, port, token)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:8]


def unit_of(ctx, n, port, token):
    """This action's server unit: `ilai-traffic-<job>-<n>-<port>-<tag>` -- the job's, the action's, its port's and the tag
    of the whole identity, the transaction's own token included (`_tag`) -- so that a recovery of that action names the
    unit it started (its private record holds the name) and no other action, of this job or of any other run of that
    name, ever holds the same one. The prefix is this module's own: never an impairment's and never a link cycle's."""
    unit = "%s%s-%d-%d-%s" % (UNIT_PREFIX, ctx.job, n, port, _tag(ctx, n, port, token))
    if not UNIT.fullmatch(unit):
        _refuse("receipt", "this job's name makes no traffic unit")
    return unit


def undo_unit_of(ctx, n, port, token):
    """This action's deadman unit (`ilai-traffic-undo-<job>-<n>-<port>-<tag>`), for the same reason an impairment's is
    named so: a recovery names the very unit that action armed, and no other action's."""
    unit = "%s%s-%d-%d-%s" % (UNDO_PREFIX, ctx.job, n, port, _tag(ctx, n, port, token))
    if not UNDO.fullmatch(unit):
        _refuse("receipt", "this job's name makes no traffic deadman unit")
    return unit


def description(rt):
    """The description BOTH units of this action are made with (`--description=`), and the token a read-back proves them
    by (N1): the transaction's own token, spelled so that no unit of another action or another transaction can carry it
    by accident. A name is not ownership; this is what the box is asked."""
    token = getattr(rt, "origin", None)
    if not isinstance(token, str) or not TOKEN.fullmatch(token):
        _refuse("receipt", "this runtime carries no transaction token to name the test's own units by")
    return DESCRIPTION_PREFIX + token


def _listed(rt, device, command):
    """One of this module's `ss` reads, as the box answers it -- or None when the read itself did not complete (F39's rule
    for a unit read, and the same for a listing): the transport's own refusal (`SSH_COMPLETION_UNKNOWN`, a `_RunnerRefusal`
    raised when the reply never came), a session's deadline, an OSError. A read that RAISED is a read that did not say, and
    every caller of `listening` and `listeners` reads None as unknown -- never as an empty listing (PARTLY P0, runner 26
    round 9: the exception used to escape, so a cleanup's listener read that never answered was replaced by the engine's
    later probe). NOT asked again: the box is asked once. An interrupt is not a read failure: a STOP still propagates."""
    try:
        return rt.run(device, command, TIMEOUT)
    except InterruptedError:
        raise
    except Exception:
        return None


def listening(rt, device):
    """The local ports `device` has a socket on (`ss -H -ltun`, the same read the fingerprint takes), or None when the box
    did not answer or answered something that is not ss's own listing (T2): a read that fails decides nothing, and a
    malformed listing is unknown -- never an empty set of ports."""
    answer = _listed(rt, device, rt.argv("ss", "-H", "-ltun"))
    if answer is None or answer.status != 0:
        return None
    found = set()
    for line in (answer.out or "").splitlines():
        if not line.strip():
            continue
        row = SS_LINE.fullmatch(line.strip())
        if row is None:
            return None
        port = row.group("port")
        if port != "*":
            if int(port) > 65535:
                return None
            found.add(int(port))
    return found


def _host_device(printed):
    """(the address, the device the socket is bound to or None) of a socket's own local address as ss prints it (NEW P1):
    `10.20.1.10%eth1` and `[::1]%lo` name an interface after the address (inside the brackets for an IPv6 one), `[::1]`
    and `10.20.1.10` name none, and `*` is every address. A suffix that is no interface's name never reaches here: it is
    no listing of ss's at all (`SS_HOST`). (`printed` is the socket's own text, never the runner's host: the harness
    policy reads every `<name>.<attr>` a device module makes as a reach through the runner, so no string of this module
    is called one.)"""
    address, _, device = printed.partition("%")
    if address.startswith("[") and address.endswith("]"):
        address = address[1:-1]
    return address, (device or None)


def listeners(rt, device):
    """The TCP listeners `device` has, as [(address, the device the socket is bound to or None, port, {the pids that hold
    it})], or None when the box did not answer or answered something that is not ss's own listing (T2, N5): a read that
    fails decides nothing, and a malformed listing is unknown -- never an empty set of listeners, which would read as
    "nothing is listening".

    NEW P1: the interface a socket is bound to is read apart from its address (`_host_device`). ss prints it for every
    socket `SO_BINDTODEVICE` holds -- which is what this action's own server is started with (`--bind-dev`) -- and the old
    read kept the suffix as part of the ADDRESS, so a healthy server of this action's never matched the address it serves
    on and the step refused "never listened" on a box where it was listening."""
    answer = _listed(rt, device, rt.argv("ss", "-H", "-ltnp"))
    if answer is None or answer.status != 0:
        return None
    found = []
    for line in (answer.out or "").splitlines():
        if not line.strip():
            continue
        row = SS_LISTEN.fullmatch(line.strip())
        if row is None:
            return None
        users = row.group("users")
        pids = set()
        if users is not None:
            if SS_USERS.fullmatch(users) is None:
                return None
            pids = {int(found_pid.group(1)) for found_pid in SS_PID.finditer(users)}
        address, bound = _host_device(row.group("host"))
        found.append((address, bound, int(row.group("port")), pids))
    return found


def port_of(rt, device, job, n):
    """The first port of this module's range that is free on `device`, from a start the job's and the action's own name
    spreads the jobs over (so two jobs of one testbed do not race for the first), or a Refusal when every port is held."""
    taken = listening(rt, device)
    if taken is None:
        raise engine.Refusal("read", "%s: the ports in use could not be read; nothing was sent" % device)
    low, high = PORT_RANGE
    span = high - low + 1
    digest = hashlib.sha256(("%s/%s" % (job, n)).encode("utf-8")).hexdigest()
    start = int(digest[:8], 16) % span
    for offset in range(span):
        port = low + (start + offset) % span
        if port not in taken:
            return _port(port)
    _refuse("port", "every port of %d to %d is in use on %s" % (low, high, device))


# ---- the commands, each one of the engine's fixed templates ----
def _interval(spec):
    """ping's `-i`: the interval in seconds, three decimals (what the template's own shape takes)."""
    return "%.3f" % (spec.get("interval_ms", DEFAULT_INTERVAL_MS) / 1000.0)


def _rate(value):
    """iperf3's `-b`: megabits a second, with its `M` (what a udp test's rate is asked in)."""
    text = "%.3f" % value
    return (text.rstrip("0").rstrip(".") if "." in text else text) + "M"


def _url(spec, address):
    """The url a curl step asks for: `scheme://address[:port][/path]` (an IPv6 address in brackets, as a url takes one)."""
    host = "[%s]" % address if ":" in address else address
    if "port" in spec:
        host += ":%d" % spec["port"]
    return "%s://%s%s" % (spec["scheme"], host, spec.get("path") or "/")


def client_words(private):
    """The client's own command, as the words of its fixed template: the tool, its operands, and the `timeout` the box
    itself is given (a bound the runner's wait is not what holds)."""
    spec, address = private["spec"], private["address"]
    tool = spec["tool"]
    if tool == "ping":
        # (N4/F26: `-I` binds the probe to the DEVICE the checked route leaves by (an interface's name: ping sets
        # SO_BINDTODEVICE, so the first byte leaves by the interface the runner verified -- not by whatever the box would
        # choose at that moment). F26: `-q` is the QUIET output -- the
        # summary lines alone -- so a `count` of 2000 is one bounded answer instead of one line per reply, which overran
        # the transport's 64 KiB before the summary the record is read from)
        words = ["ping", "-q", "-n", "-c", str(spec["count"]), "-i", _interval(spec), "-s",
                 str(spec.get("size", 56)), "-w", str(client_seconds(spec)), "-I", private["dev"], address]
    elif tool == "iperf3":
        # (N4/F26: iperf3's `-B` takes an ADDRESS, never a device: the client is bound to the source the checked route
        # named, and the flow's own path -- `ip -j route get <target> from <source>` -- was required to leave by the
        # verified interface before this command was built. T4/N4, F28: an address is not a DEVICE -- a policy route keyed
        # on a port can still send a `-B`-bound socket out of another interface -- so the socket is bound to the device as
        # well (`--bind-dev`, the interface the route was verified on; its version was read before the step was planned).)
        words = ["iperf3", "-c", address, "-p", str(private["port"]), "-t", str(spec["seconds"]), "-i", "0", "--json",
                 "-B", private["source"], "--bind-dev", private["dev"]]
        if "streams" in spec:
            words += ["-P", str(spec["streams"])]
        if spec["proto"] == "udp":
            words += ["-u"]
        if "rate_mbps" in spec:
            words += ["-b", _rate(spec["rate_mbps"])]
        if "length" in spec:
            words += ["-l", str(spec["length"])]
        if spec.get("direction") == "down":
            words += ["-R"]
        elif spec.get("direction") == "both":
            words += ["--bidir"]
    else:
        # (T5: `-q` is curl's FIRST argument, so no `.curlrc` is read and none can add a transfer or a redirect;
        # `--noproxy '*'` so no proxy of the box's environment answers for the target, and `--max-redirs 0` so no redirect
        # is ever followed. The write-out is this module's own fixed set of numbers, and the body goes nowhere. F26:
        # `--interface` takes the DEVICE's own name, so the socket is bound to the interface the route was verified on.)
        words = ["curl", "-q", "--noproxy", "*", "-s", "-S", "-o", "/dev/null", "-w", CURL_FORMAT,
                 "--max-redirs", "0", "--max-time", str(spec["seconds"]), "--interface", private["dev"],
                 _url(spec, address)]
    return ["timeout", "-k", "5", "%ds" % box_seconds(spec)] + words


def server_command(private):
    """The command the test's server unit RUNS (iperf3 itself, bound to the far device's own address and on this action's
    port): what the box shows as that unit's `ExecStart=` (`systemctl cat`), and so what proves a unit of this name is this
    action's own. It is launched DIRECTLY -- no `timeout` wrapper (F26): a wrapper is what the unit's `MainPID` would be,
    and the socket belongs to its child, so a healthy server could never pass readiness (the listener's owning PID is the
    unit's `MainPID`). Its bound is the transient unit's own runtime limit instead (`server_words`)."""
    return ["iperf3", "-s", "-1", "-B", private["address"], "-p", str(private["port"]),
            "--bind-dev", private["far_dev"]]


def server_words(private):
    """The server's own command, as the words of its fixed template: a transient unit of its own (`server_command`), bound
    to the far device's own address (never to every interface it has) and on this action's port. Its output goes nowhere
    (T8): `--quiet` silences the launcher, never the service, whose stdout and stderr would otherwise be the device's
    journal (`-p` is the SERVICE's own assignment, and both are null). N1: the description is this transaction's own
    token, so a read-back of the unit the box made proves it is this action's and no other's. F26: the lifetime the box
    gives the server is `RuntimeMaxSec=` -- a property of the SERVICE, enforced by systemd itself -- and not a `timeout`
    around it, so the unit's `MainPID` IS the server and the deadman's own stop ends exactly that process."""
    return ["systemd-run", "--quiet", "--collect", "--description=" + private["description"],
            "--unit=" + private["unit"], "-p", "RuntimeMaxSec=%ds" % private["bound"],
            "-p", "StandardOutput=null", "-p", "StandardError=null", "--"] \
        + server_command(private)


def deadman_words(private):
    """The exact inverse the deadman runs: the stop of THIS action's own unit (systemd refuses another name, so no other
    unit is ever stopped), armed before the server is started. The unit name carries this transaction's own token (N1),
    so the argv the deadman's own service runs can only name the server this action started.

    T1 (F26): this is the ONE stop of this action's that is NAME-ONLY, and it is a documented residual. It is a fixed
    argv -- the form the engine's template table holds -- because it must run with no runner and no shell, so it cannot
    read the unit's payload or its description back before it stops, as every stop the RUNNER makes does (`_owned`,
    `_described`). A unit someone else made under this exact name between the free read and the arm would be stopped by
    it; the name is the whole identity of the action, its transaction's 64-bit token included, and a same-name collision
    is one a process with QE-host control would have to arrange on purpose."""
    return ["systemctl", "stop", private["unit"] + ".service"]


# ---- what a tool's own answer says ----
PING_STATS = re.compile(r"^\s*([0-9]{1,6}) packets transmitted, ([0-9]{1,6}) (?:packets )?received, "
                        # (NEW P1, F28: iputils prints an optional `+N errors` clause between the received count and the
                        # loss -- `3 packets transmitted, 0 received, +3 errors, 100% packet loss` -- when its probes got
                        # no answer for a reason of its own. A summary that holds it is ping's like any other: the clause
                        # is bounded to iputils' own wording and digits, so no other word is taken for it.)
                        r"(?:\+[0-9]{1,6} errors, )?"
                        r"([0-9]{1,3}(?:\.[0-9]{1,3})?)% packet loss", re.M)
PING_RTT = re.compile(r"^\s*(?:rtt|round-trip) min/avg/max/(?:mdev|stddev) = "
                      r"([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+) ms", re.M)
CURL_OUT = re.compile(r"([0-9]{3}):([0-9]+(?:\.[0-9]+)?):([0-9]{1,15})")

# `ss -H -ltun`'s own line (T2): the netid, the state, the two queue columns, and the local and peer socket, each an
# address and a port. Anything else is no listing of ss's, and a listing that is not ss's is unknown -- never an empty set
# of ports, which would read as "the port is free" and start a server on top of another process's socket.
SS_NETID = r"(?:tcp|udp|raw|sctp|dccp|mptcp)6?"
SS_STATE = (r"(?:LISTEN|UNCONN|ESTAB|SYN-SENT|SYN-RECV|FIN-WAIT-1|FIN-WAIT-2|TIME-WAIT|CLOSE-WAIT|LAST-ACK|CLOSING|"
            r"CLOSED)")
# (NEW P1, runner 26 round 7: a socket bound to its DEVICE (`SO_BINDTODEVICE`) is printed by ss with the interface AFTER
# the address -- `10.20.1.10%eth1:5201`, and `[::1]%lo:5201` for an IPv6 one, the suffix outside the brackets -- so the
# device is part of the local socket's own spelling, and `_host_device` is what tells it apart from the address.)
SS_DEVICE = r"(?:%[A-Za-z0-9_.-]{1,15})"
SS_HOST = r"(?:\[[0-9A-Fa-f:.]{2,45}\]|[0-9A-Fa-f:.]{2,45}|\*)%s?" % SS_DEVICE
SS_LINE = re.compile(r"^%s\s+%s\s+[0-9]{1,9}\s+[0-9]{1,9}\s+%s:(?P<port>[0-9]{1,5}|\*)\s+%s:(?:[0-9]{1,5}|\*)$"
                     % (SS_NETID, SS_STATE, SS_HOST, SS_HOST))

# `ss -H -ltnp`'s own line (N5): the state, the two queue columns, the local and peer socket, and -- where the box shows
# them -- the processes that hold it. Only a TCP listener has one, so `-t` alone prints no netid column. Anything else is
# no listing of ss's, and a listing that is not ss's is unknown -- never "the port is free", never "the server is up".
SS_LISTEN = re.compile(r"^LISTEN\s+[0-9]{1,9}\s+[0-9]{1,9}\s+(?P<host>%s):(?P<port>[0-9]{1,5})\s+%s:(?:[0-9]{1,5}|\*)"
                       r"(?:\s+(?P<users>users:\(.+?\)))?$" % (SS_HOST, SS_HOST))
SS_USER = r'\("[^"()]{0,64}",pid=[1-9][0-9]{0,9},fd=[0-9]{1,6}\)'
SS_USERS = re.compile(r"users:\(%s(?:,%s)*\)" % (SS_USER, SS_USER))
SS_PID = re.compile(r",pid=([1-9][0-9]{0,9}),fd=")


def _number_of(value):
    """A number a tool printed, or None: never a boolean, never a string that is not one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if _real(value) else None


def _dig(doc, *path):
    """`doc[path[0]][path[1]]...`, or None when any step is not a dict or the member is not there."""
    found = doc
    for key in path:
        if not isinstance(found, dict) or key not in found:
            return None
        found = found[key]
    return found


# One numeric schema per tool (T7): every number a record holds, the key it is read at, and the domain it must be in. A
# value outside its domain is no measurement at all -- never the number read as something it is not (a percentage over
# 100, a negative count, a throughput that is not a finite number). iperf3 3.x's own aggregates (iperf_api.c,
# iperf_json_end): `sum_sent`/`sum_received`/`sum` are the FORWARD channel (the client's send, the receive the client is
# told of, the total), and a `--bidir` test adds the REVERSE channel -- the data the SERVER sends -- under
# `sum_sent_bidir_reverse`/`sum_received_bidir_reverse`/`sum_bidir_reverse`. The reverse channel's figure is never taken
# from the forward one.
def _count(value):
    """A count of bytes, packets or retransmissions: a whole number, not negative."""
    return value if value is not None and value >= 0 and value == int(value) else None


def _nonneg(value):
    return value if value is not None and value >= 0 else None


def _positive(value):
    return value if value is not None and value > 0 else None


def _percent(value):
    return value if value is not None and 0 <= value <= 100 else None


IPERF_FIELDS = (
    ("sent_bytes", ("sum_sent", "bytes"), _count),
    ("received_bytes", ("sum_received", "bytes"), _count),
    ("retransmits", ("sum_sent", "retransmits"), _count),
    ("seconds", ("sum_sent", "seconds"), _positive),
    ("loss_pct", ("sum", "lost_percent"), _percent),
    ("jitter_ms", ("sum", "jitter_ms"), _nonneg),
)
IPERF_THROUGHPUT = ("sum_received", "bits_per_second")  # (the FORWARD channel's receive: what the test delivered)
IPERF_BIDIR = (("up", ("sum_sent", "bits_per_second")),
               ("down", ("sum_received_bidir_reverse", "bits_per_second")))


def ping_fields(text, spec):
    """ping's own summary as (D2's numbers, None), or (None, the reason) when the answer is no measurement of ping's (a
    matcher never holds on one)."""
    stats = PING_STATS.search(text or "")
    if stats is None:
        return None, "answer"
    transmitted, received, loss = int(stats.group(1)), int(stats.group(2)), _percent(float(stats.group(3)))
    if loss is None:  # (a percentage outside 0-100: not ping's)
        return None, "loss_pct"
    if received > transmitted:  # (more answers than probes: not ping's either)
        return None, "received"
    fields = {"transmitted": transmitted, "received": received, "loss_pct": loss}
    rtt = PING_RTT.search(text)
    if rtt is not None:
        try:
            values = [float(value) for value in rtt.groups()]
        except ValueError:
            return None, "rtt"
        fields.update({"rtt_min_ms": values[0], "rtt_avg_ms": values[1], "rtt_max_ms": values[2], "rtt_mdev_ms": values[3]})
    return fields, None


def _member(doc, path):
    """(whether the report HOLDS the member at `path`, its value): absent and present-but-invalid are not the same thing
    (T7) -- a report that does not hold a number is a reading without it, and one that holds a value that is no number of
    its domain is no measurement at all."""
    found = doc
    for key in path[:-1]:
        if not isinstance(found, dict) or key not in found:
            return False, None
        found = found[key]
    if not isinstance(found, dict) or path[-1] not in found:
        return False, None
    return True, found[path[-1]]


def iperf3_fields(text, spec):
    """iperf3's `--json` as (D2's numbers, None), at iperf3 3.x's own keys (IPERF_FIELDS: the forward channel's totals, a
    udp test's loss and jitter, and a `both` test's two directions), or (None, the reason) when the answer is not one
    iperf3 gave. T7: a member the report does not hold is simply not a number of it (a tcp test holds no jitter, say); a
    member it DOES hold whose value is no number of its domain is no measurement of the whole report, and the reason names
    it -- a value silently dropped would let the rest of the report satisfy a matcher."""
    try:
        doc = json.loads((text or "").strip())
    except ValueError:
        return None, "answer"
    if not isinstance(doc, dict) or not isinstance(doc.get("end"), dict):
        return None, "answer"
    end = doc["end"]
    held, raw = _member(end, IPERF_THROUGHPUT)
    if not held or _nonneg(_number_of(raw)) is None:
        return None, "throughput_mbps"
    fields = {"throughput_mbps": round(_number_of(raw) / 1e6, 3)}
    for name, path, domain in IPERF_FIELDS:
        held, raw = _member(end, path)
        if not held:
            continue  # (the report does not hold it: a tcp test holds no jitter, say)
        value = _number_of(raw)
        checked = None if value is None else domain(value)
        if checked is None:
            return None, name  # (a value that is no number of its domain: no measurement, and the reason is its name)
        fields[name] = checked
    if spec.get("direction") == "both":
        for prefix, path in IPERF_BIDIR:
            held, raw = _member(end, path)
            value = _nonneg(_number_of(raw)) if held else None
            if value is None:
                return None, prefix  # (one direction is not measured: no reading of the two)
            fields[prefix + "_throughput_mbps"] = round(value / 1e6, 3)
    return fields, None


def curl_fields(text, spec):
    """curl's write-out (`<http_code>:<time_total>:<size_download>`) as (D2's numbers, None), or (None, the reason) when
    the answer is not one curl gave."""
    lines = [line for line in (text or "").splitlines() if line.strip()]
    if not lines:
        return None, "answer"
    found = CURL_OUT.fullmatch(lines[-1].strip())
    if found is None:
        return None, "answer"
    code = int(found.group(1))
    if code != 0 and not 100 <= code <= 599:
        return None, "answer"  # (curl prints 000 when nothing answered; any other three digits that are no HTTP status are not its)
    return ({"http_code": code, "time_total_ms": round(float(found.group(2)) * 1000.0, 3),
             "bytes": int(found.group(3))}, None)


def fields_of(tool, text, spec):
    """(the numbers of one tool's own answer, None) or (None, the reason it is no measurement): an answer that is not the
    tool's is no measurement, and so is a value of its that is no number of its domain."""
    return {"ping": ping_fields, "iperf3": iperf3_fields, "curl": curl_fields}[tool](text, spec)


# ---- what the box says of one of this action's services (N1, N2, N5) ----
# (F23: ONE unit read, the engine's `engine.unit_state` -- the same command and the same answer an impairment's deadman
# and a link cycle's are read by, for every unit of every action. Its members are the ones this module decides on: the
# two state sets and their substate (`SubState`, which is what proves a stop service quiescent), `result` (what a stop
# service that has run says: N2), `description` (the token this transaction's arm wrote: N1) and `pid` (the process the
# listener belongs to: N5). This module's own seven-property read and its own grammars are gone with it.)
def _described(rt, device, private, unit):
    """Whether the service `unit` of this action's own name is THIS action's: its description is the token this
    transaction's arm wrote (N1). True, False (a unit of that name that is not this action's: never stopped, never
    served), or None when the box did not say -- which is no ownership either, and no verdict: a caller that would ACT on
    False keeps a None as unknown (PARTLY P0, runner 26 round 9: the read is the check, and a reply that never came is not
    a unit proved another's)."""
    found = engine.unit_state(rt, device, unit)
    if found is None:
        return None
    return found["description"] == private["description"]


# ---- the device-side deadman (the same mechanism an impairment's lifetime is) ----
def _timer_state(rt, device, private):
    """What the box proves of this action's deadman (F11: the engine's one proof, `engine.deadman_proof`): "armed" (its
    timer is loaded and active with a next elapse that is not `infinity`, AND its own service runs exactly this action's
    stop), "gone" (the timer and its service are both not found), "inactive"/"failed" as the timer reads, or None when the
    box did not say -- never gone.

    NEW P0 (F28): ONE decision is ONE read. The engine's proof IS the verdict, and when it cannot read the timer (or the
    service it triggers) the answer is None: this module never reads the timer a second time to let a later answer stand
    for the one that failed -- the old fallback turned an unreadable timer into `gone` whenever its own second read said
    `not-found`, which is the class of defect F11 fixed (a live timer taken for an absent one, a stop aimed at nothing and
    a restore proved on nothing).

    N2: a timer that has been stopped (or that fired) can leave the service it triggers behind. `deadman_proof` reads that
    service as part of its own verdict (it says `gone` only when the timer is `not-found` AND its service is quiescent),
    and the case is read here too: the timer is `not-found` AND its stop service is `not-found` too, or there and
    `inactive` with `SubState=dead` and `Result=success` (it has run and will not run again) -- and, when it is there, it
    carries this transaction's own description, so a service of that name someone else made is never read as this action's.
    Anything else is None: unknown, never a proved end."""
    state = engine.deadman_proof(rt, device, private["deadman"], deadman_words(private))
    if state is None:
        return None  # (a read the box did not answer is no verdict at all -- never a second read standing in for it)
    if state == "armed":
        return "armed"
    # (N2: whatever the timer reads now -- collected, stopped or failed -- the service it TRIGGERS is read: a timer can
    # queue its service before it goes, and a queued stop still runs. Not-found, or there and `inactive` with
    # `SubState=dead` and `Result=success`, is a stop that will not run again -- and, when it is there, it carries this
    # transaction's own description.)
    service = engine.unit_state(rt, device, private["deadman"] + ".service")
    if service is None:
        return None
    if service["load"] == "not-found":
        return state
    if (service["description"] == private["description"] and service["active"] == "inactive"
            and service["sub"] == "dead" and service["result"] == "success"):
        return state
    return None


def _arm(rt, device, private):
    """Arm the device-side deadman: a transient timer that stops this action's own server when the flow's lifetime is
    over, whether or not the runner is still there. Armed BEFORE the server, so no server of this action ever runs
    without a lifetime that ends it. F11: the unit's own name must be free first (a timer or a service of that name
    already on the box is refused, never adopted), and the arm's answer is the caller's to check. N1: an arm that did not
    succeed armed NOTHING of this action's -- so the caller stops nothing of that name (a timer someone else made under it
    is never touched), and only a timer read back as armed WITH this transaction's own description is ever stopped."""
    state = _timer_state(rt, device, private)
    if state != "gone":
        _refuse("deadman", "%s: a unit named %s is already on the box (%s); this action never adopts one" % (
            device, private["deadman"], state or "no answer"))
    # (F23: the arm is the engine's ONE builder -- the same one an impairment's and a link cycle's timers come from. This
    # module had a wrapper of its own name for it, which the lint that refuses a hand-built command could not tell from
    # the builder itself: a unit's arm is `engine.deadman_arm`, named once.)
    return rt.run(device, engine.deadman_arm(private["deadman"], private["bound"], deadman_words(private),
                                             description=private["description"]), TIMEOUT)


def _verify_deadman(rt, device, private):
    """The deadman is there and will fire, read back BEFORE the server is started: F11's own proof (its `Id`, a
    `LoadState` and `ActiveState` of systemd's sets, a `NextElapseUSecMonotonic` that is not `infinity`, and the payload
    it runs -- this action's own stop, and no other's), AND (N1) the description of the service it runs, which carries
    this transaction's own token. Anything else refuses the step: nothing of the flow is started. PARTLY P0 (runner 26
    round 9): the description is a READ, and a read the box did not answer is an `Unknown` (nothing is started, and the
    timer this action armed is taken off on the failure path) -- never a refusal that claims the unit is another's."""
    state = _timer_state(rt, device, private)
    if state != "armed":
        _refuse("deadman", "the device's own timer to stop the test's server could not be read back as armed (%s)"
                % (state or "no answer"))
    owned = _described(rt, device, private, private["deadman"] + ".service")
    if owned is None:
        raise engine.Unknown("deadman", "%s: whether the unit that runs this action's own stop is this transaction's could "
                                         "not be read; nothing of the flow is started" % device)
    if not owned:
        _refuse("deadman", "%s: the unit that runs this action's own stop does not carry this transaction's token; this "
                           "action never adopts one" % device)


def _disarm(rt, device, private):
    """Stop this action's deadman and read back that it is gone (F11: the timer AND its service not found, or a timer
    that is there and will not fire; a read that does not say is Unknown, and the engine quarantines). A timer left armed
    would fire later and change the device's fingerprint, so the restore could never be proved. A timer that already
    fired is gone. N1: a stop acts only on a unit the box proves is THIS transaction's -- its own name (the token is in
    it) AND the description the arm wrote -- so a timer someone else made under that name is never stopped, and a read
    that does not say stops nothing either (Unknown, which quarantines)."""
    state = _timer_state(rt, device, private)
    if state is None:
        raise engine.Unknown("deadman", "%s: the device's timer to stop the test's server could not be read; nothing was "
                                        "stopped" % device)
    if state != "armed":
        stopped = engine.deadman_stopped(rt, device, private["deadman"], deadman_words(private))
        if stopped is None:
            raise engine.Unknown("deadman", "%s: the device's timer to stop the test's server could not be read back as "
                                            "stopped" % device)
        return  # (gone, inactive or failed: it will not fire, and nothing of it is this action's to stop)
    owned = _described(rt, device, private, private["deadman"] + ".service")
    if owned is None:
        # (PARTLY P0, runner 26 round 9: the description is a READ made before a stop, and a reply that never came is no
        # verdict on whose the timer is -- kept as unknown by `_take_off`, so this pass's read-back never proves an end on
        # the read that failed. Only a read that PROVES another transaction's token refuses.)
        raise engine.Unknown("deadman", "%s: whether the timer named %s is this transaction's could not be read; nothing "
                                         "was stopped" % (device, private["deadman"]))
    if not owned:
        _refuse("unit", "%s: the timer named %s is not this transaction's; it is never stopped" % (
            device, private["deadman"]))
    answer = rt.run(device, engine.unit_stop(private["deadman"] + ".timer"), TIMEOUT)
    if answer.status not in (0, 5):  # (5: no such unit: it fired, or was never armed)
        raise engine.Refusal("unit", "%s: the device's timer to stop the test's server could not be stopped" % device)
    stopped = engine.deadman_stopped(rt, device, private["deadman"], deadman_words(private))
    if stopped is None:
        raise engine.Unknown("deadman", "%s: the device's timer to stop the test's server could not be read back as "
                                        "stopped" % device)
    if not stopped:
        raise engine.Refusal("unit", "%s: the device's timer to stop the test's server is still armed" % device)


def _server_state(rt, device, private):
    """What the box says of this action's server (T2: the engine's one unit read, `engine.unit_state` -- never the text of
    `systemctl is-active`, whose exit status is no verdict): "active" (its unit runs), "gone" (nothing of it is there),
    or None when the box did not say."""
    state = engine.unit_state(rt, device, private["unit"] + ".service")
    if state is None:
        return None
    if state["load"] == "not-found":
        return "gone"
    if state["load"] not in ("loaded", "merged"):
        return None  # (masked, error, bad-setting, stub: no state this action's server is in)
    if state["active"] == "active":
        return "active"
    if state["active"] in ("inactive", "failed"):
        return "gone"
    return None


def _owned(rt, device, private):
    """Whether the unit of this action's own name is THIS action's: it runs this action's command (F11's payload proof:
    `systemctl cat`'s one `ExecStart=`, compared with `engine.same_command`) AND (N1) it carries the description this
    transaction's arm wrote. False when either read says it is not; None when the box did not show it -- which is no
    ownership either, and NO VERDICT (PARTLY P0, runner 26 round 9: a payload read that did not answer used to be taken
    for another command's, so a cleanup that must keep an unread check as unknown refused instead). A unit someone else
    made under the same name is never this action's: it is never stopped, and never read as this action's server (T1)."""
    payload = engine.unit_payload(rt, device, private["unit"] + ".service")
    if payload is None:
        return None  # (the box did not show the command it runs: no verdict on the unit either)
    if not engine.same_command(payload, server_command(private)):
        return False
    return _described(rt, device, private, private["unit"] + ".service")


def _free(rt, device, unit):
    """The unit `unit` (with its suffix) is NOT on the box, read strictly (F11's `unit_state`): `LoadState=not-found`, and
    nothing else. A unit of that name is never adopted (T1): this action starts its own and stops only its own, so a name
    already taken refuses the step before anything is armed or started, and a read that does not say refuses it too."""
    state = engine.unit_state(rt, device, unit)
    if state is None:
        raise engine.Unknown("unit", "%s: whether a unit named %s is on the box could not be read; nothing was sent" % (
            device, unit))
    if state["load"] != "not-found":
        _refuse("unit", "%s: a unit named %s is already on the box (%s); this action never adopts one" % (
            device, unit, state["load"]))


# (NEW P0, runner 26 round 7: the plan's own memory of a cleanup read this pass did not get. `undo` is called by the
# engine, which swallows what a handler raises and reads the box again -- and a later answer must never stand for the read
# that failed (one cleanup decision is one read, F28). The failure is kept on the plan, where this pass's own read-back
# (`probe`) reads it; a later pass builds its own plan from the record, so nothing is carried across a pass.)
UNREAD = "unread"


def _stopping(rt):
    """Whether the runner's own stop has landed (`Runtime.stop`: the marker the engine's `run` reads before every command).
    A stop is never a cleanup failure a caller may settle: the engine re-raises it, and a phase must not go on past it."""
    stop = getattr(rt, "stop", None)
    return callable(stop) and bool(stop())


def _kept(rt, device, code, message, error):
    """What one cleanup read or stop that did not answer is kept as (NEW P0, runner 26 round 8):

      an `Unknown`     the box said it cannot say -- kept as it is, and never a proof of an end;
      a new `Unknown`  no verdict of this module's at all: the TRANSPORT's own failure (`SSH_COMPLETION_UNKNOWN`, a
                       `_RunnerRefusal`, raised when the stop's or its read-back's reply never came), a session's deadline,
                       an OSError. Nothing of the stop is proved, so it is kept as unknown, and `message` names what was
                       not read (never the failure's own text: it is not this module's to publish);
      None             this module's own verdict (a plain `Refusal`: a unit that is not this action's, a stop the box
                       refused) -- the read-back decides that one, as it always has.

    A stop that LANDED is never kept: `InterruptedError` (and the runtime's own marker) is re-raised as the stop it is."""
    if _stopping(rt):
        raise InterruptedError("the runner was stopped")
    if isinstance(error, engine.Unknown):
        return error
    if isinstance(error, engine.Refusal):
        return None
    return engine.Unknown(code, "%s: %s (%s)" % (device, message, type(error).__name__))


def _take_off(rt, device, private, plan=None):
    """Take this action's server and its deadman off -- `_stop_server`, then `_disarm` -- and KEEP every read the box did
    not answer. Returns the failures in the order they were met. A stop that cannot be MADE (a unit that is not this
    action's, a stop the box refused) is not one of them: the read-back decides that one, as it always has.

    NEW P0: an `Unknown` is the box saying it cannot say, and it is never suppressed into an end -- whatever class the
    failure came in (`_kept`: the transport's own refusal for a reply that never came is no verdict either). The caller
    raises the first once its send has settled (the engine then quarantines), and, where the caller is the `undo` whose
    exception the engine discards, it is also kept on the plan so this pass's own `probe` answers `unknown` for it -- a
    later read never stands in for the one that failed. The plan keeps it even when the CALLER's own send raised:
    `apply` passes its plan in the `finally`, and the `if unread` after it never runs on that path.

    REGRESSION P1: a stop is never settled here. A cancellation (`InterruptedError`, or the runtime's own stop marker)
    that lands inside a cleanup read is re-raised, so the engine re-raises it and a recovery reports no rollback.

    REGRESSION P1: and the deadman is taken off only when the server is PROVED gone (its own read said so) or its stop was
    taken (an exit status of 0 or 5): a stop the box refused, or one nobody could read, leaves the watchdog ARMED, so the
    box still ends a listener the runner could not. The old loop disarmed it anyway, and the server ran to its own runtime
    limit with nothing of the action's left to end it."""
    unread = []
    try:
        _stop_server(rt, device, private)
        off = True
    except InterruptedError:
        raise  # (a stop is a stop: never a cleanup failure the caller may settle)
    except Exception as error:
        off = False
        kept = _kept(rt, device, "unit", "the test's own server could not be stopped", error)
        if kept is not None:
            unread.append(kept)
    if off:
        try:
            _disarm(rt, device, private)
        except InterruptedError:
            raise
        except Exception as error:
            kept = _kept(rt, device, "deadman", "the device's timer to stop the test's server could not be read back as "
                                               "stopped", error)
            if kept is not None:
                unread.append(kept)
    if plan is not None and unread:
        setattr(plan, UNREAD, unread[0])
    return unread


def _stop_server(rt, device, private):
    """Stop this action's own server -- and only while the box shows that the unit of that name runs THIS action's command
    (T1: a payload that is another command's is never stopped). A unit that is already gone (its own bound ended it) is no
    error: the read-back says what the box shows. PARTLY P0 (runner 26 round 9): the ownership check is two READS, and a
    read the box did not answer is an `Unknown` -- never a refusal that claims the unit is another's."""
    state = _server_state(rt, device, private)
    if state is None:
        raise engine.Unknown("unit", "%s: the test's own server could not be read; nothing was stopped" % device)
    if state == "gone":
        return  # (nothing of it is there: nothing to stop)
    owned = _owned(rt, device, private)
    if owned is None:
        raise engine.Unknown("unit", "%s: whether the unit named %s runs this action's server could not be read; nothing "
                                      "was stopped" % (device, private["unit"]))
    if not owned:
        _refuse("unit", "%s: the unit named %s does not run this action's server; it is never stopped" % (
            device, private["unit"]))
    answer = rt.run(device, engine.unit_stop(private["unit"] + ".service"), TIMEOUT)
    if answer.status not in (0, 5):
        raise engine.Refusal("unit", "%s: the test's server could not be stopped" % device)


def _settled(rt, far, private):
    """What the box proves of a flow's leftovers (T3: the probe's read, and the proof a step's own end is): one verdict.

      "ended"    nothing of this action is left: its deadman will not fire (gone, or there and inactive/failed), its server
                 is gone, and its port's listener is gone
      "applied"  something of it is still there and it is this action's to end: its lifetime is still armed (the flow is
                 in place while its server runs under it, or it is armed for a server that is already gone)
      "stuck"    NEW P0 (F28): a server of this action's that still RUNS with no lifetime left -- a leftover nothing would
                 ever end it, so it is never a proved end, and it is this action's to end all the same (the owned stop is
                 its inverse), which is what `_over` attempts once more before it quarantines; `probe` reads it as unknown
      None       anything else -- a read the box did not answer (NEW P0: unknown, and never a state a second read is
                 allowed to turn into a proof), a listener on the port that is not this action's server, or a unit of this
                 action's name that runs another command: unknown, which quarantines
    """
    armed = _timer_state(rt, far, private)
    active = _server_state(rt, far, private)
    taken = listening(rt, far)
    if armed is None or active is None or taken is None:
        return None
    busy = private["port"] in taken  # (any listener on this action's port: this action's server, or another process's)
    running = active == "active"
    if busy and not running:
        return None  # (a listener on this action's port that is not this action's server: not a state it leaves)
    if running and not busy:
        return None  # (a server that runs and does not listen: not a state this action leaves either)
    if running and _owned(rt, far, private) is not True:
        return None  # (T1: a unit of this action's name that runs another command -- or one the box did not show -- is not
        #               this action's server, and a check the box did not answer is no verdict either)
    if armed == "armed":
        return "applied"  # (its lifetime is still armed: this action's to end)
    if armed not in ("gone", "inactive", "failed"):
        return None
    if running:
        return "stuck"  # (T3: a server of this action's with no lifetime left: nothing of it would ever end it)
    return "ended"


# ---- the action ----
def _private(rt, plan):
    """The action's private record, checked as the step was (it is the runner's own 0600 file, and still never trusted
    blindly): its spec in this module's bounds, its address an address of the lease, its far device the one that holds it,
    its port in this module's range and its unit names THIS TRANSACTION's own (`unit_of(ctx, n, port, rt.origin)`,
    `undo_unit_of(ctx, n, port, rt.origin)`: the record's description must be this transaction's token, so a record
    rewritten to name another action's unit -- or another transaction's -- is refused rather than stopped), its source
    role the box the step ran on, the source address it was bound to an eligible address of that box, its far end a
    client of the lease, its bound a lifetime the step's own can produce, and the receipt's public destination and port
    the record's own. A Refusal otherwise: its probe is then `unknown`, and nothing is sent on its words."""
    private = plan.private
    if not isinstance(private, dict) or sorted(private) != sorted(PRIVATE_MEMBERS):
        _refuse("receipt", "the action's private record is out of shape")
    spec = private["spec"]
    if not isinstance(spec, dict) or operands(spec, rt.ctx) != spec:
        _refuse("receipt", "the action's private record is out of shape")
    address = private["address"]
    if not isinstance(address, str):
        _refuse("receipt", "the action's private record is out of shape")
    token = getattr(rt, "origin", None)
    if not isinstance(token, str) or not TOKEN.fullmatch(token) or private["description"] != description(rt):
        _refuse("receipt", "the action's private record is not this transaction's")
    checked_address, far = resolve(rt.ctx, rt.roles, spec)
    if checked_address != address or (far if spec["tool"] == "iperf3" else None) != private["to"]:
        _refuse("receipt", "the action's private record names another destination than its step's")
    if spec["from"] not in rt.roles or rt.roles[spec["from"]] != plan.device:
        _refuse("receipt", "the action's private record names another source role than the box its step ran on")
    # (N6: the receipt's own public members are the record's: a record whose destination or port the receipt does not
    # show is a record of another step's. F26: the receipt's row ALWAYS shows the destination (and, for iperf3, the port),
    # so a `public` that does not -- an empty one, or one with a member removed -- is no receipt's at all: the old check
    # skipped itself when there was nothing to compare.)
    if (not isinstance(plan.public, dict) or plan.public.get("to") != address
            or plan.public.get("port") != private["port"]):
        _refuse("receipt", "the action's private record names another destination or port than its receipt's")
    # (N4: the source the client is bound to is an eligible address of the box the step ran on -- one interface, not a
    # management one, on no way-in link, of the lease's own addresses and none of `outside`)
    if not isinstance(private["source"], str) or private["source"] not in data_addresses(rt.ctx, plan.device):
        _refuse("receipt", "the action's private record names no source address of the box its step ran on")
    # (T4/F26: and the DEVICE every sending end of that box is bound to is the one whose own address that is -- one
    # interface, the one the checked route leaves by, or the record names no path this action could have verified)
    if _bound_device(rt.ctx, plan.device, private["source"]) != private["dev"]:
        _refuse("receipt", "the action's private record names no egress interface of the box its step ran on")
    if spec["tool"] == "iperf3":
        if (not isinstance(private["port"], int) or isinstance(private["port"], bool)
                or _port(private["port"]) != private["port"]
                or private["unit"] != unit_of(rt.ctx, plan.n, private["port"], token)
                or private["deadman"] != undo_unit_of(rt.ctx, plan.n, private["port"], token)
                or not isinstance(private["bound"], int) or isinstance(private["bound"], bool)
                # (N6: the bound is one live planning can produce -- the step's own lifetime, under the module's ceiling)
                or not 1 <= private["bound"] <= min(server_seconds(spec), DEADMAN_SECONDS)):
            _refuse("receipt", "the action's private record is out of shape")
        if far is None:
            _refuse("receipt", "the action's private record names no device to serve the test")
        if rt.ctx.kind(far) not in engine.CLIENT_KINDS:
            _refuse("receipt", "the action's private record names %s, a %s, as the far end of an iperf3 test" % (
                far, rt.ctx.kind(far)))
        # (T4/N4, F28: and the DEVICE the server's own socket is bound to (`--bind-dev`) is the ONE interface of the far
        # end whose own address it serves from -- the interface its path back to the client was proved on, or the record
        # names a device this action never verified)
        if _bound_device(rt.ctx, far, address) != private["far_dev"]:
            _refuse("receipt", "the action's private record names no egress interface of the far end's own")
        want = [plan.device, far] if far != plan.device else [plan.device]
        if plan.devices != want or plan.holds != [[far, "iperf3-%d" % private["port"]]]:
            _refuse("receipt", "the action's private record names another device than its step's")
    else:
        if (private["port"] is not None or private["unit"] is not None or private["deadman"] is not None
                or private["bound"] is not None or private["far_dev"] is not None):
            _refuse("receipt", "the action's private record is out of shape")
        if plan.devices != [plan.device] or plan.holds:
            _refuse("receipt", "the action's private record names another device than its step's")
    return private


class TrafficAction(engine.ActionHandler):
    """`traffic`: a sustained client flow from one device of the lease to a data address of another, with the numbers it
    measured as its read-back. Nothing it starts outlives it: the client is under the box's own `timeout`, the test's
    server is under its own unit's runtime limit and a device-side deadman, and the step is complete only when the
    read-back proves both gone -- the deadman will not fire, the server is gone, its listener is gone."""

    kind = "traffic"
    # (T3: a flow is in place while its server runs under its deadman, so `applied` is a state this action's step can be
    # in mid-flight -- a recovery's. The one verdict that completes a traffic step is `ended`.)
    completes = "ended"

    def receipt(self, plan, declared):
        """N6 (F28): this handler's own half of the receipt binding -- required before any recovery I/O, whatever the
        row's state. `undo-write` skips the PROBE of a row an earlier pass already marked `undone`, so `_private` (which
        does require the destination and the port) is never reached for one: a record whose `public` had its destination
        -- or, for an iperf3 test, its port -- REMOVED was enforced nowhere, because the engine's generic comparison beside
        this one is vacuous for a member that is gone. Both are required here, and they are the record's own: the
        destination the record names, and (an iperf3 record's) the port it names. A record out of shape is no record of
        this receipt's either.

        N6 (runner 26 round 7): the record's own OPERANDS are required the same way. `private.spec` is the declaration's,
        member for member -- and the engine's comparison beside this one skips a `spec` that is not there at all, so a
        record with that member REMOVED passed the binding and the row was taken for a recovery of a step nobody could
        identify. It is required here, and WHICH public members are required is derived from the DECLARATION (`declared`:
        the step's own spec) rather than from the record, so nothing of the record can decide what the record must show."""
        private = plan.private
        if not isinstance(private, dict) or not isinstance(plan.public, dict):
            return False
        if not isinstance(declared, dict) or private.get("spec") != declared:
            return False  # (the record's operands are the declaration's, and they are there)
        if "to" not in plan.public or plan.public["to"] != private.get("address"):
            return False
        if declared.get("tool") == "iperf3":
            return "port" in plan.public and plan.public["port"] == private.get("port")
        return plan.public.get("port") == private.get("port")

    def plan(self, rt, spec, step):
        checked = operands(spec, rt.ctx)
        if not isinstance(spec.get("from"), str) or spec["from"] not in rt.roles:
            _refuse("role", "%s is no role of the recipe" % (spec.get("from"),))
        device = rt.device(spec["from"])
        address, far = resolve(rt.ctx, rt.roles, checked)
        if checked["tool"] == "iperf3":
            if far is None:
                _refuse("address", "%s is no device of the leased testbed's own" % address)
            if rt.ctx.kind(far) not in engine.CLIENT_KINDS:
                _refuse("kind", "%s is %s, a %s: an iperf3 test's far end is a client of the lease" % (
                    far, rt.ctx.kind(far), "device"))
        # (T4/N4: the port is chosen and the box's own iperf3 is read BEFORE the path is proved: the flow's own path is
        # read for its protocol and ITS port, so the port is what the proof needs -- and a tool that cannot bind a socket
        # to its device refuses the step before a route is even looked at. A port in use on the far device refuses it
        # here too.)
        port = None
        if checked["tool"] == "iperf3":
            _bindable(rt, device, far)
            port = port_of(rt, far, rt.ctx.job, rt.n)
        # (T4: the source's own path to the target -- the destination's own route AND the flow's own, bound to the source
        # it names -- read before anything is started, and read again by the send before the client's own command. N4/F26:
        # the interface it leaves by and the source address it names are what every sending end is bound to. T4/N4, F28:
        # an iperf3 flow's own path is read for its TUPLE -- the client's connection by its destination port.)
        dev, source = _egress(rt, device, address, _link(rt.ctx, address), flow=_flow(checked, port, client=True))
        if checked["tool"] == "curl":
            # (T11: the client's own fallback binds the interface's ADDRESS when the kernel refuses its device binding, so
            # the interface must hold exactly one address of the destination's family -- the source this flow was proved
            # from -- or the step is never sent)
            _one_address(rt, device, dev, address, source)
        public, holds, devices = {"to": address}, [], [device]
        unit = undo = bound = far_dev = None
        if checked["tool"] == "iperf3":
            unit, undo = unit_of(rt.ctx, rt.n, port, rt.origin), undo_unit_of(rt.ctx, rt.n, port, rt.origin)
            bound = lifetime(rt, server_seconds(checked))
            public["port"] = port
            holds = [[far, "iperf3-%d" % port]]  # (one traffic step per far device and port, for the whole lease)
            if far != device:
                devices.append(far)
            # (T4/F26: the SERVER's own path back to the client's source is read for EVERY direction -- even an `up` test
            # has the server's replies coming back -- and its sending end is bound to its own address (`-B`), so the route
            # that flow takes must leave by the interface that address is on. T4/N4, F28: and it is read for the tuple its
            # replies really use (their SOURCE port), and the interface it leaves by is the one the server's socket is
            # bound to as well (`--bind-dev`: the ONE interface of the far device that holds the address it serves from).
            far_dev, _ = _far_egress(rt, far, source, address, flow=_flow(checked, port, client=False))
            if far_dev != _bound_device(rt.ctx, far, address):
                _refuse("route", "%s: the path back to %s leaves by %s, which is not the one interface of %s; nothing was "
                                 "sent" % (far, source, far_dev, address))
        private = {"spec": checked, "address": address, "to": far if checked["tool"] == "iperf3" else None,
                   "port": port, "unit": unit, "deadman": undo, "bound": bound, "source": source, "dev": dev,
                   "far_dev": far_dev, "description": description(rt)}
        return {"device": device, "devices": devices, "public": public, "private": private, "holds": holds}

    def apply(self, rt, plan):
        private = _private(rt, plan)
        spec, far = private["spec"], private["to"]
        # (T4: the path is read again immediately before the first byte -- a route can change between the plan and the
        # send, and N4/F26: the source AND the interface it names now are what every sending end is bound to)
        dev, source = _egress(rt, plan.device, private["address"], _link(rt.ctx, private["address"]),
                              flow=_flow(spec, private["port"], client=True))
        if source != private["source"] or dev != private["dev"]:
            _refuse("route", "%s: the path to %s now leaves from %s by %s, not from the source its step was planned on "
                             "(%s by %s); nothing was sent" % (plan.device, private["address"], source, dev,
                                                               private["source"], private["dev"]))
        if spec["tool"] == "curl":
            # (T11: the one address the client's own fallback can bind, read again right before the first byte, as the path
            # above is: an address can be added between the plan and the send)
            _one_address(rt, plan.device, dev, private["address"], source)
        if far is not None:
            taken = listening(rt, far)
            if taken is None:
                raise engine.Refusal("read", "%s: the ports in use could not be read; nothing was sent" % far)
            if private["port"] in taken:
                raise engine.Refusal("port", "%s: port %d is in use; nothing was sent" % (far, private["port"]))
            # (T4/N4: every direction -- the replies come back -- and each end's own tuple, as the plan proved it)
            _far_egress(rt, far, private["source"], private["address"],
                        flow=_flow(spec, private["port"], client=False))
            _free(rt, far, private["unit"] + ".service")  # (T1: the name is free, strictly, before anything is started)
            armed = _arm(rt, far, private)  # (the pre-arm "gone" check, then the arm itself)
            if armed.status != 0:
                # (N1: an arm that failed armed nothing of this action's, so NOTHING of that name is stopped -- a timer
                # someone else made under it is never touched, and a stop is only ever sent to a unit this action proved)
                raise engine.Refusal("deadman", "%s: the device's own timer to stop the test's server could not be "
                                                "armed; nothing was sent" % far)
            try:
                _verify_deadman(rt, far, private)
            except BaseException:
                # (a deadman the box does not show as armed: nothing of the flow is started, and the timer this action
                # armed is taken off again -- only while the box proves it is this transaction's. NEW P0: a read that
                # fails here is kept on the plan, so the step's own read-back after this failure answers `unknown` and
                # quarantines rather than proving an end on a later answer.)
                _take_off(rt, far, private, plan)
                raise
            answer = rt.run(far, rt.argv(*server_words(private)), TIMEOUT)
            if answer.status != 0:
                _take_off(rt, far, private, plan)
                raise engine.Refusal("unit", "%s: the test's own server could not be started; nothing was sent" % far)
            try:
                self._serving(rt, far, private)
            except BaseException:
                _take_off(rt, far, private, plan)
                raise
        unread = []
        try:
            answer = rt.run(plan.device, rt.argv(*client_words(private)), box_seconds(spec) + TIMEOUT)
        finally:
            if far is not None:
                # (the flow is over, whatever became of its client: the server and its deadman are taken off. A stop that
                # cannot be made is not a refusal here -- the read-back is what decides. NEW P0: a read the box did NOT
                # answer is kept, and raised once this send has settled -- a later read never stands in for it, and it is
                # kept on the PLAN too, because the `if unread` below never runs when this send itself raised.)
                unread = _take_off(rt, far, private, plan)
        if unread:
            raise unread[0]
        if far is not None:
            self._over(rt, far, private)  # (T3: the step is complete only when the box proves it ended)
        fields, reason = fields_of(spec["tool"], answer.out, spec)
        return {"completed": fields is not None, "exit_code": answer.status, "fields": fields or {},
                "to": private["address"], "reason": reason}

    def _over(self, rt, far, private):
        """T3: this action's own end, proved -- nothing of it left (`_settled`: the deadman gone, the server gone, its
        listener gone). What is still there AND is this action's to end (`applied`: its lifetime is still armed; `stuck`: a
        server of its own that runs with no lifetime left) has the owned inverse attempted once more, and the box is read
        again. NEW P0 (F28): a read that FAILED (`_settled`'s None) is never retried into a proof -- the box has already
        said it cannot say, and the answer of a second read would be a later success overwriting an earlier unknown within
        one cleanup decision. A flow that cannot be proved over is Unknown, which quarantines, and no measurement is
        published for it."""
        state = _settled(rt, far, private)
        if state == "ended":
            return
        if state not in ("applied", "stuck"):
            raise engine.Unknown("readback", "%s: the test's own server or its deadman could not be read; the flow is not "
                                             "proved over" % far)
        unread = _take_off(rt, far, private)  # (only a leftover the box positively identified: `applied` or `stuck`)
        if unread:
            raise unread[0]  # (NEW P0: a read the retry did not get is no proof of the end -- never a second read's)
        if _settled(rt, far, private) == "ended":
            return
        raise engine.Unknown("readback", "%s: the test's own server or its deadman could not be proved gone; the flow is "
                                         "not over" % far)

    def _serving(self, rt, far, private):
        """The server is up and LISTENING ON THIS ACTION'S OWN ADDRESS AND PORT, held by the very process the unit's own
        `MainPID` names (N5), and the unit is THIS transaction's (its description is the token the arm wrote: F26 -- a
        unit of this action's name is never taken for its server on the socket alone): another process that took the port
        after the free read is never this action's server, and a server that has not bound is not serving. Read on the box
        every LISTEN_WAIT[0] seconds, at most LISTEN_WAIT[1] times. A server that never listens refuses the step (it is
        stopped first); a box that does not say is Unknown.

        NEW P1: the interface ss prints with the socket is compared with the one this action's own server is bound to
        (`--bind-dev <far dev>`): a listener on this action's address and port, held by the unit's own `MainPID`, but bound
        to ANOTHER device is not the server this action started. A box whose ss prints no interface (an older iproute2)
        has said nothing about it, and the socket, the PID and the description are what is proved then."""
        for _ in range(LISTEN_WAIT[1]):
            state = engine.unit_state(rt, far, private["unit"] + ".service")
            if state is None:
                raise engine.Unknown("read", "%s: the test's own server could not be read; nothing was sent" % far)
            if state["active"] == "active" and state["pid"]:
                found = listeners(rt, far)
                if found is None:
                    raise engine.Unknown("read", "%s: the listeners could not be read; nothing was sent" % far)
                if state["description"] == private["description"] and any(
                        _same(address, private["address"]) and port == private["port"]
                        and bound in (None, private["far_dev"]) and state["pid"] in pids
                        for address, bound, port, pids in found):
                    return
            rt.clock.sleep(LISTEN_WAIT[0])
        _refuse("port", "%s: the test's own server never listened on port %d" % (far, private["port"]))

    def undo(self, rt, plan):
        """The proved inverse: this action's own server stopped -- only by its exact name AND only while the box shows the
        unit runs this action's own command -- then its deadman disarmed and read back as stopped. A ping or a curl has
        none: nothing of it is on a box once its send has ended.

        NEW P0: the engine swallows what a handler's undo raises and reads the box again, so a cleanup read the box did not
        answer is kept on the plan as well (`_take_off`): this pass's own read-back then answers `unknown` for it, and the
        recovery quarantines -- a later answer never stands in for the read that failed."""
        private = _private(rt, plan)
        if private["to"] is None:
            return
        unread = _take_off(rt, private["to"], private, plan)
        if unread:
            raise unread[0]

    def probe(self, rt, plan):
        if getattr(plan, UNREAD, None) is not None:
            return "unknown"  # (NEW P0: a cleanup read this pass did not get -- no later answer stands in for it)
        try:
            private = _private(rt, plan)
        except engine.Refusal:
            return "unknown"
        if private["to"] is None:
            # (a ping's or a curl's commands run in the send's own scope, which the send's check proved empty before this
            # read: nothing of the flow is left on either box)
            return "ended"
        seen = _settled(rt, private["to"], private)
        # (NEW P0: a leftover with no lifetime left is this action's to end, and never a proved end -- the probe says
        # unknown for it, exactly as it does for a read the box did not answer)
        return "unknown" if seen in (None, "stuck") else seen


HANDLER = engine.register_action("traffic", TrafficAction())
