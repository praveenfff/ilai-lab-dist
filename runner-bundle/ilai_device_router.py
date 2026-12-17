"""Runner 20's router actions (R20-3), beside the device engine (ilai_device_engine.py), which loads this module and drives
its handlers. This slice ships two actions: `impair` (lab-agent-design.md §5.3), netem loss, delay, jitter and rate on a
device's interface of a link, and `router_link` (F10, runner 26), one interface's down-up cycles with a dwell each. For
an impairment, `direction: both` is the engine's: it is two sides, each a step of its own (its own journal row, its own
inverse, its own deadman and its own read-back), so that handler only ever makes one.

  plan   checks the operands against the handler's own bounds (below), resolves the device's one interface on the link
         (never a management one: G1), reads its root qdisc (`tc -j qdisc show dev IF root`: a kernel default with
         handle 0:, else "already has traffic shaping"), picks this action's handle (1000: to 7fff:) and works out the
         impairment's LIFETIME: min(its `seconds`, the lease's end less the time its own undo needs)
  apply  one journalled send: the root read again, then the DEVICE-SIDE DEADMAN armed and read back (a transient systemd
         timer, `systemd-run --on-active=<lifetime>s --timer-property=AccuracySec=1s
         --unit=ilai-impair-undo-<job>-<n> -- tc qdisc del dev IF root handle H:`, which fires whether or not the runner
         is alive; its name must be free first, and its read-back is the engine's one unit proof, F11), then
         `tc qdisc add dev IF root handle H: netem
         [loss random P%] [delay Dms [Jms]] [rate Rkbit]`, once; the kernel refuses an add over any root but a default
         one (EEXIST), so a root shaped between that read and the add is never replaced. A timer that cannot be read back
         refuses the step BEFORE the netem: nothing is sent
  probe  reads the root and the timer: `applied` only while it is this action's netem with exactly the asked parameters
         and its deadman is armed; `undone` once it is the default root of before and no deadman of this action is armed;
         `ended` when it is the default root of before and the deadman has FIRED (the change was made and its own
         lifetime put it back); `unknown` otherwise (the engine quarantines: QR1)
  undo   one journalled send: the root read, then `tc qdisc del dev IF root handle H:` only while it is this action's
         netem (the kernel refuses a del of a root with another handle: EINVAL), then the deadman stopped and read back
         as stopped. The normal undo proves the inverse and only then stops the timer

Bounds (R32: the operator's decision removes the impair limits -- these testbeds are isolated test environments, so a
loss of 100 %, even on a gateway's path to the controller, is a scenario and not a hazard. What holds is that the
impairment ALWAYS ends, that the restore is proved, and that Lab's own way in is never cut):
loss_pct 0 to 100 with at most 3 decimals (the precision `tc` prints, so the read-back can prove it: a fourth decimal
would be accepted on a number the read-back cannot tell from its neighbour), delay_ms and jitter_ms whole 0..2000 with
jitter only with a delay above 0 (the kernel drops a jitter with no delay, so the read-back could not prove it) and a
jitter above the delay as netem itself takes it, rate_kbit whole 64..10000000 (netem's rate: 1 kbit is 125 bytes a
second, and the read-back shows exactly those bytes), seconds whole 1..1800, at least one of loss_pct, delay_ms and
rate_kbit, and `direction: toward_gateway` (the step's own device) or `both` (the engine's two sides).

Every command is built with `engine.argv` and is one of the engine's fixed templates; the engine journals each send
before it is dispatched, settles it before it is read back, refuses a change on the interface of the runner's own session
and holds the interface for the lease (G3). Nothing here sends anything the engine does not.
"""
import contextlib
import decimal
import json
import os
import re

import ilai_device_engine as engine

TIMEOUT = 30  # (one tc or systemctl command; the engine cuts it to the handler's budget)
# The root qdiscs the kernel attaches by itself (§5.3, L0 to measure on the images): a root of one of these kinds with the
# handle 0: is what deleting the root (`tc qdisc del dev IF root handle H:`) gives back. Any other root (QE's add_sla and apply_rate_limit leave netem or
# htb, F3; a default kind added by hand gets a handle of its own) is refused, as the undo could not put it back exactly.
DEFAULT_ROOTS = ("noqueue", "pfifo_fast", "fq_codel", "fq", "mq")
DEFAULT_HANDLE = "0:"
# This action's handle: 1000: to 7fff:, never 0: (the kernel's default) nor 8000: to ffff: (what the kernel numbers a qdisc
# added without one), so a root no action of this module made never reads back as one.
HANDLE = re.compile(r"[1-7][0-9a-f]{3}:")
# The handler's own bounds, checked again whatever parsed the step, a recovery record's included:
LOSS_PCT_ABOVE = 100  # loss_pct: 0 <= loss_pct <= 100, netem's own range. R32: the operator's decision (2026-12-04) --
#                       the testbeds are isolated test environments, so a loss that cuts a gateway's path to the
#                       controller for its lifetime is a scenario. What protects the run stays: a management link or
#                       interface is refused (G1), the interface of the runner's own session too, the impairment's
#                       lifetime is the device's own timer, and the undo is proved by the fingerprint.
LOSS_DECIMALS = 3  # R32 (D25-06): what the read-back can PROVE, not what netem can store. tc prints the loss with six
#                    significant digits and the proof compares it within LOSS_TOLERANCE (0.0005 percentage points, half of
#                    0.001), so three decimals of a percentage point are the most an impairment can be shown to be: a
#                    fourth would be accepted on a number the read-back cannot tell from its neighbour.
DELAY_MS = 2000  # delay_ms and jitter_ms: whole milliseconds 0..2000 (a jitter above the delay is netem's own)
RATE_KBIT = (64, 10000000)  # rate_kbit: whole 64..10000000 (the grammar's own bounds); netem's rate is 1 kbit = 125 B/s
SECONDS = engine.MAX_SECONDS  # seconds: whole 1..1800. R32: no longer 300 -- the device-side deadman is the lifetime, so
#                               an impairment cannot outlive it whatever the runner does next (or does not do at all).
SPEC_MEMBERS = ("router", "link", "loss_pct", "delay_ms", "jitter_ms", "rate_kbit", "direction", "seconds")
PARAMS = ("loss_pct", "delay_ms", "jitter_ms", "rate_kbit")
PRIVATE_MEMBERS = ("iface", "link", "handle", "before", "params", "unit", "deadman")
# The device-side deadman's unit: the job's and the action's own, so a recovery of that action finds its timer, and two
# impairments of one job never share one (R32, D25-05).
UNIT = re.compile(r"ilai-impair-undo-[A-Za-z0-9_.:-]{1,90}")
UNIT_PREFIX = "ilai-impair-undo-"
# (F43/F44: what ONE pass's own cleanup could not READ, kept on the plan -- never in the record, which a recovery reads
# from the box again. A cleanup read the box did not answer is never settled by a later read, so `probe` answers `unknown`
# for it. The link handler and the traffic module keep theirs the same way.)
UNREAD = "unread"
DEADMAN_SECONDS = 86400  # (the longest a deadman may be armed for; the grammar's 1800 s is far under it)
# What iproute2's `tc -j qdisc show` prints of a netem (tc/q_netem.c netem_print_opt; L0: to check on the images' own):
# `limit` (packets, 1000 unless set), `delay` {delay, jitter, correlation} in seconds only when the latency is not 0,
# `loss-random` {loss, correlation} as a fraction only when the loss is not 0, `rate` {rate, packetoverhead, cellsize,
# celloverhead} (bytes a second; iproute2 6.19 prints it), `ecn`, `gap`, and on newer kernels the random generator's
# `seed`. Any other member (slot, duplicate, reorder, corrupt, loss-state, loss-gemodel) is an impairment this action did
# not ask for.
NETEM_OPTIONS = ("limit", "delay", "loss-random", "rate", "ecn", "gap", "seed")
RATE_OPTIONS = ("rate", "packetoverhead", "cellsize", "celloverhead")
NETEM_LIMIT = 1000
LOSS_TOLERANCE = 5e-6  # (a fraction: half of 0.001 percentage points, far over the %g of iproute2's print)
TIME_TOLERANCE = 5e-5  # (seconds: 50 microseconds, far under the 1 ms between two whole milliseconds)


def _root(rt, device, iface):
    """The root qdisc of `iface` as the box shows it now ({"kind", "handle", ...}), or None when it cannot be read."""
    answer = rt.run(device, rt.argv("tc", "-j", "qdisc", "show", "dev", iface, "root"), TIMEOUT)
    if answer.status != 0:
        return None
    try:
        rows = json.loads(answer.out)
    except ValueError:
        return None
    roots = [row for row in rows if isinstance(row, dict) and row.get("root") is True] if isinstance(rows, list) else []
    if len(roots) != 1 or roots[0].get("dev", iface) != iface:  # (with `dev IF`, tc prints no dev; one it prints is IF)
        return None
    return roots[0]


def _is_default(root):
    return root.get("kind") in DEFAULT_ROOTS and root.get("handle") == DEFAULT_HANDLE


def _is_ours(root, handle):
    return root.get("kind") == "netem" and root.get("handle") == handle


def _refuse(code, message):
    raise engine.Refusal(code, "impair: %s; nothing was sent" % message)


def _real(value):
    """A number a finite float holds (engine.finite_number: never a bool, nan, an infinity or an int too large for a float,
    whose math.isfinite would raise OverflowError: R20-3b 3)."""
    return engine.finite_number(value)


def _whole(value, name, low, high):
    if not _real(value) or value != int(value):
        _refuse("type", "%s must be a whole number" % name)
    if not low <= value <= high:
        _refuse("bound", "%s must be %d to %d" % (name, low, high))
    return int(value)


def _loss(value):
    """loss_pct as the number it is and as netem's word for it (`30%`, `12.5%`: digits, at most LOSS_DECIMALS decimals)."""
    if not _real(value):
        _refuse("type", "loss_pct must be a number")
    if not 0 <= value <= LOSS_PCT_ABOVE:
        _refuse("bound", "loss_pct must be 0 to %d" % LOSS_PCT_ABOVE)
    exact = decimal.Decimal(repr(value)) if isinstance(value, float) else decimal.Decimal(value)
    if exact.as_tuple().exponent < -LOSS_DECIMALS and exact != exact.quantize(decimal.Decimal(1).scaleb(-LOSS_DECIMALS)):
        _refuse("bound", "loss_pct has at most %d decimals (what tc prints, so what the read-back can prove)"
                % LOSS_DECIMALS)
    text = format(exact.normalize(), "f")
    return value, text + "%"


def params_of(members):
    """The netem's operands ({loss_pct, delay_ms, jitter_ms, rate_kbit}, those given) out of `members`, each in the
    handler's bounds, or a Refusal: at least one of loss_pct, delay_ms and rate_kbit; jitter_ms only with delay_ms (the
    kernel drops a jitter with no delay, so the read-back could not prove it), above the delay as netem itself takes it."""
    params = {}
    if "loss_pct" in members:
        params["loss_pct"] = _loss(members["loss_pct"])[0]
    if "delay_ms" in members:
        params["delay_ms"] = _whole(members["delay_ms"], "delay_ms", 0, DELAY_MS)
    if "jitter_ms" in members:
        if "delay_ms" not in params:
            _refuse("required", "jitter_ms needs delay_ms")
        params["jitter_ms"] = _whole(members["jitter_ms"], "jitter_ms", 0, DELAY_MS)
        if params["jitter_ms"] > 0 and params["delay_ms"] == 0:
            # (R32, D25-06: the kernel drops a jitter with no delay, and the read-back would then show a netem this
            # action's own parameters do not describe -- an unprovable jitter accepted as applied.)
            _refuse("bound", "jitter_ms needs a delay_ms above 0: the kernel drops a jitter with no delay, so the "
                             "read-back could not prove it")
    if "rate_kbit" in members:
        params["rate_kbit"] = _whole(members["rate_kbit"], "rate_kbit", RATE_KBIT[0], RATE_KBIT[1])
    if not {"loss_pct", "delay_ms", "rate_kbit"} & set(params):
        _refuse("empty", "an impairment needs loss_pct, delay_ms or rate_kbit")
    return params


def operands(spec):
    """The step's operands, checked: {loss_pct?, delay_ms?, jitter_ms?, rate_kbit?}, or a Refusal before any device is
    read. `direction: both` is the engine's two sides; a handler that is handed one refuses it by name."""
    if not isinstance(spec, dict) or not all(isinstance(key, str) for key in spec):
        _refuse("shape", "the step is an object")
    extra = sorted(set(spec) - set(SPEC_MEMBERS))
    if extra:
        _refuse("value", "impair has no member %s" % extra[0])
    if spec.get("direction", "toward_gateway") not in ("toward_gateway", "both"):
        _refuse("value", "impair's direction is toward_gateway or both")
    if "seconds" not in spec:
        _refuse("required", "impair needs seconds")
    _whole(spec["seconds"], "seconds", 1, SECONDS)
    if not isinstance(spec.get("router"), str) or not isinstance(spec.get("link"), str):
        _refuse("required", "impair needs its router and its link")
    return params_of(spec)


def interface(ctx, device, link):
    """The device's one interface on `link` (F12), never a management one (G1): not one the context lists as its management
    or way in, and not on a link that carries any device's management interface. A Refusal otherwise. R32: the device is
    any device of the testbed Lab writes to (a gateway's or a client's own interface is how the reverse direction is
    impaired)."""
    found_device = ctx.devices.get(device)
    if found_device is None or found_device.kind in ("unknown", "link_monitor"):
        _refuse("kind", "%s is no device of the leased testbed that an impairment may change" % device)
    if link not in ctx.links:
        _refuse("link", "%s is no link of the leased testbed" % link)
    found = ctx.link_interfaces(device, link)
    if len(found) != 1:
        _refuse("link", "%s has %s on link %s: an impairment needs exactly one" % (
            device, "no interface" if not found else "%d interfaces" % len(found), link))
    iface = found[0]
    if not engine.IFACE_NAME.fullmatch(iface):
        _refuse("link", "%s's interface on link %s has a name the runner does not take" % (device, link))
    if ctx.is_management(device, iface) or link in ctx.management_links():
        _refuse("management", "%s on %s is a management interface, Lab's way in" % (iface, device))
    return iface


def unit_of(job, n):
    """This action's deadman unit: the job's and the action's own (`ilai-impair-undo-<job>-<n>`), so that a recovery of
    that action reads the timer it armed and no other (R32)."""
    unit = "%s%s-%s" % (UNIT_PREFIX, job, n)
    if not UNIT.fullmatch(unit):
        _refuse("receipt", "this job's name makes no deadman unit")
    return unit


def lifetime(rt, seconds):
    """The impairment's own lifetime in seconds (R32, D25-05): its declared `seconds`, or less when the lease ends sooner
    -- the deadman must never outlive the lease, and the runner's own undo needs the time the engine reserves for it, plus
    the timer's own accuracy (F11: the arm sets it to DEADMAN_ACCURACY_SECONDS, and it fires that much after its elapse).
    A lease with no time left for a single second of impairment refuses the step before anything is read."""
    deadline = float(seconds)
    until = rt.until
    if until is not None:
        left = until - rt.clock.time() - engine.UNDO_BOUND_SECONDS - engine.DEADMAN_ACCURACY_SECONDS
        deadline = min(deadline, left)
    if deadline < 1:
        _refuse("time", "the lease's end leaves no time for a %d s impairment and its undo" % seconds)
    return int(deadline)


def _private(rt, plan):
    """The action's private record, checked as the step was (it is the runner's own 0600 file, and still never trusted
    blindly): its interface, link, handle, deadman unit and armed seconds in their grammars, its before a kernel default
    root, its operands in the handler's bounds, its holds exactly [[its device, its interface]], and its interface the
    device's one non-management interface on its link in the context. The unit is THIS action's own (`unit_of(job, n)`),
    so a record rewritten to name another action's timer is refused rather than stopping it. A Refusal otherwise: its
    probe is then `unknown`, and nothing is sent on its words."""
    private = plan.private
    if not isinstance(private, dict) or sorted(private) != sorted(PRIVATE_MEMBERS):
        _refuse("receipt", "the action's private record is out of shape")
    if (not isinstance(private["iface"], str) or not engine.IFACE_NAME.fullmatch(private["iface"])
            or not isinstance(private["link"], str) or not engine.LINK_NAME.fullmatch(private["link"])
            or not isinstance(private["handle"], str) or not HANDLE.fullmatch(private["handle"])
            or not isinstance(private["unit"], str) or not UNIT.fullmatch(private["unit"])
            or not private["unit"].startswith(UNIT_PREFIX)
            or private["unit"] != unit_of(rt.ctx.job, plan.n)  # (R32, D25-05: the timer THIS action armed, not another's)
            or not isinstance(private["deadman"], int) or isinstance(private["deadman"], bool)
            or not 1 <= private["deadman"] <= DEADMAN_SECONDS
            or not isinstance(private["before"], dict) or sorted(private["before"]) != ["handle", "kind"]
            or not _is_default(private["before"]) or not isinstance(private["params"], dict)
            or set(private["params"]) - set(PARAMS) or params_of(private["params"]) != private["params"]):
        _refuse("receipt", "the action's private record is out of shape")
    if (plan.devices != [plan.device] or plan.holds != [[plan.device, private["iface"]]]
            or interface(rt.ctx, plan.device, private["link"]) != private["iface"]):
        _refuse("receipt", "the action's private record names another interface than its device's on its link")
    return private


def _deadman_words(private):
    """The exact inverse the deadman runs, as `tc`'s own words: the del of THIS action's handle (the kernel refuses it for
    any other, so a qdisc someone else put there since is never deleted)."""
    return ["tc", "qdisc", "del", "dev", private["iface"], "root", "handle", private["handle"]]


def _arm(rt, device, private):
    """Arm the device-side deadman: a transient systemd timer that runs this action's own inverse when the impairment's
    lifetime is over, whether or not the runner is still there. It is armed BEFORE the netem, so no netem is ever on the
    box without a timer to take it off. F11: the unit's own name must be FREE first -- a timer or a service of that name
    already on the box is refused, never adopted (it is not this action's, and its stop is not this action's to send) --
    and the answer of the arm itself is the caller's to check, inside the region that takes a timer off again."""
    state = timer_state(rt, device, private, _deadman_words(private))
    if state != "gone":
        _refuse("deadman", "%s: a unit named %s is already on the box (%s); this action never adopts one" % (
            device, private["unit"], state or "no answer"))
    return rt.run(device, engine.deadman_arm(private["unit"], private["deadman"], _deadman_words(private)), TIMEOUT)


def timer_state(rt, device, private, words):
    """What the box proves of this action's deadman (R32, D25-05; F11): "armed" (its timer is loaded and active with a
    next elapse that is not `infinity`, AND its own service runs exactly this action's inverse), "gone" (the timer and
    its service are both not found), "inactive"/"failed" as the timer reads, or None when the box did not say -- never
    gone. The engine's one proof (`engine.deadman_proof`) is what all three actions' deadman reads are: `systemctl show`
    with the unit as a positional operand, and `systemctl cat` for the payload."""
    return engine.deadman_proof(rt, device, private["unit"], words)


def _verify_deadman(rt, device, private):
    """The deadman is there and will fire, read back BEFORE the netem is applied (R32, D25-05). Anything else refuses the
    step: nothing of the impairment is sent."""
    state = timer_state(rt, device, private, _deadman_words(private))
    if state != "armed":
        _refuse("deadman", "the device's own timer to take the impairment off could not be read back as armed (%s)"
                % (state or "no answer"))


def _stop_deadman(rt, device, private):
    """Stop this action's timer -- and only this action's (F20, N4, the same rule the link step's stop takes): the unit is
    PROVED first (its live trigger, and the payload it runs, which must be this action's own inverse), and a unit that is
    not proved to be this action's is never stopped on its name; a timer that is already gone, or that is this action's and
    will not fire, has nothing to stop. Then the stop, and the read-back that it is gone (F11: the timer collected with its
    service quiescent, or a timer that is there, this action's, and will not fire; a read that does not say is Unknown, and
    the engine quarantines -- an unproved timer is never left silently). A timer left armed would fire later and delete a
    qdisc that is no longer this action's (the kernel's handle check makes that harmless) and would change the device's
    fingerprint, so the restore could never be proved."""
    proof = timer_state(rt, device, private, _deadman_words(private))
    if proof is None:
        raise engine.Unknown("deadman", "%s: the device's timer to take the impairment off could not be read, so it is not "
                                        "proved this action's and is not stopped" % device)
    if proof == "armed":
        answer = rt.run(device, engine.unit_stop(private["unit"] + ".timer"), TIMEOUT)
        if answer.status not in (0, 5):  # (5: no such unit: it fired between the proof and the stop)
            raise engine.Refusal("tc", "%s: the device's timer to take the impairment off could not be stopped" % device)
    # (F25, N4/L3: the verdict is `deadman_stopped`'s whether or not a stop was sent -- a timer that reads `inactive`
    # because the stop raced its expiry may still have its service running the inverse, and that is waited for, bounded,
    # before it is called stopped.)
    stopped = engine.deadman_stopped(rt, device, private["unit"], _deadman_words(private))
    if stopped is None:
        raise engine.Unknown("deadman", "%s: the device's timer to take the impairment off could not be read back as "
                                        "stopped" % device)
    if not stopped:
        raise engine.Refusal("tc", "%s: the device's timer to take the impairment off is still armed" % device)


def _kept_deadman_read(device, error):
    """What a cleanup's own failure is KEPT as (F44), the rule the traffic module's `_kept` is:

      an `Unknown`      the box said it cannot say -- kept as it is: the timer may still be armed;
      a new `Unknown`   no verdict of this module's at all: a TRANSPORT failure (a reply that never came, a session's
                        deadline, an OSError) -- nothing of the stop is proved, so it is kept as unknown, and the message
                        names what was not read (never the failure's own text: it is not this module's to publish);
      None              this module's own verdict (a plain `Refusal`: a stop the box refused, a timer the box shows still
                        armed) -- the read-back that follows decides that one, and it genuinely does: a timer that is
                        still armed reads back as `applied`, never `ended`/`undone`, so nothing is released."""
    if isinstance(error, engine.Unknown):
        return error
    if isinstance(error, engine.Refusal):
        return None
    return engine.Unknown("deadman", "%s: the device's timer to take the impairment off could not be read back as "
                                      "stopped (%s)" % (device, type(error).__name__))


def _stop_deadman_after(rt, plan, private, error):
    """The timer taken off again after a step that sent nothing of the impairment (F44), and never in place of a STOP and
    never at the cost of a read the box did not answer:

      * an interrupt is the step's answer wherever it landed: raised as it was (when the step's own failure was no
        interrupt), or, when it was, what the cleanup could not read is kept on the PLAN (`UNREAD`) instead, where this
        pass's own read-back answers `unknown` for it -- no later read stands in for the read that failed;
      * a cleanup that could not READ its stop (`_kept_deadman_read`) is the step's OWN `Unknown`, never suppressed into
        the failure that came first: the timer may still be armed, so the engine keeps the row `unknown`, quarantines the
        lease and the interface stays held for a person's Lab free (F43 makes that `Unknown` final before any read-back);
      * anything else -- a stop the box refused, a timer the box shows still armed -- is best-effort, because the read-back
        that follows genuinely decides it (see `_kept_deadman_read`)."""
    try:
        _stop_deadman(rt, plan.device, private)
    except InterruptedError:
        if not isinstance(error, InterruptedError):
            raise  # (a stop of the cleanup's own: raised as it is, with the failure that came first chained to it)
    except Exception as failure:
        kept = _kept_deadman_read(plan.device, failure)
        if kept is None:
            return  # (this module's own verdict: the read-back decides that one)
        setattr(plan, UNREAD, kept)  # (a stop is the answer: what the cleanup could not read is kept separately)
        if not isinstance(error, InterruptedError):
            raise kept


def _near(shown, asked, tolerance):
    return _real(shown) and abs(float(shown) - asked) <= tolerance  # (a float: _real holds that it is one)


def _plain(row, members, value_key, asked, tolerance, others=()):
    """One of netem's parameter objects as asked: `value_key` near `asked`, every member in `others` near its own, no
    correlation, and nothing else in it."""
    if not isinstance(row, dict) or set(row) - set(members):
        return False
    if not _near(row.get(value_key), asked, tolerance):
        return False
    if any(not _near(row.get(key, 0), value, tolerance) for key, value in others):
        return False
    return _near(row.get("correlation", 0), 0, 0)


def _rate_shows(options, kbit):
    """netem's `rate` object as asked (iproute2's JSON: {rate, packetoverhead, cellsize, celloverhead}): the asked
    kilobits a second in bytes (1 kbit is 125 B/s) and no overhead, and when no rate was asked the member is ABSENT -- an
    empty `rate: {}`, a null or one of another shape is no proof of "no rate" (R32, D25-06)."""
    if kbit is None:
        return "rate" not in options
    row = options.get("rate")
    if not isinstance(row, dict) or set(row) - set(RATE_OPTIONS):
        return False
    if type(row.get("rate")) is not int or row["rate"] != kbit * 125:
        return False
    return all(type(row.get(key, 0)) is int and row.get(key, 0) == 0
               for key in ("packetoverhead", "cellsize", "celloverhead"))


def netem_shows(options, params):
    """Whether a netem's `options` (iproute2's JSON) are exactly this action's `params`: the asked loss, delay, jitter and
    rate, each within its tolerance, no correlation, netem's default limit, no ecn and no gap, and no other impairment."""
    if not isinstance(options, dict) or set(options) - set(NETEM_OPTIONS):
        return False
    if "limit" in options and (type(options["limit"]) is not int or options["limit"] != NETEM_LIMIT):
        return False
    if options.get("ecn", False) is not False or not _near(options.get("gap", 0), 0, 0):
        return False
    if "seed" in options and (type(options["seed"]) is not int or options["seed"] < 0):
        return False
    loss = params.get("loss_pct", 0)
    if loss == 0:
        if "loss-random" in options:
            return False
    elif not _plain(options.get("loss-random"), ("loss", "correlation"), "loss", loss / 100.0, LOSS_TOLERANCE):
        return False
    if not _rate_shows(options, params.get("rate_kbit")):
        return False
    delay, jitter = params.get("delay_ms", 0), params.get("jitter_ms", 0)
    if delay == 0:
        return "delay" not in options  # (jitter only comes with a delay: none either)
    return _plain(options.get("delay"), ("delay", "jitter", "correlation"), "delay", delay / 1000.0, TIME_TOLERANCE,
                  others=(("jitter", jitter / 1000.0),))


def _number(value):
    return str(int(value)) if float(value) == int(value) else str(value)


def _netem_words(params):
    """The netem's operands as tc's own words, in the engine's template's order: loss, delay (with its jitter), rate."""
    words = []
    if "loss_pct" in params:
        words += ["loss", "random", _loss(params["loss_pct"])[1]]
    if "delay_ms" in params:
        words += ["delay", _number(params["delay_ms"]) + "ms"]
        if "jitter_ms" in params:
            words += [_number(params["jitter_ms"]) + "ms"]
    if "rate_kbit" in params:
        words += ["rate", "%dkbit" % params["rate_kbit"]]
    return words


class ImpairAction(engine.ActionHandler):
    """`impair`: a netem root qdisc with this action's handle on the device's one interface of the step's link, and a
    device-side timer that takes it off again when its own lifetime is over."""

    kind = "impair"

    def plan(self, rt, spec, step):
        params = operands(spec)
        if spec["router"] not in rt.roles:
            _refuse("role", "%s is no role of the recipe" % spec["router"])
        if spec.get("direction", "toward_gateway") == "both":
            # (the engine makes one Step per side; a handler handed the whole thing refuses it rather than shape one half)
            _refuse("role", "direction both impairs the other end of %s too: name its device as a role of the recipe"
                    % spec["link"])
        device, link = rt.device(spec["router"]), spec["link"]
        iface = interface(rt.ctx, device, link)  # (before anything is read: G1)
        root = _root(rt, device, iface)
        if root is None:
            raise engine.Refusal("read", "%s: the root qdisc of %s could not be read" % (device, iface))
        if not _is_default(root):
            raise engine.Refusal("shaping", "%s on %s already has traffic shaping" % (iface, device))
        handle = "%x:" % (0x1000 + int.from_bytes(os.urandom(2), "big") % 0x7000)
        private = {"iface": iface, "link": link, "handle": handle,
                   "before": {"kind": root["kind"], "handle": DEFAULT_HANDLE}, "params": params,
                   "unit": unit_of(rt.ctx.job, rt.n), "deadman": lifetime(rt, spec["seconds"])}
        return {"device": device, "public": {"iface": iface, "link": link, "handle": handle,
                                             "deadman_s": private["deadman"]},
                "private": private, "holds": [[device, iface]]}

    def apply(self, rt, plan):
        private = _private(rt, plan)
        root = _root(rt, plan.device, private["iface"])  # (in the send, right before the change: still the root it planned)
        if root is None or not _is_default(root) or root["kind"] != private["before"]["kind"]:
            raise engine.Refusal("shaping", "%s: the root qdisc of %s is no longer the one this action planned on; nothing "
                                            "was sent" % (plan.device, private["iface"]))
        # (R32, D25-05: the device's own timer first, read back as armed, and only then the netem: an impairment never
        # reaches the box without a lifetime that ends it, whatever becomes of this runner. F11: the arm's own answer is
        # checked, and a name already on the box is refused before anything is sent -- never adopted.)
        armed = _arm(rt, plan.device, private)
        try:
            if armed.status != 0:
                raise engine.Refusal("deadman", "%s: the device's own timer to take the impairment off could not be armed"
                                    % plan.device)
            _verify_deadman(rt, plan.device, private)
        except BaseException as error:
            # (a timer the box does not show as armed: the impairment is refused before the netem, and the timer armed for
            # it is taken off again, so nothing of this action is left behind. F44: a cleanup that could not READ its stop
            # is the step's own `Unknown` -- never suppressed into the refusal that came first -- and a STOP is never
            # replaced by it.)
            _stop_deadman_after(rt, plan, private, error)
            raise
        # (`add`, not `replace`: the kernel refuses it over any root but a default one, whatever the read above saw)
        words = ["tc", "qdisc", "add", "dev", private["iface"], "root", "handle", private["handle"], "netem"]
        words += _netem_words(private["params"])
        try:
            answer = rt.run(plan.device, rt.argv(*words), TIMEOUT)
        except BaseException as error:
            # (a netem that did not answer: the timer is still armed. It is stopped here, so that a refused or lost add
            # leaves nothing of this action behind; F44: what that stop could not READ is the step's own `Unknown`, and a
            # STOP is never replaced by it.)
            _stop_deadman_after(rt, plan, private, error)
            raise
        if answer.status != 0:
            # (nothing of the impairment is on the box: the timer armed for it is taken off again, and a timer that cannot
            # be stopped refuses the step rather than leaving one to fire later)
            _stop_deadman(rt, plan.device, private)
            raise engine.Refusal("tc", "%s: tc refused the netem on %s" % (plan.device, private["iface"]))

    def undo(self, rt, plan):
        """The proved inverse, then the deadman stopped (R32): `tc qdisc del dev IF root handle H:` only while the root is
        this action's own netem (its handle), read in the undo's own send right before it -- anything else is not deleted
        (QR1: the engine's read-back then quarantines). The kernel checks the handle again as it deletes: a root put there
        between the read and the del is refused, kept. A timer that already fired is gone, and its own inverse already
        ran: the read-back says so."""
        private = _private(rt, plan)
        root = _root(rt, plan.device, private["iface"])
        if root is None:
            raise engine.Refusal("read", "%s: the root qdisc of %s could not be read; nothing was deleted" % (
                plan.device, private["iface"]))
        if _is_ours(root, private["handle"]):
            answer = rt.run(plan.device, rt.argv("tc", "qdisc", "del", "dev", private["iface"], "root", "handle",
                                                 private["handle"]), TIMEOUT)
            if answer.status != 0:
                raise engine.Refusal("tc", "%s: tc refused to delete the netem on %s" % (plan.device, private["iface"]))
        elif not _is_default(root) or root["kind"] != private["before"]["kind"]:
            raise engine.Conflict("shaping", "%s: the root qdisc of %s is neither this action's netem %s nor the root it "
                                            "found; nothing is deleted" % (plan.device, private["iface"],
                                                                          private["handle"]))
        _stop_deadman(rt, plan.device, private)

    def probe(self, rt, plan):
        if getattr(plan, UNREAD, None) is not None:
            return "unknown"  # (F44: a cleanup read this pass did not get -- no later answer stands in for it)
        try:
            private = _private(rt, plan)
        except engine.Refusal:
            return "unknown"
        root = _root(rt, plan.device, private["iface"])
        if root is None:
            return "unknown"
        armed = timer_state(rt, plan.device, private, _deadman_words(private))
        if armed is None:
            return "unknown"
        if _is_ours(root, private["handle"]):
            # (this action's handle: `applied` only with exactly its parameters AND a deadman that will fire; a netem of
            # ours with no lifetime left on the box is no state this action ever leaves, QR1)
            return "applied" if netem_shows(root.get("options"), private["params"]) and armed == "armed" else "unknown"
        if not _is_default(root) or root["kind"] != private["before"]["kind"]:
            return "unknown"
        if armed == "armed":
            # (the netem is not on the box but the timer armed for it still is -- a runner killed between the two, which
            # is a state this action's own undo repairs: it stops the timer. So it is not undone yet.)
            return "applied"
        # (the root is back as it was found and no timer of this action's is left: the device's own timer fired, or an
        # earlier pass's inverse stopped it, and nothing of this action is on the box any more.)
        return "ended"


HANDLER = engine.register_action("impair", ImpairAction())


# ---- F10 (runner 26): the typed `router_link` step -- one interface's down-up cycles with a dwell each ----------------
# A WAN flap is one declared port going down and up N times while something is measured: `cycles` down-up pairs, each
# edge held for its own `down_s` or `up_s`, every edge read back off the box, the interface's original state put back at
# the end, and a device-side timer as the whole sequence's lifetime (armed before the first edge, so a runner that dies
# mid-cycle cannot leave a port down). The one change is `ip link set dev IF up|down` -- a fixed table, no free text --
# and what each edge showed is the receipt's `edges`.
LINK_UNIT = re.compile(r"ilai-link-undo-[A-Za-z0-9_.:-]{1,90}")
LINK_UNIT_PREFIX = "ilai-link-undo-"
LINK_CYCLES = engine.LINK_CYCLES  # (the grammar's own bounds: the handler reads them, never its own copy)
LINK_DWELL = engine.LINK_DWELL
LINK_SETTLE_SECONDS = engine.LINK_SETTLE_SECONDS  # (one edge's read-back: its settle is part of what `seconds` covers)
LINK_COMMAND_SECONDS = engine.LINK_COMMAND_SECONDS  # (F12, L6: one edge's own work besides its settle, which the
#                                                     device-side timer's lifetime must budget and the grammar does not)
LINK_SETTLE_POLL = 0.5
# The timer's own margin past the sequence: it must never fire inside it, and the sequence plus every edge's own commands
# is the most the step can take (F12, L6: `engine.link_hold_seconds`). So the lifetime is `hold + LINK_MARGIN_SECONDS`, or
# the lease's end less the engine's undo bound and the timer's own accuracy -- worked out when the timer is ARMED.
LINK_MARGIN_SECONDS = 60
# (F25, N7: what a DEVICE-SIDE read of the timer must still leave, over the rest of the step: the arm's own round trip and
# the read itself spend a little of LINK_MARGIN_SECONDS, so the read-back requires the rest of the step plus this guard --
# a timer that is about to fire is refused, and one armed for what was asked is not refused for the seconds the arm took.)
LINK_EDGE_MARGIN_SECONDS = 5
LINK_STATES = ("down", "up")
LINK_MODES = ("state", "cycles")
# (F12, L7 / F20, N9: the flag names iproute2 prints, exactly: `ip/ipaddress.c`'s `print_link_flags`, whose `_PF` list is
# LOOPBACK BROADCAST POINTOPOINT MULTICAST NOARP ALLMULTI PROMISC MASTER SLAVE DEBUG DYNAMIC AUTOMEDIA PORTSEL
# NOTRAILERS UP LOWER_UP DORMANT ECHO -- IFF_RUNNING is masked out first, so RUNNING is never printed -- plus the two it
# derives: NO-CARRIER (IFF_UP while IFF_RUNNING is clear) and M-DOWN (a link whose own parent is down). Nothing else is a
# flag: a name outside this set makes the row unreadable, because an ABSENT bit (no UP, no LOWER_UP) is what an edge's
# read-back proves. TRAILERS and LOWER_DOWN are NOT among them -- iproute2 prints NOTRAILERS, and LOWER_DOWN is an
# operstate, never a flag.)
LINK_FLAGS = frozenset(("NO-CARRIER", "LOOPBACK", "BROADCAST", "POINTOPOINT", "MULTICAST", "NOARP", "ALLMULTI",
                        "PROMISC", "MASTER", "SLAVE", "DEBUG", "DYNAMIC", "AUTOMEDIA", "PORTSEL", "NOTRAILERS", "UP",
                        "LOWER_UP", "DORMANT", "ECHO", "M-DOWN"))
# (F12, L2 / F20, N1: the link kinds that are STACKED on another interface -- their IFLA_LINK is the port they are made on,
# so a cycle of that port takes them with it, and a cycle of them is a change to a path off it. Any other kind's IFLA_LINK
# is its PEER (a veth's), which carries nothing of the interface: `linkinfo.info_kind` (printed by `-d` only) is the one
# member that tells them apart.)
LINK_PARENTS = ("vlan", "macvlan", "macvtap", "ipvlan", "ipvtap")
LINK_KIND = re.compile(r"[a-z][a-z0-9_-]{0,15}")  # (a link kind as iproute2 prints it: "ether", "vlan", "bond", "veth")
LINK_SPEC_MEMBERS = ("router", "link", "state", "cycles", "down_s", "up_s", "seconds")
# (F12, L5: what a recovery must be able to re-prove before it acts -- the DEVICE, the interface's own name and identity
# (`ifindex`: a same-name replacement is another interface), the state it was found in, the timer's unit, the exact argv
# the timer was armed with, and the sequence's own record. Nothing in it is trusted on its own: `_link_private` is the one
# validator, and the timer's payload is compared with the one written here.)
LINK_PRIVATE_MEMBERS = ("device", "iface", "ifindex", "link", "mode", "state", "cycles", "down_s", "up_s", "seconds",
                        "before", "unit", "payload", "deadman", "edges", "intent", "outcome")
# What the handler last knew of its own sequence, in the record (F10): None when nothing was recorded (a plan, or a runner
# killed before its first sync -- the box then shows what the sequence left, and this action's undo puts it back), "done"
# once the sequence ran to its end and the state it was found in was proved back, and "cut" when an edge (or the restore)
# did not settle: a box in a state the step could not identify, which the engine quarantines.
LINK_OUTCOMES = (None, "done", "cut")
# (F43: what ONE pass's own cleanup could not READ, kept on the plan -- never in the record, which a recovery reads from
# the box again. F44: an impairment's apply cleanup keeps its own the same way. The traffic module keeps its marker in its
# own module (`UNREAD`, the same name): a cleanup read the box did not answer is never settled by a later read, so `probe`
# answers `unknown` for it. Declared with the impairment's own constants above, because both handlers use it.)


def _link_refuse(code, message):
    raise engine.Refusal(code, "router_link: %s" % message)


def link_operands(spec):
    """The step's operands, checked again whatever parsed it (a recovery record's spec included): its mode -- one change
    (`state`) or a sequence (`cycles` with `down_s` and `up_s`), never both -- and every number in the handler's own
    bounds, a sequence's `seconds` covering it (each edge's dwell and one settle bound per edge). A Refusal before any
    device is read."""
    if not isinstance(spec, dict) or not all(isinstance(key, str) for key in spec):
        _link_refuse("shape", "the step is an object")
    extra = sorted(set(spec) - set(LINK_SPEC_MEMBERS))
    if extra:
        _link_refuse("value", "router_link has no member %s" % extra[0])
    if not isinstance(spec.get("router"), str) or not isinstance(spec.get("link"), str):
        _link_refuse("required", "router_link needs its router and its link")
    if "seconds" not in spec:
        _link_refuse("required", "router_link needs seconds")
    seconds = _whole(spec["seconds"], "seconds", 1, SECONDS)
    if "state" in spec and "cycles" in spec:
        _link_refuse("combination", "router_link takes state (one change) or cycles (a down-up sequence), not both")
    if "cycles" in spec:
        cycles = _whole(spec["cycles"], "cycles", 1, LINK_CYCLES)
        for name in ("down_s", "up_s"):
            if name not in spec:
                _link_refuse("required", "a cycle needs %s: the time the link stays in that state" % name)
        down_s = _whole(spec["down_s"], "down_s", 1, LINK_DWELL)
        up_s = _whole(spec["up_s"], "up_s", 1, LINK_DWELL)
        needed = engine.link_sequence_seconds(cycles, down_s, up_s)
        if seconds < needed:
            _link_refuse("bound", "seconds must cover the whole sequence: cycles x (down_s + up_s + 2 x %d s of settle per "
                             "edge) = %d s" % (LINK_SETTLE_SECONDS, needed))
        return {"mode": "cycles", "state": None, "cycles": cycles, "down_s": down_s, "up_s": up_s, "seconds": seconds}
    if "state" not in spec:
        _link_refuse("required", "router_link needs state (one change) or cycles (a down-up sequence)")
    if "down_s" in spec or "up_s" in spec:
        _link_refuse("combination", "down_s and up_s belong to a sequence (cycles): state is one change")
    if spec["state"] not in LINK_STATES:
        _link_refuse("value", "router_link's state is one of %s" % ", ".join(LINK_STATES))
    return {"mode": "state", "state": spec["state"], "cycles": 0, "down_s": 0, "up_s": 0, "seconds": seconds}


# (the engine's own fixed read of the session's peer, by name: the lint that refuses a hand-built command reads a Name as
# one of the engine's own forms, never as a line formatted here)
SESSION_PEER_READ = engine.SESSION_PEER_READ


def _session_iface(rt, device):
    """The interface the device answers the runner's own session on, read fresh in the device's own session (F12, L1):
    the peer of that session (`$SSH_CONNECTION`, the engine's own read), then `ip -j route get <peer>` by the session's
    WHOLE TCP tuple. None when it cannot be read -- and None too when the route names no interface: an empty or missing
    `dev` is no route this action can trust, never "another interface than the one being changed".

    F23: the sequence and the parse are the engine's own (`engine._way_in`, the one `Runtime.way_in` reads the guard with
    and this action reads before arming and before each change), so a form one of them accepts can never be one the other
    refuses; this action's own strictness on the name it gets back stays here.

    F25 (b): the READ is the engine's own too -- `Runtime.way_in`, on the device's own connection -- and never a command of
    this action's through `rt.run`. Inside a send, `rt.run` wraps the command in the send's systemd scope, so the box sees
    a process whose parent is the scope's shell; a login that is not root has no `$SSH_CONNECTION` of its own (`sudo -n sh
    -c` resets the environment), and the engine's fallback reads its PARENT's -- which inside a scope is no `sudo` at all.
    Every guard this step makes runs inside its own send, so that read answered nothing on a non-root login and refused
    every step. `way_in` sends the same two fixed reads unwrapped, on the same session the change then goes over."""
    dev = rt.way_in(device)
    return dev if isinstance(dev, str) and engine.IFACE_NAME.fullmatch(dev) else None


def _link_fields(row):
    """One row of `ip -j -d link show` as this action reads it, or None when it is no row it can read whole.

    {"ifname", "ifindex", "admin", "carrier", "master", "kind", "parent", "parent_index", "names"}. `admin` is the
    interface's own IFF_UP and `carrier` its IFF_LOWER_UP -- what `ip link set` changes and what an edge's read-back
    shows, and nothing else (F20, N9: NO-CARRIER is a DIFFERENT bit, IFF_RUNNING's, so the two may be printed together
    while a driver's carrier catches up; it is read, never taken for the carrier). `names` are the interface's `ifname` and
    its `altnames` (one interface answers to all of them). `kind` is `linkinfo.info_kind` -- printed by `-d` only -- and
    `parent`/`parent_index` its IFLA_LINK: the PORT a stacked interface is made on, or a veth's PEER. A row whose
    IFLA_LINK its kind does not explain (no `linkinfo` at all) is refused: the two are one member, and nothing else says
    which it is."""
    if not isinstance(row, dict):
        return None
    name, index = row.get("ifname"), row.get("ifindex")
    if (not isinstance(name, str) or not engine.IFACE_NAME.fullmatch(name)
            or type(index) is not int or not 1 <= index <= engine.SAFE_INTEGER):
        return None
    flags = row.get("flags")
    if not isinstance(flags, list) or not flags or len(set(flags)) != len(flags) or not all(
            isinstance(flag, str) and flag in LINK_FLAGS for flag in flags):
        return None  # (an absent bit is what an edge proves, so the row must be one the runner can read whole)
    master = row.get("master")
    if "master" in row and (not isinstance(master, str) or not engine.IFACE_NAME.fullmatch(master)):
        return None
    altnames = row.get("altnames", [])
    if (not isinstance(altnames, list) or len(set(altnames)) != len(altnames)
            or not all(isinstance(other, str) and engine.IFACE_NAME.fullmatch(other) for other in altnames)
            or name in altnames):
        return None
    kind = slave = None
    if "linkinfo" in row:
        info = row["linkinfo"]
        if not isinstance(info, dict):
            return None
        kind, slave = info.get("info_kind"), info.get("info_slave_kind")
        for value in (kind, slave):
            if value is not None and (not isinstance(value, str) or not LINK_KIND.fullmatch(value)):
                return None
        # (the kind's own data -- `info_data`, `info_slave_data`, `info_xstats` -- is the KIND's, not a state this step
        # decides on: a bridge's forward delay, a veth's peer flags, a tunnel's own members. It is not read, and not
        # refused either: `ip -j -d link show` prints one per kind, and no two kinds the same.)
    if "link" in row and "link_index" in row:
        return None  # (iproute2 prints one form or the other: both is no reading of either)
    parent = row.get("link")
    if "link" in row and parent is not None and (not isinstance(parent, str)
                                                 or not engine.IFACE_NAME.fullmatch(parent)):
        return None
    parent_index = row.get("link_index")
    if "link_index" in row and (type(parent_index) is not int or not 1 <= parent_index <= engine.SAFE_INTEGER):
        return None
    if (parent is not None or parent_index is not None) and kind is None:
        return None  # (IFLA_LINK with no kind: a stacked interface's PORT and a veth's PEER cannot be told apart)
    return {"ifname": name, "ifindex": index, "admin": "up" if "UP" in flags else "down",
            "carrier": "LOWER_UP" in flags, "master": master, "kind": kind, "parent": parent,
            "parent_index": parent_index, "names": [name] + list(altnames)}

def _link_state(fields):
    """What this action reads of one interface's own state: its identity, its admin state, its carrier and the bond or
    bridge it is a member of -- the four members every edge, the restore and the read-back decide on."""
    return {"ifindex": fields["ifindex"], "admin": fields["admin"], "carrier": fields["carrier"],
            "master": fields["master"]}


def _link_table(rt, device):
    """Every interface of the box, from ONE detailed read (`ip -j -d link show`: `-d` is what prints
    `linkinfo.info_kind`, without which a stacked interface's PORT and a veth's PEER are one member):
    {ifname: {"ifindex", "master", "parent", "peer", "kind", "names"}}, or None when the box did not answer with a
    table this action can read whole (not JSON, a member twice, a row without a name or an index, a doubled name or
    index, a master, a parent or a peer the table does not name, an interface whose kind or parent cannot be resolved).

    `parent` is the interface a stacked one is made on -- a VLAN's or a macvlan's port, from its `link` (or its
    `link_index`, the form iproute2 prints for a parent in another netns). `peer` is the OTHER end of a veth pair: the same
    member of iproute2's output, and the opposite relation (F25, d). They are never one field: a cycle of a port takes its
    stacked interfaces down with it, and a cycle of one end of a veth pair takes the other end's CARRIER -- a peer of Lab's
    way in is a way in -- but nothing of the peer's own hangs off it.

    F43: the same read boundary as `_link_row` -- a read that did not complete is no table (`engine._read_answer`), never
    an exception out of a guard that owes a refusal, or out of the no-edge cleanup's disarm."""
    answer = engine._read_answer(rt, device, rt.argv("ip", "-j", "-d", "link", "show"), TIMEOUT)
    if answer is None or answer.status != 0:
        return None
    rows = engine.strict_json(answer.out)
    if not isinstance(rows, list) or not rows:
        return None
    table, byindex, byname = {}, {}, {}
    for row in rows:
        fields = _link_fields(row)
        if fields is None or fields["ifname"] in table or fields["ifindex"] in byindex:
            return None
        for other in fields["names"]:
            if other in byname:
                return None  # (one name, two interfaces: no way to tell which one a root or a parent is)
            byname[other] = fields["ifname"]
        table[fields["ifname"]] = {"ifindex": fields["ifindex"], "master": fields["master"],
                                   "parent": fields["parent"], "peer": None, "peer_index": None,
                                   "kind": fields["kind"], "names": fields["names"],
                                   "parent_index": fields["parent_index"]}
        byindex[fields["ifindex"]] = fields["ifname"]
    for name, row in table.items():
        if row["master"] is not None and row["master"] not in table:
            return None  # (a member of something the box does not list: what a cycle of it reaches cannot be told)
        if row["kind"] not in LINK_PARENTS:
            # (not a stacked interface: its IFLA_LINK is its PEER, the other end of a veth pair -- another interface that
            # carries nothing OF this one, and whose own parents and children are none of this interface's business. A
            # peer the box does not name here (a `link_index`: the other end is in ANOTHER netns, and a peer passes the
            # packets of both ends) is a name this graph cannot place -- no graph, as for a port.)
            peer = row["parent"]
            row["parent"] = None
            row["peer_index"] = row["parent_index"]  # (a peer in ANOTHER netns: an index, and no name here)
            if peer is not None:
                if peer == name or peer not in table:
                    return None
                row["peer"] = peer
            continue
        if row["parent"] is None:
            # (a `link_index` is iproute2's form for a link in ANOTHER netns -- the index is that namespace's, and it may
            # name an unrelated interface of this one -- so a stacked interface whose port the box does not name here is
            # no dependency graph this action reads.)
            return None
        port = row["parent"]
        if port == name or port not in table:
            return None  # (a VLAN or a macvlan whose port the box does not list: no dependency graph at all)
        row["parent"] = port
    return table


def _protected(table, roots):
    """The interfaces a cycle of one of `roots` would reach, transitively in BOTH directions: each root itself (under any
    of its names), its master, its own parent (the port a VLAN or a macvlan is made on), the interfaces that name it as
    their master or as their parent (its members and its own stacked children), and so on -- everything whose state it
    carries, or that carries its state -- and, ONE HOP and never walked through, its PEER (F25, d: a veth pair passes the
    packets of both ends, so a peer of Lab's way in is a way in; but nothing of the peer's own hangs off this interface,
    and walking through it would protect a VLAN of a peer the way in never sees). None when a root is no name the table
    has: a way in the graph cannot place is no graph this action decides on.

    F31 (NEW P0): PROTECTED names and TRAVERSED nodes are two sets. They were one, and a peer was put in it -- so a peer
    that is a root in its own right (a management interface that is the session interface's veth peer) was marked seen
    by its partner, and the walk then skipped it when its own turn came: everything behind THAT root (the session
    interface's master, its children) was left unprotected, and a cycle of it was allowed. A peer is protected and not
    walked through; a root is always walked, whoever else reached it first."""
    byname = {}
    for name, row in table.items():
        for other in row["names"]:
            byname[other] = name
    protected, walked, pending = set(), set(), []
    for root in roots:
        name = byname.get(root)
        if name is None:
            return None
        if name not in protected:
            protected.add(name)
            pending.append(name)
    while pending:
        name = pending.pop()
        if name in walked:
            continue
        walked.add(name)
        row = table[name]
        if row["peer_index"] is not None:
            return None  # (this root's peer is in ANOTHER netns: what it carries cannot be told, so no graph)
        if row["peer"] is not None:
            protected.add(row["peer"])  # (protected, and not walked through: its own parents and children are its own)
        for other in (row["master"], row["parent"]):
            if other is not None:
                protected.add(other)
                if other not in walked:
                    pending.append(other)
        for other, other_row in table.items():
            if other_row["master"] == name or other_row["parent"] == name:
                protected.add(other)
                if other not in walked:
                    pending.append(other)
    return protected


def _link_session(rt, device, iface):
    """F12 (L1): the interface of the runner's own session, resolved live right now, and a Refusal when it cannot be read
    or when it IS the one this step would change. It is read BEFORE the timer is armed and again immediately before
    every change: the timer's own payload is an `ip link set` of this interface, so a step that armed first and checked
    later could leave a device-side write aimed at Lab's way in."""
    session = _session_iface(rt, device)
    if session is None:
        _link_refuse("management", "%s: the interface of the runner's own session cannot be read, so no change is sent; "
                                   "nothing was sent" % device)
    if session == iface:
        _link_refuse("management", "%s: %s is the interface of the runner's own session, as the device sees it; nothing "
                                   "was sent" % (device, iface))
    return session


def _link_guard(rt, device, iface, ifindex=None):
    """F12 (L1, L2) / F20 (N1, N3): the interface this step would change, checked live right now, and a Refusal
    otherwise: not the interface of the runner's own session, nor an ancestor of one (the port a VLAN of it is made on,
    its master) nor a descendant of one (a VLAN made on it, a member of it), and not that of any management interface of
    the device either (under any of its names); and not a member of a bond or a bridge at all (which port a cycle of it
    would take down cannot be told). The session is read in the device's own session -- by its whole TCP tuple -- and the
    dependency graph from the box's own ONE detailed read (`ip -j -d link show`): a session interface, a root or a
    topology that cannot be read refuses the step, and nothing is sent. `ifindex`, when given, is the interface this step
    PINNED: the box's own row for that NAME must still be it, because `ip link set dev IF` writes by name (N3). It is
    read before the timer is armed and again immediately before every change, so a port that joins a bond, a route that
    moves onto a VLAN of it, or a same-name replacement, after the plan is caught before the write and not after."""
    session = _link_session(rt, device, iface)
    table = _link_table(rt, device)
    if table is None:
        _link_refuse("read", "%s: the interfaces of the box cannot be read, so what a cycle of %s would reach cannot be "
                             "told; nothing was sent" % (device, iface))
    row = table.get(iface)
    if row is None:
        _link_refuse("read", "%s: %s is not among the interfaces the box lists; nothing was sent" % (device, iface))
    if ifindex is not None and row["ifindex"] != ifindex:
        _link_refuse("read", "%s: %s is no longer the interface this action planned on (%s, not %s): another interface of "
                             "that name is not written; nothing was sent" % (device, iface, row["ifindex"], ifindex))
    if row["master"] is not None:
        _link_refuse("link", "%s on %s is a member of %s: which port a cycle of it would take down cannot be told"
                     % (iface, device, row["master"]))
    if row["peer_index"] is not None:
        # (F25, d: the other end of this interface's veth pair is in ANOTHER netns -- a container's, where the pair's
        # carrier is the container's own network. What a cycle of it would cut cannot be told: nothing is sent.)
        _link_refuse("read", "%s on %s has its peer in another network namespace (index %s): what a cycle of it would "
                             "reach cannot be told; nothing was sent" % (iface, device, row["peer_index"]))
    reached = _protected(table, [session] + sorted(rt.ctx.devices[device].management))
    if reached is None:
        _link_refuse("management", "%s: the interface of the runner's own session (%s) or a management interface is no "
                                   "name the box's own table has, so what a cycle of %s would reach cannot be told; "
                                   "nothing was sent" % (device, session, iface))
    if iface in reached:
        _link_refuse("management", "%s: %s is, or is an ancestor or a descendant of (a parent, a member, the master, a "
                                   "VLAN on it), the interface of the runner's own session or a management interface; "
                                   "nothing was sent" % (device, iface))
    return session


def link_interface(ctx, device, link):
    """The device's one interface on `link` (F10: the same rule an impairment's interface takes, in this step's words),
    never a management one (G1): not one the context lists as its management or way in, and not on a link that carries
    any device's management interface. A Refusal otherwise."""
    found_device = ctx.devices.get(device)
    if found_device is None or found_device.kind in ("unknown", "link_monitor"):
        _link_refuse("kind", "%s is no device of the leased testbed whose link a step may cycle" % device)
    if link not in ctx.links:
        _link_refuse("link", "%s is no link of the leased testbed" % link)
    found = ctx.link_interfaces(device, link)
    if len(found) != 1:
        _link_refuse("link", "%s has %s on link %s: a link cycle needs exactly one" % (
            device, "no interface" if not found else "%d interfaces" % len(found), link))
    iface = found[0]
    if not engine.IFACE_NAME.fullmatch(iface):
        _link_refuse("link", "%s's interface on link %s has a name the runner does not take" % (device, link))
    if ctx.is_management(device, iface) or link in ctx.management_links():
        _link_refuse("management", "%s on %s is a management interface, Lab's way in" % (iface, device))
    return iface


def link_unit_of(origin, job, n):
    """This action's timer: the job's, the action's own number and the TRANSACTION's own random token
    (`ilai-link-undo-<job>-<n>-<origin>`: F20, N4). The token is the engine's per-transaction one -- the receipt's own
    `origin`, the same mechanism a send's token comes from -- so that no other transaction of this job, and no unit anyone
    else armed, can have this name: a recovery reads and stops the timer the action it is undoing armed, and no other. A
    transaction with no token of its own makes no unit at all (a Refusal, before anything is armed)."""
    if not isinstance(origin, str) or not engine.ORIGIN.fullmatch(origin):
        _link_refuse("receipt", "this transaction has no name of its own to make a deadman unit")
    unit = "%s%s-%s-%s" % (LINK_UNIT_PREFIX, job, n, origin)
    if not LINK_UNIT.fullmatch(unit):
        _link_refuse("receipt", "this job's name makes no deadman unit")
    return unit


def link_hold(cycles, down_s, up_s):
    """The most one sequence can take on the box (F12, L6): every dwell and settle bound the grammar counts, one command's
    own time per edge, and the restore's. The device-side timer is armed for this plus LINK_MARGIN_SECONDS -- never for the
    grammar's minimum alone, which a slow box runs past."""
    return engine.link_hold_seconds(cycles, down_s, up_s)


def _remaining_seconds(private, done, guard=0):
    """The most the rest of the step can take from now, `done` edges in (F12, L6; F20, N7/N8): every edge still to be
    made (its settle bound, its own command's time, and -- `guard` -- the way-in and graph reads that precede it), every
    dwell still to be SPENT -- each remaining edge's OWN dwell, `down_s` after a down edge and `up_s` after an up one, not
    the longest of them (an asymmetric cycle is a valid one, and counting the longest refused it) -- and the restore at the
    end of a sequence, with the reads before it. What the fence holds against the device-side timer's own deadline."""
    if private["mode"] == "state":
        # (one change, left in place for the step's own `seconds`: the timer IS that lifetime, and nothing is restored
        # after it by the step itself)
        return private["seconds"] if done == 0 else 0
    last = 2 * private["cycles"]
    left = max(0, last - done)
    dwells = sum(private["down_s"] if number % 2 else private["up_s"] for number in range(done + 1, last + 1))
    return (left * (LINK_SETTLE_SECONDS + LINK_COMMAND_SECONDS + guard) + dwells
            + LINK_SETTLE_SECONDS + LINK_COMMAND_SECONDS + guard)  # (and the restore, after the last edge)


def _fence(rt, private, done, deadline, guard=0):
    """No edge is made that the device's own timer would cut through (F12, L6; F20, N7): the rest of the step must fit
    before the timer fires, or nothing more is sent -- the timer then puts the interface back, and the step is not
    identified. `guard` is the MEASURED cost of the reads that precede an edge, which are the step's time too. A Refusal
    (which the caller turns into the step's own end, `cut` once an edge has been sent)."""
    if deadline is None:
        return
    left = deadline - rt.clock.time()
    need = _remaining_seconds(private, done, guard)
    if need > left:
        _link_refuse("time", "%s: %d s are left before the device's own timer fires and the rest of the step needs %d s; "
                             "no further edge is made" % (private["iface"], int(left), need))


def _device_left(rt, device, private, done, guard=0):
    """The seconds the device's OWN timer has left, read off the box right now (F25, N7), and a Refusal unless they cover
    the rest of the step and `LINK_EDGE_MARGIN_SECONDS`: a runner's own arithmetic cannot see a pause between two edges,
    and a timer that has fired (or is about to) is no lifetime for the edge that follows. `done` edges are in, `guard` is
    the measured cost of the reads that precede the write. A timer that cannot be read, or that is not armed, is no
    lifetime either: the caller refuses before the write."""
    left = engine.timer_remaining(rt, device, private["unit"])
    if left is None:
        _link_refuse("deadman", "%s: the device's own timer to put %s back cannot be read as armed any more, so no further "
                                 "edge is made" % (device, private["iface"]))
    need = _remaining_seconds(private, done, guard) + LINK_EDGE_MARGIN_SECONDS
    if left < need:
        _link_refuse("time", "%s: the device's own timer has %d s left and the rest of the step needs %d s; no further "
                             "edge is made" % (private["iface"], int(left), need))
    # (F31, L6/N7: and the elapse the box reports is held to the LEASE's cutoff too, not only to a minimum. The arm's own
    # command may take up to its timeout while only LINK_COMMAND_SECONDS of the lease is reserved for it -- so the timer
    # the box actually armed can fire past the lease's end less the undo reserve. Such a timer is no lifetime for an edge
    # either: it is refused here, before the write.)
    until = rt.until
    if until is not None:
        cutoff = until - rt.clock.time() - engine.UNDO_BOUND_SECONDS - engine.DEADMAN_ACCURACY_SECONDS
        if left > cutoff:
            _link_refuse("time", "%s: the device's own timer has %d s left and the lease leaves %d s for it less the "
                                 "undo's own %d s; the timer would fire past the lease, so no further edge is made" % (
                                     private["iface"], int(left), int(until - rt.clock.time()),
                                     engine.UNDO_BOUND_SECONDS))
    return left


def link_lifetime(rt, hold):
    """The device-side timer's seconds (F10): `hold` -- the sequence's own worst case, every edge's dwell, settle bound and
    own command (`link_hold`), or a one-change step's `seconds` -- plus LINK_MARGIN_SECONDS, and never less: a lease whose
    end leaves less than that refuses the step. F11: the timer fires DEADMAN_ACCURACY_SECONDS after its elapse, so the
    lease's room is read less the engine's undo bound, the timer's own accuracy and the arm's own command (the timer is
    activated after that command was sent) -- and a timer never outlives the lease. F12, L6: it is worked out again when
    the timer is ARMED, from the sequence and the lease that are left then, so a pause between planning and arming never
    starts a timer the lease no longer holds.

    F31 (L6/N7): the margin is a PROMISE, not a ceiling. The room left used to be the answer itself, so with `hold + 20 s`
    of room the timer was silently armed for `hold + 20 s` -- no margin at all, contrary to what this action says it does.
    A lease that cannot hold the whole margin refuses the step instead."""
    deadline = float(hold + LINK_MARGIN_SECONDS)
    until = rt.until
    if until is not None:
        # (F20, N7: the timer is ACTIVATED after the arm's own command has been sent and answered, so that much of the
        # lease is spent before its lifetime starts: it is budgeted here, with the engine's undo bound and the timer's own
        # accuracy, so the timer never fires past the lease.)
        room = (until - rt.clock.time() - engine.UNDO_BOUND_SECONDS - engine.DEADMAN_ACCURACY_SECONDS
                - LINK_COMMAND_SECONDS)
        if room < deadline:
            _link_refuse("time", "the lease's end leaves %d s for a %d s sequence, its own %d s margin and its undo" % (
                int(room), hold, LINK_MARGIN_SECONDS))
    return int(deadline)


def _intent_ok(intent):
    """One edge the step SENT and has not read back yet (F12, L4), in the receipt's own grammar for an edge without the
    state only a read-back can show -- its number, which edge it was and the monotonic milliseconds since the sequence
    began -- or None when no edge of the step is in flight."""
    return (intent is None or (isinstance(intent, dict) and sorted(intent) == ["at", "edge", "n"]
                               and type(intent["n"]) is int and 1 <= intent["n"] <= engine.LINK_EDGES
                               and intent["edge"] in LINK_STATES
                               and type(intent["at"]) is int and 0 <= intent["at"] <= engine.SAFE_INTEGER))


def _link_sequence_ok(private):
    """The sequence a private record names, in the handler's own bounds: a one-change step has no cycles and no dwell and
    its asked state is one of the two; a sequence has 1 to LINK_CYCLES of them, a dwell of 1 to LINK_DWELL each, and no
    asked state at all."""
    if (type(private["seconds"]) is not int or not 1 <= private["seconds"] <= SECONDS):
        return False
    if private["mode"] == "state":
        return (private["state"] in LINK_STATES and private["cycles"] == 0
                and private["down_s"] == 0 and private["up_s"] == 0)
    return (private["state"] is None
            and all(type(value) is int and low <= value <= high
                    for value, low, high in ((private["cycles"], 1, LINK_CYCLES),
                                             (private["down_s"], 1, LINK_DWELL),
                                             (private["up_s"], 1, LINK_DWELL)))
            and private["seconds"] >= engine.link_sequence_seconds(private["cycles"], private["down_s"],
                                                                   private["up_s"]))


def _link_private(rt, plan):
    """The action's private record, checked as the step was (the runner's own 0600 file, and still never trusted
    blindly): its interface, link, mode, asked state and sequence in their grammars, the state it found the interface in,
    its timer's unit (THIS action's own: `link_unit_of(job, n)`, so a record rewritten to name another action's timer is
    refused rather than stopping it) and its armed seconds, the edges it recorded (the receipt's own grammar, `_edge_ok`:
    one validator), its holds exactly [[its device, its interface]], and its interface the device's one non-management
    interface on its link in the context. A Refusal otherwise: its probe is then `unknown`, and nothing is sent on its
    words."""
    private = plan.private
    if not isinstance(private, dict) or sorted(private) != sorted(LINK_PRIVATE_MEMBERS):
        _link_refuse("receipt", "the action's private record is out of shape")
    before = private["before"]
    if (not isinstance(private["device"], str) or private["device"] != plan.device
            or not isinstance(private["iface"], str) or not engine.IFACE_NAME.fullmatch(private["iface"])
            or type(private["ifindex"]) is not int or not 1 <= private["ifindex"] <= engine.SAFE_INTEGER
            or not isinstance(private["link"], str) or not engine.LINK_NAME.fullmatch(private["link"])
            or private["mode"] not in LINK_MODES
            or not isinstance(private["unit"], str) or not LINK_UNIT.fullmatch(private["unit"])
            or not private["unit"].startswith(LINK_UNIT_PREFIX)
            or private["unit"] != link_unit_of(rt.origin, rt.ctx.job, plan.n)  # (THIS action's timer, not another's)
            or not isinstance(private["deadman"], int) or isinstance(private["deadman"], bool)
            or not 1 <= private["deadman"] <= DEADMAN_SECONDS
            or not isinstance(before, dict) or sorted(before) != ["admin", "carrier"]
            or before["admin"] not in LINK_STATES or not isinstance(before["carrier"], bool)
            or not _link_sequence_ok(private)
            or not isinstance(private["edges"], list) or len(private["edges"]) > 2 * LINK_CYCLES
            or not all(engine._edge_ok(edge) for edge in private["edges"])
            or not _intent_ok(private["intent"])
            or private["outcome"] not in LINK_OUTCOMES):
        _link_refuse("receipt", "the action's private record is out of shape")
    # (the payload is the exact argv the timer was armed with, and it is the state the interface was FOUND in on the
    # interface the record names: a record rewritten in either -- to another state, to another interface -- is one the
    # armed timer's own `systemctl cat` could not match, so it is refused here rather than acted on.)
    if (not isinstance(private["payload"], list) or private["payload"] != _link_words(private["iface"],
                                                                                     before["admin"])):
        _link_refuse("receipt", "the action's private record's payload is not the inverse it names")
    if (plan.devices != [plan.device] or plan.holds != [[plan.device, private["iface"]]]
            or link_interface(rt.ctx, plan.device, private["link"]) != private["iface"]):
        _link_refuse("receipt", "the action's private record names another interface than its device's on its link")
    # (F20, N6; F25, N6: the FULL preimage -- the interface, its own identity, the admin state AND the carrier it was
    # found in -- is bound to the public copy the receipt row publishes for this action. A record whose `before.carrier`
    # was turned from true to false would let an admin-up port with no carrier read back as "the state it was found in",
    # and its restore be called proved; a record whose `ifindex` was rewritten names another interface than the one the row
    # publishes (a same-name replacement is another interface: F12, L5). Either parts ways with the row published beside it
    # here, and nothing is sent on its words.)
    published = plan.public
    if (not isinstance(published, dict) or published.get("iface") != private["iface"]
            or published.get("ifindex") != private["ifindex"]
            or published.get("admin_before") != before["admin"]
            or published.get("carrier_before") is not before["carrier"]):
        _link_refuse("receipt", "the action's private record is not the one its receipt row publishes")
    return private


def _link_row(rt, device, iface, ifindex=None, timeout=TIMEOUT):
    """`ip -j -d link show dev IF`'s one row as this action reads it: {"ifindex", "admin", "carrier", "master"}, or None
    when the box did not answer with exactly that one row this action can read (no such interface, a text answer, a
    member given twice, another interface's row, a flag name iproute2 does not print, an `ifindex` that is no number).
    `admin` is the interface's own IFF_UP and `carrier` its LOWER_UP -- what `ip link set` changes and what an edge's
    read-back shows -- and `master` the bond or bridge it is a member of, when it is one. `ifindex`, when given, is the
    interface this action pinned: a same-name row with another index is another interface, and no reading of this one
    (F12, L5). The DETAILED form is the one read the whole step uses (`_link_table`): `-d` is what prints the kind that
    tells a stacked interface's port from a veth's peer, so a row is read the same way wherever it comes from (F20).

    F43 (NEW P0): and a read that did not COMPLETE at all -- a lost reply, a timeout, the transport's own refusal -- is no
    reading either (`engine._read_answer`, the one boundary every read of this runner takes): None, which every caller of
    this already reads as "the box did not say" (a refusal where nothing was sent, an `Unknown` where a timer was armed
    and cannot be proved off, `unknown` from a probe). It used to escape as that exception, so the no-edge cleanup's port
    read bypassed the `Unknown` its disarm owes -- the exception was suppressed and the step was settled by the read that
    followed it. An interrupt is not a read failure: a STOP still propagates, to the caller's cleanup."""
    answer = engine._read_answer(rt, device, rt.argv("ip", "-j", "-d", "link", "show", "dev", iface), timeout)
    if answer is None or answer.status != 0:
        return None
    rows = engine.strict_json(answer.out)
    if not isinstance(rows, list) or len(rows) != 1:
        return None
    fields = _link_fields(rows[0])
    if fields is None or fields["ifname"] != iface:
        return None
    if ifindex is not None and (type(ifindex) is not int or fields["ifindex"] != ifindex):
        return None
    return _link_state(fields)


def _wait_state(rt, device, iface, wanted, since, ifindex=None):
    """The box read back until it shows `wanted` ({"admin", "carrier"}), at most LINK_SETTLE_SECONDS from `since` -- the
    instant the change was sent -- and never past the phase's own bound (F12, L8): what it showed, or None when it never
    did (or could not be read). The admin state is immediate and the carrier's is not, so an edge is proved by the
    reading that shows BOTH, never by an earlier one -- and a reply that arrives after the bound is no reading of it,
    whatever it shows.

    F35 (NEW P0): and only a READING is asked again. The poll used to run on any answer, so a box that answered the first
    read of an edge with something no reading of the pinned interface holds (a member twice, a flag name iproute2 does not
    print, another interface's row, another `ifindex`) and the next one with a valid row PROVED the edge on an answer the
    runner had already refused. An answer that is no reading is final: None, and the edge is `cut` (unknown, quarantined),
    exactly as an edge whose state never settles. What is waited for is a valid reading whose state has not settled yet."""
    end = since + LINK_SETTLE_SECONDS
    while True:
        now = rt.clock.time()
        # (F20, L8: the read is cut to what is left of BOTH the settle bound and the phase's own bound, and a read that
        # cannot complete inside them is never STARTED -- the old floor of a second asked the box for a second with 0.2 s
        # left, and answered after the bound, which is no reading of the edge either.)
        phase = rt.remaining()
        bound = end if phase is None else min(end, now + phase)
        left = bound - now
        if left <= 0:
            return None
        row = _link_row(rt, device, iface, ifindex, timeout=min(TIMEOUT, left))
        now = rt.clock.time()
        if row is None or now > bound:
            return None  # (F35: no reading of this interface -- or one that came back past the bound: no retry into one)
        seen = {"admin": row["admin"], "carrier": row["carrier"]}
        if seen == wanted:
            return seen
        left = bound - rt.clock.time()
        if left <= 0:
            return None
        rt.clock.sleep(min(LINK_SETTLE_POLL, left))


def _dwell(rt, private, seconds):
    """The dwell between two edges, capped to the phase's own bound (F12, L8): a dwell that bound cuts short is the step's
    own end, not a shorter dwell -- the sequence cannot finish, and the timer armed for it puts the interface back."""
    left = rt.remaining()
    if left is not None and left < seconds:
        raise engine.Unknown("time", "%s: the phase's own bound leaves %d s of the %d s dwell; the sequence cannot finish"
                             % (private["iface"], int(left), seconds))
    rt.clock.sleep(seconds)


def _guard(rt, device, private):
    """The live guard, and what it COST (F20, N7): its reads are the step's own time, and the fence that follows it must
    count them -- a guard that took longer than the sequence's budget leaves an edge the timer would cut through."""
    at = rt.clock.time()
    _link_guard(rt, device, private["iface"], private["ifindex"])
    return rt.clock.time() - at


def _edge(rt, device, private, n, edge, start, deadline):
    """One edge of the sequence: its change -- one of the two fixed forms, `ip link set dev IF up|down`, inside the box's
    own `timeout` for the seconds the device-side timer has left less the guard (F25, N7) -- and then the state it must
    leave, read back within the settle bound. Its record is what the receipt shows: its number, which edge it was, the
    monotonic milliseconds since the sequence began and the state the box showed. F12 (L4): the edge is written into the
    private record as SENT before it is sent, and as proved only once the box showed it -- a command that was sent may have
    landed, whatever its answer says, so an edge whose state does not settle is `unknown` (the engine quarantines) with its
    intent still in the record, and no later edge is made on a reading that cannot be identified."""
    _fence(rt, private, n - 1, deadline)  # (F12, L6: never an edge the device's own timer would cut through)
    cost = _guard(rt, device, private)  # (F12/F20: read live again, right before this edge, on the interface pinned)
    # (F20, N7: the deadline is checked AGAIN here, with the guard's measured cost counted -- the fence above is the one
    # that ran before the reads, and a box that took its time in them would otherwise get the edge after the timer fired)
    _fence(rt, private, n - 1, deadline, cost)
    # (F25, N7: and the DEVICE's own clock, immediately before the write: the timer's `NextElapseUSecMonotonic` less the
    # box's uptime must still cover this edge and everything after it, or no edge is made. The write itself runs under the
    # box's `timeout` for what is left less the guard, so a kernel that is slow about it cannot land the edge after the
    # timer that puts the port back has fired.)
    left = _device_left(rt, device, private, n - 1, cost)
    bound = int(left) - LINK_EDGE_MARGIN_SECONDS
    if bound < 1:
        _link_refuse("time", "%s: the device's own timer has %d s left, which is no bound to write an edge under" % (
            private["iface"], int(left)))
    intent = {"n": n, "edge": edge, "at": int((rt.clock.time() - start) * 1000)}
    private["intent"] = intent  # (before the send: a runner killed now leaves the edge it may have landed)
    try:
        rt.checkpoint(required=True)  # (F20, N5: ON DISK before the edge is sent, or the edge is not sent at all)
    except engine.Refusal:
        private["intent"] = None  # (nothing was sent, so nothing may have landed; the engine holds the lease)
        raise
    since = rt.clock.time()
    try:
        answer = rt.run(device, rt.argv("timeout", str(bound), "ip", "link", "set", "dev", private["iface"], edge),
                        TIMEOUT)
    except engine.Refusal:
        # (the engine's own guard refused it before it was dispatched -- the session's interface, a deadline, a template:
        # nothing of the edge reached the box, so the record says so and the step is not left looking like one that may
        # have landed. Any other failure (a lost reply) is not this: the command may be on its way.)
        private["intent"] = None
        with contextlib.suppress(Exception):
            rt.checkpoint()
        raise
    seen = _wait_state(rt, device, private["iface"], {"admin": edge, "carrier": edge == "up"}, since,
                       private["ifindex"])
    if seen is None:
        raise engine.Unknown("readback", "%s: %s did not show %s within %d s of its edge%s" % (
            device, private["iface"], edge, LINK_SETTLE_SECONDS,
            " (the box refused it)" if answer.status != 0 else ""))
    proved = {"n": n, "edge": edge, "at": intent["at"], "observed": seen}
    private["edges"].append(proved)
    private["intent"] = None
    rt.checkpoint()
    return proved


def _link_recognised(private, seen):
    """Whether `seen` ({"admin", "carrier"}) is a state this record EXPLAINS (F12, L5; F20, N6): the state the interface
    was found in, or the state an edge of this record made -- the one its last PROVED edge left, or the one the edge it
    sent and has not proved yet asked for. Nothing else is a state to write an inverse from: a carrier lost since the
    probe, or an admin state no edge of this record made, is a box this record does not explain."""
    if seen == private["before"]:
        return True
    states = []
    if private["edges"]:
        last = private["edges"][-1]["edge"]
        states.append({"admin": last, "carrier": last == "up"})
    if private["intent"] is not None:
        edge = private["intent"]["edge"]
        states.append({"admin": edge, "carrier": edge == "up"})
    return seen in states


def _restore(rt, device, private):
    """The one inverse: the state the interface was FOUND in, sent only while the box is not in it (a change is undone
    only while it is still there) and only from a state this record explains, and then read back as exactly that state --
    admin and carrier both, within the settle bound. A box that cannot be read, or a state that does not come back, is a
    Refusal or an Unknown: nothing is claimed restored on a reading that does not show it.

    F25 (N6/L5): the state this record explains is read AFTER the guard and never before it -- the guard's own reads take
    time, and a carrier lost inside them was a write sent from a state the record does not explain. The read that decides
    is the LAST thing before the write (the kernel's own rename race between the two remains, documented)."""
    row = _link_row(rt, device, private["iface"], private["ifindex"])
    if row is None:
        raise engine.Refusal("read", "%s: the state of %s could not be read; nothing was sent" % (device, private["iface"]))
    if {"admin": row["admin"], "carrier": row["carrier"]} == private["before"]:
        return
    _guard(rt, device, private)  # (F12/F20: the inverse is read live too, on the pinned interface, never at the way in)
    row = _link_row(rt, device, private["iface"], private["ifindex"])
    if row is None:
        raise engine.Refusal("read", "%s: the state of %s could not be read; nothing was sent" % (device, private["iface"]))
    seen = {"admin": row["admin"], "carrier": row["carrier"]}
    if seen == private["before"]:
        return  # (the guard's own time put it back -- or the box was never changed: nothing is sent)
    if not _link_recognised(private, seen):
        raise engine.Unknown("readback", "%s: %s is in a state this action's record does not explain (%s, carrier %s); "
                                         "nothing is sent" % (device, private["iface"], row["admin"],
                                                              "yes" if row["carrier"] else "no"))
    since = rt.clock.time()
    answer = rt.run(device, rt.argv("ip", "link", "set", "dev", private["iface"], private["before"]["admin"]), TIMEOUT)
    if answer.status != 0:
        raise engine.Refusal("link", "%s: the box refused to set %s %s" % (
            device, private["iface"], private["before"]["admin"]))
    if _wait_state(rt, device, private["iface"], private["before"], since, private["ifindex"]) is None:
        raise engine.Unknown("readback", "%s: %s is not back in the state it was found in within %d s" % (
            device, private["iface"], LINK_SETTLE_SECONDS))


def _link_words(iface, admin):
    """The one inverse a link step ever arms: `ip link set dev IF <the state the interface was found in>`, as the fixed
    table's own words (never the state a step asked for: a step that fails still leaves the interface as it was)."""
    return ["ip", "link", "set", "dev", iface, admin]


def _link_deadman_words(private):
    """The exact inverse the timer runs, as the record wrote it (F12, L5: `payload`, which the one validator holds to the
    interface and the state it was found in -- so a record rewritten to name another interface, or another state, is no
    record this action acts on)."""
    return list(private["payload"])


def _link_free(rt, device, private):
    """F25 (N7): the unit's own name must be free BEFORE the timer's length is worked out -- the read that says so is the
    step's own time, and a lifetime computed before it is that much longer than the timer can cover. F11: a timer or a
    service of that name already on the box is refused, never adopted (it is not this action's, and its stop is not this
    action's to send)."""
    state = timer_state(rt, device, private, _link_deadman_words(private))
    if state != "gone":
        _link_refuse("deadman", "%s: a unit named %s is already on the box (%s); this action never adopts one" % (
            device, private["unit"], state or "no answer"))


def _link_arm(rt, device, private):
    """Arm the device-side timer: a transient systemd timer that sets the interface back to the state it was found in when
    the sequence's own lifetime is over, whether or not the runner is still there. It is armed BEFORE the first edge, so
    no edge is ever made without a lifetime that puts the interface back. Its name was proved free just above
    (`_link_free`, before its length was worked out: F25, N7), and the arm's answer is the caller's to check, inside the
    region that takes a timer off again."""
    return rt.run(device, engine.deadman_arm(private["unit"], private["deadman"], _link_deadman_words(private)), TIMEOUT)


def _link_verify_deadman(rt, device, private, need):
    """The timer is there and will fire, read back BEFORE the first edge (F11: its own `Id`, a `LoadState` and
    `ActiveState` of systemd's sets, a `NextElapseUSecMonotonic` that is not `infinity`, and the payload it runs, which is
    this action's own inverse -- so neither another unit nor a same-name timer someone else armed is ever taken for it).
    Anything else refuses the step: nothing of the sequence is sent.

    F25 (N7): the elapse is read on the box's OWN clock (`engine.timer_remaining`: the instant less the box's uptime) and
    must still cover the rest of the step plus `LINK_EDGE_MARGIN_SECONDS` -- the runner's arithmetic about its own clock
    is no proof that the timer the box armed will outlast the sequence."""
    state = timer_state(rt, device, private, _link_deadman_words(private))
    if state != "armed":
        _link_refuse("deadman", "the device's own timer to put %s back could not be read back as armed (%s)"
                % (private["iface"], state or "no answer"))
    left = _device_left(rt, device, private, 0, 0)
    if left < need:
        _link_refuse("time", "the device's own timer to put %s back has %d s left and the sequence needs %d s" % (
            private["iface"], int(left), need))
    return left


def _link_stop_deadman(rt, device, private):
    """Stop this action's timer -- and only this action's (F20, N4): the unit is PROVED first (its live trigger, and the
    payload it runs, which must be this record's own inverse), and a unit that is not proved to be this action's is never
    stopped on its name. Then the stop, and the read-back that it is gone (F11: the timer collected with its service
    quiescent, or a timer that is there, this action's, and will not fire; a read that does not say is Unknown, and the
    engine quarantines). One left armed would fire later on a box that is already as it was, and would change the device's
    fingerprint, so no restore could ever be proved.

    A timer that is already gone, or that is this action's and will not fire, has nothing to stop: no `systemctl stop` is
    sent for it (a stop is a write to a name, and a name is not an identity)."""
    proof = timer_state(rt, device, private, _link_deadman_words(private))
    if proof is None:
        raise engine.Unknown("deadman", "%s: the device's timer to put %s back could not be read, so it is not proved this "
                                        "action's and is not stopped" % (device, private["iface"]))
    if proof == "armed":
        answer = rt.run(device, engine.unit_stop(private["unit"] + ".timer"), TIMEOUT)
        if answer.status not in (0, 5):  # (5: no such unit: it fired between the proof and the stop)
            raise engine.Refusal("link", "%s: the device's timer to put %s back could not be stopped" % (
                device, private["iface"]))
    # (F25, N4/L3: ONE rule, whether or not a stop was sent -- `deadman_stopped`: the timer not armed AND its own service
    # quiescent, waited for (bounded) because a stop can race the timer's expiry and leave the inverse still starting.)
    stopped = engine.deadman_stopped(rt, device, private["unit"], _link_deadman_words(private))
    if stopped is None:
        raise engine.Unknown("deadman", "%s: the device's timer to put %s back could not be read back as stopped" % (
            device, private["iface"]))
    if not stopped:
        raise engine.Refusal("link", "%s: the device's timer to put %s back is still armed" % (device, private["iface"]))


def _link_still(rt, device, private):
    """The pinned interface's own state, read live right now, and a Refusal unless it is exactly the state the record
    holds (F31, NEW P0): `ip link set dev IF` writes by NAME whatever the interface is doing, so a port that came up (or
    lost its carrier) since the plan is a state this action's own inverse was never written for -- and the timer's payload
    is that inverse, run with no runner in the picture. `ifindex` is the pinned identity, so a same-name replacement is no
    reading of it either."""
    row = _link_row(rt, device, private["iface"], private["ifindex"])
    if row is None:
        raise engine.Refusal("read", "%s: the state of %s could not be read; nothing was sent" % (
            device, private["iface"]))
    if {"admin": row["admin"], "carrier": row["carrier"]} != private["before"]:
        raise engine.Refusal("link", "%s: %s is no longer in the state this action planned on; nothing was sent" % (
            device, private["iface"]))


def _link_disarm(rt, device, private):
    """Take the timer off again after a step that sent NO edge (F12, L4): only once a fresh read shows the interface in
    the state it was found in -- the timer is what puts that state back, so it is never stopped on a box that is not in
    it, and a box that does not show it keeps the timer armed (and the step is unknown). A port the box did not answer for
    at all is no reading of that state either (F43: `_link_row` answers None for a read that did not complete, as it does
    for a row that is no reading of the pinned interface)."""
    row = _link_row(rt, device, private["iface"], private["ifindex"])
    if row is None:
        raise engine.Unknown("readback", "%s: the state of %s could not be read, so the timer that puts it back is left "
                                         "armed" % (device, private["iface"]))
    if {"admin": row["admin"], "carrier": row["carrier"]} != private["before"]:
        raise engine.Unknown("readback", "%s: %s is not in the state it was found in, so the timer that puts it back is "
                                         "left armed" % (device, private["iface"]))
    _link_stop_deadman(rt, device, private)


def _link_disarm_after(rt, device, private, plan, error):
    """The timer taken off again after a step that sent NO edge -- and a disarm that could not be READ is no cleanup
    (F39): the timer may still be armed, so its `Unknown` is the step's own answer (the engine keeps the row `unknown`
    and quarantines the lease, and the interface stays held for a person's Lab free), never suppressed in favour of
    whatever failed first. Any other failure of the cleanup is no answer of its own -- the failure that came first is,
    and it is raised as it was.

    F43 (NEW P1): and a cleanup is never the answer to a STOP. An interrupt that landed in the step is the step's own
    answer -- the engine re-raises it and the run's cleanup then puts the box back, reading it again -- so it is raised as
    it was, and what the cleanup could not read is kept on the PLAN (`UNREAD`) instead: this pass's own read-back answers
    `unknown` for it, and no later read stands in for the read that failed. An interrupt of the cleanup's own is a stop
    too, and the step's failure is the one that came first.

    F45 (NEW P1, the fault sweep): and a STOP that did not ANSWER is no stop -- the one rule the impairment's
    `_stop_deadman_after` and the traffic module's `_take_off` already keep. `except BaseException: pass` here dropped the
    transport's own failure of the stop (a reply that never came, a session's deadline, an OSError), so the step answered
    with the failure that came first, the engine probed a box whose timer was still armed into `applied`, and nothing was
    quarantined: a device-side timer left armed on a lease nobody was told to free. It is kept as an `Unknown` now
    (`_kept_disarm_read`), exactly as the other two modules keep theirs; a failure that IS this module's own verdict (the
    box refusing the stop, a timer the box still shows armed) is left to the read-back that follows, which decides it."""
    try:
        _link_disarm(rt, device, private)
    except InterruptedError:
        if not isinstance(error, InterruptedError):
            raise  # (a stop of the cleanup's own: raised as it is, with the failure that came first chained to it)
    except engine.Unknown as unknown:
        if not isinstance(error, InterruptedError):
            raise
        setattr(plan, UNREAD, unknown)  # (a stop is the answer: what the cleanup could not read is kept separately)
    except BaseException as failure:
        kept = _kept_disarm_read(device, private, failure)
        if kept is None:
            return  # (this module's own verdict: the read-back that follows decides that one)
        setattr(plan, UNREAD, kept)  # (a stop is the answer: what the cleanup could not prove off is kept separately)
        if not isinstance(error, InterruptedError):
            raise kept


def _kept_disarm_read(device, private, error):
    """What a link step's own no-edge cleanup is KEPT as (F45), the rule the impairment's `_kept_deadman_read` and the
    traffic module's `_kept` are:

      an `Unknown`      the box said it cannot say -- kept as it is: the timer may still be armed;
      a new `Unknown`   no verdict of this module's at all: a TRANSPORT failure (a reply that never came, a session's
                        deadline, an OSError) -- nothing of the stop is proved, so it is kept as unknown, and the message
                        names what was not read (never the failure's own text: it is not this module's to publish);
      None              this module's own verdict (a plain `Refusal`: a stop the box refused, a timer the box shows still
                        armed) -- the read-back that follows decides that one, and it genuinely does: a timer that is
                        still armed reads back as `applied`, never `ended`/`undone`, so nothing is released."""
    if isinstance(error, engine.Unknown):
        return error
    if isinstance(error, engine.Refusal):
        return None
    return engine.Unknown("deadman", "%s: the device's timer to put %s back could not be read back as stopped (%s)" % (
        device, private["iface"], type(error).__name__))


def link_bound(plan, declared):
    """F25 (N6/L5): whether this action's private record is the one the step's own DECLARATION describes -- the operands the
    sequence was planned with, member for member: its mode, its asked state, its cycles, its dwells and its `seconds`.
    The receipt's `params` are the declaration's (`engine.params_of`), so a record whose `up_s` was turned from 1 to 2 while
    the declaration still says 1 parts ways with the step it claims to be, and a recovery refuses it before anything is
    read or sent. A declaration out of shape, or a mode the declaration does not have, is no match either."""
    private = plan.private
    if not isinstance(private, dict) or not isinstance(declared, dict):
        return False
    if private.get("mode") == "cycles":
        if "state" in declared or any(name in declared for name in ("cycles", "down_s", "up_s", "seconds")) is False:
            return False
        return all(declared.get(name) == private.get(name) for name in ("cycles", "down_s", "up_s", "seconds"))
    if private.get("mode") == "state":
        if "state" not in declared or any(name in declared for name in ("cycles", "down_s", "up_s")):
            return False
        return declared.get("seconds") == private.get("seconds") and declared.get("state") == private.get("state")
    return False


class RouterLinkAction(engine.ActionHandler):
    """`router_link` (F10): one interface of the declared link, `cycles` down-up pairs with the step's own `down_s` and
    `up_s` between the edges, every edge read back, and the state it was found in put back at the end; `state` alone is
    the one-change form, left in place for the step's own undo to put back.

      plan   checks the operands against the handler's own bounds, resolves the device's one interface on the link (never
             a management one: G1), reads the interface's own state (`ip -j link show dev IF`: admin, carrier, its own
             `ifindex`, and the bond or bridge it is a member of, which makes a cycle of it ambiguous), reads Lab's way in
             live and the box's dependency graph (`ip -j link`: F12, L1/L2), and works out the timer's LIFETIME
             min(sequence + margin, the lease's end less the time its own undo needs)
      apply  one journalled send: the state read again (it must still be the one planned on, on the same ifindex), the
             way in and the graph again, the unit's name proved free and the timer's length worked out NOW (after that
             read, so the length covers it), the timer armed and read back as armed on the BOX's own clock (its elapse
             less `cat /proc/uptime` must still cover the rest of the sequence), then each edge in order -- the way in and
             the graph again, the timer read again immediately before the write and required to cover what is left, the
             edge journalled as SENT before it is sent, the change (bounded on the box by what the timer has left:
             `timeout <n> ip link set dev IF up|down`) and its read-back within the settle bound (measured from the
             send), the edge journalled as proved, never an edge the timer would cut through -- and, after the last one,
             the original state restored (from a state rechecked after the guard), the timer stopped and read back as
             stopped (the timer AND its service quiescent). A timer that cannot be read back refuses the step BEFORE the
             first edge; a failure after one leaves the timer armed (which is what puts the interface back) and the step
             `cut`
      probe  reads the state and the timer: `applied` while the interface is in the state the step asked for (a one-change
             step) or in one an edge of the record made (a sequence, mid-way or killed) with its timer armed; `ended` once
             it is back in the state it was found in and no timer of this action's is left; `unknown` otherwise -- a state
             the record does not explain, a cut sequence, another interface's ifindex (the engine quarantines: QR1)
      undo   the original state (only while the box is not in it, and only on the pinned ifindex), then the timer
             stopped and read back as stopped -- and only once a fresh read showed that state
      published  the row's `edges` -- what each edge showed, from the record written as the sequence ran -- and, for a
             sequence, `restored` (whether the interface is back in the state it was found in, read fresh, on the pinned
             ifindex) and `interrupted` (whether the sequence did not run to its end), two answers, never one. The engine
             holds a `restored` that parts ways with the read-back it is published beside against it (F25, (a))
      receipt    the private record's own operands are the step's declaration's, member for member (F25, N6)
    """

    kind = "router_link"

    def completes_for(self, plan):
        """F31 (NEW P1): a SEQUENCE is complete only when the box proves it `ended` -- the port back in the state it was
        found in and no timer of this action's left. `applied` after a cycle's apply is the state of a step that never
        sent an edge (a timer armed, the port unchanged: the arm's read-back failed and the disarm could not read the
        port either), which is a RECOVERY state and never a completed sequence. A one-change step is `applied`, as every
        other change is: its change is in place, with its lifetime armed."""
        mode = plan.private.get("mode") if isinstance(plan.private, dict) else None
        return "ended" if mode == "cycles" else None

    def proves_restore(self, plan):
        """F31 (a): a sequence publishes `restored` -- whether the interface is back in the state it was found in -- and
        that proof is the only one there is: the device fingerprint cannot see a carrier (its flags are volatile), so a
        row's `undone` is not proved without a FRESH positive `restored`. A one-change step publishes none."""
        return isinstance(plan.private, dict) and plan.private.get("mode") == "cycles"

    def plan(self, rt, spec, step):
        operands = link_operands(spec)
        if spec["router"] not in rt.roles:
            _link_refuse("role", "%s is no role of the recipe" % spec["router"])
        device, link = rt.device(spec["router"]), spec["link"]
        iface = link_interface(rt.ctx, device, link)  # (before anything is read: G1)
        row = _link_row(rt, device, iface)
        if row is None:
            raise engine.Refusal("read", "%s: %s could not be read: no such interface on the box, or no answer" % (
                device, iface))
        if row["master"] is not None:
            # (F10: an interface that is a member of a bond or a bridge is not the port this step would take down, and
            # the other members are no part of the step: which link a cycle of it is cannot be told)
            _link_refuse("link", "%s on %s is a member of %s: which port a cycle of it would take down cannot be told"
                    % (iface, device, row["master"]))
        if row["admin"] == "up" and not row["carrier"]:
            _link_refuse("link", "%s on %s has no carrier now: no edge of it could prove one" % (iface, device))
        if row["admin"] != "up":
            # (F35, NEW P0: a port the box has DOWN is no port this step may cycle. The timer's payload is a DEVICE-side
            # `ip link set dev IF <the state it was found in>` -- `down`, here -- and the one read that proves the target is
            # not Lab's way in (`ip route get` by the session's whole TCP tuple) cannot see a down port at all: the box
            # answers with the route it uses instead, so a port the box would answer over once it is UP passes the guard,
            # and the timer armed before the first edge then takes Lab's own session down when it fires. Proving the
            # exclusion needs the port up, and bringing it up to look is itself a change this step has no lifetime for --
            # and no read-only form exists (`ip route get ... oif IF` is a hint the kernel falls back from, so it proves
            # nothing). A target that is down therefore refuses: nothing is read for the guard, armed or sent.)
            _link_refuse("link", "%s on %s was found down: the timer that puts it back would be a `down` write armed from a "
                                 "state in which the box's own reply path cannot be read, so its exclusion from Lab's way "
                                 "in cannot be proved; nothing was sent" % (iface, device))
        _link_guard(rt, device, iface, row["ifindex"])  # (F12/F20: Lab's way in, read live, before anything is held or
        #                                                 sent -- on the interface this row pinned)
        before = {"admin": row["admin"], "carrier": row["carrier"]}
        hold = operands["seconds"] if operands["mode"] == "state" else link_hold(
            operands["cycles"], operands["down_s"], operands["up_s"])
        private = {"device": device, "iface": iface, "ifindex": row["ifindex"], "link": link, "mode": operands["mode"],
                   "state": operands["state"], "cycles": operands["cycles"], "down_s": operands["down_s"],
                   "up_s": operands["up_s"], "seconds": operands["seconds"], "before": before,
                   "unit": link_unit_of(rt.origin, rt.ctx.job, rt.n),
                   "payload": _link_words(iface, before["admin"]), "deadman": link_lifetime(rt, hold),
                   "edges": [], "intent": None, "outcome": None}
        return {"device": device,
                "public": {"iface": iface, "ifindex": row["ifindex"], "deadman_s": private["deadman"],
                           "admin_before": before["admin"], "carrier_before": before["carrier"]},
                "private": private, "holds": [[device, iface]]}

    def apply(self, rt, plan):
        private = _link_private(rt, plan)
        _link_still(rt, plan.device, private)  # (the state the plan holds, on the interface it pinned)
        # (F12, L1, L2: Lab's way in and the box's topology, read live again right before the timer is armed -- the
        # timer's payload is a device-side write, so it is never aimed at the way in, and never at a port that has become
        # a part of it since the plan)
        cost = _guard(rt, plan.device, private)  # (F20, N7: its reads are the step's own time, MEASURED, and the timer's
        #                                         own lifetime counts them)
        # (F25, N7: the free-name read is the step's own time too, so it comes BEFORE the length is worked out -- a
        # lifetime computed first is that much longer than the timer can cover.)
        _link_free(rt, plan.device, private)
        # (F31, NEW P0: and that read is the step's own time for the TARGET as well. A port that came up inside it -- and
        # became the box's own reply path -- was still armed with the `down` inverse the plan made: the first edge's guard
        # then refused, the disarm refused too (the port is no longer in the state the record holds), and the timer was
        # left armed, aimed at Lab's own session. So Lab's way in and the pinned port are read AGAIN here, immediately
        # before the arm, and their cost is counted with the rest.)
        at = rt.clock.time()
        _guard(rt, plan.device, private)
        _link_still(rt, plan.device, private)
        cost += rt.clock.time() - at
        # (F12, L6: the timer's own length is worked out HERE, from the sequence that is left and the lease that is left
        # -- never carried over from the plan, which a pause could have made stale -- and the step refuses when the lease
        # cannot hold it. It is written into the record before the arm, so a recovery reads what was armed.)
        private["deadman"] = link_lifetime(rt, _remaining_seconds(private, 0, cost))
        rt.checkpoint()
        # (the device's own timer first, read back as armed, and only then the first edge: no edge is ever made without a
        # lifetime that puts the interface back, whatever becomes of this runner)
        armed_at = rt.clock.time()
        armed = _link_arm(rt, plan.device, private)
        deadline = armed_at + private["deadman"]  # (the earliest instant the timer can fire: its arm's own send)
        try:
            if armed.status != 0:
                raise engine.Refusal("deadman", "%s: the device's own timer to put %s back could not be armed" % (
                    plan.device, private["iface"]))
            # (F25, N7: the elapse the box reports must cover the rest of the step, and `deadline` is anchored on the
            # BOX's own remaining time -- never on the runner's arithmetic about its own clock)
            left = _link_verify_deadman(rt, plan.device, private,
                                        _remaining_seconds(private, 0, cost) + LINK_EDGE_MARGIN_SECONDS)
            deadline = rt.clock.time() + left
        except BaseException as error:
            _link_disarm_after(rt, plan.device, private, plan, error)  # (nothing of the sequence was sent: the timer
            #                                                            comes off again -- or its `Unknown` is the step's,
            #                                                            F39 -- and never in place of a stop, F43)
            raise
        start = rt.clock.time()
        private["edges"], private["intent"], private["outcome"] = [], None, None
        try:
            if private["mode"] == "state":
                _edge(rt, plan.device, private, 1, private["state"], start, deadline)
            else:
                for cycle in range(private["cycles"]):
                    _edge(rt, plan.device, private, 2 * cycle + 1, "down", start, deadline)
                    _dwell(rt, private, private["down_s"])  # (the dwell: the link stays down this long after its read-back)
                    _edge(rt, plan.device, private, 2 * cycle + 2, "up", start, deadline)
                    _dwell(rt, private, private["up_s"])
                # (the sequence is over: the state it was found in is put back -- and read back as that state -- and the
                # timer, which would put it back anyway, is stopped and read back as stopped)
                _restore(rt, plan.device, private)
                _link_stop_deadman(rt, plan.device, private)
            private["outcome"] = "done"
        except BaseException as error:
            # (F12, L4: an edge that was SENT may have landed, so the step is `cut` -- never "nothing was changed" -- and
            # its timer stays armed on purpose: it is what puts the interface back if the runner is gone. The record says
            # so, and the read-back that follows is `unknown`: nothing about this box is identified on a reading that
            # never showed the state it must have.)
            private["outcome"] = "cut" if (private["edges"] or private["intent"] is not None) else None
            if private["outcome"] is None:
                # (no edge was sent: nothing of this action is on the box, so the timer armed for it is taken off again,
                # and only once a fresh read shows the interface in the state it was found in)
                _link_disarm_after(rt, plan.device, private, plan, error)
            with contextlib.suppress(Exception):
                rt.checkpoint()  # (what was proved, and that the step is cut, on disk before this runner is gone)
            raise

    def undo(self, rt, plan):
        """The one inverse and the timer: the state the interface was found in (sent only while the box is not in it, and
        read back as that state), then this action's timer stopped and read back as stopped. The engine's read-back after
        it decides."""
        private = _link_private(rt, plan)
        _restore(rt, plan.device, private)
        _link_stop_deadman(rt, plan.device, private)

    def probe(self, rt, plan):
        """What the box shows now: `applied` while the change the step asked for is in place (a one-change step) or the
        interface is not yet back in the state it was found in, with a timer of this action's armed to bound it (a
        sequence, mid-way or whose runner was killed); `ended` once the interface is back in the state it was found in
        and no timer of this action's is left; `unknown` otherwise -- including a sequence the handler itself recorded as
        cut (an edge or the restore never settled), which no reading can identify, and a cleanup read THIS pass did not
        get (F43: `UNREAD`, kept when a stop took the cleanup's own answer -- no later read stands in for it)."""
        if getattr(plan, UNREAD, None) is not None:
            return "unknown"
        try:
            private = _link_private(rt, plan)
        except engine.Refusal:
            return "unknown"
        row = _link_row(rt, plan.device, private["iface"], private["ifindex"])
        if row is None:
            return "unknown"
        armed = timer_state(rt, plan.device, private, _link_deadman_words(private))
        if armed is None:
            return "unknown"
        if private["outcome"] == "cut":
            return "unknown"
        seen = {"admin": row["admin"], "carrier": row["carrier"]}
        if private["mode"] == "state":
            asked = {"admin": private["state"], "carrier": private["state"] == "up"}
            if seen == asked and armed == "armed":
                return "applied"  # (the one change is in place, with its lifetime armed)
            if seen == private["before"]:
                # (the state it was found in: the timer fired and put it back, or the change never landed. A timer still
                # armed is a runner killed between the two, which this action's own undo repairs: not undone yet.)
                return "applied" if armed == "armed" else "ended"
            return "unknown"
        # (a sequence's own end state is the state it found the interface in)
        if seen == private["before"]:
            return "applied" if armed == "armed" else "ended"
        # (F12, L5: mid-sequence, the only states this action acts on are ones its own edges made -- the state its last
        # PROVED edge left, and the one the edge it sent and has not proved yet asked for (`_link_recognised`, the one
        # rule). Anything else is a box this record does not explain, and no reading of it.)
        if armed == "armed" and _link_recognised(private, seen):
            # (a runner killed mid-sequence: the box shows the state an edge left, and the timer armed for it puts the
            # interface back -- so this action's own undo has an inverse to send, and the step is not undone yet)
            return "applied"
        return "unknown"

    def published(self, rt, plan, answer):
        """The row's `edges` -- what each edge showed, from the record this action wrote as it ran -- and, for a sequence,
        `restored`: whether the interface is back in the state it was found in, read fresh off the box now (on the pinned
        `ifindex`: a same-name replacement is not the interface it found). Nothing is published on a record out of shape,
        and a box that cannot be read makes `restored` false (the engine's read-back then decides the step -- F25 (a): a
        `restored` that contradicts the read-back is a contradiction between two reads of one box, and the engine
        quarantines it instead of calling the step undone)."""
        try:
            private = _link_private(rt, plan)
        except engine.Refusal:
            return None
        found = {"edges": [{"n": edge["n"], "edge": edge["edge"], "at": edge["at"],
                            "observed": dict(edge["observed"])} for edge in private["edges"]]}
        if private["mode"] == "cycles":
            row = _link_row(rt, plan.device, private["iface"], private["ifindex"])
            found["restored"] = row is not None and {"admin": row["admin"], "carrier": row["carrier"]} == private["before"]
            # (F12, L9: the sequence's own completion, apart from whether the interface is back -- a recovery of a killed
            # run reports the edges it proved and says that it was cut, and the two are never one answer)
            found["interrupted"] = private["outcome"] != "done" or private["intent"] is not None
        return found

    def receipt(self, plan, declared):
        """F25 (N6/L5): the private record's own operands are the step's declaration's (`link_bound`), read by a recovery
        before anything is read or sent (`engine._bound_to_receipt`)."""
        return link_bound(plan, declared)


LINK = engine.register_action("router_link", RouterLinkAction())
