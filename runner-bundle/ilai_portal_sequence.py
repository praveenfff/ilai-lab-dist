"""Ilai autonomy: portal sequences (runner 19), beside ilai_repro_runner.py.

A recipe's `portal_sequence` (S1, docs/design/portal-config.md §4.2) is a short script over one engine Transaction:

  {"change": PortalChange}     the engine applies it (§2.4-§2.6), without waiting for delivery
  {"wait": {"seconds": N}}     a pause
  {"wait": "delivered"}        delivery (§2.6) of every change not yet delivered
  {"wait": "proof"}            the trigger's proof, read every 15 s for up to 300 s, until it holds
  {"undo": n}                  the engine restores (§2.7) what change step n wrote

ilai_portal_engine.run_sequence calls `run(txn, steps, prove)` with parse_sequence's steps, after txn.begin(). Nothing
here talks to the portal or a gateway: every write is one of the engine's steps, sent once and journalled by it.

Limits (R27b: the counts are large enough for a QE suite's own script; the pacing is runner 24's):
- at most 50 writes (declared entries across the change steps) and 128 steps;
- 30 minutes from the first step -- the portal path's only bound against the reservation's end, so it stays. Explicit
  waits, delivery, proof polls and the pacing below all count. A step that would run past it stops the sequence. The
  restore after a stop is never cut short;
- at least 30 s between two writes to one object (its kind and its name or device). The sequence waits out the gap
  before a change, an undo or a restore write to the same object;
- a sequence may start with a readiness wait (R25's A37): the run hands it the writes the earlier declarations of the
  recipe applied and did not deliver, so the wait proves them. A leading wait in a run with nothing earlier is refused
  where the recipe is screened (engine.static_problems).
- `undo n` only in order: no later change step that still applies may touch an object of step n, or name -- in a value,
  a key or a field -- anything step n created. A later change of another object that mentions none of it is
  independent, and the undo goes ahead (R25's A38; the engine's own reference read is the backstop, and a key is a
  reference as surely as a value is: `{field: auth_binding_users, key: U, value: null}` names user U).

Journal: the receipt's `sequence` member (S2) is this module's: {"steps": [{"n", "step", "state", "txn_steps", "at"}],
"state", "reason"?}. It is synced (Transaction.sync) before every step, so a killed sequence's receipt says which step
was running. The changes themselves are recovered through the engine's journal: undo-write restores every step not yet
restored, which is the state before the first step.

Outcomes:
- done: every step ran. The changes stay until the run's cleanup (`restore: baseline`) or Lab's undo-write;
- stopped: a refusal before a write (the engine's Refusal), a rejected write (a 4xx, or a 429 whose read-back proves
  it was not applied), a delivery or proof wait that timed out, or the 30 minutes. Every step is put back here, last
  first, and the action says why. No quarantine;
- quarantined: an unknown write (a 5xx, a timeout, a 429 that may have been applied), another writer's change or a side
  effect (the engine's Unknown and Conflict), or a restore that was not proved. The other steps are put back, then the
  engine's error is raised again, so the run quarantines.
"""
import copy
import time
import weakref

import ilai_portal_engine as engine

SPACING = 30  # seconds between two writes to one object
BUDGET = engine.SEQUENCE_SECONDS  # the whole sequence, waits and pacing included
PROOF_POLL = 15
PROOF_SECONDS = 300  # as the engine's delivery bound (R:4083-4084)
RESTORABLE = ("acknowledged", "delivered")  # an engine step whose write is known and not yet put back
UNKNOWN = ("dispatching", "unknown", "restoring")
_RUNS = weakref.WeakKeyDictionary()  # Transaction -> its sequence's run, for the paced cleanup restore


class Clock:
    """The sequence's time: monotonic seconds and a sleep. Tests inject their own, so nothing sleeps."""

    def now(self):
        return time.monotonic()

    def sleep(self, seconds):
        if seconds > 0:
            time.sleep(seconds)


class _Stop(Exception):
    """The sequence stops cleanly: every step is put back, no quarantine. The message is an ILAI: line."""


class _Quarantine(Exception):
    """The sequence quarantines: the other steps are put back, then `error` is raised again."""

    def __init__(self, error):
        self.error = error
        super().__init__(str(error))


# ---- the offline check (also for --check-recipe) ----
def _identity(entry):
    obj = entry["object"]
    return obj["kind"], obj.get("device", obj.get("name"))


def _declared_strings(entries):
    """Every string one change step declares, at any depth: a field's value, a create's field (a secret or destination
    reference's own strings too) and the KEYS and field names the entry writes. A key is a reference as surely as a
    value is -- `{field: auth_binding_users, key: U, value: null}` names user U, and the engine's own reference read of
    a user finds nothing -- so it is a dependency of what the entry names (R25, P0-2 of the portal review)."""
    found = set()

    def walk(value):
        if isinstance(value, str):
            found.add(value)
        elif isinstance(value, dict):
            for name, item in value.items():
                walk(name)
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)
        elif hasattr(value, "json"):
            walk(value.json())

    for entry in entries:
        walk(entry.get("object"))
        for op in entry.get("patch") or ():
            walk(op.get("field"))
            walk(op.get("key"))
            walk(op.get("value"))
        for name, raw in (entry.get("fields") or {}).items():
            walk(name)
            walk(raw)
    return found


def _label(identity):
    kind, name = identity
    return "%s %s" % (kind, str(name)[:64])


def problems(steps, proof=False):
    """[(code, where, message)] for parse_sequence's `steps` that this module refuses before any write (codes from
    the S1 table: "shape", "sequence", "sequence-limit"). `proof`: whether the caller has a trigger proof to read."""
    found = []

    def fail(code, where, message):
        found.append((code, where, message))

    if not isinstance(steps, list) or not steps:
        fail("shape", "", "a portal sequence is a non-empty list of steps")
        return found
    if len(steps) > engine.SEQUENCE_STEPS:
        fail("sequence-limit", "", "at most %d steps belong to one sequence" % engine.SEQUENCE_STEPS)
        return found
    writes = seconds = 0
    changes = {}  # step number -> [object identity], for change steps not yet undone
    created = set()  # change steps that create an object
    names = {}  # step number -> every string its entries declare (what may refer to an object it does not change)
    made = {}  # object identity -> the change step that created it, while that step is not undone
    undone = set()
    for n, step in enumerate(steps, 1):
        where = "/%d" % (n - 1)
        if not isinstance(step, dict) or len(step) != 1 or next(iter(step)) not in ("change", "wait", "undo"):
            fail("shape", where, "a sequence step is one change, wait or undo")
            return found
        name, value = next(iter(step.items()))
        if name == "change":
            if not isinstance(value, list) or not value or not all(
                    isinstance(entry, dict) and isinstance(entry.get("object"), dict) for entry in value):
                fail("shape", where + "/change", "a change step holds parsed entries")
                return found
            writes += len(value)
            if writes > engine.SEQUENCE_WRITES:
                fail("sequence-limit", where, "at most %d writes belong to one sequence" % engine.SEQUENCE_WRITES)
                return found
            for entry in value:  # (its delete would be re-created at restore, a copy its create's removal misses)
                if entry.get("op") == "delete" and _identity(entry) in made:
                    fail("sequence", where + "/change", "step %d deletes %s, which step %d created; undo %d instead"
                         % (n, _label(_identity(entry)), made[_identity(entry)], made[_identity(entry)]))
                    return found
            changes[n] = [_identity(entry) for entry in value]
            names[n] = _declared_strings(value)
            if any(entry.get("op") == "create" for entry in value):
                created.add(n)
                made.update((_identity(entry), n) for entry in value if entry.get("op") == "create")
        elif name == "wait":
            if value in ("delivered", "proof"):
                # (R25's A37: a readiness wait may start a sequence. It waits for what the earlier declarations of the
                # recipe applied -- the run hands it the transaction's acknowledged steps (_Run.pending) -- so it proves
                # them; a leading wait in a run with nothing earlier is refused where the recipe is screened.)
                if value == "proof" and not proof:
                    fail("sequence", where, "a wait for the proof needs the trigger's proof; setup has none")
                    return found
                continue
            count = value.get("seconds") if isinstance(value, dict) and set(value) == {"seconds"} else None
            if type(count) is not int or not 1 <= count <= BUDGET:
                fail("shape", where + "/wait/seconds", "a wait is 1 to %d seconds" % BUDGET)
                return found
            seconds += count
            if seconds > BUDGET:
                fail("sequence-limit", where, "a sequence waits at most %d seconds" % BUDGET)
                return found
        else:
            if type(value) is not int or value not in changes or value in undone or value >= n:
                fail("sequence", where + "/undo", "undo names an earlier change step, once")
                return found
            objects = set(changes[value])
            # (R25's A38: undoing a create while later change steps still apply is refused only where a later step
            # really depends on it -- it changes an object of the undone step (below), or it names what the step
            # created in any string it declares, a patch key and a field name included. A later change of another
            # object that mentions none of it is independent, and the undo goes ahead; the engine's own restore still
            # refuses a referrer it finds (remove_created, kind.references).)
            removed = {identity[1] for identity, step in made.items() if step == value}
            for later in sorted(changes):
                if later <= value or later in undone:
                    continue
                shared = sorted(objects & set(changes[later]))
                if shared:
                    fail("sequence", where + "/undo", "undo %d would put %s back under step %d's later change; "
                         "undo %d first" % (value, _label(shared[0]), later, later))
                    return found
                named = sorted(str(name) for name in removed & names.get(later, set()))
                if named:
                    fail("sequence", where + "/undo", "undo %d would remove %s, which step %d's change still names; "
                         "undo %d first" % (value, named[0][:64], later, later))
                    return found
            undone.add(value)
            made = {identity: step for identity, step in made.items() if step != value}
    return found


# ---- running a sequence ----
def _state(txn, step):
    record = getattr(step, "receipt", None)
    if isinstance(record, dict):
        return record.get("state")
    for record in (txn.receipt or {}).get("steps", ()):
        if isinstance(record, dict) and record.get("n") == step.n:
            return record.get("state")
    return None


def _object(step):
    return step.kind.name, step.object


class _Run:
    def __init__(self, txn, steps, prove, clock):
        self.txn, self.steps, self.prove, self.clock = txn, steps, prove, clock
        self.record = {"steps": [{"n": n, "step": next(iter(step)), "state": "planned", "txn_steps": [], "at": None}
                                 for n, step in enumerate(steps, 1)], "state": "running"}
        self.start = clock.now()
        self.deadline = self.start + BUDGET
        self.last = {}  # object -> when its last write ended
        self.applied = {}  # change step number -> [engine Step]
        # (R25, A37: the writes an earlier declaration of the run applied and did not deliver: a leading "wait:
        # delivered" proves them. Without them its pending list was empty, and it was marked done at once.)
        self.pending = [step for step in txn.steps if _state(txn, step) == "acknowledged"]
        self.current = None
        self.reading = None
        self.effective = None

    # (the journal)
    def sync(self):
        self.txn.sync()

    def elapsed(self):
        return round(self.clock.now() - self.start, 3)

    # (time)
    def wait_until(self, moment):
        while True:
            left = moment - self.clock.now()
            if left <= 0:
                return
            self.clock.sleep(left)

    def pace(self, objects, n, budget=True):
        """Wait out the 30 s since the last write to any of `objects`."""
        now = self.clock.now()
        ready = max([self.last[o] + SPACING for o in objects if o in self.last] + [now])
        if budget and ready >= self.deadline:
            raise _Stop("ILAI: portal sequence step %d: the next write to %s would pass the sequence's %d minutes" % (
                n, _label(objects[0]), BUDGET // 60))
        self.wait_until(ready)

    def wrote(self, objects):
        moment = self.clock.now()
        for identity in objects:
            self.last[identity] = moment

    # (the steps)
    def change(self, n, entries):
        objects = [_identity(entry) for entry in entries]
        self.pace(objects, n)
        before = len(self.txn.steps)
        error = None
        try:
            self.txn.apply(entries, deliver=False)
        except Exception as caught:  # (classified below, with the steps' states)
            error = caught
        finally:
            self.wrote(objects)
        batch = list(self.txn.steps[before:])
        self.current["txn_steps"] = [step.n for step in batch]
        self.applied[n] = batch
        states = [_state(self.txn, step) for step in batch]
        if isinstance(error, (engine.Unknown, engine.Conflict)) or any(state in UNKNOWN for state in states):
            raise _Quarantine(error or engine.Unknown(
                "ILAI: portal sequence step %d: the portal's answer to a write is unknown" % n))
        rejected = [step for step, state in zip(batch, states) if state == "rejected"]
        if rejected:
            raise _Stop("ILAI: portal sequence step %d: the portal refused the change to %s; the sequence stopped" % (
                n, _label(_object(rejected[0]))))
        if isinstance(error, (engine.Refusal, engine.DeclarationError)):
            raise _Stop(str(error) if str(error).startswith("ILAI: ") else "ILAI: portal sequence step %d: %s" % (
                n, str(error)[:200]))
        if error is not None:
            raise _Quarantine(error)
        self.pending.extend(batch)

    def wait_seconds(self, n, seconds):
        if self.clock.now() + seconds > self.deadline:
            raise _Stop("ILAI: portal sequence step %d: waiting %d s would pass the sequence's %d minutes" % (
                n, seconds, BUDGET // 60))
        self.wait_until(self.clock.now() + seconds)

    def wait_delivered(self, n):
        targets = [step for step in self.pending if _state(self.txn, step) == "acknowledged"]
        self.pending = []
        self.current["txn_steps"] = [step.n for step in targets]
        if targets:
            try:
                self.txn.deliver(targets)
            except Exception as error:
                raise _Quarantine(error)
            late = [step for step in targets if _state(self.txn, step) != "delivered"]
            if late:
                raise _Stop("ILAI: portal sequence step %d: the change to %s was not delivered within the bound" % (
                    n, _label(_object(late[0]))))
        if self.clock.now() > self.deadline:
            raise _Stop("ILAI: portal sequence step %d: delivery passed the sequence's %d minutes" % (n, BUDGET // 60))

    def read_proof(self):
        try:
            answer = self.prove()
        except Exception:  # (a read that fails is inconclusive, never evidence)
            self.reading = {"error": "ILAI: the trigger's proof could not be read"}
            return False
        if isinstance(answer, dict):
            self.reading = answer
            return answer.get("effective") is True
        self.reading = None
        return answer is True

    def wait_proof(self, n):
        bound = self.clock.now() + PROOF_SECONDS
        until = min(bound, self.deadline)
        while not self.read_proof():
            if self.clock.now() + PROOF_POLL > until:
                self.effective = False
                raise _Stop("ILAI: portal sequence step %d: the trigger's proof did not hold %s" % (
                    n, "within %d s" % PROOF_SECONDS if until == bound else
                    "before the sequence's %d minutes were over" % (BUDGET // 60)))
            self.wait_until(self.clock.now() + PROOF_POLL)
        self.effective = True

    def undo(self, n, target):
        targets = [step for step in self.applied.get(target, ()) if _state(self.txn, step) in RESTORABLE]
        self.current["txn_steps"] = [step.n for step in targets]
        for step in reversed(targets):
            self.pace([_object(step)], n)
            self.put_back(step)
        self.pending = [step for step in self.pending if step not in targets]

    def put_back(self, step):
        """One engine step's restore, proved: raises _Quarantine otherwise."""
        try:
            self.txn.restore([step])
        except Exception as error:
            raise _Quarantine(error)
        finally:
            self.wrote([_object(step)])
        if _state(self.txn, step) != "restored":
            raise _Quarantine(engine.Unknown("ILAI: portal sequence: step %d (%s) was not proved restored" % (
                step.n, _label(_object(step)))))

    def put_back_all(self, budget=False):
        """Every engine step that is known and not yet restored, last first, paced. The errors of those that fail."""
        failures = []
        for step in reversed([step for step in self.txn.steps if _state(self.txn, step) in RESTORABLE]):
            try:
                self.pace([_object(step)], self.current["n"] if self.current else 0, budget)
                self.put_back(step)
            except _Quarantine as failure:
                failures.append(failure.error)
        return failures

    # (the whole sequence)
    def run(self):
        receipt = self.txn.receipt
        receipt["sequence"] = self.record
        try:
            for n, step in enumerate(self.steps, 1):
                self.current = self.record["steps"][n - 1]
                self.current.update(state="running", at=self.elapsed())
                self.sync()
                if self.clock.now() >= self.deadline:
                    raise _Stop("ILAI: portal sequence step %d: the sequence's %d minutes are over" % (n, BUDGET // 60))
                name, value = next(iter(step.items()))
                if name == "change":
                    self.change(n, value)
                elif name == "undo":
                    self.undo(n, value)
                elif value == "delivered":
                    self.wait_delivered(n)
                elif value == "proof":
                    self.wait_proof(n)
                else:
                    self.wait_seconds(n, value["seconds"])
                self.current["state"] = "done"
            if self.prove is not None and self.effective is None:
                self.effective = self.read_proof()
            self.record["state"] = "done"
            self.sync()
            return self.action(0)
        except _Stop as stop:
            reason = str(stop)
            self.current["state"] = "stopped"
            self.record.update(state="stopped", reason=reason)
            self.note(reason)
            self.sync()
            failures = self.put_back_all()
            if failures:
                self.quarantined(failures[0], [])
            self.sync()
            if self.prove is not None:
                self.effective = False
            return self.action(1, reason)
        except _Quarantine as failure:
            if self.current is not None and self.current["state"] == "running":
                self.current["state"] = "stopped"
            self.record["state"] = "quarantined"
            self.sync()
            self.quarantined(failure.error, self.put_back_all())

    def note(self, line):
        errors = self.txn.receipt.setdefault("errors", [])
        if isinstance(errors, list) and line not in errors:
            errors.append(line)

    def quarantined(self, error, failures):
        """Record the quarantine (the engine's own line when it gave one) and raise the first error again."""
        line = str(error) if str(error).startswith("ILAI: ") else (
            "ILAI: portal sequence step %d: a write's outcome is unknown; the testbed is quarantined" % (
                self.current["n"] if self.current else 0))
        self.record.update(state="quarantined", reason=line)
        if not self.txn.receipt.get("quarantine"):
            self.txn.receipt["quarantine"] = line
        self.note(line)
        for other in failures:
            if str(other).startswith("ILAI: "):
                self.note(str(other))
        self.sync()
        if isinstance(error, Exception) and not isinstance(error, (_Stop, _Quarantine)):
            raise error
        raise engine.Unknown(line)

    def action(self, exit_code, reason=None):
        """The trigger action's record (or setup's): what the runner puts in its result's steps."""
        action = {"kind": "portal_sequence", "transaction": self.txn.receipt.get("transaction"),
                  "completed": True, "exit_code": exit_code, "sequence": copy.deepcopy(self.record)}
        if reason is not None:
            action["reason"] = reason
            action["restored"] = all(_state(self.txn, step) not in RESTORABLE + UNKNOWN for step in self.txn.steps)
        if self.prove is not None:
            action["effective"] = self.effective is True and reason is None
            if self.reading is not None:
                action["proof"] = self.reading
        return action


def run(txn, steps, prove=None, *, clock=None):
    """Run parse_sequence's `steps` over the begun Transaction `txn`. `prove()` reads the trigger's proof (a bool, or a
    reading with "effective"); None in setup. Returns the action record. Raises DeclarationError before any write for a
    sequence this module refuses, and the engine's Unknown or Conflict (after putting back the other steps) when the
    sequence quarantines."""
    found = problems(steps, prove is not None)
    if found:
        raise engine.DeclarationError(*found[0])
    sequence = _Run(txn, steps, prove, clock or Clock())
    _RUNS[txn] = sequence
    return sequence.run()


def restore(txn):
    """The cleanup's restore of a sequence's Transaction (`restore: baseline`): every step not yet restored, last first,
    each at least 30 s after the last write to its object, then txn.restore() for anything left (the engine
    quarantines what it cannot know). A recovery in another process (undo-write) has no run here: txn.restore()."""
    sequence = _RUNS.get(txn)
    failure = None
    if sequence is not None:
        failures = sequence.put_back_all()
        if failures:
            try:
                sequence.quarantined(failures[0], failures[1:])
            except Exception as error:  # (recorded; the engine still puts back what is left, then it is raised)
                failure = error
    try:
        restored = txn.restore()
    except Exception:
        if failure is None:
            raise
        restored = False  # (the first failure is the one raised)
    if failure is not None:
        raise failure
    return restored
