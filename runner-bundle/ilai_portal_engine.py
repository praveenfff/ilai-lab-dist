"""Ilai autonomy: the portal configuration transaction (runner 19), beside ilai_repro_runner.py.

One engine serves every caller (docs/design/portal-config.md §2): a recipe's `portal_change` in a run, a chat's
`managed-write` with `{"portal": PortalChange}`, their `undo-write`/`check-write`, and the read-only `portal-read` phase.
It writes only through its own REST v2 client: one attempt, TLS verified, no redirects, a 2 MiB reply and a 30 s deadline,
in a silent forked child. It never imports QE's portal SDK or the legacy GraphQL transport.

The kinds of portal object live in kind modules (ilai_portal_site, ilai_portal_tenant, ilai_portal_identity). Each gives
the engine its schema entries through one call, `register(kind, entries)`, where `entries` is a `Kind`: its fields
(`Field`) and its adapters (resolve, read, PATCH/create/delete bodies, blast radius, references, guards, functional
proofs). The engine owns everything else: the declaration grammar (S1), the journal, the private records, the
snapshot and digests, dispatch, read-back, delivery, restore and quarantine. ilai_portal_sequence runs sequences on top
of `Transaction`.

The runner hands the engine itself as `host` (redaction, the private SSH path, durable records, refusals), so this
module never imports a second copy of the runner.
"""
import base64
import contextlib
import copy
import datetime
import hashlib
import hmac
import http.client
import importlib.util
import json
import logging
import math
import os
import posixpath
import re
import secrets as _secrets
import select
import signal
import ssl
import stat
import sys
import threading
import time
import warnings
from collections.abc import Mapping
from urllib.parse import quote, quote_plus, unquote, urlencode, urlsplit




def _count(name, count, least=1, most=100000):
    """A bounded count with an override: ILAI_REPRO_<name>, an integer from `least` to `most`."""
    text = os.environ.get("ILAI_REPRO_" + name, "")
    return int(text) if text.isdigit() and least <= int(text) <= most else count


# ---- S1: the change declaration's bounds (§2.2, §4.2) ----
# R27b (the operator: the runner serves test environments only): the test-local envelopes are large enough for a QE
# suite's own change -- 32 objects and 64 operations in one change, a 64 KiB declaration, 1 KiB strings, 16 KiB free
# text, 256-code-point names and keys, 12 levels and 256 items inside a value -- while SAFE_INTEGER stays: a JSON
# number past 2^53 - 1 does not survive the portal's own JSON (and Ilai's TypeScript parser), so it is not a ceiling
# but the shape of an interoperable value.
MAX_ENTRIES = 32
MAX_OPERATIONS = 64
MAX_DECLARATION = 64 * 1024  # bytes of the declaration's compact JSON, UTF-8
MAX_SCALAR = 1024  # bytes (UTF-8) of each string in a value
MAX_TEXT = 16 * 1024  # bytes (UTF-8) of a free-text field's value
MAX_NAME = 256  # Unicode code points of an object name
MAX_KEY = 256  # Unicode code points of a key
MAX_CREATE_FIELDS = 64
MAX_VALUE_DEPTH = 12
MAX_VALUE_ITEMS = 256  # members of one object or elements of one list inside a value
MAX_MEMBER = 256  # bytes (UTF-8) of an object member's name inside a value
SAFE_INTEGER = 2 ** 53 - 1
SEQUENCE_WRITES = 50  # entries across a sequence's change steps
# The sequence's own time budget stays 30 minutes: unlike the device path (ilai_device_engine, the lease's end) the
# portal path has no other bound against the reservation's end, so this one is the lease's own time bound and raising
# it would let a sequence run into the next reservation.
SEQUENCE_SECONDS = 30 * 60  # the explicit waits of a sequence
SEQUENCE_STEPS = 128

KIND_NAME = re.compile(r"[a-z][a-z0-9_]{0,39}")
FIELD_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
DEVICE = re.compile(r"[A-Za-z0-9_.-]{1,80}")
REFERENCE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")  # a secret's or a destination's name (S6)
PROOF_NAME = re.compile(r"[a-z][a-z0-9-]{0,39}")
KEY_MEANING = re.compile(r"[a-z][a-z0-9_ -]{0,39}")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")

CLASSES = ("safe", "careful", "secret", "identity", "path", "external", "delegated")
SECRETS = (None, "readable", "gateway", "write-only")
DELIVERY_PROOFS = ("site", "policy", "object")
SECRET_PROOFS = ("portal-hash", "gateway-hash")
PATHS = (None, "management", "controller")
OPS = ("replace", "add", "remove")
DESTINATION_KINDS = ("email", "url", "host")
JSON_TYPES = ("string", "number", "boolean", "null", "object", "array")
# The operator's exclusions (§2.11) that name a whole kind. Any other unregistered kind is simply unknown.
EXCLUDED_KINDS = {
    "app_container": "app containers run third-party images on gateways and are excluded",
    "served_tenant": "served tenants are another tenant and are excluded",
}
# The operator's exclusions that name single fields of a kind (verdict "excluded", before any call). A kind may not
# declare one of them.
EXCLUDED_FIELDS = {
    "tenant": {
        "parent_id": "moving the tenant to another parent is excluded (the operator's decision)",
        "type": "changing the tenant's type is excluded (the operator's decision)",
    },
}
STATES = ("planned", "dispatching", "acknowledged", "delivered", "restoring", "restore_acknowledged", "restored",
          "rejected", "unknown")


# The GraphQL v3 reads the engine makes (never a mutation): the tenant it pins, a token's rights on one object, and a
# gateway's report of a configuration it could not apply (F3). A rights read names the kind's own query field, its id
# variable typed as that field's argument is (Kind.graphql_id, rights_query): GraphQL validation refuses a variable of
# another type, e.g. an ID! in frontql's user(id: String) (review 4, P1-U).
TENANT_QUERY = "query { tenant { id name allowedActions } }"
RIGHTS_QUERY = "query($id: %s) { %s(id: $id) { id allowedActions } }"
# frontql's Tenant.serviceTenant: the service tenant that serves the testbed's tenant, if any (review 4, P2-5).
SERVED_QUERY = "query { tenant { id serviceTenant { id } } }"
GRAPHQL_TYPE = re.compile(r"[A-Z][A-Za-z0-9]{0,31}!?")
ROLLBACK_QUERY = ("query($id: ID!) { gateway(id: $id) { id rollbackErrors { currentConfigVersion lastFailedVersion "
                  "lastFailedError } } }")


class _Absent:
    """A path that selects nothing (distinct from a JSON null)."""

    def __repr__(self):
        return "ABSENT"

    def __bool__(self):
        return False

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


ABSENT = _Absent()


class _Present:
    """A sub-collection member the gateway's copy must hold (delivery, §2.6): it is there, once."""

    def __repr__(self):
        return "PRESENT"

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


PRESENT = _Present()


# ---- errors ----
class DeclarationError(ValueError):
    """A declaration the grammar (S1) or the compiled schema refuses, before any call. `code` is the verdict that
    tests/portal_declaration_cases.json records and Lab's parser must give too; `where` is an RFC 6901 pointer into
    the declaration as given."""

    def __init__(self, code, where, message):
        self.code, self.where = code, where
        super().__init__(message)


class Refusal(ValueError):
    """A refusal before any write: nothing changed. `guard` names the rule (the four guards of §2.11, "lockout",
    "management-path", "destination", "unprovable-restore", and the engine's own: "rights", "shape", "blast-radius",
    "precondition", "create", "created", "excluded"). The message is an `ILAI:` line naming the guard's subject and
    the object, never a value."""

    def __init__(self, guard, message):
        self.guard = guard
        super().__init__(message if message.startswith("ILAI: ") else "ILAI: " + message)


def _named(value, ident):
    """Whether a resolved field value names the object `ident`: the id itself (a client template's policy) or one of its
    members (a segment's {"vpol_name", "vpol_id"})."""
    return value == ident or (isinstance(value, dict) and ident in tuple(_leaves(value)))


def assign_created(ctx, kind, ident, name, step, field=None):
    """R26: a policy THIS transaction created may be assigned to a gateway of it, and to nothing else -- where its
    restore is safe by construction, and refused with plain words everywhere else.

    QE's own suites create a policy with the body Ilai creates (a name, a hub list: the kind's `defaults`, the smallest
    the portal's schemas accept) and assign it to a site, verifying the push to the device (bwan workflow
    policy_workflow.create_policy + site_workflow.attach_policy_to_site; QE's
    test_traffic_across_segments.configure_policies_in_portal does exactly this). So the runner does too. What makes it
    safe is the restore, not the create: Transaction.restore undoes in reverse order, so the assignment is put back
    first -- delivered and read back on its gateway, whose activated_policies must no longer list the policy
    (GatewayKind.unlisted) -- and only then is the created policy removed, and only when no gateway of the transaction
    holds it any more (Transaction.remove_created, Transaction.only_when_unheld). A restore read that cannot be made
    quarantines the transaction, as every other unproved restore does: the delete is never attempted then.

    Refused here, because the restore gate above could not hold: anything but a gateway policy (a client policy reaches
    clients, which no delivery proof reads); anything but a gateway of the transaction, whose segment_policy is the
    only field a gateway's activated_policies comes from; a gateway whose configuration was not read before the write
    (nothing to put back); and a policy a gateway outside the transaction already holds. A policy another run created is
    refused earlier still: a create's tag is its name (`ilai-<lease>-<step>`, Kind.tag), so a second create of the same
    tag is refused before any write (Transaction.plan)."""
    made = [entry for (made_kind, _), entry in (ctx.created or {}).items()
            if made_kind == kind and isinstance(entry, dict) and entry.get("id") == ident]
    if not made:  # (an object the portal already had: assigned as any other, nothing to gate)
        return
    shown = "%s %s" % (kind, ctx.label(name))
    if step.kind.name != "gateway" or field is None or getattr(field, "assigns", None) != kind:
        raise Refusal("created", "ILAI: %s was created by this transaction, and Ilai assigns a %s it created only to a "
                      "gateway of the recipe (a segment's policy), the one assignment its restore can put back and "
                      "prove on the gateway. Assign a %s the portal already has" % (shown, kind, kind))
    if made[0].get("type") != "gateway":
        raise Refusal("created", "ILAI: %s was created by this transaction with type %s, and Ilai assigns a %s it "
                      "created only when its type is gateway: a client policy reaches clients, whose configuration no "
                      "delivery proof reads, so its restore could not be shown. Assign a %s the portal already "
                      "has" % (shown, ctx.label(made[0].get("type")), kind, kind))
    if not isinstance(step.current, dict):
        raise Refusal("created", "ILAI: %s's own configuration was not read before the change, so the assignment of %s "
                      "could not be put back; nothing was sent" % (ctx.label(step.device), shown))
    try:
        holders = _holders(ctx, kind, ident)
    except ValueError:
        raise Refusal("created", "ILAI: the gateways that hold %s could not be read, so its restore could not be "
                      "gated; nothing was sent" % shown) from None
    outside = sorted(name for name in holders if name not in (ctx.gateways or {}))
    if outside:
        raise Refusal("created", "ILAI: %s was created by this transaction, and gateway %s already holds it: its "
                      "restore could not take it off a gateway this lease does not hold. Assign a %s the portal "
                      "already has" % (shown, ctx.label(outside[0]), kind))


def _holders(ctx, kind, ident):
    """The names of the gateways that hold a created object now (a policy's assigned gateways: the kind's own read,
    which is the one the delivery proof makes)."""
    entries = _REGISTRY.get(kind)
    return sorted(entries.holders(ctx, ident) or ()) if entries is not None else []


class Unknown(ValueError):
    """Completion that cannot be known: the transaction quarantines (§2.8). The message names the step, never a value."""


class Conflict(ValueError):
    """Another writer's change, a side effect, or a fingerprint that differs: restore what is ours, then quarantine."""

    def __init__(self, kind, message):
        self.kind = kind
        super().__init__(message if message.startswith("ILAI: ") else "ILAI: " + message)


class NoAnswer(ValueError):
    """A portal read that got no usable answer. `reason` is what the engine read off the reply itself: `HTTP <status>`
    and/or the transport's error kind (timeout, transport, too-large, malformed, credential) and, for a GraphQL read,
    at most one message of the portal's (plain words that hold no secret of the transaction: Api.graphql), never a
    value of the request. The exception's message says it, so a line built from it says why there was no answer.
    `fields` are the fields a GraphQL validation error named as unknown (gqlgen's "Cannot query field"): the portal's
    schema has none of them, which is not the same as a read that did not answer, and never published itself."""

    def __init__(self, what, reason, fields=()):
        self.reason, self.fields = reason, tuple(fields)
        super().__init__("%s (%s)" % (what, reason))


class _Unsent(Exception):
    """check-write sends no proof action (§2.8: it proves without writing). The functional proof that needs one was
    proved by undo-write's restore, which is what put the step in the state check-write starts from."""


# ---- paths: a field's place in a portal object or in a gateway's active configuration ----
_SEGMENT = re.compile(r"(\$key|[A-Za-z_][A-Za-z0-9_]*)(\[([A-Za-z_][A-Za-z0-9_]*)?=\$key\])?")


def _walk(document, segments, key, logical=False):
    """[(parent, slot, value)] for every node `segments` select. GATEWAY_READ's jq `walk` mirrors this exactly with
    `logical` (gateway_walk): in a gateway's active configuration infhostd names each ethernet and LTE interface by
    its device and keeps the portal's name in intf_name_logical (fixupInterfaceConfig), so there an interface is
    selected by that name where it has one."""
    nodes = [(None, None, document)]
    for member, select in segments:
        found = []
        for _, _, value in nodes:
            name = key if member == "$key" else member
            if not isinstance(value, dict) or not isinstance(name, str) or name not in value:
                continue
            child = value[name]
            if select is None:
                found.append((value, name, child))
            elif isinstance(child, list):
                for index, element in enumerate(child):
                    if select == "":
                        hit = element == key
                    elif not isinstance(element, dict):
                        hit = False
                    elif logical and member == "dcfg_interfaces" and select == "intf_name":
                        own = element.get("intf_name_logical")
                        hit = (own if isinstance(own, str) and own else element.get("intf_name")) == key
                    else:
                        hit = element.get(select) == key
                    if hit:
                        found.append((child, index, element))
        nodes = found
    return nodes


def gateway_walk(document, segments, key):
    """_walk on a gateway's active configuration: what GATEWAY_READ selects there."""
    return _walk(document, segments, key, logical=True)


class Path:
    """A path through JSON: members joined by dots, each optionally selecting list elements by the operation's key.

      device_config_raw.dcfg_virtual_networks[vnet_name=$key].vnet_policy   the list element whose vnet_name is the key
      labels[=$key]                                                         the list element equal to the key
      device_config_raw.dcfg_bgp.$key                                       the member named by the key

    At most one `$key` per path. On a gateway the same segments are data for one fixed jq program (GATEWAY_READ),
    never code. A path that selects nothing is ABSENT; one that selects more than one node is ambiguous.
    """

    def __init__(self, text):
        if not isinstance(text, str) or not text or len(text) > 512:
            raise ValueError("a path is a short dotted string")
        self.text = text
        self.segments = []
        for part in text.split("."):
            match = _SEGMENT.fullmatch(part)
            if not match:
                raise ValueError("path %r has a malformed segment %r" % (text, part))
            member, select, attribute = match.group(1), match.group(2), match.group(3)
            self.segments.append((member, None if select is None else (attribute or "")))
        uses = sum((member == "$key") + (select is not None) for member, select in self.segments)
        if uses > 1:
            raise ValueError("path %r uses the key more than once" % text)
        self.keyed = uses == 1

    def __repr__(self):
        return "Path(%r)" % self.text

    def spec(self):
        """The segments as GATEWAY_READ's data: [[member, select], ...], select null, "" (the element) or a member."""
        return [[member, select] for member, select in self.segments]

    def get(self, document, key=None):
        found = _walk(document, self.segments, key)
        if len(found) > 1:
            raise ValueError("path %s selects more than one node" % self.text)
        return found[0][2] if found else ABSENT

    def all(self, document):
        """Every node the path selects for any key (its selection as a wildcard): [(key, value)]."""
        found = [(None, document)]
        for member, select in self.segments:
            following = []
            for key, value in found:
                if not isinstance(value, dict):
                    continue
                names = [name for name in value if isinstance(name, str)] if member == "$key" else [member]
                for name in names:
                    if name not in value:
                        continue
                    child, here = value[name], (name if member == "$key" else key)
                    if select is None:
                        following.append((here, child))
                    elif isinstance(child, list):
                        for element in child:
                            if select == "":
                                following.append((element, element))
                            elif isinstance(element, dict) and select in element:
                                following.append((element[select], element))
            found = following
        return found

    def _container(self, document, key):
        """The one object the last segment's member lives in, or ABSENT."""
        if len(self.segments) == 1:
            return document if isinstance(document, dict) else ABSENT
        found = _walk(document, self.segments[:-1], key)
        return found[0][2] if len(found) == 1 and isinstance(found[0][2], dict) else ABSENT

    def put(self, document, key, value):
        """Set the selected node to `value` (ABSENT removes it). Only a plain member may be created."""
        found = _walk(document, self.segments, key)
        if len(found) > 1:
            raise ValueError("path %s selects more than one node" % self.text)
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
        container = self._container(document, key)
        if select is not None or container is ABSENT:
            raise ValueError("path %s selects nothing to set" % self.text)
        container[key if member == "$key" else member] = value

    def add(self, document, key, value):
        """Append `value` as the element the key selects; it must not exist yet. A missing list is created."""
        member, select = self.segments[-1]
        if select is None:
            raise ValueError("path %s selects no list element" % self.text)
        if _walk(document, self.segments, key):
            raise ValueError("path %s already has the element" % self.text)
        container = self._container(document, key)
        if container is ABSENT:
            raise ValueError("path %s has no parent object" % self.text)
        items = container.setdefault(key if member == "$key" else member, [])
        if not isinstance(items, list):
            raise ValueError("path %s is not a list" % self.text)
        items.append(value)

    def erase(self, document, key):
        """Remove every node the path selects (a digest's view of everything else)."""
        found = _walk(document, self.segments, key)
        for parent, slot, _ in sorted(found, key=lambda node: node[1] if isinstance(node[1], int) else -1, reverse=True):
            del parent[slot]


# The one jq program the engine runs on a gateway (with jq -ces, over the single active configuration): the paths and
# keys are its --argjson data, so no code is generated. `walk` mirrors _walk.
GATEWAY_READ = r"""
def walk($segments; $key):
  reduce $segments[] as $s ([.];
    [ .[] | objects | (if $s[0] == "$key" then $key else $s[0] end) as $m
      | select(($m | type) == "string" and has($m)) | .[$m]
      | if $s[1] == null then .
        elif $s[1] == "" then (arrays | .[] | select(. == $key))
        elif $s[0] == "dcfg_interfaces" and $s[1] == "intf_name" then
          (arrays | .[] | objects | select(((.intf_name_logical | strings | select(length > 0)) // .intf_name) == $key))
        else (arrays | .[] | objects | select(.[$s[1]] == $key)) end ]);
select(length == 1) | .[0] as $doc
| {name: ($doc.device_config.dcfg_name? // null), version: ($doc.device_config.dcfg_config_version? // null),
   policies: ($doc.device_config.activated_policies?),
   segments: ($doc.device_config.dcfg_virtual_networks?),
   values: [$spec[] as $p | $doc | walk($p[0]; $p[1])]}
"""

# Runner 26: WHY a gateway's active configuration is not readable, as ONE fixed word out of these ten. The read
# itself prints a fixed marker for the location it chose and jq's own exit status
# (ilai_repro_runner._private_config_choice), and the choice exits 11 (neither location) or 12 (both), so a reason is
# never the gateway's text, a path, a version or an exit status as such.
GATEWAY_READ_REASONS = ("no-config-file", "both-config-files", "private-path-failed", "jq-failed", "not-one-document",
                        "reply-too-large", "malformed", "no-version", "wrong-site", "timeout")
# (the one reason that says anything more: the exception's CLASS name -- `_RunnerRefusal`, `OSError` -- and never its
# message, a path or a value)
REASON_DETAIL = "private-path-failed"
_REASON_DETAIL = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
# (what the read's own reply says, in the order it is read: the location's marker, then -- from that marker on, so
# that a shell's own noise before it is no part of the answer -- the one answer line, jq's exit status, and the marker
# that the whole command ran to its end)
_READ_LOCATION = re.compile(r"(?m)^ILAI_CFG_PATH:(host|docker|none|both)\r?$")
_READ_STATUS = re.compile(r"(?m)^ILAI_JQ_EXIT:([0-9]{1,3})\r?$")
_READ_REPLY = re.compile(r"\AILAI_CFG_PATH:(?:host|docker)\r?\n(\{[^\r\n]*\})\r?\nILAI_JQ_EXIT:0\r?\n(?:\r?\n)?"
                        r"ILAI_PORTAL_CONFIG_OK\r?\n?\Z")
# (the choice's own exit status when its location marker did not come back: neither, or both, active configurations)
_READ_CHOICE = {11: "none", 12: "both"}


def reason_text(reason, detail=None):
    """A reason as it is said: one fixed word of GATEWAY_READ_REASONS and, for `private-path-failed` only, the
    exception's class name. Anything else is refused here, rather than said: a reason is never the gateway's text, a
    path or a version."""
    if reason not in GATEWAY_READ_REASONS:
        raise AssertionError("not a gateway read reason: %r" % (reason,))
    if detail is None:
        return reason
    if reason != REASON_DETAIL or not isinstance(detail, str) or _REASON_DETAIL.fullmatch(detail) is None:
        raise AssertionError("not a gateway read reason's detail: %r" % (detail,))
    return "%s: %s" % (reason, detail)


class GatewayReadUnknown(ValueError):
    """A gateway's active configuration that could not be read, with the reason (GATEWAY_READ_REASONS) and, for
    `private-path-failed`, the exception's class name. A ValueError, as the read's own failures were, so every caller
    that takes an unreadable read as unknown goes on doing so."""

    def __init__(self, reason, message, detail=None):
        reason_text(reason, detail)  # (refuses a reason, or a detail, that is not one of the fixed ones)
        self.reason, self.detail = reason, detail
        super().__init__(message)


def gateway_read_reason(error):
    """(reason, detail) of a gateway's active configuration that is not readable, read off the read's own failure:
    the engine's GatewayReadUnknown carries its own, a configuration that names another site is the Conflict it always
    was, the private path's refusal (ilai_repro_runner._RunnerRefusal) names its kind, and anything else is the answer's
    own shape. Never the gateway's text, a path or a version; the detail is a class name."""
    reason = getattr(error, "reason", None)
    if reason in GATEWAY_READ_REASONS:  # (a read this engine already classified)
        return reason, getattr(error, "detail", None)
    if isinstance(error, Conflict):  # (the read answered, and its configuration names another site)
        return "wrong-site", None
    if isinstance(error, TimeoutError):  # (a transport's own deadline, below the runner's session)
        return "timeout", None
    kind = getattr(error, "kind", None)  # (ilai_repro_runner._RunnerRefusal: the private path's own failure)
    if kind == "SSH_COMPLETION_UNKNOWN":  # (the command did not come back: the transport's own deadline)
        return "timeout", None
    if kind is not None:
        return "private-path-failed", type(error).__name__
    if isinstance(error, OSError):
        return "private-path-failed", type(error).__name__
    return "malformed", None


def _read_problem(raw, status):
    """(reason, answer): why a reply to the active-configuration read is not an answer, in one fixed word
    (GATEWAY_READ_REASONS), or None and the one line it answered with. Read in the order the command prints it: the
    location's marker (or, without it, the choice's own exit status), jq's exit status, then the reply's own shape from
    the marker on. Nothing of the gateway's text is read, kept or said."""
    if len(raw) > REPLY_LIMIT:
        return "reply-too-large", None
    location = _READ_LOCATION.search(raw)
    chosen = location.group(1) if location is not None else _READ_CHOICE.get(status)
    if chosen is None:  # (neither its marker nor the choice's own status: not the read we asked for)
        return "malformed", None
    if chosen == "none":
        return "no-config-file", None
    if chosen == "both":
        return "both-config-files", None
    tail = raw[location.start():]
    answer = _READ_REPLY.match(tail)
    if answer is not None:
        return None, answer.group(1)
    exit_status = _READ_STATUS.search(tail)
    if exit_status is not None and int(exit_status.group(1)) != 0:
        # (jq -e: 4 is no document at all, any other a read that failed)
        return ("not-one-document" if int(exit_status.group(1)) == 4 else "jq-failed"), None
    return "malformed", None  # (no status line, a second answer line, or one that is not a JSON object)


class _Unknown:
    """A member a read could not decide: it is neither present nor absent (R30b). `bool()` raises, so a mistake is loud
    rather than an empty set that reads as "nothing here"."""

    def __repr__(self):
        return "UNKNOWN"

    def __bool__(self):
        raise TypeError("an unknown is neither present nor absent")


UNKNOWN = _Unknown()


def gateway_holds(document):
    """(assigned, listed) for a gateway configuration's policy members, TRI-STATE (R30b, P0-1): the policy ids its
    segments are assigned, and the ids its `activated_policies` names -- each a set, or UNKNOWN when the member cannot
    be read as the schema says. `document` is the gateway's `device_config_raw` (the portal's object) or the gateway's
    own active configuration's `device_config`: the same members either way.

    Only the omissions the schema allows are empty: a missing or null `dcfg_virtual_networks`/`activated_policies`, a
    segment with no `vnet_policy`, a policy with no `vpol_id` (infcfg's Policy is every member omitempty). Anything else
    -- a list of the wrong shape, a segment that is not an object, a `vnet_policy` that is not an object or a list, an
    entry with no string id -- is UNKNOWN, never "nothing here". Both members used to be filtered down to an empty list
    (jq's `objects`, a dict check), and every proof -- the DELETE gate included -- read that as a gateway that holds
    nothing."""
    if not isinstance(document, dict):
        return UNKNOWN, UNKNOWN
    assigned, listed = set(), set()
    segments = document.get("dcfg_virtual_networks")
    if segments is None:
        segments = []
    if not isinstance(segments, list):
        assigned = UNKNOWN
    else:
        for segment in segments:
            if not isinstance(segment, dict):
                assigned = UNKNOWN
                break
            if not isinstance(segment.get("vnet_name"), str) or not segment["vnet_name"]:
                assigned = UNKNOWN  # (a segment the schema has no name for is no segment: R30c P0-1)
                break
            policy = segment.get("vnet_policy")
            if policy is None:
                continue
            if not isinstance(policy, dict):
                assigned = UNKNOWN
                break
            ident = policy.get("vpol_id")
            if ident is None or ident == "":
                continue
            if not isinstance(ident, str):
                assigned = UNKNOWN
                break
            assigned.add(ident)
    entries = document.get("activated_policies")
    if entries is None:
        entries = []
    if not isinstance(entries, list):
        listed = UNKNOWN
    else:
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("id"), str) or not entry["id"]:
                listed = UNKNOWN
                break
            listed.add(entry["id"])
    return assigned, listed


# ---- values: the grammar a field's value follows (runner-side; Lab checks only the generic bounds) ----
def _utf8(text):
    try:
        return len(text.encode("utf-8"))
    except UnicodeEncodeError:
        raise ValueError("text is not valid Unicode") from None


def scalar(pattern=None, *, nullable=False, choices=None, limit=MAX_SCALAR):
    """A string matching `pattern` (or one of `choices`), at most `limit` bytes."""
    compiled = re.compile(pattern) if isinstance(pattern, str) else pattern

    def parse(value):
        if value is None and nullable:
            return None
        if choices is not None:
            if value not in choices:
                raise ValueError("expected one of %s" % ", ".join(map(str, choices)))
            return value
        if not isinstance(value, str) or _utf8(value) > limit or (compiled is not None and not compiled.fullmatch(value)):
            raise ValueError("expected a string of at most %d bytes%s" % (limit, "" if compiled is None else " in its grammar"))
        return value

    return parse


def integer(lo, hi, *, nullable=False):
    def parse(value):
        if value is None and nullable:
            return None
        if type(value) is not int or not lo <= value <= hi:
            raise ValueError("expected an integer from %d to %d" % (lo, hi))
        return value

    return parse


def boolean(*, nullable=False):
    def parse(value):
        if value is None and nullable:
            return None
        if type(value) is not bool:
            raise ValueError("expected true or false")
        return value

    return parse


def text(grammar=None, *, limit=MAX_TEXT, nullable=False):
    """Free text: printable ASCII lines (tab allowed), at most `limit` bytes; `grammar(text)` may refuse more."""

    def parse(value):
        if value is None and nullable:
            return None
        if not isinstance(value, str) or _utf8(value) > limit or re.search(r"[^\x20-\x7e\t\n]", value):
            raise ValueError("expected printable ASCII lines of at most %d bytes" % limit)
        return grammar(value) if grammar is not None else value

    return parse


def anything(value):
    """Any JSON value within the declaration's generic bounds (the stub and structured fields)."""
    return value


# ---- the kind contract ----
class SecretRef:
    """A secret named by reference (§2.14): `generate`, or `ref:<name>` from the operator's store; `restore` names a
    write-only field's current value in the store."""

    def __init__(self, source, restore=None):
        self.source, self.restore = source, restore

    @property
    def generate(self):
        return self.source == "generate"

    @property
    def name(self):
        return None if self.generate else self.source[4:]

    def json(self):
        return dict({"secret": self.source}, **({"restore": self.restore} if self.restore else {}))

    def __eq__(self, other):
        return isinstance(other, SecretRef) and (self.source, self.restore) == (other.source, other.restore)

    def __repr__(self):
        return "SecretRef(%r, %r)" % (self.source, self.restore)


class DestinationRef:
    """An outside destination named from the operator's list (§2.17, S6)."""

    def __init__(self, name):
        self.name = name

    def json(self):
        return {"destination": self.name}

    def __eq__(self, other):
        return isinstance(other, DestinationRef) and self.name == other.name

    def __repr__(self):
        return "DestinationRef(%r)" % self.name


class Field:
    """One entry of the compiled field schema (§2.3): a field a declaration may name. Its name is its key in the
    kind's `fields`. Arguments:

      portal       the field's path in the REST object (Path grammar); None only for a delegated field
      classes      its classes from §1 ("safe", "careful", "secret", "identity", "path", "external", "delegated")
      key          what the key names ("segment", "interface", ...), or None when the field takes no key
      ops          which of replace/add/remove it takes; add/remove need a key and a path ending in a selection
      key_is_value an add may give no value: the key itself is the element (a label). Only for a path ending in a
                   whole-element selection ([=$key]); without it an add must give its value
      value        the value grammar: a callable(raw) -> parsed, raising ValueError (scalar(), integer(), text(),
                   boolean(), anything, or the kind's own). It sees literals only, never a reference
      text         a free-text field (4 KiB, not 256 bytes); published as a keyed digest unless publish="value"
      secret       None, "readable" (the portal returns it), "gateway" (only the gateway holds it), "write-only"
      proof        non-secret: how delivery is proved ("site", "policy", "object"); secret: "portal-hash",
                   "gateway-hash" or a functional proof's name (Kind.proof answers it)
      path         None, "management" or "controller" (§2.16)
      external     its value names an outside destination (§2.17); `destinations` lists the allowed S6 kinds
      gateway      the field's path in the gateway's active configuration document ({"device_config": ...}), or None
      alone        the field must be the declaration's only operation (config_updates_enabled, §2.16)
      optional     a replace may create the member where the live object lacks it (restore removes it again)
      live         the JSON types the live value may have ("string", "number", "boolean", "null", "object", "array")
      fills        paths the portal fills in when this field is written (F8), left out of the rest digest
      publish      "value" or "digest": how the receipt shows before/after (secrets always show set/unset)
      alphabet, length   what `generate` makes: characters and length (secret fields)
      refusal      an ILAI: line answering any declaration that names the field (delegated: software versions)
      resolve      callable(ctx, step, key, value) -> the value in the portal's form (e.g. a policy name to its
                   {vpol_name, vpol_id}); default: the value itself
      expect       callable(ctx, step, key, value) -> the value the gateway's path must show; default: the value
      show         callable(value) -> the value the receipt shows; default: the value
      assigns      the kind whose objects this field's value names (a policy a gateway's segment or a client template
                   is assigned): assign_created gates a value naming one this transaction created, and a created
                   object's restore reads these fields to find the gateways it was given to (assigned_gateways)
      built        the element an add gives is built from the object its key names (a policy's hubs): an add's value is
                   null or the key itself
    A kind module may also subclass Field and override get/put/add/remove/erase/all for shapes the grammar lacks.
    """

    def __init__(self, portal=None, *, classes, key=None, ops=("replace",), value=None, text=False, secret=None,
                 proof="object", path=None, external=False, destinations=DESTINATION_KINDS, gateway=None, alone=False,
                 optional=False, live=None, fills=(), publish=None, alphabet=None, length=None, refusal=None,
                 resolve=None, expect=None, show=None, key_is_value=False, assigns=None, built=False,
                 members=None):
        self.name = None
        self.key_is_value = key_is_value
        self.portal_text, self.gateway_text = portal, gateway
        self.classes, self.key, self.ops = tuple(classes), key, tuple(ops)
        self.value, self.text, self.secret, self.proof = value, text, secret, proof
        self.path, self.external, self.destinations = path, external, tuple(destinations)
        self.alone, self.optional, self.live, self.fills = alone, optional, live, tuple(fills)
        self.publish = publish or ("digest" if text else "value")
        self.alphabet = alphabet or "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        self.length = 24 if length is None else length
        self.refusal = refusal
        self.assigns, self.built = assigns, built
        # R27 (R1 part b): the members a replace may name on this object-valued field, each with its own grammar.
        self.members = dict(members or {})
        self.member_names = tuple(sorted(self.members))
        self._resolve, self._expect, self._show = resolve, expect, show

    # (compiled once, by register)
    def compile(self, name):
        if not FIELD_NAME.fullmatch(name or ""):
            raise ValueError("field name %r is not a plain lower-case name" % (name,))
        self.name = name
        where = "field %s" % name
        if not self.classes or any(c not in CLASSES for c in self.classes) or len(set(self.classes)) != len(self.classes):
            raise ValueError("%s: classes must be distinct names from %s" % (where, ", ".join(CLASSES)))
        if "delegated" in self.classes:
            if not isinstance(self.refusal, str) or not self.refusal.startswith("ILAI: "):
                raise ValueError("%s: a delegated field needs its ILAI: answer" % where)
        elif self.refusal is not None:
            raise ValueError("%s: only a delegated field carries a fixed refusal" % where)
        if self.key is not None and not KEY_MEANING.fullmatch(self.key):
            raise ValueError("%s: key names what the key is, in a few plain words" % where)
        if not self.ops or any(op not in OPS for op in self.ops) or len(set(self.ops)) != len(self.ops):
            raise ValueError("%s: ops are distinct names from %s" % (where, ", ".join(OPS)))
        if self.secret not in SECRETS:
            raise ValueError("%s: secret is one of %s" % (where, SECRETS))
        if self.secret is None:
            if "secret" in self.classes or self.proof not in DELIVERY_PROOFS:
                raise ValueError("%s: a field that is not secret is proved by site, policy or object" % where)
        else:
            if "secret" not in self.classes:
                raise ValueError("%s: a secret field has the secret class" % where)
            if self.proof not in SECRET_PROOFS and (self.proof in DELIVERY_PROOFS or not PROOF_NAME.fullmatch(self.proof or "")):
                raise ValueError("%s: a secret is proved by portal-hash, gateway-hash or a functional proof" % where)
            if (self.secret == "write-only" and self.proof in SECRET_PROOFS) or (
                    self.secret == "readable" and self.proof == "gateway-hash") or (
                    self.secret == "gateway" and self.proof == "portal-hash"):
                raise ValueError("%s: its proof cannot read the value where the secret is kept" % where)
            if self.proof == "gateway-hash" and self.gateway_text is None:
                raise ValueError("%s: a gateway-hash proof needs the gateway path" % where)
            if (not isinstance(self.alphabet, str) or len(set(self.alphabet)) < 16 or CONTROL.search(self.alphabet)
                    or type(self.length) is not int or not 8 <= self.length <= 128):
                raise ValueError("%s: generate needs at least 16 characters and a length of 8 to 128" % where)
        if self.path not in PATHS or (self.path is not None and "path" not in self.classes):
            raise ValueError("%s: path is management or controller, with the path class" % where)
        if bool(self.external) != ("external" in self.classes) or any(k not in DESTINATION_KINDS for k in self.destinations):
            raise ValueError("%s: external fields have the external class and S6 destination kinds" % where)
        if self.publish not in ("value", "digest"):
            raise ValueError("%s: publish is value or digest" % where)
        if self.value is not None and not callable(self.value):
            raise ValueError("%s: value is a callable grammar" % where)
        if self.live is not None and (isinstance(self.live, str) or not set(self.live) <= set(JSON_TYPES)):
            raise ValueError("%s: live lists JSON types (%s)" % (where, ", ".join(JSON_TYPES)))
        self.portal = self.gateway = None
        if "delegated" not in self.classes:
            self.portal = Path(self.portal_text)
            if self.portal.keyed != (self.key is not None):
                raise ValueError("%s: its portal path uses $key exactly when the field takes a key" % where)
            if ("add" in self.ops or "remove" in self.ops) and self.portal.segments[-1][1] is None:
                raise ValueError("%s: add and remove need a path ending in a key selection" % where)
        if self.key_is_value is not False and (self.key_is_value is not True or "add" not in self.ops or (
                self.portal is None or self.portal.segments[-1][1] != "")):
            raise ValueError("%s: key_is_value is for a field that adds whole elements ([=$key])" % where)
        if self.gateway_text is not None:
            self.gateway = Path(self.gateway_text)
            if self.gateway.keyed and self.key is None:
                raise ValueError("%s: its gateway path uses a key the field does not take" % where)
        self.fill_paths = tuple(Path(p) for p in self.fills)
        self.member_names = tuple(sorted(self.members))
        for member, grammar in self.members.items():
            if not isinstance(member, str) or not FIELD_NAME.fullmatch(member) or not callable(grammar):
                raise ValueError("%s: a member is a plain lower-case name with its own grammar" % where)
        if self.members and (self.secret is not None or self.external or isinstance(self, SubCollection)
                             or self.key is None or tuple(self.ops) != ("replace",)):
            raise ValueError("%s: members belong to a field that replaces one keyed object" % where)
        return self

    def manifest(self):
        """The field's entry in the manifest (S3). A field whose replace may name one member of its object lists
        them (R27, R1 part b): the entry is there exactly for those fields, so Ilai reads the support from it."""
        entry = {
            "classes": list(self.classes), "key": self.key, "secret": self.secret, "proof": self.proof,
            "path": self.path, "external": bool(self.external), "ops": list(self.ops), "text": bool(self.text),
            "alone": bool(self.alone), "key_is_value": bool(self.key_is_value or isinstance(self, SubCollection)),
        }
        if self.member_names:
            entry["member"] = list(self.member_names)
        return entry

    # (the portal object)
    def get(self, document, key=None):
        return self.portal.get(document, key)

    def put(self, document, key, value):
        self.portal.put(document, key, value)

    def add(self, document, key, value):
        self.portal.add(document, key, value)

    def remove(self, document, key):
        if self.portal.get(document, key) is ABSENT:
            raise ValueError("path %s selects no element to remove" % self.portal.text)
        self.portal.put(document, key, ABSENT)

    def erase(self, document, key):
        self.portal.erase(document, key)

    def all(self, document):
        return self.portal.all(document)

    # (values)
    def parse(self, value):
        return self.value(value) if self.value is not None else value

    def resolve(self, ctx, step, key, value):
        return self._resolve(ctx, step, key, value) if self._resolve else value

    def expect(self, ctx, step, key, value):
        return self._expect(ctx, step, key, value) if self._expect else value

    def show(self, value):
        return self._show(value) if self._show else value


class SubCollection(Field):
    """A field whose members live in a sub-collection of the object (Kind.members), e.g. a group's members:
    SubCollection("members", match="user_id", classes=("identity",), key="user").

    Its ops are add and remove of one member, named by the key. The engine lists <object>/<path> to read the members
    (a member is the one whose `match` attribute equals the key, after `resolve`), adds one with one POST of
    body(ctx, step, key, value) (default {match: key}), removes one with one DELETE of <object>/<path>/<its
    member_id>. Each write is journalled; read-back lists the members again and checks the others are unchanged;
    restore removes what was added and adds back what was removed (from the member as it was)."""

    def __init__(self, path, *, match, classes, key, ops=("add", "remove"), value=None, member_id="id", body=None,
                 proof="object", gateway=None, resolve=None, expect=None, show=None):
        super().__init__(None, classes=classes, key=key, ops=ops, value=value, proof=proof, gateway=gateway,
                         resolve=resolve, expect=expect, show=show)
        self.sub_path, self.match, self.member_id, self._body = path, match, member_id, body

    def compile(self, name):
        if not isinstance(self.sub_path, str) or not SUB_PATH.fullmatch(self.sub_path):
            raise ValueError("member %s: path is a plain sub-collection path" % name)
        if not all(isinstance(v, str) and FIELD_NAME.fullmatch(v) for v in (self.match, self.member_id)):
            raise ValueError("member %s: match and member_id are plain member names" % name)
        if self.key is None or not set(self.ops) <= {"add", "remove"} or "delegated" in self.classes:
            raise ValueError("member %s: a sub-collection takes a key, and add or remove" % name)
        if "secret" in self.classes or "external" in self.classes or "path" in self.classes:
            raise ValueError("member %s: a sub-collection member is no secret, destination or path" % name)
        self.portal_text = "%s[%s=$key]" % (name, self.match)  # (the members as the engine lists them, by name)
        super().compile(name)
        self.portal = None  # (not a member of the object itself)
        return self

    def body(self, ctx, step, key, value):
        return self._body(ctx, step, key, value) if self._body else {self.match: key}

    def restore_body(self, ctx, step, before):
        """The body that adds a removed member back: the member as it was, without its id and volatile members."""
        return {k: copy.deepcopy(v) for k, v in before.items()
                if k != self.member_id and not k.startswith(("created_", "modified_"))}

    def member(self, members, key):
        """The one member whose match attribute is the key, ABSENT, or ValueError when several are."""
        found = [m for m in members if isinstance(m, dict) and m.get(self.match) == key]
        if len(found) > 1:
            raise ValueError("member %s: more than one member matches the key" % self.name)
        return found[0] if found else ABSENT


class Reference:
    """Something that points at an object a transaction deletes (§2.4 step 6). At restore, after the object is
    re-created under a new id (F13), the engine reads the referrer, calls `repoint(current, old_id, new_id)` for the
    body to PATCH (a dict of top-level members), sends it once, and reads it back. A referrer that cannot be
    re-pointed quarantines."""

    def __init__(self, kind, id, repoint):
        self.kind, self.id, self.repoint = kind, id, repoint

    def json(self):
        return {"kind": self.kind, "id": self.id}


class Step:
    """One declared entry as the engine runs it, and as the kind's hooks see it.

      n         its number in the transaction (1-based; a sequence's later steps continue it)
      kind      the Kind;  entry  the parsed declaration entry
      op        "replace" (a patch), "create" or "delete"
      object    the declared name or recipe role (the receipt's "object"); device: the leased gateway's name
      id        the portal id (None until a create is acknowledged)
      current   the object as read just before the write (None for a create)
      desired   the object after the declared operations (patch), or the create body (create)
      ops       [(field, op, key, value)], values in the portal's form (secrets: their values, in memory only)
      affected  the names of the testbed gateways the change reaches
      created   a create's acknowledged answer (with any value the portal shows once), in memory only
      memo      the kind's own JSON notes (e.g. what it measured before the write): kept in the private restore
                record, so a later undo-write or check-write sees them too
    """

    def __init__(self, n, kind, entry):
        self.n, self.kind, self.entry = n, kind, entry
        self.op = "replace" if entry["op"] == "patch" else entry["op"]
        obj = entry["object"]
        self.object = obj.get("device") if "device" in obj else obj.get("name")
        self.device = None
        self.id = self.current = self.desired = None
        self.ops = []
        self.affected = []
        self.references = []
        self.created = None
        self.floors = None  # {gateway: version}: a version-less site step's floor (see Transaction.site_floors)
        self.unpatched = False  # a patch step whose member writes went out but whose PATCH was not applied
        self.memo = {}
        self.receipt = None


class Context:
    """What a transaction gives a kind's hooks. The engine builds it; kind modules only read from it.

      lease, fence, job   Lab's lease context; tenant, host: the tenant id and REST host pinned at the start
      gateways      {name: device}: the leased testbed's gateways (every blast radius stays inside them)
      roles         {declared device: gateway name}: recipe roles in a run, a chat's leased gateways as themselves
      addresses     {device name: [address]}: the testbed topology's addresses (destinations, §2.17)
      destinations  {name: {"kind", "value"}}: the operator's list (S6), from ILAI_REPRO_PORTAL_DESTINATIONS
      created       {(kind, handle): {"id", "name"}}: what this transaction created so far
      runner        the runner module (`host`), for its read-only helpers
    Reads, each one bounded attempt through the engine's own client (never QE's SDK):
      get(path, params=None, token=None) -> (status, data)
                                                  a REST v2 GET, e.g. get("/v2/policies/" + id); `token` (a secret the
                                                  transaction holds) for a functional proof that a credential works
      list(path, params=None) -> [object]         every page of a REST v2 list (paths from resource())
      graphql(query, variables=None, token=None) -> data
                                                  a GraphQL v3 read (a query, never a mutation); `token` as get's
      resource(kind) -> path                      the collection this transaction uses for `kind`
      get_object(kind, id) -> object | None       GET resource/id, None on 404
      tenant_gateway_names() -> [name]            every gateway of the tenant, by portal name
      device_name(declared) -> name               a declared device to the leased gateway's name
      gateway_values(name, paths) -> {"name", "version", "policies", "values"}
                                                  a leased gateway's single active configuration over the private
                                                  SSH path; `paths` is [(Path, key)], values[i] every node path i selects
      gateway_command(name, command, timeout=15) -> stdout   a read-only command over the private SSH path
      shown(name)                                 a kind's proof or own check read the changed value itself on
                                                  gateway `name` (its copy of the new value, or of the object gone): the
                                                  only read that names the gateway in delivered.devices, when the
                                                  delivery proof named none. A liveness read (a BGP session) is none
      hash(value) -> hex                          the transaction's keyed hash of a value
      label(text) -> text                         a bounded, masked name for an ILAI: line
      default_preconditions(step)                 §2.4 step 5 on the step's affected gateways
      action(kind, id, name) -> (status, data)    the kind's ProofAction `name` on the object, sent once; only while a
                                                  functional proof runs (Kind.proof), never as a change
      trigger                                     whether the changes are a recipe trigger that expects their effect
    """

    def __init__(self, transaction):
        self.transaction = transaction


GRAPHQL_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
GRAPHQL_TYPE = re.compile(r"\[?[A-Za-z_][A-Za-z0-9_]{0,63}!?\]?!?")
FORBIDDEN_MUTATIONS = ("updateSite",)  # the legacy whole-configuration replace (F7): never
GRAPHQL_OPERATIONS = re.compile(r"\b(?:mutation|subscription)\b")
PLAN_METHODS = ("PATCH", "POST", "PUT", "DELETE")
SUB_PATH = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}(?:/[a-z0-9][a-z0-9_-]{0,63}){0,2}")
PLAN_WAIT_SECONDS = 900  # one wait of a delete plan, at most (runner 18 waits 15 minutes for a controller's release)


class GraphQLWrite:
    """A GraphQL v3 mutation a kind declares for an op that has no REST v2 write path (Kind.graphql_writes):
    GraphQLWrite("createIdp", {"input": "CreateIdpInput!"}). `arguments` maps each argument to its GraphQL type.
    `select` names the answer's fields: plain names, or dotted names for nested selections (("secret", "token.id")
    renders { secret token { id } }). Exactly one ends in "id": the engine reads the object's id there, and reads the
    object back by it. A create's other selected top-level members that the read-back object does not show (a created
    token's secret) join it in step.created and the private restore record, are never published, and are scanned for.
    A delete may select nothing (select=(), for a mutation answering Boolean!): only an answer of exactly true is
    acknowledged, anything else is unknown. The engine builds the one document from these names (never a caller's
    text) and sends it once through its own client, journalled, read back and restored like a REST write. The
    variables are Kind.graphql_variables(ctx, op, ident, body). updateSite (the legacy whole-config replace) is
    refused, and no request carries a mutation that a registered kind did not declare (see declared_write)."""

    def __init__(self, mutation, arguments, select=("id",)):
        self.mutation, self.arguments, self.select = mutation, dict(arguments or {}), tuple(select)
        self.document = self.id_path = None
        self.members = ()

    def compile(self, where, op=None):
        """Checked and rendered for `op` ("create", "update" or "delete"; a kind's compile names it)."""
        if (not isinstance(self.mutation, str) or not GRAPHQL_NAME.fullmatch(self.mutation)
                or self.mutation in FORBIDDEN_MUTATIONS):
            raise ValueError("%s: a GraphQL write names one allowed mutation (never updateSite)" % where)
        if not self.arguments or not all(isinstance(k, str) and GRAPHQL_NAME.fullmatch(k) and isinstance(v, str)
                                         and GRAPHQL_TYPE.fullmatch(v) for k, v in self.arguments.items()):
            raise ValueError("%s: a GraphQL write's arguments map plain names to GraphQL types" % where)
        names = sorted(self.arguments)
        head = "mutation(%s) { %s(%s)" % (", ".join("$%s: %s" % (name, self.arguments[name]) for name in names),
                                          self.mutation, ", ".join("%s: $%s" % (name, name) for name in names))
        if not self.select:
            if op != "delete":
                raise ValueError("%s: only a delete's GraphQL write may select nothing (its answer: true)" % where)
            self.document, self.id_path, self.members = head + " }", None, ()
            return self
        paths = []
        for name in self.select:
            parts = tuple(name.split(".")) if isinstance(name, str) else ()
            if not 1 <= len(parts) <= 4 or not all(GRAPHQL_NAME.fullmatch(part) for part in parts):
                raise ValueError("%s: a GraphQL write selects plain or dotted field names" % where)
            paths.append(parts)
        if len(set(paths)) != len(paths) or any(a != b and b[:len(a)] == a for a in paths for b in paths):
            raise ValueError("%s: a GraphQL write selects each field once, never a field and its members" % where)
        ids = [path for path in paths if path[-1] == "id"]
        if len(ids) != 1:
            raise ValueError("%s: a GraphQL write selects exactly one id (a name ending in id)" % where)
        self.id_path = ids[0]
        self.members = tuple(dict.fromkeys(path[0] for path in paths if path[0] != self.id_path[0]))
        self.document = "%s { %s } }" % (head, _selection(paths))
        return self

    def answer_id(self, answer):
        """The id at the selection's id path of a mutation's answer, or None."""
        value = answer
        for part in self.id_path or ():
            value = value.get(part) if isinstance(value, dict) else None
        return value if isinstance(value, str) else None


def _selection(paths):
    """A GraphQL selection set's text for dotted paths, in their first order: [("a",), ("b", "id")] -> "a b { id }"."""
    tree = {}
    for path in paths:
        node = tree
        for part in path:
            node = node.setdefault(part, {})
    def render(node):
        return " ".join(name if not children else "%s { %s }" % (name, render(children))
                        for name, children in node.items())
    return render(tree)


class PlanWrite:
    """One write of a multi-write delete (Kind.delete_plan): `method` on the object's own path, or on `path` below it,
    with a JSON `body`. Sent once and journalled like every write."""

    def __init__(self, method, body=None, path=""):
        self.method, self.body, self.path = method, body, path

    def check(self, where):
        if self.method not in PLAN_METHODS or not isinstance(self.path, str) or (self.path and not SUB_PATH.fullmatch(
                self.path)) or (self.body is not None and not isinstance(self.body, dict)):
            raise ValueError("%s: a plan write is PATCH, POST, PUT or DELETE on the object, with a JSON object body"
                             % where)


class PlanWait:
    """A wait of a multi-write delete: until predicate(ctx, step) is true, read every DELIVERY_POLL s for at most
    `seconds` (up to 900). A timeout leaves the outcome unknown: the testbed quarantines."""

    def __init__(self, predicate, seconds):
        self.predicate, self.seconds = predicate, seconds

    def check(self, where):
        if not callable(self.predicate) or type(self.seconds) not in (int, float) or not 0 < self.seconds <= (
                PLAN_WAIT_SECONDS):
            raise ValueError("%s: a plan wait is a predicate and 1 to %d seconds" % (where, PLAN_WAIT_SECONDS))


class ProofAction:
    """A typed call a kind allows only as a functional proof (Kind.proof_actions): `method` (GET or POST) on `path`
    below the object, e.g. ProofAction("POST", "test") for a notification channel's test message. ctx.action(kind, id,
    name) sends it once, only while a proof runs; the receipt's "actions" records it. It changes no configuration, so
    nothing restores it."""

    def __init__(self, method, path, body=None):
        self.method, self.path, self.body = method, path, body

    def check(self, where):
        if self.method not in ("GET", "POST") or not isinstance(self.path, str) or not SUB_PATH.fullmatch(self.path) \
                or (self.body is not None and not isinstance(self.body, dict)):
            raise ValueError("%s: a proof action is a GET or POST below the object, with a JSON object body" % where)


class Kind:
    """One kind of portal object, as its module registers it: `register("policy", PolicyKind())`.

    Attributes (class attributes or constructor keywords):
      resource     the REST v2 collection, e.g. "/v2/policies", or a tuple of alternatives: the first that answers a
                   list read is used for the whole transaction (a capability probe, never a version check)
      graphql      the GraphQL v3 query field whose allowedActions gives the token's rights, e.g. "policy"
      graphql_id   the type of that field's id argument in the portal's schema, as the rights read declares its
                   variable: "ID!" (the default), or "String!" for frontql's user(id: String) (a non-null variable
                   fits a nullable argument; a variable of another type is refused by GraphQL validation)
      rights       "object" (the object's allowedActions through `graphql`; a create's are the tenant's), or "tenant"
                   for a kind whose objects carry no allowedActions (a link monitor): the tenant's allowedActions must
                   hold the kind's action for every op, e.g. "linkmonitor:delete"
      actions      {"update": "policy:update", "create": "policy:create", "delete": "policy:delete"}
      create, delete   whether a declaration may create or delete one (the manifest's create/delete)
      served       another tenant's MTHub fetches objects of this kind while that tenant serves this one (dplaneapi
                   getMTHubServedPolicy, getMTHubServedSite, getMTHubServedCustomApps): a change is refused while the
                   tenant shows a serviceTenant, or the portal does not say (review 4, P2-5)
      credential   "org" (the tenant's token) or "system" (QE's system token: controllers)
      delivery     how a change reaches gateways: "site", "policy", "object", or None (never reaches a gateway)
      named_by     "name" (exact portal name), or "device" (the gateway kind: a recipe role or a leased gateway)
      tag          where a created object's ilai-<lease>-<n> tag goes: "name", or e.g. "description"
      volatile     extra paths left out of every digest, besides the top-level created_*/modified_*
      fingerprint  whether the collection belongs to the tenant fingerprint
      fields       {name: Field}
      members      {name: SubCollection}: fields whose members live in a sub-collection of the object (add/remove)
      graphql_writes   {"create"|"update"|"delete": GraphQLWrite}: ops written by a declared GraphQL mutation, for a
                   kind without that REST v2 write path
      proof_actions    {name: ProofAction}: calls ctx.action may make, only as a functional proof

    Every hook gets the transaction's Context (`ctx`). The defaults use only the REST resource and the fields.
    A hook that gets a Step reads its changes from `step.ops` ([(Field, op, key, value)], values in the portal's
    form), never from `step.entry`: a step resumed by undo-write or check-write has no entry["patch"] or
    entry["fields"].
    """

    resource = None
    graphql = None
    graphql_id = "ID!"
    rights = "object"
    actions = None
    create = False
    delete = False
    served = False
    credential = "org"
    delivery = "object"
    named_by = "name"
    tag = "name"
    volatile = ()
    fingerprint = True
    fields = None
    members = None
    graphql_writes = None
    proof_actions = None

    def __init__(self, **attributes):
        for name, value in attributes.items():
            if not hasattr(Kind, name) or callable(getattr(Kind, name)):
                raise ValueError("Kind has no attribute %r" % name)
            setattr(self, name, value)
        self.name = None

    def compile(self, name):
        if not KIND_NAME.fullmatch(name or ""):
            raise ValueError("kind name %r is not a plain lower-case name" % (name,))
        if name in EXCLUDED_KINDS:
            raise ValueError("kind %s is excluded" % name)
        resources = (self.resource,) if isinstance(self.resource, str) else tuple(self.resource or ())
        if not all(isinstance(r, str) and re.fullmatch(r"/v2(?:/[a-z0-9-]+)+", r) for r in resources) or (
                not resources and (type(self).list is Kind.list or type(self).read is Kind.read)):
            raise ValueError("kind %s: resource is a REST v2 collection path (or None, for a kind that overrides "
                             "list and read)" % name)
        if self.credential not in ("org", "system") or self.delivery not in DELIVERY_PROOFS + (None,):
            raise ValueError("kind %s: credential is org or system; delivery is site, policy, object or None" % name)
        if self.rights not in ("object", "tenant"):
            raise ValueError("kind %s: rights is object or tenant" % name)
        if not isinstance(self.served, bool):
            raise ValueError("kind %s: served is true or false" % name)
        if not isinstance(self.graphql_id, str) or not GRAPHQL_TYPE.fullmatch(self.graphql_id):
            raise ValueError("kind %s: graphql_id is a GraphQL type name, e.g. ID! or String!" % name)
        if self.named_by not in ("name", "device") or (self.named_by == "device" and name != "gateway"):
            raise ValueError("kind %s: only the gateway kind is named by device" % name)
        if name == "gateway" and (self.create or self.delete):
            raise ValueError("creating or deleting a site is excluded")
        if name == "tenant" and self.delete:
            raise ValueError("deleting the tenant is excluded")
        if not isinstance(self.tag, str) or not FIELD_NAME.fullmatch(self.tag):
            raise ValueError("kind %s: tag is a top-level member name" % name)
        actions = dict(self.actions or {})
        if any(op not in ("update", "create", "delete") or not isinstance(action, str) for op, action in actions.items()):
            raise ValueError("kind %s: actions maps update/create/delete to authz action names" % name)
        if not isinstance(self.fields, dict) or not self.fields:
            raise ValueError("kind %s: fields is a non-empty mapping of Field entries" % name)
        members = dict(self.members or {})
        if set(members) & set(self.fields) or not all(isinstance(m, SubCollection) for m in members.values()):
            raise ValueError("kind %s: members maps new names to SubCollection entries" % name)
        if any(isinstance(field, SubCollection) for field in self.fields.values()):
            raise ValueError("kind %s: a SubCollection belongs in members" % name)
        self.resources, self.actions = resources, actions
        self.volatile_paths = tuple(Path(p) for p in self.volatile)
        for field_name, field in list(self.fields.items()) + list(members.items()):
            if not isinstance(field, Field):
                raise ValueError("kind %s: field %s is not a Field" % (name, field_name))
            if field_name in EXCLUDED_FIELDS.get(name, {}):
                raise ValueError("kind %s: field %s is excluded" % (name, field_name))
            try:
                field.compile(field_name)
            except ValueError as error:
                raise ValueError("kind %s: %s" % (name, error)) from None
        self.fields = dict(self.fields, **members)  # (one namespace: the declaration names a member like a field)
        writes = dict(self.graphql_writes or {})
        for op, write in writes.items():
            if op not in ("create", "update", "delete") or not isinstance(write, GraphQLWrite):
                raise ValueError("kind %s: graphql_writes maps create/update/delete to GraphQLWrite" % name)
            write.compile("kind %s: %s" % (name, op), op)
        if (writes.get("create") and not self.create) or (writes.get("delete") and not self.delete):
            raise ValueError("kind %s: a GraphQL write is declared for an op the kind does not take" % name)
        if not resources:
            needed = [op for op, takes in (("update", any("delegated" not in f.classes for f in self.fields.values())),
                                          ("create", self.create), ("delete", self.delete)) if takes]
            if any(op not in writes for op in needed) or members or self.proof_actions:
                raise ValueError("kind %s: without a REST collection, each op it takes is a GraphQL write, and it has "
                                 "no sub-collection or proof action" % name)
        self.graphql_writes = writes
        actions = dict(self.proof_actions or {})
        for action_name, action in actions.items():
            if not isinstance(action_name, str) or not PROOF_NAME.fullmatch(action_name) or not isinstance(
                    action, ProofAction):
                raise ValueError("kind %s: proof_actions maps plain names to ProofAction" % name)
            action.check("kind %s: proof action %s" % (name, action_name))
        self.proof_actions = actions
        self.name = name
        return self

    def manifest(self):
        """The kind's entry in the manifest (S3)."""
        return {"create": bool(self.create), "delete": bool(self.delete),
                "fields": {name: field.manifest() for name, field in sorted(self.fields.items())}}

    # ---- hooks (override in a kind module) ----
    def resolve(self, ctx, obj):
        """The declared object ({"kind", "name"} or {"kind", "device"}) to the current portal object (a dict with
        its "id"). It must match exactly one object; otherwise Refusal("shape", ...). The gateway kind also checks the
        identity both ways (portal name against dcfg_name)."""
        name = ctx.device_name(obj["device"]) if self.named_by == "device" else obj["name"]
        found = [item for item in self.list(ctx) if item.get("name") == name]
        if len(found) != 1 or not isinstance(found[0].get("id"), str):
            raise Refusal("shape", "ILAI: no single %s named %s on this portal" % (self.name, ctx.label(name)))
        return found[0]

    def read(self, ctx, ident):
        """The object by id, or None when the portal answers 404."""
        return ctx.get_object(self, ident)

    def list(self, ctx):
        """Every object of the kind on the tenant (dicts with their "id"): by default the REST collection's list. The
        engine lists a kind only through this (a create's plan, the unknown-create lookup, read-back, restore and the
        tenant fingerprint). A kind without a REST v2 collection (resource None) overrides list and read, e.g.
        through its GraphQL queries (ctx.graphql: queries only)."""
        return ctx.list(ctx.resource(self))

    def body(self, ctx, current, desired):
        """The PATCH body that turns `current` into `desired`: by default every top-level member that differs, whole
        (the gateway's device_config_raw is one field, F1), and null for a member `desired` lacks (the engine takes a
        top-level null and an absent member as the same). A kind whose portal keeps write-only members or removes
        top-level members another way must say so here."""
        body = {name: copy.deepcopy(value) for name, value in desired.items()
                if name not in current or canonical(current[name]) != canonical(value)}
        body.update({name: None for name in current if name not in desired and current[name] is not None})
        return body

    def create_body(self, ctx, step, fields, tag):
        """The POST body for a create: each declared (Field, value) put at its path (values in the portal's form,
        secrets included), and the tag at `self.tag`."""
        body = {}
        for field, value in fields:
            field.put(body, None, value)
        body[self.tag] = tag
        return body

    def recreate_body(self, ctx, step, snapshot):
        """The POST body that re-creates a deleted object from its private snapshot (secrets included)."""
        return {name: copy.deepcopy(value) for name, value in snapshot.items()
                if name != "id" and not name.startswith(("created_", "modified_"))}

    def affected(self, ctx, current, step):
        """The names of the testbed gateways whose own configuration the change alters (§2.4 step 4): where delivery
        is proved, and what the lease must hold. A site write notifies only that site, so the gateways that use a hub
        are not affected by a change to the hub; a kind that needs other gateways leased or checked (a hub's users,
        an HA pair) does so in its own guards and check. The default is every gateway of the tenant, so a kind whose
        changes alter fewer must say so."""
        return ctx.tenant_gateway_names()

    def references(self, ctx, current):
        """Everything that refers to `current` (assignments, rule and group members): [Reference]."""
        return []

    def holders(self, ctx, ident):
        """For a "policy" delivery: the names of the gateways whose activated_policies hold object `ident`, read from
        the portal now (when its delivery is proved), or None for every gateway the step reaches. A gateway gets only
        the policies its own segments are assigned (dplaneapi site.utils.go sitePolicies), so a gateway in the blast
        radius for another reason (a hub the policy lists) never shows it. It stays in the proof all the same: it must
        not list the policy (a hub that keeps one no segment of it is assigned is BWAN-22358), and one that cannot be
        read, or that the portal's list no longer shows, leaves the step unproved. Raise ValueError (NoAnswer) when
        the portal's assignments cannot be read."""
        return None

    def unlisted(self, ctx, step, phase, name):
        """{policy id: its name} that the gateway `name`'s activated_policies must no longer list once `phase`
        ("change" or "restore") of the step is delivered on it: a policy the step took off the gateway (the segment it
        was assigned to now holds none), and no other segment of the gateway holds. Default: none."""
        return {}

    def guards(self, ctx, step):
        """The kind's guards (§2.15-§2.17): raise Refusal(guard, message) to refuse the step before any write."""

    def preconditions(self, ctx, step):
        """§2.4 step 5 on every affected gateway; the engine's default checks config_updates_enabled on, and one
        readable active configuration with a dcfg_config_version that parses."""
        ctx.default_preconditions(step)

    def check(self, ctx, step, phase):
        """After the step's delivery is proved, for the change ("change") and for its restore ("restore"): the kind's
        own liveness proofs (§2.16: a completed refresh, controller sessions back). Raise Conflict(kind, message): after
        a change the engine restores at once; after a restore it quarantines."""

    def proof(self, ctx, step, name, phase):
        """A functional proof (§2.14) named by a secret field's `proof`: True when it held. `phase` is "change" or
        "restore"."""
        return False

    def owned(self, obj, tag):
        """Whether `obj` carries this transaction's create tag (the unknown-create lookup, §2.5)."""
        return obj.get(self.tag) == tag

    def secret_present(self, obj, field):
        """Whether `obj` holds a value for a gateway-held or write-only secret `field`: True, False, or None when the
        portal does not say (the default). Deleting an object that holds one, or may, is refused: its re-creation
        could not put the secret back (unprovable restore)."""
        return None

    def delete_plan(self, ctx, step):
        """How an object of the kind is deleted (a declared delete, and the restore of a create): None for one DELETE,
        or [PlanWrite | PlanWait, ...] ending in PlanWrite("DELETE"), e.g. a controller's
        [PlanWrite("PATCH", {"provision": False}), PlanWait(released, 900), PlanWrite("DELETE")]. Each write is
        journalled and sent once; a wait that times out leaves the outcome unknown."""
        return None

    def graphql_variables(self, ctx, op, ident, body):
        """The variables of the kind's GraphQL write for `op` ("create", "update", "delete") on object `ident` (None for
        a create), whose REST-shaped body is `body`: by default {"input": body} and {"id": ident}, for the arguments
        the GraphQLWrite declares."""
        write = self.graphql_writes[op]
        variables = {}
        if "input" in write.arguments:
            variables["input"] = body
        if "id" in write.arguments:
            variables["id"] = ident
        return variables

    def secrets(self, obj):
        """Every secret value `obj` carries, so that every published byte is scanned for it (§2.14). The default:
        every value of the kind's secret fields; add any other secret the object can hold."""
        found = []
        for field in self.fields.values():
            if field.secret is not None and field.portal is not None:
                found.extend(value for _, value in field.all(obj) if isinstance(value, str) and value)
        return found

    def keys(self, ctx, obj, field):
        """The keys a keyed field has in `obj`, for a portal read."""
        return [key for key, _ in field.all(obj) if isinstance(key, str)]

    def scope(self, ctx, gateways):
        """The objects a portal read shows for the leased `gateways`: by default those whose blast radius meets them."""
        if self.named_by == "device":
            return [self.resolve(ctx, {"kind": self.name, "device": name}) for name in gateways]
        shown = []
        for item in self.list(ctx):
            if set(self.affected(ctx, item, None)) & set(gateways):
                shown.append(item)
        return shown


# ---- the registry and the manifest (S3) ----
_REGISTRY = {}
_DECLARED = {}  # (kind, op) -> (mutation, document): each registered kind's GraphQL writes, as registered
KIND_MODULES = ("ilai_portal_site", "ilai_portal_tenant", "ilai_portal_identity")
SEQUENCE_MODULE = "ilai_portal_sequence"


def register(kind, entries):
    """A kind module's one call (S3): `entries` is the Kind (its fields and adapters). Registering the same object
    twice is a no-op; a second, different object for a kind is refused."""
    if not isinstance(entries, Kind):
        raise ValueError("register(kind, entries) takes a Kind")
    if _REGISTRY.get(kind) is entries:
        return entries
    if kind in _REGISTRY:
        raise ValueError("kind %s is already registered" % kind)
    _REGISTRY[kind] = entries.compile(kind)
    for op, write in entries.graphql_writes.items():
        _DECLARED[(kind, op)] = (write.mutation, write.document)
    return entries


def rights_query(kind):
    """The GraphQL read of the token's rights on one object of `kind`: its `graphql` field, the id variable typed as
    that field's argument is (`graphql_id`)."""
    return RIGHTS_QUERY % (kind.graphql_id, kind.graphql)


def declared_write(kind, op):
    """The GraphQLWrite a registered kind declared for `op`, or None when the op is a REST v2 write. A write that is
    not the one the kind registered (changed since, or updateSite) is a Refusal: nothing is sent."""
    write = (kind.graphql_writes or {}).get(op)
    if write is None:
        return None
    if (not isinstance(write, GraphQLWrite) or write.mutation in FORBIDDEN_MUTATIONS
            or _DECLARED.get((kind.name, op)) != (write.mutation, write.document)):
        raise Refusal("graphql", "ILAI: the %s %s write is not the GraphQL mutation the kind declared; nothing was "
                                 "sent" % (kind.name, op))
    return write


# ---- the whole-site software upgrade (runner 26's upgrade phase) ----
# A software version is delegated, never a field of an object (ilai_portal_tenant.py's SOFTWARE): the portal moves a list
# of sites to one release with ONE GraphQL v3 mutation, updateGateways, whose UpdateGatewaysInput carries the site ids
# and a SoftwareUpgradeInput {version, manifestUrl}. The legacy bulkSiteOperation (QE's bwan_apis
# portal/bwan/api/sites/sites_api.py:505-564 and dplane/infiot/mgmt/Sites.py:511-528) is NOT in the v3 schema: sending
# it is a validation error before any resolver runs, which is the live failure this replaced. The REST v2 port of the
# old operation is a per-site PATCH of the whole device_config_raw (sites_api_rest.py:466-510), the legacy
# whole-configuration replace this engine refuses (FORBIDDEN_MUTATIONS). The v3 document is declared here beside the
# reads and allowed by name: a document the engine did not write itself is still never sent.
UPGRADE_MUTATION = ("mutation ($data: UpdateGatewaysInput!) {"
                    " updateGateways(data: $data) { count } }")


def upgrade_body(ids, version, manifest_url):
    """The v3 updateGateways data: the site ids and the release with the manifest the tenant lists for it."""
    return {"ids": list(ids),
            "softwareUpgrade": {"version": version, "manifestUrl": manifest_url}}


def graphql_allowed(document):
    """Whether a GraphQL document may be sent: one read (a query, with no mutation or subscription in it), exactly the
    document of a mutation a registered kind declared, or the engine's own whole-site upgrade (UPGRADE_MUTATION, which
    no kind declares: a software version is delegated to lab_upgrade, never a field of an object). Never updateSite."""
    if not isinstance(document, str):
        return False
    if document.lstrip().startswith("query") and not GRAPHQL_OPERATIONS.search(document):
        return True
    if document == UPGRADE_MUTATION:
        return True
    return any(document == text and name not in FORBIDDEN_MUTATIONS for name, text in _DECLARED.values())


def kinds():
    return dict(_REGISTRY)


@contextlib.contextmanager
def registry(entries=None):
    """A fresh registry for tests: only `entries` ({kind: Kind}), the previous one restored afterwards."""
    global _REGISTRY, _DECLARED
    previous, _REGISTRY = _REGISTRY, {}
    declared, _DECLARED = _DECLARED, {}
    try:
        for name, kind in (entries or {}).items():
            register(name, kind)
        yield _REGISTRY
    finally:
        _REGISTRY, _DECLARED = previous, declared


def _module(name):
    """A module beside this file, loaded by path once (never a second copy), or None when it is not installed."""
    if name in sys.modules:
        return sys.modules[name]
    sys.modules.setdefault("ilai_portal_engine", sys.modules[__name__])  # (the one engine its modules import)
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


def load_kinds():
    """Import every installed kind module (each registers its kinds). A module that is not installed is absent from
    the manifest; one that fails to import is a broken release and raises."""
    sys.modules.setdefault("ilai_portal_engine", sys.modules[__name__])
    for name in KIND_MODULES:
        _module(name)
    return kinds()


def manifest(runner):
    """The field manifest (S3): {"runner", "kinds": {kind: {"create", "delete", "fields": {...}}}}."""
    return {"runner": runner, "kinds": {name: kind.manifest() for name, kind in sorted(_REGISTRY.items())}}


def manifest_line(runner):
    """`--portal-fields`: one line whose sha256 the pin records (S4), so its bytes are canonical."""
    return "ILAI_PORTAL_FIELDS " + json.dumps(manifest(runner), sort_keys=True, separators=(",", ":"))


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def keyed(key, value):
    """HMAC-SHA256 under the transaction's key of a value's canonical JSON (hex)."""
    return hmac.new(key, canonical(value).encode("utf-8"), hashlib.sha256).hexdigest()


# ---- the S1 parser ----
def _pointer(*parts):
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def _fail(code, where, message):
    raise DeclarationError(code, where, message)


def _members(value, allowed, where):
    if not isinstance(value, dict):
        _fail("shape", where, "expected an object")
    for name in value:
        if name not in allowed:
            _fail("unknown-member", _pointer_join(where, name), "%r is not part of the declaration grammar" % (name,))


def _pointer_join(where, *parts):
    return where + _pointer(*parts)


def _bounded_text(value, limit):
    return isinstance(value, str) and 1 <= len(value) <= limit and not CONTROL.search(value) and _valid_unicode(value)


def _valid_unicode(value):
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _json_bytes(value):
    try:
        return len(json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8"))
    except (ValueError, TypeError, UnicodeEncodeError, RecursionError):
        return None


def _generic_value(value, where, limit, depth=0):
    """The generic bounds every literal value meets (Lab checks the same)."""
    if value is None or type(value) is bool:
        return
    if type(value) is int:
        if abs(value) > SAFE_INTEGER:
            _fail("value", where, "an integer beyond 2^53 - 1")
        return
    if type(value) is float:
        if not math.isfinite(value):
            _fail("value", where, "a number that is not finite")
        return
    if isinstance(value, str):
        if not _valid_unicode(value) or _utf8(value) > limit:
            _fail("value", where, "a string longer than %d bytes" % limit)
        return
    if depth >= MAX_VALUE_DEPTH:
        _fail("value", where, "a value nested deeper than %d levels" % MAX_VALUE_DEPTH)
    if isinstance(value, list):
        if len(value) > MAX_VALUE_ITEMS:
            _fail("value", where, "a list of more than %d elements" % MAX_VALUE_ITEMS)
        for index, item in enumerate(value):
            _generic_value(item, _pointer_join(where, index), limit, depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > MAX_VALUE_ITEMS:
            _fail("value", where, "an object of more than %d members" % MAX_VALUE_ITEMS)
        if depth and set(value) in ({"secret"}, {"secret", "restore"}):
            _fail("secret-reference", where, "a secret reference is the whole value of a secret field, never nested")
        if depth and set(value) == {"destination"}:
            _fail("destination", where, "a destination reference is the whole value of an external field, never nested")
        for name, item in value.items():
            if not isinstance(name, str) or not _valid_unicode(name) or _utf8(name) > MAX_MEMBER:
                _fail("value", where, "a member name longer than %d bytes" % MAX_MEMBER)
            _generic_value(item, _pointer_join(where, name), limit, depth + 1)
        return
    _fail("value", where, "not a JSON value")


def _reference(text):
    return isinstance(text, str) and text.startswith("ref:") and REFERENCE_NAME.fullmatch(text[4:]) is not None


def _value(field, value, where, *, create=False):
    """One operation's or create field's value: a secret reference, a destination reference or a literal."""
    if isinstance(value, dict) and "secret" in value:
        if set(value) - {"secret", "restore"}:
            _fail("secret-reference", where, "a secret reference has only secret and restore")
        source, restore = value["secret"], value.get("restore")
        if not (source == "generate" or _reference(source)) or ("restore" in value and not _reference(restore)):
            _fail("secret-reference", where, "a secret is generate or ref:<name>, and a restore is ref:<name>")
        if field.secret is None:
            _fail("secret-reference", where, "field %s holds no secret" % field.name)
        if "restore" in value and (field.secret != "write-only" or create):
            _fail("secret-reference", where, "restore names the original of an existing write-only secret only")
        return SecretRef(source, restore)
    if isinstance(value, dict) and "destination" in value:
        if set(value) != {"destination"} or not isinstance(value["destination"], str) or not REFERENCE_NAME.fullmatch(
                value["destination"]):
            _fail("destination", where, "a destination is {\"destination\": <name>}")
        if not field.external:
            _fail("destination", where, "field %s names no outside destination" % field.name)
        return DestinationRef(value["destination"])
    if field.secret is not None and value is not None:
        _fail("secret-literal", where, "field %s takes a secret only by reference (generate or ref:<name>)" % field.name)
    if field.text:
        if value is not None and not isinstance(value, str):
            _fail("value", where, "field %s takes free text" % field.name)
        _generic_value(value, where, MAX_TEXT)
    else:
        _generic_value(value, where, MAX_SCALAR)
    if value is None and field.secret is not None:
        return None
    try:
        return field.parse(value)
    except ValueError as error:
        _fail("value", where, "field %s: %s" % (field.name, error))


def _member_value(field, member, value, where):
    """R27 (R1 part b): one member's value -- the member's own grammar, after the generic bounds every literal meets.
    The object around it is the runner's to read, so the field's own grammar does not see this value."""
    _generic_value(value, where, MAX_SCALAR)
    try:
        return field.members[member](value)
    except ValueError as error:
        _fail("value", where, "member %s: %s" % (member, error))


def _key(field, op, where):
    if field.key is None:
        if "key" in op:
            _fail("key", _pointer_join(where, "key"), "field %s takes no key" % field.name)
        return None
    if "key" not in op:
        _fail("key", where, "field %s needs its key (%s)" % (field.name, field.key))
    if not _bounded_text(op["key"], MAX_KEY):
        _fail("key", _pointer_join(where, "key"), "a key is 1 to %d printable characters" % MAX_KEY)
    return op["key"]


def _field(kind, name, where):
    if not isinstance(name, str):
        _fail("shape", where, "a field is named by a string")
    excluded = EXCLUDED_FIELDS.get(kind.name, {}).get(name)
    if excluded is not None:
        _fail("excluded", where, excluded)
    field = kind.fields.get(name) if isinstance(kind.fields, dict) else None
    if field is None:
        _fail("unknown-field", where, "kind %s has no field %r" % (kind.name, name[:64]))
    if "delegated" in field.classes:
        _fail("delegated", where, field.refusal[len("ILAI: "):])
    return field


def _object(value, where, devices):
    _members(value, ("kind", "device", "name"), where)
    kind_name = value.get("kind")
    if not isinstance(kind_name, str) or not KIND_NAME.fullmatch(kind_name):
        _fail("shape", _pointer_join(where, "kind"), "an object names its kind")
    kind = _REGISTRY.get(kind_name)
    if kind is None:
        _fail("unknown-kind", _pointer_join(where, "kind"),
              EXCLUDED_KINDS.get(kind_name, "this runner has no portal kind %s" % kind_name))
    if kind.named_by == "device":
        if "name" in value:
            _fail("unknown-member", _pointer_join(where, "name"), "a gateway is named by its device")
        device = value.get("device")
        if not isinstance(device, str) or not DEVICE.fullmatch(device):
            _fail("device", _pointer_join(where, "device"), "a gateway is named by a plain device name or recipe role")
        if devices is not None and device not in devices:
            _fail("device", _pointer_join(where, "device"), "%s is not a gateway of this lease or recipe" % device)
        return kind, {"kind": kind_name, "device": device}
    if "device" in value:
        _fail("unknown-member", _pointer_join(where, "device"), "a %s is named by its portal name" % kind_name)
    name = value.get("name")
    if not _bounded_text(name, MAX_NAME):
        _fail("name", _pointer_join(where, "name"), "an object name is 1 to %d printable characters" % MAX_NAME)
    return kind, {"kind": kind_name, "name": name}


def _entry(value, where, devices):
    _members(value, ("object", "patch", "op", "fields"), where)
    if "object" not in value:
        _fail("shape", where, "an entry names its object")
    kind, obj = _object(value["object"], _pointer_join(where, "object"), devices)
    entry = {"object": obj}
    if "op" in value:
        op = value["op"]
        if op not in ("create", "delete"):
            _fail("shape", _pointer_join(where, "op"), "a whole-object op is create or delete")
        if "patch" in value:
            _fail("unknown-member", _pointer_join(where, "patch"), "an entry either patches or creates/deletes")
        if not (kind.create if op == "create" else kind.delete):
            if kind.name == "gateway" or (kind.name == "tenant" and op == "delete"):
                _fail("excluded", _pointer_join(where, "op"), "%s is excluded (the operator's decision)" % (
                    "creating a site" if op == "create" else "deleting a site" if kind.name == "gateway"
                    else "deleting the tenant"))
            _fail("unsupported", _pointer_join(where, "op"), "this runner cannot %s a %s" % (op, kind.name))
        entry["op"] = op
        if op == "delete":
            if "fields" in value:
                _fail("unknown-member", _pointer_join(where, "fields"), "a delete takes no fields")
            return kind, entry, 1
        fields = value.get("fields")
        if not isinstance(fields, dict) or not 1 <= len(fields) <= MAX_CREATE_FIELDS:
            _fail("shape", _pointer_join(where, "fields"), "a create sets 1 to %d fields" % MAX_CREATE_FIELDS)
        entry["fields"] = {}
        for name, raw in fields.items():
            at = _pointer_join(where, "fields", name)
            field = _field(kind, name, at)
            if field.key is not None:
                _fail("key", at, "a create sets only fields without a key")
            entry["fields"][name] = _value(field, raw, at, create=True)
        return kind, entry, 1
    if "fields" in value:
        _fail("unknown-member", _pointer_join(where, "fields"), "only a create takes fields")
    patch = value.get("patch")
    if not isinstance(patch, list) or not patch:
        _fail("shape", _pointer_join(where, "patch"), "a patch is a non-empty list of operations")
    entry["op"], entry["patch"], seen = "patch", [], set()
    for index, op in enumerate(patch):
        at = _pointer_join(where, "patch", index)
        _members(op, ("op", "field", "key", "value", "member"), at)
        if op.get("op") not in OPS:
            _fail("shape", _pointer_join(at, "op"), "an operation is replace, add or remove")
        if "field" not in op:
            _fail("shape", at, "an operation names its field")
        field = _field(kind, op["field"], _pointer_join(at, "field"))
        if op["op"] not in field.ops:
            _fail("unsupported", _pointer_join(at, "op"), "field %s does not take %s" % (field.name, op["op"]))
        key = _key(field, op, at)
        # R27 (R1 part b): a replace may name one member of an object-valued field the manifest says takes them. The
        # runner then writes the whole object with that member alone changed, so nothing else can move.
        member = op.get("member")
        if member is not None:
            if op["op"] != "replace":
                _fail("shape", _pointer_join(at, "member"), "a member is replaced, never %s" % op["op"])
            if not field.members:
                _fail("unsupported", _pointer_join(at, "member"), "field %s takes no member" % field.name)
            if member not in field.members:
                _fail("unsupported", _pointer_join(at, "member"), "field %s's members are %s, not %s" % (
                    field.name, ", ".join(field.member_names), repr(member)[:64]))
            if "value" not in op:
                _fail("value", at, "a replace of field %s's member %s gives the member's value" % (field.name, member))
        if (field.name, key) in seen:
            _fail("duplicate-operation", at, "field %s%s is changed twice" % (field.name, "" if key is None else " " + key))
        seen.add((field.name, key))
        if op["op"] == "add" and "value" not in op and not (field.key_is_value or isinstance(field, SubCollection)):
            _fail("value", at, "an add to field %s gives the element (its key is not the element)" % field.name)
        parsed = {"op": op["op"], "field": field.name, "key": key}
        # R27b (A25): a replace without a value is the field's own null (a clear), which is what the portal's PATCH does
        # with it; a field whose grammar refuses null says so in the same words an explicit null gives.
        raw = op["value"] if "value" in op else None
        if "value" in op or op["op"] == "replace":
            if member is None:
                parsed["value"] = _value(field, raw, _pointer_join(at, "value"))
            else:
                parsed["value"] = _member_value(field, member, raw, _pointer_join(at, "value"))
        if member is not None:
            parsed["member"] = member
        entry["patch"].append(parsed)
    return kind, entry, len(patch)


def parse_change(value, devices=None):
    """S1 `PortalChange`: an entry or a list of entries, checked against the compiled schema before any call.
    `devices` is the set of gateways (recipe roles, or a chat's leased gateways) an object may name; None skips that
    check. Returns the normalized entries; raises DeclarationError(code, where, message)."""
    size = _json_bytes(value)
    if size is None:
        _fail("shape", "", "the declaration is not JSON")
    if size > MAX_DECLARATION:
        _fail("too-large", "", "the declaration exceeds %d bytes" % MAX_DECLARATION)
    single = isinstance(value, dict)
    if not single and (not isinstance(value, list) or not value):
        _fail("shape", "", "a portal change is an entry or a non-empty list of entries")
    items = [value] if single else value
    if len(items) > MAX_ENTRIES:
        _fail("too-many-entries", "", "at most %d objects belong to one portal change" % MAX_ENTRIES)
    operations = sum(len(item["patch"]) if isinstance(item, dict) and isinstance(item.get("patch"), list) else 1
                     for item in items)
    if operations > MAX_OPERATIONS:
        _fail("too-many-operations", "", "at most %d operations belong to one portal change" % MAX_OPERATIONS)
    entries, objects, alone, changed = [], {}, None, {}
    for index, item in enumerate(items):
        where = "" if single else _pointer(index)
        kind, entry, _ = _entry(item, where, devices)
        # R25 (A26): the same object may appear in more than one entry of one change -- they are ordered blocks, each
        # its own step with its own snapshot and its own inverse (Transaction.blocks plans a repeated object's block
        # after the gap since the earlier block's write, so its snapshot is read after that gap and the write follows
        # the read: a write another writer made during the gap is not erased by a whole-object PATCH built from a
        # pre-gap snapshot). Two things stay refused: a create or a delete among a repeated object's entries (an edit
        # then a delete strands the edit's inverse on an object that is gone, and a delete's inverse re-creates what a
        # later entry edited), and one field and key changed twice in the whole change (one PATCH carries one value
        # for a field, and the earlier block's delivery proof could not hold once a later block had written it).
        identity = (entry["object"]["kind"], entry["object"].get("device", entry["object"].get("name")))
        if identity in objects and (objects[identity].get("op") != "patch" or entry.get("op") != "patch"):
            _fail("duplicate-object", _pointer_join(where, "object"),
                  "an object is created or deleted once in a portal change; only patches repeat")
        objects.setdefault(identity, entry)
        for position, op in enumerate(entry.get("patch", ())):
            seen = (identity, op["field"], op["key"])
            if seen in changed:
                _fail("duplicate-operation", _pointer_join(where, "patch", position),
                      "field %s%s of %s %s is changed twice in this portal change" % (
                          op["field"], "" if op["key"] is None else " " + op["key"], identity[0],
                          str(identity[1])[:64]))
            changed[seen] = True
            if alone is None and kind.fields[op["field"]].alone:
                alone = (_pointer_join(where, "patch", position), op["field"])
        for name in entry.get("fields", ()):
            seen = (identity, name, None)
            if seen in changed:
                _fail("duplicate-operation", _pointer_join(where, "fields", name),
                      "field %s of %s %s is set twice in this portal change" % (
                          name, identity[0], str(identity[1])[:64]))
            changed[seen] = True
            if alone is None and kind.fields[name].alone:
                alone = (_pointer_join(where, "fields", name), name)
        entries.append(entry)
    if alone is not None and operations > 1:
        _fail("alone", alone[0], "field %s changes alone, in a portal change of its own" % alone[1])
    return entries


def parse_sequence(value, devices=None):
    """S1 `Sequence`'s steps (the list under "portal_sequence"). Returns the normalized steps:
    {"change": [entries]} | {"wait": {"seconds": N}} | {"wait": "delivered"} | {"wait": "proof"} | {"undo": n}."""
    size = _json_bytes(value)
    if size is None:
        _fail("shape", "", "the sequence is not JSON")
    if size > MAX_DECLARATION:
        _fail("too-large", "", "the sequence exceeds %d bytes" % MAX_DECLARATION)
    if not isinstance(value, list) or not value:
        _fail("shape", "", "a portal sequence is a non-empty list of steps")
    if len(value) > SEQUENCE_STEPS:
        _fail("sequence-limit", "", "at most %d steps belong to one sequence" % SEQUENCE_STEPS)
    steps, writes, seconds, changes, undone = [], 0, 0, set(), set()
    for index, step in enumerate(value, 1):
        where = _pointer(index - 1)
        _members(step, ("change", "wait", "undo"), where)
        if len(step) != 1:
            _fail("shape", where, "a sequence step is one change, wait or undo")
        name = next(iter(step))
        if name == "change":
            try:
                entries = parse_change(step["change"], devices)
            except DeclarationError as error:
                raise DeclarationError(error.code, _pointer_join(where, "change") + error.where, str(error)) from None
            writes += len(entries)
            if writes > SEQUENCE_WRITES:
                _fail("sequence-limit", where, "at most %d writes belong to one sequence" % SEQUENCE_WRITES)
            changes.add(index)
            steps.append({"change": entries})
        elif name == "wait":
            wait = step["wait"]
            if wait in ("delivered", "proof"):
                # R25 (A37): a readiness wait may start a sequence: it waits for the delivery of what an earlier
                # declaration of the recipe applied (ilai_portal_sequence._Run starts its pending list with the
                # transaction's own acknowledged steps), and a proof wait still needs the trigger's proof to read.
                # A leading wait in a run with nothing earlier to wait for is refused where the recipe is screened
                # (static_problems, "sequence": nothing would be proved and the wait would be marked done at once).
                steps.append({"wait": wait})
                continue
            _members(wait, ("seconds",), _pointer_join(where, "wait"))
            count = wait.get("seconds")
            if type(count) is not int or not 1 <= count <= SEQUENCE_SECONDS:
                _fail("shape", _pointer_join(where, "wait", "seconds"), "a wait is 1 to %d seconds" % SEQUENCE_SECONDS)
            seconds += count
            if seconds > SEQUENCE_SECONDS:
                _fail("sequence-limit", where, "a sequence waits at most %d seconds" % SEQUENCE_SECONDS)
            steps.append({"wait": {"seconds": count}})
        else:
            target = step["undo"]
            if type(target) is not int or target not in changes or target in undone:
                _fail("sequence", _pointer_join(where, "undo"), "undo names an earlier change step, once")
            undone.add(target)
            steps.append({"undo": target})
    return steps


# ---- what the engine refuses from the declaration alone (replayed by --check-recipe, before a lease) ----
# A recipe that reaches these is refused at run time, after the lease and the upgrade, and the run is wasted. Each
# rule below is the engine's own, and none of them depends on what the portal holds: only on the steps' kinds, their
# fields and the order they are declared in. The rules that need a portal read (an object's existence, the token's
# rights, the operator's destinations, a gateway's configuration, the secret store) are the engine's guards, and stay
# there.
#
# 1. A READINESS WAIT HAS SOMETHING EARLIER TO WAIT FOR (engine: ilai_portal_sequence._Run, "wait: delivered"). A
# sequence may start with one (R25's A37): it waits for the delivery of what an earlier declaration of the recipe
# applied, and the run hands it the transaction's own acknowledged steps to prove. In the run's FIRST declaration there
# is nothing earlier, so the wait would be marked done at once having proved nothing: it is refused here, where the
# recipe is screened, with the same words the engine would refuse it at run time. (R27b's A39 relaxation, portal-only
# delivery, removed the delivery-order rule that used to sit here: a change to a policy no gateway of the lease is
# assigned yet is proved on the portal's read-back alone, so any order a QE suite uses runs.)
#
# 2. AN ASSIGNMENT COMES AFTER THE STEP THAT CREATES ITS POLICY (engine: assign_created, from a gateway's
# segment_policy). A policy Ilai creates has the smallest body the portal's schemas accept, not the portal UI's blank
# policy -- and QE's own suites assign exactly such a policy to a site and verify the push (bwan policy_workflow.
# create_policy + site_workflow.attach_policy_to_site), so the runner does too. What makes it safe is the restore, not
# the create: the transaction undoes in reverse order, so the assignment is put back first, delivered and read back on
# its gateway (its activated_policies must no longer list the policy), and only then is the created policy removed,
# and only when no gateway of the transaction holds it any more (Transaction.restore, remove_created,
# only_when_unheld); a restore read that cannot be made quarantines, and nothing is deleted. assign_created is the
# run-time half of the rule (it refuses what the restore gate could not hold); this half is the order: an assignment
# that comes before the step that creates the policy it names has no object to assign.
#
# 3. A CREATE NEEDS ITS KIND'S REQUIRED FIELDS (ilai_portal_tenant: OwnKind.guards, `required`).
#
# 4. AN ADD TO A BUILT FIELD GIVES NULL, OR THE KEY ITSELF (ilai_portal_tenant: Built.resolve): the element is built
# from the object the key names, so any other value is ignored and refused.
POLICY_KIND = "policy"


def _field_of(entry, name):
    """The compiled Field an entry's operation names, or None (the declaration is not checked here)."""
    kind = _REGISTRY.get((entry.get("object") or {}).get("kind"))
    fields = getattr(kind, "fields", None)
    return fields.get(name) if isinstance(fields, dict) else None


def _assignments(entry):
    """The policy names one parsed entry gives to a gateway, a client template or anything else: the fields whose value
    names a policy (Field.assigns). A null value assigns none, and a remove takes one away."""
    return [op["value"] for op in entry.get("patch") or ()
            if op.get("op") != "remove" and isinstance(op.get("value"), str)
            and getattr(_field_of(entry, op.get("field")), "assigns", None) == POLICY_KIND]


def order_state():
    """What a recipe's earlier change steps left behind, for static_problems: the policies it created, and the ones a
    step of it assigned. Carried from one declaration of a recipe to the next."""
    return {"created": set(), "assigned": set()}


def policy_creates(value, devices=None, *, sequence=False, first=1):
    """{policy name: the number of the change step that creates it} for one declaration. A recipe's whole map is its
    declarations' in order (static_problems refuses an assignment that comes before the step that creates it). Empty
    for a declaration that does not parse."""
    try:
        steps = parse_sequence(value, devices) if sequence else [{"change": parse_change(value, devices)}]
    except DeclarationError:
        return {}
    found, number = {}, first
    for step in steps:
        for entry in step.get("change") or ():
            obj = entry.get("object") or {}
            if obj.get("kind") == POLICY_KIND and entry.get("op") == "create":
                found.setdefault(obj.get("name"), number)
            number += 1
    return found


def static_problems(value, devices=None, *, sequence=False, first=1, state=None, creates=None):
    """The rules above, for one declaration of a recipe: [(code, where, message)], in declared order. `value` is the
    declaration as written, `first` the number its first change step has in the recipe (a transaction numbers every
    change step of a run, in declared order), `state` is order_state(), which carries what the recipe's earlier
    declarations did and is updated with this one's, and `creates` maps every policy the recipe creates to the number
    of the step that creates it (see policy_creates). Empty for a declaration that does not parse: declaration_problems
    says why, and nothing else is decided from it."""
    try:
        steps = parse_sequence(value, devices) if sequence else [{"change": parse_change(value, devices)}]
    except DeclarationError:
        return []
    single = not sequence and isinstance(value, dict)
    state = order_state() if state is None else state
    created = state["created"]
    creates = {} if creates is None else creates
    found, made, number = [], {}, first

    def step_problems(step_number, where, entry):
        """Rules 2-4 of one entry: what it creates and what it assigns (rule 1 is the sequence's, above)."""
        obj = entry.get("object") or {}
        kind, name = obj.get("kind"), obj.get("name", obj.get("device"))
        shown = "%s %s" % (kind, str(name)[:64])
        if entry.get("op") == "create":
            missing = [field for field in getattr(_REGISTRY.get(kind), "required", ())
                       if field not in (entry.get("fields") or {})]
            if missing:
                found.append(("create", where, "step %d creates %s, but a %s Ilai creates needs %s" % (
                    step_number, shown, kind, ", ".join(missing))))
        for policy in _assignments(entry):
            # (rule 2: a policy this recipe creates may be assigned, but only after the step that creates it -- the
            # engine's gate, assign_created, is the run-time half; before the create there is no object to assign)
            if policy in creates and policy not in created:
                found.append(("created", where, "step %d gives policy %s to %s, but this recipe creates it at step %d, "
                              "after this step: create it first, or assign a policy the portal already has" % (
                                  step_number, str(policy)[:64], shown, creates[policy])))
        for op in entry.get("patch") or ():  # (rule 4)
            field = _field_of(entry, op.get("field"))
            if (op.get("op") == "add" and getattr(field, "built", False) and "value" in op
                    and op["value"] not in (None, op.get("key"))):
                found.append(("built", where, "step %d adds %s to %s, but the element is built from the object its key "
                              "names: give null as its value (or the key itself)" % (step_number, op["field"], shown)))

    def earlier_wait(step_number, where, step):
        """Rule 1 of one step: a readiness wait that starts the run's first declaration has nothing to wait for."""
        if step_number != 1 or step.get("wait") not in ("delivered", "proof"):
            return
        found.append(("sequence", where, "a wait for %s starts this run: nothing earlier in it wrote, so the wait "
                      "would be marked done having proved nothing; give it a change first" % step["wait"]))

    for position, step in enumerate(steps, 1):
        earlier_wait(number, _pointer(position - 1) if sequence else "", step)
        if "change" in step:
            for index, entry in enumerate(step["change"]):
                where = (_pointer(position - 1) + "/change" + _pointer(index) if sequence
                         else "" if single else _pointer(index))
                if (entry.get("object") or {}).get("kind") == POLICY_KIND and entry.get("op") == "create":
                    made.setdefault(position, set()).add(entry["object"]["name"])
                    created.add(entry["object"]["name"])  # (from this step on, its policy may be assigned)
                step_problems(number, where, entry)
                number += 1
        elif "undo" in step:  # (what it created is gone again: a later step's change of it is another problem)
            created.difference_update(made.pop(step["undo"], set()))
    return found


def declaration_problems(value, devices=None, *, sequence=False):
    """[(code, where, message)] for --check-recipe and Lab's parity: empty when the declaration is valid."""
    try:
        (parse_sequence if sequence else parse_change)(value, devices)
    except DeclarationError as error:
        return [(error.code, error.where, str(error))]
    return []


# ---- S2: the receipt ----
def receipt(transaction, lease, fence, runner, tenant, host):
    """The public receipt (S2): the runner result's `portal` field."""
    return {"transaction": transaction, "lease": lease, "fence": fence, "runner": runner, "tenant": tenant,
            "host": host, "steps": [], "fingerprint": {"before": None, "after": None}, "restored": False, "errors": []}


def step_receipt(step):
    """A step's public record (S2). Secrets show only {"secret": "set"|"unset"}; ids are the portal's."""
    return {"n": step.n, "kind": step.kind.name, "object": step.object, "id": step.id, "op": step.op, "fields": [],
            "state": "planned", "delivered": {"devices": [], "version": None}, "proved": None}


def recovery_view(portal):
    """The private recovery record's copy of a receipt: the same, without the engine's free text (§2.10), and whether
    it quarantined. Members the engine does not know (a sequence's "sequence") are kept whole, for undo-write. It holds
    no secret: a view that would is withheld like a published text (only ids and states are kept)."""
    view = {key: copy.deepcopy(value) for key, value in portal.items() if key not in ("errors", "quarantine", "notices")}
    view["quarantined"] = bool(portal.get("quarantine"))
    if _ACTIVE and scan(canonical(view)):
        _WITHHELD.append(True)
        view = _safe_receipt(portal)
        view.pop("errors", None)
        view.pop("quarantine", None)
        view["quarantined"] = True
    return view


SECRET_MARKERS = ({"secret": "set"}, {"secret": "unset"})


def _marker(value):
    """S2's {"secret": "set"} or {"secret": "unset"}, exactly (a fresh copy), or None."""
    if type(value) is dict and len(value) == 1 and type(value.get("secret")) is str and value["secret"] in (
            "set", "unset"):
        return {"secret": value["secret"]}
    return None


def keep_markers(original, projected):
    """`projected` (the runner's structural redaction of `original`) with each exact S2 marker of `original` back in
    its place, at any depth: in a receipt row, inside a structured value, in a portal-read view. Only where the
    redaction kept the member's name and the list's length; every other value stays as the redaction made it, and
    published() still scans it all."""
    if isinstance(original, dict) and isinstance(projected, dict):
        for key, value in original.items():
            if isinstance(key, str) and key in projected:
                marker = _marker(value)
                if marker is not None:
                    projected[key] = marker
                else:
                    keep_markers(value, projected[key])
    elif isinstance(original, list) and isinstance(projected, list) and len(original) == len(projected):
        for index, value in enumerate(original):
            marker = _marker(value)
            if marker is not None:
                projected[index] = marker
            else:
                keep_markers(value, projected[index])
    return projected


def _redacted(host, value):
    """A kind's shown value as the receipt and the portal-read view hold it: the runner's structural redaction, with
    S2's exact markers inside it kept (keep_markers)."""
    return keep_markers(value, host._private_qe_result(value))


def receipt_projection(portal, redact):
    """The published projection of a receipt: `redact` (the runner's structural redaction) of the whole of it, with
    the exact markers kept (keep_markers)."""
    return keep_markers(portal, redact(portal))


# ---- secrets (§2.14): the transaction's secret set, the operator's store, and the scanner ----
_ACTIVE = {}  # each secret of this process's portal work -> its spellings (a pattern for a short one: whole tokens)
_WITHHELD = []  # set when a published text held one: the transaction quarantines
WITHHELD = ("ILAI: a published text held a secret of the portal transaction and was withheld; "
            "keep the lease quarantined")
SHORT_SECRET = 6


# Words a published text holds anyway (this product's own names, defaults): a store secret that is one is refused.
COMMON_SECRETS = frozenset(("infiot", "netskope", "admin", "administrator", "password", "passw0rd", "secret", "public",
                            "private", "default", "changeme", "letmein", "welcome", "qwerty", "root", "test", "guest",
                            "cisco", "radius", "snmp"))


def weak(value):
    """Whether a store secret (ref:) is too short or too common for the scanner (§2.14): under SHORT_SECRET
    characters, a common word, or only letters or only digits under 16 characters. A published text could hold such
    a value as an ordinary word or number, so every result would be withheld (or, short, matched less well)."""
    return (len(value) < SHORT_SECRET or value.lower() in COMMON_SECRETS
            or (len(value) < 16 and (value.isalpha() or value.isdigit())))


def spellings(secret):
    """A secret's raw, JSON, URL, base64 and hex spellings (§2.14 Scanning). Inside a larger base64 blob a secret
    starts at one of three alignments: for each, in both alphabets, the characters its bytes alone decide (the core;
    a secret of SHORT_SECRET characters or more). Percent escapes are upper case here; scan() compares a text with its
    escapes upper-cased too."""
    raw = secret.encode("utf-8", "surrogatepass")
    forms = {secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1], quote(raw, safe=""),
             quote(raw), quote_plus(raw), base64.b64encode(raw).decode("ascii"),
             base64.urlsafe_b64encode(raw).decode("ascii"), raw.hex(), raw.hex().upper()}
    forms |= {form.rstrip("=") for form in forms}
    if len(secret) >= SHORT_SECRET:
        for offset in range(3):  # (bits 8*offset .. 8*(offset+len) of the blob: whole characters within them)
            start, end = -(-8 * offset // 6), (8 * offset + 8 * len(raw)) // 6
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                forms.add(encode(b"\0" * offset + raw + b"\0\0").decode("ascii")[start:end])
    return frozenset(form for form in forms if form)


_PERCENT = re.compile(r"%[0-9a-fA-F]{2}")


def remember(host, value):
    """Add a value to the transaction's secret set, and to the runner's, so every text the runner prints masks it. A
    value under SHORT_SECRET characters is matched as a whole token (it would be found inside ordinary words), in each
    of its spellings too."""
    if isinstance(value, str) and value and value not in _ACTIVE:
        forms = spellings(value)
        _ACTIVE[value] = forms if len(value) >= SHORT_SECRET else re.compile(
            r"(?<![\w.%-])(?:" + "|".join(re.escape(form) for form in sorted(forms, key=len, reverse=True))
            + r")(?![\w.%-])")
        host.SECRETS.add(value)


def scan(text):
    """Whether `text` holds a secret of the transaction in any of its spellings (its percent escapes in either case)."""
    texts = (text, _PERCENT.sub(lambda match: match.group(0).upper(), text)) if "%" in text else (text,)
    for forms in _ACTIVE.values():
        if isinstance(forms, re.Pattern):
            if any(forms.search(one) for one in texts):
                return True
        elif any(form in one for one in texts for form in forms):
            return True
    return False


def published(result, project, source=None):
    """The runner's publication hook: `result`, or, when its published text `project(result)` holds a secret of the
    transaction, a copy that keeps only the recovery state, with an ILAI: line (§2.14: the hit quarantines).
    `source` is the receipt before redaction: the engine's receipt never holds a secret, so one there withholds the
    result too, even where the redaction would have masked it."""
    if not _ACTIVE or not (scan(project(result)) or (source is not None and scan(
            json.dumps(source, sort_keys=True, ensure_ascii=False, default=repr)))):
        return result
    _WITHHELD.append(True)
    safe = {key: copy.deepcopy(result[key]) for key in ("phase", "runner", "write", "site_fence", "failure_kind",
                                                         "outcome", "triggered") if key in result}
    safe.update(ok=False, observations={}, preconditions={}, steps=[], errors=[WITHHELD], cleanup_confirmed=False)
    if isinstance(result.get("portal"), dict):
        safe["portal"] = _safe_receipt(result["portal"])
    if scan(project(safe)):
        return {"phase": result.get("phase"), "runner": result.get("runner"), "ok": False, "errors": [WITHHELD]}
    return safe


def _safe_receipt(portal):
    """What is kept of a receipt whose text held a secret: its ids, states and digests, and the quarantine."""
    rows = []
    for row in portal.get("steps") or []:
        if isinstance(row, dict):
            kept = {key: copy.deepcopy(row[key]) for key in ("n", "kind", "object", "id", "op", "state", "delivered",
                                                             "proved", "created_id", "recreated_id", "tag", "patch")
                    if key in row}
            kept["fields"] = [{"field": f.get("field"), "key": f.get("key"), "withheld": True}
                              for f in row.get("fields") or [] if isinstance(f, dict)]
            rows.append(kept)
    safe = {key: copy.deepcopy(portal.get(key)) for key in (
        "transaction", "lease", "fence", "runner", "tenant", "host", "fingerprint")}
    safe.update(steps=rows, restored=False, quarantine=WITHHELD, errors=[WITHHELD])
    return safe


def _url_credentials(url):
    """What a listed URL carries as a credential: its userinfo (each part) and its query string (whole, and each
    value), with the whole URL; nothing for a URL without either."""
    try:
        parts = urlsplit(url) if isinstance(url, str) else None
        found = [parts.username, parts.password] if parts is not None else []
    except ValueError:
        return []
    if parts is not None and parts.query:
        found += [parts.query] + [value for _, _, value in (pair.partition("=") for pair in parts.query.split("&"))]
    found = [unquote(value) for value in found if value]
    return found + [url] if found else []


def _phase_input(host, name, *, secret):
    """Lab's 0600 phase input for this job (S5), or None when Lab gave none. The secret one is removed once read."""
    path = os.environ.get(name, "")
    if not path:
        return None
    if not os.path.isabs(path):
        raise Refusal("stage", "ILAI: %s is not an absolute path" % name)
    try:
        value = json.loads(host._private_read_record(path))
    except (OSError, ValueError, RecursionError):
        raise Refusal("stage", "ILAI: %s is not a private 0600 JSON file of this account" % name) from None
    if secret:
        os.unlink(path)
    if (not isinstance(value, dict) or len(value) > 256
            or not all(isinstance(k, str) and REFERENCE_NAME.fullmatch(k) for k in value)):
        raise Refusal("stage", "ILAI: %s does not map plain names to entries" % name)
    for entry in value.values():
        if secret and not (isinstance(entry, str) and entry and _valid_unicode(entry) and _utf8(entry) <= MAX_TEXT):
            raise Refusal("stage", "ILAI: an entry of Lab's secret store is not a short string")
        if not secret and not (isinstance(entry, dict) and set(entry) == {"kind", "value"}
                               and entry["kind"] in DESTINATION_KINDS and _bounded_text(entry["value"], MAX_SCALAR)):
            raise Refusal("stage", "ILAI: a destination is {kind: email|url|host, value}")
    return value


# ---- the send-once client (§2.5) ----
REQUEST_SECONDS = 30
REPLY_LIMIT = 2 * 1024 * 1024
API_TOKEN = re.compile(r"[A-Za-z0-9+/]+={0,2}")  # a portal API token: StdEncoding base64 (strategy_auc_token.go)
READ_ATTEMPTS = 2  # reads only: a write goes out exactly once
READ_PAUSE = 2


class Reply:
    """One answer: `status` and `data` (parsed JSON, or None), or `error` ("timeout", "transport", "too-large",
    "malformed", "credential") when there was no usable answer."""

    def __init__(self, status=None, data=None, error=None):
        self.status, self.data, self.error = status, data, error
        self.answer = None  # (a GraphQL create's answer-only members: the private record's, never published)

    def __repr__(self):
        return "Reply(%r, error=%r)" % (self.status, self.error)


REASON_TEXT = re.compile(r"[A-Za-z0-9 ,.:'_()/-]{1,120}")  # the portal's own words a refusal may show: plain and short


def _reply_reason(reply):
    """What a reply shows of itself, in the engine's own words: `HTTP <status>` and/or its transport error kind."""
    shown = (["HTTP %d" % reply.status] if reply.status is not None else []) + ([reply.error] if reply.error else [])
    return ", ".join(shown)


def _portal_message(reply):
    """The one message the portal gave for a failed GraphQL read, or None: frontql's {"error": ...}, else the first of
    GraphQL's "errors", only when it is plain short words (REASON_TEXT) that hold no secret of the transaction (the
    tokens are registered as secrets by _pin)."""
    data = reply.data if isinstance(reply.data, dict) else {}
    errors = data.get("errors")
    first = errors[0] if isinstance(errors, list) and errors and isinstance(errors[0], dict) else {}
    for text in (data.get("error"), first.get("message")):
        if isinstance(text, str) and REASON_TEXT.fullmatch(text) and not scan(text):
            return text
    return None


# frontql's refusals of the credential itself, named (R-FIX8): its resolver's error codes (nxshared/errors.go), and
# authkit's HTTP 500 for an API token on a frontql without FQL_AUC_TOKEN_ACCESS (http.go). Another try gets the same.
FRONTQL_CODES = (("unauthenticated", "unauthenticated"), ("permission_denied", "permission denied"))
ILLEGAL_TOKEN = "illegal use of API token"
TOKENS_REFUSED = "frontql refuses API tokens on this deployment (FQL_AUC_TOKEN_ACCESS)"
VALIDATION_FAILED = "GRAPHQL_VALIDATION_FAILED"  # (gqlgen's code for a document its schema does not validate)
UNKNOWN_FIELD = re.compile(r'Cannot query field "?([A-Za-z_]\w*)"?')  # (its message: 'Cannot query field "x" ...')


def _unknown_fields(reply):
    """The fields a GraphQL reply's validation errors name as unknown, in the engine's own words (gqlgen: 'Cannot
    query field "x" on type "Y".'): the identifier only, never the message (which is never published)."""
    data = reply.data if reply.error is None and isinstance(reply.data, dict) else {}
    errors = data.get("errors") if isinstance(data.get("errors"), list) else []
    found = []
    for error in errors:
        if not isinstance(error, dict) or not isinstance(error.get("extensions"), dict) or not isinstance(
                error.get("message"), str) or error["extensions"].get("code") != VALIDATION_FAILED:
            continue
        name = UNKNOWN_FIELD.search(error["message"])
        if name is not None:
            found.append(name.group(1))
    return tuple(found)


def _frontql_refusal(reply):
    """The reason frontql refused the credential of a GraphQL reply, in the engine's words, or None: "unauthenticated"
    and "permission denied" (an errors[].extensions.code), or TOKENS_REFUSED (HTTP 500 {"error": ILLEGAL_TOKEN})."""
    data = reply.data if reply.error is None and isinstance(reply.data, dict) else {}
    if reply.status == 500 and data.get("error") == ILLEGAL_TOKEN:
        return TOKENS_REFUSED
    errors = data.get("errors") if isinstance(data.get("errors"), list) else []
    codes = {error["extensions"].get("code") for error in errors
             if isinstance(error, dict) and isinstance(error.get("extensions"), dict)}
    return next((reason for code, reason in FRONTQL_CODES if code in codes), None)


def _child(fd, connection, parts, method, target, body, headers, deadline):
    """The silent child: one request, nothing printed, killed by its own timer at the deadline."""
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            os._exit(1)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        null = os.open(os.devnull, os.O_WRONLY)
        os.dup2(null, 1)
        os.dup2(null, 2)
        if connection is None:
            conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=remaining,
                                               context=ssl.create_default_context())
        else:
            conn = connection(parts.hostname, parts.port, timeout=remaining)
        conn.request(method, target, body=body, headers=headers)  # one attempt; http.client never follows a redirect
        response = conn.getresponse()
        data = response.read(REPLY_LIMIT + 1)
        reply = b"TOO-LARGE\n" if len(data) > REPLY_LIMIT else b"%03d %d\n" % (response.status, len(data)) + data
        view = memoryview(reply)
        while view:
            view = view[os.write(fd, view):]
        os._exit(0)
    except BaseException:
        os._exit(1)


def _reap(child, abort):
    try:
        reaped, _ = os.waitpid(child, os.WNOHANG)
    except ChildProcessError:
        return
    if reaped:
        return
    if abort:
        with contextlib.suppress(ProcessLookupError):
            os.kill(child, signal.SIGKILL)

    def reap():  # (never extend the caller's deadline by joining a child that is still exiting)
        with contextlib.suppress(ChildProcessError):
            os.waitpid(child, 0)

    threading.Thread(target=reap, name="ilai-portal-reap", daemon=True).start()


class Api:
    """The tenant's REST v2 base and GraphQL URL with the tokens QE's `bwan <testbed>` set up: "org" (the tenant's
    token) and "system" (QE's system token, for the kinds that need it). Production is HTTPS with the default verified
    context. A test passes `connection` (an HTTPConnection class) for its fake on 127.0.0.1."""

    def __init__(self, base, gql, tokens, connection=None):
        rest, graph = urlsplit(base or ""), urlsplit(gql or "")
        schemes = ("https",) if connection is None else ("http", "https")
        if (rest.scheme not in schemes or graph.scheme not in schemes or not rest.hostname or not graph.hostname
                or rest.query or rest.fragment or graph.query or graph.fragment
                or not re.fullmatch(r"(/[A-Za-z0-9._-]+)*/?", rest.path)):
            raise Refusal("rights", "ILAI: the tenant's REST API is not configured as HTTPS through QE's bwan setup")
        self.base, self.gql, self.connection = base.rstrip("/"), gql, connection
        self.host = rest.hostname
        self.tokens = {name: token for name, token in tokens.items()
                       if isinstance(token, str) and token and token.lower() != "none"}
        self._accepted = set()  # the credentials ("org", "system") whose GraphQL read the portal answered (mutate)

    def token(self, credential):
        return self.tokens.get(credential)

    def _call(self, method, url, body, token):
        """One request, from a silent child. REST takes the raw token (rest-gateway rewrites it, helper.go
        RewriteAuthorization); frontql (GraphQL) takes an API token only as {"auc_token": ...} (authn's
        AucTokenStrategy), so a GraphQL request carries that form, and only for a token of API_TOKEN's grammar:
        any other is Reply(error="credential") with nothing sent (no JSON or header made of it)."""
        parts = urlsplit(url)
        bearer = token
        if url == self.gql or posixpath.normpath(unquote(parts.path or "/")).lower().endswith("graphql"):
            if method != "POST" or not graphql_allowed(body.get("query") if isinstance(body, dict) else None):
                raise Refusal("graphql", "ILAI: the engine sends only its own GraphQL reads and the mutations its "
                                         "kinds declared (never updateSite); nothing was sent")
            if not isinstance(token, str) or not API_TOKEN.fullmatch(token):
                return Reply(error="credential")
            bearer = json.dumps({"auc_token": token}, separators=(",", ":"))
        target = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        data = None if body is None else json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
        headers = {"Authorization": "Bearer " + bearer, "Accept": "application/json", "Connection": "close"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        deadline = time.monotonic() + REQUEST_SECONDS
        reader, writer = os.pipe()
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)  # (a fork beside the runner's I/O threads)
                child = os.fork()
        except BaseException:
            os.close(reader)
            os.close(writer)
            raise
        if child == 0:
            os.close(reader)
            _child(writer, self.connection, parts, method, target, data, headers, deadline)
        os.close(writer)
        raw, complete = bytearray(), False
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([reader], [], [], remaining)[0]:
                    return Reply(error="timeout")
                chunk = os.read(reader, 65536)
                if not chunk:
                    break
                raw.extend(chunk)
                if len(raw) > REPLY_LIMIT + 32:
                    return Reply(error="too-large")
            complete = True
        finally:
            os.close(reader)
            _reap(child, abort=not complete)
        if raw == b"TOO-LARGE\n":
            return Reply(error="too-large")
        if not raw and time.monotonic() >= deadline:  # (the child's own timer ended it, as the wait's would have)
            return Reply(error="timeout")
        head, _, payload = bytes(raw).partition(b"\n")
        match = re.fullmatch(rb"(\d{3}) (\d+)", head)
        if not match or int(match.group(2)) != len(payload):
            return Reply(error="transport")
        status = int(match.group(1))
        if not payload:
            return Reply(status, None)
        try:
            return Reply(status, json.loads(payload))
        except (ValueError, RecursionError):
            return Reply(status, None, "malformed")

    def read(self, path, params=None, *, credential="org", token=None):
        """A GET, tried READ_ATTEMPTS times on no answer, a 5xx or a 429 (reads change nothing)."""
        url = self.base + path + ("?" + urlencode(params) if params else "")
        token = token or self.token(credential)
        if token is None:
            return Reply(error="credential")
        reply = Reply(error="transport")
        for attempt in range(READ_ATTEMPTS):
            reply = self._call("GET", url, None, token)
            if reply.error is None and reply.status < 500 and reply.status != 429:
                return reply
            if attempt + 1 < READ_ATTEMPTS:
                time.sleep(READ_PAUSE)
        return reply

    def write(self, method, path, body, *, credential="org"):
        """Exactly one request: the caller classifies the answer and never sends it again."""
        token = self.token(credential)
        if token is None:
            return Reply(error="credential")
        return self._call(method, self.base + path, body, token)

    def mutate(self, write, variables, op, *, credential="org"):
        """One GraphQL mutation a kind declared (GraphQLWrite), sent once: a REST-shaped Reply, 200 with the
        mutation's answer, 422 when the portal answered GraphQL errors (never kept: they may echo values), or the
        transport's error. Only on a credential that already had an accepted GraphQL read through this Api: frontql
        refuses a credential before any resolver (an HTTP 500 for an API token without FQL_AUC_TOKEN_ACCESS), and on a
        mutation that answer would be an unknown completion. Otherwise Refusal, nothing sent."""
        if (not isinstance(write, GraphQLWrite) or write.mutation in FORBIDDEN_MUTATIONS
                or (write.mutation, write.document) not in _DECLARED.values()):
            raise Refusal("graphql", "ILAI: the engine sends only the GraphQL mutations its kinds declared (never "
                                     "updateSite); nothing was sent")
        token = self.token(credential)
        if token is None:
            return Reply(error="credential")
        if credential not in self._accepted:
            raise Refusal("rights", "ILAI: the portal has answered no GraphQL read with the %s token yet, so no "
                                    "mutation is sent with it; nothing was sent" % credential)
        reply = self._call("POST", self.gql, {"query": write.document, "variables": variables}, token)
        if reply.error is not None or reply.status != 200:
            return reply
        data = reply.data if isinstance(reply.data, dict) else None
        if data is None:
            return Reply(reply.status, None, "malformed")
        if data.get("errors"):
            return Reply(422, None)
        answer = data["data"].get(write.mutation) if isinstance(data.get("data"), dict) else None
        if op == "delete" and write.id_path is None:  # (Boolean!: exactly true, anything else unknown)
            return Reply(200, {}) if answer is True else Reply(200, None, "answer")
        return Reply(200, answer) if isinstance(answer, dict) else Reply(200, None, "answer")

    def upgrade(self, ids, version, manifest_url):
        """One whole-site software operation (UPGRADE_MUTATION): these site ids, this release, its manifest. Sent
        exactly once, like every write (a lost answer is no answer: the caller proves the result on the gateways). The
        answer is Reply(200, count) with the portal's v3 success count, Reply(422, count, "graphql") when GraphQL
        errors came with that count (the resolver's normal per-site failure), or the transport's Reply; only a credential
        that already had an accepted GraphQL read sends it, as mutate() requires. The answer is validated as a WHOLE: the envelope an
        OBJECT and data.updateGateways an object with a non-negative integer `count`; a malformed body or answer (a
        top-level array, a missing count, a count of the wrong type or a negative one) is `malformed` (the caller records
        the fixed word `unknown`), never a shorter acknowledgement that looks clean. The count is AGGREGATE evidence,
        never per-site proof: the caller compares it with the dispatched ids and the gateways' own reads are the proof.
        GraphQL errors never acknowledge, even when they arrive with a full count. Nothing here is an object of a kind:
        no step, no receipt, no restore -- the upgrade phase's own record and its per-gateway proof are."""
        token = self.token("org")
        if token is None:
            return Reply(error="credential")
        if "org" not in self._accepted:
            raise Refusal("rights", "ILAI: the portal has answered no GraphQL read with the org token yet, so no "
                                    "upgrade is sent with it; nothing was sent")
        body = {"query": UPGRADE_MUTATION,
                "variables": {"data": upgrade_body(ids, version, manifest_url)}}
        reply = self._call("POST", self.gql, body, token)
        if reply.error is not None or reply.status != 200:
            return reply
        if not isinstance(reply.data, dict):
            # (N4: a 200 whose whole body is an ARRAY, a string or a number is no GraphQL envelope at all -- a top-level
            # array holding exactly the dispatched count would otherwise pass as a clean acknowledgement)
            return Reply(reply.status, None, "malformed")
        failed = bool(reply.data.get("errors"))
        data = reply.data.get("data")
        answer = data.get("updateGateways") if isinstance(data, dict) else None
        if not isinstance(answer, dict):
            return Reply(422 if failed else 200, None, "answer")
        count = answer.get("count")
        if type(count) is not int or count < 0:
            return Reply(422 if failed else 200, None, "malformed")
        # (the resolver answers a per-site failure as GraphQL errors AND its aggregate count: keep that count, so the
        # caller can say `count` for a short one. Errors never acknowledge: the caller sees status 422 and a full count
        # beside errors is still no acknowledgement. The error text itself is never copied.)
        return Reply(422, count, "graphql") if failed else Reply(200, count)

    def graphql(self, query, variables=None, *, credential="org", token=None):
        """A GraphQL v3 read (the engine's own queries, never a mutation): its data, or NoAnswer (a ValueError) that
        says why: frontql's refusal of the credential, named and not tried again (_frontql_refusal), else the last
        reply's HTTP status or transport error kind, and at most one plain message of the portal's. `token` (a secret
        the transaction holds) reads with that token instead, for a functional proof; it is never a credential that
        mutate() may use."""
        if not isinstance(query, str) or not query.lstrip().startswith("query") or GRAPHQL_OPERATIONS.search(query):
            raise Refusal("graphql", "ILAI: a GraphQL read is one query, with no mutation in it; nothing was sent")
        given, token = token, token or self.token(credential)
        if token is None:
            raise NoAnswer("the GraphQL read did not answer", "credential")
        reply = Reply(error="transport")
        for attempt in range(READ_ATTEMPTS):
            reply = self._call("POST", self.gql, {"query": query, "variables": variables or {}}, token)
            data = reply.data
            if (reply.error is None and reply.status == 200 and isinstance(data, dict) and not data.get("errors")
                    and isinstance(data.get("data"), dict)):
                if given is None:
                    self._accepted.add(credential)
                return data["data"]
            refused = _frontql_refusal(reply)
            if refused is not None:
                raise NoAnswer("the GraphQL read did not answer", refused)
            if attempt + 1 < READ_ATTEMPTS:
                time.sleep(READ_PAUSE)
        message = _portal_message(reply)
        raise NoAnswer("the GraphQL read did not answer", _reply_reason(reply) + (": " + message if message else ""),
                       _unknown_fields(reply))


def portal_api(host):
    """The tenant's REST v2 base, GraphQL URL and tokens from QE's `bwan <testbed>` environment, read as runner 18's
    controller client reads them (R:6246-6273). Tests replace this one function with their fake on 127.0.0.1."""
    apis = host._controller_apis()
    return Api(apis["base"], apis["gql"], {"org": apis["read"], "system": apis["write"]})


def pin_tenant(host, api):
    """The testbed's tenant id from the portal's own answer, and every token the transaction holds registered as a
    secret so that no published byte can carry one (Transaction._pin's reads, for a phase that has no transaction:
    runner 26's upgrade). Refusal("rights") when the portal does not say which tenant it is."""
    for token in api.tokens.values():
        remember(host, token)
    reason = "no tenant in its reply"
    try:
        tenant = api.graphql(TENANT_QUERY).get("tenant") or {}
    except NoAnswer as error:
        tenant, reason = {}, error.reason
    if not isinstance(tenant, dict):
        # (a reply whose `tenant` is not an object answers nothing: it is the same no-answer as a missing one, never a
        # traceback out of a phase that only asked which tenant it is -- FS-UP's sweep, malformed GraphQL answer)
        tenant, reason = {}, "no tenant in its reply"
    if not isinstance(tenant.get("id"), str) or not tenant["id"]:
        raise Refusal("rights", "ILAI: the testbed's portal tenant did not answer (%s)" % reason)
    return tenant["id"]


def served_state(api):
    """("yes"|"no"|"unknown", why) for the testbed's tenant: whether another tenant serves it, and, when the
    portal does not say, which way it did not. Only a clear serviceTenant: null is "no"; a tenant id is "yes";
    anything else is unknown, and `why` says it in the words a refusal may publish: the reason Api.graphql keeps
    of a read that did not answer, in the form every other refusal gives one (_failure), or that the answer
    reported no serviceTenant, or that this portal has no such field to read. Read by Transaction.served_state (one
    read a transaction) and by runner 26's upgrade, which has no transaction."""
    said = "the portal did not say whether another tenant serves the testbed's tenant"
    try:
        tenant = api.graphql(SERVED_QUERY).get("tenant")
    except NoAnswer as error:
        if "serviceTenant" in error.fields:
            return "unknown", "%s: this portal has no serviceTenant field to read" % said
        return "unknown", "%s (the portal did not answer: %s)" % (said, error.reason)
    served = tenant.get("serviceTenant", ABSENT) if isinstance(tenant, dict) else ABSENT
    if served is None:
        return "no", ""
    if isinstance(served, dict) and isinstance(served.get("id"), str) and served["id"]:
        return "yes", ""
    return "unknown", "%s: the portal answered but did not report a serviceTenant for the testbed's tenant" % said


# ---- times (Q10) ----
_RFC3339 = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)")


def _instant(text):
    match = _RFC3339.fullmatch(text.strip()) if isinstance(text, str) else None
    if not match:
        return None
    zone = "+00:00" if match.group(3) == "Z" else match.group(3)
    try:
        moment = datetime.datetime.fromisoformat(match.group(1) + zone)
    except ValueError:
        return None
    return int(moment.timestamp()), match.group(2) or ""


def _instant_ticks(instant, digits):
    """An instant (seconds, fraction digits) as whole ticks of `digits` fractional digits: its own digits, then zeros."""
    seconds, fraction = instant
    return seconds * 10 ** digits + int((fraction + "0" * digits)[:digits] or 0)


def at_or_after(later, earlier):
    """Whether instant `later` is at or after `earlier`, compared at FULL precision (R30, G2: v24 compared at the
    coarser precision of the two, so a gateway's 12:00:00Z counted as at-or-after an inverse write at
    12:00:00.900Z -- a configuration older than the write proved it). The shorter instant is read as its own digits and
    then zeros, never rounded: an instant that cannot be ordered with the other (neither parses) is not at or after
    it."""
    a, b = _instant(later), _instant(earlier)
    if a is None or b is None:
        return False
    digits = max(len(a[1]), len(b[1]))
    return (_instant_ticks(a, digits) >= _instant_ticks(b, digits))


def strictly_after(later, earlier):
    """Whether instant `later` is after `earlier`, at full precision: the same tick is NOT after (R30, G2: a revision
    that did not move proves no write)."""
    a, b = _instant(later), _instant(earlier)
    if a is None or b is None:
        return False
    digits = max(len(a[1]), len(b[1]))
    return _instant_ticks(a, digits) > _instant_ticks(b, digits)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _latest(instants):
    """The latest of RFC 3339 instants (None and unparsable ones skipped), or None."""
    found = None
    for instant in instants:
        if isinstance(instant, str) and _instant(instant) and (found is None or not at_or_after(found, instant)):
            found = instant
    return found


# ---- the private restore record (§2.10) ----
RECORD_LIMIT = 32 * 1024 * 1024
RETENTION_SECONDS = 14 * 24 * 3600  # after a quarantine (or an undo no check-write proved), §2.14 Retention
_RECORD_NAME = re.compile(r"portal-restore-([A-Za-z0-9._-]{1,80})\.json")


def _box(value):
    return {"absent": True} if value is ABSENT else {"value": value}


def _unbox(box):
    return ABSENT if box.get("absent") else box.get("value")


def stage_directory(lease, fence, path=None):
    """Lab's private stage directory for this lease and fence (0700, this account's): the restore record's home.
    `path` (a context's "stage") is checked the same way; by default it is ILAI_REPRO_STAGE_DIR, for this lease and
    fence."""
    refusal = Refusal("stage", "ILAI: a portal change needs Lab's private stage directory for this lease and fence")
    if path is None:
        path = os.environ.get("ILAI_REPRO_STAGE_DIR", "")
        if os.environ.get("ILAI_REPRO_STAGE_LEASE") != lease or os.environ.get("ILAI_REPRO_STAGE_FENCE") != str(fence):
            raise refusal
    if not isinstance(path, str) or not os.path.isabs(path):
        raise refusal
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise refusal from None
    try:
        info = os.fstat(fd)
    finally:
        os.close(fd)
    if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
        raise refusal
    return path


def record_path(stage, job):
    return os.path.join(stage, "portal-restore-%s.json" % job)


def read_record(path):
    """The private restore record (0600, this account's, one link), or OSError/ValueError."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & 0o777 != 0o600 or info.st_size > RECORD_LIMIT):
            raise ValueError("the private restore record is not a private regular file")
        raw = handle.read(RECORD_LIMIT + 1)
    record = json.loads(raw)
    if not isinstance(record, dict) or record.get("record") != 1:
        raise ValueError("not a private restore record")
    return record


def _remove_record(path):
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)
    fd = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _retention(stage, keep=None):
    """Delete the stage's private restore records whose 14 days are over (§2.14 Retention): [ILAI: line] for each.
    Every phase that opens a stage runs it (a change's begin, undo-write, check-write, portal-read); `keep` is the
    record the phase itself works from. A stage no later run of its lease and fence opens is Lab's to sweep."""
    lines, now = [], time.time()
    for leaf in sorted(os.listdir(stage)):
        if not _RECORD_NAME.fullmatch(leaf):
            continue
        path = os.path.join(stage, leaf)
        if keep is not None and path == keep:
            continue
        try:
            record = read_record(path)
        except (OSError, ValueError, RecursionError):
            continue  # (an unreadable record is the operator's to repair, never ours to delete)
        # (a run killed before it quarantined or was undone left neither: its 14 days run from the record's making)
        clock = next((name for name in ("quarantined_at", "undone_at", "created_at") if record.get(name)), None)
        since = _instant(record.get(clock) or "") if clock else None
        if since is not None and now - since[0] >= RETENTION_SECONDS:
            _remove_record(path)
            lines.append("ILAI: the private restore record of job %s was deleted 14 days after %s" % (
                record.get("transaction"), {"quarantined_at": "its quarantine", "undone_at": "its undo",
                                            "created_at": "it was made"}[clock]))
    return lines


# ---- digests ----
def _project(kind, obj):
    """An object without its volatile members (the top-level created_*/modified_* and the kind's volatile paths) and
    without top-level nulls (a null member and an absent one are the same)."""
    view = {key: copy.deepcopy(value) for key, value in obj.items()
            if not key.startswith(("created_", "modified_")) and value is not None}
    for path in kind.volatile_paths:
        path.erase(view, None)
    return view


def _mapped(value, ids):
    """`value` with every string that is a key of `ids` replaced by its value (re-created objects' ids)."""
    if not ids:
        return value
    if isinstance(value, str):
        return ids.get(value, value)
    if isinstance(value, list):
        return [_mapped(item, ids) for item in value]
    if isinstance(value, dict):
        return {key: _mapped(item, ids) for key, item in value.items()}
    return value


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)


def _leaves(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _leaves(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _leaves(item)


def _json_type(value):
    return ("null" if value is None else "boolean" if type(value) is bool else "number" if type(value) in (int, float)
            else "string" if isinstance(value, str) else "array" if isinstance(value, list) else "object")


def _whole(path):
    """The list a path's last selection picks from (`a.b[k=$key]` -> `a.b`)."""
    member, _ = path.segments[-1]
    whole = Path.__new__(Path)
    whole.text = path.text.rsplit("[", 1)[0]
    whole.segments = path.segments[:-1] + [(member, None)]
    whole.keyed = any(name == "$key" for name, _ in whole.segments)
    return whole


def operands(entries):
    """Every caller-given string of parsed entries (names, keys and literal values), for the credential check."""
    for entry in entries:
        yield from _strings(entry["object"])
        for op in entry.get("patch", ()):
            if op.get("key") is not None:
                yield op["key"]
            if "value" in op and not isinstance(op["value"], (SecretRef, DestinationRef)):
                yield from _leaves(op["value"])
        for value in entry.get("fields", {}).values():
            if not isinstance(value, (SecretRef, DestinationRef)):
                yield from _leaves(value)


def _same(a, b):
    """Two values of a declared field: equal, or both null or absent."""
    if (a is ABSENT or a is None) and (b is ABSENT or b is None):
        return True
    return a is not ABSENT and b is not ABSENT and canonical(a) == canonical(b)


def _floor(items):
    """The newest created_at or modified_at the portal showed in `items` (its own clock), or None."""
    times = [item.get(name) for item in items for name in ("created_at", "modified_at")
             if isinstance(item.get(name), str) and _instant(item.get(name)) is not None]
    newest = None
    for moment in times:
        if newest is None or not at_or_after(newest, moment):
            newest = moment
    return newest


def _visible(field):
    """A field whose value the portal object shows (not a secret the portal keeps to itself)."""
    return field.portal is not None and field.secret in (None, "readable")


def _line(error, fallback):
    text = str(error)
    return text if text.startswith("ILAI: ") else fallback


def _failure(error):
    """" (an error in the engine or a kind: <class>)" for an exception that is not the engine's own, else ""; its
    message is never used (it may hold a value). A NoAnswer's reason is the engine's own words (a status, a transport
    kind and, of a GraphQL read, one vetted message): " (the portal did not answer: <reason>)"."""
    if isinstance(error, (Refusal, Unknown, Conflict)) or str(error).startswith("ILAI: "):
        return ""
    if isinstance(error, NoAnswer):
        return " (the portal did not answer: %s)" % error.reason
    return " (an error in the engine or its kind: %s)" % type(error).__name__


def _digest(key, objects):
    return keyed(key, sorted([c, i, d] for c, digests in objects.items() for i, d in digests.items()))


def _addresses(device):
    """A testbed device's own addresses: those of its connections to itself (SSH or telnet on their own ports), never a
    console line's terminal server (a connection named a, b or console, or on another port: P2-4)."""
    found = []
    connections = getattr(device, "connections", None)
    if isinstance(connections, Mapping):
        for name, value in connections.items():
            ip = value.get("ip") if isinstance(value, Mapping) else getattr(value, "ip", None)
            port = value.get("port") if isinstance(value, Mapping) else getattr(value, "port", None)
            console = str(name).lower() in ("a", "b") or "console" in str(name).lower()
            if ip and not console and (port in (None, "") or str(port) in ("22", "23")):
                found.append(str(ip))
    return found


# ---- the transaction (§2.4-§2.8): the API the runner hooks and ilai_portal_sequence use ----
DELIVERY_WAIT = 300  # the WAN probe's bounds (R:4083-4084): more than twice infhostd's own fetch interval
DELIVERY_POLL = 15
# A created object's own rights answered no list (null: frontql does not show it yet; or a failed read): read again
# this often, for this long, before the restore takes them as unreadable (review 4, P2-1).
RIGHTS_WAIT = 30
RIGHTS_POLL = 3
RIGHTS_PROBE = 5  # existing objects of a kind whose rights may prove the right to delete one it creates (P2-2)
REPOINT_SPACING = 30  # seconds between this transaction's writes to one object, before each re-point write
# The statuses a write may be refused with and provably NOT have been applied: a validation refusal (400, 422), a
# rights refusal (403, 404), a method the portal does not take (405) and a conflict it saw before writing (409). R30b,
# P0-4: 429 is NOT one of them. A rate limit is answered by the edge, and the write may have been applied before it --
# a read-back equal to the snapshot is no proof either, since the portal may not have shown the write yet. A 429 (and
# every 5xx, and a transport error) on a write is `unknown`: the testbed quarantines, and nothing is deleted on it.
REJECTED = (400, 403, 404, 405, 409, 422)
RESTORABLE = ("acknowledged", "delivered", "restore_acknowledged")
STRANDED = ("dispatching", "unknown", "restoring")  # unknown completion: quarantine (§2.8)
_STRENGTH = {"object": 0, "policy": 1, "site": 2}
# The job log's delivery polls (R-FIX10c): one line per gateway per poll, "ILAI: delivery poll: step <n>[ restore],
# gateway <name>: <outcome>", the outcome one fixed word: never a value, an id, an address or a secret. A policy's poll
# that cannot name the gateways to read leaves "ILAI: delivery poll: step <n>[ restore]: assignments unread" or
# "...: no gateway holds it" (R-FIX11 P3-1).
_LOG = logging.getLogger("ilai.portal")


def list_pages(read, path, params=None, most=200):
    """Every item of a REST v2 list, through `read(query) -> (status, data)`: page after page while `page_info` says
    another one follows and names the cursor that reads it. R30, P1-2: a page that says `has_next` and then gives no
    cursor, a cursor that is not one, or one this list already read is NO complete list -- an inventory that stopped at
    page one would call every object of the later pages absent (a policy assigned on page two, a gateway on page
    three), and a proof would pass on what it never read. v24 read `has_next: true` with no cursor as the end, and the
    test double of the context reads its pages here too, so a double cannot be kinder than the portal. (NEW P0) And a
    list that still says another page follows after `most` of them is the same no-answer, never a plain ValueError: a
    caller that quarantines on a list it could not read completely has to see THIS one too, or its refusal goes past
    that handler and the plan on disk looks unconflicted."""
    items, cursor, seen = [], None, set()
    for _ in range(most):
        query = dict(params or {})
        if cursor is not None:
            query["after"] = cursor
        status, data = read(query or None)
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise NoAnswer("the portal list did not answer", "HTTP %s" % status)
        items.extend(item for item in data["data"] if isinstance(item, dict))
        page = data.get("page_info") if isinstance(data.get("page_info"), dict) else {}
        has_next = page.get("has_next")
        if has_next is None or has_next is False:
            return items
        if has_next is not True:
            raise NoAnswer("the portal list's page_info is out of shape", "has_next is no boolean")
        cursor = page.get("end_cursor")
        if not isinstance(cursor, str) or not cursor or cursor in seen:
            raise NoAnswer("the portal list did not say how its next page is read",
                           "has_next without a new cursor")
        seen.add(cursor)
    raise NoAnswer("the portal list did not answer", "more than %d pages" % most)


class _Context(Context):
    """The Context of one transaction (see Context)."""

    lease = property(lambda self: self.transaction.lease)
    fence = property(lambda self: self.transaction.fence)
    job = property(lambda self: self.transaction.job)
    phase = property(lambda self: self.transaction.phase)
    trigger = property(lambda self: self.transaction.trigger)  # a recipe trigger that expects its effect (§2.16)
    tenant = property(lambda self: self.transaction.receipt.get("tenant"))
    host = property(lambda self: self.transaction.receipt.get("host"))
    gateways = property(lambda self: self.transaction.gateways)
    roles = property(lambda self: self.transaction.roles)
    addresses = property(lambda self: self.transaction.addresses)
    destinations = property(lambda self: self.transaction.destinations)
    runner = property(lambda self: self.transaction.host)

    def __init__(self, transaction):
        super().__init__(transaction)
        self.created = {}

    def get(self, path, params=None, token=None):
        reply = self.transaction.api.read(path, params, token=token)
        if reply.error is not None:
            raise NoAnswer("the portal read did not complete", _reply_reason(reply))
        return reply.status, reply.data

    def list(self, path, params=None):
        def read(query):
            reply = self.transaction.api.read(path, query)
            if reply.error is not None:
                raise NoAnswer("the portal list did not answer", _reply_reason(reply))
            return reply.status, reply.data
        return list_pages(read, path, params)

    def graphql(self, query, variables=None, token=None):
        return self.transaction.api.graphql(query, variables, token=token)

    def resource(self, kind):
        return self.transaction.resource(kind)

    def get_object(self, kind, ident):
        status, data = self.get("%s/%s" % (self.resource(kind), ident))
        if status == 404:
            return None
        if status != 200 or not isinstance(data, dict) or data.get("id") != ident:
            raise NoAnswer("the portal read of a %s did not answer" % kind.name, "HTTP %d" % status)
        return data

    def tenant_gateway_names(self):
        return sorted(item["name"] for item in self.list(self.transaction.gateway_collection())
                      if isinstance(item.get("name"), str))

    def device_name(self, declared):
        name = self.transaction.roles.get(declared)
        if name is None or name not in self.transaction.gateways:
            raise Refusal("blast-radius", "ILAI: %s is not a gateway of this lease" % self.label(declared))
        return name

    def gateway_values(self, name, paths):
        return self.transaction.gateway_read(name, paths)

    def shown(self, name):
        self.transaction.shown_by_kind(name)

    def gateway_command(self, name, command, timeout=15):
        host = self.transaction.host
        if name not in self.transaction.gateways:
            raise Refusal("blast-radius", "ILAI: %s is not a gateway of this lease" % self.label(name))
        with host._gateway_commands(self.transaction.gateways[name]) as connection:
            return host._private_root(connection, command, timeout)

    def hash(self, value):
        return keyed(self.transaction.key, value)

    def label(self, text):
        return self.transaction.label(text)

    def default_preconditions(self, step):
        self.transaction.default_preconditions(step)

    def action(self, kind, ident, name):
        return self.transaction.action(kind, ident, name)


class Transaction:
    """One portal transaction: a journal, a private restore record, and its steps in order.

      txn = Transaction(host, context)     the runner builds it: context {"phase", "lease", "fence", "job", "gateways",
                                           "roles", "stage", "out", "secrets", "destinations"}
      txn.begin()                          §2.4 steps 1, 7 and 8: pin the tenant and REST host, take the fingerprint
                                           and the fenced snapshot, read the secret store, claim the journal
      txn.apply(entries, deliver=True)     one batch of parsed entries: §2.4 steps 2-6, §2.5 send once, §2.6 read back
                                           and (unless deliver=False) delivery. Returns the batch's Steps; a later
                                           batch continues the step numbers
      txn.deliver(steps)                   §2.6 delivery for steps applied with deliver=False (a sequence's "wait:
                                           delivered")
      txn.restore(steps=None)              §2.7, in reverse order: these steps (a sequence's undo), or every step not
                                           yet restored
      txn.finish()                         the fingerprint and fenced snapshot compared with the start; restored: true
                                           and the private restore record deleted only when every step is proved
      txn.steps, txn.receipt               every Step so far, and the public receipt (S2)
      txn.sync()                           journal now (ilai_portal_sequence calls it before every sequence step)
    Unknown and Conflict quarantine: the receipt carries the ILAI: line and the private restore record stays for the
    operator (14 days).

    The context's keys: "phase", "lease", "fence", "job" (Lab's, as the receipt records them); "gateways" ({name:
    device}, the leased testbed's gateways); "roles" ({declared device: gateway name}); "out" (the runner result the
    receipt lives in, as out["portal"], journalled through the runner's _write); optional "stage" (Lab's private stage
    directory; default ILAI_REPRO_STAGE_DIR, checked against the lease and fence), "secrets" ({name: value}, the
    operator's store; default the ILAI_REPRO_PORTAL_SECRETS phase input), "destinations" (S6; default
    ILAI_REPRO_PORTAL_DESTINATIONS) and "addresses" ({device: [address]}; default the gateways' topology addresses).
    `txn.trigger` is true while a recipe trigger's changes are applied (a kind's guards read it as ctx.trigger).
    `Transaction.load(host, context, record, portal)` resumes one from its records, for undo-write and check-write;
    `txn.verify()` proves every step back without writing (check-write).
    """

    def __init__(self, host, context):
        self.host = host
        self.phase, self.lease, self.fence, self.job = (context[key] for key in ("phase", "lease", "fence", "job"))
        self.gateways = dict(context["gateways"])
        self.roles = dict(context.get("roles") or {name: name for name in self.gateways})
        self.result = context.get("out") if isinstance(context.get("out"), dict) else context.get("result")
        if not isinstance(self.result, dict):
            self.result = {"phase": self.phase, "ok": False, "observations": {}, "preconditions": {}, "steps": [],
                           "errors": []}
        self.stage = context.get("stage")
        self.addresses = {name: _addresses(device) for name, device in self.gateways.items()}
        self.addresses.update(context.get("addresses") or {})
        self.given_secrets, self.given_destinations = context.get("secrets"), context.get("destinations")
        self.store, self.destinations = {}, {}
        self.key = os.urandom(32)
        self.steps, self.resources, self.ids = [], {}, {}
        self.trigger = False
        self.ctx = _Context(self)
        self.api = self.before = self.record = self.record_path = None
        self.quarantined = False
        self.unread_case = None  # (why the last rights read answered none: allowed_actions)
        self._served = None  # (whether another tenant serves the testbed's tenant: served_guard)
        self._served_why = ""  # (which way the portal did not say, when it did not: served_state)
        self._gateway_ids = None
        self.written = {}  # "kind/id" -> when this transaction last wrote it (wall time: re-point pacing)
        self._proving = False
        self._checked = None  # (the gateways a step's proofs and its kind's own check showed the change on: proved)
        self._why = {}  # (step number, phase) -> why its last poll did not show it (R-FIX11 P2-1): _deliver's line
        self._unreadable = {}  # gateway -> (reason, detail) of its last read that was not an answer (runner 26): so a
        # caller that only sees a None (a step's floor) can still say why, in the fixed words of GATEWAY_READ_REASONS
        self.checking = False  # (check-write: verify() proves without writing, so no proof action is sent)
        self.undo_proved = set()  # (check-write: the steps undo-write's journal says it proved, its proof actions too)
        del _WITHHELD[:]
        self.receipt = receipt(self.job, self.lease, self.fence, host.RUNNER_VERSION, None, None)
        self.result["portal"] = self.receipt

    def label(self, text):
        text = self.host._private_known_secrets(str(text))
        return "***" if scan(text) else text[:80]

    def error(self, line):
        line = line if line.startswith("ILAI: ") else "ILAI: " + line
        line = WITHHELD if scan(line) else self.host._private_known_secrets(line)
        if line not in self.receipt["errors"]:
            self.receipt["errors"].append(line)
        return line

    def notice(self, line):
        """An ILAI: line the receipt keeps beside its errors (notices): what happened, not what failed."""
        line = line if line.startswith("ILAI: ") else "ILAI: " + line
        line = WITHHELD if scan(line) else self.host._private_known_secrets(line)
        notices = self.receipt.setdefault("notices", [])
        if line not in notices:
            notices.append(line)
        return line

    def quarantine(self, line):
        line = self.error(line)
        self.quarantined = True
        self.receipt.setdefault("quarantine", line)
        self.receipt["restored"] = False
        if self.record is not None and not self.record.get("quarantined_at"):
            self.record["quarantined_at"] = _now()
        return line

    def _save_record(self):
        if self.record is None:
            return
        self.record["ids"] = dict(self.ids)
        self.record["resources"] = dict(self.resources)
        self.record["written"] = dict(self.written)
        for step in self.steps:
            self.record["steps"][str(step.n)].update(
                id=step.id, memo=step.memo, state=step.receipt["state"], version=step.version,
                restore_version=step.restore_version, created_digest=step.created_digest, floors=step.floors,
                unpatched=bool(getattr(step, "unpatched", False)),
                repointed=[row.get("state") for row in step.receipt.get("repointed", [])],
                member_rows=[dict(row) for row in step.receipt.get("members", [])])
        self.host._durable_runner_record(self.record_path, json.dumps(self.record, separators=(",", ":")))

    def save(self):
        """The journal: the private restore record, then the receipt (and its private recovery record), each synced.
        The receipt is written whole, with any member the engine does not know (a sequence's "sequence")."""
        self.result["portal"] = self.receipt
        if _WITHHELD and not self.quarantined:
            self.quarantine(WITHHELD)
        self._save_record()
        self.host._write(self.result)
        if _WITHHELD and not self.quarantined:  # (this very publication was withheld)
            self.quarantine(WITHHELD)
            self._save_record()
            self.host._write(self.result)

    def state(self, step, state):
        step.receipt["state"] = state
        self.save()

    def sync(self):
        """Journal now, as the engine does before each side effect: the private restore record, then the receipt and
        its private recovery record, each synced, the receipt whole as it stands (members the engine does not know
        included). No portal or gateway call; a second sync writes the same records."""
        self.save()

    # ---- §2.4 steps 1, 7 and 8 ----
    def _inputs(self):
        store = self.given_secrets
        if store is None:
            store = _phase_input(self.host, "ILAI_REPRO_PORTAL_SECRETS", secret=True) or {}
        for value in store.values():  # (a weak entry is refused wherever a change names it, so it is never used, and
            if not (isinstance(value, str) and weak(value)):  # scanning for it would withhold ordinary text)
                remember(self.host, value)
        destinations = self.given_destinations
        if destinations is None:
            destinations = _phase_input(self.host, "ILAI_REPRO_PORTAL_DESTINATIONS", secret=False) or {}
        for entry in destinations.values():  # (a listed URL's userinfo or query string is a credential: never shown)
            if isinstance(entry, dict) and entry.get("kind") == "url":
                for value in _url_credentials(entry.get("value")):
                    if not weak(value):
                        remember(self.host, value)
        self.store, self.destinations = dict(store), dict(destinations)

    def _pin(self):
        self.api = portal_api(self.host)
        return pin_tenant(self.host, self.api)

    def begin(self):
        self._inputs()
        tenant = self._pin()
        self.receipt.update(tenant=tenant, host=self.api.host)
        self.stage = stage_directory(self.lease, self.fence, self.stage)
        self.record_path = record_path(self.stage, self.job)
        for line in _retention(self.stage, keep=self.record_path):  # (its own record, if any, refuses it below)
            self.receipt.setdefault("notices", []).append(line)
        if os.path.lexists(self.record_path):
            raise Refusal("stage", "ILAI: this job already has a private restore record; not dispatched again")
        objects = self.fingerprint()
        snapshot = self.host._managed_snapshot(self.gateways)
        self.before = {"objects": objects, "snapshot": snapshot}
        self.receipt["fingerprint"]["before"] = _digest(self.key, objects)
        self.record = {"record": 1, "transaction": self.job, "lease": self.lease, "fence": self.fence,
                       "phase": self.phase, "tenant": tenant, "host": self.api.host, "base": self.api.base,
                       "key": self.key.hex(), "resources": {}, "fingerprint": objects, "snapshot": snapshot,
                       "steps": {}, "ids": {}, "created_at": _now(), "quarantined_at": None, "undone_at": None}
        try:
            self.host._durable_runner_record(self.record_path, json.dumps(self.record, separators=(",", ":")),
                                             exclusive=True)
        except FileExistsError:
            raise Refusal("stage", "ILAI: this job already has a private restore record; not dispatched again") from None
        self.save()

    def resource(self, kind):
        """The collection this transaction uses for `kind`: the first alternative that answers a list read."""
        if kind.name not in self.resources:
            for path in kind.resources:
                reply = self.api.read(path, {"first": 1})
                if reply.error is None and reply.status == 200 and isinstance(reply.data, dict):
                    self.resources[kind.name] = path
                    break
            else:
                raise Refusal("shape", "ILAI: this portal answers no collection for %s objects" % kind.name)
        return self.resources[kind.name]

    def gateway_collection(self):
        kind = _REGISTRY.get("gateway")
        return self.resource(kind) if kind is not None else "/v2/gateways"

    def reverse_ids(self):
        return {new: old for old, new in self.ids.items()}

    def view(self, kind, obj):
        """An object's digest view: volatile members out, re-created objects' new ids mapped back to the old."""
        return _mapped(_project(kind, obj), self.reverse_ids())

    def fingerprint(self):
        """{collection: {id: keyed digest}} of every registered kind's objects (§2.4 step 7), old ids for new."""
        objects, reverse = {}, self.reverse_ids()
        for name, kind in sorted(_REGISTRY.items()):
            if not kind.fingerprint:
                continue
            try:
                path = self.resource(kind) if kind.resources else name  # (a kind listed only through GraphQL: its name)
                items = kind.list(self.ctx)
            except ValueError:
                raise Refusal("shape", "ILAI: the tenant's %s objects could not be read" % name) from None
            digests = objects.setdefault(path, {})
            for item in items:
                if isinstance(item.get("id"), str):
                    digests[reverse.get(item["id"], item["id"])] = keyed(self.key, self.view(kind, item))
        return objects

    # ---- §2.4 steps 2-6, §2.5, §2.6 ----
    def apply(self, entries, deliver=True):
        if self.quarantined or self.record is None:
            raise Refusal("stage", "ILAI: this portal transaction is %s; nothing more is applied" % (
                "quarantined" if self.quarantined else "not begun or already finished"))
        batch = []
        for index, entry in enumerate(entries):
            kind = _REGISTRY.get(entry["object"]["kind"])
            if kind is None:
                raise Refusal("excluded", "ILAI: this runner has no portal kind %s" % self.label(entry["object"]["kind"]))
            batch.append(Step(len(self.steps) + index + 1, kind, entry))
        try:
            self.host._private_check_exact_operands(*operands(entries))
        except self.host._RunnerRefusal:
            raise Refusal("secret-operand", "ILAI: an operand of the portal change contains a loaded credential") from None
        sequence = "sequence" in self.receipt  # (a sequence puts its steps back itself, paced: ilai_portal_sequence)
        try:
            for earlier, block in self.blocks(batch):
                if earlier is not None:
                    # (R25, A26: the gap since this transaction's last write to the object this block repeats is waited
                    # out BEFORE the block is planned, so the block's snapshot is the object as the portal has it now
                    # and its write follows the read with no gap in between -- the window one change always had. Waited
                    # out after the read, the whole-object PATCH erased a write another writer made during the gap.)
                    for step in block:
                        self.pace(step.kind, earlier.id)
                for step in block:
                    try:
                        self.plan(step)  # (reads only: a refusal here changes nothing, so nothing is put back)
                    except (Refusal, Unknown, Conflict, DeclarationError, InterruptedError, self.host._RunnerRefusal):
                        raise
                    except Exception as error:  # (a kind's own bug before any write: a refusal, never its message)
                        # (R-FIX12 P3-4: a portal read that got no answer is a precondition that did not hold, not a
                        # bad shape)
                        raise Refusal("precondition" if isinstance(error, NoAnswer) else "shape",
                                      _line(error, "ILAI: step %d (%s %s) could not be planned%s" % (
                                          step.n, step.kind.name, self.label(step.object), _failure(error)))) from None
                for step in block:
                    step.receipt = self.row(step)
                    self.receipt["steps"].append(step.receipt)
                    self.steps.append(step)
                    self.record["steps"][str(step.n)] = self.private(step)
                self.save()
                for step in block:
                    self.dispatch(step)
                for step in block:
                    self.read_back(step)
            self.side_effects()
            if deliver:
                self._deliver(batch, "change")
        except Refusal as refusal:  # rejected or undelivered: put back, then say why (a failed restore quarantines)
            line = self.error(str(refusal))
            if sequence or not self.sent(batch):
                raise  # (a refusal before any write changes nothing, so nothing is put back)
            self.restore()
            put = line if "put back" in line else line + "; the change was put back"
            self.receipt["errors"][self.receipt["errors"].index(line)] = put
            self.save()
            raise Refusal(refusal.guard, put) from None
        except (Unknown, Conflict) as error:
            self.quarantine(str(error))
            if not sequence:
                with contextlib.suppress(Unknown, Conflict):  # (the first error is the one raised)
                    self.restore()
            raise
        except InterruptedError:
            raise
        except Exception as error:  # (a kind's own bug after a write: what was written is put back, then quarantine)
            line = self.quarantine(_line(error, "ILAI: the portal change was interrupted%s" % _failure(error)))
            if not sequence:
                with contextlib.suppress(Unknown, Conflict):
                    self.restore()
            raise Unknown(line) from None
        return batch

    @staticmethod
    def sent(batch):
        """Whether any step of the batch reached the portal: a step still planned or refused wrote nothing."""
        return any(isinstance(step.receipt, dict) and step.receipt.get("state") not in ("planned", "rejected")
                   for step in batch)

    @staticmethod
    def blocks(batch):
        """R25 (A26): the batch in ordered blocks, a new block wherever an object repeats, as [(the earlier block's step
        for the same object or None, this block's steps)]. Every step of a block is planned before the block's writes
        (as one change always was); a repeated object's step is planned after the earlier block's write AND after the
        gap since it, so its snapshot, its inverse and its read-back are the object as that write left it."""
        blocks, seen, current = [], {}, []
        for step in batch:
            obj = step.entry["object"]
            identity = (obj["kind"], obj.get("device", obj.get("name")))
            if identity in seen and current:
                blocks.append((seen[identity], current))
                current = []
            seen[identity] = step
            current.append(step)
        if current:
            blocks.append((None, current))
        return blocks

    def plan(self, step):
        kind, ctx, entry = step.kind, self.ctx, step.entry
        step.originals, step.before_values, step.tag, step.noop = {}, {}, None, False
        step.before_ids = step.started_at = step.version = step.restore_version = step.created_digest = None
        step.floors = None
        step.floor = None
        step.unpatched = False
        step.members, step.member_lists = [], {}
        step.op_members = {}
        if kind.named_by == "device":
            step.device = ctx.device_name(entry["object"]["device"])
        if step.op == "create":
            step.tag = "ilai-%s-%d" % (self.lease, step.n)
            listing = kind.list(ctx)
            if any(kind.owned(item, step.tag) for item in listing):
                raise Refusal("create", "ILAI: a %s tagged %s already exists" % (kind.name, step.tag))
            step.before_ids = sorted(item["id"] for item in listing if isinstance(item.get("id"), str))
            step.floor = _floor(listing)
            values = []
            for name, raw in entry["fields"].items():
                field = kind.fields[name]
                if isinstance(field, SubCollection):
                    raise Refusal("shape", "ILAI: a create sets no sub-collection member; add it after the create")
                value = self.value(step, field, None, raw)
                values.append((field, value))
                step.ops.append((field, "create", None, value))
            step.desired = kind.create_body(ctx, step, values, step.tag)
        else:
            current = kind.resolve(ctx, entry["object"])
            step.id, step.current = current["id"], copy.deepcopy(current)
            for earlier in self.steps:  # (its restore would re-create a copy the create's removal never finds)
                if step.op == "delete" and earlier.op == "create" and earlier.id == step.id:
                    raise Refusal("shape", "ILAI: step %d deletes the %s that step %d created; the restore removes it "
                                  "(in a sequence: undo %d)" % (step.n, kind.name, earlier.n, earlier.n))
            held = [secret for secret in kind.secrets(current) if isinstance(secret, str) and secret]
            for secret in held:  # (a weak one is never scanned for: it would withhold ordinary text, P2-a review 3)
                if not weak(secret):
                    remember(self.host, secret)
            lab = {secret for secret in held if weak(secret)}
            if lab and step.op == "delete":  # (its restore writes the whole object again)
                raise Refusal("secret-weak", "ILAI: %s %s holds a secret too short or too common to be told from "
                              "ordinary text, which its re-creation would write again; give it a longer, mixed one "
                              "first" % (kind.name, self.label(step.object)))
            if step.op == "replace":
                desired = copy.deepcopy(current)
                for op in entry["patch"]:
                    field = kind.fields[op["field"]]
                    value = self.value(step, field, op["key"], op["value"]) if "value" in op else ABSENT
                    if op.get("member") is not None:
                        value = self.member_object(step, field, op["key"], op["member"], value, desired)
                        step.op_members[(field.name, op["key"])] = op["member"]
                    if isinstance(field, SubCollection):
                        self.member_plan(step, field, op["op"], op["key"], value)
                    else:
                        self.shape(step, field, op["op"], op["key"], value, desired)
                    step.ops.append((field, op["op"], op["key"], value))
                step.desired = desired
                step.noop = canonical(desired) == canonical(current)
                touched = self.touched_weak(step, lab)
                if touched:
                    raise Refusal("secret-weak", "ILAI: %s %s's %s holds a secret too short or too common to be told "
                                  "from ordinary text, and this change touches it; give it a longer, mixed one first"
                                  % (kind.name, self.label(step.object), touched))
        self.rights(step)
        affected = set()
        for obj in (step.current, step.desired):
            if obj is not None:
                affected.update(kind.affected(ctx, obj, step) or [])
        outside = sorted(name for name in affected if name not in self.gateways)
        if outside:
            raise Refusal("blast-radius", "ILAI: the change to %s %s reaches %s, which this lease does not hold" % (
                kind.name, self.label(step.object), ", ".join(self.label(name) for name in outside[:4])))
        step.affected = sorted(affected)
        if kind.served:
            self.served_guard(step)
        self.secrets_before(step)
        kind.preconditions(ctx, step)
        kind.guards(ctx, step)
        step.references = []
        if step.op == "delete":
            for reference in kind.references(ctx, step.current):
                referrer = _REGISTRY.get(reference.kind)
                current = referrer.read(ctx, reference.id) if referrer is not None else None
                if current is None:
                    raise Refusal("shape", "ILAI: a reference to %s %s could not be read" % (kind.name, step.id))
                step.references.append((reference, current))
            self.repoint_rights(step)
        step.rest = self.rest(step, step.current) if step.current is not None else None

    def served_guard(self, step):
        """Review 4, P2-5: while another tenant serves the testbed's tenant (frontql tenant { serviceTenant { id } }),
        that tenant's MTHubs fetch this tenant's policies, sites and custom apps (dplaneapi getMTHubServedPolicy,
        getMTHubServedSite, getMTHubServedCustomApps, into /infgw/served): a change to one reaches another tenant's
        gateway, outside the lease. Refused then, in the words runner 24 gave it. An `unknown` -- the portal did not say
        whether another tenant serves this tenant -- proceeds with a notice that keeps the reason it did not say: a lack
        of evidence is not evidence of a third party, and the operator decided these testbeds are isolated (runner 26).
        Read once a transaction."""
        state, why = self.served()
        if state == "yes":
            raise Refusal("blast-radius", "ILAI: another tenant serves the testbed's tenant, whose MTHubs fetch this "
                          "tenant's policies, gateways and custom apps, so the change to %s %s would reach another "
                          "tenant's gateway; nothing was sent" % (step.kind.name, self.label(step.object)))
        if state == "unknown":
            self.notice("served-tenant state not reported by the portal: %s; proceeding on the operator's decision "
                        "that these testbeds are isolated" % why)

    def served(self):
        """(state, why) for the testbed's tenant, read once a transaction: the guard's own read (served_state), and
        the one the portal-read phase publishes (served_report), so both say the same thing."""
        if self._served is None:
            self._served, self._served_why = self.served_state()
        return self._served, self._served_why

    def served_report(self):
        """The portal-read phase's `served` entry (runner 24, `proceeds` runner 26): whether the portal says another
        tenant serves this one and, when it does not say, why, in the words the guard's notice uses; and `proceeds`,
        whether a change on this tenant is sent (true for `no` and `unknown`, false for `yes`), so Ilai reads the
        guard's outcome without re-deriving it. Read-only (one GraphQL read, no mutation), and it never publishes
        another tenant's id: for "yes" the state alone."""
        state, why = self.served()
        return {"state": state, "reason": why, "proceeds": state != "yes"}

    def served_state(self):
        """("yes"|"no"|"unknown", why) for the testbed's tenant: served_state(api), the module's own read."""
        return served_state(self.api)

    def touched_weak(self, step, lab):
        """The first declared field whose earlier value holds one of `lab` (an object's weak secrets), or None. Only a
        change that touches one is refused: one it does not touch is not scanned for, and stays as it is."""
        for field, op, key, value in step.ops:
            if not lab or isinstance(field, SubCollection) or field.portal is None:
                continue
            try:
                before = field.get(step.current, key)
            except ValueError:
                continue
            if before is not ABSENT and any(leaf in lab for leaf in _leaves(before)):
                return field.name
        return None

    def member_list(self, step, field):
        """The members of `field`'s sub-collection of the step's object, as the portal lists them now (a re-created
        object's under its new id)."""
        return self.ctx.list("%s/%s/%s" % (self.resource(step.kind), self.ids.get(step.id, step.id), field.sub_path))

    def on_object(self, step):
        """Every step of the transaction on the same object as `step` (its kind and portal id), in order."""
        return [other for other in self.steps if other.kind.name == step.kind.name and other.id is not None
                and other.id == step.id] if step.id is not None else [step]

    def origin(self, step):
        """The transaction's first step on the object of `step`: its snapshot is the object as the transaction found it
        (or, for a create, no object at all)."""
        return (self.on_object(step) or [step])[0]

    def rebased(self, step):
        """`step` as check-write proves it, against the object as the transaction found it: when an earlier step changed
        the same object, its snapshot is the earlier step's, and so are the originals, the kind's notes and the member
        listings that step took first. The receipt row is the step's own."""
        steps = self.on_object(step)
        if not steps or steps[0] is step:
            return step
        first, view = steps[0], copy.copy(step)
        originals, memo, lists = {}, {}, {}
        for other in steps[:steps.index(step) + 1]:
            for key, value in other.originals.items():
                originals.setdefault(key, value)
            for key, value in (other.memo or {}).items():
                memo.setdefault(key, copy.deepcopy(value))
            for key, value in other.member_lists.items():
                lists.setdefault(key, value)
        view.current = first.current
        view.rest = self.rest(view, first.current)
        view.originals = {key: originals[key] for key in step.originals}
        view.memo = memo
        view.member_lists = {name: lists[name] for name in step.member_lists}
        return view

    def member_plan(self, step, field, op, key, value):
        """§2.4 step 3 for a sub-collection: the member a remove names exists (once); the one an add names does not."""
        if field.name not in step.member_lists:
            try:
                step.member_lists[field.name] = self.member_list(step, field)
            except ValueError:
                raise Refusal("shape", "ILAI: this portal lists no %s for %s %s" % (
                    field.name, step.kind.name, self.label(step.object))) from None
        try:
            before = field.member(step.member_lists[field.name], key)
        except ValueError:
            raise Refusal("shape", "ILAI: %s %s has more than one %s %s" % (
                step.kind.name, self.label(step.object), field.name, self.label(key))) from None
        if (op == "add") != (before is ABSENT):
            raise Refusal("shape", "ILAI: this portal's %s %s %s %s %s" % (
                step.kind.name, self.label(step.object), "already has" if op == "add" else "has no", field.name,
                self.label(key)))
        if op == "remove" and not isinstance(before.get(field.member_id), str):
            raise Refusal("shape", "ILAI: the %s %s has no id to remove it by" % (field.name, self.label(key)))
        step.members.append({"field": field.name, "op": op, "key": key, "value": value,
                             "before": None if before is ABSENT else before})
        step.before_values[(field.name, key)] = ABSENT if before is ABSENT else key

    def member_object(self, step, field, key, member, value, desired):
        """R27 (R1 part b): a replace that names one member of an object-valued field. The object as this run read it
        (with the change's earlier operations already applied), that member alone set: the whole object is what is
        written, proved on the gateway (the kind's own proof, so 0a7e0f3's Go-zero rule applies as it does to a whole
        replace) and put back, so no member the change did not name can move."""
        current = field.get(desired, key)
        if current is ABSENT or current is None:
            raise Refusal("shape", "ILAI: this portal's %s %s has no %s object to change the member %s of; a whole "
                          "replace gives it" % (step.kind.name, self.label(step.object), field.name, member))
        if not isinstance(current, dict):
            raise Refusal("shape", "ILAI: this portal's %s %s has %s that is not an object, so it has no member %s"
                          % (step.kind.name, self.label(step.object), field.name, member))
        whole = copy.deepcopy(current)
        whole[member] = value
        return whole

    def value(self, step, field, key, raw):
        """A declared value in the portal's form: a secret from the store or generated, a destination from the
        operator's list, or a literal through the field's resolve. Outside destinations come only from the list or the
        testbed's own devices (§2.17)."""
        if isinstance(raw, SecretRef):
            if raw.generate:
                value = "".join(_secrets.choice(field.alphabet) for _ in range(field.length))
            elif raw.name in self.store:
                value = self.store[raw.name]
                if weak(value):
                    raise Refusal("secret-weak", "ILAI: Lab's secret store entry %s is too short or too common to be "
                                  "told from ordinary text; use a longer, mixed one" % raw.name)
            else:
                raise Refusal("unprovable-restore", "ILAI: Lab's secret store has no entry %s" % raw.name)
            remember(self.host, value)
            return value
        if isinstance(raw, DestinationRef):
            entry = self.destinations.get(raw.name)
            if entry is None or entry["kind"] not in field.destinations:
                raise Refusal("destination", "ILAI: %s %s: %s is not a %s on the operator's list of destinations" % (
                    step.kind.name, self.label(step.object), raw.name, " or ".join(field.destinations)))
            raw = entry["value"]
        elif field.external and raw is not None:
            known = {address for values in self.addresses.values() for address in values}  # (addresses, never names)
            if any(text not in known for text in _leaves(raw)):
                raise Refusal("destination", "ILAI: %s %s: %s names a destination that is neither on the operator's "
                              "list nor a device of this testbed" % (step.kind.name, self.label(step.object), field.name))
        return field.resolve(self.ctx, step, key, raw)

    def shape(self, step, field, op, key, value, desired):
        """§2.4 step 3: the declared path exists in the live object with the schema's type (a capability probe)."""
        what = "%s%s" % (field.name, "" if key is None else " " + self.label(key))
        cannot = "ILAI: this portal's %s %s has no %s; the change cannot be made here" % (
            step.kind.name, self.label(step.object), what)
        try:
            before = field.get(desired, key)
            if op == "replace":
                if before is ABSENT and not field.optional:
                    raise Refusal("shape", cannot)
                if before is not ABSENT and field.live is not None and _json_type(before) not in field.live:
                    raise Refusal("shape", "ILAI: this portal's %s %s has %s of another type; the change cannot be "
                                  "made here" % (step.kind.name, self.label(step.object), what))
                field.put(desired, key, value)
            elif op == "add":
                if before is not ABSENT:
                    raise Refusal("shape", "ILAI: this portal's %s %s already has %s" % (
                        step.kind.name, self.label(step.object), what))
                if value is ABSENT and not field.key_is_value:
                    raise Refusal("shape", "ILAI: an add to %s gives the element; its key is not the element" % what)
                field.add(desired, key, key if value is ABSENT else value)
                added = field.get(desired, key)
            else:
                if before is ABSENT:
                    raise Refusal("shape", cannot)
                field.remove(desired, key)
        except ValueError:
            raise Refusal("shape", cannot) from None
        if op == "add" and added is ABSENT:  # (it could not be read back, so it is refused, never left a side effect)
            raise Refusal("shape", "ILAI: the element added to %s is not the one its key names" % what)
        step.before_values[(field.name, key)] = before

    def rights(self, step):
        """§2.4 step 2: allowedActions hold the action the change needs, and what its restore will need (P2-5).

        Where a right is read (review 3, P1-B, after frontql's resolvers and authz/actions.go): a create right, and a
        list right, are the tenant's (its allowedActions name them for some resource types only); a read, update or
        delete right is an object's own (the tenant never lists one). So:
          - an update or a delete needs the object's own right (a kind whose objects carry none, rights "tenant":
            the tenant's);
          - a create needs the tenant's create right (where the tenant shows no right of the kind at all, the create
            goes out and the portal decides), and its restore deletes what it makes: the tenant's delete right, that
            of one of the first RIGHTS_PROBE existing objects of the kind (review 4, P2-2: the first may be one the
            token may not delete), or, where there is none, the created object's own, read right after the create
            (delete_right; without it the testbed quarantines at once);
          - a delete's restore creates it again, which needs the tenant's create right, and updates what it re-points
            (repoint_rights).
        A right the tenant's allowedActions do not list may be one the portal never shows there: the refusal says so,
        never that the token lacks it. A right the portal does not answer at all is unreadable, and the refusal says
        that (review 4, P1-U)."""
        op = {"replace": "update", "create": "create", "delete": "delete"}[step.op]
        kind = step.kind
        tenant_wide = op == "create" or kind.rights == "tenant"
        allowed = self.may(kind, op, None if tenant_wide else step.id)
        if allowed is None:
            raise Refusal("rights", self.unread(kind, op, None if tenant_wide else step.object))
        if not allowed and not (op == "create" and kind.rights == "object" and not self.tenant_shows(kind)):
            raise Refusal("rights", self.unshown(kind, op) if tenant_wide else
                          "ILAI: the testbed's portal token may not %s %s %s (its allowedActions do not list %s)." % (
                              op, kind.name, self.label(step.object), (kind.actions or {}).get(op)))
        # (a create the tenant shows no right of the kind for goes out, and the portal decides: a refusal is rejected
        # with nothing applied, and the new object's own allowedActions give the right to delete it, delete_right)
        tenant_delete = self.may(kind, "delete") if op == "create" else True
        if not tenant_delete:
            if kind.rights == "tenant":
                raise Refusal("rights", (self.unread(kind, "delete", None) if tenant_delete is None else self.unshown(
                    kind, "delete")) + " The restore of one it creates could not remove it.")
            # (any of the first RIGHTS_PROBE listed objects proves the right: the first may be one the token may not
            # delete, a system administrator say, review 4 P2-2; with none listed, the new object's own decide)
            existing = [item["id"] for item in kind.list(self.ctx) if isinstance(item.get("id"), str)][:RIGHTS_PROBE]
            held = [self.may(kind, "delete", ident) for ident in existing]
            if existing and True not in held:
                if False not in held:
                    raise Refusal("rights", "ILAI: this runner could not read the token's right to delete %s objects "
                                  "(the first %d listed answered no allowedActions: %s), so it cannot tell whether the "
                                  "restore of the one it would create could remove it; nothing was sent."
                                  % (kind.name, len(existing), self.unread_case))
                raise Refusal("rights", "ILAI: the testbed's portal token may not delete %s objects (none of the "
                              "first %d listed lists %s in its allowedActions), so the restore of the one it would "
                              "create could not remove it." % (kind.name, len(existing),
                                                               (kind.actions or {}).get("delete")))
        if op == "delete":
            allowed = self.may(kind, "create")
            if allowed is None:
                raise Refusal("rights", self.unread(kind, "create", None))
            if not allowed:
                raise Refusal("rights", self.unshown(kind, "create") + " The restore of a deleted %s creates it again, "
                              "so %s %s is not deleted." % (kind.name, kind.name, self.label(step.object)))

    def tenant_shows(self, kind):
        """Whether the tenant's allowedActions show any right of the kind's resource type (frontql's tenant resolver
        lists the create and list rights of its own resource types only): if none, its missing create right is one
        this portal never shows. A tenant that cannot be read shows them (its missing right refuses)."""
        resource = ((kind.actions or {}).get("create") or "").split(":", 1)[0]
        allowed = self.allowed_actions(kind)
        if allowed is None:
            return True
        return any(isinstance(action, str) and action.split(":", 1)[0] == resource for action in allowed)

    def unshown(self, kind, op):
        """The refusal of a right the tenant's allowedActions do not list (it may be one they never show)."""
        return ("ILAI: this portal does not show that the testbed's portal token may %s %s objects (the tenant's "
                "allowedActions do not list %s); nothing was sent." % (op, kind.name, (kind.actions or {}).get(op)))

    def unread(self, kind, op, obj):
        """The refusal of a right the portal did not answer: unreadable, never missing (review 4, P1-U), and why."""
        if obj is None:
            return ("ILAI: this runner could not read the tenant's allowedActions (%s), so it cannot tell whether the "
                    "testbed's portal token may %s %s objects; nothing was sent." % (self.unread_case, op, kind.name))
        return ("ILAI: this runner could not read the token's right to %s %s %s (its allowedActions: %s); nothing "
                "was sent." % (op, kind.name, self.label(obj), self.unread_case))

    def delete_right(self, step):
        """P1-B (review 3): the object a create made carries its own right to be deleted (a delete right is an
        object's own, never the tenant's). It is read right after the create, and again before the restore's DELETE.
        An answer that lists the object's rights without the delete right means its restore could never remove it:
        Conflict, so the testbed quarantines at once, and no DELETE is ever sent for it (it stays for the operator).
        A null or unreadable answer (an object frontql does not show yet, a failed read) is read again every
        RIGHTS_POLL s for RIGHTS_WAIT s (review 4, P2-1). One that still answers no rights is unreadable, never a
        missing right: a notice says which case it was, and the restore sends its DELETE, where the portal decides (a
        refusal quarantines, and the object stays). A kind whose objects carry no rights (rights "tenant") had the
        tenant's checked before the write."""
        kind = step.kind
        if kind.rights != "object" or not isinstance(step.id, str):
            return
        deadline = time.monotonic() + RIGHTS_WAIT
        while True:
            try:
                allowed = self.may(kind, "delete", step.id)
            except Refusal:
                allowed, self.unread_case = None, "no rights read for its kind"
            if allowed is not None or time.monotonic() + RIGHTS_POLL > deadline:
                break
            time.sleep(RIGHTS_POLL)
        if allowed is None:
            self.notice("ILAI: the rights of the %s it created (%s) could not be read within %d s (%s), which is no "
                        "missing right: its restore sends the delete, and the portal decides (a refusal quarantines, "
                        "and the %s stays for the operator)" % (kind.name, step.id, RIGHTS_WAIT, self.unread_case,
                                                                 kind.name))
            return
        if not allowed:
            raise Conflict("rights", "ILAI: the testbed's portal token may not delete the %s it created (%s: its own "
                           "allowedActions, read after the create, list its rights but do not list %s), so its "
                           "restore cannot remove it; it stays for the operator"
                           % (kind.name, step.id, (kind.actions or {}).get("delete")))

    def repoint_rights(self, step):
        """P2-5 for a delete: the restore re-points each object that referred to it, so the token may update each."""
        for reference, _ in step.references:
            referrer = _REGISTRY.get(reference.kind)
            allowed = None if referrer is None else self.may(referrer, "update", reference.id)
            if allowed is None:
                raise Refusal("rights", "ILAI: this runner could not read the token's right to update %s %s, which "
                              "its restore would re-point; nothing was sent." % (reference.kind,
                                                                                 self.label(reference.id)))
            if not allowed:
                raise Refusal("rights", "ILAI: the testbed's portal token may not update %s %s, which its restore would "
                              "re-point." % (reference.kind, self.label(reference.id)))

    def may(self, kind, op, ident=None):
        """Whether the token holds `kind`'s action for `op` ("update", "create", "delete"): in the allowedActions of the
        object `ident`, or the tenant's (no object, or a kind whose objects carry none: rights "tenant"). True or False
        when the portal answered a list of rights; None when it did not (an error, a null object, no list): a right
        that cannot be read is never taken for a missing one. A kind whose right this runner cannot read refuses."""
        action = (kind.actions or {}).get(op)
        if (not action or (kind.rights == "object" and not kind.graphql)
                or self.api.token(kind.credential) is None):
            raise Refusal("rights", "ILAI: this runner cannot read the token's right to %s a %s" % (op, kind.name))
        allowed = self.allowed_actions(kind, None if kind.rights == "tenant" else ident)
        return None if allowed is None else action in allowed

    def allowed_actions(self, kind, ident=None):
        """The allowedActions the portal answers for object `ident` of `kind` (its rights read, rights_query), or for
        the tenant (no `ident`); None when it answers none, and `unread_case` says why: no answer (an error), a null
        object, another object, or no list of rights."""
        try:
            if ident is None:
                data = self.api.graphql(TENANT_QUERY, credential=kind.credential).get("tenant")
            else:
                data = self.api.graphql(rights_query(kind), {"id": ident},
                                        credential=kind.credential).get(kind.graphql)
        except ValueError:
            self.unread_case = "no answer"
            return None
        found = data.get("allowedActions") if isinstance(data, dict) else None
        if data is None or (ident is not None and isinstance(data, dict) and data.get("id") != ident):
            self.unread_case = "a null object" if data is None else "another object"
        elif not isinstance(found, list) or not all(isinstance(a, str) for a in found):
            self.unread_case = "no list of rights"
        else:
            return found
        return None

    def secrets_before(self, step):
        """The originals of the declared secrets, kept privately (§2.14), or the unprovable-restore guard."""
        if step.op == "create":
            return
        if step.op == "delete":
            for field in step.kind.fields.values():
                if field.secret in ("gateway", "write-only") and not self.unset(step, step.current, field):
                    raise Refusal("unprovable-restore", "ILAI: this %s may hold a %s %s, so deleting it cannot be undone"
                                  % (step.kind.name, "write-only" if field.secret == "write-only" else "gateway-held",
                                     field.name))
            return
        for (field, op, key, value), declared in zip(step.ops, step.entry["patch"]):
            if field.secret is None:
                continue
            raw = declared.get("value")
            if field.secret == "readable":
                original = field.get(step.current, key)
            elif field.secret == "gateway":
                original = self.gateway_secret(step, field, key)
            elif field.secret == "write-only" and self.unset(step, step.current, field):
                if isinstance(raw, SecretRef) and raw.restore:
                    raise Refusal("unprovable-restore", "ILAI: the %s's %s is not set, so restore: ref:<name> names "
                                  "no original of it; leave restore out" % (step.kind.name, field.name))
                original = ABSENT  # (not set: the restore removes it, proved by its absence)
            elif isinstance(raw, SecretRef) and raw.restore:
                if raw.restore[4:] not in self.store:
                    raise Refusal("unprovable-restore", "ILAI: Lab's secret store has no entry %s" % raw.restore[4:])
                original = self.store[raw.restore[4:]]
                if weak(original):
                    raise Refusal("secret-weak", "ILAI: Lab's secret store entry %s is too short or too common to be "
                                  "told from ordinary text; use a longer, mixed one" % raw.restore[4:])
            else:
                raise Refusal("unprovable-restore", "ILAI: the %s's %s cannot be read back; give its current value as "
                              "restore: ref:<name>." % (step.kind.name, field.name))
            remember(self.host, original)
            step.originals[(field.name, key)] = original

    def gateway_secret(self, step, field, key):
        found = set()
        for name in step.affected or ([step.device] if step.device else []):
            try:
                answer = self.gateway_read(name, [(field.gateway, key)])
            except (ValueError, OSError, self.host._RunnerRefusal):
                continue
            if len(answer["values"][0]) == 1 and isinstance(answer["values"][0][0], str):
                found.add(answer["values"][0][0])
        if len(found) != 1:
            raise Refusal("unprovable-restore", "ILAI: the %s's %s cannot be read back from its gateways" % (
                step.kind.name, field.name))
        return found.pop()

    def default_preconditions(self, step):
        """§2.4 step 5: every gateway the step reaches fetches configuration and has one readable active one."""
        if not step.affected:
            return
        portal = {item.get("name"): item for item in self.ctx.list(self.gateway_collection())}
        holders = None
        if step.op == "replace" and step.kind.delivery is not None and self.strength(step) == _STRENGTH["policy"]:
            try:  # (R-FIX12 P2-A: a gateway not assigned the policy must not list it, before the write as after it)
                holders = step.kind.holders(self.ctx, step.id)
            except ValueError:  # (NoAnswer too)
                raise Refusal("precondition", "ILAI: the portal's assignments of policy %s could not be read"
                              % self.label(step.object)) from None
        for name in step.affected:
            if (portal.get(name) or {}).get("config_updates_enabled") is not True:
                raise Refusal("precondition", "ILAI: gateway %s does not fetch configuration (config updates are off)"
                              % self.label(name))
            reason = None
            try:
                answer = self.gateway_read(name, [])
            except (ValueError, OSError, self.host._RunnerRefusal) as caught:
                answer, reason = {}, gateway_read_reason(caught)
            if _instant(answer.get("version")) is None:  # (runner 26: the read's own reason, or a version that is none)
                raise Refusal("precondition", "ILAI: gateway %s has no single readable active configuration with a "
                              "configuration version (reason: %s)" % (
                                  self.label(name), reason_text(*reason) if reason is not None else "no-version"))
            if holders is not None and name not in holders and any(
                    isinstance(entry, dict) and entry.get("id") == step.id for entry in answer.get("policies") or []):
                raise Refusal("precondition", "ILAI: " + self.listed(name, self.label(step.object), answer.get("version")))

    def rest(self, step, obj):
        """The keyed digest of everything in `obj` but the declared paths and what the portal fills in (F8)."""
        view = self.view(step.kind, obj)
        for field, op, key, value in step.ops:
            if field.portal is not None:
                field.erase(view, key)
            for path in field.fill_paths:
                path.erase(view, key)
        return keyed(self.key, view)

    def full(self, kind, obj):
        return keyed(self.key, self.view(kind, obj))

    def row(self, step):
        row = step_receipt(step)
        if step.tag:
            row["tag"] = step.tag
        for field, op, key, value in step.ops:
            before = step.before_values.get((field.name, key), ABSENT)
            if isinstance(field, SubCollection):
                after = key if op == "add" else ABSENT
            else:
                after = ABSENT if op == "remove" else value if op == "create" else field.get(step.desired, key)
            entry = {"field": field.name, "key": key, "before": self.shown(field, before),
                     "after": self.shown(field, after)}
            if (field.name, key) in step.op_members:  # (R27: the one member a whole-object replace changes)
                entry["member"] = step.op_members[(field.name, key)]
            row["fields"].append(entry)
        if step.references:
            row["repointed"] = [{"kind": reference.kind, "id": reference.id, "state": "planned"}
                                for reference, _ in step.references]
        if step.members:
            row["members"] = [{"field": m["field"], "key": m["key"], "op": m["op"], "state": "planned"}
                              for m in step.members]
        return row

    def shown(self, field, value):
        if field.secret is not None:
            return {"secret": "unset" if value in (ABSENT, None, "") else "set"}
        if value is ABSENT:
            return None
        if field.publish == "digest":
            return {"digest": keyed(self.key, value)[:16]}
        return _redacted(self.host, field.show(value))

    def private(self, step):
        """A step's part of the private restore record: everything restore and check need, secrets included."""
        return {"kind": step.kind.name, "op": step.op, "object": step.object, "device": step.device, "id": step.id,
                "current": step.current, "desired": step.desired, "rest": step.rest, "tag": step.tag,
                "before_ids": step.before_ids, "floor": step.floor, "affected": step.affected, "noop": step.noop,
                "ops": [[field.name, op, key, _box(value)] for field, op, key, value in step.ops],
                "originals": [[name, key, _box(value)] for (name, key), value in step.originals.items()],
                "references": [{"kind": r.kind, "id": r.id, "current": current} for r, current in step.references],
                "members": [dict(m, value=_box(m["value"])) for m in step.members],
                "member_lists": step.member_lists, "memo": step.memo, "state": "planned", "unpatched": False}

    def dispatch(self, step):
        """§2.5: dispatching, synced; one request for each write (a sub-collection member's first, then the object's);
        then classified. Nothing is sent once the transaction quarantined."""
        kind, ctx = step.kind, self.ctx
        if self.quarantined:
            raise Conflict("QUARANTINED", self.receipt.get("quarantine") or WITHHELD)
        if step.noop and not step.members:
            step.version = step.current.get("modified_at")
            self.state(step, "acknowledged")
            return
        if step.op != "create":
            fresh = kind.read(ctx, step.id)
            if fresh is None or self.full(kind, fresh) != self.full(kind, step.current) or any(
                    self.members_view(step, name, self.member_list(step, kind.fields[name])) != self.members_view(
                        step, name, listing) for name, listing in step.member_lists.items()):
                raise Conflict("CONFLICT", "ILAI: %s %s changed after its snapshot; nothing was sent for it" % (
                    kind.name, step.id))
        else:
            step.started_at = self.record["steps"][str(step.n)]["started_at"] = _now()
        planned = kind.delete_plan(ctx, step) if step.op == "delete" else None
        if planned is None:  # (a delete plan's writes are REST)
            declared_write(kind, {"delete": "delete", "create": "create"}.get(step.op, "update"))
        elif not kind.resources:
            raise Refusal("shape", "ILAI: %s objects have no REST collection for a delete plan's writes; nothing was "
                                   "sent" % kind.name)
        if step.op == "delete" or (step.noop and step.members):
            step.floors = self.site_floors(step)  # (a delete's, or a step of members only, whose object may not move)
            unread = sorted(name for name, floor in (step.floors or {}).items() if floor is None)
            if unread:
                raise Refusal("precondition", "ILAI: gateway %s's active configuration could not be read before the "
                                              "write, so its delivery could not be proved; nothing was sent (reason: "
                                              "%s)" % (
                                                  self.label(unread[0]), reason_text(
                                                      *(self._unreadable.get(unread[0]) or ("malformed", None)))))
        self.state(step, "dispatching")
        for member, row in zip(step.members, step.receipt.get("members", [])):
            self.member_write(step, member, row)
        if step.op == "delete":
            if planned is not None:
                return self.run_plan(step, planned, "change")
            reply = self.send(kind, "delete", step.id, None)
        elif step.op == "create":
            reply = self.send(kind, "create", None, step.desired)
        elif step.noop:  # (members only: the object read again, never the version from before the writes)
            step.version = self.member_version(step, step.current)
            self.state(step, "acknowledged")
            return
        else:
            reply = self.send(kind, "update", step.id, kind.body(ctx, step.current, step.desired))
        self.classify(step, reply)
        if step.op == "create":
            self.delete_right(step)  # (P1-B: its restore deletes it, with the right the new object itself carries)

    def member_version(self, step, before):
        """§2.6 for a step whose writes were its members only (its object not patched): the object read again after
        them. Its version (the kind's member_version, by default modified_at) when that moved past `before`'s; else
        None, and the step's floors prove its delivery (a configuration newer than each gateway had just before the
        writes), as for a delete."""
        try:
            fresh = step.kind.read(self.ctx, step.id)
        except (ValueError, OSError):
            fresh = None
        name = getattr(step.kind, "member_version", None) or "modified_at"
        new, old = (fresh or {}).get(name), (before or {}).get(name)
        if isinstance(new, str) and _instant(new) and isinstance(old, str) and not at_or_after(old, new):
            return new
        return None  # (no version it moved from, or none it moved to)

    def members_only(self, step):
        """Whether the step's writes are (or its restore's are) its sub-collection members only."""
        return step.op == "replace" and bool(step.members) and bool(step.noop or getattr(step, "unpatched", False))

    def send(self, kind, op, ident, body):
        """One write of `op` ("update", "create" or "delete") on an object of `kind`: through the kind's declared
        GraphQL mutation when it has one for the op, else REST v2 (PATCH, POST, DELETE). Exactly one request. A GraphQL
        answer is taken as the object read back by its id (the mutation selects little)."""
        try:
            write = declared_write(kind, op)
        except Refusal as refusal:  # (a restore the engine may not send: the operator's, so quarantine)
            raise Conflict("GRAPHQL", str(refusal)) from None
        if write is None:
            method = {"update": "PATCH", "create": "POST", "delete": "DELETE"}[op]
            path = self.resource(kind) if op == "create" else "%s/%s" % (self.resource(kind), ident)
            reply = self.api.write(method, path, body, credential=kind.credential)
        else:
            reply = self.api.mutate(write, kind.graphql_variables(self.ctx, op, ident, body), op,
                                    credential=kind.credential)
            if reply.error is None and reply.status == 200 and op != "delete":
                answer, found = reply.data, write.answer_id(reply.data)
                try:
                    obj = kind.read(self.ctx, found) if isinstance(found, str) else None
                except ValueError:
                    obj = None
                reply = Reply(200, obj) if isinstance(obj, dict) and obj.get("id") == found else Reply(
                    error="read-back")
                if reply.error is None and op == "create":
                    reply.answer = {name: copy.deepcopy(answer[name]) for name in write.members if name in answer
                                    and (name not in obj or canonical(obj[name]) != canonical(answer[name]))}
        if isinstance(ident or (reply.data if isinstance(reply.data, dict) else {}).get("id"), str):
            self.wrote(kind, ident or reply.data["id"])
        return reply

    def wrote(self, kind, ident):
        self.written["%s/%s" % (kind.name, ident)] = time.time()

    def pace(self, kind, ident):
        """At least REPOINT_SPACING s since this transaction last wrote the object (re-point writes, §2.7)."""
        last = self.written.get("%s/%s" % (kind.name, ident))
        if last is not None:
            gap = last + REPOINT_SPACING - time.time()
            if gap > 0:
                time.sleep(gap)

    def member_write(self, step, member, row):
        """One sub-collection write: its row "dispatching", synced; one POST or DELETE; classified like a REST write
        (a refusal whose listing is unchanged is rejected; anything else unknown)."""
        field, kind = step.kind.fields[member["field"]], step.kind
        row["state"] = "dispatching"
        self.save()
        base = "%s/%s/%s" % (self.resource(kind), step.id, field.sub_path)
        if member["op"] == "add":
            value = None if member["value"] is ABSENT else member["value"]
            reply = self.api.write("POST", base, field.body(self.ctx, step, member["key"], value),
                                   credential=kind.credential)
            ok = (reply.error is None and reply.status in (200, 201) and isinstance(reply.data, dict)
                  and isinstance(reply.data.get(field.member_id), str))
        else:
            reply = self.api.write("DELETE", "%s/%s" % (base, member["before"][field.member_id]), None,
                                   credential=kind.credential)
            ok = reply.error is None and reply.status in (200, 204)
        self.wrote(kind, step.id)
        if ok:
            row["state"] = "acknowledged"
            if member["op"] == "add":
                row["id"] = reply.data[field.member_id]
            self.save()
            return
        done = any(r.get("state") == "acknowledged" for r in step.receipt.get("members", []))
        if reply.error is None and reply.status in REJECTED:
            declared = [m["key"] for m in step.members if m["field"] == field.name]
            try:  # (unapplied: the refused member as it was, and the members this step does not name unchanged)
                listing = self.member_list(step, field)
                unchanged = (field.member(listing, member["key"]) is ABSENT) == (member["op"] == "add") and (
                    self.members_view(step, field.name, listing, declared)
                    == self.members_view(step, field.name, step.member_lists[field.name], declared))
            except ValueError:
                unchanged = False
            if unchanged:
                row["state"] = "rejected"
                if not done:
                    self.state(step, "rejected")
                    raise Refusal("rejected", "ILAI: the portal refused step %d (%s %s %s %s, status %d); nothing "
                                  "of it was applied" % (step.n, step.kind.name, self.label(step.object), field.name,
                                                         self.label(member["key"]), reply.status))
                self.unpatch(step)  # (its PATCH is never sent: only its member writes are put back)
                raise Refusal("rejected", "ILAI: the portal refused step %d (%s %s %s %s, status %d); its member "
                              "writes before it are put back" % (step.n, step.kind.name, self.label(step.object),
                                                                 field.name, self.label(member["key"]), reply.status))
        row["state"] = "unknown"
        self.state(step, "unknown")
        raise Unknown("ILAI: step %d (%s %s) member write %s %s has an unknown outcome; it was not sent again" % (
            step.n, kind.name, step.id, field.name, self.label(member["key"])))

    def members_view(self, step, name, listing, ignore=()):
        """A keyed digest of a sub-collection's members by their match attribute, without volatile members and ids,
        leaving out the members named by `ignore`."""
        field = step.kind.fields[name]
        rows = sorted(canonical(_mapped({k: v for k, v in m.items() if k != field.member_id
                                         and not k.startswith(("created_", "modified_"))}, self.reverse_ids()))
                      for m in listing if isinstance(m, dict) and m.get(field.match) not in ignore)
        return keyed(self.key, rows)

    def run_plan(self, step, plan, phase):
        """A multi-write delete (Kind.delete_plan): each write journalled in the step's "plan" rows and sent once, each
        wait polled until its predicate holds. A write without its answer, or a wait that times out, is unknown."""
        if (not isinstance(plan, list) or not plan or not all(isinstance(item, (PlanWrite, PlanWait)) for item in plan)
                or not isinstance(plan[-1], PlanWrite) or plan[-1].method != "DELETE" or not step.kind.resources):
            raise Unknown("ILAI: step %d (%s %s): its kind's delete plan does not end in the DELETE; nothing more was "
                          "sent" % (step.n, step.kind.name, step.id))
        for index, item in enumerate(plan, 1):
            try:
                item.check("delete plan item %d" % index)
            except ValueError:
                raise Unknown("ILAI: step %d (%s %s): delete plan item %d is out of shape" % (
                    step.n, step.kind.name, step.id, index)) from None
        rows = step.receipt["plan"] = [{"n": index, "phase": phase, "do": item.method if isinstance(
            item, PlanWrite) else "wait", "state": "planned"} for index, item in enumerate(plan, 1)]
        self.save()
        base = "%s/%s" % (self.resource(step.kind), step.id)
        for index, (item, row) in enumerate(zip(plan, rows)):
            if isinstance(item, PlanWait):
                row["state"] = "waiting"
                self.save()
                deadline = time.monotonic() + item.seconds
                while True:
                    try:
                        held = item.predicate(self.ctx, step) is True
                    except (ValueError, OSError):  # (an unreadable state is inconclusive)
                        held = False
                    if held:
                        break
                    if time.monotonic() + DELIVERY_POLL > deadline:
                        row["state"] = "timed-out"
                        self.state(step, "unknown")
                        raise Unknown("ILAI: step %d (%s %s): wait %d of its delete plan timed out" % (
                            step.n, step.kind.name, step.id, row["n"]))
                    time.sleep(DELIVERY_POLL)
                row["state"] = "done"
                self.save()
                continue
            row["state"] = "dispatching"
            self.save()
            reply = self.api.write(item.method, base + ("/" + item.path if item.path else ""), item.body,
                                   credential=step.kind.credential)
            self.wrote(step.kind, step.id)
            if reply.error is None and 200 <= reply.status < 300:
                row["state"] = "acknowledged"
                self.save()
                continue
            if (phase == "change" and index == 0 and reply.error is None and reply.status in REJECTED
                    and self.unapplied(step)):
                row["state"] = "rejected"
                return self.rejected(step, reply.status)
            row["state"] = "unknown"
            self.state(step, "unknown")
            raise Unknown("ILAI: step %d (%s %s): write %d of its delete plan has an unknown outcome; it was not sent "
                          "again" % (step.n, step.kind.name, step.id, row["n"]))
        if phase == "change":
            self.acknowledged(step, None)

    def classify(self, step, reply):
        """acknowledged, rejected (a refusal whose read-back equals the snapshot) or unknown (§2.5, the 429 rule)."""
        kind, data, ok = step.kind, reply.data, reply.error is None
        if step.op == "create":
            if ok and reply.status in (200, 201) and isinstance(data, dict) and isinstance(data.get("id"), str) \
                    and kind.owned(data, step.tag) and self.holds(step, data):
                return self.acknowledged(step, data, reply.answer)
            found = self.lookup(step)  # the unknown-create lookup: one read of the kind's list
            if isinstance(found, dict):
                self.acknowledged(step, found)
                raise Refusal("unknown-create", "ILAI: step %d (%s %s) had no clear answer; the object with its tag "
                              "was found and is put back" % (step.n, kind.name, step.tag))
            if found is None and ok and reply.status in REJECTED:
                return self.rejected(step, reply.status)
        elif ok and step.op == "replace" and reply.status == 200 and self.answer_holds(step, data):
            return self.acknowledged(step, data)
        elif ok and step.op == "delete" and reply.status in (200, 204):
            return self.acknowledged(step, None)
        elif ok and reply.status in REJECTED and self.unapplied(step):
            return self.rejected(step, reply.status)
        self.state(step, "unknown")
        raise Unknown("ILAI: step %d (%s %s) has an unknown outcome (%s); it was not sent again" % (
            step.n, kind.name, step.id or step.tag, reply.error or "status %s" % reply.status))

    def holds(self, step, obj):
        return all(_same(field.get(obj, key), field.get(step.desired, key)) for field, _, key, _ in step.ops
                   if _visible(field))

    def answer_holds(self, step, data):
        if not isinstance(data, dict) or data.get("id") != step.id or not self.holds(step, data):
            return False
        before, after = step.current.get("modified_at"), data.get("modified_at")
        return isinstance(after, str) and (before is None or (at_or_after(after, before) and after != before))

    def unapplied(self, step):
        """The object still holds exactly its pre-write state (a refusal's read-back, the 429 rule)."""
        try:
            current = step.kind.read(self.ctx, step.id)
        except (ValueError, Refusal):
            return False
        return current is not None and self.full(step.kind, current) == self.full(step.kind, step.current)

    def lookup(self, step):
        """The object with this step's tag, absent before and created after started_at, by the portal's own clock (no
        earlier than the newest time the portal showed before the write); None if there is none, False if the list
        could not be read, or shows more than one, or one whose creation time does not place it after the write
        (missing, unreadable or earlier): a tagged object absent before is never taken as none (§2.5)."""
        try:
            listing = step.kind.list(self.ctx)
        except (ValueError, Refusal):
            return False
        tagged = [item for item in listing if step.kind.owned(item, step.tag) and isinstance(item.get("id"), str)
                  and item["id"] not in (step.before_ids or ())]
        found = [item for item in tagged if step.floor is None or at_or_after(item.get("created_at") or "", step.floor)]
        return found[0] if len(tagged) == 1 and len(found) == 1 else (False if tagged else None)

    def acknowledged(self, step, data, answer=None):
        """`answer`: a GraphQL create's answer-only members (a token's secret), kept in step.created and the private
        record, scanned for, never published."""
        saved = self.record["steps"][str(step.n)]
        if step.op == "create":
            for value in _leaves(answer or {}):
                remember(self.host, value)
            step.id, step.created = data["id"], dict(data, **(answer or {}))
            step.receipt.update(id=data["id"], created_id=data["id"])
            self.ctx.created[(step.kind.name, step.object)] = {"id": data["id"], "name": data.get("name"),
                                                               "type": data.get("type")}
            for secret in step.kind.secrets(step.created):
                remember(self.host, secret)
            saved["created"], saved["answer"] = step.created, sorted(answer or {})
        step.version = data.get("modified_at") if isinstance(data, dict) else None
        self.state(step, "acknowledged")

    def rejected(self, step, status):
        """A refused write whose read-back equals the snapshot. A step whose member writes went out before its PATCH
        stays acknowledged, flagged "patch": "not applied": restore puts back those member writes, never the PATCH."""
        if any(row.get("state") == "acknowledged" for row in step.receipt.get("members", [])):
            self.unpatch(step)
            raise Refusal("rejected", "ILAI: the portal refused the PATCH of step %d (%s %s, status %d); its member "
                          "writes are put back" % (step.n, step.kind.name, self.label(step.object), status))
        self.state(step, "rejected")
        raise Refusal("rejected", "ILAI: the portal refused step %d (%s %s, status %d); nothing of it was applied" % (
            step.n, step.kind.name, self.label(step.object), status))

    def unpatch(self, step):
        """A patch step whose member writes are known but whose PATCH was not applied (refused with the object
        unchanged, or never sent): acknowledged, so that restore puts back the member writes, and only those."""
        step.unpatched = True
        if not step.noop:
            step.receipt["patch"] = "not applied"
        self.state(step, "acknowledged")

    def read_back(self, step):
        """§2.6 on the portal: an independent GET shows the declared fields and the rest digest unchanged; a listing
        shows each declared member added or removed and the others unchanged."""
        kind, ctx = step.kind, self.ctx
        try:
            current = kind.read(ctx, step.id)
            listed = step.op == "delete" and any(item.get("id") == step.id for item in kind.list(ctx))
            lists = {name: self.member_list(step, kind.fields[name]) for name in step.member_lists}
        except ValueError:
            raise Unknown("ILAI: step %d (%s %s) could not be read back" % (step.n, kind.name, step.id)) from None
        if step.op == "delete":
            if current is not None or listed:
                raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s is still there after its delete" % (kind.name, step.id))
            return
        if current is None:
            raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s is gone after the write" % (kind.name, step.id))
        if not self.holds(step, current):
            raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s does not show the declared values" % (kind.name, step.id))
        if step.op == "create":
            step.created_digest = self.full(kind, current)
        elif self.rest(step, current) != step.rest:
            raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s changed beyond its declared fields" % (kind.name, step.id))
        for name, listing in lists.items():
            field = kind.fields[name]
            declared = [m["key"] for m in step.members if m["field"] == name]
            for member in step.members:
                if member["field"] == name and (field.member(listing, member["key"]) is ABSENT) == (
                        member["op"] == "add"):
                    raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s does not show its %s %s %s" % (
                        kind.name, step.id, field.name, self.label(member["key"]),
                        "added" if member["op"] == "add" else "removed"))
            if self.members_view(step, name, listing, declared) != self.members_view(
                    step, name, step.member_lists[name], declared):
                raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s's other %s changed" % (kind.name, step.id, name))

    def side_effects(self):
        """The tenant after the write: what the transaction did not touch is as it was (§2.6, T7)."""
        try:
            now = self.fingerprint()
        except Refusal:
            raise Unknown("ILAI: the tenant's objects could not be read after the write") from None
        touched = {step.id for step in self.steps if step.id} | {r.id for step in self.steps for r, _ in step.references}
        for collection in sorted(set(now) | set(self.before["objects"])):
            before, after = self.before["objects"].get(collection, {}), now.get(collection, {})
            for ident in sorted((set(before) | set(after)) - touched):
                if before.get(ident) != after.get(ident):
                    raise Conflict("PORTAL_SIDE_EFFECT", "ILAI: %s %s changed outside the transaction" % (
                        collection.rsplit("/", 1)[-1], ident))

    # ---- delivery (§2.6) ----
    def gateway_read(self, name, paths):
        """A leased gateway's single active configuration over the private SSH path, through the fixed GATEWAY_READ:
        {"name", "version", "policies", "values"}; values[i] is every node paths[i] selects. A read that is not usable
        raises with WHY, in one fixed word (GATEWAY_READ_REASONS, runner 26): the read's own markers say which, and
        never the gateway's text, a path or a version. A configuration that names another site is the Conflict it
        always was."""
        host = self.host
        spec = [[path.spec(), key] for path, key in paths]
        command = host._private_config_choice(host._shell(["jq", "-ces", "--argjson", "spec", json.dumps(spec),
                                                           GATEWAY_READ]) + ' "$config"', "ILAI_PORTAL_CONFIG_OK")
        try:
            with host._gateway_commands(self.gateways[name]) as connection:
                raw, status = host._private_config_read(connection, command, 15)
        except InterruptedError:
            raise  # (a stop is a stop: never a read that did not come back)
        except Exception as error:  # (the private path's own failures: its refusal, a transport's OSError)
            raise self.unreadable(name, *gateway_read_reason(error)) from None
        reason, found = _read_problem(raw, status)
        if reason is not None:
            raise self.unreadable(name, reason)
        answer = json.loads(found)  # (the one line _read_problem accepted)
        # (a gateway with no policy attached has no activated_policies at all -- infcfg's Policy is omitempty -- and the
        # read answers null for it: that is no policy, as gateway_holds reads it, never an unreadable configuration;
        # a member that is there and is not a list is still no answer)
        if isinstance(answer, dict) and "policies" in answer and answer["policies"] is None:
            answer["policies"] = []
        if (not isinstance(answer, dict) or not isinstance(answer.get("values"), list)
                or len(answer["values"]) != len(paths) or not isinstance(answer.get("policies"), list)
                or not all(isinstance(nodes, list) for nodes in answer["values"])):
            raise self.unreadable(name, "malformed")
        if answer.get("name") != name:
            raise Conflict("CONFLICT", "ILAI: gateway %s's active configuration names another site" % self.label(name))
        self._unreadable.pop(name, None)
        return answer

    def unreadable(self, name, reason, detail=None):
        """The read that is not an answer, as this engine raises it: GatewayReadUnknown, whose message says the fixed
        reason (and a class name, for the private path's own failure) and nothing of the gateway. The reason is kept
        per gateway, so that a caller which only sees a None -- a floor -- can still say why."""
        self._unreadable[name] = (reason, detail)
        return GatewayReadUnknown(reason, "ILAI: gateway %s's active configuration could not be read (reason: %s)" % (
            self.label(name), reason_text(reason, detail)), detail)

    def deliver(self, steps):
        """§2.6 delivery for steps applied with deliver=False (a sequence's "wait: delivered"): returns once every step
        is delivered, or leaves the ones that were not (the 300 s passed, a gateway reported the version failed, a
        secret's proof or the kind's check did not hold) acknowledged, with the ILAI: line in the receipt's errors.
        Raises only Unknown or Conflict (the testbed then quarantines)."""
        try:
            self._deliver(list(steps), "change")
        except Refusal as refusal:  # (nothing is put back here: restore() does that)
            self.error(str(refusal) + "; it stays applied until it is restored")
            self.save()

    def _deliver(self, steps, phase="change"):
        """Poll every gateway each step reaches, every 15 s for at most 300 s, until it shows the step's values and the
        version proof holds; a version the gateway reports failed puts the change back at once (§2.6). An unreadable
        read is inconclusive, never evidence of absence."""
        want = "acknowledged" if phase == "change" else "restore_acknowledged"
        pending = [step for step in steps if step.receipt["state"] == want]
        deadline = time.monotonic() + DELIVERY_WAIT
        while True:
            for step in list(pending):
                if self.delivered(step, phase):
                    pending.remove(step)
                    self.proved(step, phase)
            if not pending:
                return
            for step in pending:
                self.rolled_back(step, phase)
            if time.monotonic() + DELIVERY_POLL > deadline:
                names = ", ".join(str(step.n) for step in pending)
                why = self.why(pending, phase)
                if phase == "change":
                    raise Refusal("undelivered", "ILAI: the gateways did not show step %s within %d s%s"
                                  % (names, DELIVERY_WAIT, why))
                raise Conflict("UNDELIVERED", "ILAI: the gateways did not show the restore of step %s within %d s%s"
                               % (names, DELIVERY_WAIT, why))
            time.sleep(DELIVERY_POLL)

    def why(self, steps, phase):
        """"; <reason>" for each different reason the last poll of these steps gave (what it found, in plain words: a
        gateway that still lists a policy, a policy no gateway holds), or "". The reasons name gateways and policies
        through label(), and a configuration version only when it parses: nothing the gateway or the portal wrote."""
        found = []
        for step in steps:
            reason = self._why.get((step.n, phase))
            if reason and reason not in found:
                found.append(reason)
        return "".join("; " + reason for reason in found)

    def listed(self, name, policy, version):
        """The reason of a gateway that lists a policy it must not: its name, the policy's, the configuration version
        its active configuration has (when that is an instant: the gateway's own text is never published)."""
        shown = version if isinstance(version, str) and _instant(version) is not None else "unknown"
        return "gateway %s still lists policy %s after its config version %s" % (self.label(name), policy, shown)

    def behind(self, name, policy, version):
        """The reason of a gateway that lists a policy it must not, on a configuration older than the step's: not yet
        evidence that it keeps the policy, for it may not have fetched the write (R-FIX12 P3-2). Its name, the
        policy's, and the version it has, as listed() gives it."""
        shown = version if isinstance(version, str) and _instant(version) is not None else "unknown"
        return ("gateway %s lists policy %s on config version %s, which is before this step's (version too low)"
                % (self.label(name), policy, shown))

    def expected(self, step, phase):
        """[(field, key, the value the gateway path must show, or ABSENT)] for the step's gateway-visible fields."""
        rows = []
        for field, op, key, value in step.ops:
            if isinstance(field, SubCollection) and field.gateway is not None:  # (the gateway's copy of the member)
                rows.append((field, key, PRESENT if (op == "add") == (phase == "change") else ABSENT))
                continue
            if field.gateway is None or isinstance(field, SubCollection):
                continue
            if step.op == "create":
                target = ABSENT if phase == "restore" else value
            elif field.secret is not None:
                target = step.originals.get((field.name, key), ABSENT) if phase == "restore" else value
            else:
                target = field.get(step.current if phase == "restore" else step.desired, key)
                target = _mapped(target, self.ids) if phase == "restore" else target
            rows.append((field, key, target if target is ABSENT else field.expect(self.ctx, step, key, target)))
        return rows

    def strength(self, step):
        """The strongest delivery proof the step needs: its fields' proofs, and the kind's for a create or delete. A
        step whose PATCH was not applied changed only its members: their proofs alone."""
        modes = {field.proof for field, _, _, _ in step.ops if field.secret is None
                 and (not getattr(step, "unpatched", False) or isinstance(field, SubCollection))}
        if step.op != "replace" or not modes:
            modes.add(step.kind.delivery)
        return max(_STRENGTH.get(mode, 0) for mode in modes)

    def site_floors(self, step):
        """§2.6 for a site-strength step with no object version: a delete's change, a created object's removal. Read
        just before the write: each affected gateway's active configuration version, raised to the newest version
        this transaction's writes have given so far (so that a configuration made for an earlier write cannot count).
        Delivery then needs a configuration strictly newer than that on each: one the portal made after this write.
        None for another strength; a gateway that cannot be read gets None, and the step cannot be proved."""
        if step.kind.delivery is None or self.strength(step) != _STRENGTH["site"]:
            return None
        known = [v for other in self.steps for v in (other.version, other.restore_version) if isinstance(v, str)]
        floors = {}
        for name in step.affected or ([step.device] if step.device else []):
            reason = ("no-version", None)
            try:
                version = self.gateway_read(name, [])["version"]
            except (ValueError, OSError, self.host._RunnerRefusal) as error:
                version, reason = None, gateway_read_reason(error)
            floors[name] = _latest([version] + known) if isinstance(version, str) and _instant(version) else None
            if floors[name] is None:  # (why this floor could not be made: the read's reason, or a version that is none)
                self._unreadable[name] = reason
            else:
                self._unreadable.pop(name, None)
        return floors

    def delivered(self, step, phase):
        if step.kind.delivery is None:
            return True  # (the kind never reaches a gateway: the portal read-back is the proof)
        version = step.version if phase == "change" else step.restore_version
        rows = self.expected(step, phase)
        strength = self.strength(step)
        ident = self.ids.get(step.id, step.id) if phase == "restore" else step.id
        gone = step.op == "delete" if phase == "change" else step.op == "create"
        names = step.affected or ([step.device] if step.device else [])
        key = (step.n, phase)
        where = "step %d%s" % (step.n, "" if phase == "change" else " restore")
        self._why.pop(key, None)
        holders, portal_only = None, False
        if strength == _STRENGTH["policy"] and not gone:
            # (R-FIX10a: the policy is shown on the gateways assigned it now, the change's assignments or the restored
            # ones. R-FIX11 P2-1: every affected gateway stays in the proof, and one not assigned it must not list it)
            try:
                holders = step.kind.holders(self.ctx, ident)
            except ValueError:  # (NoAnswer too: the portal's assignments unread, inconclusive)
                _LOG.info("ILAI: delivery poll: %s: assignments unread", where)
                self._why[key] = "the portal's assignments of policy %s could not be read" % self.label(step.object)
                return False
            if holders is not None:
                holders = set(holders)
                if holders - set(names):
                    # (R-FIX12 P3-3: a write the plan did not know of, an earlier step of the batch, reached a gateway
                    # the proof does not read: the step is not proved, whatever the gateways it does read show)
                    _LOG.info("ILAI: delivery poll: %s: a holder outside the planned set", where)
                    self._why[key] = "a gateway outside the planned set holds policy %s" % self.label(step.object)
                    return False
                # (a change that reaches no gateway shows on none. A restore proves the gateways as they were, and a
                # created policy has nothing assigned yet: its proof is the portal's read-back. R25 (A39): the same
                # holds for a change to a policy no gateway of the LEASE is assigned yet -- nothing on a gateway can
                # show it, so the step is proved on the portal's read-back alone and the receipt says no gateway showed
                # it. It is never called gateway delivery, and the restore's own proof is unchanged. P1-1: the negative
                # proof is not dropped with it -- every gateway of the lease is read and must not list the policy (a hub
                # in the policy's own list, a gateway a stale push left holding it, one that cannot answer: none of
                # them is "no gateway holds it").)
                if phase == "change" and step.op == "replace" and not step.noop and not holders & set(names):
                    _LOG.info("ILAI: delivery poll: %s: no gateway holds it (portal only)", where)
                    names, portal_only = sorted(self.gateways), True
                    self.notice("step %d (%s %s) is proved on the portal's read-back alone: no gateway this lease "
                                "holds is assigned it, so none shows the change" % (
                                    step.n, step.kind.name, self.label(step.object)))
        seen = None
        for name in names:
            outcome, shown, held, reason = self.delivered_on(step, phase, name, rows, strength, version, ident, gone,
                                                             holders)
            _LOG.info("ILAI: delivery poll: %s, gateway %s: %s", where, self.label(name), outcome)
            if outcome != "shown":
                if outcome == "overridden":
                    self.overridden(step, phase, name, *held)  # (raises: no later poll can show the field)
                if held is not None:
                    self._why[key] = (self.listed if outcome == "mismatch" else self.behind)(name, *held)
                elif outcome == "unreadable":
                    # (a gateway that did not answer is a proof that did not hold, and the reason names it: with the
                    # negative proof made on every gateway of the lease, "no gateway holds it" is never said of one
                    # that could not be read. Runner 26: the reason is one fixed word, never the gateway's text)
                    self._why[key] = "gateway %s's active configuration could not be read (reason: %s)" % (
                        self.label(name), reason_text(*reason))
                return False
            seen = seen if shown is ABSENT else shown
        if phase == "change":  # (the receipt keeps the change's own delivery; "restored" says the restore's held)
            # (review 4, P2-7: with no gateway row and an object proof, nothing was shown on a gateway; proved()
            # names the gateways a proof or the kind's own check read, if any)
            shown = rows or strength != _STRENGTH["object"]
            # (a gateway that must not list the policy shows nothing of it: only the others are its devices)
            reached = [] if portal_only else [name for name in names if holders is None or name in holders]
            step.receipt["delivered"] = {"devices": sorted(reached) if shown else [], "version": seen or version}
        return True

    def delivered_on(self, step, phase, name, rows, strength, version, ident, gone, holders):
        """One gateway's poll for delivered(): (outcome, the version it showed or ABSENT, what it lists that it must not
        or None, and the reason of an unreadable read or None). The outcome is one fixed word: "shown", "unreadable",
        "mismatch" (a value, or a policy it must not list: the third member is then that policy's label and the
        gateway's configuration version), "overridden" (a site-strength step whose field still differs on a
        configuration at or after the step's, so the gateway derives it from another setting: the third member is the
        field, its key and that configuration version, and the step fails at once), "version too low" (a configuration
        or policy older than the write; the third member is the same when the gateway lists a policy it must not, on a
        configuration older than the step's), or "policy missing". The fourth member is the reason of an unreadable
        read, a (reason, detail) of GATEWAY_READ_REASONS (runner 26) or None, never the gateway's text."""
        try:
            answer = self.gateway_read(name, [(field.gateway, key) for field, key, _ in rows])
        except (ValueError, OSError, self.host._RunnerRefusal) as error:
            return "unreadable", ABSENT, None, gateway_read_reason(error)
        differs = None
        for (field, key, target), nodes in zip(rows, answer["values"]):
            if target is ABSENT:
                if nodes:
                    differs = (field, key)
                    break
            elif target is PRESENT:
                if len(nodes) != 1:
                    differs = (field, key)
                    break
            elif len(nodes) != 1 or keyed(self.key, nodes[0]) != keyed(self.key, target):
                differs = (field, key)
                break
        shown = answer.get("version") or ""
        if differs is not None:
            # (R27, BWAN-22753: a gateway that has the configuration this write made -- a version at or after the
            # step's -- and still shows another value derives that field from another setting, so no later poll will
            # show it. It fails the step now, not after the delivery wait; one still behind keeps polling, as it did)
            if strength == _STRENGTH["site"] and isinstance(version, str) and at_or_after(shown, version):
                return "overridden", ABSENT, differs + (shown,), None
            return "mismatch", ABSENT, None, None
        if strength == _STRENGTH["site"]:
            if version is None:  # (a delete, a removal, or members only: a configuration newer than its floor)
                floor = (step.floors or {}).get(name) if gone or self.members_only(step) else None
                if floor is None or not at_or_after(shown, floor) or at_or_after(floor, shown):
                    return "version too low", ABSENT, None, None
            elif not at_or_after(shown, version):
                return "version too low", ABSENT, None, None
            # (R-FIX11 P2-1: a policy the step took off this gateway is gone from its active configuration too, once it
            # has the configuration: one that stays is BWAN-22358)
            try:
                taken = step.kind.unlisted(self.ctx, step, phase, name)
            except (ValueError, KeyError, TypeError, AttributeError):  # (a kind that cannot say: not shown)
                return "unreadable", ABSENT, None, ("malformed", None)  # (its own read is not the shape it needs)
            for entry in answer["policies"]:
                if isinstance(entry, dict) and isinstance(entry.get("id"), str) and entry["id"] in taken:
                    return "mismatch", ABSENT, (self.label(taken[entry["id"]] or "?"), answer.get("version")), None
            return "shown", answer.get("version"), None, None
        if strength == _STRENGTH["policy"]:
            entry = [p for p in answer["policies"] if isinstance(p, dict) and p.get("id") == ident]
            if gone or (holders is not None and name not in holders):
                # (nothing of the policy may be on the gateway: it is deleted, or no segment of it is assigned it)
                if entry:
                    held = (self.label(step.object), answer.get("version"))
                    if version is not None and not at_or_after(answer.get("version") or "", version):
                        return "version too low", ABSENT, held, None  # (R-FIX12 P3-2: not stale before it has the write)
                    return "mismatch", ABSENT, held, None
                return "shown", ABSENT, None, None
            if not entry:
                return "policy missing", ABSENT, None, None
            if len(entry) != 1:
                return "mismatch", ABSENT, None, None
            if not at_or_after(entry[0].get("nddb_modified") or "", version or ""):
                return "version too low", ABSENT, None, None
            return "shown", entry[0].get("nddb_modified"), None, None
        return "shown", ABSENT, None, None

    def shown_by_kind(self, name):
        """Note a gateway on which a kind's proof or own check read the changed value itself (Context.shown), while
        its step's proofs and own check run (proved). Review 5, P2-C: any read counted before, so a liveness read (a
        controller's BGP sessions) claimed a field no gateway holds as delivered to every leased gateway."""
        if self._checked is not None and name in self.gateways:
            self._checked.add(name)

    def overridden(self, step, phase, name, field, key, shown):
        """R27 (BWAN-22753): the gateway has the configuration this write made and still shows another value for the
        field, so it derives that field from another setting and no later poll can show it. Said at once, in one fixed
        line naming the gateway, the field and the configuration it has -- never the value it shows: a change is
        refused as undelivered (and put back), and a restore stays unproved, as a restore that cannot be proved does."""
        where = field.name if key is None else "%s %s" % (field.name, self.label(key))
        line = ("the gateway applied configuration %s but shows another value for %s: it derives that field from "
                "another setting" % (shown if isinstance(shown, str) and _instant(shown) is not None else "unknown",
                                     where))
        if phase == "change":
            raise Refusal("undelivered", "ILAI: step %d, gateway %s: %s" % (step.n, self.label(name), line))
        raise Conflict("UNDELIVERED", "ILAI: the restore of step %d, gateway %s: %s" % (
            step.n, self.label(name), line))

    def rolled_back(self, step, phase):
        """F3: a gateway's rollbackErrors.lastFailedVersion equal to this write's version: it did not take it."""
        version = step.version if phase == "change" else step.restore_version
        if step.kind.delivery != "site" or not version:
            return
        for name in step.affected or ([step.device] if step.device else []):
            try:
                gateway = self.api.graphql(ROLLBACK_QUERY, {"id": self.gateway_id(name)}).get("gateway") or {}
            except ValueError:
                continue
            failed = (gateway.get("rollbackErrors") or {}).get("lastFailedVersion")
            if isinstance(failed, str) and at_or_after(failed, version) and at_or_after(version, failed):
                if phase == "change":
                    raise Refusal("undelivered", "ILAI: gateway %s did not take step %d (it reported the version as "
                                  "failed)" % (self.label(name), step.n))
                raise Conflict("UNDELIVERED", "ILAI: gateway %s did not take the restore of step %d" % (
                    self.label(name), step.n))

    def gateway_id(self, name):
        if self._gateway_ids is None:
            self._gateway_ids = {item.get("name"): item.get("id") for item in self.ctx.list(self.gateway_collection())}
        if not isinstance(self._gateway_ids.get(name), str):
            raise ValueError("no portal gateway of that name")
        return self._gateway_ids[name]

    def proved(self, step, phase):
        """After delivery: each secret's proof (§2.14) and the kind's own checks; then the step moves on. A change
        that showed nothing on a gateway (delivered) names the gateways on which its proofs and its kind's check read
        the changed value itself (Context.shown), never one they only read."""
        names = set()
        self._checked = set()
        if not (phase == "restore" and step.op == "create"):  # (a created object's secrets leave with it)
            for field, op, key, value in step.ops:
                if field.secret is None or op == "remove":
                    continue
                if field.proof == "portal-hash":
                    current = step.kind.read(self.ctx, step.id)
                    want = step.originals.get((field.name, key), ABSENT) if phase == "restore" else value
                    got = field.get(current, key) if current is not None else ABSENT
                    absent = (got is ABSENT or got is None, want is ABSENT or want is None)  # (absence first)
                    if current is None or absent[0] != absent[1] or (
                            not absent[0] and keyed(self.key, got) != keyed(self.key, want)):
                        self.fail_proof(step, phase, field)
                elif field.proof != "gateway-hash":
                    if (phase == "restore" and field.secret == "write-only"
                            and step.originals.get((field.name, key), ABSENT) is ABSENT):
                        self.proved_absent(step, field, key)  # (put back to unset: the portal's say, then the kind's)
                        names.add("absent")
                    self._proving = True
                    try:
                        held = step.kind.proof(self.ctx, step, field.proof, phase) is True
                    except _Unsent:  # (check-write sends no proof action: only undo-write's proof, journalled, holds)
                        if step.n not in self.undo_proved:
                            raise Conflict("UNPROVED", "ILAI: step %d's %s proof sends a test message, which only "
                                           "undo-write sends, and undo-write did not prove it: run undo-write again"
                                           % (step.n, field.proof)) from None
                        held = True
                    except (Refusal, Unknown, InterruptedError):
                        raise
                    except Exception:  # (a proof that cannot run, a kind's bug too, did not hold)
                        held = False
                    finally:
                        self._proving = False
                    if not held:
                        self.fail_proof(step, phase, field)
                names.add(field.proof)
        if names:
            step.receipt["proved"] = "+".join(sorted(names))
        try:
            step.kind.check(self.ctx, step, phase)
        except Conflict as error:  # (after a change: put back at once; after a restore: quarantine)
            if phase == "change":
                raise Refusal("check", _line(error, "ILAI: step %d's own check did not hold" % step.n)) from None
            raise
        except (Refusal, Unknown, InterruptedError):
            raise
        except Exception as error:  # (a kind's own bug: its check did not hold; never its message: it may hold a value)
            line = "ILAI: step %d's own check did not hold%s" % (step.n, _failure(error))
            if phase == "change":
                raise Refusal("check", line) from None
            raise Unknown(line) from None
        checked, self._checked = self._checked, None
        if phase == "change" and checked and not step.receipt["delivered"]["devices"]:
            step.receipt["delivered"]["devices"] = sorted(checked)
        self.state(step, "delivered" if phase == "change" else "restored")

    def unset(self, step, obj, field):
        """Whether the kind says definitely (False) that `obj` holds no value of the write-only `field`; True, None or
        a failure to tell are not."""
        try:
            return obj is not None and step.kind.secret_present(obj, field) is False
        except (ValueError, KeyError, TypeError, AttributeError):
            return False

    def proved_absent(self, step, field, key):
        """§2.14 for a write-only secret that was unset and is put back unset (by an explicit null, put_back): a fresh
        read of the object, where the kind's secret_present must say False, and, where the field reaches gateways, a
        fresh read of each that shows no value at its path. True, None, or an object or gateway that cannot be read
        leave the restore unknown: the testbed quarantines. secret_present is the portal's metadata only, so the
        kind's functional proof runs after this too (proved: e.g. each gateway holds what it held before)."""
        try:
            current = step.kind.read(self.ctx, step.id)
        except (ValueError, OSError):
            current = None
        where = None if self.unset(step, current, field) else "the portal"
        if where is None and field.gateway is not None:
            for name in step.affected or ([step.device] if step.device else []):
                try:
                    nodes = self.gateway_read(name, [(field.gateway, key)])["values"][0]
                except (ValueError, OSError, self.host._RunnerRefusal):
                    nodes = None
                if nodes != []:
                    where = "gateway %s" % self.label(name)
                    break
        if where is not None:
            self.state(step, "unknown")
            raise Unknown("ILAI: the restore of the %s of step %d (%s %s) was not proved: %s does not show it unset" % (
                field.name, step.n, step.kind.name, step.id, where))

    def action(self, kind, ident, name):
        """ctx.action: the kind's ProofAction `name` on object `ident`, sent once and only while a functional proof
        runs. The receipt's "actions" records it before it is sent and after it answers; nothing restores it."""
        kind = _REGISTRY.get(kind) if isinstance(kind, str) else kind
        spec = (kind.proof_actions or {}).get(name) if isinstance(kind, Kind) else None
        if spec is None or not self._proving:
            raise Refusal("excluded", "ILAI: %s is no proof action of this kind, or no functional proof is running"
                          % self.label(name))
        if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", ident):
            raise Refusal("shape", "ILAI: a proof action names its object by id")
        if self.checking:
            raise _Unsent()
        row = {"kind": kind.name, "id": ident, "name": name, "state": "sending", "status": None}
        self.receipt.setdefault("actions", []).append(row)
        self.save()
        path = "%s/%s/%s" % (self.resource(kind), ident, spec.path)
        reply = self.api.write(spec.method, path, spec.body if spec.method == "POST" else None,
                               credential=kind.credential)  # (exactly one request, a GET too)
        row.update(state="answered" if reply.error is None else "unknown", status=reply.status)
        self.save()
        if reply.error is not None:
            raise NoAnswer("the proof action did not answer", _reply_reason(reply))
        return reply.status, reply.data

    def fail_proof(self, step, phase, field):
        if phase == "change":
            raise Refusal("undelivered", "ILAI: the %s of step %d (%s %s) was not proved" % (
                field.name, step.n, step.kind.name, step.id))
        raise Conflict("UNPROVED", "ILAI: the restore of the %s of step %d (%s %s) was not proved" % (
            field.name, step.n, step.kind.name, step.id))

    # ---- §2.7 restore ----
    def restore(self, steps=None):
        """Put back, in reverse order, every step that can be (these, or all), and prove each (§2.7). A step that cannot
        be (left dispatching, unknown or restoring, or whose restore fails) quarantines: the others are put back first,
        then the first such error is raised (Unknown or Conflict). Returns True otherwise. A step with an acknowledged
        member write has those writes put back whatever its state: one left unknown still quarantines, and its PATCH
        is never put back."""
        written, failures, objects = [], [], set()
        for step in reversed(list(self.steps if steps is None else steps)):
            state = step.receipt["state"]
            if (step.kind.name, step.id) in objects:  # (a later step's restore of this object is proved first, while
                self._deliver_restore(written, failures)  # its own snapshot is the live state)
                written, objects = [], set()
            if step.op == "create" and self.assignments_of(step.id):
                # R26: an object this transaction assigned to a gateway is removed only after that assignment is put
                # back, delivered and read back on the gateway (GatewayKind.unlisted: its activated_policies no longer
                # list it). The reverse order above already put it back first; this proves it before the delete.
                # R29 (P0-1): the proof is the PERSISTED one, not this call's failure list -- a sequence puts its steps
                # back one at a time (ilai_portal_sequence: txn.restore([step])), and a recovery restores what it
                # finds, so a create's own restore call starts with no failure at all. The assignment's durable state
                # is "restored" only when its inverse was delivered and read back on a gateway configuration at or
                # after the inverse write (Transaction.delivered: version-checked), and it carries that version; short
                # of that the created object stays and the testbed quarantines.
                self._deliver_restore(written, failures)
                written, objects = [], set()
                if failures:  # (the assignment is not proved back: the created object stays, and finish quarantines)
                    continue
                try:
                    proved_back = self.assignments_proved_back(step.id)
                except Exception as error:  # (R30, G1: an unreadable gateway is no proof)
                    line = self.quarantine(_line(error, "ILAI: the created %s %s was not removed%s" % (
                        step.kind.name, self.label(step.id or step.tag), _failure(error))))
                    failures.append(error if isinstance(error, (Unknown, Conflict)) else Unknown(line))
                    continue
                if not proved_back:
                    line = self.quarantine("ILAI: the created %s %s was not removed: an assignment of it is not proved "
                                           "put back and delivered on its gateway" % (
                                               step.kind.name, self.label(step.id or step.tag)))
                    failures.append(Unknown(line))
                    continue
            known = any(row.get("state") == "acknowledged" for row in step.receipt.get("members", []))
            if state in STRANDED or any(row.get("state") in STRANDED for row in step.receipt.get("members", [])):
                line = self.quarantine("ILAI: step %d (%s %s) was left %s; it cannot be put back safely" % (
                    step.n, step.kind.name, step.id or step.tag, state))
                failures.append(Unknown(line))
                if known:  # (its member writes are known: put back, each compared first; the step stays unknown)
                    try:
                        self.restore_members(step)
                    except Exception as error:
                        line = self.quarantine(_line(error, "ILAI: step %d (%s %s)'s members were not put back%s" % (
                            step.n, step.kind.name, step.id, _failure(error))))
                        failures.append(error if isinstance(error, (Unknown, Conflict)) else Unknown(line))
                continue
            if state not in RESTORABLE:
                if not known:
                    continue
                step.unpatched = True  # (not acknowledged: its PATCH was not applied, only its member writes were)
            try:
                self.restore_step(step)
                written.append(step)
                if step.id is not None:
                    objects.add((step.kind.name, step.id))
            except Exception as error:  # (anything else, a kind's TypeError too, is a restore not proved: Unknown)
                line = self.quarantine(_line(error, "ILAI: step %d (%s %s) was not put back%s" % (
                    step.n, step.kind.name, step.id, _failure(error))))
                failures.append(error if isinstance(error, (Unknown, Conflict)) else Unknown(line))
        self._deliver_restore(written, failures)
        if failures:
            raise failures[0]
        return True

    def _deliver_restore(self, written, failures):
        """§2.6 for the restores written so far: delivered and proved, or a failure (the testbed quarantines)."""
        if not written:
            return
        try:
            self._deliver(written, "restore")
        except Exception as error:
            line = self.quarantine(_line(error, "ILAI: the restore was not delivered%s" % _failure(error)))
            failures.append(error if isinstance(error, (Unknown, Conflict)) else Unknown(line))

    def restore_step(self, step):
        saved = self.record["steps"][str(step.n)]
        if step.receipt["state"] != "restore_acknowledged":
            if step.op == "replace":
                if self.members_only(step):  # (the object was never changed: its members alone are put back)
                    try:
                        before = step.kind.read(self.ctx, step.id)
                    except (ValueError, OSError):
                        before = None  # (then the floors prove the restore's delivery)
                    step.floors = self.site_floors(step)
                    self.restore_members(step)
                    step.restore_version = self.member_version(step, before)
                else:
                    if step.noop:
                        step.restore_version = step.version
                    elif step.unpatched:
                        step.restore_version = step.current.get("modified_at")
                    else:
                        self.restore_patch(step)
                    self.restore_members(step)
            elif step.op == "create":
                self.remove_created(step)
            else:
                self.recreate(step)
            saved["restore_version"] = step.restore_version
            self.state(step, "restore_acknowledged")
        self.restored_back(step)

    def restore_members(self, step):
        """Each acknowledged member write put back, last first: an added member removed by its id, a removed one added
        again from the member as it was. The others must be as they were (else CONFLICT)."""
        kind = step.kind
        for member, row in reversed(list(zip(step.members, step.receipt.get("members", [])))):
            if row.get("state") != "acknowledged":
                continue
            field = kind.fields[member["field"]]
            listing = self.member_list(step, field)
            found = field.member(listing, member["key"])
            others = [m["key"] for m in step.members if m["field"] == field.name]
            if ((found is ABSENT) == (member["op"] == "add") or self.members_view(step, field.name, listing, others)
                    != self.members_view(step, field.name, step.member_lists[field.name], others)):
                raise Conflict("CONFLICT", "ILAI: another writer changed %s %s's %s; it was not put back" % (
                    kind.name, step.id, field.name))
            row["state"] = "restoring"
            self.save()
            base = "%s/%s/%s" % (self.resource(kind), self.ids.get(step.id, step.id), field.sub_path)  # (re-created)
            if member["op"] == "add":
                reply = self.api.write("DELETE", "%s/%s" % (base, found[field.member_id]), None,
                                       credential=kind.credential)
                ok = reply.error is None and reply.status in (200, 204)
            else:
                reply = self.api.write("POST", base, field.restore_body(self.ctx, step, member["before"]),
                                       credential=kind.credential)
                ok = reply.error is None and reply.status in (200, 201)
            self.wrote(kind, step.id)
            if not ok:
                raise Unknown("ILAI: the restore of step %d (%s %s) member %s %s has an unknown outcome; it was not "
                              "sent again" % (step.n, kind.name, step.id, field.name, self.label(member["key"])))
            row["state"] = "restored"
            self.save()

    def restore_patch(self, step):
        kind, ctx = step.kind, self.ctx
        current = kind.read(ctx, step.id)
        if current is None:
            raise Conflict("CONFLICT", "ILAI: %s %s is gone; it was not put back" % (kind.name, step.id))
        mapped = self.view(kind, current)
        if not self.holds(step, mapped) or self.rest(step, current) != step.rest:
            raise Conflict("CONFLICT", "ILAI: another writer changed %s %s; it was not put back" % (kind.name, step.id))
        inverse = copy.deepcopy(current)
        for field, op, key, value in reversed(step.ops):
            if not isinstance(field, SubCollection):
                self.put_back(step, field, key, inverse)
        self.state(step, "restoring")
        reply = self.send(kind, "update", step.id, kind.body(ctx, current, inverse))
        data = reply.data
        if (reply.error is not None or reply.status != 200 or not isinstance(data, dict) or data.get("id") != step.id
                or any(not _same(field.get(data, key), field.get(inverse, key)) for field, _, key, _ in step.ops
                       if _visible(field))):
            raise Unknown("ILAI: the restore of step %d (%s %s) has an unknown outcome; it was not sent again" % (
                step.n, kind.name, step.id))
        before_version = current.get("modified_at")
        step.restore_version = data.get("modified_at")
        # (R30, G2: the reply's revision must be NEWER than the one the write was made against. R30b, P0-3: and the
        # revision read BEFORE the inverse write must be a real instant -- it used to be optional, so a pre-inverse read
        # without `modified_at` disabled the freshness check altogether, and a reply claiming any instant passed. The
        # reply must be strictly newer than both that read and the FORWARD write's own revision: a gateway still on its
        # pre-assignment configuration then cannot satisfy the put-back's proof.)
        if _instant(before_version) is None:
            raise Unknown("ILAI: the read of step %d (%s %s) before its restore carries no revision to prove the "
                          "put-back against; it is no proof" % (step.n, kind.name, step.id))
        if _instant(step.restore_version) is None or not strictly_after(step.restore_version, before_version):
            raise Unknown("ILAI: the portal's reply to the restore of step %d (%s %s) carries no revision newer than "
                          "the one it was written against; it is no proof" % (step.n, kind.name, step.id))
        if _instant(step.version) is not None and not strictly_after(step.restore_version, step.version):
            raise Unknown("ILAI: the portal's reply to the restore of step %d (%s %s) carries no revision newer than "
                          "the write it puts back; it is no proof" % (step.n, kind.name, step.id))

    def original(self, step, field, key):
        """A declared field's earlier value: the snapshot's (a secret the portal keeps to itself: the private
        original), with re-created objects' ids mapped to their new ids."""
        if field.secret is not None and field.secret != "readable":
            return step.originals.get((field.name, key), ABSENT)
        return _mapped(copy.deepcopy(field.get(step.current, key)), self.ids)

    def put_back(self, step, field, key, inverse):
        """The declared field back to its earlier value; a list element back in its own place (the whole list as the
        snapshot had it, which equals the current one but for the declared elements once the comparison holds)."""
        if field.secret is None and field.portal is not None and field.portal.segments[-1][1] is not None:
            whole = _whole(field.portal)
            whole.put(inverse, key, _mapped(copy.deepcopy(whole.get(step.current, key)), self.ids))
            return
        value = self.original(step, field, key)
        if value is ABSENT and field.secret == "write-only":
            value = None  # (the portal never shows it, so only an explicit null in the PATCH takes it away)
        field.put(inverse, key, value)

    def assigned_gateways(self, ident):
        """The gateways of this transaction whose own configuration a step gave the object `ident` to: the steps whose
        ops assign it (a field the kind marks `assigns`, resolved to the object's id). The assignment the restore must
        put back before a created object is removed (R26)."""
        return {step.device: step for step in self.assignments_of(ident).values()}

    def assignments_of(self, ident):
        """{step number: step} of every step of this transaction whose declared value gives the object `ident` to a
        gateway (a field the kind marks `assigns`, resolved to the object's id) -- whatever step it is and wherever in
        the transaction it stands (R29, P0-1: the gate reads every assignment, not only the ones a subset restore
        happens to contain)."""
        found = {}
        for step in self.steps:
            if step.device is None:
                continue
            for field, _, _, value in step.ops:
                if getattr(field, "assigns", None) is not None and _named(value, ident):
                    found[step.n] = step
        return found

    def gateway_state(self, name):
        """What one leased gateway's active configuration says it holds, read NOW and TRI-STATE: (listed, assigned,
        version) -- the ids its `activated_policies` names, the ids its segments assign, and the configuration's own
        revision. Each of the two id sets is a set or UNKNOWN (a member of the wrong shape is never "nothing here",
        R30b P0-1); `version` is the text the gateway reports. An unreadable gateway raises Unknown: the gate never
        treats a read it did not get as an absence (R30c A-NEW-2: this is the ONE read the gate makes, and it is made
        in this call, never a value from earlier)."""
        try:
            answer = self.gateway_read(name, [])
        except (ValueError, OSError, self.host._RunnerRefusal) as error:
            raise Unknown("ILAI: gateway %s could not be read, so the created object was not removed (its state is "
                          "not known) (reason: %s)" % (
                              self.label(name), reason_text(*gateway_read_reason(error)))) from None
        listed, assigned = gateway_holds({"activated_policies": answer.get("policies"),
                                          "dcfg_virtual_networks": answer.get("segments")})
        if listed is UNKNOWN or assigned is UNKNOWN:
            raise Unknown("ILAI: gateway %s's policy members could not be read as the schema has them, so the created "
                          "object was not removed" % self.label(name))
        return listed, assigned, answer.get("version")

    def assignments_proved_back(self, ident):
        """Whether every assignment of `ident` is put back AND delivered (R29, P0-1), proved on the gateway NOW (R30,
        G1). A step's durable state is "restored" only when Transaction.delivered proved its restore on every gateway it
        reaches -- a configuration at or after the inverse write's version, not listing the policy any more -- and that
        version is journalled with it. A fresh in-memory failure list proves nothing: a sequence's cleanup and a
        recovery both restore a created object on its own, long after the assignment's own restore call ended.

        R30, G1: the journal's word alone is not the proof. For each assignment whose write was SENT, its gateway is read
        again here, and it must (a) carry a configuration at or after the revision the engine recorded for that inverse
        write -- a value that is no instant, a made-up string, proves nothing --, (b) list the object in no
        activated_policies entry, and (c) assign it to no segment. An unreadable gateway is no proof (Unknown: the
        testbed quarantines).

        R30c P0-4: ONLY "planned" -- journalled and never sent -- is exempt, because only that proves the write never
        happened. A "rejected" assignment is NOT exempt any more: a refusal the engine called rejected may still have
        landed (a 409 whose read-back was the old snapshot), so it goes through the same proof as a sent one, and
        short of that proof the created object stays and the testbed quarantines."""
        saved_steps = (self.record or {}).get("steps") or {}
        for n, step in self.assignments_of(ident).items():
            saved = saved_steps.get(str(n)) or {}
            if saved.get("state") == "planned":
                continue  # (journalled, never sent: nothing of this assignment is on a gateway)
            if saved.get("state") != "restored":
                return False
            version = step.restore_version
            if not isinstance(version, str) or _instant(version) is None:
                return False  # (no revision this engine recorded for the inverse write: nothing to prove it against)
            listed, assigned, shown = self.gateway_state(step.device)
            if not isinstance(shown, str) or _instant(shown) is None or not at_or_after(shown, version):
                return False  # (a configuration older than the inverse write: it may not have fetched it yet)
            if ident in listed or ident in assigned:
                return False  # (it still lists the object, or a segment of it still assigns it)
        return True

    def only_when_unheld(self, step):
        """R26/R29: a created object is removed only when NO gateway of this lease holds it any more. Every leased
        gateway is read as the delivery proof reads it (its active configuration's activated_policies, the same read
        the apply side makes) -- not only the ones an assignment step named: another writer may have given the policy
        to a gateway this transaction never touched, and a gateway that was assigned it by a step of a subset restore
        is no different. A gateway that cannot be read, or that still lists it, quarantines: never a delete of an object
        a gateway still holds."""
        for name in sorted(self.gateways):
            listed, assigned, _ = self.gateway_state(name)
            if step.id in listed:
                raise Conflict("CONFLICT", "ILAI: gateway %s still lists the created %s, so it was not removed" % (
                    self.label(name), step.kind.name))
            if step.id in assigned:  # (R30, G1: a segment of it still assigns the object)
                raise Conflict("CONFLICT", "ILAI: a segment of gateway %s is still assigned the created %s, so it was "
                              "not removed" % (self.label(name), step.kind.name))

    def remove_created(self, step):
        kind, ctx = step.kind, self.ctx
        current = kind.read(ctx, step.id)
        if current is None:
            raise Conflict("CONFLICT", "ILAI: the created %s %s is already gone" % (kind.name, step.id))
        if step.created_digest is not None and self.full(kind, current) != step.created_digest:
            raise Conflict("CONFLICT", "ILAI: another writer changed the created %s %s" % (kind.name, step.id))
        if kind.references(ctx, current):
            raise Conflict("CONFLICT", "ILAI: something still refers to the created %s %s" % (kind.name, step.id))
        self.only_when_unheld(step)  # (R26/R29: every gateway of the lease, read now)
        self.delete_right(step)  # (never a DELETE the token may not make: undo-write's too)
        step.floors = self.site_floors(step)  # (a gateway it cannot read gets none: the removal is then unproved)
        # (R29, P0-1: the tenant's references are read again immediately before the DELETE. The gateway reads and the
        # floors take time, and a referrer made while they ran would be stranded by the removal.)
        fresh = kind.read(ctx, step.id)
        if fresh is None:
            raise Conflict("CONFLICT", "ILAI: the created %s %s is gone; it was not removed" % (kind.name, step.id))
        if kind.references(ctx, fresh):
            raise Conflict("CONFLICT", "ILAI: something still refers to the created %s %s; it was not removed" % (
                kind.name, step.id))
        self.state(step, "restoring")
        plan = kind.delete_plan(ctx, step)
        if plan is not None:
            self.run_plan(step, plan, "restore")
        else:
            # (R30, G6, decided: this DELETE is not atomic with the reference check above. The portal has no transaction
            # to hold the tenant still, so a writer that attaches the policy to an already-scanned gateway in the last
            # milliseconds before this request is outside the model -- for a policy THIS RUN created, on a test tenant,
            # that is the operator's decision. Everything that can be read is read again immediately before it: the
            # tenant's references, every leased gateway's configuration, and each affected gateway's version.)
            reply = self.send(kind, "delete", step.id, None)
            if reply.error is not None or reply.status not in (200, 204):
                raise Unknown("ILAI: the removal of the created %s %s has an unknown outcome" % (kind.name, step.id))
        step.restore_version = None

    def recreate(self, step):
        """A deleted object back from its private snapshot (F13: under a new id), then every reference re-pointed. Only
        when it is gone: an old id that still reads, or a listed object of its name, is no deleted object to bring back
        (CONFLICT, nothing written)."""
        kind, ctx = step.kind, self.ctx
        saved = self.record["steps"][str(step.n)]
        if step.id not in self.ids:
            listing = kind.list(ctx)
            name = (step.current or {}).get("name")
            if kind.read(ctx, step.id) is not None or any(item.get("id") == step.id or (
                    name is not None and item.get("name") == name) for item in listing):
                raise Conflict("CONFLICT", "ILAI: the deleted %s %s is still there (or another of its name); it was "
                               "not created again" % (kind.name, step.id))
            saved["recreate_started"] = _now()
            floor, before = _floor(listing), {item.get("id") for item in listing}
            self.state(step, "restoring")
            reply = self.send(kind, "create", None, kind.recreate_body(ctx, step, copy.deepcopy(step.current)))
            for value in _leaves(reply.answer or {}):  # (answer-only members: scanned for, never published)
                remember(self.host, value)
            data = reply.data
            if not (reply.error is None and reply.status in (200, 201) and isinstance(data, dict)
                    and isinstance(data.get("id"), str)):
                found = [item for item in kind.list(ctx) if item.get("name") == step.current.get("name")
                         and isinstance(item.get("id"), str) and item["id"] not in before
                         and (floor is None or at_or_after(item.get("created_at") or "", floor))]
                if len(found) != 1:
                    raise Unknown("ILAI: the re-creation of %s %s has an unknown outcome; it was not sent again" % (
                        kind.name, step.id))
                data = found[0]
            self.ids[step.id] = data["id"]
            step.receipt["recreated_id"] = data["id"]
            step.restore_version = data.get("modified_at")
            self.save()
        for (reference, snapshot), row in zip(step.references, step.receipt.get("repointed", [])):
            self.repoint(step, reference, snapshot, row)

    def repoint(self, step, reference, snapshot, row):
        """One referrer pointed at the re-created object: the members of the referrer's snapshot that held the old
        id, with the new one (the kind's Reference.repoint gives the body when it has one). Each re-point write waits
        out REPOINT_SPACING since this transaction's last write to that referrer."""
        if row["state"] == "acknowledged":
            return
        if row["state"] != "planned":
            raise Unknown("ILAI: re-pointing %s %s was left %s" % (reference.kind, reference.id, row["state"]))
        referrer, ctx, old, new = _REGISTRY.get(reference.kind), self.ctx, step.id, self.ids[step.id]
        current = referrer.read(ctx, reference.id) if referrer is not None else None
        if current is None:
            raise Conflict("CONFLICT", "ILAI: %s %s, which referred to %s %s, is gone" % (
                reference.kind, reference.id, step.kind.name, step.id))
        held = [name for name, value in snapshot.items() if not name.startswith(("created_", "modified_"))
                and name != "id" and old in set(_leaves(value))]
        rest = {name: value for name, value in _project(referrer, current).items() if name not in held}
        if canonical(rest) != canonical({name: value for name, value in _project(referrer, snapshot).items()
                                         if name not in held}):
            raise Conflict("CONFLICT", "ILAI: another writer changed %s %s; it was not re-pointed" % (
                reference.kind, reference.id))
        body = reference.repoint(current, old, new) if reference.repoint is not None else None
        if not isinstance(body, dict):
            body = {name: _mapped(copy.deepcopy(snapshot[name]), {old: new}) for name in held}
        self.pace(referrer, reference.id)
        row["state"] = "dispatching"
        self.save()
        answer = self.send(referrer, "update", reference.id, body)
        if answer.error is not None or answer.status != 200:
            row["state"] = "unknown"
            self.save()
            raise Unknown("ILAI: re-pointing %s %s at the re-created %s has an unknown outcome" % (
                reference.kind, reference.id, step.kind.name))
        row["state"] = "acknowledged"
        self.save()

    def restored_back(self, step):
        """§2.7 step 4 on the portal: the declared fields show their earlier values and everything else is as it was;
        a created object is gone (404 and absent from the list); a deleted one is back, its referrers re-pointed."""
        kind, ctx = step.kind, self.ctx
        if step.op == "create":
            if kind.read(ctx, step.id) is not None or any(item.get("id") == step.id for item in kind.list(ctx)):
                raise Conflict("UNPROVED", "ILAI: the created %s %s is still there" % (kind.name, step.id))
            return
        if step.op == "delete":
            new = kind.read(ctx, self.ids.get(step.id, step.id)) if step.id in self.ids else None
            if new is None or self.full(kind, new) != keyed(self.key, _project(kind, step.current)):
                raise Conflict("UNPROVED", "ILAI: the re-created %s does not match the one deleted" % kind.name)
            for reference, snapshot in step.references:
                referrer = _REGISTRY.get(reference.kind)
                now = referrer.read(ctx, reference.id) if referrer is not None else None
                if now is None or self.full(referrer, now) != keyed(self.key, _project(referrer, snapshot)):
                    raise Conflict("UNPROVED", "ILAI: %s %s was not re-pointed exactly" % (reference.kind, reference.id))
            return
        current = kind.read(ctx, step.id)
        if current is None:
            raise Conflict("UNPROVED", "ILAI: %s %s is gone after its restore" % (kind.name, step.id))
        mapped = self.view(kind, current)
        if any(not _same(field.get(mapped, key), field.get(step.current, key)) for field, _, key, _ in step.ops
               if _visible(field)) or self.rest(step, current) != step.rest:
            raise Conflict("UNPROVED", "ILAI: %s %s does not show its earlier state after the restore" % (
                kind.name, step.id))
        for name, listing in step.member_lists.items():
            if self.members_view(step, name, self.member_list(step, kind.fields[name])) != self.members_view(
                    step, name, listing):
                raise Conflict("UNPROVED", "ILAI: %s %s's %s are not as they were after the restore" % (
                    kind.name, step.id, name))

    def verify(self):
        """check-write (§2.8): every step proved back, on the portal and its gateways, without writing: a functional
        proof that sends a proof action (a test message) is not sent again (undo-write's restore proved it)."""
        self.checking = True
        self.undo_proved = {step.n for step in self.steps if step.receipt["state"] == "restored"}  # (the journal's)
        for step in self.steps:
            state = step.receipt["state"]
            if state in ("planned", "rejected"):
                continue
            if state not in ("restored", "restore_acknowledged"):
                self.quarantine("ILAI: step %d (%s %s) is %s, not put back" % (
                    step.n, step.kind.name, step.id or step.tag, state))
                continue
            first = self.origin(step)
            if first is not step and first.op != "replace":
                continue  # (an object an earlier step created is gone again: that step's own proof shows it)
            try:
                view = self.rebased(step)  # (a later step on an object is proved against the object at the start)
                self.restored_back(view)
                step.receipt["state"] = "restore_acknowledged"
                self._deliver([view], "restore")
            except InterruptedError:
                raise
            except Exception as error:  # (a kind's own error too: unproved, named by its class, never its message)
                self.quarantine(_line(error, "ILAI: step %d (%s %s) is not proved back%s" % (
                    step.n, step.kind.name, step.id, _failure(error))))
        return not self.quarantined

    def finish(self, *, keep=False):
        """The end (§2.7): restored: true only when every step is proved back, and the tenant fingerprint and the fenced
        snapshot equal the start (old ids mapped to new). The private restore record is then deleted (`keep`: kept for
        check-write, after undo-write). Otherwise it stays for the operator's repair (14 days)."""
        if self.record is None and all(step.receipt["state"] in ("planned", "rejected") for step in self.steps):
            self.receipt["restored"] = not self.quarantined  # (nothing was sent: there is nothing to prove)
            self.save()
            return not self.quarantined
        for step in self.steps:
            if step.receipt["state"] not in ("restored", "planned", "rejected"):
                self.quarantine("ILAI: step %d (%s %s) was not proved restored" % (step.n, step.kind.name, step.id))
        if not self.quarantined:
            try:
                after = self.fingerprint()
                snapshot = self.host._managed_snapshot(self.gateways)
                members = self.members_changed()  # (no fingerprint lists sub-collections)
            except Exception:
                self.quarantine("ILAI: the tenant or the gateways could not be read after the restore")
            else:
                before = self.before["objects"]
                self.receipt["fingerprint"]["after"] = _digest(self.key, after)
                changed = sorted("%s %s" % (collection.rsplit("/", 1)[-1], ident)
                                 for collection in set(after) | set(before)
                                 for ident in set(after.get(collection, {})) | set(before.get(collection, {}))
                                 if after.get(collection, {}).get(ident) != before.get(collection, {}).get(ident))
                if members:
                    self.quarantine("ILAI: %s differ from the start" % ", ".join(members[:3]))
                elif changed:
                    self.quarantine("ILAI: the tenant's objects differ from the start (%s)" % ", ".join(changed[:3]))
                elif snapshot != self.before["snapshot"]:
                    self.quarantine("ILAI: the gateways no longer match the fenced snapshot")
        self.receipt["restored"] = not self.quarantined
        if keep and self.record is not None and not self.quarantined:
            self.record["undone_at"] = _now()
        self.save()
        if not self.quarantined and not keep and self.record is not None:
            _remove_record(self.record_path)
            self.record = None
        return not self.quarantined

    def members_changed(self):
        """["<kind> <id>'s <sub-collection>"] for every sub-collection a step listed that is not as the transaction found
        it: each (object, sub-collection) once, against the first listing a step took of it (a later step's listing
        shows the earlier steps' writes). An object the transaction created is gone with its sub-collections (its
        removal is proved by its own step); a re-created one is listed under its new id."""
        created = {step.id for step in self.steps if step.op == "create" and step.id is not None}
        changed, seen = [], set()
        for step in self.steps:
            if step.receipt["state"] == "planned" or step.id in created:
                continue
            for name, listing in sorted(step.member_lists.items()):
                if (step.kind.name, step.id, name) in seen:
                    continue
                seen.add((step.kind.name, step.id, name))
                if self.members_view(step, name, self.member_list(step, step.kind.fields[name])) != self.members_view(
                        step, name, listing):
                    changed.append("%s %s's %s" % (step.kind.name, step.id, name))
        return changed

    @classmethod
    def load(cls, host, context, record, portal):
        """A transaction from its records, for undo-write and check-write: the private restore record (snapshots,
        values, key and the journal's latest states) and the source receipt (the published rows)."""
        txn = cls(host, context)
        txn.stage = stage_directory(txn.lease, txn.fence, txn.stage)
        txn.record_path = record_path(txn.stage, txn.job)
        txn.key, txn.resources = bytes.fromhex(record["key"]), dict(record.get("resources") or {})
        txn.ids = dict(record.get("ids") or {})
        txn.written = dict(record.get("written") or {})
        txn.before = {"objects": record["fingerprint"], "snapshot": record["snapshot"]}
        txn.record = record
        txn.receipt = copy.deepcopy(portal)
        txn.receipt["errors"], txn.receipt["restored"] = [], False
        txn.receipt.pop("quarantine", None)
        txn.receipt.pop("quarantined", None)
        txn.result["portal"] = txn.receipt
        txn._inputs()
        tenant = txn._pin()
        if (txn.api.host, txn.api.base, tenant) != (record.get("host"), record.get("base"), record.get("tenant")):
            raise Refusal("rights", "ILAI: QE's environment now points at another portal tenant than the transaction's")
        for row in txn.receipt.get("steps") or []:
            saved = record["steps"].get(str(row.get("n")))
            kind = _REGISTRY.get((saved or {}).get("kind"))
            if saved is None or kind is None:
                raise Refusal("stage", "ILAI: step %s of the transaction has no private record or kind here" % row.get("n"))
            named = "device" if kind.named_by == "device" else "name"
            step = Step(row["n"], kind, {"object": {"kind": kind.name, named: saved["object"]},
                                         "op": "patch" if saved["op"] == "replace" else saved["op"]})
            for name in ("device", "id", "current", "desired", "rest", "tag", "before_ids", "noop", "created",
                         "created_digest", "version", "restore_version", "started_at", "floor", "floors"):
                setattr(step, name, saved.get(name))
            step.affected, step.memo = list(saved.get("affected") or []), dict(saved.get("memo") or {})
            step.ops = [(kind.fields[name], op, key, _unbox(box)) for name, op, key, box in saved["ops"]]
            step.originals = {(name, key): _unbox(box) for name, key, box in saved["originals"]}
            step.before_values = {}
            step.references = [(Reference(r["kind"], r["id"], None), r["current"]) for r in saved["references"]]
            step.members = [dict(m, value=_unbox(m["value"])) for m in saved.get("members") or []]
            step.member_lists = dict(saved.get("member_lists") or {})
            step.unpatched = bool(saved.get("unpatched"))
            if step.unpatched and not step.noop:
                row["patch"] = "not applied"
            if saved.get("member_rows"):
                row["members"] = [dict(r) for r in saved["member_rows"]]
            row["state"] = saved.get("state") or row.get("state")  # (the private journal is synced first: the latest)
            for state, repointed in zip(saved.get("repointed") or [], row.get("repointed") or []):
                repointed["state"] = state
            if step.id in txn.ids:
                row["recreated_id"] = txn.ids[step.id]
            step.receipt = row
            for value in [v for f, _, _, v in step.ops if f.secret is not None] + list(step.originals.values()):
                remember(host, value)
            for obj in (step.current, step.created):
                for secret in kind.secrets(obj) if isinstance(obj, dict) else ():
                    if isinstance(secret, str) and not weak(secret):  # (a weak one the step did not touch: never)
                        remember(host, secret)
            for name in saved.get("answer") or ():
                for value in _leaves((step.created or {}).get(name)):
                    remember(host, value)
            if step.created is not None:
                txn.ctx.created[(kind.name, step.object)] = {"id": step.id, "name": step.created.get("name"),
                                                             "type": step.created.get("type")}
            txn.steps.append(step)
        return txn


def resume(host, context, portal):
    """undo-write and check-write's transaction (§2.8): its private restore record, read from Lab's stage directory,
    and the source receipt's portal field. Refusal when the record is missing or unreadable."""
    stage = stage_directory(context["lease"], context["fence"], context.get("stage"))
    try:
        record = read_record(record_path(stage, context["job"]))
    except (OSError, ValueError, RecursionError):
        raise Refusal("stage", "ILAI: the transaction's private restore record is unreadable") from None
    if (record.get("transaction"), record.get("lease"), record.get("fence")) != (
            context["job"], context["lease"], context["fence"]):
        raise Refusal("stage", "ILAI: the private restore record belongs to another transaction")
    swept = _retention(stage, keep=record_path(stage, context["job"]))  # (the others' 14 days, §2.14 Retention)
    txn = Transaction.load(host, dict(context, stage=stage), record, portal)
    if swept:
        txn.receipt.setdefault("notices", []).extend(swept)
    return txn


# ---- the portal-read phase (S5): read only, nothing journalled ----
AUDIT_HOURS = 24
# R27b (A35): a longer audit history window for a suite that needs it, still bounded (ILAI_REPRO_PORTAL_AUDIT_EVENTS,
# default 200, 1 to 2000; the page read asks for at most 4x what it keeps).
# R30, P2-1: this number caps what the receipt KEEPS, not what the run FETCHES. The list read is paginated
# (list_pages), so a portal that answers small pages still has every page of the window fetched -- up to 200 pages --
# and `first` only asks the portal for a bigger page. A job log that shows more than AUDIT_EVENTS events is the
# paginator's doing, not a bound that moved.
AUDIT_EVENTS = _count("PORTAL_AUDIT_EVENTS", 200, most=2000)


def portal_read(host, gateways, result, kinds=None):
    """The leased gateways' objects and what they refer to (`kinds`, default every installed kind), with the schema's
    readable fields, and the tenant's recent audit events without their diffs (§3.2): result["portal"]."""
    txn = Transaction(host, {"phase": "portal-read", "lease": None, "fence": None, "job": None,
                             "gateways": gateways, "out": result})
    portal = result["portal"] = {"runner": host.RUNNER_VERSION, "tenant": None, "host": None, "objects": [],
                                 "audit": None, "errors": [], "served": None}
    lease, fence = os.environ.get("ILAI_REPRO_STAGE_LEASE"), os.environ.get("ILAI_REPRO_STAGE_FENCE")
    if lease and fence and os.environ.get("ILAI_REPRO_STAGE_DIR"):  # (a lease's stage: its records' 14 days too)
        try:
            swept = _retention(stage_directory(lease, fence))
        except (Refusal, OSError):
            swept = []
        if swept:
            portal["notices"] = swept
    tenant = txn._pin()
    portal.update(tenant=tenant, host=txn.api.host)
    # (runner 24, additive: whether the portal says another tenant serves this one, and if not why -- its own read,
    # once; runner 26 adds `proceeds`: whether a change on this tenant is sent, which the guard's notice and refusal
    # already say, so Ilai reads the outcome instead of re-deriving it)
    portal["served"] = txn.served_report()
    selected = sorted(_REGISTRY) if kinds is None else list(kinds)
    for name in selected:
        kind = _REGISTRY.get(name)
        if kind is None:
            raise Refusal("excluded", "ILAI: this runner has no portal kind %s" % txn.label(name))
        try:
            objects = kind.scope(txn.ctx, sorted(gateways))
        except (ValueError, Refusal) as error:
            portal["errors"].append(_line(error, "ILAI: the %s objects could not be read" % name))
            continue
        for obj in objects:
            for secret in kind.secrets(obj):
                if isinstance(secret, str) and not weak(secret):  # (a weak one would withhold ordinary text)
                    remember(host, secret)
            portal["objects"].append(_read_view(txn, kind, obj))
    portal["audit"] = _audit(txn)
    return portal


def _read_view(txn, kind, obj):
    fields = []
    for name, field in sorted(kind.fields.items()):
        if isinstance(field, SubCollection):
            try:
                listing = txn.ctx.list("%s/%s/%s" % (txn.resource(kind), obj.get("id"), field.sub_path))
            except ValueError:
                continue
            fields.extend({"field": name, "key": txn.label(member[field.match]), "value": "member"}
                          for member in listing[:MAX_VALUE_ITEMS]
                          if isinstance(member, dict) and isinstance(member.get(field.match), str))
            continue
        if field.portal is None:
            continue
        keys = kind.keys(txn.ctx, obj, field) if field.key is not None else [None]
        for key in keys[:MAX_VALUE_ITEMS]:
            try:
                value = field.get(obj, key)
            except ValueError:
                continue
            if value is ABSENT:
                continue
            if field.secret is not None:
                shown = {"secret": "unset" if value in (None, "") else "set"}
            elif field.publish == "digest":
                shown = {"text": "set" if value not in (None, "") else "unset",
                         "bytes": len(value.encode("utf-8")) if isinstance(value, str) else None}
            else:
                shown = _redacted(txn.host, field.show(value))
            fields.append({"field": name, "key": key, "value": shown})
    return {"kind": kind.name, "object": txn.label(obj.get("name")), "id": obj.get("id"), "fields": fields}


def _audit(txn):
    """Recent audit events: who, what and when, never the diff or the note (either can carry secrets). AUDIT_EVENTS
    bounds what is kept here, not the fetch: the list is read page after page (list_pages) and every event of the
    window is fetched (R30, P2-1)."""
    since = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=AUDIT_HOURS)).isoformat(
        timespec="seconds").replace("+00:00", "Z")
    try:
        events = txn.ctx.list("/v2/auditevents", {"filter": 'created_at>="%s"' % since,
                                                  "first": AUDIT_EVENTS})[:(4 * AUDIT_EVENTS)]
    except ValueError:
        return {"error": "ILAI: this portal answered no audit events"}
    kept = [{key: event.get(key) for key in ("event_time", "actor_nrn", "type", "subtype", "activity", "target_nrn")
             if isinstance(event.get(key), str)} for event in events]
    kept.sort(key=lambda event: event.get("event_time") or "", reverse=True)
    return {"since": since, "events": [txn.host._private_qe_result(event) for event in kept[:AUDIT_EVENTS]]}


def cleanup(txn):
    """The cleanup's restore of a transaction (a run's `restore: baseline`, undo-write): ilai_portal_sequence.restore
    for a sequence's (its receipt has "sequence"; it keeps the 30 s spacing), else txn.restore(). Raises Unknown or
    Conflict when the testbed quarantines."""
    if "sequence" in txn.receipt:
        module = _module(SEQUENCE_MODULE)
        if module is not None and callable(getattr(module, "restore", None)):
            return module.restore(txn)
    return txn.restore()


def sequence_problems(steps, proof):
    """ilai_portal_sequence's offline refusals of parse_sequence's `steps` (the undo order, a proof wait without a
    proof): [(code, where, message)], or none without the module. --check-recipe adds them to the S1 verdicts."""
    module = _module(SEQUENCE_MODULE)
    if module is None or not callable(getattr(module, "problems", None)):
        return []
    return list(module.problems(steps, proof))


def run_sequence(txn, steps, prove=None):
    """A recipe's `portal_sequence` (R4): ilai_portal_sequence.run(txn, steps, prove) over this engine's Transaction.
    `steps` is parse_sequence's output; `prove()` reads the trigger's proof (None in setup) and returns the reading
    with "effective" (bool). Returns the trigger action's record, {"kind": "portal_sequence", "completed",
    "exit_code" (0 done, 1 stopped), "sequence", "reason"?, "restored"?, "effective"?, "proof"?}; the runner records it
    like its other trigger steps. Without the module, one ILAI: line says so."""
    module = _module(SEQUENCE_MODULE)
    if module is None or not callable(getattr(module, "run", None)):
        raise Refusal("excluded", "ILAI: this runner has no portal sequences")
    return module.run(txn, steps, prove)
