"""Ilai autonomy: runner 19's tenant-object kinds, beside ilai_portal_engine.py (docs/design/portal-config.md §1.4).

One Kind per REST v2 collection of the leased testbed's own tenant: policies, WAN tags, address, device and gateway
groups, custom apps, segments, NTP configurations, link monitors, the tenant itself, RADIUS servers, SNMPv3 users, VPN
peers, controllers, CA certificates and notification channels. Each gives the engine its fields, the gateways a change
reaches (§2.4 step 4), what refers to it (re-pointed when a deleted object comes back under a new id, F13), its guards
(§2.15-§2.17) and the functional proofs of its write-only secrets (§2.14). It sends nothing itself: every read goes
through the engine's Context, every write through the engine.

Member paths follow the portal's REST v2 schemas and the gateway's active configuration. Nothing here names a release:
where a portal lacks a collection or a member, the engine's capability probe answers with one ILAI: line.
ilai_portal_identity.py builds on the shared parts at the top of this module.
"""
import copy
import ipaddress
import json
import re
import shlex
import time
from urllib.parse import urlsplit

import ilai_portal_engine as engine
from ilai_portal_engine import ABSENT, Conflict, Field, Kind, Path, Reference, Refusal

OBJECT_ID = re.compile(r"[0-9a-f]{24}")  # a portal id: never taken from a declaration
NAME = engine.scalar(r"[^\x00-\x1f\x7f]{1,128}")
TOKEN = engine.scalar(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,39}")  # an enumerated value; the portal checks the enumeration
LABEL = engine.scalar(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}(?:=[A-Za-z0-9._-]{1,95})?", nullable=True)  # R:2082
HOST = engine.scalar(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}")
NOTE = engine.scalar(nullable=True)
FLAG = engine.boolean()
SOFTWARE = "ILAI: software versions change through lab_upgrade, which restores them at release."


# ---- shared parts (ilai_portal_identity uses them too) ----
def until(predicate, factor=1):
    """Whether `predicate()` held within `factor` times the engine's delivery bound (R:4083-4084), polled at its
    interval. A read that fails is inconclusive this round, never evidence."""
    wait, poll = engine.DELIVERY_WAIT * factor, engine.DELIVERY_POLL
    deadline = time.monotonic() + wait
    while True:
        try:
            if predicate():
                return True
        except (ValueError, OSError, KeyError, TypeError, IndexError):
            pass
        if time.monotonic() + poll > deadline:
            return False
        time.sleep(poll)


def refuse(guard, text):
    raise Refusal(guard, "ILAI: " + text)


def valid(grammar, value):
    try:
        grammar(value)
    except ValueError:
        return False
    return True


def collection(ctx, kind, default):
    """The collection this transaction uses for a registered kind, or the REST default when none is registered."""
    registered = engine.kinds().get(kind)
    return ctx.resource(registered) if registered is not None else default


def gateways(ctx):
    """Every gateway of the tenant, each with its device_config_raw (read by id where the list omits it). A gateway the
    portal lists but whose read by id answers no 200 is no gateway without assignments (R-FIX11 P2-1: it dropped out of
    a policy's holders, and the proof passed without it): the read has no answer."""
    path, found = collection(ctx, "gateway", "/v2/gateways"), []
    for item in ctx.list(path):
        # (R30b, P0-2: a row that cannot be identified is no row. It used to pass through, and every reference scan
        # skipped it -- `isinstance(g.get("id"), str)` -- so a gateway off the lease that assigns the policy was no
        # reference to it, and nothing caught it.)
        if not isinstance(item.get("id"), str) or not item["id"]:
            raise engine.NoAnswer("the portal read of a gateway did not answer", "a gateway row with no id")
        if not isinstance(item.get("device_config_raw"), dict):
            status, data = ctx.get("%s/%s" % (path, item["id"]))
            if status != 200 or not isinstance(data, dict):
                raise engine.NoAnswer("the portal read of a gateway did not answer", "HTTP %d" % status)
            # (R30c P0-2: the detail must be the row that was asked for. A detail with no id, or another gateway's,
            # used to stand in for this row -- and the reference scan then skipped it by id, so a gateway off the lease
            # that assigns the policy was no reference to it.)
            if data.get("id") != item["id"]:
                raise engine.NoAnswer("the portal read of a gateway did not answer",
                                      "the detail is not the row it was read for")
            # (R30, G3: a gateway read by id that answers 200 without its configuration is no gateway without
            # assignments -- it used to come back with an empty device_config_raw, and every proof read it as one that
            # holds nothing. The read has no answer.)
            if not isinstance(data.get("device_config_raw"), dict):
                raise engine.NoAnswer("the portal read of a gateway did not answer",
                                      "HTTP %d without the gateway's configuration" % status)
            item = data
        found.append(item)
    return found


def raw(obj, member="device_config_raw"):
    value = obj.get(member) if isinstance(obj, dict) else None
    return value if isinstance(value, dict) else {}


def strict(obj, member="device_config_raw"):
    """The configuration as it is, WITHOUT `raw`'s coercion to `{}`: None when the member is missing, NoAnswer when the
    container itself is not an object. R30c A-NEW-1: `raw` turned `dcfg_client: false` (or a list, or a string) into an
    empty object, so a malformed container read as "no client policy" and a malformed segment list read as "no
    segments" -- and a gateway off the lease that held the policy was no reference to it."""
    if not isinstance(obj, dict):
        raise engine.NoAnswer("the portal's gateway configuration could not be read", "a gateway is not an object")
    document = obj.get(member)
    if document is None:
        return {}
    if not isinstance(document, dict):
        raise engine.NoAnswer("the portal's gateway configuration could not be read",
                              "its configuration is not an object")
    return document


def leaves(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, dict)):
        for item in (value.values() if isinstance(value, dict) else value):
            yield from leaves(item)


def mentions(value, needle):
    """Whether any string in `value` is `needle` (portal ids are unique, so a leaf equal to one refers to it)."""
    return any(leaf == needle for leaf in leaves(value))


def mentions_value(value, needle):
    """Whether any leaf of `value` equals `needle` with its type (a number such as an app's virtual id)."""
    if isinstance(value, (list, dict)):
        return any(mentions_value(item, needle) for item in (value.values() if isinstance(value, dict) else value))
    return type(value) is type(needle) and value == needle


def swap(value, old, new):
    if isinstance(value, str):
        return new if value == old else value
    if isinstance(value, list):
        return [swap(item, old, new) for item in value]
    if isinstance(value, dict):
        return {name: swap(item, old, new) for name, item in value.items()}
    return value


def unique(items, member="name"):
    """{name: id} for the names exactly one object has."""
    seen = {}
    for item in items:
        if isinstance(item.get(member), str) and isinstance(item.get("id"), str):
            seen.setdefault(item[member], []).append(item["id"])
    return {name: ids[0] for name, ids in seen.items() if len(ids) == 1}


def names(objects):
    return sorted(o["name"] for o in objects if isinstance(o.get("name"), str))


def assigned(gateway):
    """The policy ids a gateway lists in its configuration: those its segments are assigned. Its client policy
    (dcfg_client.policy) is not one: dplaneapi's sitePolicies (site.utils.go) reads the segments alone (R-FIX12
    P3-1). R30b, P0-1: TRI-STATE -- a set, or a NoAnswer when the configuration cannot be read as the schema says. A
    malformed segment member used to be skipped, so a gateway that assigns the policy looked like one that assigns
    nothing, and no reference to the policy was found before the DELETE."""
    found, _ = engine.gateway_holds(strict(gateway))
    if found is engine.UNKNOWN:
        raise engine.NoAnswer("the portal's gateway configuration could not be read",
                              "a segment member is not the shape the schema gives it")
    return found

def client_policy(gateway):
    """The id of a gateway's client policy, or None: no gateway lists it, but a deleted policy's re-creation puts it
    back. R30c A-NEW-1: the container and the id are validated -- a `dcfg_client.policy` that is not an object, or an
    object whose `policy_id` is not a string, is a read that did not answer (NoAnswer), never "no client policy": an
    off-lease gateway whose container was malformed was no reference to the policy, and the DELETE proceeded."""
    client = strict(gateway).get("dcfg_client")
    if client is not None and not isinstance(client, dict):
        raise engine.NoAnswer("the portal's gateway configuration could not be read",
                              "its client configuration is not an object")
    policy = client.get("policy") if isinstance(client, dict) else None
    if policy is None:
        return None
    if not isinstance(policy, dict):
        raise engine.NoAnswer("the portal's gateway configuration could not be read",
                              "its client policy is not an object")
    ident = policy.get("policy_id")
    if ident is None or ident == "":
        return None
    if not isinstance(ident, str):
        raise engine.NoAnswer("the portal's gateway configuration could not be read",
                              "its client policy's id is not a string")
    return ident


def policies(ctx):
    return ctx.list(collection(ctx, "policy", "/v2/policies"))


def policy_users(ctx, policy_ids):
    """The names of the gateways assigned any of `policy_ids`."""
    wanted = set(policy_ids)
    return names(g for g in gateways(ctx) if assigned(g) & wanted)


def referring_policies(ctx, needle):
    """The policies whose documents mention `needle` (an object id, or a user group's name)."""
    return [p for p in policies(ctx) if isinstance(p.get("id"), str)
            and mentions([p.get("policy_config_raw"), p.get("destinations_config_raw")], needle)]


def referring_gateways(ctx, needle):
    return [g for g in gateways(ctx) if isinstance(g.get("id"), str) and mentions(g, needle)]


def policy_clients(ctx, policy_ids):
    """The BWAN clients that get any of `policy_ids`: the clients of every client template whose policy_id is one
    (a client policy reaches them, not a gateway). Refusal when the templates or clients cannot be listed."""
    wanted = {ident for ident in policy_ids if isinstance(ident, str)}
    if not wanted:
        return []
    try:
        templates = {t["id"] for t in ctx.list(collection(ctx, "client_template", "/v2/client-templates"))
                     if isinstance(t.get("id"), str) and t.get("policy_id") in wanted}
        return [c for c in ctx.list(collection(ctx, "client", "/v2/clients")) if c.get("template_id") in templates
                ] if templates else []
    except ValueError:
        refuse("blast-radius", "the client templates and clients its policies reach could not be read")


def reach(ctx, step, clients):
    """§2.15: every client a change reaches is a device of the leased testbed or created in this transaction."""
    hosts, created = testbed_hosts(ctx), created_ids(ctx)
    for client in clients:
        if client.get("name") not in hosts and client.get("id") not in created:
            refuse("blast-radius", "%s %s reaches client %s, which is not a device of this testbed" % (
                step.kind.name, ctx.label(step.object), ctx.label(client.get("name") or client.get("id"))))


def created_ids(ctx):
    return {entry.get("id") for entry in ctx.created.values() if isinstance(entry, dict)}


def preexisting(ctx, step):
    """Whether the step's object existed before this transaction (the lockout rule protects exactly those)."""
    return step.op != "create" and step.id not in created_ids(ctx)


def declared(step, *field_names):
    """[(field, op, key, value)] of the step's operations on these fields (all of them when none are named)."""
    return [row for row in step.ops if not field_names or row[0].name in field_names]


def value_of(step, name):
    rows = declared(step, name)
    return rows[0][3] if rows else ABSENT


def is_trigger(ctx):
    """Whether a recipe trigger that expects its effect is being applied (§2.16)."""
    return ctx.trigger is True


def testbed_hosts(ctx):
    """The leased testbed's own devices and their addresses (§2.17: these never need the operator's list)."""
    hosts = set(ctx.gateways or ())
    for device, addresses in (ctx.addresses or {}).items():
        hosts.add(device)
        hosts.update(address for address in addresses or () if isinstance(address, str))
    return hosts


def testbed_addresses(ctx):
    """The leased testbed's own addresses (§2.17): never a device's name, which resolves wherever DNS says."""
    return {address for addresses in (ctx.addresses or {}).values() for address in addresses or ()
            if isinstance(address, str)}


def destination_allowed(ctx, field, target):
    """An outside destination (§2.17, T6): one of the operator's listed values of a kind the field takes, or an address
    of the leased testbed (a host, or an http(s) URL whose host is one)."""
    if not isinstance(target, str) or not target:
        return False
    listed = {entry.get("value") for entry in (ctx.destinations or {}).values()
              if isinstance(entry, dict) and entry.get("kind") in field.destinations}
    if target in listed:
        return True
    hosts = testbed_addresses(ctx)
    if "host" in field.destinations and target in hosts:
        return True
    if "url" in field.destinations:
        parts = urlsplit(target)
        return parts.scheme in ("http", "https") and parts.hostname in hosts
    return False


def no_ids(value):
    """A structured value (a rule, a definition) names no object by portal id: declarations never carry ids."""
    if isinstance(value, str) and OBJECT_ID.fullmatch(value):
        raise ValueError("a declaration names objects by name, never by portal id")
    for item in (value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()):
        no_ids(item)
    return value


def structured(value):
    if not isinstance(value, (dict, list)):
        raise ValueError("expected an object or a list")
    return no_ids(value)


def rule(value):
    if not isinstance(value, dict) or not value:
        raise ValueError("expected a rule object")
    return no_ids(value)


def instant(value):
    if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)", value):
        raise ValueError("expected an RFC 3339 instant")
    return value


def ipv4(value):
    try:
        return str(ipaddress.IPv4Address(value))
    except (ValueError, TypeError):
        raise ValueError("expected an IPv4 address") from None


def place(document, field, value):
    """Set a keyless field in a new document (a create body), making the plain members on its way."""
    node = document
    for member, _ in field.portal.segments[:-1]:
        node = node.setdefault(member, {})
    field.put(document, None, value)


def repoint_members(snapshot, members):
    """The body pointing `members` of a referrer at the re-created object: the current members with the old id
    swapped, or, where the portal dropped the reference with the deleted object, the snapshot's members (F13)."""
    snapshot = copy.deepcopy(snapshot)

    def repoint(current, old, new):
        return {name: swap(copy.deepcopy(current.get(name) if mentions(current.get(name), old) else snapshot.get(name)),
                           old, new) for name in members}

    return repoint


def references_to(kind, items, ident):
    """A Reference for each object of `kind` in `items` that mentions `ident`."""
    found = []
    for item in items:
        members = [name for name, value in item.items() if name != "id" and mentions(value, ident)]
        if members and isinstance(item.get("id"), str):
            found.append(Reference(kind, item["id"], repoint_members(item, members)))
    return found


def held(ctx, step, read):
    """{gateway: {member: [keyed hash]}} of what each affected gateway holds now: step.memo keeps it, never a value."""
    hashes = {}
    for name in step.affected:
        try:
            rows = read(ctx, name, step.id)
        except (ValueError, OSError, KeyError, TypeError, IndexError):
            continue
        if rows:
            hashes[name] = {member: sorted({ctx.hash(row.get(member)) for row in rows}) for member in rows[0]}
    return hashes


def gateway_list(ctx, name, path):
    """A list member of gateway `name`'s active configuration (e.g. device_config.dcfg_interfaces), or []."""
    nodes = ctx.gateway_values(name, [(path, None)])["values"][0]
    return [row for row in (nodes[0] if nodes and isinstance(nodes[0], list) else []) if isinstance(row, dict)]


_CONFIG = Path("device_config")


def active_config(ctx, name):
    """Gateway `name`'s whole active device configuration, in memory only."""
    nodes = ctx.gateway_values(name, [(_CONFIG, None)])["values"][0]
    if len(nodes) != 1 or not isinstance(nodes[0], dict):
        raise ValueError("the gateway's active configuration could not be read")
    return nodes[0]


def carriers(ctx, step):
    """The affected gateways whose active configuration names the step's object by id now (before a delete)."""
    found = []
    for name in step.affected:
        try:
            config = active_config(ctx, name)
        except (ValueError, OSError) as error:  # (runner 26: the read's own fixed reason, never its text)
            refuse("precondition", "gateway %s's active configuration cannot be read (reason: %s)" % (
                ctx.label(name), engine.reason_text(*engine.gateway_read_reason(error))))
        if mentions(config, step.id):
            found.append(name)
    return found


# ---- field shapes the path grammar lacks ----
class Refs(Field):
    """A list whose elements point at other objects by id, while a declaration names them by portal name:
    `source(ctx)` gives {name: id} and is refreshed by the kind (OwnKind.refresh) before every read. `member` is the
    element's id member (None: the element is the id itself); an add's value gives its other members."""

    def __init__(self, portal, *, source, member=None, **options):
        super().__init__(portal, **options)
        self.source, self.member, self.ids = source, member, {}

    def refresh(self, ctx):
        self.ids = self.source(ctx)

    def _items(self, document):
        items = Path(self.portal.text.rsplit("[", 1)[0]).get(document)
        return items if isinstance(items, list) else []

    def _is(self, element, ident):
        return element == ident if self.member is None else isinstance(element, dict) and element.get(self.member) == ident

    def get(self, document, key=None):
        ident = self.ids.get(key)
        found = [e for e in self._items(document) if ident is not None and self._is(e, ident)]
        if len(found) > 1:
            raise ValueError("%s lists %s twice" % (self.name, key))
        return found[0] if found else ABSENT

    def add(self, document, key, value):
        ident = self.ids.get(key)
        if ident is None or self.get(document, key) is not ABSENT:
            raise ValueError("%s: no single object named %s to add" % (self.name, key))
        element = ident if self.member is None else dict(value if isinstance(value, dict) else {}, **{self.member: ident})
        whole = Path(self.portal.text.rsplit("[", 1)[0])
        if isinstance(whole.get(document), list):
            whole.get(document).append(element)
        else:
            whole.put(document, None, [element])

    def put(self, document, key, value):
        element = self.get(document, key)
        if element is ABSENT or not isinstance(value, dict) or self.member is None:
            raise ValueError("%s: nothing to replace" % self.name)
        items = self._items(document)
        items[items.index(element)] = dict(value, **{self.member: self.ids[key]})

    def remove(self, document, key):
        element = self.get(document, key)
        if element is ABSENT:
            raise ValueError("%s: no element %s to remove" % (self.name, key))
        self._items(document).remove(element)

    def erase(self, document, key):
        if self.get(document, key) is not ABSENT:
            self.remove(document, key)

    def all(self, document):
        by_id = {ident: name for name, ident in self.ids.items()}
        return [(by_id.get(e if self.member is None else e.get(self.member)), e) for e in self._items(document)
                if self.member is None or isinstance(e, dict)]

    def show(self, value):
        by_id = {ident: name for name, ident in self.ids.items()}
        ident = value.get(self.member) if self.member is not None and isinstance(value, dict) else value
        return by_id.get(ident, value) if isinstance(ident, str) else value


class Keyed(Field):
    """A list of objects keyed by a member that may be nested (`at`, e.g. qos_match.cmap_name). The portal path
    selects by the member's last name, for the engine's whole-list restore; matching uses `at`. An add or a replace
    gives the element, and the key is written into it."""

    def __init__(self, portal, *, at, **options):
        super().__init__(portal, **options)
        self.at = Path(at)

    def _items(self, document):
        items = Path(self.portal.text.rsplit("[", 1)[0]).get(document)
        return items if isinstance(items, list) else ABSENT

    def _matching(self, document, key):
        items = self._items(document)
        return [e for e in items if isinstance(e, dict) and self.at.get(e) == key] if items is not ABSENT else []

    def _element(self, key, value):
        if not isinstance(value, dict):
            raise ValueError("%s takes a rule object" % self.name)
        element, node = copy.deepcopy(value), None
        node = element
        for member, _ in self.at.segments[:-1]:
            node = node.setdefault(member, {})
            if not isinstance(node, dict):
                raise ValueError("%s: the rule's key member is not an object" % self.name)
        node[self.at.segments[-1][0]] = key
        return element

    def get(self, document, key=None):
        found = self._matching(document, key)
        if len(found) > 1:
            raise ValueError("%s has two rules named %s" % (self.name, key))
        return found[0] if found else ABSENT

    def put(self, document, key, value):
        element = self.get(document, key)
        if element is ABSENT:
            raise ValueError("%s: no rule %s to replace" % (self.name, key))
        items = self._items(document)
        items[items.index(element)] = self._element(key, value)

    def add(self, document, key, value):
        items = self._items(document)
        if items is ABSENT or self.get(document, key) is not ABSENT:
            raise ValueError("%s: no list to add %s to, or it is there already" % (self.name, key))
        items.append(self._element(key, value))

    def remove(self, document, key):
        element = self.get(document, key)
        if element is ABSENT:
            raise ValueError("%s: no rule %s to remove" % (self.name, key))
        self._items(document).remove(element)

    def erase(self, document, key):
        for element in self._matching(document, key):
            self._items(document).remove(element)

    def all(self, document):
        items = self._items(document)
        return [(self.at.get(e), e) for e in items if isinstance(e, dict)] if items is not ABSENT else []


class Built(Field):
    """A keyed list whose added element the kind builds from a lookup (`source(ctx)` -> {key: element}), refreshed
    before every read: a policy's hub entry is the hub gateway's id, name and overlay address. The key names the
    object, so an add's value is null (or the key itself): any other value would be ignored, and is refused."""

    def __init__(self, portal, *, source, **options):
        options.setdefault("built", True)  # (the recipe check refuses an add whose value is not null or its key)
        super().__init__(portal, **options)
        self.source, self.elements = source, {}

    def refresh(self, ctx):
        self.elements = self.source(ctx)

    def resolve(self, ctx, step, key, value):
        if value not in (None, key):
            refuse("shape", "an add of %s builds its element from the object the key names; give null as its value"
                   % self.name)
        return super().resolve(ctx, step, key, value)

    def add(self, document, key, value):
        if key not in self.elements:
            raise ValueError("%s: no single object named %s" % (self.name, key))
        super().add(document, key, copy.deepcopy(self.elements[key]))


class Either(Field):
    """One field at the first of several paths the live object has: two portal shapes of the same member, told
    apart by the object itself (a capability probe, never a version check). `at(index)` places a create."""

    def __init__(self, *portals, **options):
        super().__init__(portals[0], **options)
        self.alternatives = tuple(Path(p) for p in portals)

    def _path(self, document):
        for path in self.alternatives:
            if path.get(document) is not ABSENT:
                return path
        for path in self.alternatives:
            if len(path.segments) == 1 or isinstance(Path(path.text.rsplit(".", 1)[0]).get(document), dict):
                return path
        return self.alternatives[0]

    def get(self, document, key=None):
        return self._path(document).get(document, key)

    def put(self, document, key, value):
        self._path(document).put(document, key, value)

    def erase(self, document, key):
        for path in self.alternatives:
            path.erase(document, key)

    def all(self, document):
        value = self.get(document)
        return [] if value is ABSENT else [(None, value)]


class Deep(Field):
    """A member the portal object never shows (a write-only secret inside an object member): a write makes the plain
    members on its way."""

    def put(self, document, key, value):
        if value is not ABSENT:
            node = document
            for member, _ in self.portal.segments[:-1]:
                node = node.setdefault(member, {})
        self.portal.put(document, key, value)


class One(Field):
    """A list member set to exactly one value (an email channel's receivers, an NTP configuration's servers): the
    declaration gives that one value, a destination by reference."""

    def get(self, document, key=None):
        items = self.portal.get(document)
        return items[0] if isinstance(items, list) and len(items) == 1 else items

    def put(self, document, key, value):
        self.portal.put(document, None, value if value is ABSENT or isinstance(value, list) else [value])


# ---- the base of every kind here ----
class OwnKind(Kind):
    """A kind of the tenant's own objects. `key_member` is the member a declared name matches (a created object is
    found by its handle); `defaults` the members a create needs that no declared field sets; `required` the fields a
    create must declare; `readonly` the members a re-create leaves out."""

    key_member = "name"
    defaults = {}
    required = ()
    readonly = ()
    carried = False  # the gateways' configurations name the object by id: a delete is proved on them (check)

    def proved_by(self, proof, *field_names):
        """These fields' delivery proof: "site" (the gateways' configuration version), "policy" or "object"."""
        for name in field_names:
            self.fields[name].proof = proof

    def refresh(self, ctx):
        for field in self.fields.values():
            if isinstance(field, (Refs, Built)):
                field.refresh(ctx)

    def list(self, ctx):
        """Every object of the kind (the engine's Kind.list, where it has one: a GraphQL-only kind overrides it)."""
        return ctx.list(ctx.resource(self))

    def resolve(self, ctx, obj):
        name, found = obj["name"], None
        created = ctx.created.get((self.name, name))
        if created is not None:
            self.refresh(ctx)  # (R-FIX12 P3-5: read() may not: a policy's swallows it; a plan refuses when it fails)
            found = self.read(ctx, created["id"])
        else:
            items = [item for item in self.list(ctx) if item.get(self.key_member) == name]
            found = items[0] if len(items) == 1 else None
            self.refresh(ctx)
        if not isinstance(found, dict) or not isinstance(found.get("id"), str):
            refuse("shape", "no single %s named %s on this portal" % (self.name, ctx.label(name)))
        return found

    def read(self, ctx, ident):
        self.refresh(ctx)
        return ctx.get_object(self, ident)

    def scope(self, ctx, gateways):
        self.refresh(ctx)
        return super().scope(ctx, gateways)

    def uses(self, ctx, obj):
        """The names of the gateways the object reaches; by default every gateway of the tenant (tenant-wide)."""
        return ctx.tenant_gateway_names()

    def policy_ids(self, ctx, obj):
        """The policies through which the object reaches what uses them: their gateways, and the BWAN clients of the
        client templates that name them (§2.15). None by default."""
        return []

    def affected(self, ctx, current, step):
        return sorted(set(self.uses(ctx, current))) if isinstance(current, dict) else []

    def create_body(self, ctx, step, fields, tag):
        body = copy.deepcopy(self.defaults)
        for field, value in fields:
            place(body, field, value)
        body[self.tag] = tag
        return body

    def recreate_body(self, ctx, step, snapshot):
        body = super().recreate_body(ctx, step, snapshot)
        for member in self.readonly:
            body.pop(member, None)
        for path in self.volatile_paths:
            path.erase(body, None)
        return body

    def guards(self, ctx, step):
        """The destination rule (§2.17) on every external field, keys included; a plain list's added key in its
        field's grammar; a create's required fields; then the kind's own guards."""
        for field, op, key, value in step.ops:
            if op == "add" and type(field) is Field and value in (ABSENT, key) and not valid(field.parse, key):
                refuse("shape", "%s %s: %s is not a valid %s" % (self.name, ctx.label(step.object), ctx.label(key),
                                                                 field.key))
            if not field.external or field.secret is not None or op == "remove":
                continue
            targets = [key] if field.key is not None and value in (ABSENT, key) else []
            targets.extend(leaves(value) if value is not ABSENT and value is not None else ())
            for target in targets:
                if not destination_allowed(ctx, field, target):
                    refuse("destination", "%s %s: %s is neither on the operator's list of %s destinations nor a "
                           "device of this testbed" % (self.name, ctx.label(step.object), ctx.label(target),
                                                       " or ".join(field.destinations)))
        if step.op == "create":
            missing = [name for name in self.required if name not in step.entry["fields"]]
            if missing:
                refuse("shape", "a %s Ilai creates needs %s" % (self.name, ", ".join(missing)))
        if step.op == "delete" and self.carried:
            step.memo["carried"] = carriers(ctx, step)
        if step.op != "create" and isinstance(step.current, dict):  # (a client policy's clients: §2.15)
            reach(ctx, step, policy_clients(ctx, self.policy_ids(ctx, step.current)))
        self.guard(ctx, step)

    def guard(self, ctx, step):
        """The kind's own guards: raise Refusal before any write."""

    def check(self, ctx, step, phase):
        """A carried object's delete proved on each gateway that named it: it no longer does, and after the restore it
        names the re-created object (F13). Then the kind's own check."""
        names = step.memo.get("carried") or [] if step.op == "delete" else []
        new = (step.receipt or {}).get("recreated_id")

        def shown():
            for name in names:
                config = active_config(ctx, name)
                if mentions(config, step.id) or (phase == "restore" and not (new and mentions(config, new))):
                    return False
            return True

        if names and not until(shown):
            raise Conflict("UNDELIVERED", "ILAI: the gateways that named %s %s do not show its %s" % (
                self.name, step.id, "delete" if phase == "change" else "re-creation"))
        for name in names:  # (each named the object before, and its own copy shows the change now)
            ctx.shown(name)
        self.own_check(ctx, step, phase)

    def own_check(self, ctx, step, phase):
        """The kind's own liveness proof after delivery (Kind.check): raise Conflict when it does not hold."""

    def fixed(self, step, *field_names):
        """Fields only a create sets (a type, a provider): changing them on an existing object is refused."""
        if step.op == "replace" and declared(step, *field_names):
            refuse("shape", "a %s's %s is fixed when it is created" % (self.name, declared(step, *field_names)[0][0].name))


# ---- policies ----
def _hubs(ctx):
    found = {}
    for gateway in gateways(ctx):
        config = raw(gateway)
        if config.get("dcfg_role") == "hub" and isinstance(gateway.get("name"), str):
            found[gateway["name"]] = {"ovlay_id": gateway.get("id"), "ovlay_name": gateway["name"], "ptd_type": "hub",
                                      "ovlay_ipv4": raw(config, "dcfg_overlay").get("ovlay_ipv4")}
    return found


def _toggle(path):
    return Field(path, classes=("careful",), value=FLAG, optional=True)


def _collector_values(value, path):
    """Every address at `path` (members, through lists) below `value`; a comma list (SNMP's v1/v2c allowed IPs) split.
    A value of another type is kept as it is, so that it is refused as no allowed destination."""
    if not path:
        if isinstance(value, list):
            return [item for element in value for item in _collector_values(element, ())]
        if isinstance(value, str):
            return [part.strip() for part in value.split(",") if part.strip()]
        return [] if value is None else [value]
    if isinstance(value, list):
        return [item for element in value for item in _collector_values(element, path)]
    if isinstance(value, dict) and path[0] in value:
        return _collector_values(value[path[0]], path[1:])
    return []


def _repoint_assignments(gateway, old):
    """A gateway's assignments of policy `old` put back on the re-created policy: the segments and the client policy
    that held it, taken from the snapshot (the portal may have dropped them with the policy); nothing else changes."""
    snapshot = raw(copy.deepcopy(gateway))
    segments = {s.get("vnet_name"): s["vnet_policy"] for s in snapshot.get("dcfg_virtual_networks") or []
                if isinstance(s, dict) and isinstance(s.get("vnet_policy"), dict) and s["vnet_policy"].get("vpol_id") == old}
    client = raw(snapshot, "dcfg_client").get("policy")
    client = client if isinstance(client, dict) and client.get("policy_id") == old else None

    def repoint(current, old_id, new_id):
        config = copy.deepcopy(raw(current))
        for segment in config.get("dcfg_virtual_networks") or []:
            if isinstance(segment, dict) and segment.get("vnet_name") in segments:
                segment["vnet_policy"] = dict(segments[segment["vnet_name"]], vpol_id=new_id)
        if client is not None and isinstance(config.get("dcfg_client"), dict):
            config["dcfg_client"]["policy"] = dict(client, policy_id=new_id)
        return {"device_config_raw": config}

    return repoint


class PolicyKind(OwnKind):
    """Policies (§1.4): a whole-body PATCH of /v2/policies/{id} (F1), delivered as the gateways' activated_policies
    (F3). A change reaches every gateway the policy is assigned to and every hub it lists; it is proved on the ones
    assigned it (holders), the only ones whose activated_policies list it."""

    resource = "/v2/policies"
    graphql = "policy"
    served = True  # (a serving tenant's MTHub fetches it: getMTHubServedPolicy)
    actions = {"update": "policy:update", "create": "policy:create", "delete": "policy:delete"}
    create = delete = True
    delivery = "policy"
    required = ("type",)
    # A create's bodies: the smallest each raw configuration's JSON schema accepts. The site service validates each one
    # (mgmt site/internal/handlers/policy/validator.go, monowasm's ajv over common/infschemas), and each schema requires
    # its version (policycfgschema.yaml pcfg_schemaver, default 5; destinationscfgschema.yaml descfg_schemaver, 6;
    # productivityscorecfgschema.yaml prodscore_schemaver, 1): {} answers 400. The destinations are rest-gateway's own
    # blank (handlers/policy/resources/destination_config.json), the types the portal's own defaults carry.
    #
    # R27b (A34): policy_config_raw also carries the objects this kind's own fields address -- pcfg_general_settings
    # (syslog, netflow, snmp), pcfg_firewall (its two switches and its rule list), pcfg_url_filter (with the
    # pcfg_uf_blocked_categories its schema requires, empty) and pcfg_qos_policies (empty). Each member is one the schema
    # declares, with its default value (policycfgschema.yaml: additionalProperties false, no required member but
    # pcfg_uf_blocked_categories), so the body is still schema-valid and a policy Ilai creates can be populated with any
    # field a policy made in the portal UI can, instead of refusing "this portal's policy has no syslog".
    defaults = {"destinations_config_raw": {"descfg_schemaver": 6, "generic_ipsec": [], "ovlay_hublist": []},
                "policy_config_raw": {"pcfg_schemaver": 5, "pcfg_type": "PolicyConfiguration",
                                      "pcfg_general_settings": {"pcfg_syslog_enabled": False,
                                                                "pcfg_snmp_enabled": False,
                                                                "pcfg_netflow": {"pcfg_nf_enabled": False}},
                                      "pcfg_firewall": {"pcfg_firewall_enabled": False,
                                                        "pcfg_fw_stateful_enabled": False, "pcfg_fw_policies": []},
                                      "pcfg_url_filter": {"pcfg_uf_enabled": False,
                                                          "pcfg_uf_blocked_categories": []},
                                      "pcfg_qos_policies": []},
                "productivity_score_config_raw": {"prodscore_schemaver": 1, "type": "ProductivityScoreConfiguration"},
                "disabled": False}

    def __init__(self):
        super().__init__()
        general = "policy_config_raw.pcfg_general_settings."
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "type": Field("type", classes=("careful",), value=TOKEN),
            "disabled": Field("disabled", classes=("careful",), value=FLAG),
            "hubs": Built("destinations_config_raw.ovlay_hublist[ovlay_name=$key]", source=_hubs, classes=("careful",),
                          key="hub", ops=("add", "remove"), value=engine.scalar(r"[^\x00-\x1f\x7f]{1,128}",
                                                                              nullable=True)),
            "qos_rule": Keyed("policy_config_raw.pcfg_qos_policies[cmap_name=$key]", at="qos_match.cmap_name",
                              classes=("careful",), key="rule", ops=("replace", "add", "remove"), value=rule),
            "firewall_rule": Keyed("policy_config_raw.pcfg_firewall.pcfg_fw_policies[fw_name=$key]", at="fw_name",
                                   classes=("careful",), key="rule", ops=("replace", "add", "remove"), value=rule),
            "firewall": _toggle("policy_config_raw.pcfg_firewall.pcfg_firewall_enabled"),
            "firewall_stateful": _toggle("policy_config_raw.pcfg_firewall.pcfg_fw_stateful_enabled"),
            "url_filter": _toggle("policy_config_raw.pcfg_url_filter.pcfg_uf_enabled"),
            "syslog": _toggle(general + "pcfg_syslog_enabled"),
            "netflow": _toggle(general + "pcfg_netflow.pcfg_nf_enabled"),
            "snmp": _toggle(general + "pcfg_snmp_enabled"),
        }
        self.proved_by("policy", *self.fields)

    def policy_ids(self, ctx, obj):
        return [obj["id"]] if isinstance(obj.get("id"), str) else []

    # What each toggle sends to (infcfgex_types.go PolicyConfigGeneralSettings): its collectors' addresses, and for SNMP
    # its traps' and the hosts it lets poll the gateway.
    COLLECTORS = {"syslog": (("pcfg_syslog_servers", "server_ip"),),
                  "netflow": (("pcfg_netflow", "pcfg_nf_exporter_settings", "nf_collector_settings", "nf_ip"),),
                  "snmp": (("pcfg_snmp_traps", "snmpt_server"), ("pcfg_snmp_v3_traps", "snmpt_server"),
                           ("pcfg_snmp", "snmp_allowed_ip"), ("pcfg_snmp_v3_polling_config", "snmp_allowed_ip"))}

    def guard(self, ctx, step):
        """The type is fixed. T6: a toggle switched on sends to its collectors, each a testbed address or a host the
        operator listed."""
        self.fixed(step, "type")
        settings = raw(raw(step.desired or {}, "policy_config_raw"), "pcfg_general_settings")
        host = Field("collector", classes=("external",), external=True, destinations=("host",))
        for name, paths in sorted(self.COLLECTORS.items()):
            if not any(field.name == name and value is True for field, _, _, value in declared(step, name)):
                continue
            for path in paths:
                for target in _collector_values(settings, path):
                    if not destination_allowed(ctx, host, target):
                        refuse("destination", "policy %s's %s sends to a collector that is neither a testbed address "
                               "nor a host on the operator's list" % (ctx.label(step.object), name))

    def uses(self, ctx, obj):
        found = set(policy_users(ctx, [obj["id"]])) if isinstance(obj.get("id"), str) else set()
        hubs = {e.get("ovlay_id") for e in raw(obj, "destinations_config_raw").get("ovlay_hublist") or []
                if isinstance(e, dict)}
        found.update(names(g for g in gateways(ctx) if g.get("id") in hubs))
        return sorted(found)

    def read(self, ctx, ident):
        """The policy by id. The hub elements an add builds are refreshed when the portal gives its gateways, but reading
        the policy back, or putting it back, never needs them: a gateway the portal does not give (gateways() has no
        answer for it) leaves the change unproved, and must not leave it unrestored."""
        try:
            self.refresh(ctx)
        except ValueError:
            pass
        return ctx.get_object(self, ident)

    def holders(self, ctx, ident):
        """The gateways assigned the policy now: only they list it in activated_policies (sitePolicies). The hubs it
        lists, and every other gateway of its blast radius (uses), stay in the proof: none of them may list it."""
        return policy_users(ctx, [ident])

    def references(self, ctx, current):
        ident = current["id"]
        # (R30c A-NEW-1: `assigned` and `client_policy` are tri-state now -- a malformed member raises NoAnswer from
        # here, so a reference that cannot be read is never "no reference". The row's id is already a string:
        # gateways() refuses a row without one (P0-2).)
        found = [Reference("gateway", g["id"], _repoint_assignments(g, ident)) for g in gateways(ctx)
                 if ident in assigned(g) or ident == client_policy(g)]
        templates = engine.kinds().get("client_template")
        if templates is not None:
            found.extend(references_to("client_template", [t for t in ctx.list(ctx.resource(templates))
                                                           if t.get("policy_id") == ident], ident))
        return found

# ---- WAN-link (overlay) tags ----
_INTERFACES = Path("device_config.dcfg_interfaces")


class WanTagKind(OwnKind):
    """WAN-link and overlay tags (§1.4): /v2/tags, or /v2/overlay-tags on a portal that serves that collection (each
    with its own shape of the interval and the type). A change reaches every gateway whose links or policies carry
    the tag; site-impact-worker bumps those (F3), so a field's delivery is the gateways' version, and a delete is
    proved on the gateways that named the tag."""

    resource = ("/v2/tags", "/v2/overlay-tags")
    graphql = "overlayTag"
    actions = {"update": "overlaytag:update", "create": "overlaytag:create", "delete": "overlaytag:delete"}
    create = delete = True
    delivery = "object"
    carried = True
    required = ("type",)

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "description": Field("description", classes=("safe",), value=NOTE, optional=True),
            "enabled": Field("enabled", classes=("careful",), value=FLAG, optional=True),
            "frequency": Either("frequency", "config.wan_link_frequency", classes=("careful",),
                                value=engine.integer(100, 30000)),
            "type": Either("type", "config.type", classes=("careful",), value=TOKEN),
        }
        self.proved_by("site", "name", "enabled", "frequency", "type")

    def policy_ids(self, ctx, obj):
        return [p["id"] for p in referring_policies(ctx, obj["id"])] if isinstance(obj.get("id"), str) else []

    def uses(self, ctx, obj):
        if not isinstance(obj.get("id"), str):
            return []
        found = set(names(referring_gateways(ctx, obj["id"])))
        found.update(policy_users(ctx, [p["id"] for p in referring_policies(ctx, obj["id"])]))
        return sorted(found)

    def body(self, ctx, current, desired):
        body = super().body(ctx, current, desired)
        if body and isinstance(current.get("type"), str):  # (a tag's PATCH names its own type)
            body.setdefault("type", current["type"])
        return body

    def create_body(self, ctx, step, fields, tag):
        nested = ctx.resource(self) != self.resource[0]  # (the collection's own shape: config.* or top level)
        body = {}
        for field, value in fields:
            path = field.alternatives[-1 if nested else 0] if isinstance(field, Either) else field.portal
            node = body
            for member, _ in path.segments[:-1]:
                node = node.setdefault(member, {})
            node[path.segments[-1][0]] = value
        body[self.tag] = tag
        return body

    def guard(self, ctx, step):
        self.fixed(step, "type")

    def references(self, ctx, current):
        ident = current["id"]
        return (references_to("gateway", referring_gateways(ctx, ident), ident)
                + references_to("policy", referring_policies(ctx, ident), ident))

    def own_check(self, ctx, step, phase):
        """A WAN-link tag's probe interval on the links that carry it (R:4197-4231)."""
        if step.op != "replace" or not declared(step, "frequency"):
            return
        want = value_of(step, "frequency") if phase == "change" else self.fields["frequency"].get(step.current)

        seen = set()

        def shown():
            seen.clear()
            for name in step.affected:
                for link in gateway_list(ctx, name, _INTERFACES):
                    tagged = raw(link, "intf_overlay").get("ovly_tag_link")
                    if isinstance(tagged, dict) and tagged.get("id") == step.id:
                        if tagged.get("probe_freq_ms") != want:
                            return False
                        seen.add(name)
            return True

        if not until(shown):
            raise Conflict("UNDELIVERED", "ILAI: the links carrying wan_tag %s do not show its probe interval" % step.id)
        for name in seen:  # (a gateway with no link that carries the tag shows nothing)
            ctx.shown(name)


# ---- address, device and gateway groups ----
_ADDRESS_TYPES = ("ipv4", "ipv6", "mac")


def _address(value):
    """An address group member as declared: its address and type, optionally its tags and segment (never an id)."""
    if not isinstance(value, dict) or set(value) - {"address", "type", "tags", "segment_id"} or not {
            "address", "type"} <= set(value):
        raise ValueError("a member is {address, type, tags?, segment_id?}")
    if not valid(HOST, value["address"]) or value["type"] not in _ADDRESS_TYPES:
        raise ValueError("a member's address is a host address of type %s" % ", ".join(_ADDRESS_TYPES))
    if "tags" in value and (not isinstance(value["tags"], list) or not all(valid(LABEL, t) for t in value["tags"])):
        raise ValueError("a member's tags are labels")
    if "segment_id" in value and (type(value["segment_id"]) is not int or not 0 <= value["segment_id"] <= 65535):
        raise ValueError("a member's segment is a segment number")
    return no_ids(value)


def _address_body(ctx, step, key, value):
    """The POST body of one added member, in this group (a removed one comes back as it was: the engine's
    SubCollection.restore_body)."""
    return dict(value if isinstance(value, dict) else {}, name=key, group_ids=[step.id])


class AddressGroupKind(OwnKind):
    """Address groups (§1.4). Policies refer to them by id; the gateways those policies are assigned to fetch them
    (site-impact-worker bumps those, F3). Their members are a sub-collection, added and removed one at a time, by
    name. A group with members is not deleted, and a member another group shares is not removed: neither could be
    put back exactly."""

    resource = "/v2/address-groups"
    graphql = "addressGroup"
    actions = {"update": "addressgroup:update", "create": "addressgroup:create", "delete": "addressgroup:delete"}
    create = delete = True
    delivery = "object"
    carried = True
    required = ("usage_type",)
    readonly = ("latest_member_modified_at",)
    volatile = ("latest_member_modified_at",)
    member_path = "address-objects"

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME, proof="site"),
            "description": Field("description", classes=("safe",), value=NOTE, optional=True),
            "metadata_tags": Field("metadata_tags[=$key]", classes=("safe",), key="tag", ops=("add", "remove"),
                                   key_is_value=True,
                                   value=LABEL),
            "usage_type": Field("usage_type", classes=("careful",), value=TOKEN),
        }
        # (site-impact-worker moves the gateways whose policies use a changed group, F3: a change of the group's own
        # fields or its members is proved by a configuration each takes after the write, review 3 P1-C; the group's
        # own version need not move for a member)
        self.proved_by("site", *self.fields)
        self.members = {"addresses": engine.SubCollection(
            self.member_path, match="name", classes=("careful",), key="address", value=_address, body=_address_body,
            proof="site")}

    def policy_ids(self, ctx, obj):
        return [p["id"] for p in referring_policies(ctx, obj["id"])] if isinstance(obj.get("id"), str) else []

    def uses(self, ctx, obj):
        if not isinstance(obj.get("id"), str):
            return []
        return policy_users(ctx, [p["id"] for p in referring_policies(ctx, obj["id"])])

    def references(self, ctx, current):
        return references_to("policy", referring_policies(ctx, current["id"]), current["id"])

    def guard(self, ctx, step):
        self.fixed(step, "usage_type")
        if step.op == "delete":
            status, data = ctx.get("%s/%s/%s" % (ctx.resource(self), step.id, self.member_path), {"first": 1})
            if status != 200 or not isinstance(data, dict) or data.get("data") != []:
                refuse("unprovable-restore", "%s %s has members (or they cannot be read), which a delete could not "
                       "put back" % (self.name, ctx.label(step.object)))
        for member in getattr(step, "members", None) or ():
            if member.get("op") == "add" and not isinstance(member.get("value"), dict):
                refuse("shape", "address %s added to %s %s needs its address and type" % (
                    ctx.label(member.get("key")), self.name, ctx.label(step.object)))
            if member.get("op") == "remove" and len((member.get("before") or {}).get("group_ids") or ()) > 1:
                refuse("unprovable-restore", "address %s of %s %s is in other groups too, which removing it could "
                       "not put back" % (ctx.label(member.get("key")), self.name, ctx.label(step.object)))


class DeviceGroupKind(AddressGroupKind):
    """Device groups (§1.4): their own fields (their members come and go with devices, through no sub-collection).
    The portal creates one together with its first device, so this runner neither creates nor deletes them."""

    resource = "/v2/device-groups"
    actions = {"update": "addressgroup:update"}
    create = delete = False
    required = ()

    def __init__(self):
        super().__init__()
        self.members = None
        del self.fields["usage_type"]
        self.fields["disjoint_set"] = Field("disjoint_set_id", classes=("careful",),
                                            value=engine.scalar(r"[^\x00-\x1f\x7f]{0,64}"), optional=True)
        self.proved_by("site", *self.fields)  # (an address group's processor moves a device group's gateways too)


def _gateway_ids(ctx):
    return unique(gateways(ctx))


def _member(value):
    if not isinstance(value, dict) or set(value) - {"is_standby", "hub_set"}:
        raise ValueError("a member takes only is_standby and hub_set")
    if "is_standby" in value and type(value["is_standby"]) is not bool:
        raise ValueError("is_standby is true or false")
    if "hub_set" in value and value["hub_set"] not in (0, 1):
        raise ValueError("hub_set is 0 or 1")
    return value


class GatewayGroupKind(OwnKind):
    """Gateway groups (hub sets, §1.4): members by gateway name; policies list a hub group by its id. A gateway takes
    a group only through the policies that list it: dplaneapi puts the group's first active hub in the policy's hub
    list and next hops, an answer it caches for 5 minutes (policy.utils.go), and infhostd resolves the group again
    only when it takes a new configuration. No processor of site-impact-worker moves a gateway for a group, so a
    change to a group a policy lists, or its restore, may never reach a gateway: it is refused. An unused group
    reaches no gateway's configuration, and its change claims no delivery (the lease still holds its members)."""

    resource = "/v2/gateway-groups"
    graphql = "gatewayGroup"
    actions = {"update": "sitegroup:update", "create": "sitegroup:create", "delete": "sitegroup:delete"}
    create = delete = True
    delivery = None
    required = ("type",)
    defaults = {"gateways": []}

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "description": Field("description", classes=("safe",), value=NOTE, optional=True),
            "geo_ip": Field("geo_ip_enabled", classes=("careful",), value=FLAG),
            "type": Field("type", classes=("careful",), value=TOKEN),
            "members": Refs("gateways[id=$key]", source=_gateway_ids, member="id", classes=("careful",),
                            key="gateway", ops=("replace", "add", "remove"), value=_member),
        }

    def policy_ids(self, ctx, obj):
        return [p["id"] for p in referring_policies(ctx, obj["id"])] if isinstance(obj.get("id"), str) else []

    def uses(self, ctx, obj):
        ids = {m.get("id") for m in obj.get("gateways") or [] if isinstance(m, dict)}
        found = set(names(g for g in gateways(ctx) if g.get("id") in ids))
        if isinstance(obj.get("id"), str):
            found.update(policy_users(ctx, [p["id"] for p in referring_policies(ctx, obj["id"])]))
        return sorted(found)

    def references(self, ctx, current):
        return references_to("policy", referring_policies(ctx, current["id"]), current["id"])

    def guard(self, ctx, step):
        self.fixed(step, "type")
        used = referring_policies(ctx, step.id) if step.op != "create" and isinstance(step.id, str) else []
        if used:
            refuse("unprovable-restore", "policy %s uses gateway_group %s: a gateway takes a change to it only when "
                   "something else gives it a new configuration (no portal worker does for a group, and dplaneapi "
                   "caches the group for 5 minutes), so neither the change nor its restore could be proved" % (
                       ctx.label(used[0].get("name")), ctx.label(step.object)))


# ---- custom apps ----
_APPS = Path("device_config.capp_custom_app_list")
_CAPP_PROTOCOLS = {"tcp": "TCP", "udp": "UDP", "icmp": "ICMP", "ipv4": "IPv4"}  # (dplaneapi customapp.utils.go)
_PORTS = re.compile(r"([1-9][0-9]{0,4})(?:-([1-9][0-9]{0,4}))?")
_HOST = re.compile(r"[!-~]{1,253}")


def _port_ranges(text):
    """A definition's port range as the portal shows it back ("443", "8000-8080", comma-joined; rest-gateway's
    portRangeToProto and protoToRest): [(start, end)], or ValueError for one it would show otherwise."""
    ranges = []
    for part in text.split(","):
        match = _PORTS.fullmatch(part)
        start, end = (int(match.group(1)), int(match.group(2) or match.group(1))) if match else (0, 0)
        if not match or max(start, end) > 65535 or (match.group(2) is not None and start == end):
            raise ValueError("a port range is a port (443) or two different ones (8000-8080), comma-joined")
        ranges.append((start, end))
    return ranges


def _definitions(value):
    """A custom app's definitions in the portal's list form (REST v2 CustomAppDefinitions) as it shows them back: 1 to
    64 entries, each a host, with web_access (true or false; false when not given), a port range and a protocol (tcp,
    udp, icmp or ipv4) when it has them. Never empty: the portal's write leaves the definitions as they were for an
    empty list."""
    if not isinstance(value, list) or not 0 < len(value) <= 64:
        raise ValueError("definitions are a list of 1 to 64 entries (the portal never empties them)")
    for entry in value:
        if not isinstance(entry, dict) or not set(entry) <= {"web_access", "host", "port_range", "protocol"}:
            raise ValueError("a definition takes host, web_access, port_range and protocol")
        if not isinstance(entry.get("host"), str) or not _HOST.fullmatch(entry["host"]):
            raise ValueError("a definition's host is a host name or address")
        if "web_access" in entry and type(entry["web_access"]) is not bool:
            raise ValueError("a definition's web_access is true or false")
        if "port_range" in entry and (not isinstance(entry["port_range"], str) or not _port_ranges(entry["port_range"])):
            raise ValueError("a definition's port range is a string")
        if "protocol" in entry and entry["protocol"] not in _CAPP_PROTOCOLS:
            raise ValueError("a definition's protocol is tcp, udp, icmp or ipv4")
    return no_ids(value)


def _shown_definitions(ctx, step, key, value):
    """The definitions as the portal shows them back: web_access on each (false when not given)."""
    return [dict({"web_access": False}, **entry) for entry in value] if isinstance(value, list) else value


def _kept(entries):
    """The definitions_v2 the portal keeps for a written definitions list, one definition per entry (restToProto), in
    the comparable form of _held."""
    return [(bool(entry.get("web_access")), (entry.get("host"),), tuple(_port_ranges(entry["port_range"]))
             if entry.get("port_range") else (), entry.get("protocol"), ()) for entry in entries or []]


def _held(v2):
    """An app's definitions_v2 in a comparable form: web_access, hosts, port ranges, protocol, address groups."""
    return [(bool(d.get("web_access")), tuple(d.get("hosts") or ()), tuple(
        (r.get("start"), r.get("end")) for r in d.get("port_range") or () if isinstance(r, dict)),
        d.get("protocol") or None, tuple(d.get("address_group_ids") or ())) if isinstance(d, dict) else d
        for d in v2 or []]


# (each field's member in the portal's form, and in a gateway's copy of the app: infmgmt GetCustomApps fetches them)
_CAPP_MEMBERS = {"name": ("name", "capp_name"), "enabled": ("enabled", "capp_enabled"),
                 "category": ("category_id", "category_id"), "definitions": ("definitions", "capp_definitions")}


def _capp_form(app, names):
    """Custom app `app` (the portal's form) as a gateway's capp_custom_app_list holds its members `names` (dplaneapi
    customapp.utils.go): the name, enabled, the category (0 when unset), and each definition's host, port range and
    protocol (upper case; "" when unset), in any order. A gateway holds no definition's web_access."""
    form = {}
    for name in names:
        value = (app or {}).get(_CAPP_MEMBERS[name][0])
        if name == "category":
            value = value or 0
        elif name == "definitions":
            value = sorted((entry.get("host"), entry.get("port_range") or "", _CAPP_PROTOCOLS.get(entry.get("protocol"),
                           "")) for entry in value or [] if isinstance(entry, dict))
        form[_CAPP_MEMBERS[name][1]] = value
    return form


def _capp_shown(entry, names):
    """The same members of a gateway's capp_custom_app_list entry."""
    form = {}
    for name in names:
        value = entry.get(_CAPP_MEMBERS[name][1])
        if name == "definitions":
            value = sorted((d.get("capp_def_host"), d.get("capp_def_port_range") or "", d.get("capp_def_protocol") or "")
                           for d in value or [] if isinstance(d, dict))
        form[_CAPP_MEMBERS[name][1]] = value
    return form


class CustomAppKind(OwnKind):
    """Custom apps (§1.4): every gateway of the tenant fetches the list (F3), so a change reaches the whole tenant.
    Policies match an app by its virtual id, which a re-created app does not keep: an app a policy matches is not
    deleted."""

    resource = "/v2/custom-apps"
    graphql = "customApp"
    served = True  # (a serving tenant's MTHub fetches them: getMTHubServedCustomApps)
    actions = {"update": "customapp:update", "create": "customapp:create", "delete": "customapp:delete"}
    create = delete = True
    delivery = "object"
    volatile = ("vid",)

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME, gateway=None),
            "enabled": Field("enabled", classes=("careful",), value=FLAG),
            "category": Field("category_id", classes=("careful",), value=engine.integer(0, 100000), optional=True),
            # (the portal keeps them as definitions_v2, which it makes again from a written list: F8)
            "definitions": Field("definitions", classes=("careful",), value=_definitions, optional=True,
                                 fills=("definitions_v2",), resolve=_shown_definitions),
        }

    def recreate_body(self, ctx, step, snapshot):
        body = super().recreate_body(ctx, step, snapshot)
        sites = body.pop("sites", None)
        if isinstance(sites, list) and sites:
            body["site_ids"] = [s.get("site_id") for s in sites if isinstance(s, dict)]
        if isinstance(body.get("definitions_v2"), list) and body["definitions_v2"]:
            body.pop("definitions", None)  # (the portal takes definitions_v2 only without a list, and keeps it exactly)
        return body

    def guard(self, ctx, step):
        current, label = step.current or {}, ctx.label(step.object)
        vid = current.get("vid")
        if step.op == "delete" and vid is not None and any(mentions_value(p.get("policy_config_raw"), vid)
                                                           for p in policies(ctx)):
            refuse("unprovable-restore", "a policy matches custom app %s, and a re-created app could not be matched "
                   "by it again" % label)
        if step.op != "replace":
            return
        names = sorted({field.name for field, _, _, _ in step.ops})
        changed = engine.canonical(step.desired) != engine.canonical(current)
        if changed and _capp_form(step.desired, names) == _capp_form(current, names):
            refuse("unprovable-restore", "the gateways' copy of custom app %s would show no difference (it holds the "
                   "name, enabled, category and each definition's host, port range and protocol), so the change "
                   "could not be proved" % label)
        if declared(step, "definitions"):  # (the portal's write never empties them, nor keeps them grouped)
            if not current.get("definitions"):
                refuse("unprovable-restore", "custom app %s has no definitions, and the portal's write cannot empty "
                       "them again, so the restore could not put them back" % label)
            kept = current.get("definitions_v2")
            if kept is not None and _kept(current["definitions"]) != _held(kept):
                refuse("unprovable-restore", "custom app %s keeps definitions that group several hosts or name address "
                       "groups; written back through its definitions list they would differ, so the restore could "
                       "not put them back" % label)

    def own_check(self, ctx, step, phase):
        """The gateways' own copy of the tenant's custom apps shows the change, the new app, or the app gone: a
        change's every declared member as the gateway holds it (review 3, P1-C: never a member it showed before it
        fetched; the guard refuses a change that would show no difference there)."""
        ident = step.id
        if step.op == "delete" and phase == "restore":
            ident = (step.receipt or {}).get("recreated_id") or step.id
        present = not ((step.op == "create" and phase == "restore") or (step.op == "delete" and phase == "change"))
        names = sorted({field.name for field, _, _, _ in step.ops}) if step.op == "replace" else []
        want = _capp_form(step.desired if phase == "change" else step.current, names)

        def shown():
            for name in step.affected:
                listed = [a for a in gateway_list(ctx, name, _APPS) if a.get("id") == ident]
                if bool(listed) != present or (listed and _capp_shown(listed[0], names) != want):
                    return False
            return True

        if step.affected and not until(shown):
            raise Conflict("UNDELIVERED", "ILAI: the gateways' custom apps do not show the change to %s" % ident)
        for name in step.affected if present else ():  # (an app gone shows nothing a gateway never had: check())
            ctx.shown(name)


# ---- segments ----
class SegmentKind(OwnKind):
    """Segments (§1.4). Gateways name a segment by its network id and its name, neither of which a re-created segment
    keeps, so one a gateway uses is neither renamed nor deleted."""

    resource = "/v2/segments"
    graphql = "segment"
    actions = {"update": "segment:update", "create": "segment:create", "delete": "segment:delete"}
    create = delete = True
    delivery = "object"
    volatile = ("network_id",)

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "description": Field("description", classes=("safe",), value=NOTE, optional=True),
        }

    def uses(self, ctx, obj):
        network = obj.get("network_id")
        return [] if network is None else names(g for g in gateways(ctx) if any(
            isinstance(s, dict) and s.get("vnet_id") == network for s in raw(g).get("dcfg_virtual_networks") or []))

    def guard(self, ctx, step):
        if step.affected and (step.op == "delete" or declared(step, "name")):
            refuse("unprovable-restore", "segment %s is used by %s, whose configuration names it" % (
                ctx.label(step.object), ", ".join(ctx.label(n) for n in step.affected[:4])))


# ---- NTP configurations ----
class NtpConfigKind(OwnKind):
    """NTP configurations (§1.4): a change reaches the gateways assigned the configuration, and the default one every
    gateway that has none. The servers are outside destinations (§2.17)."""

    resource = "/v2/ntp-configs"
    graphql = "ntpConfig"
    actions = {"update": "ntpconfig:update", "create": "ntpconfig:create", "delete": "ntpconfig:delete"}
    create = delete = True
    delivery = "object"
    carried = True
    required = ("servers",)

    def __init__(self):
        super().__init__()
        external = dict(classes=("careful", "external"), external=True, destinations=("host",), value=HOST,
                        proof="site")
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "servers": One("servers", **external),
            "server": Field("servers[=$key]", key="server", ops=("add", "remove"), key_is_value=True, **external),
        }

    def uses(self, ctx, obj):
        ident, found = obj.get("id"), []
        for gateway in gateways(ctx):
            chosen = raw(raw(gateway), "dcfg_general").get("dcfg_ntp_servers")
            chosen = chosen.get("ntp_servers_id") if isinstance(chosen, dict) else None
            if (ident and chosen == ident) or (not chosen and obj.get("is_default")):
                found.append(gateway)
        return names(found)

    def references(self, ctx, current):
        return references_to("gateway", referring_gateways(ctx, current["id"]), current["id"])

    def guard(self, ctx, step):
        if step.op == "delete" and (step.current or {}).get("is_default"):
            refuse("unprovable-restore", "ntp_config %s is the tenant's default, which a re-created one would not be"
                   % ctx.label(step.object))


# ---- link monitors ----
_LINKMON = Path("device_config.iss_linkmonconfig")
_TARGETS = ("ipv4", "ipv6", "fqdn")


class LinkMonitorKind(OwnKind):
    """Link monitors (§1.4): a target every gateway of the tenant probes (iss_linkmonconfig), named by its target. One
    is only added (created, and removed at restore) or removed (deleted, and re-created at restore), never changed.
    A link monitor has no member to carry a tag, so a create is known by its target (one a monitor already has is
    refused). No GraphQL type carries a monitor's own rights, so the tenant's allowedActions decide (rights "tenant").
    Each change is proved on every gateway's own list of probed targets."""

    resource = "/v2/link-monitors"
    rights = "tenant"
    actions = {"create": "linkmonitor:create", "delete": "linkmonitor:delete"}
    create = delete = True
    delivery = "object"

    def __init__(self):
        super().__init__()
        self.pending = {}  # create tag -> body: what owned() recognizes the new monitor by, in this process only
        self.fields = {target: Field(target, classes=("careful", "external"), external=True, destinations=("host",),
                                     value=HOST, optional=True) for target in _TARGETS}

    def resolve(self, ctx, obj):
        created = ctx.created.get((self.name, obj["name"]))
        items = [self.read(ctx, created["id"])] if created else [
            item for item in ctx.list(ctx.resource(self)) if obj["name"] in (item.get(t) for t in _TARGETS)]
        if len(items) != 1 or not isinstance(items[0], dict) or not isinstance(items[0].get("id"), str):
            refuse("shape", "no single link monitor for %s on this portal" % ctx.label(obj["name"]))
        return items[0]

    def create_body(self, ctx, step, fields, tag):
        body = {field.name: value for field, value in fields}
        self.pending[tag] = dict(body)
        return body

    def owned(self, obj, tag):
        body = self.pending.get(tag)
        return body is not None and all(obj.get(name) == value for name, value in body.items())

    def guard(self, ctx, step):
        if step.op == "replace":
            refuse("shape", "a link monitor is only added or removed")
        if step.op == "create":
            if len(step.entry["fields"]) != 1:
                refuse("shape", "a link monitor has exactly one target: ipv4, ipv6 or fqdn")
            target = next(iter(step.desired.values()))
            if any(target in (item.get(t) for t in _TARGETS) for item in ctx.list(ctx.resource(self))):
                refuse("create", "a link monitor for %s exists already" % ctx.label(target))

    def own_check(self, ctx, step, phase):
        obj = step.current or step.desired or {}
        target = next((obj.get(t) for t in _TARGETS if obj.get(t)), None)
        present = (step.op == "create") == (phase == "change")

        def shown():
            return all(any(target in (row.get("cpdpsrv_" + t) for t in _TARGETS)
                           for row in gateway_list(ctx, name, _LINKMON)) == present for name in step.affected)

        if target and not until(shown):
            raise Conflict("UNDELIVERED", "ILAI: the gateways' link monitors do not show the change to %s" % step.id)
        for name in step.affected if target and present else ():  # (a monitor gone shows nothing on its own)
            ctx.shown(name)


# ---- the tenant ----
class TenantKind(OwnKind):
    """The lease's own tenant (§1.4, §1.5): its labels and name (every gateway's iss_tenant) and its description.
    Another tenant is excluded. Disabling it, or changing the domains Ilai and the gateways reach it on, is refused
    by the lockout rule; its parent and type (moving it) are another tenant's business and not fields here."""

    resource = "/v2/tenants"
    graphql = "tenant"
    actions = {"update": "tenant:update"}
    delivery = "object"

    def __init__(self):
        super().__init__()
        self.fields = {
            "labels": Field("labels[=$key]", classes=("careful",), key="label", ops=("add", "remove"), value=LABEL,
                            key_is_value=True, gateway="device_config.iss_tenant.nddb_labels[=$key]"),
            "name": Field("name", classes=("careful",), value=NAME, gateway="device_config.iss_tenant.it_name"),
            "description": Field("description", classes=("safe",), value=NOTE, optional=True),
            "enabled": Field("enabled", classes=("careful", "identity"), value=FLAG),
            "domains": Field("domains[=$key]", classes=("careful", "identity", "path"), path="management",
                             key="domain", ops=("add", "remove"), value=HOST, key_is_value=True),
        }

    def resolve(self, ctx, obj):
        found = self.read(ctx, ctx.tenant) if isinstance(ctx.tenant, str) else None
        if not isinstance(found, dict) or found.get("name") != obj["name"]:
            refuse("excluded", "only the lease's own tenant may be changed; tenant %s is another tenant, which is "
                   "excluded" % ctx.label(obj["name"]))
        return found

    def scope(self, ctx, gateways):
        own = self.read(ctx, ctx.tenant) if isinstance(ctx.tenant, str) else None
        return [own] if own else []

    def guard(self, ctx, step):
        if value_of(step, "enabled") is False:
            refuse("lockout", "disabling the tenant would revoke every account, Ilai's own included")
        if declared(step, "domains"):
            refuse("lockout", "the tenant's domains are where Ilai and every gateway reach it; Ilai never changes them")


# ---- RADIUS servers ----
def _radius_secrets(ctx, name, ident):
    """The copies of RADIUS server `ident`'s secret that gateway `name` holds (dot1x and Wi-Fi), in memory only."""
    found = []
    for interface in gateway_list(ctx, name, _INTERFACES):
        inline = list(interface.get("intf_radius_inline") or [])
        wifi = raw(raw(interface, "intf_wireless"), "wifi_encryption").get("wencr_radius_inline")
        inline.extend(wifi if isinstance(wifi, list) else [wifi] if isinstance(wifi, dict) else [])
        found.extend({"secret": e.get("rad_secret")} for e in inline if isinstance(e, dict) and e.get("id") == ident)
    return found


def gateway_proof(ctx, step, phase, read, wants):
    """A functional proof (§2.14) by the copies the affected gateways hold: after the change each copy is the new
    value (`wants`: {member: value}); after the restore each gateway holds exactly what it held before (step.memo).
    Compared as keyed hashes, polled within the delivery bound."""
    before = step.memo.get("held") or {}
    seen = set()

    def proved():
        seen.clear()
        for name in step.affected:
            rows = read(ctx, name, step.id)
            if not rows:
                if phase == "restore" and name in before:
                    return False
                continue
            for member, want in wants.items():
                got = sorted({ctx.hash(row.get(member)) for row in rows})
                if got != ([ctx.hash(want)] if phase == "change" else (before.get(name) or {}).get(member)):
                    return False
            seen.add(name)
        return bool(seen) or (step.op == "create" and phase == "change")

    if not until(proved):
        return False
    for name in seen:  # (the gateways whose own copy is the value: only they show the change)
        ctx.shown(name)
    return True


class RadiusServerKind(OwnKind):
    """RADIUS servers (§1.5). The portal never returns the secret (F10); the gateways whose interfaces use the server
    hold a copy, which is the functional proof. A change to the secret needs a leased gateway holding it, and the
    original from the operator's store (restore: ref:). A new server no gateway uses yet needs no gateway proof."""

    resource = "/v2/radius-servers"
    graphql = "radiusServer"
    actions = {"update": "radius:update", "create": "radius:create", "delete": "radius:delete"}
    create = delete = True
    delivery = "site"
    required = ("ip", "secret")

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "ip": Field("ip", classes=("careful", "external"), external=True, destinations=("host",), value=HOST),
            "port": Field("port", classes=("careful",), value=engine.integer(1, 65535), optional=True),
            "ip_bind_disabled": Field("ip_bind_disabled", classes=("careful",), value=FLAG, optional=True),
            "secret": Field("secret", classes=("secret", "careful"), secret="write-only", proof="radius-on-gateways",
                            optional=True, length=32),
        }
        self.proved_by("site", "ip", "port", "ip_bind_disabled")

    def uses(self, ctx, obj):
        return names(referring_gateways(ctx, obj["id"])) if isinstance(obj.get("id"), str) else []

    def references(self, ctx, current):
        return references_to("gateway", referring_gateways(ctx, current["id"]), current["id"])

    def secret_present(self, obj, field):
        return True if field.name == "secret" else None  # (every RADIUS server has its shared secret)

    def guard(self, ctx, step):
        if step.op == "replace" and declared(step, "secret"):
            step.memo["held"] = held(ctx, step, _radius_secrets)
            if not step.memo["held"]:
                refuse("unprovable-restore", "no leased gateway holds radius_server %s's secret, so a change to it "
                       "cannot be proved" % ctx.label(step.object))

    def proof(self, ctx, step, name, phase):
        return name == "radius-on-gateways" and gateway_proof(ctx, step, phase, _radius_secrets,
                                                             {"secret": value_of(step, "secret")})


# ---- SNMPv3 users ----
_SNMP_JQ = ("[.snmp_v3_users[]? | {snmp_user_id, snmp_passphrase, snmp_priv_key, snmp_security_level, "
            "snmp_auth_protocol, snmp_priv_protocol}]")
_SNMP_PY = ("import json; u = json.load(open('/etc/snmp/snmp_config.json')).get('snmp_v3_users') or []; "
            "print(json.dumps([{k: x.get(k) for k in ('snmp_user_id', 'snmp_passphrase', 'snmp_priv_key', "
            "'snmp_security_level', 'snmp_auth_protocol', 'snmp_priv_protocol')} "
            "for x in u if isinstance(x, dict)], separators=(',', ':')))")
SNMP_READ = "sh -c %s" % shlex.quote(
    "if command -v jq >/dev/null 2>&1; then jq -c %s /etc/snmp/snmp_config.json; else python3 -c %s; fi"
    % (shlex.quote(_SNMP_JQ), shlex.quote(_SNMP_PY)))
_SNMP_SECRETS = {"auth_passphrase": "snmp_passphrase", "privacy_key": "snmp_priv_key"}
_SNMP_SETTINGS = {"security_level": "snmp_security_level", "auth_protocol": "snmp_auth_protocol",
                  "privacy_protocol": "snmp_priv_protocol"}
# How a gateway writes them (infmgmt_sites.go snmpV3UserFromGQL): the portal's value, its case and separators aside.
_SNMPD = {"security_level": ({"NOAUTHNOPRIV": "noAuthNoPriv", "AUTHNOPRIV": "authNoPriv", "AUTHPRIV": "authPriv"},
                             "authPriv"),
          "auth_protocol": ({"SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256", "SHA384": "SHA-384",
                             "SHA512": "SHA-512"}, ""),
          "privacy_protocol": ({"AES128": "AES", "AES256": "AES-256"}, "")}


def snmpd(name, value):
    """The form a gateway's /etc/snmp/snmp_config.json holds of an SNMPv3 user's setting `name` (an unknown level is
    authPriv there, an unknown protocol empty)."""
    table, default = _SNMPD[name]
    return table.get(re.sub(r"[^A-Z0-9]", "", value.upper()) if isinstance(value, str) else "", default)


def _snmp_users(ctx, name, ident):
    """Gateway `name`'s copy of SNMPv3 user `ident` (/etc/snmp/snmp_config.json, F10), over the private path."""
    for line in reversed(str(ctx.gateway_command(name, SNMP_READ) or "").splitlines()):
        if line.strip().startswith("["):
                    return [{member: r.get(member) for member in list(_SNMP_SECRETS.values()) + list(_SNMP_SETTINGS.values())}
                    for r in json.loads(line) if isinstance(r, dict) and r.get("snmp_user_id") == ident]
    raise ValueError("the gateway's SNMP configuration is unreadable")


class SnmpUserKind(OwnKind):
    """SNMPv3 users (§1.4). Every gateway of the tenant fetches them with their passphrase and key (F10), which the
    portal never returns; a gateway's copy is the functional proof, and the originals come from the operator's store
    (restore: ref:)."""

    resource = "/v2/snmp-users"
    graphql = "snmpUser"
    actions = {"update": "snmpuser:update", "create": "snmpuser:create", "delete": "snmpuser:delete"}
    create = delete = True
    delivery = "object"
    required = ("security_level",)

    def __init__(self):
        super().__init__()
        secret = dict(classes=("secret", "careful"), secret="write-only", proof="snmp-on-gateways", optional=True,
                      length=32)
        self.fields = {
            "security_level": Field("security_level", classes=("careful",), value=TOKEN),
            "auth_protocol": Field("auth_protocol", classes=("careful",), value=TOKEN, optional=True),
            "privacy_protocol": Field("privacy_protocol", classes=("careful",), value=TOKEN, optional=True),
            "auth_passphrase": Field("auth_passphrase", **secret),
            "privacy_key": Field("privacy_key", **secret),
        }

    def secret_present(self, obj, field):
        """The security level says which credentials a user holds (the portal never returns them)."""
        level = obj.get("security_level") if isinstance(obj, dict) else None
        holding = {"no_auth_no_priv": (), "auth_no_priv": ("auth_passphrase",),
                   "auth_priv": ("auth_passphrase", "privacy_key")}.get(level)
        return None if holding is None or field.name not in _SNMP_SECRETS else field.name in holding

    def guard(self, ctx, step):
        if step.op == "replace" and declared(step, *_SNMP_SECRETS, *_SNMP_SETTINGS):
            step.memo["held"] = held(ctx, step, _snmp_users)
            if not step.memo["held"] and declared(step, *_SNMP_SECRETS):
                refuse("unprovable-restore", "no leased gateway holds snmp_user %s, so a change to its credentials "
                       "cannot be proved" % ctx.label(step.object))

    def proof(self, ctx, step, name, phase):
        wants = {_SNMP_SECRETS[f.name]: value for f, _, _, value in declared(step, *_SNMP_SECRETS)}
        return name == "snmp-on-gateways" and gateway_proof(ctx, step, phase, _snmp_users, wants)

    def check(self, ctx, step, phase):
        """The level and protocols have no path in a gateway's configuration (N8): each gateway that holds the user
        fetches it itself into /etc/snmp/snmp_config.json, where after the change its copy shows the new setting in
        snmpd's words, and after the restore exactly what it held before."""
        super().check(ctx, step, phase)
        wants = {_SNMP_SETTINGS[f.name]: snmpd(f.name, value) for f, _, _, value in declared(step, *_SNMP_SETTINGS)}
        if step.op == "replace" and wants and step.memo.get("held") and not gateway_proof(
                ctx, step, phase, _snmp_users, wants):
            raise Conflict("UNPROVED", "ILAI: the gateways that hold snmp_user %s do not show its %s %s" % (
                ctx.label(step.object), ", ".join(sorted(f.name for f, _, _, _ in declared(step, *_SNMP_SETTINGS))),
                "as the change has it" if phase == "change" else "as they held it before"))


# ---- VPN peers ----
def _location(value):
    if not isinstance(value, dict) or set(value) != {"lat", "lng"} or not all(
            type(value[k]) in (int, float) and -180 <= value[k] <= 180 for k in value):
        raise ValueError("a location is {lat, lng}")
    return value


class VpnPeerKind(OwnKind):
    """Third-party VPN peers (§1.4). The peer object holds no secret: each tunnel to it, in a gateway's
    vnet_ipsec_tunnels, holds its PSK (the gateway kind's field). Those tunnels are the peer's references: a re-created
    peer gets them back, PSKs exactly as they were. Its address is an outside destination (§2.17). A field reaches
    the gateways with tunnels to the peer (their version); a delete is proved on them by the peer's id."""

    resource = "/v2/vpnpeers"
    graphql = "vpnPeer"
    actions = {"update": "vpnpeer:update", "create": "vpnpeer:create", "delete": "vpnpeer:delete"}
    create = delete = True
    delivery = "object"
    carried = True
    required = ("ip_address", "type", "location", "dh_group", "pfs", "encryption", "hash", "dpd_timeout",
                "ike_sa_lifetime", "ipsec_sa_lifetime")
    defaults = {"description": "", "ikev2": {}}
    readonly = ("disabled_at",)

    def __init__(self):
        super().__init__()
        seconds = engine.integer(1, 10 ** 7)
        ike = dict(classes=("careful",), optional=True)
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "description": Field("description", classes=("safe",), value=NOTE, optional=True),
            "ip_address": Field("ip_address", classes=("careful", "external"), external=True, destinations=("host",),
                                value=HOST),
            "type": Field("type", classes=("careful",), value=TOKEN),
            "location": Field("location", classes=("safe",), value=_location, optional=True),
            "ip_location": Field("ip_location", classes=("safe",), value=FLAG, optional=True),
            "dpd_timeout": Field("ikev2.dpd_timeout", value=seconds, **ike),
            "ike_sa_lifetime": Field("ikev2.ike_sa_lifetime", value=seconds, **ike),
            "ipsec_sa_lifetime": Field("ikev2.ipsec_sa_lifetime", value=seconds, **ike),
            "encryption": Field("ikev2.encryption", value=TOKEN, **ike),
            "hash": Field("ikev2.hash", value=TOKEN, **ike),
            "dh_group": Field("ikev2.dh_group", value=engine.integer(1, 64), **ike),
            "pfs": Field("ikev2.pfs", value=FLAG, **ike),
        }
        self.proved_by("site", *(name for name, field in self.fields.items() if "careful" in field.classes))

    def uses(self, ctx, obj):
        return names(referring_gateways(ctx, obj["id"])) if isinstance(obj.get("id"), str) else []

    def references(self, ctx, current):
        return references_to("gateway", referring_gateways(ctx, current["id"]), current["id"])


# ---- controllers ----
_CONTROLLERS = Path("device_config.iss_controllers")
# QE's own FRR read (InfiotDevice.vtysh_execute: vtysh in the infiot_spoke container, on hubs too).
BGP_READ = "docker exec infiot_spoke vtysh --config_dir /etc/frr -c 'show ip bgp summary json'"
OPERATOR_NRN = re.compile(r"nrn:[A-Za-z0-9_-]+:site:[A-Za-z0-9_-]*:[A-Za-z0-9_-]*:controller-operator:[A-Za-z0-9_-]+")
PEER_RESOURCES = {"cpu": 50, "mem": 104857600}  # a new controller's request (R:6191)
CONTROLLER_RELEASE = 900  # the operator's release of an unprovisioned controller (R:6188)


def _sessions(ctx, name):
    """{peer address: state} of gateway `name`'s BGP sessions (R:6457-6463), over the private path."""
    text = str(ctx.gateway_command(name, BGP_READ) or "")
    data = json.loads(text[text.find("{"):]) if "{" in text else {}
    peers = (data.get("ipv4Unicast") or {}).get("peers") if isinstance(data, dict) else None
    return {ip: p.get("state") for ip, p in (peers if isinstance(peers, dict) else {}).items() if isinstance(p, dict)}


def _established(ctx, name):
    return {ip for ip, state in _sessions(ctx, name).items() if state == "Established"}


def _given(ctx, name):
    """The controllers' overlay addresses gateway `name` was given (iss_controllers, R:6448-6454)."""
    return {row.get("ovlay_ipv4") for row in gateway_list(ctx, name, _CONTROLLERS) if row.get("ovlay_ipv4")}


def _controller_psks(ctx, name, ident):
    return [{"psk": raw(row, "ovlay_auth").get("ovlay_auth_psk")} for row in gateway_list(ctx, name, _CONTROLLERS)
            if row.get("id") == ident]


def _complete(controller):
    """A controller that serves the tenant: an operator, a public IPv4 and an overlay public key (R:6350-6353)."""
    return all(isinstance(controller.get(k), str) and controller.get(k)
               for k in ("operator_nrn", "public_ipv4", "overlay_pubkey"))


def _operator_status(ctx, step):
    """(controller, its operator's status) as the portal reads them now, or (None, None)."""
    path = "%s/%s" % (collection(ctx, "controller", "/v2/controllers"), step.id)
    status, controller = ctx.get(path)
    if status != 200 or not isinstance(controller, dict):
        return None, None
    status, operator = ctx.get(path + "/operator_status")
    return controller, operator if status == 200 and isinstance(operator, dict) else {}


def _released(ctx, step):
    """The operator released the unprovisioned controller: can_delete at its current generation (R:6576-6584)."""
    controller, operator = _operator_status(ctx, step)
    return controller is not None and operator.get("can_delete") is True and (
        operator.get("generation") == controller.get("generation"))


def _provisioned(ctx, step):
    """The operator provisioned the new controller: its overlay public key, at its generation, without an error
    (R:6534-6550)."""
    controller, operator = _operator_status(ctx, step)
    current = controller is not None and operator.get("generation") == controller.get("generation")
    return current and not operator.get("error") and bool(controller.get("overlay_pubkey"))


class ControllerKind(OwnKind):
    """Controllers (§1.4, generalising R:6602-6795), written with QE's system token and named by overlay address.
    Every gateway of the tenant has a path to each (§2.16): an existing one may change only while every leased
    gateway keeps an established session to another, and every session must come back. Its PSK is write-only on the
    portal; the gateways hold it (iss_controllers), which is its proof. Its version is a software version
    (lab_upgrade). A controller Ilai creates is made as runner 18 makes one (a free operator and its address, the
    version the tenant's controllers share), proved provisioned and given to every leased gateway with an established
    session, and removed at restore by provision:false, the operator's release and a DELETE (a multi-write delete).
    An existing controller is never deleted: its PSK could not be put back."""

    resource = "/v2/controllers"
    graphql = "controller"
    actions = {"update": "controller:update", "create": "controller:create", "delete": "controller:delete"}
    credential = "system"
    delivery = "object"
    create = True
    key_member = "overlay_ip"
    volatile = ("nrn", "generation")

    def __init__(self):
        super().__init__()
        self.pending = {}  # create tag -> the operator a new controller is known by (its nrn), in this process only
        path = dict(classes=("careful", "path"), path="controller")
        self.fields = {
            "schedule": Field("schedule", value=FLAG, optional=True, **path),
            "public_ipv4": Field("public_ipv4", value=ipv4, **path),
            "cpu": Field("resource_request.cpu", classes=("careful",), value=engine.integer(1, 64000)),
            "memory": Field("resource_request.mem", classes=("careful",), value=engine.integer(1, 2 ** 40)),
            "psk": Deep("overlay_auth.psk", classes=("secret", "path"), secret="write-only", proof="controller-psk",
                        path="controller", optional=True, length=32),
            "version": Field(classes=("delegated",), refusal=SOFTWARE),
        }

    def body(self, ctx, current, desired):
        body = super().body(ctx, current, desired)
        if "overlay_auth" in body:  # (the portal takes the PSK with the controller's own public key)
            body["overlay_auth"] = {"public_key": current.get("overlay_pubkey"), "psk": raw(body, "overlay_auth").get("psk")}
        return body

    def create_body(self, ctx, step, fields, tag):
        """A new controller as runner 18 makes one (R:6668-6750): an operator whose nrn and address no controller of
        the tenant uses (not the default one first, then the most recently modified), the software version the
        tenant's complete controllers share, one replica, provisioned; then the declared settings."""
        controllers = ctx.list(ctx.resource(self))
        versions = {c.get("version") for c in controllers if _complete(c)}
        if len(versions) != 1 or not isinstance(next(iter(versions)), str):
            refuse("shape", "the tenant's controllers share no single software version for a new one to take")
        used = {c.get(k) for c in controllers for k in ("operator_nrn", "public_ipv4")}
        free = []
        for operator in ctx.list("/v2/controller-operators"):
            nrn = operator.get("nrn") if isinstance(operator, dict) else None
            ips = [operator.get("public_ipv4")] + list(operator.get("public_ipv4s") or []) if nrn else []
            ip = next((i for i in ips if isinstance(i, str) and valid(ipv4, i) and i not in used), None)
            if isinstance(nrn, str) and OPERATOR_NRN.fullmatch(nrn) and nrn not in used and ip:
                free.append((bool(operator.get("default")), str(operator.get("modified_at") or ""), nrn, ip))
        if not free:
            refuse("shape", "the tenant has no free controller operator for a new controller")
        free.sort(key=lambda entry: entry[1], reverse=True)
        free.sort(key=lambda entry: entry[0])
        _, _, nrn, ip = free[0]
        body = {"operator_nrn": nrn, "public_ipv4": ip, "version": versions.pop(), "replicas": 1, "provision": True,
                "schedule": True, "resource_request": dict(PEER_RESOURCES)}
        for field, value in fields:
            place(body, field, value)
        self.pending[tag] = nrn
        return body

    def owned(self, obj, tag):
        return tag in self.pending and obj.get("operator_nrn") == self.pending[tag]

    def delete_plan(self, ctx, step):
        """A created controller's removal (R:6553-6602): unprovisioned, released by its operator, then deleted."""
        return [engine.PlanWrite("PATCH", {"provision": False}), engine.PlanWait(_released, CONTROLLER_RELEASE),
                engine.PlanWrite("DELETE")]

    def secret_present(self, obj, field):
        return True if field.name == "psk" else None  # (every provisioned controller pairs a PSK with its key)

    def guard(self, ctx, step):
        if step.op == "create" and declared(step, "public_ipv4", "psk"):
            refuse("shape", "a new controller takes its operator's address, and its operator makes its keys")
        if declared(step, "public_ipv4"):  # (T6: gateways reach it there; only an address of its own operator)
            nrn = (step.current or {}).get("operator_nrn")
            own = [o for o in ctx.list("/v2/controller-operators") if isinstance(o, dict) and o.get("nrn") == nrn]
            addresses = {a for o in own for a in [o.get("public_ipv4")] + list(o.get("public_ipv4s") or [])}
            if not nrn or value_of(step, "public_ipv4") not in addresses:
                refuse("destination", "controller %s's address must be one of its operator's" % ctx.label(step.object))
        if declared(step, "psk") and not (step.current or {}).get("overlay_pubkey"):
            refuse("shape", "controller %s has no public key to pair its PSK with" % ctx.label(step.object))
        others = {c.get("overlay_ip") for c in ctx.list(ctx.resource(self))
                  if c.get("id") != step.id and isinstance(c.get("overlay_ip"), str) and c.get("overlay_pubkey")}
        sessions = {}
        for name in sorted(ctx.gateways):
            try:
                sessions[name] = sorted(_established(ctx, name))
            except (ValueError, OSError):
                refuse("controller-path", "gateway %s's controller sessions cannot be read" % ctx.label(name))
            if not others & set(sessions[name]):
                refuse("controller-path", "gateway %s has no established session to another controller, so "
                       "controller %s may not change now" % (ctx.label(name), ctx.label(step.object)))
        step.memo["sessions"] = sessions
        if declared(step, "psk"):
            step.memo["held"] = held(ctx, step, _controller_psks)
            if not step.memo["held"]:
                refuse("unprovable-restore", "no leased gateway holds controller %s's PSK" % ctx.label(step.object))

    def proof(self, ctx, step, name, phase):
        return name == "controller-psk" and gateway_proof(ctx, step, phase, _controller_psks,
                                                         {"psk": value_of(step, "psk")})

    def own_check(self, ctx, step, phase):
        """§2.16: a created controller provisioned and given to every leased gateway with an established session, and
        after its removal given to none, with no session (R:6593-6599); every controller session a leased gateway had
        before is established again. A change only a trigger expects to take a session down may do so until the
        restore."""
        if step.op == "create":
            overlay = (step.created or {}).get("overlay_ip")
            present = phase == "change"

            def placed():
                if present and not _provisioned(ctx, step):
                    return False
                for name in sorted(ctx.gateways):
                    given = overlay in _given(ctx, name)
                    session = overlay in (_established(ctx, name) if present else set(_sessions(ctx, name)))
                    if (given, session) != (present, present):
                        return False
                return True

            if not isinstance(overlay, str) or not until(placed, factor=2):
                raise Conflict("CONTROLLER_PATH", "ILAI: the created controller %s was not %s" % (
                    step.id, "given to every leased gateway with an established session" if present
                    else "removed from every leased gateway"))
            for name in sorted(ctx.gateways) if present else ():  # (each was given the new controller itself)
                ctx.shown(name)
        before = step.memo.get("sessions") or {}
        if (phase == "change" and is_trigger(ctx)) or not before:
            return
        if not until(lambda: all(set(ips) <= _established(ctx, name) for name, ips in before.items())):
            raise Conflict("CONTROLLER_PATH", "ILAI: a leased gateway's controller sessions did not all come back "
                           "after the change to controller %s" % (step.id or step.object))


# ---- CA certificates ----
_PEM = re.compile(r"(?:-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+-----END CERTIFICATE-----\n?)+")


def _pem(value):
    if not _PEM.fullmatch(value):
        raise ValueError("expected PEM certificates (never a private key)")
    return value


# frontql's Tenant.isServiceTenant (tenant.resolvers.go): the tenant's own service flag
SERVICE_QUERY = "query { tenant { id isServiceTenant } }"


class CaCertificateKind(OwnKind):
    """CA certificates (§1.5): a trust anchor of the whole tenant; certificates only, never a key. No gateway's
    configuration holds one, but dplaneapi serves them to gateways that ask, and nothing a gateway shows proves it took
    a change, so no delivery is claimed and a change that may reach a gateway is refused:
      - getMthubCaCertificates gives an MTHub its own tenant's (infmgmt_mthub.go, into its IKE CA directory). An MTHub
        is a hub of a service tenant (infcfg UpdateMTHubMeshNode; dcfg_role is only hub or spoke), and the mthub
        service's SearchCACertificates asserts a service tenant and searches that tenant's; an MTHub that serves this
        tenant belongs to its service tenant, and takes this tenant's id and environment (GetMthubServedTenants),
        never its CA certificates. So a change is refused while the tenant is a service tenant, or that cannot be read;
      - getUserAuthCaCertificates gives every gateway of the tenant that asks each valid certificate whose
        client_auth_enabled is true (caCertificateServesUserAuth: to verify a user's auth token). No gateway at master
        asks yet, but nothing the runner reads proves that the testbed's release does not (review 4, P2-4). So a
        change to a certificate whose client_auth_enabled is true before or after, or cannot be read, is refused."""

    resource = "/v2/ca-certificates"
    graphql = "caCertificate"
    actions = {"update": "cacert:update", "create": "cacert:create", "delete": "cacert:delete"}
    create = delete = True
    delivery = None
    required = ("pem",)

    def guard(self, ctx, step):
        try:
            service = ((ctx.graphql(SERVICE_QUERY) or {}).get("tenant") or {}).get("isServiceTenant")
        except ValueError:
            service = None
        if service is not False:
            refuse("unprovable-restore", "%s: its hubs are MTHubs, which fetch the tenant's CA certificates "
                   "themselves, and nothing they show proves they took a change to ca_certificate %s" % (
                       "the tenant is a service tenant" if service is True else
                       "the portal did not say whether the tenant is a service tenant", ctx.label(step.object)))
        before = False if step.op == "create" else (step.current or {}).get("client_auth_enabled")
        after = value_of(step, "client_auth") if declared(step, "client_auth") else before
        if before is not False or after is not False:
            refuse("unprovable-restore", "ca_certificate %s %s client authentication: the portal gives such a "
                   "certificate to every gateway of the tenant that asks (getUserAuthCaCertificates), and nothing a "
                   "gateway shows proves it took the change" % (ctx.label(step.object), (
                       "would serve" if before is False else "serves" if before is True else
                       "may serve (the portal does not say whether it serves)")))

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("careful",), value=NAME),
            "disabled": Field("disabled", classes=("careful",), value=FLAG, optional=True),
            "client_auth": Field("client_auth_enabled", classes=("careful",), value=FLAG, optional=True),
            "pem": Field("pem_encoded", classes=("careful",), text=True, value=engine.text(_pem)),
        }


# ---- notification channels ----
def _transport(obj):
    """A channel's transport as the portal shows it: "email" (receivers), "webhook" (a URL) or "pagerduty" (the
    portal shows a PagerDuty channel's configuration as an empty object), or None."""
    config = raw(obj, "config")
    return "email" if "receivers" in config else "webhook" if "url" in config else "pagerduty" if (
        isinstance(obj, dict) and obj.get("config") == {}) else None


class NotificationChannelKind(OwnKind):
    """Notification channels (§1.4, §2.17): no gateway; every mailbox and webhook comes from the operator's list. The
    webhook's shared secret and PagerDuty's routing key are write-only (restore: ref:); their functional proof is the
    channel's own test message (the portal's POST <channel>/test, an allowed proof action), so a secret changes only on
    a channel whose destinations are all allowed. A new PagerDuty channel is refused: its destination is no value the
    operator's list can name."""

    resource = "/v2/notification-channels"
    graphql = "notificationChannel"
    actions = {"update": "notificationchannel:update", "create": "notificationchannel:create",
               "delete": "notificationchannel:delete"}
    create = delete = True
    delivery = None
    defaults = {"config": {}}
    volatile = ("nrn",)
    proof_actions = {"send-test": engine.ProofAction("POST", "test")}

    def __init__(self):
        super().__init__()
        secret = dict(classes=("secret",), secret="write-only", proof="channel-test", optional=True)
        self.fields = {
            "name": Field("name", classes=("safe",), value=NAME),
            "note": Field("note", classes=("safe",), text=True, value=engine.text(limit=1000, nullable=True),
                          optional=True, publish="value"),
            "email": One("config.receivers", classes=("external",), external=True, destinations=("email",),
                         value=engine.scalar(r"[^@\s]{1,64}@[^@\s]{1,190}"), optional=True),
            "webhook": Field("config.url", classes=("external",), external=True, destinations=("url",),
                             value=engine.scalar(r"https?://\S{1,240}"), optional=True,
                             publish="digest"),  # (a webhook's URL often carries its key: shown as a digest)
            "shared_secret": Field("config.shared_secret", **secret),
            "routing_key": Field("config.routing_key", **secret),
        }

    def affected(self, ctx, current, step):
        return []

    def secret_present(self, obj, field):
        """Email channels hold no secret, a PagerDuty one its routing key; a webhook's shared secret is optional and
        never shown, so whether it holds one is unknown."""
        transport = _transport(obj)
        if transport is None or field.name not in ("shared_secret", "routing_key"):
            return None
        if field.name == "routing_key":
            return transport == "pagerduty"
        return None if transport == "webhook" else False

    def listed(self, ctx, obj):
        """Whether every destination of the channel is allowed (§2.17): its test message goes nowhere else."""
        config = raw(obj, "config")
        targets = [("webhook", config.get("url"))] + [("email", r) for r in config.get("receivers") or ()]
        return _transport(obj) in ("email", "webhook") and all(
            destination_allowed(ctx, self.fields[name], target) for name, target in targets if target is not None)

    # The one transport that uses each secret: its test message is the secret's proof. On any other the secret is never
    # sent, so the test message would "prove" it whatever the portal kept (an unset one put back unset too).
    USED_BY = {"shared_secret": "webhook", "routing_key": "pagerduty"}

    def guard(self, ctx, step):
        if step.op == "create" and not {"email", "webhook"} & set(step.entry["fields"]):
            refuse("destination", "a notification channel Ilai creates sends to a listed mailbox or webhook")
        for name, transport in sorted(self.USED_BY.items()):
            if declared(step, name) and any(_transport(obj) != transport
                                            for obj in (step.current, step.desired) if obj is not None):
                refuse("unprovable-restore", "notification channel %s is no %s channel, so it never sends its %s and "
                       "no test message could prove it" % (ctx.label(step.object), transport, name))
        if declared(step, "shared_secret", "routing_key") and not all(
                self.listed(ctx, obj) for obj in (step.current, step.desired) if obj is not None):
            refuse("destination", "notification channel %s sends to a destination that is not on the operator's list, "
                   "so its test message cannot prove a secret" % ctx.label(step.object))

    def proof(self, ctx, step, name, phase):
        if name != "channel-test":
            return False
        current = self.read(ctx, step.id)
        if current is None or not self.listed(ctx, current):
            return False
        status, _ = ctx.action(self, step.id, "send-test")
        return status in (200, 204)  # (delivered: a 202 only queued it, which proves nothing about the secret)


# ---- registration ----
# Only the collections of §2.4 step 7 make the tenant fingerprint.
FINGERPRINTED = ("policy", "wan_tag", "segment", "address_group", "device_group", "gateway_group", "custom_app",
                 "ntp_config", "link_monitor", "tenant")


def kinds():
    """Fresh instances of every kind here: {name: Kind} (tests enter engine.registry(kinds()))."""
    found = {"policy": PolicyKind(), "wan_tag": WanTagKind(), "address_group": AddressGroupKind(),
             "device_group": DeviceGroupKind(), "gateway_group": GatewayGroupKind(), "custom_app": CustomAppKind(),
             "segment": SegmentKind(), "ntp_config": NtpConfigKind(), "link_monitor": LinkMonitorKind(),
             "tenant": TenantKind(), "radius_server": RadiusServerKind(), "snmp_user": SnmpUserKind(),
             "vpn_peer": VpnPeerKind(), "controller": ControllerKind(), "ca_certificate": CaCertificateKind(),
             "notification_channel": NotificationChannelKind()}
    for name, kind in found.items():
        kind.fingerprint = name in FINGERPRINTED
    return found


for _name, _kind in kinds().items():
    engine.register(_name, _kind)
