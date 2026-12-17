"""Ilai autonomy: runner 19's identity kinds, beside ilai_portal_engine.py (docs/design/portal-config.md §1.5, §2.15).

Users, user groups, API tokens, cloud accounts, client templates and clients of the leased testbed's own tenant, with
the lockout rule (T4): what a transaction creates is tagged and removed at restore, and on every identity that existed
before it (Ilai's own credentials among them, since they existed before) it never deletes, disables or expires
anything, never lowers a role or removes a group membership, and never changes who signs in. A user Ilai creates gets
a mailbox from the operator's list (§2.17), since the portal emails it. A created token's value goes only to the
private restore record, and the token proves itself by authenticating one read.

The shared parts (the base kind, the destination rule, the gateway reads) are ilai_portal_tenant's.
"""
import copy
import datetime
import re

import ilai_portal_engine as engine
from ilai_portal_engine import ABSENT, Conflict, Field
import ilai_portal_tenant as tenant
from ilai_portal_tenant import (FLAG, LABEL, NAME, NOTE, SOFTWARE, OwnKind, Refs, declared, instant, preexisting, raw,
                                reach, refuse, value_of)


def graphql_list(ctx, query, field, shape):
    """Every node of the GraphQL connection `field` that `query` reads (paged by first/after), each through `shape`
    (None for a node to leave out)."""
    items, after = [], None
    for _ in range(200):
        connection = (ctx.graphql(query, {"first": 50, "after": after}) or {}).get(field) or {}
        items.extend(obj for obj in (shape((edge or {}).get("node")) for edge in connection.get("edges") or ())
                     if obj is not None)
        page = connection.get("pageInfo") or {}
        if not page.get("hasNextPage") or not page.get("endCursor"):
            return items
        after = page["endCursor"]
    raise ValueError("the %s list has more than 200 pages" % field)


# A user's roles within the tenant, lowest first. The system roles reach every tenant, so they are never given.
ROLES = ("user", "monitor", "operator", "admin")
# Where a portal shows a created token's value, once (the REST and the GraphQL shapes): it is a secret.
TOKEN_VALUES = ("token", "value", "secret", "tok_secret", "key")


def rest_role(internal):
    """The REST form of the portal's internal role name (infrSystemAdmin -> system_admin), or None."""
    if not isinstance(internal, str) or not re.fullmatch(r"infr[A-Z][A-Za-z0-9]*", internal):
        return None
    return re.sub(r"(?<!^)(?=[A-Z])", "_", internal[4:]).lower()


class Role(Field):
    """A user's role: the portal shows its internal form (raw_role) and takes the REST form (role). Reads give the
    REST form; a write sets role and leaves raw_role out, so a PATCH carries role alone."""

    def get(self, document, key=None):
        if "role" in document:
            return document["role"]
        internal = document.get("raw_role", ABSENT)
        return internal if internal is ABSENT else rest_role(internal) or internal

    def put(self, document, key, value):
        document.pop("raw_role", None)
        if value is ABSENT:
            document.pop("role", None)
        else:
            document["role"] = value

    def erase(self, document, key):
        document.pop("raw_role", None)
        document.pop("role", None)

    def all(self, document):
        value = self.get(document)
        return [] if value is ABSENT else [(None, value)]


def _user_groups(ctx):
    return tenant.unique(ctx.list(tenant.collection(ctx, "user_group", "/v2/user-groups")))


def lockout(ctx, step, what):
    refuse("lockout", "%s %s existed before this change; Ilai never %s it (the lockout rule)" % (
        step.kind.name, ctx.label(step.object), what))


class UserKind(OwnKind):
    """Users (§1.5): a create makes a portal identity and emails its address a set-password link (F11), so the address
    is a listed mailbox. The fields that decide access are enabled, the role and the group memberships (§2.15)."""

    resource = "/v2/users"
    graphql = "user"
    graphql_id = "String!"  # (frontql's user(id: String): an ID! variable there is refused, review 4 P1-U)
    actions = {"update": "user:update", "create": "user:create", "delete": "user:delete"}
    create = delete = True
    delivery = None
    fingerprint = False
    required = ("role",)
    readonly = ("controlled", "raw_role")

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("identity",), value=NAME),
            "email": Field("email", classes=("identity", "external"), external=True, destinations=("email",),
                           value=engine.scalar(r"[^@\s]{1,64}@[^@\s]{1,190}")),
            "role": Role("role", classes=("identity",), value=engine.scalar(choices=ROLES)),
            "enabled": Field("enabled", classes=("identity",), value=FLAG, optional=True),
            "sso_enabled": Field("sso_enabled", classes=("identity",), value=FLAG, optional=True),
            "groups": Refs("groups[=$key]", source=_user_groups, classes=("identity",), key="group",
                           ops=("add", "remove"), value=NAME, key_is_value=True),
        }

    def body(self, ctx, current, desired):
        body = super().body(ctx, current, desired)
        body.pop("raw_role", None)  # (the portal shows raw_role and takes role: a PATCH carries role alone)
        return body

    def uses(self, ctx, obj):
        """The gateways the user is bound to (dcfg_general.dcfg_user): their configuration names the user."""
        ident = obj.get("id")
        return tenant.names(g for g in tenant.gateways(ctx)
                            if ident and raw(raw(g), "dcfg_general").get("dcfg_user") == ident)

    def recreate_body(self, ctx, step, snapshot):
        body = super().recreate_body(ctx, step, snapshot)
        body["role"] = self.fields["role"].get(snapshot)
        return body

    def access_policies(self, ctx, step):
        """The policies whose access the change gives the user's clients (§2.15): those that mention a group the change
        adds and, when it enables the user, those that mention the user or any of its groups (a policy matches a group
        by its name)."""
        groups, needles = self.fields["groups"], set()
        for field, op, key, value in step.ops:
            if field.name == "groups" and op == "add":
                needles.update((key, groups.ids.get(key)))
            if field.name == "enabled" and value is True and (step.current or {}).get("enabled") is not True:
                names = [name for name, _ in groups.all(step.desired or step.current or {})]
                needles.update(names + [groups.ids.get(name) for name in names])
                needles.update((step.current or {}).get(member) for member in ("id", "name", "email"))
        return sorted({p["id"] for needle in needles if isinstance(needle, str)
                       for p in tenant.referring_policies(ctx, needle)})

    def guard(self, ctx, step):
        if step.op == "create" and "email" not in step.entry["fields"]:
            refuse("destination", "a user Ilai creates needs a mailbox from the operator's list (the portal emails it)")
        if step.op != "create":  # (a client policy that matches the user's new group reaches its clients: §2.15)
            reach(ctx, step, tenant.policy_clients(ctx, self.access_policies(ctx, step)))
        if not preexisting(ctx, step):
            return
        if step.op == "delete":
            lockout(ctx, step, "deletes")
        for field, op, key, value in step.ops:
            if field.name == "enabled" and value is False:
                lockout(ctx, step, "disables")
            if field.name == "email":
                lockout(ctx, step, "changes the mailbox (the login) of")
            if field.name == "sso_enabled":
                lockout(ctx, step, "changes how it signs in:")
            if field.name == "groups" and op == "remove":
                lockout(ctx, step, "removes a group from")
            if field.name == "role":
                now = self.fields["role"].get(step.current)
                if now not in ROLES or ROLES.index(value) < ROLES.index(now):
                    lockout(ctx, step, "lowers the role of")


class UserGroupKind(OwnKind):
    """User groups (§1.5). Policies match a group by its name, so an existing group is never renamed, disabled or
    deleted: each would take its members' access away (§2.15)."""

    resource = "/v2/user-groups"
    graphql = "userGroup"
    actions = {"update": "usergroup:update", "create": "usergroup:create", "delete": "usergroup:delete"}
    create = delete = True
    delivery = None
    fingerprint = False

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("identity",), value=NAME),
            "enabled": Field("enabled", classes=("identity",), value=FLAG, optional=True),
        }

    def policy_ids(self, ctx, obj):
        return [p["id"] for p in tenant.referring_policies(ctx, obj["name"])] if isinstance(
            obj.get("name"), str) and isinstance(obj.get("id"), str) else []

    def uses(self, ctx, obj):
        if not isinstance(obj.get("name"), str) or not isinstance(obj.get("id"), str):
            return []
        return tenant.policy_users(ctx, [p["id"] for p in tenant.referring_policies(ctx, obj["name"])])

    def guard(self, ctx, step):
        if not preexisting(ctx, step):
            return
        if step.op == "delete":
            lockout(ctx, step, "deletes")
        if value_of(step, "enabled") is False:
            lockout(ctx, step, "disables")
        if declared(step, "name"):
            lockout(ctx, step, "renames (policies match groups by name)")


def _token_input(body):
    """A REST-shaped token body as GraphQL's CreateTokenInput/UpdateTokenInput (camelCase, disabled for enabled, the
    enum's case)."""
    data = {}
    for name, value in body.items():
        if name == "enabled":
            data["disabled"] = None if value is None else not value
        elif name == "expires_at":
            data["expiresAt"] = value
        elif name == "type":
            data["type"] = value.upper() if isinstance(value, str) else value
        elif name in ("name", "description", "permission"):
            data[name] = copy.deepcopy(value)
    return data


def _permission(value):
    """A created token's permissions: [{rap_privs: [privilege], rap_resource: ""}], every resource by wildcard (a
    declaration names no object by id); the portal refuses rights its creator does not hold."""
    if not isinstance(value, list) or not 1 <= len(value) <= 16:
        raise ValueError("expected 1 to 16 permissions")
    for entry in value:
        if not isinstance(entry, dict) or set(entry) != {"rap_privs", "rap_resource"} or entry["rap_resource"] != "":
            raise ValueError("a permission is {rap_privs, rap_resource: \"\"}")
        privileges = entry["rap_privs"]
        if not isinstance(privileges, list) or not 1 <= len(privileges) <= 32 or not all(
                isinstance(p, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9:_-]{0,63}", p) for p in privileges):
            raise ValueError("a permission's privileges are 1 to 32 plain names")
    return value


TOKEN_DAYS = 30  # the longest a token Ilai creates may live: a quarantined restore leaves it expiring soon


def _moment(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


_TOKEN_FIELDS = ("id name description type expiresAt disabledAt createdAt modifiedAt "
                 "permission { rap_privs rap_resource }")
TOKEN_READ = "query($id: ID!) { token(id: $id) { %s } }" % _TOKEN_FIELDS
TOKEN_LIST = ("query($first: Int, $after: Cursor) { tokens(first: $first, after: $after) { pageInfo { hasNextPage "
              "endCursor } edges { node { %s } } } }" % _TOKEN_FIELDS)


def _token(node):
    """A GraphQL Token in the REST v2 shape the kind's fields name: expires_at, type in lower case, and enabled for
    disabledAt, which the portal answers with the time of the read for a disabled token (never a stored value)."""
    if not isinstance(node, dict) or not isinstance(node.get("id"), str):
        return None
    obj = {name: copy.deepcopy(node[name]) for name in ("id", "name", "description", "permission") if name in node}
    obj["type"] = node["type"].lower() if isinstance(node.get("type"), str) else node.get("type")
    obj["expires_at"], obj["enabled"] = node.get("expiresAt"), node.get("disabledAt") is None
    obj["created_at"], obj["modified_at"] = node.get("createdAt"), node.get("modifiedAt")
    return obj


class TokenKind(OwnKind):
    """API tokens (§1.5). A token Ilai creates is general (an activation token would let a device activate, which is
    creating a site), named ilai-<lease>-<n>, expires within TOKEN_DAYS, and is removed at restore. Its value, shown
    once, goes only to the private restore record and the scan set, and the token proves itself by authenticating one
    read (and, once removed, by failing to). An existing token is never deleted, disabled, expired or given other
    rights: Ilai's own are among them.

    The portal writes tokens only through GraphQL (frontql schema/token.graphqls): createToken(data: CreateTokenInput!)
    answers TokenCreate {secret, token}, the only place the value is shown; updateToken(data: UpdateTokenInput!)
    answers the Token; deleteToken(data: DeleteTokenInput!) answers Boolean!. REST v2 has no /v2/tokens (rest-gateway
    v2 openapi.yaml), so a token is read through GraphQL's token and tokens only, and a created token authenticates
    the tenant's GraphQL read (R-FIX8)."""

    resource = None
    graphql = "token"
    actions = {"update": "token:update", "create": "token:create", "delete": "token:delete"}
    create = delete = True
    delivery = None
    fingerprint = False
    defaults = {"type": "general"}
    required = ("expires_at", "permission")
    graphql_writes = {
        "create": engine.GraphQLWrite("createToken", {"data": "CreateTokenInput!"}, select=("secret", "token.id")),
        "update": engine.GraphQLWrite("updateToken", {"data": "UpdateTokenInput!"}, select=("id",)),
        "delete": engine.GraphQLWrite("deleteToken", {"data": "DeleteTokenInput!"}, select=()),
    }

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("identity",), value=NAME),
            "description": Field("description", classes=("identity",), value=NOTE, optional=True),
            "enabled": Field("enabled", classes=("identity",), value=FLAG, optional=True),
            "expires_at": Field("expires_at", classes=("identity",), value=instant, optional=True),
            "type": Field("type", classes=("identity",), value=engine.scalar(choices=("general",))),
            "permission": Field("permission", classes=("identity",), value=_permission, optional=True),
        }

    def list(self, ctx):
        return graphql_list(ctx, TOKEN_LIST, "tokens", _token)

    def read(self, ctx, ident):
        try:
            return _token((ctx.graphql(TOKEN_READ, {"id": ident}) or {}).get("token"))
        except ValueError:  # (a missing token may answer an error: absent from the list, it is gone)
            if any(item.get("id") == ident for item in self.list(ctx)):
                raise
            return None

    def graphql_variables(self, ctx, op, ident, body):
        if op == "create":
            return {"data": _token_input(body)}
        return {"data": dict(_token_input(body) if op == "update" else {}, id=ident)}

    def affected(self, ctx, current, step):
        return []

    def secrets(self, obj):
        return super().secrets(obj) + [obj[m] for m in TOKEN_VALUES if isinstance(obj.get(m), str) and obj[m]]

    def value(self, step):
        created = step.created if isinstance(step.created, dict) else {}
        return next((created[m] for m in TOKEN_VALUES if isinstance(created.get(m), str) and created[m]), None)

    def guard(self, ctx, step):
        if step.op == "create":
            expires = step.entry["fields"].get("expires_at")
            now = datetime.datetime.now(datetime.timezone.utc)
            if not isinstance(expires, str) or not now < _moment(expires) <= now + datetime.timedelta(days=TOKEN_DAYS):
                refuse("shape", "a token Ilai creates expires within %d days" % TOKEN_DAYS)
        if not preexisting(ctx, step):
            return
        if step.op == "delete":
            lockout(ctx, step, "deletes")
        if value_of(step, "enabled") is False:
            lockout(ctx, step, "disables")
        if declared(step, "expires_at"):
            lockout(ctx, step, "changes the expiry of")
        if declared(step, "type", "permission"):
            lockout(ctx, step, "changes the rights of")

    def own_check(self, ctx, step, phase):
        """A created token authenticates one read; once removed, it no longer does (§2.14's functional proof). The read
        is the tenant's (TENANT_QUERY) with the token itself, in frontql's form: it authenticates when frontql answers
        this tenant, or denies it a right (frontql denies only a caller it identified), and is refused once frontql
        answers it unauthenticated; no answer proves neither. A token whose value was never shown (an unknown create
        the lookup found) is proved removed by its own read: neither its read nor the list shows it."""
        if step.op != "create":
            return
        value = self.value(step)
        if value is None and phase == "restore":
            if self.read(ctx, step.id) is not None or any(item.get("id") == step.id for item in self.list(ctx)):
                raise Conflict("UNPROVED", "ILAI: token %s, whose value the portal never showed, is not proved gone"
                               % step.id)
            return
        if value is None:
            raise Conflict("UNPROVED", "ILAI: the portal showed no value for token %s" % step.id)
        try:
            answered, refused = (ctx.graphql(engine.TENANT_QUERY, token=value) or {}).get("tenant"), None
        except engine.NoAnswer as error:
            answered, refused = None, error.reason
        why = " (%s)" % refused if refused not in (None, "unauthenticated", "permission denied") else ""
        if phase == "change" and not (refused == "permission denied" or (
                isinstance(answered, dict) and answered.get("id") == ctx.tenant)):
            raise Conflict("UNPROVED", "ILAI: token %s does not authenticate a read%s" % (step.id, why))
        if phase != "change" and refused != "unauthenticated":
            raise Conflict("UNPROVED", "ILAI: token %s %s" % (step.id, "is not proved refused after its removal" + why
                                                               if why else "still authenticates after its removal"))


# ---- cloud accounts ----
NETSKOPE_ANSWERS = "query($id: ID!) { goskope(accountId: $id) { id pops(first: 1) { edges { node { id } } } } }"


class CloudAccountKind(OwnKind):
    """Cloud accounts (§1.4): Netskope accounts, whose API tokens are write-only and never reach a gateway (F10). The
    account's own answer through the portal (its POPs) is their functional proof; an account of another provider has
    no such proof and is not written. The configuration is written whole, so a change names the URL and both tokens
    together, each token's original from the operator's store (restore: ref:)."""

    resource = "/v2/cloud-accounts"
    graphql = "iaasAccount"
    actions = {"update": "iaasacct:update", "create": "iaasacct:create", "delete": "iaasacct:delete"}
    create = delete = True
    delivery = "object"
    fingerprint = False
    required = ("provider", "url", "api_token")

    def __init__(self):
        super().__init__()
        secret = dict(classes=("identity", "secret"), secret="write-only", proof="netskope-answers", optional=True,
                      length=40)
        self.fields = {
            "name": Field("name", classes=("identity",), value=NAME),
            "provider": Field("provider", classes=("identity",), value=engine.scalar(choices=("netskope",))),
            "url": Field("config.url", classes=("identity", "external"), external=True, destinations=("url",),
                         value=engine.scalar(r"https://\S{1,240}"), optional=True,
                         publish="digest"),  # (a listed URL may carry a credential: shown as a digest)
            "api_token": Field("config.api_token", **secret),
            "bootstrap_api_token": Field("config.bootstrap_api_token", **secret),
        }

    def policy_ids(self, ctx, obj):
        return [p["id"] for p in tenant.referring_policies(ctx, obj["id"])] if isinstance(obj.get("id"), str) else []

    def uses(self, ctx, obj):
        ident = obj.get("id")
        if not isinstance(ident, str):
            return []
        found = set(tenant.names(tenant.referring_gateways(ctx, ident)))
        found.update(tenant.policy_users(ctx, [p["id"] for p in tenant.referring_policies(ctx, ident)]))
        return sorted(found)

    def guard(self, ctx, step):
        self.fixed(step, "provider")
        if step.op == "replace" and (step.current or {}).get("provider") != "netskope":
            refuse("unprovable-restore", "cloud account %s is not a Netskope account, whose credentials have no "
                   "functional proof here" % ctx.label(step.object))
        config = {f.name for f, _, _, _ in declared(step, "url", "api_token", "bootstrap_api_token")}
        if step.op == "replace" and config and config != {"url", "api_token", "bootstrap_api_token"}:
            refuse("unprovable-restore", "cloud account %s's configuration is written whole: change its url, "
                   "api_token and bootstrap_api_token together" % ctx.label(step.object))
        if preexisting(ctx, step) and step.op == "delete":
            lockout(ctx, step, "deletes")

    def proof(self, ctx, step, name, phase):
        if name != "netskope-answers":
            return False

        def answers():
            data = ctx.graphql(NETSKOPE_ANSWERS, {"id": step.id}) or {}
            edges = (raw(raw(data, "goskope"), "pops")).get("edges")
            return isinstance(edges, list)

        return tenant.until(answers)


# ---- IdPs ----
_IDP_FIELDS = ("id name provider disabled autoProvision sourceEmailField createdAt modifiedAt config { __typename "
               "... on OktaIdp { url bearerToken sourceEmailField } "
               "... on AzureIdp { appId appSecret appTenantId entra sourceEmailField } }")
IDP_READ = "query($id: ID!) { idp(id: $id) { %s } }" % _IDP_FIELDS
IDP_LIST = ("query($first: Int, $after: Cursor) { idps(first: $first, after: $after) { pageInfo { hasNextPage "
            "endCursor } edges { node { %s } } } }" % _IDP_FIELDS)
_IDP_MEMBERS = ("name", "provider", "disabled", "autoProvision", "sourceEmailField")
_IDP_SECRETS = ("bearerToken", "appSecret")  # (every secret member _IDP_FIELDS selects)


def _idp(node):
    """A GraphQL Idp in the engine's shape: created_at and modified_at for createdAt and modifiedAt."""
    if not isinstance(node, dict) or not isinstance(node.get("id"), str):
        return None
    obj = {name: copy.deepcopy(value) for name, value in node.items() if name not in ("createdAt", "modifiedAt")}
    obj["created_at"], obj["modified_at"] = node.get("createdAt"), node.get("modifiedAt")
    return obj


class IdpKind(OwnKind):
    """Identity providers (§1.5, §2.15): who may sign in to the tenant. Only GraphQL serves them, with no REST v2
    collection (frontql schema/idp_integration.graphqls): idp and idps read them; createIdp(data: CreateIdpInput!) and
    updateIdp(data: UpdateIdpInput!) answer the Idp, deleteIdp(data: DeleteIdpInput!) answers Boolean!. Ilai only
    creates one, named ilai-<lease>-<n> and removed at restore, and may change the ones it created; an IdP that existed
    before is never changed or deleted (the lockout rule). A created IdP is an Okta one: its URL is an outside destination from the operator's list (§2.17),
    where Azure's and Netskope's endpoints are no value a declaration names. The bearer token is readable through
    GraphQL, so its proof is a keyed hash of the portal's own copy."""

    resource = None
    graphql = "idp"
    actions = {"update": "idp:update", "create": "idp:create", "delete": "idp:delete"}
    create = delete = True
    delivery = None
    fingerprint = False
    required = ("provider", "url", "bearer_token")
    graphql_writes = {"create": engine.GraphQLWrite("createIdp", {"data": "CreateIdpInput!"}, select=("id",)),
                      "update": engine.GraphQLWrite("updateIdp", {"data": "UpdateIdpInput!"}, select=("id",)),
                      "delete": engine.GraphQLWrite("deleteIdp", {"data": "DeleteIdpInput!"}, select=())}

    def __init__(self):
        super().__init__()
        self.fields = {
            "name": Field("name", classes=("identity",), value=NAME),
            "provider": Field("provider", classes=("identity",), value=engine.scalar(choices=("OKTA",))),
            "disabled": Field("disabled", classes=("identity",), value=FLAG, optional=True),
            "auto_provision": Field("autoProvision", classes=("identity",), value=FLAG, optional=True),
            "url": Field("config.url", classes=("identity", "external"), external=True, destinations=("url",),
                         value=engine.scalar(r"https://\S{1,240}"), optional=True,
                         publish="digest"),  # (a listed URL may carry a credential: shown as a digest)
            "email_field": Field("config.sourceEmailField", classes=("identity",),
                                 value=engine.scalar(choices=("EMAIL", "UPN", "LOGIN", "CUSTOM")), optional=True),
            "bearer_token": Field("config.bearerToken", classes=("identity", "secret"), secret="readable",
                                  proof="portal-hash", optional=True, length=40),
        }

    def list(self, ctx):
        return graphql_list(ctx, IDP_LIST, "idps", _idp)

    def read(self, ctx, ident):
        try:
            return _idp((ctx.graphql(IDP_READ, {"id": ident}) or {}).get("idp"))
        except ValueError:  # (a missing IdP may answer an error: absent from the list, it is gone)
            if any(item.get("id") == ident for item in self.list(ctx)):
                raise
            return None

    def scope(self, ctx, gateways):
        return []  # (no gateway's configuration names an IdP)

    def affected(self, ctx, current, step):
        return []

    def secrets(self, obj):
        """The bearer token (a field), and Azure's app secret, which IDP_READ and IDP_LIST read too (no field: Azure is
        never written here, but its secret is in every IdP read, so it is scanned for like the rest)."""
        config = raw(obj, "config") if isinstance(obj, dict) else {}
        extra = [config[m] for m in _IDP_SECRETS if isinstance(config.get(m), str) and config[m]]
        return super().secrets(obj) + [value for value in extra if value not in super().secrets(obj)]

    def create_body(self, ctx, step, fields, tag):
        body = super().create_body(ctx, step, fields, tag)
        body.setdefault("config", {}).setdefault("sourceEmailField", "EMAIL")
        return body

    def graphql_variables(self, ctx, op, ident, body):
        if op == "delete":
            return {"data": {"id": ident}}
        data = {name: copy.deepcopy(body[name]) for name in _IDP_MEMBERS if name in body}
        config = body.get("config")
        if isinstance(config, dict):
            data["configOkta"] = {name: config[name] for name in ("url", "bearerToken", "sourceEmailField")
                                  if name in config}
        return {"data": dict(data, id=ident) if op == "update" else data}

    def guard(self, ctx, step):
        if preexisting(ctx, step):
            lockout(ctx, step, "changes or deletes")
        if step.op == "delete":
            refuse("shape", "an IdP Ilai created is removed at restore, not deleted on its own")


# ---- client templates and clients ----
def _client_policy(ctx, step, key, value):
    """A client policy's name to its id (the template's policy_id)."""
    if value is None:
        return None
    created = ctx.created.get(("policy", value))
    found = [created] if created is not None else [
        p for p in tenant.policies(ctx) if p.get("name") == value and p.get("type") == "client"]
    if len(found) != 1:
        refuse("shape", "no single client policy named %s on this portal" % ctx.label(value))
    engine.assign_created(ctx, "policy", found[0]["id"], value, step)  # (R26: refused -- no gateway proves it)
    return found[0]["id"]


def _template(ctx, step, key, value):
    found = tenant.unique(ctx.list(tenant.collection(ctx, "client_template", "/v2/client-templates")))
    created = ctx.created.get(("client_template", value))
    if created is not None:
        return created["id"]
    if value not in found:
        refuse("shape", "no single client template named %s on this portal" % ctx.label(value))
    return found[value]


class ClientTemplateKind(OwnKind):
    """Client templates (§1.4): every client using one must be a device of the testbed or created in the same
    transaction (§2.15). Their software version goes through lab_upgrade."""

    resource = "/v2/client-templates"
    graphql = "clientTemplate"
    actions = {"update": "clienttemplate:update", "create": "clienttemplate:create", "delete": "clienttemplate:delete"}
    create = delete = True
    delivery = None
    fingerprint = False

    def __init__(self):
        super().__init__()
        flags = ("enabled", "dtls", "fail_close", "allow_disable_client", "enforce_route", "on_demand",
                 "allow_unmanaged", "vif_enabled", "start_before_logon")
        self.fields = {name: Field(name, classes=("identity", "careful"), value=FLAG, optional=True) for name in flags}
        self.fields.update({
            "name": Field("name", classes=("identity",), value=NAME),
            "mtu": Field("mtu_bytes", classes=("careful",), value=engine.integer(576, 9216), optional=True),
            "labels": Field("labels[=$key]", classes=("careful",), key="label", ops=("add", "remove"), value=LABEL,
                            key_is_value=True),
            "policy": Field("policy_id", classes=("identity", "careful"), value=engine.scalar(nullable=True),
                            resolve=_client_policy, optional=True, assigns="policy"),
            "software_version": Field(classes=("delegated",), refusal=SOFTWARE),
        })

    def clients(self, ctx, ident):
        path = tenant.collection(ctx, "client", "/v2/clients")
        return [c for c in ctx.list(path) if ident is not None and c.get("template_id") == ident]

    def affected(self, ctx, current, step):
        return []

    def references(self, ctx, current):
        return tenant.references_to("client", self.clients(ctx, current["id"]), current["id"])

    def guard(self, ctx, step):
        if step.op != "create":
            reach(ctx, step, self.clients(ctx, step.id))


class ClientKind(OwnKind):
    """Clients (§1.4): only one that is a device of the testbed may change (§2.15). A client is a device's
    enrolment, so this runner neither creates nor deletes one."""

    resource = "/v2/clients"
    graphql = "client"
    actions = {"update": "client:update"}
    delivery = None
    fingerprint = False

    def __init__(self):
        super().__init__()
        self.fields = {
            "labels": Field("labels[=$key]", classes=("careful",), key="label", ops=("add", "remove"), value=LABEL,
                            key_is_value=True),
            "template": Field("template_id", classes=("identity", "careful"), value=NAME, resolve=_template),
        }

    def affected(self, ctx, current, step):
        return []

    def guard(self, ctx, step):
        reach(ctx, step, [step.current or {}])


# ---- registration ----
def kinds():
    """Fresh instances of every kind here: {name: Kind} (tests enter engine.registry(kinds()))."""
    return {"user": UserKind(), "user_group": UserGroupKind(), "token": TokenKind(), "idp": IdpKind(),
            "cloud_account": CloudAccountKind(), "client_template": ClientTemplateKind(), "client": ClientKind()}


for _name, _kind in kinds().items():
    engine.register(_name, _kind)
