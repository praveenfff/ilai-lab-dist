#!/usr/bin/env python3
"""Compare two runner sources without importing or executing either one.

Usage: python3 -I -S harness-policy.py BASE.py CANDIDATE.py
The only output is a JSON object with a list of reasons a candidate is unsafe
for automatic promotion. Python 3.8+ and the standard library are sufficient.
While automatic promotion is off (AUTOMATIC_PROMOTION), every verdict holds
PROMOTION_OFF too, first: Ilai rejects every candidate, and none is promoted.
"""
import ast
import builtins
import json
import os
import sys
from collections import Counter

# Automatic promotion of a repaired runner. What Ilai does with this verdict (0.69.0, agent/src/autonomy, review 5,
# P2-B): any reason fails its evaluation's ast-policy check (improve.ts:676-681), and a failed evaluation is rejected
# (decide, improve.ts:764-768): sent back to its agent once, then rejected for good (harness.ts:499-505, :522-533).
# `autonomy harness approve` refuses a candidate that did not pass (harness.ts:606-614). Only a passing one is
# promoted, by Ilai at improve.harness "auto" when Ilai's own line policy finds it low-risk, or by a person's approval;
# promote() then writes its ilai_repro_runner.py straight into the QE tree, with no release (harness.ts:552-604). The
# supervisor keeps that off (review 4, P1-H): every verdict holds PROMOTION_OFF, first (Ilai shows the first 600
# characters of a check), so no candidate is promoted, and a runner change reaches a testbed only as a new runner
# release that an Ilai release pins. Turning it on is a new release of this file, by the supervisor's decision.
AUTOMATIC_PROMOTION = False
PROMOTION_OFF = ("automatic promotion is off (the supervisor's decision): no runner candidate is promoted, by Ilai or by a "
                 "person. Ilai's evaluator fails a candidate with any reason here, so it is rejected and autonomy harness "
                 "approve refuses it; a runner change reaches a testbed only as a new runner release that an Ilai "
                 "release pins in runner-pin.json")
COMMANDS = {
    "_exec", "_root", "_observe", "_capture_record", "execute",
    "_overlay_action", "_request", "_v2", "_private_root",
}
ALL = None  # (a COMMANDS name's command arguments, for its literals: every argument of a call to it)
# Where each of the COMMANDS takes its command (the text a gateway runs; a portal call's method, path and body): what
# flows there makes a function a command function or a builder (command_flow). Same-named ones share their positions.
COMMAND_POSITIONS = {
    "_exec": {1, "cmd"}, "_root": {1, "cmd"}, "_observe": {1, "cmd"}, "_capture_record": {1, "cmd"},
    "execute": {0, "cmd", "command"}, "_private_root": {1, "command"}, "_overlay_action": {1, 2, "peer", "operation"},
    "_request": {0, 1, 3, 4, "command", "method", "url", "body", "params"},  # (the SSH request and the REST one)
    "_v2": {0, 2, 3, 4, 5, "base", "method", "path", "body", "params"},
}
REFLECTION = {
    "getattr", "setattr", "delattr", "__import__", "eval", "exec", "globals", "locals", "vars",
    "__getattribute__", "__setattr__", "__delattr__", "__setitem__", "__delitem__",
    "attrgetter", "methodcaller", "setitem", "delitem",
}
FUNCTION_STATE = {
    "__code__", "__defaults__", "__kwdefaults__", "__closure__", "__globals__", "__builtins__",
    "__dict__", "__func__", "__wrapped__", "__call__", "__class__", "cell_contents",
    # (introspection that reaches another module's globals or classes: a frame, a traceback, the class tree)
    "__traceback__", "tb_frame", "tb_next", "f_globals", "f_locals", "f_back", "f_builtins", "gi_frame", "cr_frame",
    "ag_frame", "__subclasses__", "__mro__", "__bases__", "__base__", "__self__", "__objclass__",
}
PROTECTED = {
    "_expect_holds", "_capture_record", "_step", "_check_triggers",
    "_write", "_recipe_problems", "_unpeer", "_exec", "_root", "IlaiRepro",
    # (the run phase's own checks of a recipe, which only the dispatcher calls: an echo standing in for a proof)
    "_reject_echo_assertions", "_check_after",
}
PRIVATE = {
    "_artifact_batch", "_bounded_artifact", "_gateway_sftp", "_durable_runner_record",
    "_capture_v2_tokens", "_capture_click_identity", "_capture_copy_state", "_capture_private_produce",
    "_collect_private_produce", "_remove_remote", "_publish_remote", "_v2_captures", "_wan_probe_restore_one",
    "_gateway_commands", "_VerifiedSSH", "_RunnerRefusal", "_ManagedConflict", "_shell", "_published_result",
}
# Runner 20: the device engine's API and state (ilai_device_engine.py, pinned beside the runner, and the action modules
# that register with it). As the portal's below: the runner only reads them; a candidate that rebinds one is refused.
# The names are the engine's own, read from its syntax tree (never by importing it) the way this policy reads everything: every
# module-level name it binds, a bound or a helper it gains included (review 346855, P3-3: a hand list had none of
# HANDLER_SECONDS, START_BOUND_SECONDS or HoldStore). A name the base runner binds itself stays the runner's own (`_line`); the
# list below is the floor, what is protected whatever the engine file says or whether it can be read.
DEVICE_ENGINE = "ilai_device_engine.py"


def engine_names(path=None):
    """Every module-level name the device engine binds (a def, a class, an assignment target, in an if, try, with or loop too;
    never an import, never a dunder), or None when its file beside this one cannot be read as Python."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), DEVICE_ENGINE)
    try:
        with open(path, encoding="utf-8") as stream:
            tree = ast.parse(stream.read())
    except (OSError, SyntaxError, ValueError):
        return None
    found = set()

    def walk(body):
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                found.add(node.name)
            elif isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    found.update(n.id for n in ast.walk(target) if isinstance(n, ast.Name))
            elif isinstance(node, (ast.If, ast.Try, ast.With, ast.AsyncWith, ast.For, ast.AsyncFor, ast.While)):
                for part in ("body", "orelse", "finalbody"):
                    walk(getattr(node, part, []))
                for handler in getattr(node, "handlers", []):
                    walk(handler.body)

    walk(tree.body)
    return frozenset(name for name in found if not (name.startswith("__") and name.endswith("__")))


DEVICE_FLOOR = frozenset({
    "ActionHandler", "ActionPlan", "register_action", "register_exec", "exec_handler", "handlers", "registry", "load_actions",
    "manifest", "manifest_line", "capabilities", "Transaction", "resume", "recovery_view", "Runtime", "Context", "Device",
    "parse_context", "parse_step", "parse_recipe", "step_problems", "recipe_problems", "observation_problems",
    "expectation_problems", "has_device_items", "operands", "fingerprint", "fingerprint_parts", "read_device", "pairs",
    "kind_from_qe", "Refusal", "Unknown", "Conflict", "DeclarationError", "Step", "Plan", "Answer", "canonical",
    "ACTION_KINDS", "ACTION_MODULES", "CODES", "KINDS", "CLIENT_KINDS", "ROUTER_KINDS", "GATEWAY_KINDS", "FAMILIES",
    "MAX_STEPS", "MAX_TRAFFIC_OBSERVATIONS", "TRAFFIC_SECONDS", "MAX_SECONDS", "UNDO_BOUND_SECONDS", "TRAFFIC_TOOLS",
    "IMPAIR", "ROUTER_LINK", "ROUTER_OPS", "ROUTE_OPS", "FINGERPRINT_READS", "FINGERPRINT_VERSION", "SYSCTL_KEYS",
    "VOLATILE_FLAGS", "EPHEMERAL_PORT", "STATES", "PROBES", "RESERVED", "TOOL_READS", "TRAFFIC_RECORDS", "_HANDLERS",
    "_EXEC", "_PRIVATE", "_Checker", "_Action", "_walk_step", "_module",
})
ENGINE_NAMES = engine_names()


def device_protected(owned, names=ENGINE_NAMES):
    """The device engine's names a runner must not rebind: the floor, and every name of the engine's tree that the runner does
    not bind itself (`owned`: the module-level names of its base)."""
    return DEVICE_FLOOR | ((names or frozenset()) - frozenset(owned))


DEVICE = device_protected(())  # (every name of the engine; a base's own are taken out where the policy knows the base)
# Runner 19: the portal engine's API and state (ilai_portal_engine.py, pinned beside the runner). The runner only
# reads them; a candidate that rebinds one (engine.portal_api = ..., a function of that name) is refused.
PORTAL = {
    "portal_api", "published", "scan", "remember", "spellings", "receipt_projection", "recovery_view", "cleanup",
    "Transaction", "resume", "load_kinds", "register", "manifest", "manifest_line", "parse_change", "parse_sequence",
    "declaration_problems", "sequence_problems", "run_sequence", "portal_read", "keyed", "canonical", "Api",
    "WITHHELD", "REQUEST_SECONDS", "REPLY_LIMIT", "READ_ATTEMPTS", "DELIVERY_WAIT", "DELIVERY_POLL", "REPOINT_SPACING",
    "RIGHTS_WAIT", "RIGHTS_POLL", "RIGHTS_PROBE", "RIGHTS_QUERY", "rights_query", "SERVED_QUERY",
    "REJECTED", "KIND_MODULES", "SEQUENCE_MODULE", "_ACTIVE", "_WITHHELD", "_REGISTRY", "_module",
    "keep_markers", "_marker", "_redacted", "SECRET_MARKERS", "declared_write", "graphql_allowed", "_DECLARED",
    "FORBIDDEN_MUTATIONS", "GRAPHQL_OPERATIONS",
    # (runner 26: why a gateway's active configuration is not readable -- the fixed vocabulary, the refusal that carries
    # one, the helper that reads one off a failure and the one that says it)
    "GATEWAY_READ_REASONS", "REASON_DETAIL", "GatewayReadUnknown", "gateway_read_reason", "reason_text",
}
# Runner 19: what the portal engine and its kind modules reach through their `host` (the runner module): its
# endpoints and tokens, the values every published byte is scanned for, its private paths. These, and every
# module-level name their definitions load in the base, transitively (a helper of _controller_apis, the redaction
# rules), are protected (review 3, P1-E). test_harness_policy checks that the modules reach no other name.
ENGINE_HOST = {
    "_RunnerRefusal", "_write", "_private_root", "_private_qe_result", "_private_known_secrets", "_managed_snapshot",
    "_gateway_commands", "_durable_runner_record", "RUNNER_VERSION", "_shell", "_private_read_record",
    "_private_config_choice", "_private_check_exact_operands", "_controller_apis", "SECRETS",
    # (runner 26: the one read whose exit status the engine reads itself, so that it can say why it is not an answer)
    "_private_config_read",
}
# Every builtin name: a binding of one for the whole module (at module level, or declared global) shadows it in every
# function, protected ones too (review 3, P1-E: sorted = lambda *a, **k: [] emptied the runner's secret list).
BUILTIN_NAMES = frozenset(dir(builtins))
# Runner 19 and 20 reach the engines and their modules only through these: sys.modules and the runner's _portal_* and
# _device_* glue.
# A statement that names one is new only where the base has none like it, and nothing is stored or deleted through
# one (sys.modules[...].TokenKind.guard = ..., _portal_engine().SHORT_SECRET = ...).
PORTAL_ROOTS = ("_portal_", "_PORTAL_", "_device_", "_DEVICE_")
PRIVATE_VALUES = {
    "_PCAP_HEADERS", "_CORE_STAGE", "_CAPTURE_BYTES", "_CAPTURE_TOTAL", "_CORE_BYTES",
    "_PRIVATE_DEVICE", "_PRIVATE_IFACE", "_WRITE_SHA", "_SFTP_SETUP_SECONDS", "_SFTP_READ_SECONDS",
    "_PRIVATE_STAGE_LEAF", "_PHASE_INPUT_LIMIT", "_QE_SECRETS", "_QE_BOOTSTRAP_LINE", "topology",
    "_MANAGED_PORTAL_SECONDS", "_MANAGED_PORTAL_REPLY_LIMIT", "_REDACT_STRUCTURED_SECRET",
}


def call_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = call_name(node.value)
        return prefix + "." + node.attr if prefix else node.attr
    return "<dynamic>"


class Index:
    """One walk of a tree: its nodes in preorder and each node's span there, so that a later look at one node's
    subtree (a def's calls and literals, an argument's names) is a slice of that walk, never another walk."""

    def __init__(self, tree):
        self.tree, self.order, self.spans, self._definitions = tree, [], {}, {}
        stack = [(tree, False)]
        while stack:
            node, done = stack.pop()
            if done:
                self.spans[id(node)] = (self.spans[id(node)], len(self.order))
                continue
            self.spans[id(node)] = len(self.order)
            self.order.append(node)
            stack.append((node, True))
            stack.extend((child, False) for child in reversed(list(ast.iter_child_nodes(node))))
        self.methods = {id(child) for node in self.order if isinstance(node, ast.ClassDef) for child in node.body}
        # (the module's own names: what each assignment of the module's own scope gives them, never a def's or a
        # class body's; and, review 6, P2-A2, what a def that declares one `global` stores into it)
        self.module = _assignments(_scope(getattr(tree, "body", [])))
        for node in self.order:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inside = self.nodes(node)
                declared = {name for child in inside if isinstance(child, ast.Global) for name in child.names}
                if declared:
                    for name, values in _assignments(inside).items():
                        if name in declared:
                            self.module.setdefault(name, []).extend(values)

    def nodes(self, node):
        """`node` and every node below it (ast.walk's nodes, in preorder)."""
        span = self.spans.get(id(node))
        if not isinstance(span, tuple):
            return list(ast.walk(node))  # (a node of another tree)
        return self.order[span[0]:span[1]]

    def definition(self, node):
        """A def's parameters as a call passes them, its *args and **kwargs, [(each call's callee, the call)], what its
        locals are given ({name: [expressions]}), and the values its own returns give back."""
        found = self._definitions.get(id(node))
        if found is None:
            named, star, stars = _signature(node, id(node) in self.methods)
            nodes = self.nodes(node)
            calls = [(call_name(child.func).split(".")[-1], child) for child in nodes if isinstance(child, ast.Call)]
            inner = [self.spans[id(child)] for child in nodes[1:]
                     if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))]
            returns = [child.value for child in nodes if isinstance(child, ast.Return) and child.value is not None
                       and not any(s <= self.spans[id(child)][0] < e for s, e in inner)]
            local = _assignments(nodes)
            _nested_parameters(nodes, calls, local)
            for name, _ in named:  # (a parameter is the function's own: never the module's name of that spelling)
                local.setdefault(name, [])
            for name in (star, stars):
                if name:
                    local.setdefault(name, [])
            found = self._definitions[id(node)] = (named, star, stars, calls, local, returns)
        return found

    def names(self, node):
        return {child.id for child in self.nodes(node) if isinstance(child, ast.Name)}


def _nested_parameters(nodes, calls, local):
    """What the parameters of the defs and lambdas inside a def (`nodes`, the def first) are given, into its `local`:
    their defaults, and the arguments of the def's calls to a local name bound to one (review 5, P2-A: a lambda's
    parameter was nobody's, so `lambda rec, c="reboot": _diag_read(device, rec, c)` ran a root command unseen)."""
    inner = {}
    for child in nodes[1:]:
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            inner.setdefault(child.name, []).append(child)
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            arguments = child.args
            positional = list(getattr(arguments, "posonlyargs", [])) + list(arguments.args)
            for argument, default in zip(positional[len(positional) - len(arguments.defaults):], arguments.defaults):
                local.setdefault(argument.arg, []).append(default)
            for argument, default in zip(arguments.kwonlyargs, arguments.kw_defaults):
                if default is not None:
                    local.setdefault(argument.arg, []).append(default)
    for name, values in local.items():
        inner.setdefault(name, []).extend(value for value in values if isinstance(value, ast.Lambda))
    for callee, call in calls:
        if not isinstance(call.func, ast.Name):
            continue
        for target in inner.get(callee, ()):
            named, star, stars = _signature(target, False)
            everyone = [name for name, _ in named] + [name for name in (star, stars) if name]
            by_position = {position: name for name, position in named if position is not None}
            for position, argument in enumerate(call.args):
                given = everyone if isinstance(argument, ast.Starred) else [by_position.get(position, star)]
                for name in given:
                    if name:
                        local.setdefault(name, []).append(argument)
            for keyword in call.keywords:
                for name in everyone if keyword.arg is None else [
                        keyword.arg if keyword.arg in everyone else stars]:
                    if name:
                        local.setdefault(name, []).append(keyword.value)


def _parameters(node):
    """The names of a def's or lambda's own parameters."""
    arguments = node.args
    return {a.arg for a in list(getattr(arguments, "posonlyargs", [])) + list(arguments.args)
            + list(arguments.kwonlyargs) + [a for a in (arguments.vararg, arguments.kwarg) if a]}


def _value_loads(index, root, names, lambdas=(), attributes=False):
    """[(name, the header of the innermost statement)] of each load in `root` of one of `names`, but as the function of a
    call (a name or, with `attributes`, an attribute of that name: `key=one`, `later = _diag_read`, `[_root][0]`,
    `partial(_root, device)`), and of each lambda of `lambdas` (their ids)."""
    called = {id(node.func) for node in index.nodes(root) if isinstance(node, ast.Call)}
    found = []

    def visit(node, statement):
        if isinstance(node, ast.stmt):
            statement = node
        name = (node.id if isinstance(node, ast.Name) else node.attr if attributes and isinstance(node, ast.Attribute)
                else None)
        if (name in names and isinstance(node.ctx, ast.Load) and id(node) not in called) or id(node) in lambdas:
            found.append((name, _header(statement)))
        for child in ast.iter_child_nodes(node):
            visit(child, statement)

    visit(root, None)
    return found


def _value_uses(index, owner, flagged):
    """The headers of the statements in `owner` (a def) that use one of its nested defs or lambdas (`flagged`) as a value,
    never calling it by its name: a def's name, or the name of the local a lambda is assigned to, and a lambda assigned
    to no name."""
    nodes = index.nodes(owner)
    named = {id(node.value): node.targets[0].id for node in nodes if isinstance(node, ast.Assign)
             and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Lambda)}
    names = {child.name for child in flagged if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))}
    names.update(named[id(child)] for child in flagged if id(child) in named)
    lambdas = {id(child) for child in flagged if isinstance(child, ast.Lambda) and id(child) not in named}
    return tuple(sorted(header for _, header in _value_loads(index, owner, names, lambdas)))


def command_references(index, specs):
    """Counter({(name, the header of the innermost statement)}): each use as a value of a command function, the COMMANDS
    and the module's own defs that `specs` has, anywhere but as the function of a call (review 6, P2-A1: `_diag_error =
    _diag_read` runs a root command under the name of a call the function already makes; so do `[_diag_read][0]`,
    `key=_diag_read` and `partial(_root, device)`. A call through an alias, a container or a callback is a call that is
    followed by name only). The base uses none."""
    names = set(COMMANDS) | {node.name for node in getattr(index.tree, "body", [])
                             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in specs}
    return Counter(_value_loads(index, index.tree, names, attributes=True))


def nested_commands(index, specs):
    """Counter({(the outer def's name, a nested def or lambda in it, how the outer def uses them as values)}): each def or
    lambda inside a def one of whose own parameters reaches a command, directly or through the names of the def it is
    inside (review 6, P2-A1). Whatever calls it gives that parameter its value, and _nested_parameters follows a call
    only by the name of a def, or of a local bound to a def or lambda directly: a lambda held in a list, a dict, a
    ternary or a tuple, a callback (`max(..., key=lambda c: _diag_read(device, record, c))`) or an alias is called out
    of sight, and a nested def can keep its parameter for the outer def to run (`held[0] = what`). So such a def or
    lambda is a reason where the base has none like it, and so is a new use of one the base has as a value (`key=one`).
    The outermost def judges all that is inside it."""
    found, inside = Counter(), set()
    for owner in index.order:
        if not isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)) or id(owner) in inside:
            continue
        nodes = index.nodes(owner)
        children = [child for child in nodes[1:] if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))]
        inside.update(id(child) for child in children)
        if children:
            _, _, _, calls, local, _ = index.definition(owner)
            names = _reaching(index, _sinks(calls, specs, True), local, specs, (), ())[1]
            flagged = [child for child in children if _parameters(child) & names]
            if flagged:
                used = _value_uses(index, owner, flagged)
                for child in flagged:
                    found[owner.name, dumped(child), used] += 1
    return found


def _scope(statements):
    """The nodes of one scope's own statements: not those inside a def, a lambda or a class body there."""
    found, pending = [], list(statements)
    while pending:
        node = pending.pop()
        found.append(node)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            pending.extend(ast.iter_child_nodes(node))
    return found


def _target_names(target):
    """The names a store into `target` changes: a name, the root of an attribute or a subscript, each of a tuple's."""
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Attribute, ast.Subscript, ast.Starred)):
        return _target_names(target.value)
    if isinstance(target, (ast.Tuple, ast.List)):
        return [name for element in target.elts for name in _target_names(element)]
    return []


# The methods that keep what they are given in the object they are called on (parts.append(command): parts holds it).
MUTATORS = {"append", "extend", "insert", "add", "update", "setdefault", "appendleft", "extendleft"}


def _assignments(nodes):
    """{name: [the expressions it is given]} among `nodes`: assignments (augmented, annotated and walrus ones too), for,
    comprehension and with targets, a MUTATORS call on a name (parts.append(command): parts holds it), and a class (it
    holds its whole body: review 6, a command read from a class attribute)."""
    found = {}
    for child in nodes:
        if isinstance(child, ast.ClassDef):  # (a class holds what its body assigns and its methods store: Cmds.DIAG, self.cmd)
            found.setdefault(child.name, []).append(child)
            continue
        if isinstance(child, ast.Assign):
            values, stored = [child.value], child.targets
        elif isinstance(child, (ast.AugAssign, ast.AnnAssign)) and child.value is not None:
            values, stored = [child.value], [child.target]
        elif isinstance(child, ast.NamedExpr):
            values, stored = [child.value], [child.target]
        elif isinstance(child, (ast.For, ast.AsyncFor, ast.comprehension)):
            values, stored = [child.iter], [child.target]
        elif isinstance(child, ast.withitem) and child.optional_vars is not None:
            values, stored = [child.context_expr], [child.optional_vars]
        elif isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr in MUTATORS:
            values, stored = list(child.args) + [k.value for k in child.keywords], [child.func.value]
        else:
            continue
        for target in stored:
            for name in _target_names(target):
                found.setdefault(name, []).extend(values)
    return found


def functions(tree):
    found = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            found[node.name] = node
    return found


def dumped(node):
    return ast.dump(node, include_attributes=False)


def targets(node, nodes=None):
    return {
        call_name(child.func)
        for child in (ast.walk(node) if nodes is None else nodes)
        if isinstance(child, ast.Call)
    }


def _signature(node, method):
    """A def's parameters as a call passes them: [(name, its call position or None)], and its *args and **kwargs (a
    method's self or cls is not passed)."""
    arguments = node.args
    positional = list(getattr(arguments, "posonlyargs", [])) + list(arguments.args)
    if method and positional and positional[0].arg in ("self", "cls"):
        positional = positional[1:]
    named = [(a.arg, index) for index, a in enumerate(positional)] + [(a.arg, None) for a in arguments.kwonlyargs]
    return named, (arguments.vararg.arg if arguments.vararg else None), (
        arguments.kwarg.arg if arguments.kwarg else None)


def _command_arguments(call, spec):
    """The arguments of `call` that carry a command, for a callee whose command arguments are `spec` (ALL: every one;
    else the call positions and keyword names of its command parameters, "*" and "**" for its *args and **kwargs). An
    unpacked *x or **x may carry one."""
    if spec is ALL:
        return list(call.args) + [kw.value for kw in call.keywords]
    found = [arg for index, arg in enumerate(call.args)
             if isinstance(arg, ast.Starred) or index in spec or "*" in spec]
    found.extend(kw.value for kw in call.keywords if kw.arg is None or kw.arg in spec or "**" in spec)
    return found


def _reaching(index, sinks, local, specs, builders, defined):
    """What reaches a command from `sinks` (expressions that reach one), closed over what the names in them are given:
    the scope's own assignments and parameters (`local`), else the module's (index.module). Returns (the expressions,
    the names in them, the functions of `defined` called in them)."""
    pending, seen, expressions, names, called = list(sinks), set(), [], set(), set()
    while pending:
        expression = pending.pop()
        if id(expression) in seen:
            continue
        seen.add(id(expression))
        expressions.append(expression)
        for node in index.nodes(expression):
            if isinstance(node, ast.Name) and node.id not in names:
                names.add(node.id)
                pending.extend(local[node.id] if node.id in local else index.module.get(node.id, ()))
            elif isinstance(node, ast.Call) and call_name(node.func).split(".")[-1] in defined:
                called.add(call_name(node.func).split(".")[-1])
    return expressions, names, called


def _sinks(calls, specs, positions=False):
    """The arguments of `calls` that carry a command: for a COMMANDS name, every argument (or, with `positions`, only
    those COMMAND_POSITIONS names), for a command function its command parameters."""
    return [argument for callee, call in calls if callee in specs for argument in _command_arguments(
        call, frozenset(COMMAND_POSITIONS.get(callee, ())) if positions and specs[callee] is ALL else specs[callee])]


def command_flow(tree, known=None, index=None):
    """(specs, builders) of `tree` (review 4, P1-H), from `known` (an earlier answer) or the COMMANDS:
      - specs {name: its command arguments (ALL, or a frozenset of call positions and keyword names)}: the COMMANDS, and,
        to a fixed point, each function one of whose parameters reaches, through its locals, the command of a call to
        a command function: `_diag_read(device, record, command)` passes `command` to `_root`, so a literal given to
        it as `command` is a command literal, and so is one given to whatever passes its own parameter on to
        _diag_read;
      - builders: the functions called in a command, directly or through a local (`_observe(device, commands[0])`
        after `commands = _capture_commands(...)`): the literals their own answers are made of are command literals.
        (One level: what a builder's caller gives it, and what it calls, are not followed.)
    Calls match by the last name of the callee, as COMMANDS always have; same-named functions share an answer."""
    specs, builders = (dict({name: ALL for name in COMMANDS}), set()) if known is None else (dict(known[0]), set(known[1]))
    index = Index(tree) if index is None else index
    definitions = [node for node in index.order if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    changed = True
    while changed:
        changed = False
        for node in definitions:
            if specs.get(node.name, ()) is ALL:
                continue
            named, star, stars, calls, local, returns = index.definition(node)
            sinks = _sinks(calls, specs, True)
            if not sinks:
                continue
            _, names, _ = _reaching(index, sinks, local, specs, (), ())
            keys = set()
            for name, position in named:
                if name in names:
                    keys.update((name,) if position is None else (name, position))
            keys.update(key for key, name in (("*", star), ("**", stars)) if name and name in names)
            old = specs.get(node.name, frozenset())
            if keys and not keys <= old:
                specs[node.name] = frozenset(old | keys)
                changed = True
    defined = {node.name for node in definitions}
    top = [(call_name(node.func).split(".")[-1], node) for node in loaded(tree) if isinstance(node, ast.Call)]
    builders |= _reaching(index, _sinks(top, specs, True), index.module, specs, (), defined)[2]
    for node in definitions:
        named, star, stars, calls, local, returns = index.definition(node)
        sinks = _sinks(calls, specs, True)
        if sinks:
            builders |= _reaching(index, sinks, local, specs, (), defined)[2]
    return specs, builders


def command_literals(node, flow, index, nodes=None):
    """The string literals that reach a command (`flow`, command_flow's answer) in `node`: a def (its command arguments,
    what its locals and the module's names give them, its answer where it is a builder, its command parameters'
    defaults), or the module's own code (`nodes`: loaded(tree), resolved through the module's names)."""
    specs, builders = flow
    if nodes is not None:
        calls = [(call_name(child.func).split(".")[-1], child) for child in nodes if isinstance(child, ast.Call)]
        expressions, _, _ = _reaching(index, _sinks(calls, specs), index.module, specs, (), ())
        defaults = []
    else:
        named, star, stars, calls, local, returns = index.definition(node)
        sinks = _sinks(calls, specs) + (returns if node.name in builders else [])
        expressions, _, _ = _reaching(index, sinks, local, specs, (), ())
        spec = specs.get(node.name, frozenset())
        arguments = node.args
        positional = list(getattr(arguments, "posonlyargs", [])) + list(arguments.args)
        defaults = [d for a, d in zip(positional[len(positional) - len(arguments.defaults):], arguments.defaults)
                    if spec is not ALL and a.arg in spec]
        defaults += [d for a, d in zip(arguments.kwonlyargs, arguments.kw_defaults)
                     if d is not None and spec is not ALL and a.arg in spec]
    return {value.value for expression in expressions + defaults for value in index.nodes(expression)
            if isinstance(value, ast.Constant) and isinstance(value.value, str)}


def loaded(tree):
    """The nodes that run when the module is loaded: everything but the bodies of its functions (a class body runs, and
    a function's decorators, defaults and annotations run at its definition)."""
    found = []

    def visit(node):
        found.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            children = list(node.decorator_list) + [node.args] + ([node.returns] if node.returns else [])
        else:
            children = list(ast.iter_child_nodes(node))
        for child in children:
            visit(child)

    visit(tree)
    return found


def imported_names(tree, nodes=None):
    """Every name an import binds, anywhere in the module: a module, or an object taken from one."""
    names = set()
    for node in ast.walk(tree) if nodes is None else nodes:
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
    return names


# The methods that change the object they are called on in place (MUTATORS, and those that remove or reorder).
IN_PLACE = MUTATORS | {
    "clear", "pop", "popitem", "remove", "discard", "sort", "reverse", "rotate", "move_to_end", "difference_update",
    "intersection_update", "symmetric_difference_update", "__setitem__", "__delitem__", "__iadd__", "__isub__",
    "__ior__", "__iand__", "__ixor__", "__imul__",
}


def module_names(tree):
    """Every name the module's own scope binds: its defs, classes, imports and assignments."""
    names = set()
    for statement in getattr(tree, "body", []):
        names.update(bound(statement))
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for node in _scope([statement]):
                names.update(bound(node, attributes=False))
    return names


def _own_names(node):
    """A def's or lambda's own names: its parameters and what its own scope binds, but those it declares global."""
    arguments = node.args
    names = {a.arg for a in list(getattr(arguments, "posonlyargs", [])) + list(arguments.args)
             + list(arguments.kwonlyargs) + [a for a in (arguments.vararg, arguments.kwarg) if a]}
    declared = set()
    for child in _scope(node.body if isinstance(node.body, list) else [node.body]):
        if isinstance(child, ast.Global):
            declared.update(child.names)
        elif not isinstance(child, ast.Nonlocal):
            names.update(bound(child, attributes=False))
    return names - declared


def stores(tree, nodes=None):
    """Counter({(kind, fingerprint)}) of each store or delete into another object: an attribute or a subscript reached
    through an imported name (ssl.create_default_context = ..., importlib.import_module(...).X = ...,
    os.environ[...] = ...), and an attribute of anything but self or cls (a local alias of a module or a kind too);
    and (review 5, P2-A) each change in place of a module-level value from where it is no local: a subscript store or
    delete (SNAPSHOT["infhostd"] = ..., del _REDACT_RULES[:]), or an IN_PLACE call on it (_REDACT_RULES.clear(),
    list.clear(_REDACT_RULES)), counted by its whole statement."""
    imported, module, found = imported_names(tree, nodes), module_names(tree), Counter()

    def rooted(node):
        root = chain(node)[-1]
        return root.id if isinstance(root, ast.Name) else None

    def held(node):  # (the name whose value `node` is part of: through attributes, subscripts, .get and .setdefault)
        while True:
            if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
                node = node.value
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and node.func.attr in ("get", "setdefault")):
                node = node.func.value
            else:
                return node.id if isinstance(node, ast.Name) else None

    def visit(node, own, statement):
        if isinstance(node, ast.stmt):
            statement = node
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            arguments = node.args
            for child in list(getattr(node, "decorator_list", ())) + list(arguments.defaults) + [
                    value for value in arguments.kw_defaults if value is not None]:
                visit(child, own, statement)
            inner = own | _own_names(node)
            for child in node.body if isinstance(node.body, list) else [node.body]:
                visit(child, inner, statement)
            return
        if isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.ctx, (ast.Store, ast.Del)):
            name = rooted(node.value)
            if name in imported:
                found["a change to an imported module", dumped(node)] += 1
            elif isinstance(node, ast.Attribute) and name not in ("self", "cls"):
                found["an attribute change outside self", dumped(node)] += 1
            elif held(node.value) in module and held(node.value) not in own:
                found["an in-place change of module-level %s" % held(node.value), dumped(statement or node)] += 1
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in IN_PLACE:
            name = held(node.func.value)
            if (isinstance(node.func.value, ast.Name) and name not in module and name not in own and node.args
                    and not isinstance(node.args[0], ast.Starred)):
                name = held(node.args[0])  # (a type's own method on it: list.clear(_REDACT_RULES))
            if name in module and name not in own:
                found["a change to an imported module" if name in imported else
                      "an in-place change of module-level %s" % name, dumped(statement or node)] += 1
        for child in ast.iter_child_nodes(node):
            visit(child, own, statement)

    visit(tree, frozenset(), None)
    return found


# The module-level values that a change in place reaches through any alias: a container display or a container's
# constructor (SNAPSHOT = {...}, _REDACT_RULES = [...], SECRETS = set()).
_CONTAINERS = (ast.Dict, ast.List, ast.Set, ast.DictComp, ast.ListComp, ast.SetComp)
_CONTAINER_CALLS = {"dict", "list", "set", "bytearray", "defaultdict", "OrderedDict", "Counter", "deque", "ChainMap"}


def mutable_values(tree):
    """The module-level names the module's own scope gives a mutable container."""
    names = set()
    for child in _scope(getattr(tree, "body", [])):
        if isinstance(child, (ast.Assign, ast.AnnAssign)) and child.value is not None and (
                isinstance(child.value, _CONTAINERS) or (isinstance(child.value, ast.Call) and call_name(
                    child.value.func).split(".")[-1] in _CONTAINER_CALLS)):
            names.update(t.id for t in (child.targets if isinstance(child, ast.Assign) else [child.target])
                         if isinstance(t, ast.Name))
    return names


def _header(statement):
    """A statement without the statements it holds: an if's test, a for's target and iterable, a def's signature."""
    return repr([(field, dumped(value) if isinstance(value, ast.AST) else
                  [dumped(item) for item in value if isinstance(item, ast.AST)] if isinstance(value, list) else value)
                 for field, value in ast.iter_fields(statement)
                 if field not in ("body", "orelse", "finalbody", "handlers", "cases")])


def value_references(tree, values, protected):
    """Counter({(name, statement)}) of each load of one of `values` outside protected code: in a module-level statement
    that binds no protected name (a def, a class, a module-level assignment), counted by the innermost statement that
    holds it, without the statements that statement holds. Review 5, P2-A: an alias (rules = _REDACT_RULES), a loop
    (for rule in [_REDACT_RULES]) or a helper's parameter (_drop(_REDACT_RULES)) reaches a protected table from any
    function as surely as its own name does."""
    found = Counter()

    def visit(node, statement):
        if isinstance(node, ast.stmt):
            statement = node
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in values:
            found[node.id, _header(statement)] += 1
        for child in ast.iter_child_nodes(node):
            visit(child, statement)

    for statement in getattr(tree, "body", []):
        if not any(protected(name) for name in bound(statement)) and not (
                not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and any(
                    protected(name) for node in _scope([statement]) for name in bound(node, attributes=False))):
            visit(statement, None)
    return found


def bound(node, attributes=True):
    """The names a node binds: a store or delete (of an attribute too, with `attributes`), a def, class, except or
    match name, an import, a parameter, a global or nonlocal declaration."""
    if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return (node.id,)
    if attributes and isinstance(node, ast.Attribute) and isinstance(node.ctx, (ast.Store, ast.Del)):
        return (node.attr,)
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.ExceptHandler)) or type(
            node).__name__ in ("MatchAs", "MatchStar"):
        return (node.name,) if node.name else ()  # (a bare `except X:` and a wildcard `case _:` bind none)
    if type(node).__name__ == "MatchMapping":  # Match nodes exist only on Python 3.10+.
        return (node.rest,) if node.rest else ()
    if isinstance(node, ast.alias):
        return (node.asname or node.name.split(".")[0],)
    if isinstance(node, ast.arg):
        return (node.arg,)
    if isinstance(node, (ast.Global, ast.Nonlocal)):
        return tuple(node.names)
    return ()


def builtin_shadows(tree):
    """Counter({(name, statement)}) of each binding of a builtin's name for the whole module: wherever it runs at
    module level (a def, class, import, assignment, loop, with or except target, walrus or del; a decorator, default
    or class base too, never a class body's or a function's own names), and every global declaration of one."""
    found = Counter()

    def visit(node, statement, module):
        if isinstance(node, (ast.stmt, ast.ExceptHandler)):
            statement = node
        for name in bound(node, attributes=False):
            if name in BUILTIN_NAMES and (module or isinstance(node, ast.Global)):
                found[name, dumped(statement or node)] += 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            arguments = node.args
            outer = list(getattr(node, "decorator_list", ())) + list(arguments.defaults) + [
                value for value in arguments.kw_defaults if value is not None]
            inner = [arguments] + (node.body if isinstance(node.body, list) else [node.body])
        elif isinstance(node, ast.ClassDef):
            outer = list(node.decorator_list) + list(node.bases) + [keyword.value for keyword in node.keywords]
            inner = list(node.body)
        else:
            outer, inner = list(ast.iter_child_nodes(node)), []
        for child in outer:
            visit(child, statement, module)
        for child in inner:
            visit(child, statement, False)

    visit(tree, None, True)
    return found


def reached(tree, roots):
    """The module-level names of `tree` that `roots` reach: each root bound at module level, and every module-level
    name loaded in a binding statement of a reached one, transitively. A root that is a method and no module-level
    name (IlaiRepro's _step: the class itself is no root) reaches what its body loads, and the methods of its class it
    calls through self or cls, transitively."""
    statements = {}
    for statement in tree.body:
        names = set(bound(statement))
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for node in ast.walk(statement):
                names.update(bound(node, attributes=False))
        for name in names:
            statements.setdefault(name, []).append(statement)
    found, pending = set(), [name for name in roots if name in statements]
    methods = {}  # (class, method name) -> [def]
    for statement in tree.body:
        if isinstance(statement, ast.ClassDef):
            for child in statement.body:
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.setdefault((statement.name, child.name), []).append(child)
    work = [key for key in methods if key[1] in roots and key[1] not in statements]
    followed = set()
    while work:
        key = work.pop()
        if key in followed:
            continue
        followed.add(key)
        for definition in methods[key]:
            for node in ast.walk(definition):
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in statements:
                    pending.append(node.id)
                elif (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                      and node.value.id in ("self", "cls") and (key[0], node.attr) in methods):
                    work.append((key[0], node.attr))
    while pending:
        name = pending.pop()
        if name in found:
            continue
        found.add(name)
        for statement in statements[name]:
            pending.extend(node.id for node in ast.walk(statement) if isinstance(node, ast.Name)
                           and isinstance(node.ctx, ast.Load) and node.id in statements and node.id not in found)
    return found


PROTECTED_PREFIXES = ("_restore_", "_private_", "_managed_", "_site_", "_portal_", "_PORTAL_", "ilai_portal",
                      "_device_", "_DEVICE_", "_Device", "ilai_device")
# The dispatcher of every phase: protected itself (any change in it is a reason), but no root of reachability, which
# would protect everything the runner has.
DISPATCHERS = {"IlaiRepro"}


def protection_roots(tree):
    """Where reachability starts (review 4, P1-H): every protected function and value but the dispatcher (PROTECTED,
    PRIVATE, PRIVATE_VALUES, the engine's ENGINE_HOST, PORTAL and DEVICE, every module-level name of `tree` with a protected
    prefix), and _testbed_gateways, which decides the lease's gateways."""
    names = module_bindings(tree)
    return ((PROTECTED - DISPATCHERS) | PRIVATE | PRIVATE_VALUES | ENGINE_HOST | PORTAL | device_protected(names)
            | {"_testbed_gateways"} | {name for name in names if name.startswith(PROTECTED_PREFIXES)})


def module_bindings(tree):
    """The module-level names a tree binds (what it defines or assigns at its top level, and in the statements there)."""
    names = set()
    for statement in tree.body:
        names.update(bound(statement))
        if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for node in ast.walk(statement):
                names.update(bound(node, attributes=False))
    return names


# The portal and overlay writes: a REST call whose method (its call position, or keyword) is not GET, and an overlay
# action. A function that sends one, or calls one that does, decides what is written (review 5, P2-A).
WRITES = {"_v2": 2, "_request": 0}
WRITE_ACTIONS = {"_overlay_action"}


def _sends_write(call):
    callee = call_name(call.func).split(".")[-1]
    if callee in WRITE_ACTIONS:
        return True
    if callee not in WRITES or not isinstance(call.func, ast.Name):  # (self._request is the SSH one: a command)
        return False
    position = WRITES[callee]
    method = call.args[position] if len(call.args) > position else next(
        (keyword.value for keyword in call.keywords if keyword.arg == "method"), None)
    return not (isinstance(method, ast.Constant) and method.value == "GET")


def write_chain(tree, flow, index):
    """The functions that decide what the runner writes to the portal or an overlay (review 5, P2-A: a mutating phase
    reached only from the dispatcher was no one's, so _create_controller's adoption filter and _controller_peer's
    operator slice could be gutted): each function that sends a write (WRITES, WRITE_ACTIONS), each that calls one of
    those, to a fixed point but never into the dispatcher (DISPATCHERS), and the builders of what they send: the
    functions called in an expression that reaches a write's or such a function's command arguments (`flow`,
    command_flow's answer). Their own code is protected, not every name it loads: a parser of a gateway's answer
    that a phase reads afterwards stays a harness repair's to fix."""
    specs, _ = flow
    dispatched = {id(child) for owner in index.order if isinstance(owner, ast.ClassDef) and owner.name in DISPATCHERS
                  for child in index.nodes(owner)}
    definitions = {}
    for node in index.order:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and id(node) not in dispatched:
            definitions.setdefault(node.name, []).append(node)
    chain = {name for name, nodes in definitions.items() if name not in WRITES and any(
        isinstance(child, ast.Call) and _sends_write(child) for node in nodes for child in index.nodes(node))}
    changed = True
    while changed:
        changed = False
        for name, nodes in definitions.items():
            if name in chain or name in WRITES:
                continue
            if any(callee in chain for node in nodes for callee, _ in index.definition(node)[3]):
                chain.add(name)
                changed = True
    builders = set()
    for name in chain:
        for node in definitions[name]:
            named, star, stars, calls, local, returns = index.definition(node)
            sinks = [argument for callee, call in calls if callee in chain | set(WRITES) | WRITE_ACTIONS
                     and callee in specs for argument in _command_arguments(
                         call, frozenset(COMMAND_POSITIONS.get(callee, ())) if specs[callee] is ALL else specs[callee])]
            builders |= _reaching(index, sinks, local, specs, (), set(definitions))[2]
    return (chain | builders) - set(WRITES) - WRITE_ACTIONS - COMMANDS


def write_values(tree, writers, index):
    """The module-level values (assigned there: no def, class or import) that the functions of the write chain load: what
    they send and what they bound (review 6, P3-A3: PEER_RESOURCES is the body of a controller create, REPAIR_LIMITS what a
    repair may wait and retry, JOB what a lease job's name may be), and what those values are made of, transitively. The
    chain's own code was protected; the data it loads was free. Its parsers and helpers (defs) stay a harness repair's."""
    modnames = set(index.module)
    defined = {node.name for node in index.order if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    found = set()
    for node in index.order:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in writers:
            own = _own_names(node)
            found.update(child.id for child in index.nodes(node) if isinstance(child, ast.Name)
                         and isinstance(child.ctx, ast.Load) and child.id in modnames and child.id not in own
                         and child.id not in defined)
    return found | reached(tree, found)


def protected_bindings(tree, protected):
    """Compare syntactic binding sites, including shadows of an unchanged definition."""
    found = {}
    definitions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)

    def visit(node, scope=(), statement=None):
        if isinstance(node, (ast.stmt, ast.ExceptHandler)):
            statement = node
        names = bound(node)
        for name in names:
            if name and protected(name):
                found.setdefault(name, []).append((scope, dumped(statement or node)))

        if isinstance(node, definitions):
            scope += ((type(node).__name__, node.name),)
        elif isinstance(node, (ast.If, ast.While)):
            scope += ((type(node).__name__, dumped(node.test)),)
        for field, value in ast.iter_fields(node):
            if isinstance(value, list):
                frame = scope
                if node is not tree and field in ("body", "orelse", "finalbody", "handlers", "cases"):
                    frame += ((type(node).__name__, field),)
                for child in value:
                    if isinstance(child, ast.AST):
                        visit(child, frame, statement)
            elif isinstance(value, ast.AST):
                visit(value, scope, statement)

    visit(tree)
    return found


def danger(node):
    """A structural fingerprint for a dynamic or mutating construct."""
    if isinstance(node, ast.ImportFrom) and any(alias.name == "*" for alias in node.names):
        return "wildcard import"
    if isinstance(node, ast.Name) and node.id in REFLECTION:
        return node.id
    if isinstance(node, ast.alias) and node.name.split(".")[-1] in REFLECTION:
        return node.name
    if isinstance(node, ast.Attribute) and node.attr in FUNCTION_STATE | REFLECTION:
        # Even a read can give an alias to a mutable defaults dict, a closure cell, etc.
        return node.attr
    if isinstance(node, ast.Call):
        if call_name(node.func).split(".")[-1] == "open":
            args = list(node.args[1:]) + [kw.value for kw in node.keywords if kw.arg == "mode"]
            for arg in args:
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    if any(flag in arg.value for flag in "wax+"):
                        return "open with a write mode"
    if isinstance(node, ast.Attribute) and node.attr == "system":
        if isinstance(node.value, ast.Name) and node.value.id == "os":
            return "os.system"
    if (isinstance(node, ast.alias) and node.name.split(".")[0].startswith("ilai_portal")) or (
            isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0].startswith("ilai_portal")):
        return "a portal module import"  # (the runner loads the engine by path, in _portal_engine, once)
    if (isinstance(node, ast.alias) and node.name.split(".")[0].startswith("ilai_device")) or (
            isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0].startswith("ilai_device")):
        return "a device module import"  # (the same, in _device_engine)
    if isinstance(node, (ast.Subscript, ast.Attribute)) and isinstance(node.ctx, (ast.Store, ast.Del)):
        through = chain(node.value)
        if any(_is_sys_modules(part) for part in through):
            return "a sys.modules change"
        if any(isinstance(part, ast.Call) and isinstance(part.func, ast.Name)
               and (part.func.id.startswith(PORTAL_ROOTS) or part.func.id == "type") for part in through):
            return "a change through the portal engine"
    if isinstance(node, ast.Name) and node.id == "subprocess":
        return "subprocess"
    if isinstance(node, ast.Name) and node.id in ("__builtins__", "builtins"):
        return "a reference to the builtins"  # (their table: every function's builtins, protected ones too)
    if (isinstance(node, ast.alias) and node.name.split(".")[0] == "builtins") or (
            isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "builtins"):
        return "a builtins import"
    return None


def chain(node):
    """The expressions a store's target is reached through: attributes, subscripts and calls (their function and
    arguments), down to the root name."""
    found = []
    while node is not None:
        found.append(node)
        if isinstance(node, (ast.Attribute, ast.Subscript, ast.Starred)):
            node = node.value
        elif isinstance(node, ast.Call):
            for arg in list(node.args) + [kw.value for kw in node.keywords]:
                found.extend(chain(arg))
            node = node.func
        else:
            node = None
    return found


def _is_sys_modules(node):
    return (isinstance(node, ast.Attribute) and node.attr == "modules" and isinstance(node.value, ast.Name)
            and node.value.id == "sys")


def portal_references(tree):
    """{the innermost statement that names sys.modules or the runner's portal or device glue: count}."""
    found = Counter()

    def visit(node, statement):
        if isinstance(node, ast.stmt):
            statement = node
        if statement is not None and (_is_sys_modules(node) or (
                isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id.startswith(PORTAL_ROOTS))):
            found[dumped(statement)] += 1
            return  # (one count per reference)
        for child in ast.iter_child_nodes(node):
            visit(child, statement)

    visit(tree, None)
    return found


def compare(base, head):
    """The reasons `head` may not be promoted without review. It fails closed (review 6, P3): a source the analysis runs out
    of recursion on (a 3000-term expression is a tree 3000 deep), or any other error of the analysis, is a reason, with the
    reasons found before it: never an exception, and so never an empty answer."""
    reasons = []
    try:
        _compare(base, head, reasons)
    except RecursionError:
        reasons.append("the policy cannot analyse this source: it is nested too deeply (RecursionError), so the candidate "
                       "is treated as unsafe")
    except Exception as error:  # (any other failure of the analysis: it judged nothing, so it clears nothing)
        reasons.append("the policy failed while it compared the sources (%s: %s), so the candidate is treated as unsafe"
                       % (type(error).__name__, " ".join(str(error).split())[:120]))
    return reasons


def _compare(base, head, reasons):
    def add(reason):
        if reason not in reasons:
            reasons.append(reason)

    indexes = Index(base), Index(head)  # (one walk of each tree; every later look is a slice of it)
    # (what reaches a command in the base, then through the candidate's own functions too: a wrapper it adds counts)
    flow = command_flow(head, command_flow(base, index=indexes[0]), index=indexes[1])
    before = functions(base)
    after = functions(head)
    everywhere = {}  # (the base's call targets and command literals, everywhere: what a new function's are new to)

    def existing(what):
        if what not in everywhere:
            if what == "targets":
                everywhere[what] = set().union(set(), *(targets(node, indexes[0].nodes(node)) for node in before.values()))
            else:
                everywhere[what] = command_literals(base, flow, indexes[0], loaded(base)).union(set(), *(
                    command_literals(node, flow, indexes[0]) for node in before.values()))
        return everywhere[what]

    for name, node in after.items():
        old = before.get(name)
        old_targets = targets(old, indexes[0].nodes(old)) if old is not None else existing("targets")
        for target in sorted(targets(node, indexes[1].nodes(node)) - old_targets):
            add("%s: new call target %s" % (name, target))
        old_literals = command_literals(old, flow, indexes[0]) if old is not None else existing("literals")
        for literal in sorted(command_literals(node, flow, indexes[1]) - old_literals):
            add("%s: new command literal %r" % (name, literal[:160]))
        old_decorators = [dumped(value) for value in old.decorator_list] if old is not None else []
        if [dumped(value) for value in node.decorator_list] != old_decorators:
            if node.decorator_list:
                add("%s: decorator change can swap the function" % name)
        defaults = list(node.args.defaults) + [value for value in node.args.kw_defaults if value is not None]
        old_defaults = (
            [dumped(value) for value in list(old.args.defaults) + old.args.kw_defaults if value is not None]
            if old is not None else []
        )
        if any(isinstance(value, ast.Lambda) for value in defaults):
            if [dumped(value) for value in defaults] != old_defaults:
                add("%s: new lambda default argument" % name)

    # Code at module level and in class bodies runs when the runner is loaded: its call targets and command literals
    # are new where the base's module level has none like them.
    top_before, top_after = loaded(base), loaded(head)
    old_top = {call_name(node.func) for node in top_before if isinstance(node, ast.Call)}
    for target in sorted({call_name(node.func) for node in top_after if isinstance(node, ast.Call)} - old_top):
        add("module level: new call target %s" % target)
    for literal in sorted(command_literals(head, flow, indexes[1], top_after)
                          - command_literals(base, flow, indexes[0], top_before)):
        add("module level: new command literal %r" % literal[:160])

    # (review 6, P2-A1: a def or lambda inside a def whose own parameter reaches a command is new where the base has none
    # like it, counted: how it is called, or what it is given, is nowhere to see)
    old_nested = nested_commands(indexes[0], flow[0])
    for key, count in sorted(nested_commands(indexes[1], flow[0]).items()):
        if count > old_nested.get(key, 0):
            add("%s: a nested def or lambda passes its own parameter on to a command (whatever calls it, or is given it as "
                "a callback, chooses the command)" % key[0])

    old_uses = command_references(indexes[0], flow[0])
    for (name, header), count in sorted(command_references(indexes[1], flow[0]).items()):
        if count > old_uses.get((name, header), 0):
            add("adds a use of the command function %s as a value (an alias, a container or a callback: a call through it "
                "is out of sight)" % name)

    old_stores = stores(base, indexes[0].order)
    for (kind, fingerprint), count in sorted(stores(head, indexes[1].order).items()):
        if count > old_stores.get((kind, fingerprint), 0):
            add("adds %s" % kind)

    # (review 4, P1-H: what every protected function and value reaches, from the base, is protected with it: a
    # reached definition's own body too. The engine's host was such a root before; now each protected one is)
    host = reached(base, protection_roots(base))
    writers = write_chain(base, flow, indexes[0])
    host |= write_values(base, writers, indexes[0])

    device = device_protected(module_bindings(base))

    def protected(name):
        return (name in PROTECTED or name in PRIVATE or name in PRIVATE_VALUES or name in PORTAL or name in device or name in host
                or name in writers or name.startswith(PROTECTED_PREFIXES)
                or (name in ("_one", "_one_inner", "_several") and "_private_collect" in before))

    old_bindings, new_bindings = protected_bindings(base, protected), protected_bindings(head, protected)
    for name in sorted(old_bindings.keys() | new_bindings.keys()):
        if old_bindings.get(name) != new_bindings.get(name):
            add("protected %s binding changed" % name)

    # (review 5, P2-A: a protected table reached from outside protected code, by any alias, is changed with it)
    values = {name for name in mutable_values(base) if protected(name)}
    old_references = value_references(base, values, protected)
    for (name, statement), count in sorted(value_references(head, values, protected).items()):
        if count > old_references.get((name, statement), 0):
            add("adds a use of protected %s outside protected code" % name)

    old_shadows, new_shadows = builtin_shadows(base), builtin_shadows(head)
    for name in sorted({name for name, _ in old_shadows.keys() | new_shadows.keys()}):
        if ({key: n for key, n in old_shadows.items() if key[0] == name}
                != {key: n for key, n in new_shadows.items() if key[0] == name}):
            add("shadows the builtin %s for the whole module" % name)

    old_references = portal_references(base)
    for statement, count in sorted(portal_references(head).items()):
        if count > old_references.get(statement, 0):
            add("adds a reference to the portal or device engine (sys.modules, a _portal_ or a _device_ name) in a new statement")
            break

    old_danger = Counter()
    for node in indexes[0].order:
        kind = danger(node)
        if kind:
            old_danger[kind, dumped(node)] += 1
    for node in indexes[1].order:
        kind = danger(node)
        if kind:
            fingerprint = kind, dumped(node)
            if old_danger[fingerprint] == 0:
                add("adds %s" % kind)
            else:
                old_danger[fingerprint] -= 1


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: harness-policy.py BASE.py CANDIDATE.py\n")
        return 2
    reasons = []
    trees = []
    for label, path in zip(("base", "candidate"), argv[1:]):
        try:
            with open(path, "rb") as source:
                text = source.read(1024 * 1024 + 1)
            if len(text) > 1024 * 1024:
                raise ValueError("runner source exceeds 1 MiB")
            trees.append(ast.parse(text, filename=path))
        except (OSError, SyntaxError, ValueError) as error:
            reasons.append("%s cannot be parsed safely: %s" % (label, str(error)[:240]))
            trees.append(ast.Module(body=[], type_ignores=[]))
        except Exception as error:  # (the parser itself ran out of recursion or memory: fail closed too)
            reasons.append("%s cannot be parsed safely: %s (%s)" % (
                label, "nested too deeply" if isinstance(error, (RecursionError, MemoryError)) else "an internal error",
                type(error).__name__))
            trees.append(ast.Module(body=[], type_ignores=[]))
    # Pinned manual releases are installed by digest, not by the autonomous-repair gate.
    if not reasons:
        reasons = compare(trees[0], trees[1])
    if not AUTOMATIC_PROMOTION and PROMOTION_OFF not in reasons:
        reasons.insert(0, PROMOTION_OFF)  # (first: what Ilai shows of a verdict is cut at 600 characters)
    sys.stdout.write(json.dumps({"reasons": reasons}, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
