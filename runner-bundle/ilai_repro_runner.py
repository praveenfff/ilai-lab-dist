"""Ilai autonomy: the generic reproduction runner (QE test content, installed by the controller).

It executes one phase of a ticket's reproduction recipe on the testbed through QE's own device API and writes what it
saw as JSON. The controller evaluates the recipe's expectations from this output. Legacy phases retain QE's
ordinary adapter; private evidence and new managed writes have their own ownership and verification checks.

Environment (set by the controller's lab job):
  ILAI_REPRO_PHASE    snapshot | run | click-ready | restore | install | deploy-infhostd | restore-infhostd |
                      deploy-container-bin | diagnose | deploy-image | restore-image | repair | restore-labels |
                      controller-peer | restore-controller-peer | restore-wan-probe | collect |
                      managed-write | undo-write | check-write | portal-read | device-read | exec | shell |
                      upgrade | restore-upgrade
  ILAI_REPRO_PHASES   instead of one phase, several in one run: the path of a JSON list of {"phase", "out", "env"
                      (its own ILAI_REPRO_* variables), "after": "ok" (run only if every phase before it was ok)}, each
                      done in turn as a run of its own would do it, and written to its own "out"
  ILAI_REPRO_RECIPE   path of the recipe as JSON (phase run). Its optional tenant_labels are first added through QE,
                      read back through the portal, and verified on the recipe's gateways. Only those missing before
                      this recipe are recorded as owned, for restore-labels later.
  ILAI_REPRO_TENANT_LABELS_B64 base64url JSON of the controller-recorded label additions (phase restore-labels):
                      remove only those, then verify read-back on the same gateway devices. Existing labels are not
                      removed. Encoding keeps the validated value a plain environment variable (not a command).
                      Labels are verified only on Infiot gateways; another device (a WAN router) is recorded as
                      skipped. A removal is tried up to three times, 15 s apart, each reading the tenant first.
                      A recipe's typed setup `wan_link_probe_freq: {device, link?, frequency_ms | seconds, verify?:
                      delivery | ka}` sets the probe frequency (100-30000 ms) of the WAN-link tag that device's link
                      uses, through the portal, only when every gateway using that tag is one of this testbed's. The
                      change is recorded as owned before the write, read back, and proved in each affected gateway's
                      inf_config (verify: ka also waits for the keepalive it derives); every exit of the run puts the
                      old value back, compare-and-swap (a value another writer set is never overwritten).
  ILAI_REPRO_WAN_PROBE_B64 base64url JSON of the WAN tag changes a run recorded as owned and did not prove restored
                      (phase restore-wan-probe): [{tag_id, tag_name, before_ms, set_ms, affected, devices, links,
                      role}]. Each is put back only if the tag still holds set_ms, then proved on its gateways; tried
                      up to three times, 15 s apart, each reading the tag first.
  ILAI_REPRO_AFTER_WAIT how long (s, default 90, at most 600) the preconditions that held before a run's trigger and
                      do not hold after its cleanup are read again, every 15 s, before the run says so. A precondition
                      with `after: false` (a transient flow) is not read again after the cleanup, nor by a repair.
  ILAI_REPRO_CONTROLLER_PEER_B64 base64url JSON of the controllers a controller-peer phase created (phase
                      restore-controller-peer): only those are removed, each checked against its record first.
  ILAI_REPRO_JOB      the lab job's name, recorded with a controller this run creates (phase controller-peer)
  ILAI_REPRO_DEVICES  comma-separated gateway names (phases snapshot, restore, install)
  ILAI_REPRO_OUT      path of the result JSON
  ILAI_REPRO_CAPTURE_VERSION=2 opts a standalone run into private packet evidence. Payload requires
                      ILAI_REPRO_CAPTURE_PAYLOAD=1 from Lab after checking the attended session and lease fence.
  ILAI_REPRO_COLLECT path to {device, kind: diagdump | cores} (phase collect). Lab checks the person's approval.
  ILAI_REPRO_ARTIFACT_DIR private staging next to the receipt (capture v2 and cores). Transfer requires a verified
                      gateway SSH host key and existing privileges; only size, digest, kind and leaf identify artifacts.
  ILAI_REPRO_STAGE_DIR a Lab-owned, persistent private directory, shared by all attempts at this lease; Lab must
                      supply its ILAI_REPRO_STAGE_LEASE, ILAI_REPRO_STAGE_FENCE and ILAI_REPRO_JOB. The runner
                      refuses without this contract and quarantines any surviving stage.json after a restart.
                      (Runner 20: a device change keeps the lease's holds, one holder per interface, in it too:
                      device-holds.json, with the same _LEASE and _FENCE; managed-write, a run with device items and
                      undo-write refuse without it. Runner 26: the upgrade and restore-upgrade phases keep their claim
                      on the job in it, one file per lease, fence, job and phase, and refuse without it.)
  ILAI_REPRO_WRITE_CONTEXT {job, lease, fence, setting} for a managed WAN interval or site label write. A recipe
                      with site_labels instead carries ILAI_REPRO_SITE_LEASE, ILAI_REPRO_SITE_FENCE and
                      ILAI_REPRO_JOB. Each managed or fenced write requires a fresh output path.
  ILAI_REPRO_WRITE_SOURCE the original managed-write receipt, and ILAI_REPRO_WRITE_HASH its indexed digest,
                      for undo-write and check-write. Lab sets ILAI_REPRO_WRITE_STOPPED=1 after proving work stopped.
                      Preserve the receipt and its .undo.json sibling at stable paths across recovery jobs.
  ILAI_REPRO_DEVICE_CONTEXT (runner 20) a 0600 file of the runner's owner: Lab's job, lease and fence, the testbed's devices
                      with their kinds, management interfaces and interfaces, its links and segments, the addresses
                      that are the testbed's own (never the hypervisor's or the console's) and the ones no step may name.
                      Needed by device-read, by a run with a device step (fenced: ILAI_REPRO_SITE_LEASE, _FENCE and
                      ILAI_REPRO_JOB must be the context's own), by a managed-write whose setting is {"device":
                      DeviceStep} and by its undo-write and check-write ({"device": "run"} takes a killed run's receipt).
                      The device phases need no ILAI_REPRO_DEVICES but the managed ones (every gateway, as for any write).
  ILAI_REPRO_EXEC     (runner 20, phase exec; runner 25's F3) ONE JSON object {"line", "class", "seconds"} and an
                      optional "token" (32 hex), read by the exec phase and nowhere else: one PLAIN ARGV of up to 500
                      characters -- words separated by single spaces, of letters, digits and `._:/-%` only, so a shell
                      metacharacter, a quote, a backslash, an `=`, a newline, a tab and any non-ASCII character are
                      refused as `shape` -- the class Lab's own classifier gave it (read | benign | reversible |
                      destructive | unlisted | opaque | refused) and its time bound, 1 to 120 s. The runner re-derives
                      the class itself (ilai_device_exec._classify_command: a deny table first, then an allow table, then
                      the management guard) and sends the line only when it reads it as read, benign or reversible, at or
                      below the stamp: a refused line is DEVICE_EXEC_REFUSED whatever Lab stamped (an unknown program is
                      refused too), and a class above the stamp is DEVICE_EXEC_CLASS. The line is sent as the plain argv
                      it is, wrapped in its own `timeout -k 5 <seconds>`, never through a shell. ILAI_REPRO_DEVICES must
                      name exactly one device of the context, and ILAI_REPRO_SITE_LEASE, ILAI_REPRO_SITE_FENCE and
                      ILAI_REPRO_JOB must be that context's own (as for a device step). The line runs inside a send the
                      receipt journals first, under an exclusive durable claim in ILAI_REPRO_STAGE_DIR (one line is never
                      sent twice for one lease and fence: DEVICE_EXEC_REPLAY); Lab journals a reversible line's inverse
                      before it calls, and the runner records the inverse it derives without journalling it. A docker
                      device is no exec target. This is R20-1 fix 9's one relaxation (Q3): every other phase sends a
                      device only the engine's fixed templates.
  ILAI_REPRO_SHELL    (runner 29, phase shell) ONE JSON object {"device", "where", "line", "seconds"} and an optional
                      "put", "fetch" and "token", read by the shell phase and nowhere else: ANY shell line (there is no
                      allowlist and no classification here -- a person approved the lease's debugging, once) run under
                      `bash -lc` on ONE device of the testbed, on the gateway VM itself (`where: host`) or inside its
                      dataplane container (`where: container`: infiot_spoke, or infiot_ctrlr for a controller), for 1 to
                      1800 s inside its own `timeout -k 10` on the box, never past the lease's end when the device
                      context says it. `put` uploads files from the lease's private stage (ILAI_REPRO_STAGE_DIR) by SFTP
                      before the line, and `fetch` copies named remote files back into it after it, each with its
                      sha256. ILAI_REPRO_SITE_LEASE, _SITE_FENCE and ILAI_REPRO_JOB must be Lab's held lease's own, and
                      the phase takes an exclusive durable claim in the stage before it sends: one line is never sent
                      twice for one lease and fence (DEVICE_SHELL_REPLAY). A docker device, the hypervisor and the
                      console host take no shell line. ILAI_REPRO_SHELL_B64 is the same object base64url, for a phases
                      file (whose env holds plain words only): the phase reads exactly one of the two.
  ILAI_REPRO_TESTBED  the testbed's name (phase snapshot: how the testbed can be upgraded, see _access; phases upgrade
                      and restore-upgrade: REQUIRED, the lease's own, and the testbed its recorded host keys are bound to)
  ILAI_REPRO_UPGRADE  (runner 26, phases upgrade and restore-upgrade) ONE JSON object
                      {"sites": [{"name": "<gateway>", "from": "R7.0.145", "to": "R7.0.151"}], "downgrade": false}:
                      1 to 16 gateways of this lease, each to its own target release. `from` is the release Lab read on that
                      gateway at the lease's first snapshot; every site must be a gateway of ILAI_REPRO_DEVICES and of the
                      lease's own tenant, named once, `to` never `from`, and a move to an older release (the numbers)
                      is refused unless downgrade is true. Runner 30's optional keep: true makes a one-way change: the
                      manifest must still equal from and the portal's desired release must be from, but infhostd may
                      report another readable release; from == to is then a repair, not a no-op. The target is proved on
                      BOTH readings, the receipt records keep, and restore-upgrade refuses it. The phase sends ONE portal
                      v3 updateGateways per target
                      release, then proves each gateway on its own infhostd AND software manifest; a site not on its
                      target within UPGRADE_WAIT s is BLOCKED and the lease is quarantined, never retried. The private
                      receipt (this phase's output and its .private.json) holds the plan and each site's state; phase
                      restore-upgrade takes it from ILAI_REPRO_WRITE_SOURCE and ILAI_REPRO_WRITE_HASH (the public bytes
                      themselves, and the private record's digest of those same bytes) and moves each site back to ITS
                      OWN `from`, one call per `from`, proved per gateway, on the tenant, portal host, site ids and
                      gateway host keys the upgrade recorded. Both phases are fenced: ILAI_REPRO_SITE_LEASE,
                      ILAI_REPRO_SITE_FENCE and ILAI_REPRO_JOB are Lab's held lease's own, and each takes its exclusive
                      durable claim on the job in ILAI_REPRO_STAGE_DIR (with its _LEASE and _FENCE), before a single
                      read: a second dispatch of the same job is refused whatever receipt path it is given.
                      Both phases read the lease's ONE bound host-key record -- ILAI_REPRO_HOST_KEYS or its stage file
                      ILAI_REPRO_HOST_KEYS_FILE, exactly one of the two, bound to this phase's lease, fence and testbed
                      (_light_read_record, the light read's own function) -- and its site ids (ILAI_REPRO_SITE_IDS_FILE),
                      each one private 0600 stage file inside ILAI_REPRO_STAGE_DIR (one link, no symlink, at most 64 KiB).
  ILAI_REPRO_RELEASE  the release, e.g. R6.4.327 (phases snapshot, install)
  ILAI_REPRO_INFHOSTD_URL, ILAI_REPRO_IMAGE_URL  the release's amd64 infhostd and runtime image (phase install)
  ILAI_REPRO_TAG      a short name for this run's staging folder on the management router (phase install)
  ILAI_REPRO_ARTIFACT the candidate, a path this container reads: /bin/infhostd (phase deploy-infhostd), or a Go
                      daemon of the dataplane container (phase deploy-container-bin)
  ILAI_REPRO_ARTIFACTS, ILAI_REPRO_POST, ILAI_REPRO_EXPECT
                      paths of validated JSON inputs for deploy-image: 1-12 DEB/file artifacts, closed link/symlink/
                      ldconfig post steps, and expected file/executable md5s. ILAI_REPRO_TAG names its fresh host
                      staging directory. deploy-image keeps a release image, builds and commits a candidate, and
                      rolls latest back if its proof times out; restore-image recreates the release and removes tags.
  ILAI_REPRO_PROGRAMS, ILAI_REPRO_FILES, ILAI_REPRO_SINCE
                      diagnose's optional supervisor programs, container files and RFC 3339 lower bound. It records
                      bounded, masked container/image/process/log/core evidence and never changes the gateway.
  ILAI_REPRO_PATH     where that daemon is in the dataplane container, /opt/infiot/bin/<name> (phase
                      deploy-container-bin; phase restore: its md5 read after the container is recreated)
  ILAI_REPRO_PROGRAMS the supervisor programs that run it, comma-separated (phase deploy-container-bin)
  ILAI_REPRO_REPAIR   path of a quarantined testbed's repair as JSON (phase repair): {"devices": {role: device},
                      "op": {"reprovision_peer": {"device": role, "peer": IPv4}}, "proof": [read-only reads with an
                      expect, as preconditions], "wait": s, "interval": s, "attempts": n}. Each attempt deprovisions and
                      provisions only that peer's overlay paths on that gateway, then reads the proofs every `interval`
                      s for up to `wait` s; it stops at the first read in which they all hold. Bounded; the controller
                      judges what was read.

Outside pyATS, `python3 ilai_repro_runner.py --portal-access <testbed> [controllers=N]` prints one line,
"ILAI_PORTAL {json}": the testbed's portal tenant as QE's `bwan <testbed>` environment selects it, read-only, no gateway
reached (the controller's readiness pre-flight, before a lease); with controllers=N also the tenant's controllers, its
free controller operators and whether QE's sys token may write controllers. `python3 ilai_repro_runner.py
--check-recipe <path>` prints one line, "ILAI_RECIPE {json}": every problem the runner would refuse the recipe for, found
without a testbed, a portal or a network (exit 1 when there is one), and -- for a recipe that holds an `exec` line -- the
runner's own offline classification of every one of them under `exec` (F3: no testbed, so the floor of what the classifier
would say; a classification is no approval, and a recipe's raw command is still no exec line). `python3
ilai_repro_runner.py --check-upgrade <json>` prints one line, "ILAI_UPGRADE {json}": the problems of one
ILAI_REPRO_UPGRADE line and the plan it would send (the groups in the order they are sent, each site's from/to and the
move, the downgrade flag), found without a testbed, a portal, a gateway or a network (exit 1 when there is a problem); the
lease, the tenant and the gateways are the phase's own checks, and nothing is sent.
"""
import base64
import copy
import contextlib
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import posixpath
import re
import select
import shlex
import signal
import socket
import stat
import sys
import threading
import time
import traceback
from collections.abc import Mapping
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from urllib.parse import quote, quote_plus, urlparse

from pyats import aetest, topology

# The runner's version, in every result it writes ("runner"): Ilai pins it (agent/src/autonomy/runner-pin.json) with the
# files' sha256, and installs a newer one into the QE tree by itself.
RUNNER_VERSION = 31

INF_CONFIG = "/infroot/workdir/inf_config.json"
# The tenant's controllers as the gateway was given them (iss_controllers), read-only, on the host: jq, or python3 where
# the host has no jq. One JSON line. (b) Both forms ask for an ARRAY of OBJECTS before anything is projected: jq's
# `{id, ovlay_ipv4, public_ipv4}` turns a null element into a row of null fields, which a count would read as a
# controller, so a non-object row fails the read exactly as the python form's `isinstance(x, dict)` does.
_CONTROLLERS_JQ = ("if .device_config.iss_controllers | type == \"array\" then "
                   "(if all(.device_config.iss_controllers[]; type == \"object\") then "
                   "[.device_config.iss_controllers[] | {id, ovlay_ipv4, public_ipv4}] "
                   "else error(\"an iss_controllers row is not an object\") end) "
                   "else error(\"iss_controllers is not an array\") end")
_CONTROLLERS_PY = (
    "import json, sys; c = (json.load(open(%r)).get('device_config') or {}).get('iss_controllers'); "
    "sys.exit(3) if not (isinstance(c, list) and all(isinstance(x, dict) for x in c)) else print("
    "json.dumps([{k: x.get(k) for k in ('id', 'ovlay_ipv4', 'public_ipv4')} for x in c], separators=(',', ':')))"
) % INF_CONFIG
CONTROLLERS_READ = "sh -c %s" % shlex.quote(
    "if command -v jq >/dev/null 2>&1; then jq -c %s %s; else python3 -c %s; fi"
    % (shlex.quote(_CONTROLLERS_JQ), INF_CONFIG, shlex.quote(_CONTROLLERS_PY))
)

SNAPSHOT = {
    # name: (command, in the dataplane container?)
    "infhostd": ("/bin/infhostd version 2>/dev/null", False),  # (its version: _infhostd_version)
    # The host file may have no trailing newline. Keep its final `}` off QE's prompt line; && preserves cat's failure.
    "manifest": ("cat /infroot/workdir/swmanifest.json && echo", False),
    "image": ("docker images infiot_image:latest --format {{.ID}}", False),
    "arch": ("uname -m", False),
    "gitsha": ("cat /etc/build-gitsha", True),
    "click_md5": ("md5sum /opt/infiot/sbin/click", True),
    "controllers": (CONTROLLERS_READ, False),
}


# An infhostd version, as `/bin/infhostd version` prints it. R7.0's prints a logrus line first ("INFO infhostd.go:1693
# cgroup idle: skipped for cgroup ...", from its EntryPoint's setOwnCgroupIdle): its stderr goes to /dev/null, and the
# version is the last line that is one.
_INFHOSTD_VERSION = r"R?\d+\.\d+\.\d+(?:[-+.][A-Za-z0-9_.-]+)?"


def _infhostd_version(text):
    """The last line of `text` that is an infhostd version, or None."""
    found = [line.strip() for line in str(text or "").replace("\r", "").splitlines()
             if re.fullmatch(_INFHOSTD_VERSION, line.strip())]
    return found[-1] if found else None


def _snapshot_value(what, text):
    """A snapshot read's observation: its stripped output; infhostd's, its version line when it has one."""
    text = text.strip()
    return (_infhostd_version(text) or text) if what == "infhostd" else text


def _controller_list(text):
    """The snapshot's controllers read: the strict controller rows of the one JSON document in `text`, or None.

    (b) ONE parser: the same strict document the light read's `controllers` observation is held to
    (`_light_read_controllers_document`), so a row that is not exactly an id and both addresses as text -- the row of
    NULLS jq's projection makes of a `[null]`, a numeric address -- is no controller in either read. The answer's own
    line is found first (a QE transcript may echo the command before it), and the document itself is then read whole.
    """
    for line in reversed(str(text or "").replace("\r", "").splitlines()):
        line = line.strip()
        if not line.startswith("["):
            continue
        rows = _light_read_controllers_document(line)
        if rows is not None:
            return rows
    return None


RELEASE = re.compile(r"^R\d+\.\d+\.\d+$")
ARTIFACT = re.compile(r"^https://storage\.googleapis\.com/infiotimages/[0-9a-f]{7,40}/[0-9a-f]{7,40}-infiot-amd64-(infhostd|runtimedockerimg)\.tar\.gz$")
TAG = re.compile(r"^[a-z0-9-]{1,40}$")
WEBROOT = "/var/www/html"


def _env(name, pattern):
    value = os.environ.get(name, "")
    if not pattern.fullmatch(value):
        raise ValueError("%s is not valid: %r" % (name, _private_known_secrets(value)))
    return value


# Tokens the runner was handed by QE's API objects (never stored): scrubbed from everything it writes or prints.
SECRETS = set()
_QE_SECRETS = ()
_QE_BOOTSTRAP_LINE = re.compile(r"\|\s*sudo -S\b|\bsudo -S\s+<<<")


def _private_qe_text(text):
    # QE logs the literal sudo-password injection commands, without necessarily naming the password.
    if "sudo -S" in text:
        text = "".join("[redacted QE sudo bootstrap command]" + line[len(line.rstrip("\r\n")) :]
                       if _QE_BOOTSTRAP_LINE.search(line) else line for line in text.splitlines(keepends=True))
    return text


# Words a text holds anyway -- this product's own names and the defaults of the things it runs: the gateway's login is
# `infiot`, so /opt/infiot/sbin/click, infiot_spoke and infiot@hub1:~$ are on nearly every line, and masking the word
# hides what the line is about instead of a secret. The portal engine refuses such a value as a store secret for the
# same reason (ilai_portal_engine.COMMON_SECRETS, which a test keeps equal to this), so a loaded credential that is one
# is not a secret here either. Every other credential -- a password, a key, a token, short or long -- is still masked.
_PRODUCT_WORDS = frozenset(("infiot", "netskope", "admin", "administrator", "password", "passw0rd", "secret",
                            "public", "private", "default", "changeme", "letmein", "welcome", "qwerty", "root",
                            "test", "guest", "cisco", "radius", "snmp"))


def _private_not_a_secret(value):
    """Whether a loaded credential is a word a text holds anyway, which masking would hide a path or a name with."""
    return value.strip().lower() in _PRODUCT_WORDS


def _private_known_secrets(text):
    """Mask literal credentials in one string, never their serialized spellings."""
    text = str.__str__(text)  # Do not hand a string subclass's formatter to a text sink.
    for secret in sorted(_private_loaded_credentials(), key=lambda value: (-len(value), value)):
        if secret not in text:
            continue
        if len(secret) >= 4:
            text = text.replace(secret, "***")
        else:
            text = re.sub(r"(?<![\w.%-])" + re.escape(secret) + r"(?![\w.%-])", "***", text)
    return text


def _private_loaded_credentials():
    return {value for value in
            (set(_QE_SECRETS) | SECRETS | {value for key, value in os.environ.items() if "TOKEN" in key}) - {""}
            if not _private_not_a_secret(value)}


def _private_is_credential(value):
    return bool(value) and value in _private_loaded_credentials()


def _private_raw_values(value):
    """Every RAW string a record holds -- its scalar spellings included -- before any serialization.

    U9: a screen over `json.dumps(record)` cannot see a credential that serialization escapes (`a"b` is written
    `a\\"b`, a backslash `\\\\`), so the values themselves are what is screened, and the text afterwards.
    """
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, member in value.items():
            yield str(key)
            for raw in _private_raw_values(member):
                yield raw
    elif isinstance(value, (list, tuple)):
        for member in value:
            for raw in _private_raw_values(member):
                yield raw
    elif value is not None:
        yield str(value)


def _private_raw_screened(value):
    """Whether NO raw value of this record carries a loaded credential (the runner's whole-token matcher, on the value
    itself rather than on its JSON spelling)."""
    return all(_private_known_secrets(raw) == raw for raw in _private_raw_values(value))


def _private_check_exact_operands(*values):
    credentials = _private_loaded_credentials()
    for operand in values:
        value = str(operand)
        if any(value == secret if len(secret) < 4 else secret in value for secret in credentials):
            raise _RunnerRefusal("SECRET_MANAGED_OPERAND", "an exact managed operand contains a loaded credential")


def _private_json_key(value):
    if isinstance(value, str):
        return value
    if value is None or type(value) in (bool, int, float):
        return json.dumps(value, allow_nan=False)  # Match JSON object-key spelling, including true and false.
    raise ValueError("evidence keys must be strings or scalar JSON values")


def _private_qe_result(value, *, named=False):
    if isinstance(value, str):
        return _redact(value, preview=False)
    if isinstance(value, dict):
        names = {_private_json_key(key) for key in value}
        result = {}
        for key, item in value.items():
            name = _private_json_key(key)
            if not isinstance(key, str) and name in value:
                continue  # Prefer the explicitly named field over a coerced alias.
            safe = _private_known_secrets(name)
            if (safe != name and safe in names) or safe in result:
                continue  # A masked or coerced key cannot overwrite other evidence.
            if not named and _REDACT_STRUCTURED_SECRET.fullmatch(name):
                result[safe] = "***"
            else:
                # ((d) `controllers`, `host_keys` and `unread` are gateway-NAMED maps: their keys are names the scope
                # already validated, so publication masks their VALUES and never a key -- a gateway called `token` is
                # not a credential, and masking its entry would publish a projection of a read nobody made)
                result[safe] = _private_qe_result(item, named=not named and name in (
                    "observations", "preconditions", "after", "records", "fields", "controllers", "host_keys",
                    "unread"))
        return result
    if isinstance(value, (list, tuple)):
        return [_private_qe_result(item) for item in value]
    return value


def _private_opaque_spellings(secret):
    """Regex alternatives for the renderings commonly emitted by QE and HTTP libraries."""
    if re.fullmatch(r"[A-Za-z0-9_.-]+", secret):
        return {(secret, re.escape(secret))}
    bodies = {secret, json.dumps(secret)[1:-1], json.dumps(secret, ensure_ascii=False)[1:-1]}
    for render in (repr, ascii):
        # A one-character repr leaves either quote unescaped. Escape the chosen delimiter afterwards.
        body = "".join(render(char)[1:-1] for char in secret)
        single, double = body.replace("'", "\\'"), body.replace('"', '\\"')
        bodies.update((single, double, single.replace('"', '\\"')))
    forms = {(body, re.escape(body)) for body in bodies}
    encoded = secret.encode("utf-8", "surrogatepass")
    for body in (quote(encoded), quote(encoded, safe=""), quote_plus(encoded)):
        # Percent triplets are case-insensitive; the unescaped portions are not.
        pattern = "".join("(?i:" + part + ")" if i % 2 else re.escape(part)
                          for i, part in enumerate(re.split(r"(%[0-9A-F]{2})", body)))
        forms.add((body, pattern))
    return forms


def _private_opaque_pattern(*, exact_short=False):
    forms = [(body, pattern, len(secret) < 4) for secret in _private_loaded_credentials()
             for body, pattern in _private_opaque_spellings(secret)]
    if not forms:
        return None
    short_pattern = r"\A{}\Z" if exact_short else r"(?<![\w.%-]){}(?![\w.%-])"
    return re.compile("|".join(dict.fromkeys(
        short_pattern.format(pattern) if short else pattern
        for _, pattern, short in sorted(forms, key=lambda form: (-len(form[0]), form)))))


def _private_opaque_text(text):
    # Only external, already-rendered text needs this scan. Runner-owned values are sanitized as leaves.
    match = _private_opaque_pattern()
    if match is None:
        return text
    masked = match.sub("***", text)
    if not match.search(masked):
        return masked
    notice = match.sub("***", "withheld: contained a credential the runner could not mask")
    return "" if match.search(notice) else notice


def _private_error_message(error):
    tb = error.__traceback__
    while tb and tb.tb_next:
        tb = tb.tb_next
    if tb is None or tb.tb_frame.f_globals is not globals():
        return _private_opaque_text(str(error))
    args = _private_log_arg(error.args)
    return str(args[0]) if len(args) == 1 else str(args) if args else ""


def _private_error(error):
    return "%s: %s" % (_private_known_secrets(type(error).__name__), _private_error_message(error))


def _private_traceback(error, tb):
    frames = traceback.extract_tb(tb)
    safe = [traceback.FrameSummary(_redact(frame.filename), frame.lineno, _redact(frame.name), line="")
            for frame in frames]
    return "Traceback (most recent call last):\n" + "".join(traceback.format_list(safe)) + _private_error(error)


def _private_log_arg(value):
    if isinstance(value, Mapping):
        return {_private_known_secrets(_private_json_key(key)): _private_log_arg(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return tuple(_private_log_arg(item) for item in value)
    if isinstance(value, list):
        return [_private_log_arg(item) for item in value]
    if isinstance(value, str):
        return _private_known_secrets(value)
    if value is None or type(value) in (int, float, bool):
        return value
    return "[opaque value omitted]"


def _private_final_text(text):
    # Defense in depth for already sanitized plain text. The serializer never rewrites JSON syntax.
    return _redact(text, publish=False)


@contextlib.contextmanager
def _private_qe_redaction(testbed):
    # Read only loaded credential dictionaries; never call a device method to acquire a secret.
    global _QE_SECRETS
    try:
        from pyats.utils.secret_strings import to_plaintext
    except ImportError:
        def to_plaintext(value):
            return value  # Offline adapters supply plain fixture strings.

    secrets = set(_QE_SECRETS)

    def collect(credentials, depth=0):
        if isinstance(credentials, Mapping) and depth < 5:
            for key, value in credentials.items():
                if str(key).lower() in ("password", "passwd", "secret", "token", "api_token", "private_key", "passphrase"):
                    try:
                        clear = to_plaintext(value)
                    except Exception:
                        continue
                    if isinstance(clear, str) and clear:
                        secrets.add(clear)
                elif isinstance(value, Mapping):
                    collect(value, depth + 1)

    for device in (testbed, *testbed.devices.values()):
        collect(getattr(device, "credentials", None))
        collect(getattr(device, "connections", None))

    previous, factory = _QE_SECRETS, logging.getLogRecordFactory()
    _QE_SECRETS = tuple(sorted(secrets, key=lambda value: (-len(value), value)))

    def safe_record(name, level, path, lineno, message, args, exc_info, func=None, sinfo=None, **kwargs):
        try:
            if args and isinstance(message, str):
                # Format the sanitized tree locally; QE's factory receives only the finished safe string.
                clean = _private_log_arg(args)
                if isinstance(clean, tuple) and len(clean) == 1 and isinstance(clean[0], Mapping) and clean[0]:
                    clean = clean[0]  # Same mapping convention as logging.LogRecord.
                text = _private_known_secrets(message) % clean
            elif isinstance(message, str):
                text = message
            else:
                text = str(_private_log_arg(message))
            # A safe-looking %s argument can itself be a preformatted QE exception.
            text = _private_opaque_text(text)
            if exc_info and exc_info[1] is not None:
                text += "\n" + _private_traceback(exc_info[1], exc_info[2])
        except Exception:
            text = _private_known_secrets("QE log could not be safely formatted")
        return factory(_private_known_secrets(name), level, _private_known_secrets(path), lineno,
                       _private_final_text(text), (), None, _private_known_secrets(func) if func else None, None, **kwargs)

    logging.setLogRecordFactory(safe_record)
    try:
        yield
    finally:
        logging.setLogRecordFactory(factory)
        _QE_SECRETS = previous


# Ilai's redact.ts, mirrored byte for byte for the ASCII credential shapes it recognises. The expressions are bounded:
# result lines can be large, and a credential check must never become the expensive part of writing one.
_REDACT_NAME = r"(?:token|secret|passw(?:or)?d|api[_-]?key|psk|private[_-]?key|cookie|session[_-]?id|credential)[\w.-]{0,40}"
_REDACT_STRUCTURED_SECRET = re.compile(
    r"(?:password|passwd|passphrase|secret|token|api[_-]?(?:key|token)|(?:access|refresh)[_-]?token|psk|"
    r"private[_-]?key|(?:set-)?cookie|session[_-]?id|credential|(?:proxy-)?authorization)", re.I | re.ASCII)
_REDACT_CHAR = r"[^\s\"'|,;&()<>[\]{}…]"
_REDACT_S = r"[^\S\n]*"
_REDACT_FLAGS = re.IGNORECASE | re.ASCII
_REDACT_RULES = [
    re.compile(r"()(-----BEGIN [A-Z ]{0,80}PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]{0,80}PRIVATE KEY-----|$))"),
    re.compile(r"()(\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,})", re.ASCII),
    re.compile(r"()(\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{20,}))", re.ASCII),
    re.compile(r"(://[^\s/:@]{1,255}:)([^\s/@…]+)(?=@)"),
    re.compile(r"()(\bAKIA[0-9A-Z]{16})", re.ASCII),
    re.compile(r"(\b(?:set-)?cookie[\"']?" + _REDACT_S + r":" + _REDACT_S + r"[\"']?)([^\"'\r\n…]+)", _REDACT_FLAGS),
    re.compile(r"(\bsshpass[^\S\n]+-p(?:[^\S\n]+|=)?[\"']?)(" + _REDACT_CHAR + r"+)", _REDACT_FLAGS),
    re.compile(r"()(\bxox[baprs]-[A-Za-z0-9-]{10,})", re.ASCII),
    re.compile(
        r"(authorization[\"']?" + _REDACT_S + r"[:=]" + _REDACT_S
        + r"[\"']?(?:(?:bearer|basic|token|digest)[^\S\n]+)?)(" + _REDACT_CHAR + r"+)",
        _REDACT_FLAGS,
    ),
    re.compile(r"(\bbearer[^\S\n]+)(" + _REDACT_CHAR + r"{8,})", _REDACT_FLAGS),
    re.compile(
        r"(\|[^|\n]{0,80}?(?:token|secret|passw(?:or)?d|api[_ -]?key)[^|\n]{0,80}\|"
        + _REDACT_S + r")(" + _REDACT_CHAR + r"+)",
        _REDACT_FLAGS,
    ),
    re.compile(r"([\"'][\w.-]{0,40}" + _REDACT_NAME + r"[\"']" + _REDACT_S + r":" + _REDACT_S
               + r"[\"'])([^\"'\n…]+)", _REDACT_FLAGS),
    re.compile(r"(" + _REDACT_NAME + _REDACT_S + r"=" + _REDACT_S + r"[\"']?)(?!\$)("
               + _REDACT_CHAR + r"+)", _REDACT_FLAGS),
    re.compile(r"(" + _REDACT_NAME + r"[\"']?(?:" + _REDACT_S + r"[:=|]" + _REDACT_S
               + r"|[^\S\n]+)[\"']?)(?=[\w+/=.-]*\d)([\w+/=.-]{20,})", _REDACT_FLAGS),
]
_REDACT_NAME_STARTS = ("token", "secret", "passw", "api_key", "api-key", "psk", "private", "cookie", "session", "credential")
# Each hint is necessary for its rule. They avoid fourteen full scans of a large line that mentions only one shape.
_REDACT_RULE_HINTS = ("begin", "eyj", "g", "://", "akia", "ookie", "sshpass", "xox", "authorization", "bearer")
_REDACT_ENTROPY = re.compile(r"(^|[^A-Za-z0-9+/_.-])([A-Za-z0-9+/_.-]{32,})")
_REDACT_EVIDENCE = re.compile(r"\b(?:md5|sha\d*|commit|gitsha)[\s:=`'\"_-]*$", re.IGNORECASE | re.ASCII)
_REDACT_HINTS = (
    "token", "secret", "passw", "api_key", "api-key", "psk", "private", "session", "credential", "bearer",
    "authorization", "eyj", "gh", "github", "://", "begin", "akia", "sshpass", "ookie", "xox",
)


def _mask_secret(value, preview):
    secret = value.rstrip(".")
    if not secret:
        return value
    return (secret[:6] if preview and len(secret) >= 20 else "") + "…" + value[len(secret):]


def _masked_secret(match, preview):
    whole, before, value = match.group(0), match.group(1), match.group(2)
    if match.end() < len(match.string) and match.string[match.end()] == "…":
        return whole if preview else before
    return before + _mask_secret(value, preview)


def _replace_name_rule(rule, text, lower, mask):
    # The last two rules begin at a name. Calling match at its literal starts avoids a regex engine retrying a long
    # alternation at every character of a megabyte of ordinary evidence.
    starts = set()
    for name in _REDACT_NAME_STARTS:
        at = lower.find(name)
        while at >= 0:
            starts.add(at)
            at = lower.find(name, at + 1)
    pieces = []
    at = 0
    for start in sorted(starts):
        if start < at:
            continue
        match = rule.match(text, start)
        if not match:
            continue
        pieces.append(text[at:start])
        pieces.append(mask(match))
        at = match.end()
    if not pieces:
        return text
    pieces.append(text[at:])
    return "".join(pieces)


def _redact_shapes(text, preview):
    lower = text.lower()
    if not any(hint in lower for hint in _REDACT_HINTS):
        return text

    def mask(match):
        return _masked_secret(match, preview)

    out = text
    named = any(name in lower for name in _REDACT_NAME_STARTS)
    for index, rule in enumerate(_REDACT_RULES):
        if index < len(_REDACT_RULE_HINTS):
            if _REDACT_RULE_HINTS[index] not in lower:
                continue
        elif not named or (index == 10 and "|" not in text) or (index == 11 and "\"" not in text and "'" not in text):
            continue
        if index >= 12:
            out = _replace_name_rule(rule, out, out.lower(), mask)
        else:
            out = rule.sub(mask, out)
    return out


def _opaque_token(value):
    if re.fullmatch(r"[0-9a-f]+", value, re.IGNORECASE):
        return False
    for segment in re.split(r"[/_.-]", value):
        if (len(segment) >= 20 and re.search(r"[a-z]", segment) and re.search(r"[A-Z]", segment)
                and re.search(r"\d", segment) and not re.fullmatch(r"[0-9a-f]+", segment, re.IGNORECASE)):
            return True
    return False


def _redact(text, publish=True, *, preview=True):
    text = _private_qe_text(_private_known_secrets(text))
    # Ilai's CHAR would otherwise replace QE's established mask again in credential-shaped text.
    qe_mask = "…\x00…"
    out = _redact_shapes(text.replace("***", qe_mask), preview)
    if not publish:
        return out.replace(qe_mask, "***")

    def entropy(match):
        before, value = match.group(1), match.group(2)
        start = match.start(2)
        prior = match.string[max(0, start - 128):start]
        if _REDACT_EVIDENCE.search(prior) or not _opaque_token(value):
            return match.group(0)
        return before + _mask_secret(value, preview)

    return _REDACT_ENTROPY.sub(entropy, out).replace(qe_mask, "***")


def _scrub(text):
    return _redact(text)[:400]


def _portal_access(name):
    """The testbed's portal tenant, read-only: QE's token map, and the tenant the `bwan <testbed>` environment selects.

    A portal is QE's own condition (automation_job): the testbed's org tenant URL and token are in the environment
    `bwan <testbed>` set from the token map, and the tenant answers. The token map is also read here, so that a testbed
    without a portal is told apart from a token map that could not be read. No gateway is reached; nothing is changed.
    """
    portal = {"configured": None, "ok": False}
    try:
        from infiot.devops.tools.custom.get_environment import get_testbed_details

        entry = get_testbed_details().get(name) or {}

        def has(keys):
            return any(str(entry.get(k, "")).strip().lower() not in ("", "none") for k in keys)

        portal["configured"] = has(["INF_TENANT_URL", "INF_TENANT"]) and has(["INF_TENANT_TOKEN", "INF_MC_ACC_TOKEN"])
    except Exception as error:
        portal["error"] = _scrub("token map: %s" % _private_error(error))
    if portal["configured"]:
        try:
            from infiot.utils import utils

            api = utils.get_api()
            token = str(getattr(api, "api_token", "") or "")
            uri = str(getattr(api, "rest_uri", "") or getattr(api, "gql_uri", "") or "")
            if not token or token.lower() == "none" or not uri or uri.lower() == "none":
                portal["error"] = "the token map has a tenant but the environment does not (bwan %s)" % name
            else:
                _, tenant = api.get_current_tenant_id_and_name()
                portal["tenant"] = str(tenant)
                portal["version"] = str(api.get_current_tenant_version())
                portal["ok"] = bool(tenant)
        except Exception as error:
            portal["error"] = _scrub("tenant API: %s" % _private_error(error))
    return portal


def _snapshot_host_keys(result, device, testbed=None):
    """The fingerprints of a gateway's sshd host keys in the snapshot's receipt (F16), read with the one key read every
    private read pins from (`_private_host_keys`: QE's own session is the trust anchor, threat model T8, and the read
    takes one handle of QE's pool, disconnects it and never touches it again).

    This record is the ONLY source a light read can be bound to: a pin whose only source is the gateway's own answer is
    no pin, so without a snapshot's `host_keys` the fast path is unavailable for that lease. A gateway whose key cannot
    be read (no QE session, an unparseable answer, a read that raised) is simply absent from the record: the snapshot's
    other observations are unaffected, and the snapshot never fails on it.

    (NEW P0) The scope is checked BEFORE anything is sent: the endpoint this gateway's QE selection really reaches is the
    one the key read and the probe would address, so one that is Lab's own way into the testbed (the console or a
    hypervisor host, rule B), or that cannot be computed at all, is refused here -- before a handle is taken out of QE's
    pool and before one command is sent. The read used to run first and be judged afterwards.

    (NEW P0) And the topology's own inventory, which is the light read's scope's guard: an endpoint another device of the
    FILE also reaches (the console host listed in the topology, a hypervisor, a router, another gateway) is not this
    gateway's, so no handle of QE's pool is borrowed at it and nothing is published for it.
    """
    name = str(getattr(device, "name", ""))
    record = result.setdefault("host_keys", {})
    if not isinstance(record, dict):
        return
    outside = _light_read_outside()
    try:
        # (NEW P0, round 9: the SAME manager-aware resolver the inventory indexes every member with -- the endpoint this
        # read would address and the endpoint the guard compared must be one answer, or the guard proves nothing about
        # it. Resolving is inside this try too: an adapter that cannot be resolved withholds the pin, exactly as an
        # endpoint this runner may not address does -- it is never the snapshot's failure)
        connection = _light_read_connection(device)
        endpoint = _device_endpoint(name, device, connection, outside)  # (F1: the same endpoint the read uses)
    except InterruptedError:
        raise  # (a stop is a stop: never a half snapshot)
    except Exception:
        return  # (no endpoint of it is one this runner may address: no key read, no probe, no pin, nothing sent)
    if not _device_endpoint_own(name, endpoint, testbed, outside):
        return  # (another device's endpoint: no handle taken, no command sent, no key published)
    keys = None
    try:
        keys = _private_host_keys(device, None, connection)  # (the ONE connection the endpoint was validated on)
    except InterruptedError:
        raise  # (a stop is a stop: never a half snapshot)
    except Exception:
        keys = None  # (a key read that raised reads nothing: never the snapshot's failure)
    prints = _host_key_prints(_private_host_key_prints(keys)) if keys is not None else None
    # (N2: a key whose read session was not PROVED closed is no pin: the close that did not return is an unknown, so the
    # gateway is withheld from the record and the phase's own cleanup line says why -- the snapshot's other observations
    # are unaffected, as they are for a key that could not be read at all.)
    if _private_ssh_phase["handles"].get(name, {}).get("close") not in ("closed", "eof"):
        prints = None
        line = ("cleanup: ILAI: %s: the key read's session was not proved closed (cleanup-unproved); no host key is "
                "published for it" % _private_known_secrets(name))
        if line not in result.setdefault("errors", []):
            result["errors"].append(line)
    # (N1: and the record is only the keys the ENDPOINT presents. The key read says what the gateway says about itself;
    # the peer's own negotiated key says what the next read's session will actually meet, and every published key must be
    # one of them -- a key the gateway merely names (a stale or copied `.pub` its sshd does not hold) is no pin, and a
    # gateway whose endpoint presents none of them is absent from the record (the fast path is unavailable for it).)
    if prints is not None:
        probe = _private_peer_host_keys(device, [kind for kind, _ in keys], connection)
        proved, closed = probe if probe is not None else ([], True)  # (no probe: nothing to prove closed)
        presented = set(proved)
        kept = [key for key in keys if key in presented]
        prints = _host_key_prints(_private_host_key_prints(kept)) if kept else None
        if not closed:
            # (N2: a probe whose transport did not close is no proof of possession, whatever it read: the gateway is
            # withheld, and the snapshot's own cleanup line says why -- its other observations are unaffected)
            prints = None
            line = ("cleanup: ILAI: %s: the host key probe's session was not proved closed (cleanup-unproved); no "
                    "host key is published for it" % _private_known_secrets(name))
            if line not in result.setdefault("errors", []):
                result["errors"].append(line)
    if prints is not None and _light_read_name(name) is not None:
        record[name] = prints


def _access(testbed):
    """How this testbed can be upgraded: through its portal tenant (`_portal_access`), or directly from its management
    router."""
    access = {
        "portal": _portal_access(os.environ.get("ILAI_REPRO_TESTBED", "")),
        "mgmt": {"webroot": False, "internet": False},
    }
    if access["portal"]["ok"]:
        # (the management router matters only to a testbed without a working portal: a slow one should not hold up
        # a run that never uses it — on dev-vm-reg2 its prompt took minutes to come back)
        access["mgmt"]["skipped"] = "the portal tenant answers"
        return access
    try:
        mgmt = testbed.get_mgmt_router()
        if mgmt is not None:
            access["mgmt"]["name"] = mgmt.name
            access["mgmt"]["webroot"] = _exec(mgmt, "test -d %s && echo present" % WEBROOT).strip().endswith("present")
            release = os.environ.get("ILAI_REPRO_RELEASE", "")
            if RELEASE.match(release):
                code = _exec(
                    mgmt,
                    "curl -s -o /dev/null -w %%{http_code} --max-time 20 https://storage.googleapis.com/infiotimages/%s/swmanifest.json" % release,
                    False,
                    60,
                ).strip()
                access["mgmt"]["internet"] = code.endswith("200")
    except Exception as error:
        access["mgmt"]["error"] = _private_error(error)[:400]
    return access


def _install(testbed, result):
    """The release installed on each gateway without a portal, as QE's custom-image upgrade (--dev_upgrade) does it:
    the management router serves the release's infhostd and runtime image, each gateway installs them
    (install_custom_image_from_mgmt_router), and the image id each one runs is recorded with the one the image holds.
    The files are staged in this run's own folder and removed after."""
    release = _env("ILAI_REPRO_RELEASE", RELEASE)
    urls = [_env("ILAI_REPRO_INFHOSTD_URL", ARTIFACT), _env("ILAI_REPRO_IMAGE_URL", ARTIFACT)]
    folder = "upgrade/ilai-" + _env("ILAI_REPRO_TAG", TAG)
    names = [n for n in os.environ.get("ILAI_REPRO_DEVICES", "").split(",") if n]
    mgmt = testbed.get_mgmt_router()
    if mgmt is None:
        raise ValueError("the testbed has no management router (a LinuxRouter with role router on ssh port 22)")
    result["observations"]["mgmt"] = mgmt.name
    result["observations"]["release"] = release
    _root(mgmt, "rm -rf %s/%s && mkdir -p %s/%s" % (WEBROOT, folder, WEBROOT, folder))
    try:
        staged = []
        for url in urls:
            path = "%s/%s" % (folder, url.rsplit("/", 1)[1])
            _exec(mgmt, "wget -q -O %s/%s %s" % (WEBROOT, path, url), False, 1800)
            size = _exec(mgmt, "stat -c %%s %s/%s" % (WEBROOT, path)).strip()
            result["observations"]["staged." + url.rsplit("/", 1)[1]] = size
            if not size.isdigit() or int(size) < 1024:
                raise ValueError("the management router could not fetch %s (size %r)" % (_scrub(url), _private_qe_result(size)))
            staged.append(path)
        config = _exec(mgmt, "tar -xzf %s/%s manifest.json -O" % (WEBROOT, staged[1]), False, 900)
        match = re.search(r'"Config":\s*"([^"]+)"', config)
        result["observations"]["release.image"] = match.group(1).split("/")[-1].split(":")[-1][:12] if match else ""

        def one(name):
            return bool(testbed.devices[name].install_custom_image_from_mgmt_router(staged[0], staged[1]))

        with ThreadPoolExecutor(max_workers=max(1, min(10, len(names)))) as pool:
            futures = {pool.submit(one, name): name for name in names}
            for future in as_completed(futures):
                name = futures[future]
                try:
                    result["observations"][name + ".install"] = "ok" if future.result() else "failed"
                except Exception as error:
                    result["observations"][name + ".install"] = "failed"
                    result["errors"].append(_scrub("install on %s: %s" % (_private_known_secrets(name), _private_error(error))))
    finally:
        _exec(mgmt, "rm -rf %s/%s" % (WEBROOT, folder))
    for name in names:
        device = testbed.devices[name]
        for what, (cmd, container) in SNAPSHOT.items():
            result["observations"][name + "." + what] = _snapshot_value(what, _exec(device, cmd, container))


# The gateway host's three processes of /bin/infhostd (infhostd.go: infhost; it starts infhost_stats, where the
# multihoming link-state handler runs, and infhost_http_proxy itself).
UNITS = ("infhost", "infhost_stats", "infhost_http_proxy")
# (uploaded over SFTP as the testbed's login user, who cannot write /infroot: QE runs commands as that user with sudo)
CANDIDATE = "/tmp/ilai-candidate-infhostd"
RELEASE_BACKUP = "/infroot/ilai-release-infhostd"
MANIFEST = "/infroot/workdir/swmanifest.json"
MANIFEST_BACKUP = "/infroot/ilai-release-swmanifest.json"


def _root(device, cmd, timeout=60):
    # (QE prefixes `sudo` to a command: for `a || b`, `a < f` or `a | b` that covers only `a`. One shell covers it all.)
    return _exec(device, "sh -c %s" % shlex.quote(cmd), False, timeout)


# (a long command can come back echoed before its output: each value is read by its own shape, never by position)
def _line(text, pattern):
    match = re.search(r"(?m)^\s*(%s)\s*$" % pattern, text.replace("\r", ""))
    return match.group(1) if match else ""


def _file_md5(device, path):
    out = _root(device, "md5sum %s 2>/dev/null" % path).replace("\r", "")
    match = re.search(r"(?m)^([0-9a-f]{32})\s", out)
    return match.group(1) if match else ""


def _unit_pid(device, unit):
    pid = _line(_exec(device, "systemctl show -p MainPID --value %s" % unit), r"[0-9]+")
    return pid if pid and pid != "0" else ""


def _md5(path):
    digest = hashlib.md5()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Runner 28: QE's update_container_pkg_instances fan-out, for every artifact this runner itself uploads. QE's own
# server uses 8080; a runner phase uses 8081, a fresh directory, and the same wget + md5 proof before the artifact is
# used. Any per-gateway failure falls back to the upload runner 27 did. The LAN-bound listener stops after the last
# artifact attempt; the context removes it and the staged files after every outcome, including failure and timeout.
FANOUT_PORT = 8081
FANOUT_DOWNLOAD_SECONDS = 300
FANOUT_LOCK = threading.Lock()


def _fanout_listener(text, address, pid):
    """A listener on exactly the lab-LAN address and port, owned by the python3 process this start returned."""
    host = "[%s]" % address if ":" in address else address
    endpoint = "%s:%d" % (host, FANOUT_PORT)
    for line in (text or "").replace("\r", "").splitlines():
        fields = line.split()
        if (len(fields) >= 4 and fields[0] == "LISTEN" and fields[3] == endpoint and "python3" in line
                and "pid=%s," % pid in line):
            return True
    return False


def _fanout_start(mgmt, directory, address):
    """Start a LAN-only server. QE's run_http_server has no bind argument and returns None even when no listener exists."""
    inner = "cd %s && exec python3 -m http.server %d --bind %s" % (
        shlex.quote(directory), FANOUT_PORT, shlex.quote(address)
    )
    answer = _root(mgmt, "nohup sh -c %s >/dev/null 2>&1 & echo __ILAI_FANOUT_PID__$!" % shlex.quote(inner))
    marker = _line(answer, r"__ILAI_FANOUT_PID__[0-9]+")
    pid = marker.removeprefix("__ILAI_FANOUT_PID__")
    if not pid or not _fanout_listener(_root(mgmt, "sleep 1 && ss -tlnp"), address, pid):
        raise ValueError("the bound management-router HTTP listener did not start")


@contextlib.contextmanager
def _upload_fanout(testbed, result, artifacts):
    """Stage `(label, local path, local md5)` once each on crwan1; yield a per-gateway transfer function."""
    record = result.setdefault("upload_fanout", {})
    record.update({"port": FANOUT_PORT, "router": "", "server": "no-router", "staged": {}, "downloads": {},
                   "cleanup": "running"})
    phase = re.sub(r"[^a-z0-9_-]", "-", os.environ.get("ILAI_REPRO_PHASE", "phase").lower())
    directory = "/tmp/ilai-fanout-%d-%s" % (os.getpid(), phase)
    mgmt = None
    served = {}
    sources = {label: source for label, source, _ in artifacts}
    directory_attempted = server_may_run = server_ready = False
    completed = 0
    expected = len(_devices()) * len(artifacts)
    stopping = False
    cleanup = []

    def note(device, label, via, reason):
        with FANOUT_LOCK:
            record["downloads"].setdefault(device.name, {})[label] = {"via": via, "reason": reason}

    def stop_server():
        nonlocal server_may_run, server_ready
        try:
            if mgmt.stop_http_server(port=FANOUT_PORT) is False:
                raise ValueError("the HTTP server is still running")
        except Exception as error:
            if record["server"] != "failed":
                record["server"] = "stop-failed"
            cleanup.append("stop: " + _private_error(error)[:200])
            return False
        server_may_run = server_ready = False
        if record["server"] != "failed":
            record["server"] = "stopped"
        return True

    def finished():
        """The last artifact attempt stops the listener before a build, swap or SFTP fallback can take longer."""
        nonlocal completed, stopping
        with FANOUT_LOCK:
            completed += 1
            last = completed == expected and server_ready and not stopping
            if last:
                stopping = True
        if last:
            try:
                stop_server()
            finally:
                stopping = False

    def transfer(device, destination, label):
        item = served.get(label)
        reason = "not-staged" if record["server"] != "no-router" else "no-router"
        try:
            if item is not None:
                _, want, remote = item
                host = "[%s]" % record["ip"] if ":" in record["ip"] else record["ip"]
                url = "http://%s:%d/%s" % (host, FANOUT_PORT, remote.rsplit("/", 1)[1])
                try:
                    answer = _exec(
                        device,
                        "wget -q -T 60 -t 1 %s -O %s && echo __ILAI_DOWNLOAD_OK__ || echo __ILAI_DOWNLOAD_FAIL__"
                        % (shlex.quote(url), shlex.quote(destination)),
                        False,
                        FANOUT_DOWNLOAD_SECONDS,
                    )
                    if _line(answer, "__ILAI_DOWNLOAD_OK__") != "__ILAI_DOWNLOAD_OK__":
                        reason = "download-failed"
                    elif _file_md5(device, destination) != want:
                        reason = "md5-mismatch"
                    else:
                        note(device, label, "lan", "ok")
                        return destination, True, "lan"
                except InterruptedError:
                    raise
                except Exception:
                    reason = "download-failed"
        finally:
            finished()
        # QE's fallback is the device's ordinary upload_file_to_device: that helper checks the same md5 itself.
        note(device, label, "sftp", reason)
        where, copied = device.upload_file_to_device(sources[label], destination)
        return where, copied, "sftp"

    try:
        try:
            mgmt = testbed.get_mgmt_router()
        except Exception as error:
            record["server"] = "no-router"
            record["reason"] = _private_error(error)[:200]
        if mgmt is not None:
            record["router"] = mgmt.name
            record["server"] = "unavailable"
            directory_attempted = True
            try:
                made = _root(
                    mgmt,
                    # (root through QE's sudo, but owned by the login that stages into it over SFTP; the root listener
                    # started by _fanout_start can read this 0700 directory. SUDO_USER expands in the sudo'd shell.)
                    'test ! -e %(d)s && install -d -m 0700 -o "${SUDO_USER:-root}" %(d)s && echo __ILAI_FANOUT_DIR_OK__'
                    % {"d": directory},
                )
                if _line(made, "__ILAI_FANOUT_DIR_OK__") != "__ILAI_FANOUT_DIR_OK__":
                    raise ValueError("the management router's staging directory could not be created")
                remotes = {}
                for number, (label, source, want) in enumerate(artifacts):
                    remote = "%s/%02d" % (directory, number)
                    remotes[label] = remote
                    try:
                        address, ok = testbed.stage_file_on_device(mgmt.name, source, remote)
                        if not ok or not address:
                            raise ValueError("staging upload failed")
                        record["staged"][label] = "ok"
                        record["ip"] = address
                    except InterruptedError:
                        raise
                    except Exception:
                        record["staged"][label] = "failed"
                if any(value == "ok" for value in record["staged"].values()) and record.get("ip"):
                    server_may_run = True
                    _fanout_start(mgmt, directory, record["ip"])
                    server_ready = True
                    record["server"] = "ok"
                    for label, source, want in artifacts:
                        if record["staged"].get(label) == "ok":
                            served[label] = (source, want, remotes[label])
            except InterruptedError:
                raise
            except Exception as error:
                record["server"] = "failed"
                record["error"] = _private_error(error)[:200]
                served = {}
        yield transfer
    finally:
        # A SIGTERM is held until both resources have had their cleanup attempt; the stop is then raised, never lost.
        with _stop_deferred():
            if mgmt is not None and server_may_run:
                stop_server()
            if mgmt is not None and directory_attempted:
                try:
                    removed = _root(
                        mgmt,
                        "rm -rf %s && test ! -e %s && echo __ILAI_FANOUT_CLEAN__"
                        % (shlex.quote(directory), shlex.quote(directory)),
                    )
                    if _line(removed, "__ILAI_FANOUT_CLEAN__") != "__ILAI_FANOUT_CLEAN__":
                        raise ValueError("the staged files could not be removed")
                except Exception as error:
                    cleanup.append("remove: " + _private_error(error)[:200])
            record["cleanup"] = "failed" if cleanup else "ok"
            for error in cleanup:
                # The candidate is already deployed: like every other runner cleanup line, this does not judge it BLOCKED.
                result["errors"].append(_scrub("cleanup: upload fan-out: " + error))


def _infhostd_state(device, name, result):
    """What runs: the binary, each unit's own executable (a replaced file shows as "(deleted)" until it restarts), the
    commit it was built from, and what must not change with it (the container, the software manifest)."""
    obs = result["observations"]
    obs[name + ".infhostd_md5"] = _file_md5(device, "/bin/infhostd")
    for unit in UNITS:
        pid = _unit_pid(device, unit)
        obs["%s.%s.exe" % (name, unit)] = _line(_root(device, "readlink /proc/%s/exe" % pid), r"/\S.*") if pid else ""
        obs["%s.%s.md5" % (name, unit)] = _file_md5(device, "/proc/%s/exe" % pid) if pid else ""
    obs[name + ".infhostd_gitsha"] = _line(_root(device, "/bin/infhostd gitsha 2>/dev/null"), r"[0-9a-f]{40}")
    obs[name + ".infhostd"] = _snapshot_value("infhostd", _root(device, SNAPSHOT["infhostd"][0]))  # (as the install's)
    obs[name + ".container_started"] = _line(
        _exec(device, "docker inspect -f {{.State.StartedAt}} infiot_spoke"), r"\d{4}-\d\d-\d\dT\S+"
    )
    obs[name + ".manifest_md5"] = _file_md5(device, MANIFEST)


def _swap(device, source, want, restore_manifest=False):
    """Replace /bin/infhostd with `source` (on the gateway) while its units are stopped — a running binary cannot be
    written over ("Text file busy") — and wait until every unit runs it (md5 of /proc/<pid>/exe)."""
    _root(device, "systemctl stop %s" % " ".join(UNITS), 120)
    if restore_manifest:
        _root(device, "cp -p %s %s" % (MANIFEST_BACKUP, MANIFEST))
    _root(device, "install -m0755 %s /bin/infhostd.new && mv -f /bin/infhostd.new /bin/infhostd && sync" % source)
    _root(device, "systemctl start infhost", 120)
    deadline = time.time() + 300
    while time.time() < deadline:
        running = [_file_md5(device, "/proc/%s/exe" % pid) if pid else "" for pid in (_unit_pid(device, u) for u in UNITS)]
        if all(m == want for m in running):
            return True
        time.sleep(15)
    return False


def _deploy_infhostd(testbed, result):
    """The candidate /bin/infhostd on each gateway, the container and its image untouched. The release binary and the
    software manifest are kept first (once: a second deploy keeps the release's, not a candidate's)."""
    artifact = os.environ.get("ILAI_REPRO_ARTIFACT", "")
    if not os.path.isfile(artifact):
        raise ValueError("ILAI_REPRO_ARTIFACT is not a file: %r" % _private_known_secrets(artifact))
    want = _md5(artifact)
    result["observations"]["candidate.md5"] = want

    def one(name, transfer):
        device = testbed.devices[name]
        busy = _line(_root(device, "ls /infroot/infiot.tar /tmp/UpdateInProgress.txt 2>/dev/null"), r"/\S+")
        if busy:
            raise ValueError("%s is installing an update (%s): not swapping infhostd under it" % _private_log_arg((name, busy)))
        kept = _kept(device)
        if kept:
            # (a copy left by an earlier run that could not restore: kept only if this gateway still runs it, or the
            # candidate a deploy of this run already put on — else it is an older release, and would be put back)
            current, backup = _file_md5(device, "/bin/infhostd"), _file_md5(device, RELEASE_BACKUP)
            if current not in (backup, want):
                raise ValueError(
                    "%s: %s holds %s from an earlier run, but /bin/infhostd is %s: put it right by hand"
                    % _private_log_arg((name, RELEASE_BACKUP, backup or "?", current or "?"))
                )
        _root(device, "test -e %s || cp -p /bin/infhostd %s" % (RELEASE_BACKUP, RELEASE_BACKUP))
        _root(device, "test -e %s || cp -p %s %s" % (MANIFEST_BACKUP, MANIFEST, MANIFEST_BACKUP))
        result["observations"][name + ".release_md5"] = _file_md5(device, RELEASE_BACKUP)
        if not re.match(r"^[0-9a-f]{32}$", result["observations"][name + ".release_md5"]):
            raise ValueError("%s: the release infhostd could not be kept at %s: not swapping" % _private_log_arg((name, RELEASE_BACKUP)))
        result["observations"][name + ".container_before"] = _line(
            _exec(device, "docker inspect -f {{.State.StartedAt}} infiot_spoke"), r"\d{4}-\d\d-\d\dT\S+"
        )
        path, copied, via = transfer(device, CANDIDATE, "artifact")
        result["observations"][name + ".upload"] = via
        if not copied:
            raise ValueError("could not copy the candidate to %s: %s" % _private_log_arg((name, path)))
        result["observations"][name + ".swapped"] = "ok" if _swap(device, CANDIDATE, want) else "timeout"
        _infhostd_state(device, name, result)

    with _upload_fanout(testbed, result, [("artifact", artifact, want)]) as transfer:
        _each(_devices(), lambda name: one(name, transfer), result, "deploy")


def _restore_infhostd(testbed, result):
    """The release /bin/infhostd back on each gateway (and its software manifest, if it changed), then the kept copies
    are removed. A gateway the candidate never reached (no kept release, and /bin/infhostd is not the candidate) has
    nothing to restore: that is recorded, with what it runs."""
    artifact = os.environ.get("ILAI_REPRO_ARTIFACT", "")
    # (the md5 the deploy put on, as it recorded it: the file in the worktree may have been built again since)
    candidate = os.environ.get("ILAI_REPRO_CANDIDATE_MD5", "")
    if not re.match(r"^[0-9a-f]{32}$", candidate):
        candidate = _md5(artifact) if os.path.isfile(artifact) else ""

    def one(name):
        device = testbed.devices[name]
        if not _kept(device):
            current = _file_md5(device, "/bin/infhostd")
            if not candidate or current == candidate:
                raise ValueError("%s has no kept release infhostd (%s) and may run the candidate" % _private_log_arg((name, RELEASE_BACKUP)))
            result["observations"][name + ".release_md5"] = current
            result["observations"][name + ".swapped"] = "ok"
            result["observations"][name + ".restore"] = "nothing to restore: the candidate never went on"
            _infhostd_state(device, name, result)
            return
        want = _file_md5(device, RELEASE_BACKUP)
        result["observations"][name + ".release_md5"] = want
        # (a swap to an md5 that could not be read would "match" units that are not running, and drop the only copy)
        if not re.match(r"^[0-9a-f]{32}$", want):
            raise ValueError("%s: the kept release %s could not be read: not swapping" % _private_log_arg((name, RELEASE_BACKUP)))
        changed = _line(_root(device, "cmp -s %s %s || echo changed" % (MANIFEST, MANIFEST_BACKUP)), "changed") == "changed"
        result["observations"][name + ".manifest_restored"] = "yes" if changed else "no"
        result["observations"][name + ".swapped"] = "ok" if _swap(device, RELEASE_BACKUP, want, changed) else "timeout"
        _infhostd_state(device, name, result)
        if result["observations"][name + ".swapped"] == "ok":
            _root(device, "rm -f %s %s %s" % (RELEASE_BACKUP, MANIFEST_BACKUP, CANDIDATE))

    _each(_devices(), one, result, "restore")


# A Go daemon of the dataplane container: in the image its name is a hard link of the multicall binary, which runs as the
# name it was started by (gencfg, linkmonitor, infdtls, ... are all infx86bin).
BIN_PATH = re.compile(r"^/opt/infiot/bin/[a-z0-9_-]+$")
PROGRAM = re.compile(r"[a-z0-9_][a-z0-9_-]{0,63}")
# Runner 15's diagnose/image phases accept supervisor's group:name; deploy-container-bin keeps PROGRAM unchanged.
SUPERVISOR_PROGRAM = re.compile(PROGRAM.pattern + r"(?::" + PROGRAM.pattern + r")?")
MULTICALL = "/opt/infiot/bin/infx86bin"


def _process_name(program):
    """Supervisor names identify a configured program; after the optional group is the executable/core/log name."""
    return program.rsplit(":", 1)[-1]
DATAPLANE = "infiot_spoke"


def _in_md5(device, path):
    """The md5 of a file in the dataplane container, or "" when it cannot be read."""
    match = re.search(r"(?m)^([0-9a-f]{32})\s", _exec(device, "md5sum %s 2>/dev/null" % path, True).replace("\r", ""))
    return match.group(1) if match else ""


def _in_inode(device, path):
    """A file's "inode:links" in the dataplane container, or ""."""
    return _line(_exec(device, "stat -c %%i:%%h %s 2>/dev/null" % path, True), r"[0-9]+:[0-9]+")


def _program(device, program):
    """A supervisor program's state, and the md5 of what its process runs (/proc/<pid>/exe: a replaced file proves
    nothing about a process started before)."""
    status = _exec(device, "supervisorctl status %s" % program, True).replace("\r", "")
    match = re.search(r"(?m)^\s*%s\s+([A-Z]+)\b" % re.escape(program), status)
    state = match.group(1) if match else ""
    md5 = ""
    if state == "RUNNING":
        out = _exec(device, "md5sum /proc/$(supervisorctl pid %s)/exe 2>/dev/null" % program, True).replace("\r", "")
        found = re.search(r"(?m)^([0-9a-f]{32})\s+/proc/[0-9]+/exe", out)
        md5 = found.group(1) if found else ""
    return state, md5


def _click_diagnostic(device, command, container=True):
    """A bounded diagnostic read; a missing diagnostic utility is not another readiness failure."""
    try:
        return _scrub(_exec(device, command, container, 30).replace("\r", "")[-8192:])
    except Exception as error:
        return _private_error(error)[:400]


DIAG_RC = "__ilai_diag_rc="
# (each diagnostic keeps its last 4000 characters: a crash's backtrace and stderr's last lines are at the end)
DIAG_LIMIT = 4000
SIGNALS = {
    1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 4: "SIGILL", 5: "SIGTRAP", 6: "SIGABRT", 7: "SIGBUS",
    8: "SIGFPE", 9: "SIGKILL", 10: "SIGUSR1", 11: "SIGSEGV", 12: "SIGUSR2", 13: "SIGPIPE", 14: "SIGALRM",
    15: "SIGTERM",
}
KERNEL_CLICK = 'dmesg --ctime 2>/dev/null | grep -Ei "click|segfault|general protection|traps:|core dumped" | tail -80'


def _diagnostic_record(device, command, container=True, timeout=30):
    """One diagnostic command with its combined output and exit status. QE echoes are dropped; a failure to run the
    command is recorded as such and never converted into an empty healthy answer."""
    script = '%s 2>&1; rc=$?; printf "\\n%s%%d\\n" "$rc"' % (command, DIAG_RC)
    try:
        raw = (_exec(device, script, True, timeout) if container else _root(device, script, timeout)).replace("\r", "")
    except Exception as error:
        return {"command": command, "output": _scrub(_private_error_message(error)), "exit_code": None, "completed": False}
    match = list(re.finditer(r"(?m)^%s(\d+)\s*$" % re.escape(DIAG_RC), raw))
    if not match:
        return {"command": command, "output": _redact(raw)[-DIAG_LIMIT:], "exit_code": None, "completed": False}
    output = raw[: match[-1].start()]
    lines = [line for line in output.splitlines() if command not in line and DIAG_RC not in line]
    return {
        "command": command,
        "output": _redact("\n".join(lines).strip())[-DIAG_LIMIT:],
        "exit_code": int(match[-1].group(1)),
        "completed": True,
    }


def _supervisor_summary(status):
    line = next((x for x in status.replace("\r", "").splitlines() if re.match(r"^\s*click\s+[A-Z]+\b", x)), "")
    state = re.search(r"^\s*click\s+([A-Z]+)\b", line)
    pid = re.search(r"\bpid\s+(\d+)\b", line)
    uptime = re.search(r"\buptime\s+([0-9:]+(?:\s+days?)?)", line)
    exit_code = re.search(r"\bexit status\s+(-?\d+)\b", line, re.I)
    return {
        "state": state.group(1) if state else "",
        "pid": int(pid.group(1)) if pid and int(pid.group(1)) > 0 else 0,
        "uptime": uptime.group(1) if uptime else "",
        "exit_code": int(exit_code.group(1)) if exit_code else None,
        "line": line,
    }


def _click_identity(device):
    """Click's process as supervisor manages it. pgrep is only a fallback: on some releases the process name it sees is
    not exactly `click` while supervisor correctly reports the RUNNING program PID."""
    status = _click_diagnostic(device, "supervisorctl status click")
    summary = _supervisor_summary(status)
    answer = _line(_exec(device, "supervisorctl pid click", True), r"[0-9]+")
    pid = int(answer) if answer and int(answer) > 0 else summary["pid"]
    identity = "supervisor" if pid else ""
    if not pid:
        answer = _line(_exec(device, "pgrep -o -x click", True).strip(), r"[0-9]+")
        pid = int(answer) if answer and int(answer) > 0 else 0
        identity = "pgrep" if pid else ""
    return {**summary, "status": status, "pid": pid, "supervisor_pid": summary["pid"], "identity": identity}


def _click_failure_summary(identity, commands, md5):
    status = commands.get("supervisorctl status click", {}).get("output", identity.get("status", ""))
    summary = _supervisor_summary(status)
    texts = "\n".join(record.get("output", "") for record in commands.values())
    core = commands.get("coredumpctl --no-pager info click", {}).get("output", "")
    signal_match = re.search(r"\bSignal:\s*(\d+)(?:\s*\((?:SIG)?([A-Z0-9]+)\))?", core)
    if not signal_match:
        signal_match = re.search(r"\b(?:signal|terminated by)\s*(?:SIG)?(\d+|[A-Z][A-Z0-9]+)\b", texts, re.I)
    signal = None
    signal_name = ""
    if signal_match:
        value = signal_match.group(1)
        if value.isdigit():
            signal = int(value)
            signal_name = "SIG" + signal_match.group(2) if signal_match.lastindex and signal_match.lastindex > 1 and signal_match.group(2) else SIGNALS.get(signal, "")
        else:
            signal_name = value if value.startswith("SIG") else "SIG" + value
            signal = next((number for number, name in SIGNALS.items() if name == signal_name), None)
    exit_code = summary["exit_code"]
    if signal is None and isinstance(exit_code, int) and exit_code > 128:
        signal = exit_code - 128
        signal_name = SIGNALS.get(signal, "")
    no_core = re.search(r"No coredumps? found|No match found", core, re.I)
    has_core = bool(core and not no_core and re.search(r"\b(Storage|Signal|Executable|Command Line):", core))
    backtrace = [line.strip() for line in core.splitlines() if re.match(r"^\s*#\d+\s+", line)][:20]
    state = summary["state"] or identity.get("state", "")
    supervisor_pid = summary["pid"] or identity.get("supervisor_pid", 0)
    if state == "RUNNING" and supervisor_pid and not md5:
        failure = "harness_identity_unreadable"
    elif signal is not None or has_core or (isinstance(exit_code, int) and exit_code != 0):
        failure = "click_crashed"
    elif state in ("BACKOFF", "FATAL", "EXITED", "STOPPED"):
        failure = "click_not_running"
    elif not state:
        failure = "supervisor_unreadable"
    else:
        failure = "click_not_ready"
    return {
        "class": failure,
        "state": state,
        "supervisor_pid": supervisor_pid,
        "pid": identity.get("pid", 0),
        "identity": identity.get("identity", ""),
        "exit_code": exit_code,
        "signal": signal,
        "signal_name": signal_name,
        "core": has_core,
        "backtrace": backtrace,
    }


def _click_ready(testbed, result):
    """Wait for Click's actual process after QE's DEB install. Its file's MD5 proves nothing until /proc/<pid>/exe
    can be read. The wait is bounded (300 s, every 10 s). Failure retains diagnostics and is not a product verdict."""
    def one(name):
        device = testbed.devices[name]
        key = name + ".click_exe_md5"
        started = time.time()
        deadline = started + 300
        attempts = 0
        identity = {}
        pid = 0
        md5 = ""
        state = ""
        while True:
            attempts += 1
            identity = _click_identity(device)
            state = identity["state"]
            pid = identity["pid"]
            md5 = _in_md5(device, "/proc/%d/exe" % pid) if pid else ""
            if state == "RUNNING" and pid and re.match(r"^[0-9a-f]{32}$", md5):
                break
            if time.time() >= deadline:
                break
            time.sleep(10)
        ready = state == "RUNNING" and bool(pid and md5)
        result["observations"][key] = "%s /proc/%d/exe" % (md5, pid) if ready else ""
        result["observations"][name + ".click_pid"] = str(pid) if pid else "0"
        result.setdefault("readiness", {})[name] = {
            "program": "click", "ready": ready, "state": state, "pid": pid, "md5": md5,
            "supervisor_pid": identity.get("supervisor_pid", 0), "identity": identity.get("identity", ""),
            "attempts": attempts, "elapsed_seconds": int(time.time() - started),
        }
        if ready:
            return
        commands = {}
        for command, container in (
            ("supervisorctl status click", True),
            ("supervisorctl tail click stderr", True),
            ("supervisorctl tail click stdout", True),
            ("pgrep -a -x click", True),
        ):
            commands[command] = _diagnostic_record(device, command, container)
        if pid:
            for command in ("readlink /proc/%d/exe" % pid, "ps -o pid,ppid,stat,etime,args -p %d" % pid):
                commands[command] = _diagnostic_record(device, command, True)
        for command in (KERNEL_CLICK, "coredumpctl --no-pager info click"):
            commands[command] = _diagnostic_record(device, command, False)
        summary = _click_failure_summary(identity, commands, md5)
        out = lambda command: commands.get(command, {}).get("output", "")  # noqa: E731
        result.setdefault("click_diagnostics", {})[name] = {
            "pid": pid,
            "status": out("supervisorctl status click") or identity.get("status", ""),
            "stdout": out("supervisorctl tail click stdout"),
            "stderr": out("supervisorctl tail click stderr"),
            "process": out("ps -o pid,ppid,stat,etime,args -p %d" % pid) if pid else "no click PID",
            "signals": out(KERNEL_CLICK),
            "core": out("coredumpctl --no-pager info click"),
            "summary": summary,
            "commands": commands,
        }
        raise ValueError("%s: click is not proven running (%s); see click_diagnostics" % _private_log_arg((name, summary["class"])))

    _each(_devices(), one, result, "click readiness")


def _deploy_container_bin(testbed, result):
    """A candidate Go daemon in each gateway's dataplane container, as one name of the multicall binary: copied in beside
    it and renamed over that name, so the other names keep the release's inode; then each of its programs that was
    running is restarted and read until it runs the candidate. Nothing is kept: the restore recreates the container from
    the release image."""
    artifact = os.environ.get("ILAI_REPRO_ARTIFACT", "")
    if not os.path.isfile(artifact):
        raise ValueError("ILAI_REPRO_ARTIFACT is not a file: %r" % _private_known_secrets(artifact))
    path = _env("ILAI_REPRO_PATH", BIN_PATH)
    programs = [p for p in os.environ.get("ILAI_REPRO_PROGRAMS", "").split(",") if p]
    if not programs or not all(PROGRAM.fullmatch(p) for p in programs):
        raise ValueError("ILAI_REPRO_PROGRAMS is not valid: %r" % _private_known_secrets(os.environ.get("ILAI_REPRO_PROGRAMS", "")))
    want = _md5(artifact)
    obs = result["observations"]
    obs["candidate.md5"] = want
    with open(artifact, "rb") as handle:
        obs["candidate.sha256"] = hashlib.sha256(handle.read()).hexdigest()
    obs["candidate.bytes"] = os.path.getsize(artifact)
    host = "/tmp/ilai-candidate-" + os.path.basename(path)

    def one(name, transfer):
        device = testbed.devices[name]
        busy = _line(_root(device, "ls /infroot/infiot.tar /tmp/UpdateInProgress.txt 2>/dev/null"), r"/\S+")
        if busy:
            raise ValueError("%s is installing an update (%s): not swapping %s under it" % _private_log_arg((name, busy, path)))
        # (what the release has, before anything changes: the restore is checked against it)
        obs[name + ".release_md5"] = _in_md5(device, path)
        if not re.match(r"^[0-9a-f]{32}$", obs[name + ".release_md5"]):
            raise ValueError("%s: %s could not be read in the container: not swapping" % _private_log_arg((name, path)))
        obs[name + ".path_inode_before"] = _in_inode(device, path)
        obs[name + ".others_inode_before"] = _in_inode(device, MULTICALL)
        before = {}
        for program in programs:
            before[program] = _program(device, program)[0]
            obs["%s.%s.before" % (name, program)] = before[program]
        try:
            where, copied, via = transfer(device, host, "artifact")
            obs[name + ".upload"] = via
            if not copied:
                raise ValueError("could not copy the candidate to %s: %s" % _private_log_arg((name, where)))
            _root(device, "docker cp %s %s:%s.ilai-new" % (host, DATAPLANE, path), 120)
            # (a rename, not a copy over: the name now points at the candidate, and infx86bin's other names do not)
            moved = _line(
                _exec(device, "chmod 0755 %s.ilai-new && mv -f %s.ilai-new %s && echo moved" % (path, path, path), True),
                "moved",
            )
            if moved != "moved":
                raise ValueError("%s: the candidate could not be renamed over %s in the container" % _private_log_arg((name, path)))
        finally:
            _root(device, "rm -f %s" % host)
        obs[name + ".path_md5"] = _in_md5(device, path)
        # (a program that was not running is left so: starting it would change the gateway more than the swap does)
        running = [p for p in programs if before[p] == "RUNNING"]
        for program in running:
            _exec(device, "supervisorctl restart %s" % program, True, 120)
        states = {}
        deadline = time.time() + 300
        while True:
            states = {p: _program(device, p) for p in running}
            if all(state == "RUNNING" and md5 == want for state, md5 in states.values()):
                break
            if time.time() >= deadline:
                break
            time.sleep(10)
        for program in programs:
            state, md5 = states.get(program) or _program(device, program)
            obs["%s.%s.state" % (name, program)] = state
            obs["%s.%s.md5" % (name, program)] = md5
        obs[name + ".others_inode"] = _in_inode(device, MULTICALL)
        done = all(state == "RUNNING" and md5 == want for state, md5 in states.values())
        obs[name + ".swapped"] = "ok" if done else "timeout"

    with _upload_fanout(testbed, result, [("artifact", artifact, want)]) as transfer:
        _each(_devices(), lambda name: one(name, transfer), result, "deploy")


# Runner 14's read-only diagnosis. Program/log names come from the product's supervisord.gw.conf and
# infiot_entrypoint_env.sh, not from a recipe. All paths interpolated into commands are validated first.
CONTAINER_LOGS = "/infroot/workdir/container_logs"
PROGRAM_LOGS = {
    "infhostd": ("infhostd.log",),
    "gencfg": ("gencfg.log",),
    # stdout, then stderr (supervisor: stderr_logfile=$CLICKLOG): a failed candidate's last 40 lines keep Click's own errors.
    "click": ("clickout.log", "click.log"),
    "linkmonitor": ("linkmonitor.log",),
    "linkmonitor-server": ("linkmonitor-server.log",),
    "iked": ("iked.log",),
    "pubsub": ("pubsub.log",),
    "infovlproxy": ("infovlproxy.log",),
    "infdcpstats": ("infdcpstats.log",),
    "zebra": ("frrstderr.log", "frrstdout.log"),
    "bgpd": ("frrstderr.log", "frrstdout.log"),
    "bfdd": ("frrstderr.log", "frrstdout.log"),
    "staticd": ("frrstderr.log", "frrstdout.log"),
    "ospfd": ("frrstderr.log", "frrstdout.log"),
}
PROGRAM_EXE = {
    "click": "/opt/infiot/sbin/click",
    "pubsub": "/opt/infiot/sbin/pubsub",
    "gencfg": "/opt/infiot/bin/gencfg",
    "linkmonitor": "/opt/infiot/bin/linkmonitor",
    "linkmonitor-server": "/opt/infiot/bin/linkmonitor",
    "infovlproxy": "/opt/infiot/bin/infovlproxy",
    "infdcpstats": "/opt/infiot/bin/infdcpstats",
    "infdtls": "/opt/infiot/bin/infdtls",
    "infprobed": "/opt/infiot/bin/infprobed",
    "infprom": "/opt/infiot/bin/infprom",
    "iked": "/sbin/iked",
    "zebra": "/usr/sbin/zebra",
    "bgpd": "/usr/sbin/bgpd",
    "bfdd": "/usr/sbin/bfdd",
    "staticd": "/usr/sbin/staticd",
    "ospfd": "/usr/sbin/ospfd",
}
CORE_NAME = re.compile(r"^core\.([a-z0-9_-]+)\.[0-9]+\.[A-Za-z0-9_.-]+\.[0-9]+$")
RFC3339 = re.compile(
    # (R27: the offset is optional: a bare local time is read as UTC, below. Everything else about the instant is as strict)
    r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)?$"
)
JOURNAL_MATCH = (
    "container will be restarted|creating container|restarting network service|HostStats:Restart|"
    "click is not running|Restarting service infhost|Dataplane (startup configuration|image) changed|"
    "New image found|container updated"
)
# The leftover image tags of a gateway, as the diagnose reads them and as a light read reads the same one (F16): one JSON
# object per line, on the gateway's host, `_diagnose_images` the one parser of the answer.
DIAGNOSE_IMAGES = "docker images --no-trunc --format '{{json .}}' infiot_image"


def _required_devices():
    names = _devices()
    if not names:
        raise ValueError("ILAI_REPRO_DEVICES must name at least one device")
    return names


def _parse_rfc3339(value):
    """RFC 3339 on Python 3.9/3.10: trim a nanosecond fraction and spell terminal Z as an offset."""
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip())
    text = text[:-1] + "+00:00" if text.endswith("Z") else text
    return datetime.datetime.fromisoformat(text)


def _diagnose_arguments():
    programs = [p for p in os.environ.get("ILAI_REPRO_PROGRAMS", "").split(",") if p]
    files = [p for p in os.environ.get("ILAI_REPRO_FILES", "").split(",") if p]
    if len(programs) != len(set(programs)) or not all(SUPERVISOR_PROGRAM.fullmatch(p) for p in programs):
        raise ValueError("ILAI_REPRO_PROGRAMS is not valid: %r" % _private_known_secrets(os.environ.get("ILAI_REPRO_PROGRAMS", "")))
    if len(files) != len(set(files)) or not all(_typed_absolute_path(p) for p in files):
        raise ValueError("ILAI_REPRO_FILES is not valid: %r" % _private_known_secrets(os.environ.get("ILAI_REPRO_FILES", "")))
    text = os.environ.get("ILAI_REPRO_SINCE", "")
    since = None
    if text:
        if not RFC3339.match(text):
            raise ValueError("ILAI_REPRO_SINCE is not valid: %r" % _private_known_secrets(text))
        try:
            since = _parse_rfc3339(text)
        except ValueError as error:
            raise ValueError("ILAI_REPRO_SINCE is not valid: %r" % _private_known_secrets(text)) from error
        if since.tzinfo is None:
            # (R27: a bare RFC 3339 local time is read as UTC rather than refused: the runner's own clock is UTC and a
            # `since` is a filter, not a target. Nothing else about it is looser: it is still one RFC 3339 instant.)
            since = since.replace(tzinfo=datetime.timezone.utc)
    return programs, files, text, since


def _diag_read(device, record, command, container=False, timeout=30):
    """One fixed diagnostic read. Its failure is local evidence, never a reason to skip the remaining reads."""
    try:
        raw = _exec(device, command, True, timeout) if container else _root(device, command, timeout)
    except Exception as error:
        record["errors"].append(_scrub("%s: %s" % (_private_known_secrets(command), _private_error(error))))
        return None
    bounded, _ = _limit_output(raw.replace("\r", ""))
    return bounded


def _diag_error(record, what):
    record["errors"].append(_scrub(what))


def _diag_lines(text, count):
    return [_scrub(line) for line in (text or "").splitlines()[-count:]]


def _timestamp(text):
    """Docker's RFC 3339 and stat's full-iso forms, as one RFC 3339 string (or empty)."""
    value = str(text or "").strip()
    if not value:
        return ""
    try:
        if RFC3339.match(value):
            _parse_rfc3339(value)
            return value
        if re.match(r"^\d{4}-\d\d-\d\dT", value):
            parsed = _parse_rfc3339(value)
        else:
            # GNU stat: 2026-11-11 19:14:03.101000000 +0000. datetime retains microseconds.
            match = re.match(
                r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.(\d+))?\s+([+-]\d\d):?(\d\d)", value
            )
            if not match:
                return ""
            fraction = "." + (match.group(2) or "0")[:6].ljust(6, "0")
            parsed = datetime.datetime.strptime(
                match.group(1) + fraction + " " + match.group(3) + match.group(4),
                "%Y-%m-%d %H:%M:%S.%f %z",
            )
        return parsed.isoformat()
    except ValueError:
        return ""


def _short_image(value):
    value = str(value or "")
    if value.startswith("sha256:"):
        value = value[7:]
    return value[:12] if re.match(r"^[0-9a-f]{12,64}$", value) else ""


def _diagnose_container(output):
    rows = json.loads(output or "")
    row = rows[0] if isinstance(rows, list) and len(rows) == 1 else None
    if not isinstance(row, dict):
        raise ValueError("docker inspect did not return one container")
    state = row.get("State")
    config = row.get("Config")
    if not isinstance(state, dict) or not isinstance(config, dict):
        raise ValueError("docker inspect omitted the container state or config")
    restart = row.get("RestartCount", 0)
    return {
        "id": _short_image(row.get("Id")),
        "created": _scrub(str(row.get("Created", ""))),
        "started": _scrub(str(state.get("StartedAt", ""))),
        "image": _short_image(row.get("Image")),
        "config_image": _scrub(str(config.get("Image", ""))),
        "restart_count": restart if isinstance(restart, int) and not isinstance(restart, bool) else 0,
        "running": state.get("Running") is True,
    }


def _diagnose_images(text, record):
    images = []
    for line in (text or "").splitlines():
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("not an object")
            tag = "%s:%s" % (row.get("Repository", ""), row.get("Tag", ""))
            images.append({
                "id": _short_image(row.get("ID")),
                "tags": [] if "<none>" in tag else [_scrub(tag)],
                "created": _scrub(str(row.get("CreatedAt") or row.get("CreatedSince") or "")),
            })
        except (ValueError, TypeError) as error:
            _diag_error(record, "docker images: %s" % _private_error(error))
    return images


def _status_for(status, program):
    line = next(
        (line for line in (status or "").splitlines() if re.match(r"^\s*%s\s+[A-Z]+\b" % re.escape(program), line)),
        "",
    )
    state = re.search(r"^\s*%s\s+([A-Z]+)\b" % re.escape(program), line)
    pid = re.search(r"\bpid\s+([0-9]+)\b", line)
    uptime = re.search(r"\buptime\s+(.+?)\s*$", line)
    return {
        "state": state.group(1) if state else "",
        "pid": int(pid.group(1)) if pid and int(pid.group(1)) > 0 else 0,
        "uptime": _scrub(uptime.group(1)) if uptime else "",
    }


def _supervisor_after(line, since):
    if since is None:
        return True
    try:
        stamp = datetime.datetime.strptime(line[:23], "%Y-%m-%d %H:%M:%S,%f").replace(tzinfo=datetime.timezone.utc)
        return stamp >= since.astimezone(datetime.timezone.utc)
    except ValueError:
        return False


def _diagnose_cores(text, record):
    cores = []
    for line in (text or "").splitlines():
        match = re.match(
            r"^\S+\s+[0-9]+\s+\S+\s+\S+\s+([0-9]+)\s+"
            r"(\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d(?:\.\d+)?)\s+([+-]\d\d\d\d)\s+(\S+)$",
            line,
        )
        if not match:
            continue
        name = match.group(5)
        if not CORE_NAME.match(name):
            _diag_error(record, "cores: ignored an unsafe core name")
            continue
        mtime = _timestamp("%s %s %s" % (match.group(2), match.group(3), match.group(4)))
        cores.append((mtime, {
            "name": _scrub(name), "bytes": int(match.group(1)), "mtime": _scrub(mtime),
        }))
    cores.sort(key=lambda item: (item[0], item[1]["name"]), reverse=True)
    return [core for _, core in cores]


def _diagnose_one(device, programs, files, since_text, since):
    record = {"errors": []}
    inspected = _diag_read(device, record, "docker inspect infiot_spoke")
    try:
        record["container"] = _diagnose_container(inspected)
    except (ValueError, TypeError, AttributeError) as error:
        _diag_error(record, "docker inspect infiot_spoke: %s" % _private_error(error))
        return record
    record["images"] = _diagnose_images(_diag_read(device, record, DIAGNOSE_IMAGES), record)
    entrypoint = _diag_read(device, record, "stat -c %%y %s/entrypoint.log" % CONTAINER_LOGS)
    record["entrypoint_at"] = _timestamp(entrypoint)
    if entrypoint and not record["entrypoint_at"]:
        _diag_error(record, "entrypoint.log: stat returned an unreadable timestamp")

    status = _diag_read(device, record, "supervisorctl status", True)
    if not status:
        _diag_error(record, "supervisorctl status: no supervisor status was readable")
    record["supervisor"] = {program: _status_for(status, program) for program in programs}
    record["programs"] = {}
    for program in programs:
        summary = record["supervisor"][program]
        pid = summary["pid"]
        item = {"pid": pid, "exe_md5": "", "started": ""}
        record["programs"][program] = item
        if not summary["state"]:
            _diag_error(record, "supervisorctl status: %s was not listed" % program)
        if pid:
            out = _diag_read(device, record, "md5sum /proc/%d/exe 2>/dev/null" % pid, True)
            found = re.search(r"(?m)^([0-9a-f]{32})\s+/proc/%d/exe" % pid, out or "")
            item["exe_md5"] = found.group(1) if found else ""
            if not item["exe_md5"]:
                _diag_error(record, "%s: /proc/%d/exe md5 was not readable" % (program, pid))
            started = _diag_read(
                device, record,
                'date -u -d "$(ps -o lstart= -p %d)" +%%Y-%%m-%%dT%%H:%%M:%%SZ' % pid,
                True,
            )
            item["started"] = _timestamp(started)
            if started and not item["started"]:
                _diag_error(record, "%s: process start time was not readable" % program)

    record["files"] = {}
    for path in files:
        out = _diag_read(device, record, "md5sum %s 2>/dev/null" % path, True)
        found = re.search(r"(?m)^([0-9a-f]{32})\s", out or "")
        record["files"][path] = found.group(1) if found else ""
        if not record["files"][path]:
            _diag_error(record, "%s: md5 was not readable" % path)

    events = _diag_read(
        device, record,
        "grep -E 'exited|spawned|supervisord started|gave up|FATAL' %s/supervisord.log | tail -40" % CONTAINER_LOGS,
    )
    record["supervisor_events"] = [
        _scrub(line) for line in (events or "").splitlines()[-40:] if _supervisor_after(line, since)
    ]
    journal = "journalctl -u infhost --since %s --no-pager | grep -E '%s' | tail -40" % (
        shlex.quote(since_text) if since_text else "-2h", JOURNAL_MATCH,
    )
    record["journal"] = _diag_lines(_diag_read(device, record, journal), 40)
    cores = _diagnose_cores(_diag_read(device, record, "ls -la --time-style=full-iso /tmp | grep core", True), record)
    record["cores"] = cores
    record["backtrace"] = ""
    selected = next(
        (core for core in cores if any(_process_name(program) == CORE_NAME.match(core["name"]).group(1) for program in programs)),
        None,
    )
    if selected is not None:
        program = CORE_NAME.match(selected["name"]).group(1)
        supervisor_name = next(name for name in programs if _process_name(name) == program)
        pid = record["programs"].get(supervisor_name, {}).get("pid", 0)
        exe = ""
        if pid:
            exe = (_diag_read(device, record, "readlink /proc/%d/exe" % pid, True) or "").strip()
            exe = exe.removesuffix(" (deleted)")
        if not exe:
            exe = PROGRAM_EXE.get(program, "")
        if not _typed_absolute_path(exe):
            _diag_error(record, "%s: no safe executable path for the newest core" % program)
        else:
            command = 'timeout 60 gdb -batch -ex "thread apply all bt 25" %s /tmp/%s' % (exe, selected["name"])
            backtrace = _diag_read(device, record, command, True, 60)
            record["backtrace"] = "\n".join(_diag_lines(backtrace, 120))

    wanted = {"click.log": 80}
    for program in programs:
        for name in PROGRAM_LOGS.get(_process_name(program), ()):
            wanted[name] = max(wanted.get(name, 0), 40)
    record["logs"] = {}
    for name, count in wanted.items():
        text = _diag_read(device, record, "tail -%d %s/%s" % (count, CONTAINER_LOGS, name))
        record["logs"][name] = _diag_lines(text, count)
    manifest_text = _diag_read(device, record, "cat /infroot/workdir/swmanifest.json")
    try:
        manifest = json.loads(manifest_text or "")
        if not isinstance(manifest, dict):
            raise ValueError("manifest is not an object")
        record["manifest"] = {
            "ver": _scrub(str(manifest.get("manifest_ver", ""))),
            "url_set": bool(str(manifest.get("manifest_url", "")).strip()),
        }
    except (ValueError, TypeError) as error:
        _diag_error(record, "swmanifest.json: %s" % _private_error(error))
        record["manifest"] = {"ver": "", "url_set": False}
    busy = _diag_read(
        device, record, "ls /infroot/infiot.tar /tmp/UpdateInProgress.txt 2>/dev/null; echo __ILAI_DONE__"
    )
    if not _line(busy or "", "__ILAI_DONE__"):
        _diag_error(record, "update check: no completion marker")
    record["update_in_progress"] = bool(busy and re.search(r"(?m)^/", busy))
    return record


def _diagnose(testbed, result):
    """Read-only evidence about a container recreate or a program crash. It deliberately decides nothing."""
    programs, files, since_text, since = _diagnose_arguments()
    diagnosis = result.setdefault("diagnosis", {})

    def one(name):
        try:
            device = testbed.devices[name]
            diagnosis[name] = _diagnose_one(device, programs, files, since_text, since)
        except Exception as error:
            diagnosis[name] = {"errors": [_private_error(error)[:400]]}

    _each(_required_devices(), one, result, "diagnose")


# Image deployment is transactional at each gateway. The candidate is built in a stopped, networkless container;
# only a config-identical commit is ever tagged latest. The release tag remains until restore-image has proved
# the release running again. These locks serialize result-file snapshots from _each's per-device workers.
IMAGE_WRITE_LOCK = threading.Lock()
IMAGE_CONFIG_FIELDS = ("Entrypoint", "Cmd", "WorkingDir", "User", "Env")
IMAGE_RELEASE = "infiot_image:ilai-release"
IMAGE_CANDIDATE = "infiot_image:ilai-candidate"
IMAGE_BUILD = "ilai-image-build"
MD5 = re.compile(r"^[0-9a-f]{32}$")
IMAGE_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


def _image_write(result):
    with IMAGE_WRITE_LOCK:
        _write(result)


def _image_step(record, result, name, command=""):
    step = {"step": name, "status": "running"}
    if command:
        step["command"] = _scrub(command)
    record["steps"].append(step)
    _image_write(result)
    return step


def _image_do(device, record, result, name, command, container=False, timeout=60):
    step = _image_step(record, result, name, command)
    try:
        answer = _exec(device, command, True, timeout) if container else _root(device, command, timeout)
    except Exception as error:
        step["status"] = "failed"
        step["error"] = _private_error(error)[:400]
        _image_write(result)
        raise
    step["status"] = "ok"
    if answer:
        step["output"] = _scrub(answer)
    _image_write(result)
    return answer


_PHASE_INPUT_LIMIT = 128 * 1024


def _private_input_text(path, *, follow_symlinks=False):
    flags = os.O_RDONLY | os.O_NONBLOCK
    fd = os.open(path, flags if follow_symlinks else flags | os.O_NOFOLLOW)
    too_large = _RunnerRefusal("PHASE_INPUT_TOO_LARGE", "phase input exceeds 128 KiB")
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise _RunnerRefusal("PHASE_INPUT_NOT_REGULAR", "phase input must be a regular file")
        if info.st_size > _PHASE_INPUT_LIMIT:
            raise too_large
        raw = handle.read(_PHASE_INPUT_LIMIT + 1)
    if len(raw) > _PHASE_INPUT_LIMIT:
        raise too_large
    return raw.decode("utf-8")


def _json_file(name):
    return json.loads(_private_input_text(_env(name, REPAIR_PATH)))


def _image_spec():
    """Validate the complete closed input language before the first gateway command or upload."""
    tag = _env("ILAI_REPRO_TAG", TAG)
    artifacts = _json_file("ILAI_REPRO_ARTIFACTS")
    if not isinstance(artifacts, list) or not 1 <= len(artifacts) <= 12:
        raise ValueError("ILAI_REPRO_ARTIFACTS must be a JSON list of 1 to 12 entries")
    checked = []
    total = 0
    names = set()
    for entry in artifacts:
        if not isinstance(entry, dict) or entry.get("kind") not in ("deb", "bundle", "file"):
            raise ValueError("an image artifact needs kind deb, bundle or file")
        allowed = {"kind", "path", "dest", "mode"} if entry["kind"] == "file" else {"kind", "path"}
        if set(entry) - allowed or not _typed_absolute_path(entry.get("path")):
            raise ValueError("an image artifact has an unknown field or unsafe local path")
        path = entry["path"]
        if not os.path.isfile(path):
            raise ValueError("an image artifact is not a local file: %r" % _private_known_secrets(path))
        name = os.path.basename(path)
        if name in ("", ".", "..") or name in names:
            raise ValueError("image artifact basenames must be unique and plain")
        names.add(name)
        item = {"kind": entry["kind"], "path": path, "name": name}
        if entry["kind"] == "file":
            dest = entry.get("dest")
            mode = entry.get("mode", "0644")
            if not _typed_absolute_path(dest):
                raise ValueError("an image file artifact needs an absolute safe container dest")
            if not isinstance(mode, str) or not re.fullmatch(r"0[0-7]{3}", mode):
                raise ValueError("an image file artifact mode must be 0000 to 0777")
            item.update({"dest": dest, "mode": mode})
        size = os.path.getsize(path)
        total += size
        if total > 1 << 30:
            raise ValueError("image artifacts total more than 1 GiB")
        checked.append(item)
    post = _json_file("ILAI_REPRO_POST") if os.environ.get("ILAI_REPRO_POST") else []
    if not isinstance(post, list):
        raise ValueError("ILAI_REPRO_POST must be a JSON list")
    checked_post = []
    for entry in post:
        if not isinstance(entry, dict) or entry.get("op") not in ("link", "symlink", "ldconfig"):
            raise ValueError("an image post step is not link, symlink or ldconfig")
        op = entry["op"]
        if op == "ldconfig":
            if set(entry) != {"op"}:
                raise ValueError("ldconfig takes no other fields")
            checked_post.append({"op": op})
            continue
        if set(entry) != {"op", "from", "to"} or not all(
            _typed_absolute_path(entry[k]) for k in ("from", "to")
        ):
            raise ValueError("an image link needs safe absolute from and to paths")
        checked_post.append(dict(entry))
    expected = _json_file("ILAI_REPRO_EXPECT") if os.environ.get("ILAI_REPRO_EXPECT") else {}
    if not isinstance(expected, dict) or not all(
        _typed_absolute_path(path) and isinstance(digest, str) and MD5.fullmatch(digest)
        for path, digest in expected.items()
    ):
        raise ValueError("ILAI_REPRO_EXPECT must map safe container paths to lowercase md5 values")
    programs, files, _, _ = _diagnose_arguments()
    return tag, checked, checked_post, programs, files, expected


def _image_build_script(artifacts, post):
    """The exact thin-image script; the local preflight uses this same allowlisted builder."""
    commands = ["set -e"]
    debs = ["/ilai/" + entry["name"] for entry in artifacts if entry["kind"] == "deb"]
    if debs:
        commands.append("dpkg -i --force-overwrite " + " ".join(debs))
    for entry in artifacts:
        if entry["kind"] != "bundle":
            continue
        path = shlex.quote("/ilai/" + entry["name"])
        commands.append("dpkg --unpack --force-overwrite " + path)
        # The bundle stays unpacked in dpkg's database. If its postinst exists, it installs other DEBs and must run
        # after dpkg --unpack has released the locks. Without one, Lab installs those DEBs directly; the glob's first
        # match must be a regular file, so an absent or empty update-debs directory fails the set -e build.
        commands.append(
            "p=$(dpkg-deb -f %s Package); if test -x /var/lib/dpkg/info/$p.postinst; then "
            "/var/lib/dpkg/info/$p.postinst configure; echo __ILAI_BUNDLE_POSTINST__; "
            "else set -- /opt/infiot/update-debs/*.deb; test -f \"$1\"; "
            "dpkg -i --force-overwrite /opt/infiot/update-debs/*.deb; echo __ILAI_BUNDLE_DEBS__; fi" % path
        )
    commands.extend(
        "install -m %s /ilai/%s %s" % (entry["mode"], entry["name"], entry["dest"])
        for entry in artifacts if entry["kind"] == "file"
    )
    for entry in post:
        if entry["op"] == "ldconfig":
            commands.append("ldconfig")
        else:
            commands.append(
                "%s %s %s" % ("ln -f" if entry["op"] == "link" else "ln -sfn", entry["from"], entry["to"])
            )
    return "; ".join(commands)


def _image_id(text):
    value = _line(text, r"sha256:[0-9a-f]{64}")
    return value if IMAGE_ID.match(value) else ""


CONTAINER_IMAGE_READ = "docker inspect -f '{{.Image}}' infiot_spoke; echo __ILAI_DONE__"
CONTAINER_ID_READ = "docker inspect -f '{{.Id}}' infiot_spoke; echo __ILAI_DONE__"
CONTAINER_STATUS_READ = "docker ps --filter name=infiot_spoke --format '{{.Status}}'"
UPDATE_READ = "ls /infroot/infiot.tar /tmp/UpdateInProgress.txt 2>/dev/null; echo __ILAI_DONE__"


def _image_config(text):
    rows = json.loads(text or "")
    row = rows[0] if isinstance(rows, list) and len(rows) == 1 else None
    config = row.get("Config") if isinstance(row, dict) else None
    if not isinstance(config, dict):
        raise ValueError("docker inspect omitted the image config")
    answer = {field: config.get(field) for field in IMAGE_CONFIG_FIELDS}
    if not isinstance(answer["Env"], list) or not all(isinstance(value, str) for value in answer["Env"]):
        raise ValueError("the image config has an unreadable ENV")
    if any("\x00" in value for value in answer["Env"]):
        raise ValueError("the image config has an unsafe ENV")
    if not isinstance(answer["WorkingDir"], str) or not isinstance(answer["User"], str):
        raise ValueError("the image config has an unreadable WORKDIR or USER")
    return answer


def _image_configs_equal(release, candidate):
    # Docker represents a reset ENTRYPOINT/CMD as either null or []; their meaning is identical. Everything else is
    # byte-for-byte JSON equality, especially the inherited Env list (which may contain spaces and quotes).
    for field in IMAGE_CONFIG_FIELDS:
        before, after = release[field], candidate[field]
        if field in ("Entrypoint", "Cmd"):
            before = [] if before is None else before
            after = [] if after is None else after
        if before != after:
            return False
    return True


def _image_changes(config):
    """Reset only what the build container overrode; commit inherits the other fields. A release without an ENTRYPOINT
    was built with CMD overridden only (see _deploy_image), so only CMD is put back: an empty ENTRYPOINT change is a
    no-op on the gateway's docker, and the commit would keep the build's."""
    changes = []
    for field, directive in (("Entrypoint", "ENTRYPOINT"), ("Cmd", "CMD")):
        value = config[field]
        if value is not None and not isinstance(value, list):
            raise ValueError("the release image config has an unreadable %s" % _private_log_arg(directive))
        if field == "Entrypoint" and not value:
            continue
        changes.append("%s %s" % (directive, json.dumps(value if value is not None else [], separators=(",", ":"))))
    return changes


def _image_tag_command(image):
    return "docker image inspect -f '{{.Id}}' %s 2>/dev/null || echo __ILAI_ABSENT__" % image


def _image_tag_answer(text, image):
    image_id = _image_id(text)
    absent = _line(text or "", "__ILAI_ABSENT__") == "__ILAI_ABSENT__"
    if bool(image_id) == bool(absent):
        raise ValueError("could not tell whether %s exists" % _private_log_arg(image))
    return image_id


def _image_read_tag(device, record, result, image, refused=False):
    try:
        answer = _image_do(device, record, result, "read-image-tag", _image_tag_command(image))
        return _image_tag_answer(answer, image)
    except Exception as error:
        if refused and not isinstance(error, _ImageRefused):
            raise _ImageRefused(_private_error_message(error)) from error
        raise


def _image_completed_id(text, what):
    image_id = _line(text or "", r"[0-9a-f]{64}") if what == "id" else _image_id(text)
    if not image_id or not _line(text or "", "__ILAI_DONE__"):
        raise ValueError("could not read infiot_spoke %s" % _private_log_arg(what))
    return image_id


def _image_read_container(device, record, result, what="image", refused=False):
    command = CONTAINER_IMAGE_READ if what == "image" else CONTAINER_ID_READ
    try:
        answer = _image_do(device, record, result, "read-container-" + what, command)
        return _image_completed_id(answer, what)
    except Exception as error:
        if refused:
            raise _ImageRefused(_private_error_message(error)) from error
        raise


def _confirm_tag(device, record, result, image, expected):
    actual = _image_read_tag(device, record, result, image)
    if actual != expected:
        raise _TagNotMoved("%s did not move to the required image" % _private_log_arg(image))


def _image_poll(device, command, container=False):
    # Poll reads intentionally have no receipt apiece: one wait step below records their count and duration.
    return _exec(device, command, True, 60) if container else _root(device, command, 60)


def _image_md5(text):
    found = re.search(r"(?m)^([0-9a-f]{32})\s", (text or "").replace("\r", ""))
    return found.group(1) if found else ""


def _no_such_program(answer, program):
    """Supervisor's own sentence for a name it does not have: 'frr:zebra: ERROR (no such process)' (or group)."""
    return bool(re.search(
        r"(?m)^\s*%s:?\s+ERROR \(no such (?:process|group)\)\s*$" % re.escape(program),
        (answer or "").replace("\r", ""),
    ))


def _programs_before(device, record, result, programs):
    """One receipt for the pre-restart read: only then can a program's running requirement be inherited."""
    step = _image_step(record, result, "read-programs-before")
    before = {}
    try:
        for program in programs:
            answer = _image_poll(device, "supervisorctl status %s" % program, True)
            summary = _status_for(answer, program)
            if summary["state"]:
                before[program] = summary["state"]
            elif _no_such_program(answer, program):
                # (a program the component can run but this gateway's supervisor does not have: linkmonitor-server on
                # a spoke, infovlproxy where the proxy is off. Supervisor said so in words: that is an answer.)
                before[program] = "ABSENT"
            else:
                raise ValueError("%s has no readable supervisor state" % _private_log_arg(program))
    except Exception as error:
        step["status"] = "failed"
        step["error"] = _private_error(error)[:400]
        _image_write(result)
        raise _ImageRefused("could not read programs before restart: %s" % _scrub(_private_error_message(error))) from error
    step["status"] = "ok"
    _image_write(result)
    return before


def _image_expected_exe(exe, expected):
    """The expected-map key for an exe, across only the usr-merge directory pairs; exact match wins."""
    if exe in expected:
        return exe
    for usr, plain in (("/usr/sbin/", "/sbin/"), ("/usr/bin/", "/bin/"),
                       ("/usr/lib64/", "/lib64/"), ("/usr/lib/", "/lib/")):
        for source, target in ((usr, plain), (plain, usr)):
            if exe.startswith(source):
                alias = target + exe[len(source):]
                if alias in expected:
                    return alias
    return ""


def _wait_image(device, record, result, before_id, want, wait_name, programs, files=(), expected=None, prove_md5=False,
                before=None):
    """One coalesced 600 s wait; a recreation transport error is not ready yet, never a premature failure."""
    expected = expected or {}
    read_files = list(dict.fromkeys(list(files) + list(expected)))
    started = time.time()
    deadline = started + 600
    wait = _image_step(record, result, wait_name)
    wait["polls"] = 0
    wait["waiting"] = []
    ready = False
    while True:
        wait["polls"] += 1
        waiting = []
        try:
            record["container_image"] = _image_completed_id(
                _image_poll(device, CONTAINER_IMAGE_READ), "image"
            )
            record["container_id"] = _image_completed_id(_image_poll(device, CONTAINER_ID_READ), "id")
            record["container_status"] = _scrub(_image_poll(device, CONTAINER_STATUS_READ))
            image_kind = "candidate" if wait_name == "wait-candidate" else "release"
            if record["container_image"] != want:
                waiting.append("container image is not the " + image_kind)
            if not before_id or not record["container_id"] or record["container_id"] == before_id:
                waiting.append("container id unchanged")
            if not record["container_status"].startswith("Up"):
                waiting.append("container not Up")
            record["files"] = {}
            for path in read_files:
                record["files"][path] = _image_md5(
                    _image_poll(device, "md5sum %s 2>/dev/null" % path, True)
                )
            for path, digest in expected.items():
                if record["files"].get(path) != digest:
                    waiting.append("file %s: md5 differs" % path)
            record["programs"] = {}
            programs_ok = True
            for program in programs:
                summary = _status_for(_image_poll(device, "supervisorctl status %s" % program, True), program)
                required = before is None or before.get(program) == "RUNNING"
                item = {
                    "state": summary["state"], "pid": summary["pid"], "exe_md5": "",
                    "required": required, "before": before.get(program, "") if before is not None else "",
                }
                record["programs"][program] = item
                exe = ""
                if prove_md5 and summary["pid"]:
                    exe = (_image_poll(device, "readlink /proc/%d/exe" % summary["pid"], True) or "")
                    exe = exe.strip().removesuffix(" (deleted)")
                    item["exe_md5"] = _image_md5(_image_poll(
                        device, "md5sum /proc/%d/exe 2>/dev/null" % summary["pid"], True
                    ))
                process_running = summary["state"] == "RUNNING" and summary["pid"] > 0
                expected_exe = _image_expected_exe(exe, expected) if prove_md5 else ""
                running = process_running
                if prove_md5:
                    running = running and bool(expected_exe) and item["exe_md5"] == expected[expected_exe]
                if required:
                    if not process_running:
                        waiting.append("program %s: not RUNNING" % program)
                    elif prove_md5 and not expected_exe:
                        waiting.append("program %s: exe %s not in the expected files" % (program, exe))
                    elif prove_md5 and item["exe_md5"] != expected[expected_exe]:
                        waiting.append("program %s: exe %s md5 differs" % (program, expected_exe))
                programs_ok = programs_ok and (not required or running)
            ready = (
                record["container_image"] == want
                and bool(before_id and record["container_id"] and record["container_id"] != before_id)
                and record["container_status"].startswith("Up")
                and all(record["files"].get(path) == digest for path, digest in expected.items())
                and programs_ok
            )
        except Exception as error:
            ready = False
            wait["last_error"] = _private_error(error)[:400]
            waiting.append("poll failed: " + _private_error(error))
        wait["waiting"] = [item[:80] for item in waiting[:12]]
        _image_write(result)
        if ready or time.time() >= deadline:
            wait["seconds"] = int(time.time() - started)
            wait["status"] = "ok" if ready else "timeout"
            _image_write(result)
            return ready
        time.sleep(15)


def _event_is_for(line, program):
    # Supervisor 4 installations in the field use both frr:zebra and zebra in these event messages; keep both forms.
    names = {program, _process_name(program)}
    return any(
        re.search(r"(?<![A-Za-z0-9_-])%s(?![A-Za-z0-9_-])" % re.escape(name), line)
        for name in names
    )


def _candidate_failure_log(device, record, expected, activated):
    """Last failed-candidate evidence, read before rollback recreates its container; all failures stay local."""
    for program, item in record.get("programs", {}).items():
        if not item.get("required"):
            continue
        exe = _image_expected_exe(PROGRAM_EXE.get(_process_name(program), ""), expected)
        running = item.get("state") == "RUNNING" and item.get("pid", 0) > 0
        wrong_md5 = not exe or item.get("exe_md5") != expected[exe]
        if running and not wrong_md5:
            continue
        local = {"errors": []}
        answer = {"program": program}
        read_log = False
        lines = []
        for name in PROGRAM_LOGS.get(_process_name(program), ()):
            text = _diag_read(device, local, "tail -40 %s/%s" % (CONTAINER_LOGS, name))
            if text is not None:
                read_log = True
                lines.extend(_diag_lines(text, 40))
        if read_log:
            answer["lines"] = lines[-40:]
        events = _diag_read(
            device, local,
            "grep -E 'exited|spawned|supervisord started|gave up|FATAL' %s/supervisord.log | tail -40"
            % CONTAINER_LOGS,
        )
        if events is not None:
            answer["supervisor_events"] = [
                _scrub(line) for line in events.splitlines()
                if _event_is_for(line, program) and _supervisor_after(line, activated)
            ][-20:]
        return answer if len(answer) > 1 else None
    return None


def _image_cleanup(device, record, result, directory, build_started, directory_created):
    if build_started:
        _image_do(device, record, result, "remove-build-container", "docker rm -f " + IMAGE_BUILD)
    if directory_created:
        _image_do(device, record, result, "remove-artifacts", "rm -rf " + directory)


def _deploy_image(testbed, result):
    tag, artifacts, post, programs, files, expected = _image_spec()
    script = _image_build_script(artifacts, post)
    records = result.setdefault("deploy_image", {})

    def one(name, transfer):
        record = {
            "release_image": "", "candidate_image": "", "container_image": "", "container_id": "",
            "container_status": "", "files": {}, "programs": {}, "deployed": "failed", "rolled_back": False,
            "steps": [],
        }
        records[name] = record
        _image_write(result)
        device = testbed.devices[name]
        directory = "/tmp/ilai-image-" + tag
        build_started = directory_created = latest_changed = False
        built = None
        before = {}
        activated = None
        try:
            busy = _image_do(device, record, result, "check-update", UPDATE_READ)
            if not _line(busy, "__ILAI_DONE__"):
                raise _ImageRefused("could not tell whether an update is in progress")
            if _line(busy, r"/\S+"):
                raise _ImageRefused("an update is already in progress")
            record["container_image"] = _image_read_container(
                device, record, result, "image", refused=True
            )
            latest = _image_read_tag(device, record, result, "infiot_image:latest", refused=True)
            kept = _image_read_tag(device, record, result, IMAGE_RELEASE, refused=True)
            running = record["container_image"]
            if not running or not latest or running != latest:
                raise _ImageRefused("the running image and infiot_image:latest are not one readable image")
            if kept and kept != running:
                raise _ImageRefused("infiot_image:ilai-release points elsewhere: an earlier run did not restore")
            record["release_image"] = running
            before = _programs_before(device, record, result, programs)
            if not any(state == "RUNNING" for state in before.values()) and not expected:
                raise _ImageRefused("nothing would prove the candidate: no program ran before and no file md5 was expected")
            if not kept:
                _image_do(device, record, result, "keep-release", "docker tag infiot_image:latest " + IMAGE_RELEASE)
                _confirm_tag(device, record, result, IMAGE_RELEASE, running)
            made = _image_do(
                device, record, result, "create-artifact-directory",
                # (made by root through QE's sudo, owned by the login that uploads into it over SFTP: a root-owned 0700
                # directory refused the upload, "[Errno 13] Permission denied" — BWAN-22753's deploy2 on spoke1 and hub1)
                'test ! -e %(d)s && install -d -m 0700 -o "${SUDO_USER:-root}" %(d)s && echo __ILAI_IMAGE_DIR_OK__'
                % {"d": directory},
            )
            if not _line(made, "__ILAI_IMAGE_DIR_OK__"):
                raise _ImageRefused("the fresh artifact directory could not be created")
            directory_created = True
            for entry in artifacts:
                step = _image_step(record, result, "upload-artifact", entry["name"])
                destination = directory + "/" + entry["name"]
                where, copied, via = transfer(device, destination, entry["name"])
                if not copied or where != destination:
                    raise ValueError("could not upload %s" % _private_log_arg(entry["name"]))
                step["via"] = via
                step["status"] = "ok"
                _image_write(result)
            # (read before the build: how the build container is started depends on it. A release with no ENTRYPOINT
            # -- infiot_image has none, its CMD is /bin/bash -- is built by overriding CMD only, because the gateway's
            # docker ignores `commit --change 'ENTRYPOINT []'` and the candidate kept the build's /bin/sh entrypoint:
            # "the candidate image config differs from the release config", BWAN-22753's deploy3 on spoke1 and hub1)
            release_config = _image_config(_image_do(
                device, record, result, "read-release-config", "docker inspect " + IMAGE_RELEASE
            ))
            started = (
                "--entrypoint /bin/sh %(release)s -c %(script)s" if release_config["Entrypoint"]
                else "%(release)s /bin/sh -c %(script)s"
            )
            build = (
                ("docker run --name %(build)s --network none -v %(dir)s:/ilai:ro " + started
                 + " && echo __ILAI_IMAGE_BUILD_OK__")
                % {"build": IMAGE_BUILD, "dir": directory, "release": IMAGE_RELEASE, "script": shlex.quote(script)}
            )
            build_started = True
            built = _image_do(device, record, result, "build-candidate", build, timeout=300)
            if not _line(built, "__ILAI_IMAGE_BUILD_OK__"):
                raise ValueError("the candidate image build failed")
            if any(entry["kind"] == "bundle" for entry in artifacts):
                if _line(built, "__ILAI_BUNDLE_POSTINST__"):
                    record["bundle"] = "unpacked; its postinst ran outside dpkg"
                elif _line(built, "__ILAI_BUNDLE_DEBS__"):
                    record["bundle"] = "unpacked; Lab installed its bundled DEBs"
                else:
                    raise ValueError("the bundle install did not report which way its DEBs were installed")
            changes = _image_changes(release_config)
            commit = "docker commit" + "".join(" --change %s" % shlex.quote(change) for change in changes)
            commit += " %s %s && echo __ILAI_IMAGE_COMMIT_OK__" % (IMAGE_BUILD, IMAGE_CANDIDATE)
            committed = _image_do(device, record, result, "commit-candidate", commit, timeout=300)
            if not _line(committed, "__ILAI_IMAGE_COMMIT_OK__"):
                raise ValueError("docker commit did not complete")
            candidate_config = _image_config(_image_do(
                device, record, result, "read-candidate-config", "docker inspect " + IMAGE_CANDIDATE
            ))
            if not _image_configs_equal(release_config, candidate_config):
                raise ValueError("the candidate image config differs from the release config")
            record["candidate_image"] = _image_read_tag(device, record, result, IMAGE_CANDIDATE)
            if not record["candidate_image"]:
                raise ValueError("the committed candidate image has no readable id")
            _image_cleanup(device, record, result, directory, build_started, directory_created)
            build_started = directory_created = False
            activated = datetime.datetime.now(datetime.timezone.utc)
            _image_do(device, record, result, "activate-candidate", "docker tag %s infiot_image:latest" % IMAGE_CANDIDATE)
            try:
                _confirm_tag(device, record, result, "infiot_image:latest", record["candidate_image"])
            except _TagNotMoved:
                latest_changed = False
                raise
            except Exception:
                latest_changed = True
                raise
            latest_changed = True
            before_id = _image_read_container(device, record, result, "id")
            _image_do(device, record, result, "restart-candidate", "/bin/infhostd restart-container", timeout=300)
            if _wait_image(
                device, record, result, before_id, record["candidate_image"], "wait-candidate",
                programs, files, expected, True, before,
            ):
                record["deployed"] = "ok"
                _image_write(result)
                return
            record["candidate_seen"] = {
                key: copy.deepcopy(record[key])
                for key in ("container_image", "container_status", "files", "programs")
            }
            try:
                candidate_log = _candidate_failure_log(device, record, expected, activated)
                if candidate_log:
                    record["candidate_log"] = candidate_log
            except Exception:
                # Diagnostics are best-effort; restoring the release is the timeout path's priority.
                pass
            waiting = record["steps"][-1].get("waiting", [])
            message = "the candidate image, programs or expected md5s were not ready in 600 s"
            if waiting:
                message += ": " + "; ".join(waiting[:3])
            raise _ImageTimeout(message)
        except Exception as error:
            if built:
                record["build_output"] = [
                    _scrub(line) for line in built.replace("\r", "").splitlines()
                    if line and "__ILAI_IMAGE_BUILD_OK__" not in line
                ][-40:]
            if isinstance(error, _ImageRefused):
                record["deployed"] = "refused"
            elif isinstance(error, _ImageTimeout):
                record["deployed"] = "timeout"
            else:
                record["deployed"] = "failed"
            record["error"] = _private_error(error)[:400]
            result["errors"].append(_scrub("deploy-image on %s: %s" % (_private_known_secrets(name), _scrub(_private_error_message(error)))))
            try:
                _image_cleanup(device, record, result, directory, build_started, directory_created)
                build_started = directory_created = False
            except Exception as cleanup:
                record["cleanup_error"] = _scrub("%s: %s" % (type(cleanup).__name__, cleanup))
            if latest_changed:
                try:
                    _image_do(device, record, result, "rollback-latest", "docker tag %s infiot_image:latest" % IMAGE_RELEASE)
                    _confirm_tag(device, record, result, "infiot_image:latest", record["release_image"])
                    before_id = _image_read_container(device, record, result, "id")
                    _image_do(device, record, result, "rollback-restart", "/bin/infhostd restart-container", timeout=300)
                    record["rolled_back"] = _wait_image(
                        device, record, result, before_id, record["release_image"], "wait-rollback", programs, before=before
                    )
                except Exception as rollback:
                    record["rollback_error"] = _scrub("%s: %s" % (type(rollback).__name__, rollback))
                    record["rolled_back"] = False
            _image_write(result)

    staged = [(entry["name"], entry["path"], _md5(entry["path"])) for entry in artifacts]
    with _upload_fanout(testbed, result, staged) as transfer:
        _each(_required_devices(), lambda name: one(name, transfer), result, "deploy-image")


class _ImageRefused(ValueError):
    pass


class _ImageTimeout(ValueError):
    pass


class _TagNotMoved(ValueError):
    pass


def _restore_image(testbed, result):
    programs, _, _, _ = _diagnose_arguments()
    records = result.setdefault("restore_image", {})

    def one(name):
        record = {
            "release_image": "", "container_image": "", "container_id": "", "container_status": "",
            "restored": "timeout", "restarted": False, "programs": {}, "steps": [],
        }
        records[name] = record
        _image_write(result)
        device = testbed.devices[name]
        try:
            release = _image_read_tag(device, record, result, IMAGE_RELEASE)
            record["release_image"] = release
            # Even an absent answer says what the untouched container was running; the second restore is read-only.
            record["container_image"] = _image_read_container(device, record, result, "image")
            if not release:
                record["restored"] = "absent"
                _image_write(result)
                return
            latest = _image_read_tag(device, record, result, "infiot_image:latest")
            if latest != release or record["container_image"] != release:
                if latest != release:
                    _image_do(
                        device, record, result, "restore-latest", "docker tag %s infiot_image:latest" % IMAGE_RELEASE
                    )
                    _confirm_tag(device, record, result, "infiot_image:latest", release)
                before_id = _image_read_container(device, record, result, "id")
                before = _programs_before(device, record, result, programs)
                record["restarted"] = True
                _image_do(device, record, result, "restore-restart", "/bin/infhostd restart-container", timeout=300)
                if not _wait_image(
                    device, record, result, before_id, release, "wait-release", programs, before=before
                ):
                    waiting = record["steps"][-1].get("waiting", [])
                    message = "the release was not ready in 600 s"
                    if waiting:
                        message += ": " + "; ".join(waiting[:3])
                    raise _ImageTimeout(message)
            _image_do(device, record, result, "remove-candidate-tag", "docker rmi " + IMAGE_CANDIDATE)
            _image_do(device, record, result, "remove-release-tag", "docker rmi " + IMAGE_RELEASE)
            for image in (IMAGE_CANDIDATE, IMAGE_RELEASE):
                if _image_read_tag(device, record, result, image):
                    raise ValueError("%s still exists after docker rmi" % _private_log_arg(image))
            record["restored"] = "ok"
            _image_write(result)
        except Exception as error:
            record["error"] = _private_error(error)[:400]
            result["errors"].append(_scrub("restore-image on %s: %s" % (_private_known_secrets(name), _scrub(_private_error_message(error)))))
            _image_write(result)

    _each(_required_devices(), one, result, "restore-image")


def _kept(device):
    """Whether the release's copy is kept on the gateway; an answer that is neither (no answer) is an error, never "no"."""
    answer = _line(_root(device, "test -e %s && echo kept || echo absent" % RELEASE_BACKUP), r"\b(kept|absent)\b")
    if answer not in ("kept", "absent"):
        raise ValueError("%s: could not tell whether %s is kept" % _private_log_arg((device.name, RELEASE_BACKUP)))
    return answer == "kept"


# Declarative tenant setup only. No inferred commands or lookup/replacement of arbitrary tenant labels.
TENANT_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}(?:=[A-Za-z0-9._-]{1,95})?$")
# R27: the test-local counts that stood in a scenario's way. Each is still finite, and each counts declarations only: never a
# target, a proof or a reservation (those are untouched).
LABELS = 32  # labels of a tenant or a site (was eight; R25 puts R27a's number back)
LABEL_CHARS = 96 + 1 + 95  # (TENANT_LABEL: 96 characters, an optional "=" and up to 95 more)
# R25 (D25B-08): the restore carrier is SIZED FROM THE GRAMMAR, never a smaller fixed number. The tenant-labels carrier
# is base64url of the compact JSON of the additions, and a run whose labels the grammar accepts must always be able to
# carry its own restore record -- at v24's fixed 2000 characters, 32 labels of 80 could not, and the failure came at the
# restore, after the writes. 4 characters per 3 bytes of `["<label>", ...]`, with room for the padding. The whole run's
# aggregate is preflighted against it before the first write (_label_preflight, _several).
LABELS_B64 = 4 * ((2 + LABELS * (LABEL_CHARS + 2) + (LABELS - 1) + 2) // 3)
SETUP_ENTRIES = 64  # entries of a typed setup list (was eight)


def _tenant_labels(value):
    """An explicit, small label list, never something the runner guesses from a recipe shell command. R33 (D25B-08):
    `fullmatch`, never `match` with a `$` -- that one admits a trailing newline, and a label with one carries two more
    characters than the grammar's own bound sizes the restore record for."""
    if isinstance(value, str):
        value = value.split(",") if value else []
    if (
        not isinstance(value, list)
        or len(value) > LABELS
        or not all(isinstance(label, str) and TENANT_LABEL.fullmatch(label) for label in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError("tenant_labels must be up to %d unique, plain QE labels" % LABELS)
    return value


def _label_record(labels):
    """The restore record of these label additions, refused here if the carrier cannot hold it (R33, D25B-08): a run whose
    encoded record does not fit LABELS_B64 would fail at its RESTORE, after the writes."""
    record = _encoded_labels(labels)
    if len(record) > LABELS_B64:
        raise ValueError(
            "the label additions do not fit the restore record: %d characters of %d" % (len(record), LABELS_B64)
        )
    return record


def _declared_labels(recipe):
    """Every tenant label a recipe's setup declares: its own `tenant_labels` and the ones its `controller_mode` entries
    imply, as `_parse_setup` reads them. Only labels the grammar accepts are counted (an out-of-shape one is its own
    phase's refusal), so this bounds exactly what the restore record has to carry."""
    if not isinstance(recipe, dict):
        return []
    raw = recipe.get("tenant_labels", [])
    labels = (raw.split(",") if raw else []) if isinstance(raw, str) else list(raw) if isinstance(raw, list) else []
    entries = recipe.get("setup", [])
    for entry in entries if isinstance(entries, list) else []:
        mode = entry.get("controller_mode") if isinstance(entry, dict) else None
        if isinstance(mode, dict):
            for setting in ("direct", "proxy"):
                if setting in mode:
                    labels.append("ns.controller.mode.%s=%s" % (setting, mode[setting]))
    return [label for label in labels if isinstance(label, str) and TENANT_LABEL.fullmatch(label)]


def _restore_labels(value):
    """The restore carrier's own bound (R25, D25B-08a): the labels a record can hold. Every one is the grammar's, and
    there are as many as the carrier's bytes hold -- the recipe-level count of LABELS is the DECLARATION's bound, not
    the record's, because the additions of every phase of a batched run travel in one record."""
    if (
        not isinstance(value, list)
        or len(value) > LABELS_B64  # (a label is at least one character, so the carrier's bytes bound the count)
        or not all(isinstance(label, str) and TENANT_LABEL.fullmatch(label) for label in value)
        or len(set(value)) != len(value)
    ):
        raise ValueError("the restore record's labels must be up to %d unique, plain QE labels" % LABELS_B64)
    return value


def _label_preflight(labels):
    """The whole run's restore record, preflighted BEFORE any write (R25, D25B-08a): the aggregate must pass the restore
    decoder's own COUNT and GRAMMAR checks (`_restore_labels`) as well as the carrier's byte limit (`_label_record`),
    and the record must decode back to the same labels. Raises ValueError naming what does not fit."""
    labels = _restore_labels(labels)
    record = _label_record(labels)
    decoded = _decoded_b64_text(record)
    if _restore_labels(decoded) != labels:  # (the carrier really holds what it says it holds)
        raise ValueError("the label additions do not fit the restore record: it does not decode back to them")
    return record


def _encoded_labels(labels):
    return base64.urlsafe_b64encode(json.dumps(labels, separators=(",", ":")).encode()).decode().rstrip("=")


def _decoded_b64(name, limit):
    """A base64url JSON environment variable ("" is an empty list): a validated value, never a command."""
    value = os.environ.get(name, "")
    if len(value) > limit or not re.match(r"^[A-Za-z0-9_-]*$", value):
        raise ValueError("%s is not valid" % _private_log_arg(name))
    if not value:
        return []
    try:
        return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode())
    except ValueError as error:
        raise ValueError("%s is not valid" % _private_log_arg(name)) from error


def _decoded_b64_text(value):
    """The JSON a base64url value carries, as `_decoded_b64` reads one ("" is an empty list)."""
    if not value:
        return []
    return json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)).decode())


def _encoded_restore_labels():
    value = _decoded_b64("ILAI_REPRO_TENANT_LABELS_B64", LABELS_B64)
    try:
        return _restore_labels(value)
    except ValueError as error:
        raise ValueError("ILAI_REPRO_TENANT_LABELS_B64 is not a small label array") from error


def _tenant_api():
    """The org tenant selected by the lab job's existing `bwan <testbed>` setup, not a separately stored credential."""
    from infiot.utils import utils

    api = utils.get_api()
    uri = str(getattr(api, "rest_uri", "") or getattr(api, "gql_uri", "") or "").lower()
    token = str(getattr(api, "api_token", "") or "")
    if not uri or uri == "none" or not token or token.lower() == "none":
        raise ValueError("the recipe's tenant is not configured or reachable through QE's bwan <testbed> setup")
    SECRETS.add(token)
    return utils, api


# A label removal that the gateways have not proved yet is tried again, the tenant read first each time.
LABEL_ATTEMPTS = 3
LABEL_RETRY_SECONDS = 15
NOT_A_GATEWAY = "not an Infiot gateway (no inf_config)"


def _gateways(devices):
    """Only Infiot gateways have an inf_config to deliver tenant labels or controllers to (QE's InfiotBranch); a plain
    pyATS router of the topology (a WAN router) has none."""
    return [d for d in devices if d is not None and hasattr(d, "verify_inf_config_json")]


def _skipped(devices):
    return {getattr(d, "name", "?"): NOT_A_GATEWAY for d in devices if d is not None and not hasattr(d, "verify_inf_config_json")}


def _tenant_labels_change(result, desired, devices, remove=False):
    """Apply only a declared delta; always preserve evidence of an addition that the restore must later undo.

    The receipt of each side (`tenant_labels.prepare`, `tenant_labels.restore`) is kept beside the other: what the
    portal had of the declared labels before, what this run changed, whether the portal read back as declared, which
    gateways proved it, which devices are not gateways, and how many attempts it took.
    """
    from infiot.helpers import config_helper, verify_helper

    labels = _tenant_labels(desired)
    devices = list({d.name: d for d in devices if d is not None}.values())
    gateways = _gateways(devices)
    tl = result.setdefault("tenant_labels", {})
    tl.setdefault("added", [])
    tl["action"] = "restore" if remove else "prepare"
    tl["remaining"] = list(labels)
    receipt = {
        "labels": list(labels), "portal_before": [], "changed": [], "portal_after_ok": False, "verified": [],
        "skipped": _skipped(devices), "attempts": 0,
    }
    tl["restore" if remove else "prepare"] = receipt
    if remove:
        tl.setdefault("devices", [d.name for d in devices])
    else:
        # (the restore of this addition reads the same devices, even when the prepare stops half way)
        tl["devices"] = [d.name for d in devices]
    if labels and not gateways:
        raise ValueError("declared tenant labels need at least one Infiot gateway in the plan's scope")
    utils, api = _tenant_api()
    last = None
    for attempt in range(1, (LABEL_ATTEMPTS if remove else 1) + 1):
        receipt["attempts"] = attempt
        try:
            before = set(utils.execute_portal_apis(api.get_tenant_labels) or [])
            if attempt == 1:
                receipt["portal_before"] = [label for label in labels if label in before]
            # (read again on each attempt: a label an earlier attempt removed is not removed twice)
            delta = [label for label in labels if (label not in before) != remove]
            if not remove:
                tl["added"] = delta
                # (this survives a recipe/API exception or an abort after the portal changed: the controller sees it)
                _write(result)
            if delta:
                ok, msg = config_helper.update_tenant_labels(delta, add=not remove, assertion=False)
                if not ok:
                    raise ValueError("QE could not update the declared tenant labels: %s" % _scrub(str(_private_qe_result(msg))))
                receipt["changed"].extend(label for label in delta if label not in receipt["changed"])
            after = set(utils.execute_portal_apis(api.get_tenant_labels) or [])
            receipt["portal_after_ok"] = all((label not in after) if remove else (label in after) for label in labels)
            if not receipt["portal_after_ok"]:
                raise ValueError("the portal read-back did not match the declared label state")
            verified, failed, messages = [], [], []
            for gateway in gateways:
                ok, msg = verify_helper.verify_tenant_label_in_inf_config(
                    [gateway], labels, max_wait=120, interval=10, negative_check=remove, assertion=False
                )
                (verified if ok else failed).append(gateway.name)
                if not ok:
                    messages.append(_scrub(str(_private_qe_result(msg))))
            receipt["verified"] = verified
            if failed:
                raise ValueError(
                    "the declared tenant labels did not arrive on the recipe devices as expected (%s): %s"
                    % _private_log_arg((", ".join(failed), _scrub(" ".join(messages))))
                )
            receipt.pop("error", None)
            tl["remaining"] = []
            return
        except Exception as error:
            last = error
            receipt["error"] = _private_error(error)[:400]
            if remove and attempt < LABEL_ATTEMPTS:
                time.sleep(LABEL_RETRY_SECONDS)
    raise last


def _devices():
    return [n for n in os.environ.get("ILAI_REPRO_DEVICES", "").split(",") if n]


def _each(names, work, result, what):
    """`work(name)` on every gateway at once, as the upgrade installs (each gateway has its own connection): a gateway's
    failure is recorded as its own (its swap is then not ok) and does not stop the others."""
    with ThreadPoolExecutor(max_workers=max(1, min(10, len(names)))) as pool:
        futures = {pool.submit(work, name): name for name in names}
        for future in as_completed(futures):
            name = futures[future]
            try:
                future.result()
            except Exception as error:
                result["observations"].setdefault(name + ".swapped", "failed")
                result["errors"].append(_scrub("%s on %s: %s" % (what, _private_known_secrets(name), _private_error(error))))


def _published_result(result):
    if _PORTAL_MODULE in sys.modules:
        return _portal_published(result)
    return _private_qe_result(dict(result, runner=RUNNER_VERSION))


def _private_receipt_text(result):
    # Mask the tree, not JSON syntax: quoted or non-string credential fields cannot corrupt a receipt.
    return json.dumps(_published_result(result), indent=1)


def _private_recovery_path(public):
    return public + ".private.json"


def _private_recovery_fields(result, host_keys=None):
    state = {"private_receipt": 1, "runner": RUNNER_VERSION, "phase": result["phase"]}
    for key in ("write", "site_fence", "site_labels"):
        if key in result:
            state[key] = result[key]
    # Never put observations, console output or error details in machine-only recovery records.
    for key, fields in (
        ("tenant_labels", ("action", "added", "remaining", "devices")),
        ("controller_peer", ("action", "owned", "remaining")),
        ("wan_link_probe_freq", ("action", "owned", "remaining", "managed")),
    ):
        if key in result:
            state[key] = {field: result[key][field] for field in fields if field in result[key]}
    if "owned_overlays" in result:
        state["owned_overlays"] = [{key: row[key] for key in ("role", "peer", "before", "restored") if key in row}
                                   for row in result["owned_overlays"]]
    if isinstance(result.get("portal"), dict) and result.get("phase") != "portal-read":
        state["portal"] = _portal_engine().recovery_view(result["portal"])
    # (runner 26: the upgrade's own receipt: gateway names, releases, portal ids and states -- no token, no manifest URL)
    if isinstance(result.get("upgrade"), dict):
        try:
            _upgrade_screen(result["upgrade"])
        except _RunnerRefusal:
            # (a receipt that carries a loaded credential is never written: the record says why instead)
            state["upgrade"] = {"refused": "the upgrade receipt carries a loaded credential and was not written"}
        else:
            state["upgrade"] = result["upgrade"]
    if isinstance(result.get("device"), dict):
        state["device"] = _device_engine().recovery_view(result["device"])
    # (each gateway's host key fingerprints as this phase's verified SSH sessions found them: undo-write and check-write
    # require the same set. Public keys, but kept out of every published byte anyway -- and, for the upgrade, they are
    # part of the digest the public receipt pins, so the sidecar's own keys are authenticated by the indexed bytes)
    state["host_keys"] = _private_ssh_recorded() if host_keys is None else host_keys
    if _private_docker_phase["learned"]:  # (a docker device's container, R20-1 fix 10 T3: its undo and check are bound to it)
        state["containers"] = _private_docker_recorded()
    return state


def _write(result, *, exclusive=False):
    out = os.environ.get("ILAI_REPRO_OUT", "")
    if not out:
        return
    if _record_output_alias(out):
        # (NEW P1: no receipt is ever written over a record Lab handed the runner. `ILAI_REPRO_OUT` naming the lease's
        # recorded host keys file -- or the upgrade's site ids -- used to replace that record with this phase's receipt,
        # so the write is refused: the phase fails, and the input Lab reads next is still the input it wrote.)
        raise _RunnerRefusal("RECORD_OUTPUT_ALIAS", RECORD_OUTPUT_ALIAS_PROBLEM)
    if result.get("phase") in ("upgrade", "restore-upgrade") and not (
            _UPGRADE_CLAIM["key"] is not None and _UPGRADE_CLAIM["reserved"] is True
            and _UPGRADE_CLAIM["out"] == os.path.abspath(out)):
        return  # (no claim, no reservation, no receipt: a dispatch that did not reserve this path never writes it)
    host_keys, kept = None, False
    if isinstance(result.get("upgrade"), dict):
        # (U3: the PUBLIC receipt pins the digest of the private payload a restore acts on, so the bytes Lab indexes
        # authenticate the sidecar too, as the managed writes' public bytes authenticate theirs. Recomputed at every
        # write: the payload changes with every state, and the digest must be of what this write says -- the gateway host
        # keys the sidecar carries included, so a changed key is changed bytes and never a later surprise)
        host_keys = _private_ssh_recorded()
        result["upgrade"]["private_sha256"] = _upgrade_digest(result["upgrade"], host_keys)
    if result.get("phase") == "light-read":
        # (N7: the cap is on the EXACT bytes about to be written -- masked and indented, the refusal's own lines included --
        # never on the compact form the read holds in memory. A receipt that would not fit is refused whole, here, where
        # the bytes are the ones Lab will read)
        _light_read_published(result)
    text = _private_receipt_text(result)
    out = os.path.abspath(out)
    if out.endswith((".private.json", ".undo.json")):
        raise ValueError("published output must not replace a private receipt or undo journal")
    phase = result.get("phase")
    # ((f) a receipt a later phase ACTS ON is not another phase's to replace: the upgrade's is the restore's source, and
    # Lab indexes its bytes. A phase that did not reserve this path writes none of it -- one rule for every phase type)
    if not exclusive and phase not in ("upgrade", "restore-upgrade") \
            and _private_receipt_owner(out) in ("upgrade", "restore-upgrade"):
        raise _RunnerRefusal("MANAGED_WRITE_REPLAY",
                             "the receipt at this output path is an upgrade's, which its restore reads by digest; this "
                             "phase did not reserve it and writes none of it")
    recovery = phase in ("run", "controller-peer", "managed-write", "undo-write", "check-write",
                         "restore-labels", "restore-controller-peer", "restore-wan-probe", "upgrade",
                         "restore-upgrade")
    generation = ""  # (the ONE sidecar generation this write created, if it kept one: see _upgrade_sidecar_keep)
    if recovery and not (result.get("failure_kind") == "SECRET_MANAGED_OPERAND"
                         and "write" not in result and "site_fence" not in result):
        state = _private_recovery_fields(result, host_keys)
        state["publication_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        raw = json.dumps(state, separators=(",", ":"))
        if len(raw.encode("utf-8")) > _PHASE_INPUT_LIMIT:
            raise ValueError("the exact recovery receipt exceeds its input limit")
        # (d: the publication this write is about to replace is kept by the digest of ITS public receipt until this
        # write's own public receipt commits: a phase killed between the two writes then strands neither)
        if phase in ("upgrade", "restore-upgrade") and not exclusive:
            generation = _upgrade_sidecar_keep(out, state["publication_sha256"])
        _durable_runner_record(_private_recovery_path(out), raw, exclusive=exclusive)
    if recovery or phase == "collect":
        _publish_receipt(result, out, text, exclusive=exclusive)
        if generation:  # (the public bytes are this sidecar's now: the one generation this write kept is dead bytes)
            _upgrade_sidecar_drop(generation, state["publication_sha256"])
    else:
        # ((f) an ordinary publication is written to an EXCLUSIVE random name of its own in the receipt's directory and
        # renamed over its target: it never opens a name another phase of a plan could have named -- `out + ".tmp"` was
        # one, and a batch whose upgrade receipt was `<stage>/result.tmp` had it truncated and renamed away by the
        # snapshot that wrote `<stage>/result` -- and it never truncates a file of anybody's)
        _publish_receipt(result, out, text)


def _publish_receipt(result, out, text, *, exclusive=False):
    """The receipt itself, written durably -- and REPAIRED before its failure goes on.

    A publication whose bytes are at their name and whose write then failed (`_ReceiptPublished`: the directory's fsync,
    a stop that landed there) leaves Lab a receipt it reads as this phase's answer while the phase fails. The exit
    status and the receipt on disk are ONE decision, so the receipt is replaced by one that says the publication could
    not be made durable (or removed), and only then is what really failed raised -- a stop stays the stop it was.
    """
    try:
        _durable_runner_record(out, text, exclusive=exclusive)
    except _ReceiptPublished as published:
        _receipt_repair(result, out, exclusive)
        raise published.error from None


def _upgrade_sidecar_keep(public, committed):
    """(d) The private sidecar generation this write is about to replace, kept under the digest of the PUBLIC receipt it
    belongs to, until this write's own publication commits: a phase killed between the sidecar's replacement and the
    public one then leaves the receipt Lab indexed with the sidecar it was written with, and the restore picks that
    generation by the digest Lab indexed (_private_read_recovery). A generation is a private regular file of its own
    (never a link, so `_private_read_record`'s one-link rule still holds), written once and never rewritten.

    (NEW P0) The generation namespace is RESERVED, never scanned. The name is taken with the runner's own EXCLUSIVE
    create, and only the path of the one generation THIS write created is what `_upgrade_sidecar_drop` removes: another
    upgrade's public receipt can be at a path of exactly that shape (`<out>.private.json.<64 hex>` is a legal receipt
    path), and a directory scan would unlink the bytes Lab indexed for it. A generation of that publication that is
    already there is no generation of this write's: it is left alone, as every file this phase did not create is."""
    canonical = _private_recovery_path(public)
    try:
        raw = _private_read_record(canonical)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a sidecar that cannot be read)
    except (OSError, ValueError):
        return ""  # (no sidecar yet: this is the first publication of the pair)
    try:
        previous = json.loads(raw.decode("utf-8")).get("publication_sha256")
    except (ValueError, UnicodeDecodeError, AttributeError):
        return ""  # (a sidecar of another shape is no publication this write replaces)
    if not isinstance(previous, str) or not _WRITE_SHA.fullmatch(previous) or previous == committed:
        return ""
    generation = canonical + "." + previous
    try:
        _durable_runner_record(generation, raw.decode("utf-8"), exclusive=True)
    except FileExistsError:
        # ((NEW P0) that name is taken. It is this publication's kept generation only when the file there IS that record
        # (a crash between the two writes of a write that kept it already); any other file at it -- another job's public
        # receipt, `<out>.private.json.<64 hex>` being a legal receipt path -- is no generation this write may use. The
        # canonical sidecar is then NOT replaced: without the previous publication's record kept beside the new one, a
        # kill between the two writes would strand the bytes Lab indexed with no record to recover them by. Refused.)
        if _upgrade_generation_is(generation, raw):
            return ""  # (that generation is kept already, and not by this write: it is not this write's to remove)
        raise _RunnerRefusal("MANAGED_WRITE_REPLAY",
                             "the publication this write replaces cannot be kept beside the new one (its name is another "
                             "file's); this phase writes none of it") from None
    return generation


def _upgrade_generation_is(path, raw):
    """Whether the file at a kept generation's name IS the publication's private record this write is about to replace:
    the EXACT bytes of the canonical record (`raw`), read by `_private_read_record`'s own rules (this account's 0600
    one-link regular file, no symlink).

    (NEW P2) Its headers alone -- `private_receipt` 1, this runner's version, that `publication_sha256` -- are not the
    record: a damaged file that keeps them would be taken for the kept generation, the canonical sidecar would then be
    replaced with no copy of the publication Lab indexed beside it, and a kill between the two writes would strand the
    bytes Lab indexed for good."""
    try:
        kept = _private_read_record(path)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a generation that cannot be read)
    except (OSError, ValueError, RecursionError):
        return False
    return kept == raw


def _upgrade_sidecar_drop(generation, committed):
    """The publication committed: the ONE generation this write created is dead bytes, removed BY NAME -- never a name
    it did not create, and never a directory scan (see `_upgrade_sidecar_keep`)."""
    if not generation or os.path.basename(generation).rsplit(".", 1)[-1] == committed:
        return
    try:
        os.unlink(generation)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a generation that cannot be removed)
    except OSError:
        pass  # (a generation that cannot be removed is dead bytes, never a phase that failed)


def _durable_runner_record(out, text, *, exclusive=False):
    parent = os.open(os.path.dirname(out), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    leaf = os.path.basename(out)
    temp = ".runner-" + os.urandom(16).hex()
    published = False
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        try:
            with os.fdopen(fd, "w") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
            try:
                if exclusive:
                    os.link(temp, leaf, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                    published = True
                    os.unlink(temp, dir_fd=parent)
                else:
                    os.replace(temp, leaf, src_dir_fd=parent, dst_dir_fd=parent)
                    published = True
                os.fsync(parent)
            except BaseException as error:
                # (the rename/link landed and what came after it did not: the bytes ARE at their name, so whatever the
                # phase makes of this failure, a receipt on disk may not claim a success it cannot stand behind. The
                # caller is told WHICH failure this is, and the failure itself is raised after it has repaired it)
                if not published:
                    raise
                raise _ReceiptPublished(error) from error
        finally:
            try:
                os.unlink(temp, dir_fd=parent)
            except FileNotFoundError:
                pass
    finally:
        os.close(parent)


class _ReceiptPublished(OSError):
    """A publication whose bytes are at their name and whose write then failed: the rename (or link) landed, and the
    directory's own fsync -- or a step after it -- did not return.

    The bytes Lab reads are therefore there and the phase is about to fail, so a receipt that says `ok: true` would be
    one Lab reads as a success while the process exits non-zero. The caller REPLACES it (`_receipt_repair`) and then
    raises `error`: a stop stays a stop, and the receipt on disk and the exit status are one decision."""

    def __init__(self, error):
        super().__init__("the receipt was published and its write did not complete")
        self.error = error


def _receipt_repair(result, out, exclusive=False):
    """The receipt this write had already published, made to say what happened -- or removed, when even that cannot be
    written: a receipt on disk that says `ok: true` beside a phase that fails is one Lab reads as a success, and it is
    never left behind.

    The evidence the read proved is KEPT (it is true of the gateway, and Lab's judgement may use it): what is withdrawn
    is the success, with one fixed line that names no path, no gateway and no exception. A stop is held across the
    replacement, so a signal cannot cut it in two and leave the success standing."""
    result["ok"] = False
    line = "ILAI: the receipt could not be published durably (publication-unproved)"
    errors = result.get("errors")
    if not isinstance(errors, list):
        errors = result["errors"] = []
    if line not in errors:
        errors.append(line)
    try:
        with _stop_deferred():
            _durable_runner_record(out, _private_receipt_text(result), exclusive=exclusive)
        return
    except BaseException:  # noqa: BLE001, (nothing more can be written: the receipt is withdrawn below)
        pass
    with contextlib.suppress(BaseException):
        os.unlink(out)


def _private_phase_receipt(result):
    """The phase's receipt, written so that the document on disk and the exit status are ONE decision.

    F6, round 9 made this hold for the `--light-read` CLI (the stop count is read before and after the write, and the
    success a write made is REPLACED when a stop landed in that window); the phase entry point had no such rule, so a
    stop that landed at the write's entry, inside it, or between it and the phase's end left a receipt saying
    `ok: true` beside a QE job that fails (FS-LR-4). The write is held across the stop (`_stop_deferred`), and the
    process's own count is read before and after it: a stop in that window replaces the success with a receipt that says
    the phase was stopped, and is then raised -- never the other way round.
    """
    mark = _private_stop_count()
    try:
        with _stop_deferred():
            _write(result)
    except InterruptedError:
        _private_stopped_receipt(result, mark)
        raise
    _private_stopped_receipt(result, mark)


def _private_stopped_receipt(result, mark):
    """A receipt a stop landed in: `ok: false`, one fixed line, and the document on disk REPLACED. Nothing happens when
    the process's own count has not moved since `mark` -- the phase's result then already says what happened to it."""
    if _private_stop_count() == mark:
        return
    result["ok"] = False
    line = "ILAI: the phase was stopped"
    errors = result.get("errors")
    if not isinstance(errors, list):
        errors = result["errors"] = []
    if line not in errors:
        errors.append(line)
    _private_replaced_receipt(result)


def _private_replaced_receipt(result, write=None):
    """REPLACE a receipt that is already on disk as a success -- and when even that cannot be written, WITHDRAW it.

    FS-LR-3 gave this rule to `_publish_receipt`: a receipt whose bytes are at their name while the phase fails is one
    Lab reads as a success, so it is replaced by one that says what happened, or removed when even that cannot be
    written. FS2-LR found the same hole ONE FAILURE FURTHER ON, which a single-fault sweep cannot reach: the replacement
    itself failing (a directory's fsync, a full disk, another stop) left the `ok: true` receipt the FIRST write made
    standing beside a non-zero exit. So the replacement is made here, and a replacement that does not land withdraws
    the success (`_private_withdraw_receipt`) before the failure goes on: a phase that fails leaves no receipt claiming
    a success behind it. Returns whether the replacement was written."""
    try:
        with _stop_deferred():
            (write or (lambda: _write(result)))()
        return True
    except BaseException:  # noqa: BLE001, (nothing more can be written: the success is withdrawn below)
        _private_withdraw_receipt(result)
        return False


def _private_withdraw_receipt(result):
    """Remove the receipt at ILAI_REPRO_OUT when it is THIS phase's own success -- and nothing else.

    A withdrawal exists to take back a claim this phase made and can no longer stand behind, never to delete a document
    of Lab's: a file that is not a receipt of this phase (another phase's receipt, the lease's recorded host keys, the
    upgrade's site ids -- every one of which `_write` refuses to overwrite), one that does not claim a success, or one
    that cannot be read, is left exactly where it is."""
    out = os.environ.get("ILAI_REPRO_OUT", "")
    if not out:
        return
    try:
        with open(os.path.abspath(out)) as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return
    if not isinstance(document, dict) or document.get("phase") != result.get("phase") \
            or document.get("ok") is not True:
        return
    with contextlib.suppress(OSError):
        os.unlink(os.path.abspath(out))


MARK = "__ilai_rc="
OUTPUT_LIMIT = 65536


def _limit_output(text):
    """A result is not an unbounded terminal transcript. A truncated reading cannot justify an assertion."""
    return text[-OUTPUT_LIMIT:], max(0, len(text) - OUTPUT_LIMIT)


def _capture_record(device, cmd, container, timeout):
    """Run one command with stdout and stderr captured apart. QE's device API may echo an invocation into the
    answer; complete lines outside these fresh, per-command boundaries are transport text, never command stdout.
    Posix stdout/stderr redirection avoids relying on a gateway CLI option that different QE adapters do not share.
    Both are printed as hex (POSIX od): QE applies its error patterns to the whole answer, so a "command not found" or
    "No such file or directory" in the command's own output would make QE drop the answer, end marks and all.
    Only the last OUTPUT_LIMIT bytes of each go through the terminal, with the size of the whole (R-FIX12: a long
    answer, infcli.py --json --policy ALL on R7.0, may never deliver its end marks as one hex line of twice its size).
    That is all the runner keeps, and the size says whether it kept all: a reading that was cut is truncated, as
    before. A line whose length is not twice the bytes it says it has was damaged on the way: no capture.
    """
    token = os.urandom(16).hex()
    stem = "/tmp/ilai-capture-%s" % token
    start, err, end = ("__ilai_%s_%s" % (token, name) for name in ("stdout", "stderr", "rc"))

    def sent(name):  # (the byte count of one file, then the hex of its last OUTPUT_LIMIT bytes, each on a line)
        return ("wc -c < %s.%s | tr -d \" \\n\"; printf \"\\n\"; tail -c %d %s.%s | od -An -v -tx1 | tr -d \" \\n\"; "
                % (stem, name, OUTPUT_LIMIT, stem, name))

    script = (
        "( %s ) > %s.stdout 2> %s.stderr; rc=$?; "
        "printf \"\\n%s\\n\"; %s"
        "printf \"\\n%s\\n\"; %s"
        "printf \"\\n%s=%%d\\n\" \"$rc\"; rm -f %s.stdout %s.stderr"
    ) % (cmd, stem, stem, start, sent("stdout"), err, sent("stderr"), end, stem, stem)
    raw = (
        _exec(device, script, True, timeout) if container else _root(device, script, timeout)
    ).replace("\r\n", "\n")
    pattern = r"(?:^|\n)%s\n(\d+)\n([0-9a-f]*)\n%s\n(\d+)\n([0-9a-f]*)\n%s=(\d+)\s*$" % (
        re.escape(start), re.escape(err), re.escape(end))
    match = re.search(pattern, raw)
    try:
        if not match:
            raise ValueError("no end marks")
        sizes = [int(match.group(n)) for n in (1, 3)]
        if any(len(match.group(n)) != 2 * min(size, OUTPUT_LIMIT) for n, size in ((2, sizes[0]), (4, sizes[1]))):
            raise ValueError("a line that is not the bytes it says")
        decoded = [bytes.fromhex(match.group(n)).decode("utf-8", "replace") for n in (2, 4)]
    except ValueError as error:
        raise ValueError(
            "no complete command capture from %s for %r (stdout, stderr, and its exit code are not known)"
            % (_private_known_secrets(device.name), _private_known_secrets(cmd)[:120])
        ) from error
    stdout, stderr = decoded  # (at most OUTPUT_LIMIT bytes, so at most that many characters)
    if max(sizes) > OUTPUT_LIMIT:
        # Full command text belongs in the QE job log, not in memory or a proof label.
        record = {
            "command": cmd,
            "stdout": stdout,
            "stderr": stderr,
            "exit_code": None,
            "completed": False,
            "truncated": True,
        }
    else:
        record = {"command": cmd, "stdout": stdout, "stderr": stderr, "exit_code": int(match.group(5)), "completed": True}
    record.update({"device": device.name, "container": container, "timeout": timeout})
    return record


def _observe(device, cmd, container=False, timeout=60):
    """Command evidence, not a string containing its invocation: assertions consume `stdout`, never `command`.
    A missing or malformed capture is an observation error, never an empty answer proving a negative."""
    return _capture_record(device, cmd, container, timeout)


# Product facts: infhostd_cmd.go EnableTCPDumpSupport sets Click's configurator.set_inftee_copy tee for DPDK/netmap;
# QE base_device.py start_pcap/get_pcap captures and reads on the gateway host (or on an ordinary Linux host).
CAPTURE_IFACE = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}")
CAPTURE_JOB = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
CAPTURE_COMMANDS = (
    "sudo infhostd tcpdump-support -intfname {iface} -action enable",
    "sudo timeout -k 5 {seconds} tcpdump -Z root -nn -i {iface} -s 256 -c {count} -w {file} {filter} </dev/null >/dev/null 2>&1 & __ilai_pid=$!; printf '__ILAI_STARTED__ %s\\n' \"$__ilai_pid\"",
    "sudo timeout -k 1 {wait} tail --pid={pid} -f /dev/null; rc=$?; if [ \"$rc\" -eq 124 ]; then sudo kill -TERM {pid} 2>/dev/null || true; fi; printf '__ILAI_DONE__\\n'",
    "sudo tcpdump -Z root -nn -tttt -r {file} 2>/dev/null | head -n 200; printf '\\n__ILAI_DONE__\\n'",
    "packets=$(sudo tcpdump -Z root -nn -r {file} 2>/dev/null | wc -l); printf '__ILAI_DONE__ %s\\n' \"$packets\"",
    "sudo rm -f {file}",
    "sudo test ! -e {file} && printf '__ILAI_ABSENT__\\n'",
    "sudo infhostd tcpdump-support -intfname {iface} -action disable",
)
CAPTURE_MATCHERS = ("contains", "absent", "min_packets", "max_packets")
# R27: how many captures one recipe may hold, and how long they may run in all. Each capture's own seconds and packets,
# its private staging and its byte budget (A59/A60) are unchanged.
CAPTURES = 12
CAPTURE_SECONDS = 1800
# tcpdump -tttt: "2026-11-13 14:19:12.412345 IP 10.0.0.1.179 > 10.0.0.2.40000: ..."
CAPTURE_LINE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+ ")
# R27: a capture filter may hold more checked terms. Its grammar is the same closed one (host/net/port/proto joined by
# and/or, no shell), so a longer filter is more checked terms, never another kind of expression.
FILTER_CHARS, FILTER_TOKENS = 1024, 128


def _capture_count_problem(count):
    """Why this many packet captures is too many, or None (R29, D25-10: one number, CAPTURES, for the screen, the run
    and the job number a capture's staging is named after)."""
    return None if count <= CAPTURES else "a recipe has at most %d packet captures" % CAPTURES


def _capture_filter_problem(value):
    """The deliberately closed tcpdump grammar, mirrored by Ilai's capture.ts. Never parse general shell/BPF."""
    value = _strip_operand(value)
    if not isinstance(value, str) or not value:
        return "a non-empty host/net/port/proto expression"
    if len(value) > FILTER_CHARS:
        return "at most %d characters" % FILTER_CHARS
    if not re.fullmatch(r"[ A-Za-z0-9./:\t]+", value):
        return "only plain packet filter words, addresses, and horizontal spaces"
    words = value.split()
    if len(words) > FILTER_TOKENS:
        return "at most %d tokens" % FILTER_TOKENS
    at = 0
    while at < len(words):
        if words[at] == "not":
            at += 1
        if at + 1 >= len(words) or words[at] not in ("host", "net", "port", "proto"):
            return "expected [not] host|net|port|proto followed by its value"
        kind, argument = words[at], words[at + 1]
        try:
            if kind == "host":
                ipaddress.ip_address(argument)
            elif kind == "net":
                address, separator, prefix = argument.partition("/")
                ipaddress.ip_address(address)
                if not separator or not prefix.isdigit():
                    raise ValueError("prefix")
                ipaddress.ip_network(argument, strict=False)
            elif kind == "port" and (not argument.isdigit() or not 1 <= int(argument) <= 65535):
                raise ValueError("port")
            elif kind == "proto" and argument not in ("tcp", "udp", "icmp", "icmp6"):
                raise ValueError("proto")
        except ValueError:
            return "%s has an invalid value" % kind
        at += 2
        if at == len(words):
            break
        if words[at] not in ("and", "or"):
            return "join expressions only with and/or"
        at += 1
        if at == len(words):
            return "and/or must be followed by another expression"
    return None


def _capture_spec(value, roles):
    """One validated observation with defaults applied; no value reaches a command before this barrier."""
    if not isinstance(value, dict) or set(value) - {"dev", "iface", "filter", "seconds", "count", "when"}:
        raise ValueError("capture: {dev, iface, filter, seconds?, count?, when?} only")
    if not _known(value.get("dev"), roles):
        raise ValueError("capture.dev must be a known recipe role")
    iface, expression, seconds, count = _capture_operands(value)
    when = value.get("when", "trigger")
    if when not in ("trigger", "now"):
        raise ValueError("capture.when must be trigger or now")
    return {"dev": value["dev"], "iface": iface, "filter": expression,
            "seconds": seconds, "count": count, "when": when}


def _capture_operands(value):
    iface, expression = _strip_operand(value.get("iface")), _strip_operand(value.get("filter"))
    if not _typed_iface(iface):
        raise ValueError("capture.iface is not a plain interface name")
    problem = _capture_filter_problem(expression)
    if problem:
        raise ValueError("capture.filter: %s" % _private_log_arg(problem))
    seconds, count = value.get("seconds", 30), value.get("count", 500)
    if type(seconds) is not int or not 1 <= seconds <= 300:
        raise ValueError("capture.seconds must be an integer from 1 to 300")
    if type(count) is not int or not 1 <= count <= 2000:
        raise ValueError("capture.count must be an integer from 1 to 2000")
    return iface, expression, seconds, count


def _capture_commands(value, job, number, pid=1, wait=None):
    """The fixed command list Ilai's captureCommands mirrors byte for byte (autonomy-capture.test.ts)."""
    if not CAPTURE_JOB.fullmatch(str(job)) or type(number) is not int or not 1 <= number <= CAPTURES:
        raise ValueError("capture job and ordinal are not plain bounded values")
    if type(pid) is not int or not 1 <= pid < 2**31 or (wait is not None and (type(wait) is not int or not 1 <= wait <= 3600)):
        raise ValueError("capture PID and wait must be bounded positive integers")
    job = str(job)
    iface, expression, seconds, count = _capture_operands(value)
    values = {
        "iface": iface, "seconds": seconds, "count": count,
        "filter": expression, "file": "/tmp/ilai-capture-%s-%d.pcap" % (job, number),
        "pid": pid, "wait": wait if wait is not None else seconds + 10,
    }
    return [command.format(**values) for command in CAPTURE_COMMANDS]


def _new_capture(device, spec, name, number, job):
    return {
        "device": device, "spec": spec, "name": name, "number": number, "job": job,
        "pid": None, "enabled": False, "collected": False, "begun": False, "start_attempted": False,
        "started_at": None,
        "result": {"packets": 0, "lines": [], "truncated": False, "started": False, "support": "not-needed"},
    }


def _capture_error(state, message):
    result = state["result"]
    error = _scrub(str(message))[:300]
    if error and error not in result.get("error", ""):
        result["error"] = (result.get("error", "") + "; " + error).strip("; ")[:400]


def _support_kind(answer, iface):
    """Classify only the exact EnableTCPDumpSupport sentences; an empty or failed answer never starts tcpdump."""
    text = str(answer or "").replace("\r", "")
    sentinel = re.escape(iface)
    if re.search(r"(?m)^tcpdump support enabled on interface %s$" % sentinel, text):
        return "enabled"
    if re.search(r"(?m)^tcpdump support disabled on interface %s$" % sentinel, text):
        return "disabled"
    if re.search(r"(?m)^%s is Linux Native interface, tcpdump is supported by default$" % sentinel, text):
        return "native"
    if re.search(r"(?m)^This command is not supported on this platform$", text):
        return "unsupported-platform"
    return "failed"


def _start_capture(state):
    """Enable support only for an Infiot gateway, then start in the background and parse its fresh pid marker."""
    if state["begun"] or state["collected"]:
        return state["result"]
    state["begun"] = True
    device, spec, result = state["device"], state["spec"], state["result"]
    try:
        commands = _capture_commands(spec, state["job"], state["number"])
        if getattr(device, "type", "") == "InfiotRouter":
            kind = _support_kind(_exec(device, commands[0]), spec["iface"])
            if kind == "enabled":
                state["enabled"] = True
            elif kind == "native":
                result["support"] = "native"
            elif kind == "unsupported-platform":
                result["support"] = "not-needed"
            else:
                _capture_error(state, "tcpdump support was not enabled on %s" % spec["iface"])
                return result
        state["start_attempted"] = True
        answer = _root(device, commands[1], 15)
        match = re.search(r"(?m)^__ILAI_STARTED__ ([1-9][0-9]*)$", answer.replace("\r", ""))
        if not match:
            _capture_error(state, "tcpdump did not return its started pid marker")
            return result
        state["pid"] = int(match.group(1))
        state["started_at"] = time.time()
        result["started"] = True
    except Exception as error:
        _capture_error(state, "capture start: %s" % _private_error(error))
    return result


def _collect_capture(state):
    """Collection and support restoration are the capture's finally path, including a trigger exception."""
    if state["collected"]:
        return state["result"]
    state["collected"] = True
    device, spec, result = state["device"], state["spec"], state["result"]
    commands = None
    try:
        if result["started"]:
            remaining = max(0, int(spec["seconds"] - (time.time() - state["started_at"])))
            commands = _capture_commands(spec, state["job"], state["number"], pid=state["pid"], wait=remaining + 10)
            try:
                waited = _root(device, commands[2], remaining + 15).replace("\r", "")
                if not re.search(r"(?m)^__ILAI_DONE__$", waited):
                    _capture_error(state, "tcpdump did not confirm that collection could start")
            except Exception as error:
                _capture_error(state, "capture wait: %s" % _private_error(error))
            try:
                read = _root(device, commands[3], 60).replace("\r", "")
                match = re.search(r"(?s)^(.*)\n?__ILAI_DONE__\s*$", read)
                if not match:
                    _capture_error(state, "tcpdump's packet text had no completion marker")
                else:
                    # (only tcpdump's own packet lines: an echoed command or a stray notice is not a packet)
                    raw = [line for line in match.group(1).splitlines() if CAPTURE_LINE.match(line)]
                    lines = [_redact(line)[:300] for line in raw[:200]]
                    result["lines"] = lines
                    result["truncated"] = len(raw) > 200 or any(len(line) > 300 for line in raw)
            except Exception as error:
                _capture_error(state, "capture read: %s" % _private_error(error))
            try:
                counted = _root(device, commands[4], 60).replace("\r", "")
                match = re.search(r"(?m)^__ILAI_DONE__[ \t]+([0-9]+)$", counted)
                if not match:
                    _capture_error(state, "tcpdump's packet count had no completion marker")
                else:
                    result["packets"] = min(2000, int(match.group(1)))
                    if result["packets"] > len(result["lines"]):
                        result["truncated"] = True
            except Exception as error:
                _capture_error(state, "capture count: %s" % _private_error(error))
        if state["start_attempted"]:
            if commands is None:
                commands = _capture_commands(spec, state["job"], state["number"])
            try:
                _exec(device, commands[5])
                absent = _root(device, commands[6])
                if not re.search(r"(?m)^__ILAI_ABSENT__$", absent.replace("\r", "")):
                    _capture_error(state, "the pcap file was not proved absent after removal")
            except Exception as error:
                _capture_error(state, "capture removal: %s" % _private_error(error))
    finally:
        if state["enabled"]:
            if commands is None:
                commands = _capture_commands(spec, state["job"], state["number"])
            for _attempt in range(3):
                try:
                    if _support_kind(_exec(device, commands[7]), spec["iface"]) == "disabled":
                        result["support"] = "enabled-and-disabled"
                        break
                    _capture_error(state, "tcpdump support disable was not confirmed")
                except Exception as error:
                    _capture_error(state, "capture disable: %s" % _private_error(error))
            if result["support"] != "enabled-and-disabled":
                result["support"] = "left-enabled"
    return result


_CAPTURE_BYTES = 10_000_000
_CAPTURE_TOTAL = 50_000_000
_CORE_BYTES = 500_000_000
_PRIVATE_DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
_PRIVATE_IFACE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}")


def _capture_v2_tokens(value):
    if not isinstance(value, str) or not re.fullmatch(r"[ A-Za-z0-9./:()-]{1,%d}" % FILTER_CHARS, value):
        raise ValueError("capture.filter must contain at most %d plain characters" % FILTER_CHARS)
    tokens = re.findall(r"[()]|[^ ()]+", value)
    if not 1 <= len(tokens) <= FILTER_TOKENS:
        raise ValueError("capture.filter needs 1 to %d tokens" % FILTER_TOKENS)
    at, groups, term = 0, 0, True
    while at < len(tokens):
        token = tokens[at]
        at += 1
        if not term:
            if token == ")" and groups:
                groups -= 1
            elif token in ("and", "or"):
                term = True
            else:
                raise ValueError("capture.filter needs and/or or a matching closing parenthesis")
            continue
        if token == "not":
            continue
        if token == "(":
            groups += 1
            continue
        following = tokens[at] if at < len(tokens) else ""
        if token == "vlan" and following in ("", ")", "and", "or"):
            pass
        elif token == "vlan" and following.isdigit() and int(following) <= 4095:
            at += 1
        elif token == "portrange" and re.fullmatch(r"[0-9]+-[0-9]+", following):
            low, high = map(int, following.split("-"))
            if not 1 <= low <= high <= 65535:
                raise ValueError("capture.filter needs an ordered port range")
            at += 1
        elif token in ("host", "net", "port", "proto") and _capture_filter_problem(token + " " + following) is None:
            at += 1
        else:
            raise ValueError("capture.filter has an unknown term or invalid value")
        term = False
    if term or groups:
        raise ValueError("capture.filter has an incomplete expression")
    return tokens


def _v2_captures(recipe):
    if (not isinstance(recipe, dict) or recipe.get("id") != "lab-capture"
            or set(recipe) - {"id", "devices", "observe", "setup", "tenant_labels", "preconditions", "trigger",
                              "baseline_fail", "candidate_pass", "cleanup"}
            or any(recipe.get(key, []) != [] for key in ("setup", "tenant_labels", "preconditions", "trigger",
                                                        "baseline_fail", "candidate_pass", "cleanup"))):
        raise ValueError("capture v2 requires a standalone capture recipe")
    roles, items = recipe.get("devices"), recipe.get("observe")
    if (not isinstance(roles, dict) or not 1 <= len(roles) <= CAPTURES or not isinstance(items, list)
            or not 1 <= len(items) <= CAPTURES or any(not isinstance(d, str) or not _PRIVATE_DEVICE.fullmatch(d)
                                               for d in roles.values())):
        raise ValueError("capture v2 needs one to %d named gateway captures" % CAPTURES)
    specs = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"name", "capture"}:
            raise ValueError("capture v2 needs named typed observations")
        name, value = _private_check_evidence_name(item["name"]), item["capture"]
        if not _PRIVATE_DEVICE.fullmatch(name) or name in specs:
            raise ValueError("capture v2 needs distinct plain names")
        if not isinstance(value, dict) or set(value) - {"dev", "iface", "filter", "seconds", "count", "when", "pcap"}:
            raise ValueError("capture v2 has an unknown field")
        dev, iface = value.get("dev"), value.get("iface")
        if not _known(dev, roles) or not isinstance(iface, str) or not _PRIVATE_IFACE.fullmatch(iface):
            raise ValueError("capture v2 needs a known gateway role and a Linux interface name")
        if value.get("when", "now") != "now":
            raise ValueError("capture v2 standalone captures start immediately")
        seconds, count = value.get("seconds", 30), value.get("count", 500)
        if type(seconds) is not int or not 1 <= seconds <= 300 or type(count) is not int or not 1 <= count <= 2000:
            raise ValueError("capture v2 needs 1 to 300 seconds and 1 to 2000 packets")
        mode = value.get("pcap", "headers")
        if mode not in ("headers", "payload"):
            raise ValueError("capture v2 pcap must be headers or payload")
        if mode == "payload" and os.environ.get("ILAI_REPRO_CAPTURE_PAYLOAD") != "1":
            raise ValueError("packet payload needs an approved session")
        specs[name] = {"device": roles[dev], "iface": iface, "seconds": seconds, "count": count,
                       "tokens": _capture_v2_tokens(value.get("filter")), "pcap": mode}
    if sum(spec["seconds"] for spec in specs.values()) > CAPTURE_SECONDS:
        raise ValueError("capture v2 allows %d seconds total" % CAPTURE_SECONDS)
    return specs


_SFTP_SETUP_SECONDS = 15
_PRIVATE_HOST_KEY_SECONDS = 10  # (QE's key read: at most this, and never past the end of what asked for it)
# What a verified SSH session that did not complete publishes: one of these fixed tokens, the stage it stopped at.
# A generic (non-gateway) device's own read adds two: `host key unreadable` (its answer came back but held no parseable
# key set) and `cleanup unconfirmed` (a good read dropped because its cleanup could not be confirmed).
_PRIVATE_SSH_STAGES = ("host key unknown", "host key changed", "authentication failed", "timed out", "unreachable",
                       "no QE SSH details", "sftp unavailable", "ssh negotiation failed", "host key unreadable",
                       "cleanup unconfirmed")
# The gateway's own sshd host keys, read with this one fixed command through QE's already-open session (threat model T8:
# QE's ordinary connection path is the trust level these testbeds have): `<type> <base64>` per key, the comment cut,
# then a fixed end marker the answer must end with. QE strips any ^ or C from both ends of every answer
# (infiot_connection.py:411): without the marker, a key ending the answer (an unpadded ed25519 key ends in C one time in
# 64) would lose its last character, and a cut-short answer would look complete.
_PRIVATE_HOST_KEY_END = "ILAI-END"
_PRIVATE_HOST_KEY_READ = ("cut -d ' ' -f 1,2 /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub"
                          " /etc/ssh/ssh_host_rsa_key.pub 2>/dev/null;echo " + _PRIVATE_HOST_KEY_END)
# Generic reads must not pin a subset when a present file cannot be read.  Absent key types are fine; a failed cut is not.
_PRIVATE_GENERIC_HOST_KEY_READ = (
    "ok=1;for f in /etc/ssh/ssh_host_ed25519_key.pub /etc/ssh/ssh_host_ecdsa_key.pub /etc/ssh/ssh_host_rsa_key.pub;"
    "do if test -e \"$f\";then cut -d ' ' -f 1,2 \"$f\" 2>/dev/null||ok=0;fi;done;"
    "test \"$ok\" = 1&&echo " + _PRIVATE_HOST_KEY_END)
_PRIVATE_HOST_KEY_LINE = re.compile(r"(ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521)|ssh-rsa) ([A-Za-z0-9+/]{16,2800}={0,2})")
# paramiko's host key algorithms and the key type each one's key has (an rsa key signs as rsa-sha2-512/256 or ssh-rsa)
_PRIVATE_HOST_KEY_ALGORITHMS = {"ssh-ed25519": "ssh-ed25519", "ecdsa-sha2-nistp256": "ecdsa-sha2-nistp256",
                                "ecdsa-sha2-nistp384": "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521": "ecdsa-sha2-nistp521",
                                "rsa-sha2-512": "ssh-rsa", "rsa-sha2-256": "ssh-rsa", "ssh-rsa": "ssh-rsa"}
# This phase's verified SSH sessions: each gateway's host key fingerprints as its first session learned them (a later
# different set is a changed key); in undo-write and check-write, the sets the source's private receipt recorded
# ("expected": every session must find the same); the gateways whose last session was refused (name -> its refusal),
# cleared when a later session to the same gateway opens; every changed-key conflict met ("changed"); and what each
# gateway's one key read gave (R20-1 fix 9: "read", its keys or None: QE's handle is used once a phase for it).
# (NEW P1: "compare_proved" says this phase compares the record with the keys the ENDPOINT presents -- the light read,
# whose record a snapshot made from exactly those -- and "proved" is that proof, once a gateway a phase.)
# (`unproved`: NEW P0, how many of this phase's peer probes returned without their transport proved CLOSED. A probe is
# a session the runner opened, so a phase whose teardown ledger is read by its receipt -- the light read's -- must know
# about it: QE's own sessions closing proves nothing about a transport still being dialled.)
_private_ssh_phase = {"learned": {}, "expected": None, "refused": {}, "changed": [], "read": {}, "handles": {},
                      "deferred": set(), "proved": {}, "compare_proved": False, "unproved": 0}
_PRIVATE_HOST_KEY_PRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")


def _private_ssh_reset():
    """Each phase learns the keys afresh: a Lab restore may re-create the gateways between leases. (And the docker
    devices' containers with them: _private_docker_reset.)"""
    _private_ssh_phase.update(learned={}, expected=None, refused={}, changed=[], read={}, handles={}, deferred=set(),
                              proved={}, compare_proved=False, unproved=0)
    _private_docker_reset()


def _private_ssh_recorded():
    """{gateway: [SHA256 fingerprints]} this phase's sessions learned, for its private recovery record only."""
    return {name: list(prints) for name, prints in sorted(_private_ssh_phase["learned"].items())}


def _private_ssh_expect(source, gateways, deadline=None, connections=None):
    """undo-write and check-write, before any inverse or read-back: every gateway of the scope must have the host keys
    the source's private receipt recorded, read again through QE's open session. Keys are never learned afresh here. A
    record without them (an earlier runner 19's, from before host key pinning) refuses: its gateways cannot be verified.
    A scope gateway it recorded none for, or a recorded one QE has no open session to, refuses as unknown; a different
    set refuses as changed (and quarantines). Every later session of the phase must find the same set."""
    recorded = source.get("host_keys")
    if not isinstance(recorded, dict):
        raise _RunnerRefusal("HOST_KEYS_UNRECORDED", "the source's private receipt records no gateway host keys: it is a "
                             "runner 19 record from before host key pinning, so its gateways cannot be verified and no "
                             "inverse is sent; keep the lease quarantined for the operator's repair")
    expected = {}
    for name, prints in recorded.items():
        if (isinstance(prints, list) and 1 <= len(prints) <= 3
                and all(isinstance(p, str) and _PRIVATE_HOST_KEY_PRINT.fullmatch(p) for p in prints)):
            expected[name] = sorted(prints)
    _private_ssh_phase["expected"] = expected
    if set(expected) - set(gateways):
        error = _RunnerRefusal("VERIFIED_SSH_UNAVAILABLE", "a gateway the source's private receipt recorded host keys "
                               "for is not in this testbed; no inverse is sent")
        error.stage = "host key unknown"
        raise error
    for name in sorted(gateways):
        if name not in expected:
            raise _private_ssh_refusal(gateways[name], "host key unknown")
        connection = None if connections is None else connections[name]
        _private_ssh_pinned(gateways[name], deadline, connection)  # (the same resolved connection the guard validated)
        # `deadline`: time.monotonic()'s end of the phase, which no read outlives.


def _private_ssh_changed():
    """Raise this phase's first changed host key again: one a caller kept as an unreadable gateway still quarantines."""
    if _private_ssh_phase["changed"]:
        raise _private_ssh_phase["changed"][0]


def _private_key_handle(conn):
    """The handle of QE's open pool (InfiotConnection.ssh_handles) the key read uses, its only use (R20-1 fix 9): the
    first free one, marked busy as QE's get_free_handle does (infiot_connection.py:313-326) and taken out of the pool at
    once, so that no QE call ever has it again. None when QE has none free (nothing is taken)."""
    handles = getattr(conn, "ssh_handles", None)
    if not isinstance(handles, list):
        return None
    for handle in list(handles):
        if getattr(handle, "free", False) is True and callable(getattr(handle, "execute", None)):
            handle.free = False
            handles.remove(handle)
            return handle
    return None


_PRIVATE_KEY_CLOSE_SECONDS = 5  # (the key read's disconnect: at most this, and never past the end of what asked for the read)


def _private_key_disconnect(handle, name, deadline=None):
    """The key read's handle, ended for good once it has been used, whatever its read gave: its unicon disconnect (or its
    spawn's close), inside the deadline (R20-1 fix 10 T5): in a worker of its own, waited for at most
    _PRIVATE_KEY_CLOSE_SECONDS and never past `deadline` (time.monotonic()), and abandoned there. What it gave is recorded
    (this phase's "handles": `closed`, `eof` when unicon's spawn was already at EOF, `failed`, `timed out`, or
    `interrupted` when a stop came while it waited: recorded in a finally, R20-1 fix 11 U5), never swallowed: a close
    that did not end so is a cleanup line of the phase (_private_key_handles_note). The handle is gone either way: it left QE's pool when it was taken, and the runner never touches it again.

    (U8) A stop that lands in the reconnect assignment below -- an `InterruptedError` IS an `OSError`, so a bare
    `suppress(Exception)` swallowed it -- is held until the handle has been closed and is then raised: the read never
    goes on to pin keys, and no session is opened on them."""
    stopped = None
    try:
        handle.reconnect = False
    except (InterruptedError, KeyboardInterrupt, SystemExit) as error:
        stopped = error  # (the phase's stop, never the handle's: raised once the handle is closed)
    except Exception:
        pass
    outcome = []

    def close():
        try:
            if callable(getattr(handle, "disconnect", None)):
                handle.disconnect()
            else:
                handle.spawn.close()
            outcome.append("closed")
        except BaseException as error:  # (pexpect's EOF, or Python's: the spawn was at its end already)
            outcome.append("eof" if any(kind.__name__ in ("EOF", "EOFError") for kind in type(error).__mro__) else "failed")

    limit = _PRIVATE_KEY_CLOSE_SECONDS
    if deadline is not None:
        limit = max(0.0, min(limit, deadline - time.monotonic()))
    ended = "timed out"
    try:
        worker = threading.Thread(target=close, name="ilai-qe-key-close", daemon=True)
        worker.start()
        worker.join(limit)
    except BaseException:  # (a stop while it waits: R20-1 fix 11 U5, recorded all the same, and the stop goes on)
        ended = "interrupted"
        raise
    finally:
        _private_ssh_phase["handles"][name] = {"state": "gone", "close": outcome[0] if outcome and ended != "interrupted" else ended}
    if stopped is not None:
        raise stopped


def _private_cleanup_marker(name, attempt):
    """The stable prefix of one private key-read attempt's masked cleanup line, so a later render replaces it."""
    return "cleanup: ILAI: %s: private key-read session cleanup (attempt %s)" % (_private_known_secrets(name), attempt)


def _private_cleanup_line(name, row):
    """One private key-read attempt's masked cleanup line, or None once it ended cleanly."""
    if row["close"] == "pending":
        return "%s is under way (%s)" % (_private_cleanup_marker(name, row.get("attempt")), row["state"])
    if row["close"] in ("closed", "eof"):
        return None
    return "%s did not complete (%s, %s)" % (_private_cleanup_marker(name, row.get("attempt")), row["state"],
                                              row["close"])


def _private_cleanup_record(result, name, row):
    """One masked line per attempt, by attempt id: the current state replaces this attempt's earlier line."""
    marker = _private_cleanup_marker(name, row.get("attempt"))
    result["errors"] = [error for error in result["errors"] if not error.startswith(marker)]
    line = _private_cleanup_line(name, row)
    if line is not None and line not in result["errors"]:
        result["errors"].append(line)


def _private_cleanup_publish(name, row):
    """Publish a private attempt's masked status into the running phase now, so a phase killed during rollback keeps it."""
    result = _PRIVATE_PHASE_RESULT["result"]
    if result is None:
        return
    _private_cleanup_record(result, name, row)
    with contextlib.suppress(Exception):
        _write(result)


def _private_key_handles_note(result, *, wait=True):
    """Record failed key-read cleanup without exposing an endpoint. Each private attempt renders one masked line,
    replaced by attempt id as it finishes; a private post-deadline reaper gets its bounded windows first."""
    for name, row in sorted(_private_ssh_phase["handles"].items()):
        if row.get("private"):
            done = row.get("done")
            if wait and row["close"] == "pending" and done is not None:
                done.wait(2 * _PRIVATE_GENERIC_CLEANUP_SECONDS)  # initial/KILL window plus the fresh final reap window
            _private_cleanup_record(result, name, row)
        elif row["close"] not in ("closed", "eof"):
            line = ("cleanup: ILAI: %s: QE's handle of the key read did not close (%s); it is out of QE's pool and never "
                    "used again" % (_private_known_secrets(name), row["close"]))
            if line not in result["errors"]:
                result["errors"].append(line)


def _private_generic_device(device, conn):
    """Whether this is QE's ordinary Linux path, not a gateway's already-selected Infiot pool.

    A device-level connected flag is deliberately not used: pyATS can report one without a pool.  The explicit type
    check also covers QE LinuxDevice versions which initialize conn=None, while the no-conn form covers the others.
    """
    kind, role = getattr(device, "type", None), getattr(device, "role", None)
    if (kind == "InfiotRouter" or role in ("spoke", "hub", "controller", "mthub", "spokes", "hubs")
            or hasattr(device, "verify_inf_config_json")):
        return False
    if kind is not None or hasattr(device, "connectionmgr"):
        return True
    if conn is not None and isinstance(getattr(conn, "ssh_handles", None), list):
        return False
    return not hasattr(device, "conn") and callable(getattr(device, "connect", None))


def _private_generic_connection(device, create=False):
    """Resolve QE's default alias without connecting; an empty manager is instantiated with no constructor kwargs."""
    conn = getattr(device, "conn", None)
    if conn is not None:
        return conn
    manager = getattr(device, "connectionmgr", None)
    connections = getattr(manager, "connections", None)
    get = getattr(connections, "get", None)
    if not callable(get):
        return None
    alias = getattr(manager, "default_alias", None) or "default"
    conn = get(alias)
    if conn is None and alias != "default":
        conn = get("default")
    if conn is None and create:
        instantiate = getattr(manager, "instantiate", None)
        if not callable(instantiate):
            return None
        made = instantiate(alias=alias)  # pyATS constructor only: connect is a separate, explicit call below.
        conn = get(alias)
        if conn is None and alias != "default":
            conn = get("default")
        if conn is None:
            conn = made
    return conn


def _private_session_connection(device):
    """Resolve once for endpoint validation, the key read and Paramiko; never use device.connect's bootstrap."""
    conn = getattr(device, "conn", None)
    return _private_generic_connection(device, create=True) if _private_generic_device(device, conn) else conn


_PRIVATE_GENERIC_DISCONNECT_SECONDS = 10  # unicon's own goodbye needs a few seconds on a console session
_PRIVATE_GENERIC_READ_SECONDS = 60  # a session this runner opens itself: the login, the one command and its close
_PRIVATE_GENERIC_CLEANUP_SECONDS = 1  # each post-refusal TERM/KILL/reap window's hard bound
_PRIVATE_GENERIC_ATTEMPT = {"next": 0}  # each private key-read cleanup attempt's id (one masked line per attempt)
_PRIVATE_PHASE_RESULT = {"result": None}  # the running phase's result, so a pre-launch handoff can publish its line
_PRIVATE_GENERIC_LOG = {"lock": threading.Lock(), "depth": 0, "previous": 0}


def _private_generic_log_enter():
    """Share one suppression scope across overlapping private adapters, restoring only after the last exits."""
    with _PRIVATE_GENERIC_LOG["lock"]:
        if _PRIVATE_GENERIC_LOG["depth"] == 0:
            _PRIVATE_GENERIC_LOG["previous"] = logging.root.manager.disable
            logging.disable(sys.maxsize)
        _PRIVATE_GENERIC_LOG["depth"] += 1


def _private_generic_log_exit():
    with _PRIVATE_GENERIC_LOG["lock"]:
        _PRIVATE_GENERIC_LOG["depth"] -= 1
        if _PRIVATE_GENERIC_LOG["depth"] == 0:
            logging.disable(_PRIVATE_GENERIC_LOG["previous"])


class _PrivateStage(Exception):
    """A generic device's read that did not complete, named by its stage token alone: never an adapter's text."""

    def __init__(self, stage):
        super().__init__(stage)
        self.stage = stage


def _private_generic_stage(error):
    """The stage token of a generic connect/read failure, from the exception's class alone (never its text): a refused
    login, a timeout, or a session that could not be established."""
    names = {kind.__name__ for kind in type(error).__mro__}
    if names & {"AuthenticationException", "AuthenticationError"}:
        return "authentication failed"
    if names & {"TimeoutError", "Timeout", "timeout", "ReadTimeout", "ConnectTimeout"}:
        return "timed out"
    if names & {"OSError", "IOError", "EOFError", "ConnectionError", "ConnectionRefusedError",
                "ConnectionResetError", "SSHException", "SpawnInitError"}:
        return "unreachable"
    return "ssh negotiation failed"


class _PrivateGenericAdapter:
    """One private Unicon session; cancellation kills its child and one owner closes and reaps it."""

    def __init__(self, device, conn, deadline):
        from unicon import Connection

        details = _private_ssh_details(device, conn)
        via = getattr(conn, "via", None) or device.connections["defaults"]["via"]
        selected = device.connections[via]
        command = "%s %s -p %s " % (selected["protocol"], details["ip"], details["port"])
        if selected.get("ssh_options"):
            command += selected["ssh_options"]
        self.cancelled = threading.Event()
        self.handoff = threading.Event()  # the caller's explicit handoff decision: no device I/O before it
        self.close_lock = threading.Lock()
        self.close_started = self.close_finished = self.closed = self.reaped = self.pty_closed = False
        self.connected = self.abort = False
        self.deadline = deadline
        self.handle = Connection(hostname=str(device.name), start=[command], credentials=selected["credentials"],
                                 os=getattr(device, "os", "linux"), learn_hostname=True,
                                 connection_timeout=max(0.001, deadline - time.monotonic()), reconnect=False,
                                 prompt_recovery=False)
        # `learn_hostname=True` is QE's own value (infiot_connection.py:125): a generic box's prompt is not its device
        # name (`infiot@dev-vm-reg-04-client1-hub1:~$` for `client1hub1`), so a pattern built from the name never
        # matches and the session never comes up. Nothing else of QE's connection path is taken: still this runner's own
        # session, still no InfiotConnection.connect() (no sudoer or package bootstrap).
        # Deployed Unicon 25.4's pty_backend.Spawn launches a child at construction and exposes pid/close, not
        # pexpect's kill/isalive/wait. Its close uses these two settings, os.kill and os.waitpid.
        self.handle.settings.GRACEFUL_DISCONNECT_WAIT_SEC = 0
        self.handle.settings.POST_DISCONNECT_WAIT_SEC = 0
        self.spawn = self.handle.spawn
        self.child_pid = getattr(self.spawn, "pid", None)
        self.pidfd = None
        self.stop = None
        pidfd_open = getattr(os, "pidfd_open", None)
        if (isinstance(self.child_pid, int) and self.child_pid > 0 and callable(pidfd_open)
                and callable(getattr(signal, "pidfd_send_signal", None))):
            try:
                # Hold a stop until the fd is owned; the tracked pre-launch cleanup handoff precedes propagation.
                with _stop_deferred():
                    self.pidfd = pidfd_open(self.child_pid)  # stable across early reap and numeric PID reuse
            except InterruptedError as error:
                self.stop = error  # this call owns the stop: raised after the tracked cleanup-ownership handoff
            except OSError:
                pass  # the fallback below observes immediately before every numeric signal
        if self.stop is None and _STOP_DEFERRED["pending"]:
            # An outer deferred scope owns this pending stop: it raises at its own exit. Do not connect, do not clear it.
            self.abort = True

    def connect(self):
        if self.cancelled.is_set():
            raise TimeoutError()
        self.handle.connect()  # one Unicon session, no InfiotConnection pool or retry loop
        self.connected = True  # a handle that never connected is never asked for a graceful disconnect
        if self.cancelled.is_set():
            raise TimeoutError()

    def execute(self, deadline):
        if self.cancelled.is_set():
            raise TimeoutError()
        return self.handle.execute(_PRIVATE_GENERIC_HOST_KEY_READ, timeout=max(0.0, deadline - time.monotonic()))

    def _signal(self, sig):
        """Signal the stable pidfd; without one, observe immediately before each numeric signal."""
        pid = self.child_pid
        if not isinstance(pid, int) or pid <= 0:
            return False
        with self.close_lock:
            if self.closed or self.close_finished:
                return True
            fd = self.pidfd
            if fd is not None:
                send = getattr(signal, "pidfd_send_signal", None)
                if callable(send):
                    try:
                        send(fd, sig)  # can name only the original child, never a process which reused its numeric PID
                    except InterruptedError:
                        raise
                    except ProcessLookupError:
                        pass  # the original exited; the reap pass still collects or observes its zombie
                    except OSError:
                        return False
                    return True
        try:
            waited, _ = os.waitpid(pid, os.WNOHANG)
            if waited == pid:
                self.reaped = True
                return True
        except InterruptedError:
            raise
        except ChildProcessError:
            self.reaped = True  # Unicon already reaped it: ECHILD suppresses the numeric signal
            return True
        except OSError:
            return False
        try:
            os.kill(pid, sig)
        except InterruptedError:
            raise
        except ProcessLookupError:
            pass  # ESRCH is done signalling; the next waitpid pass collects or observes the exit
        except OSError:
            return False
        return True

    def _close_pidfd(self):
        """Close the stable handle once and forbid every later cancel, even when PTY cleanup failed."""
        with self.close_lock:
            fd = self.pidfd
            self.pidfd = None
            self.close_finished = True
        if fd is not None:
            try:
                os.close(fd)
            except InterruptedError:
                raise
            except OSError:
                pass

    def _reap(self, deadline):
        """Bound TERM/KILL and reap through Unicon's real child pid; KILL starts a fresh bounded reap window."""
        pid = self.child_pid
        if self.reaped:
            return True
        if not isinstance(pid, int) or pid <= 0:
            return False
        now = time.monotonic()
        kill_at = now if self.cancelled.is_set() else now + min(0.05, max(0.0, deadline - now) / 2)
        term_sent = kill_sent = False
        while True:
            try:
                waited, _ = os.waitpid(pid, os.WNOHANG)  # nonblocking; also collects a child which already exited
                if waited == pid:
                    self.reaped = True
                    return True
            except InterruptedError:
                raise
            except ChildProcessError:
                self.reaped = True
                return True  # Unicon's disconnect/close already collected this exact child
            except OSError:
                return False
            now = time.monotonic()
            if now >= deadline:
                return False
            if not term_sent:
                if not self._signal(signal.SIGTERM):
                    return False
                term_sent = True
                if self.reaped:
                    return True
            if now >= kill_at and not kill_sent:
                if not self._signal(signal.SIGKILL):
                    return False
                kill_sent = True
                deadline = time.monotonic() + _PRIVATE_GENERIC_CLEANUP_SECONDS
                if self.reaped:
                    return True
            time.sleep(min(0.01, max(0.0, deadline - time.monotonic())))

    def _bounded_disconnect(self, disconnect, seconds=None):
        """Unicon's graceful disconnect inside its own bound: a disconnect which never returns must not hold this owner's
        reap, PTY close, pidfd close and logging release past the deadline. True only when it ended cleanly."""
        outcome = []
        finished = threading.Event()

        def run():
            try:
                disconnect()
                outcome.append(True)
            except InterruptedError as error:
                outcome.append(error)
            except BaseException:
                outcome.append(False)
            finally:
                finished.set()

        limit = max(0.0, min(_PRIVATE_GENERIC_CLEANUP_SECONDS if seconds is None else seconds,
                             self.deadline - time.monotonic()))
        try:
            worker = threading.Thread(target=run, name="ilai-qe-private-disconnect", daemon=True)
            worker.start()
        except BaseException:
            return False
        finished.wait(limit)
        if outcome and isinstance(outcome[0], InterruptedError):
            raise outcome[0]
        return bool(outcome and outcome[0] is True)

    def _close_pty(self):
        """Bounded PTY teardown, separate from reap and pidfd close: never blocks in waitpid on a live child."""
        confirmed = False
        close = getattr(self.spawn, "close", None)
        if self.reaped and callable(close):
            try:
                close()  # the child is collected, so Unicon's close cannot block in waitpid
                confirmed = True
            except InterruptedError:
                raise
            except BaseException:
                confirmed = False  # a close error is a failed cleanup, never hidden
        fd = getattr(self.spawn, "fd", None)
        if isinstance(fd, int) and fd >= 0:
            try:
                os.close(fd)  # release the descriptor without waiting, whether or not Unicon's close confirmed
            except InterruptedError:
                raise
            except OSError:
                pass
            with contextlib.suppress(BaseException):
                self.spawn.fd = None
            return confirmed or not self.reaped
        return confirmed

    def close(self, *, orderly_disconnect=None):
        """The one cleanup owner keeps TERM/KILL/reap and exactly-one PTY close responsibility after cancellation."""
        with self.close_lock:
            if self.close_started:
                return self.closed
            self.close_started = True
        if orderly_disconnect is None:
            orderly_disconnect = self.connected  # a handle that never connected is never gracefully disconnected
        try:
            orderly = False
            if orderly_disconnect:
                disconnect = getattr(self.handle, "disconnect", None)
                if callable(disconnect):
                    orderly = self._bounded_disconnect(disconnect, _PRIVATE_GENERIC_DISCONNECT_SECONDS)
            # The caller's deadline decides only the refusal. If it expired while disconnect was stuck, this worker
            # becomes the small bounded background reaper, never silently abandoning a child at that old deadline.
            now = time.monotonic()
            cleanup_end = self.deadline
            if self.cancelled.is_set() or now >= self.deadline:
                cleanup_end = now + _PRIVATE_GENERIC_CLEANUP_SECONDS
            reaped = self._reap(cleanup_end)
            if not reaped:
                # A child still alive after its own window is killed, and a fresh window collects it: a finished cleanup
                # must not be impossible to confirm.
                self._signal(signal.SIGKILL)
                reaped = self._reap(time.monotonic() + _PRIVATE_GENERIC_CLEANUP_SECONDS)
            pty_closed = orderly or self._close_pty()
            self.reaped, self.pty_closed = reaped, pty_closed
            # (a session whose own close the adapter confirmed, on a handle that exposes no child pid for us to watch,
            # has no reap we could do: unicon owns that child and its disconnect returned cleanly)
            owned_by_adapter = orderly and not (isinstance(self.child_pid, int) and self.child_pid > 0)
            cleaned = pty_closed and (reaped or owned_by_adapter)
            with self.close_lock:
                self.closed = cleaned
            return cleaned
        finally:
            self._close_pidfd()

    def cancel(self):
        """Interrupt through the stable pidfd, or a waitpid-rechecked fallback; never signal after cleanup finishes."""
        with self.close_lock:
            if self.closed or self.close_finished:
                return
            self.cancelled.set()
        self._signal(signal.SIGKILL)


def _private_generic_host_keys(device, deadline=None, conn=None):
    """Read generic keys through one private, single-handle Unicon session owned by one worker.

    No manager connection, pool, reconnect or prompt recovery is involved. The caller's deadline bounds connect/read and
    decides the refusal; Unicon's disconnect wait is off. A pre-launch handoff decision gates the worker's device I/O:
    a stop this call owns is raised after the handoff, and a stop an outer deferred scope owns is left to that scope,
    with no I/O and no refusal. The caller signals a stable pidfd (or a fallback rechecked by waitpid immediately before
    the numeric signal), while the same worker retains bounded TERM/KILL/reap and exactly-one PTY-close responsibility in
    the background. PTY teardown is bounded separately from reap and pidfd close, and a handle which never connected is
    never gracefully disconnected. KILL and the final reap each get a fresh window. Only confirmed on-time cleanup
    returns and caches a parsed key set, so a late read never populates this phase's cache or leaves a handle for QE to
    reuse. A cleanup which exceeds its own hard bound is named by the phase's masked cleanup note, one line per attempt
    (published at the handoff and replaced by attempt id as it finishes). Diagnostic suppression belongs to the same
    worker lifetime and is shared by
    overlapping adapters, which restore the original logging state only after the last one exits.
    """
    name = str(device.name)
    _private_ssh_phase["read"][name] = None
    if conn is None:
        return None
    end = time.monotonic() + _PRIVATE_GENERIC_READ_SECONDS
    if deadline is not None:
        end = min(end, deadline)
    if time.monotonic() >= end:
        return None

    _private_generic_log_enter()
    try:
        adapter = _PrivateGenericAdapter(device, conn, end)
    except InterruptedError:
        _private_generic_log_exit()
        raise
    except Exception:
        _private_generic_log_exit()
        return None
    done = threading.Event()
    cleanup_done = threading.Event()
    _PRIVATE_GENERIC_ATTEMPT["next"] += 1
    # Publish before any pre-launch handoff: even a failed close leaves a tracked row for the phase's masked note.
    cleanup_row = {"state": "pre-launch" if (adapter.stop is not None or adapter.abort) else "cleaning",
                   "close": "pending", "private": True, "done": cleanup_done,
                   "attempt": _PRIVATE_GENERIC_ATTEMPT["next"]}
    _private_ssh_phase["handles"][name] = cleanup_row
    answers = [(True, None)]
    scope_lock = threading.Lock()
    scope_released = False

    def release_scope():
        """Exactly one owner releases this attempt, even if start launched its worker and then raised SIGTERM."""
        nonlocal scope_released
        with scope_lock:
            if scope_released:
                return
            scope_released = True
        _private_generic_log_exit()

    def finish_cleanup(cleaned):
        cleanup_row.update(state="gone" if cleaned else ("reaped" if adapter.reaped else "running"),
                           close="closed" if cleaned else "failed")
        release_scope()
        cleanup_done.set()  # the phase note sees the final state only after suppression was restored exactly once

    def work():
        keys = None
        cleaned = False
        try:
            try:
                # Never do device I/O before the caller's explicit handoff decision: a decision which never arrives (a
                # stop raised between launch and the handoff) means no device call either, never a late Unicon login.
                if not adapter.handoff.wait(_PRIVATE_GENERIC_READ_SECONDS + 2 * _PRIVATE_GENERIC_CLEANUP_SECONDS):
                    adapter.abort = True
                if adapter.stop is None and not adapter.abort:
                    adapter.connect()
                    if time.monotonic() >= end:
                        raise TimeoutError()
                    raw = adapter.execute(end)
                    if adapter.cancelled.is_set() or time.monotonic() >= end:
                        raise TimeoutError()
                    keys = _private_host_key_parse(raw)
                    if keys is None:
                        answers[0] = (False, _PrivateStage("host key unreadable"))
            except InterruptedError as error:
                answers[0] = (False, error)
            except TimeoutError as error:
                answers[0] = (False, error)
            except Exception as error:
                # Name the stage it stopped at: the exception's class alone, never its text (an adapter's text can hold
                # the address, the port, the user or a key). `host key unknown` stays for a genuinely absent key set.
                answers[0] = (False, _PrivateStage(_private_generic_stage(error)))
            finally:
                try:
                    cleaned = adapter.close()  # graceful only if it connected; hard teardown otherwise
                except BaseException as error:
                    cleaned = False
                    if answers[0][0]:
                        answers[0] = (False, error)  # a stop inside cleanup still ends the phase as a stop
                with adapter.close_lock:
                    complete = (adapter.stop is None and not adapter.abort and cleaned
                                and not adapter.cancelled.is_set() and time.monotonic() < end)
                    if complete:
                        _private_ssh_phase["read"][name] = keys
                        if answers[0][0]:
                            answers[0] = (True, keys)  # caller and cache both require confirmed on-time cleanup
                    elif answers[0][0] and keys is not None:
                        # A good read whose cleanup could not be confirmed is named as such: its keys are never
                        # published, and the failure says what it was instead of the catch-all.
                        answers[0] = (False, _PrivateStage("cleanup unconfirmed"))
        finally:
            finish_cleanup(cleaned)  # exactly once, whatever cancel()/close() raised, so no row is left ownerless
            done.set()

    worker_owns = False
    try:
        # A native launch can complete before Python's start() publishes ident or enters work(). Hold SIGTERM until the
        # explicit handoff: after it only work() closes/reaps and releases suppression; before it the caller owns both.
        with _stop_deferred():
            worker = threading.Thread(target=work, name="ilai-qe-generic-trust", daemon=True)
            worker.start()
            worker_owns = True
    except BaseException as error:
        adapter.abort = True  # a stop is in flight: the worker must never do device I/O, only its cleanup
        _private_cleanup_publish(name, cleanup_row)
        adapter.handoff.set()
        with contextlib.suppress(BaseException):
            adapter.cancel()
        if not worker_owns:
            # No background owner exists. Hard cleanup skips graceful disconnect, so even this fallback cannot stall
            # the runner on QE's disconnect; its reap windows remain bounded and the row was already published.
            try:
                finish_cleanup(adapter.close(orderly_disconnect=False))
            except BaseException:
                finish_cleanup(False)
        if isinstance(error, InterruptedError):
            raise
        if adapter.stop is not None:
            raise adapter.stop  # a launch failure must not turn an earlier acquisition stop into an unknown-host result
        if isinstance(error, Exception):
            return None
        raise
    if adapter.stop is None and _STOP_DEFERRED["pending"] and _STOP_DEFERRED["depth"] > 0:
        # An outer deferred scope owns this pending stop: it raises at its own exit, so this read must not raise.
        adapter.abort = True
    if adapter.stop is not None or adapter.abort:
        _private_cleanup_publish(name, cleanup_row)  # a durable masked status before rollback can start
    adapter.handoff.set()
    if adapter.stop is not None:
        adapter.cancel()
        _STOP_DEFERRED["pending"] = False  # this call is the raiser now: the outer scope must not raise it again
        raise adapter.stop
    if adapter.abort:
        adapter.cancel()
        _private_ssh_phase["deferred"].add(name)  # the outermost scope consumes its own stop at its exit
        return None
    try:
        finished = done.wait(max(0.0, end - time.monotonic()))
    except BaseException:
        adapter.cancel()
        raise
    if not finished or time.monotonic() >= end:
        adapter.cancel()
        raise _private_ssh_refusal(device, "timed out") from None
    success, value = answers[0]
    if not success:
        if isinstance(value, InterruptedError):
            raise value
        if isinstance(value, _PrivateStage):
            raise _private_ssh_refusal(device, value.stage) from None
        raise _private_ssh_refusal(device, "timed out") from None
    return value


def _private_host_keys(device, deadline=None, connection=None):
    """[(type, key bytes)]: the device's own sshd host keys, or None. QE's handle is used ONCE per phase for this read
    (R20-1 fix 9), and for nothing else: on the first verified session to the gateway, before anything else of it, one
    free handle of QE's already-open session (never QE's connection bootstrap) is taken out of QE's pool, its unicon
    reconnect turned off, and sent the one fixed command, in this process and this thread, with unicon's own timeout (at
    most _PRIVATE_HOST_KEY_SECONDS and what is left of `deadline`, time.monotonic()'s instant); then it is disconnected,
    whatever the read gave, and never touched again. What it gave (the keys, or None) is this phase's for the gateway:
    every later session reads nothing from QE. No handle taken (QE not connected, none free, no time left) reads nothing
    and keeps nothing. Not QE's execute (R20-1 fix 5 Q5: it flushes stale data and sends again, and on EOF reconnects,
    with its sudoer and package bootstrap, and retries, infiot_connection.py:371-394). Its transcript (the public keys and
    the command's end marker) may be in QE's and unicon's logs: no secret is in it. The keys: one to three distinct
    `<type> <base64>` lines and then the end marker, each key's own encoded type the one its line declares."""
    name = str(device.name)
    if name in _private_ssh_phase["read"]:
        return _private_ssh_phase["read"][name]
    conn = connection if connection is not None else getattr(device, "conn", None)
    if _private_generic_device(device, conn):
        if conn is None:
            conn = _private_generic_connection(device, create=True)
        return _private_generic_host_keys(device, deadline, conn)
    # QE's own resolved connection and its own `connected` (len(ssh_handles) > 0, infiot_connection.py:429). Not the
    # device's is_connected() (pyATS', which need not pass it through) or execute() (which connects first when it finds
    # no connection, base_device.py:561).
    if conn is None or getattr(conn, "connected", None) is not True:
        return None
    timeout = _PRIVATE_HOST_KEY_SECONDS if deadline is None else min(_PRIVATE_HOST_KEY_SECONDS, deadline - time.monotonic())
    if timeout <= 0:
        return None
    handle = _private_key_handle(conn)
    if handle is None:
        return None
    raw = None
    try:
        handle.reconnect = False
        if getattr(handle, "reconnect", None) is False:  # (a handle whose reconnect stays on is never sent anything)
            raw = handle.execute(_PRIVATE_HOST_KEY_READ, timeout=timeout)
    except InterruptedError:
        raise  # (a stop, not an unreadable key)
    except Exception:
        raw = None
    finally:
        try:
            _private_key_disconnect(handle, name, deadline)
        finally:
            _private_ssh_phase["read"][name] = None  # (used: whatever comes of it, QE is not asked again this phase)
    keys = _private_host_key_parse(raw)
    _private_ssh_phase["read"][name] = keys
    return keys


def _private_host_key_parse(raw):
    """The keys of the key read's answer (see _private_host_keys), or None."""
    if not isinstance(raw, str) or len(raw) > 9000:
        return None
    lines = raw.replace("\r\n", "\n").strip().splitlines()
    # (the end marker says the cut finished: it is printed after the keys, so a cut-short answer cannot end with it)
    if not lines or lines.pop().strip() != _PRIVATE_HOST_KEY_END:
        return None
    # (a session this runner opens itself has no prompt learning to consume the command echo, so the answer's first lines
    # are the shell's echo, a prompt or a banner: they are skipped up to the first key line. From there every line has to
    # be a key, so a truncated read is still refused.)
    while lines and _PRIVATE_HOST_KEY_LINE.fullmatch(lines[0].strip()) is None:
        lines.pop(0)
    if not lines:
        return None
    keys = []
    for line in lines:
        found = _PRIVATE_HOST_KEY_LINE.fullmatch(line.strip())
        if found is None:
            return None
        try:
            data = base64.b64decode(found[2], validate=True)
        except ValueError:
            return None
        kind = found[1].encode("ascii")
        if len(data) <= 4 + len(kind) or data[:4 + len(kind)] != len(kind).to_bytes(4, "big") + kind:
            return None
        keys.append((found[1], data))
    if not 1 <= len(keys) <= 3 or len({kind for kind, _ in keys}) != len(keys):
        return None
    return keys


def _private_host_key_prints(keys):
    """The keys' sorted SHA256 fingerprints (OpenSSH's spelling): private, compared and recorded, never published."""
    return sorted("SHA256:" + base64.b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
                  for _, data in keys)


def _host_key_prints(prints):
    """One gateway's recorded fingerprints, sorted: one to three SHA256 fingerprints, or None. The per-gateway half of
    the one shape a recorded key set has (_host_keys_record)."""
    if (not isinstance(prints, (list, tuple)) or not 1 <= len(prints) <= 3
            or any(not isinstance(print_, str) or _PRIVATE_HOST_KEY_PRINT.fullmatch(print_) is None
                   for print_ in prints)):
        return None
    return sorted(prints)


_PRIVATE_PEER_KEY_SECONDS = 15  # (the peer key read: its login, its key exchange and its close, at most this)


def _private_peer_host_keys(device, kinds, connection=None, deadline=None):
    """([(type, key bytes)] the host keys the peer at a device's validated endpoint PRESENTS, of the types `kinds`, and
    whether every probe's transport was PROVED closed), or None when the endpoint could not be probed at all (N1, N2).

    The key read (`_private_host_keys`) answers what a gateway SAYS its own keys are. A snapshot that published only that
    would let an endpoint which answers another gateway's keys seed the record the next light read is bound to -- and a
    port forward that later lands on that other gateway would then be accepted as this one. So the runner opens its own
    SSH session to the same endpoint it validated (the console guard has already refused Lab's own way in) and reads the
    key the peer negotiated at the key exchange (paramiko's `get_remote_server_key`), which is the key the next read's
    session will meet. Nothing is pinned or trusted here: the two answers must AGREE, and the caller publishes nothing
    when they do not. No known_hosts is read or written, and no adapter's text is kept (a fixed None instead).

    (N1) ONE PROBE PER KEY TYPE, and only what a probe NEGOTIATED is returned: a key the gateway merely names (a stale or
    copied `.pub` its sshd does not hold) is never proved by the key exchange of another type, so the record is never a
    reported superset. A type the peer does not present simply does not come back.

    (a) THE PROBE AUTHENTICATES NOTHING. A `SSHClient.connect()` would prove the peer only after the client had already
    offered the configured password to whatever answers at that address, so an endpoint whose forwarding changed between
    the key read and this probe would be handed a credential by the impostor. This is a bare `paramiko.Transport((ip,
    port))`: `start_client()` does the key exchange, `get_remote_server_key()` reads the key it produced, `close()` ends
    it. There is no auth method on that path at all -- no username, no password, no agent, no key file.

    (N2) the close is part of the proof: a probe whose transport did not close is an unknown, so `closed` is False and
    the caller withholds the gateway's pin and says `cleanup-unproved` -- a key whose read was not ended proves nothing.
    """
    try:
        import paramiko
    except ImportError:
        return None
    try:
        details = _private_ssh_details(device, connection)
        ip, port = str(details["ip"]), details["port"]
        port = int(port) if type(port) is str and port.isdigit() else port
        if type(port) is not int or not 0 < port < 65536:
            return None
    except Exception:
        return None
    limit = _PRIVATE_PEER_KEY_SECONDS
    if deadline is not None:
        limit = max(0.0, min(limit, deadline - time.monotonic()))
    if limit <= 0:
        return None
    end = time.monotonic() + limit
    state = {"closed": True}

    def probe(kind, remaining, slot):
        transport = paramiko.Transport((ip, port))  # (a bare transport: no client, no credentials, no known_hosts)
        slot["transport"] = transport  # (this probe's own handle, and never a later probe's)
        try:
            algorithms = tuple(name for name, type_ in _PRIVATE_HOST_KEY_ALGORITHMS.items() if type_ == kind)
            if not algorithms:
                return None
            transport.get_security_options().key_types = algorithms  # (this key type, and no other)
            transport.start_client(timeout=remaining)
            key = transport.get_remote_server_key()
            if key is None or key.get_name() != kind:
                return None
            return kind, key.asbytes()
        finally:
            try:
                transport.close()
            except BaseException:  # (N2: a close that did not return is an unknown, never a proved probe)
                state["closed"] = False
                raise

    def abort(slot):
        """The probe a cut wire call left behind (N2): ITS handle, and only its own.

        `slot` is this probe's own: a probe cut while its transport was still being dialled has none yet, and a transport
        nobody holds may open after this read returns -- so that probe's teardown is unconfirmed and `closed` goes False,
        instead of the previous probe's already-closed handle being closed a second time and the earlier key published.
        """
        transport = slot.pop("transport", None)
        if transport is None:
            state["closed"] = False
            return
        try:
            transport.close()
        except BaseException:
            state["closed"] = False

    proved = []
    try:
        for kind in kinds:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            slot = {"transport": None}
            try:
                key = _private_wire_call(
                    lambda kind=kind, remaining=remaining, slot=slot: probe(kind, remaining, slot),
                    time.monotonic() + remaining, lambda slot=slot: abort(slot))
            except InterruptedError:
                raise  # (a stop is a stop: never a key nobody read)
            except Exception:
                continue  # (the peer does not present that type, or the probe did not complete: that key is not proved)
            if key is not None:
                proved.append(key)
    finally:
        # (NEW P0: the probe's transport was never proved closed -- a session this runner opened and nobody ended. It is
        # counted for the phase, so a receipt that proves its own cleanup (the light read's) withholds it. Counted in a
        # `finally`: a probe whose CLOSE raised (a stop, a broken transport) leaves this loop by that exception, and the
        # count used to be skipped -- so the read went on to prove a cleanup over a transport still open.)
        if not state["closed"]:
            _private_ssh_phase["unproved"] += 1
    return proved, state["closed"]


def _unique_host_keys(record):
    """`{gateway: prints}` with every gateway whose keys another gateway also presents REMOVED (N1).

    One key under two gateways is an identity nobody proved -- a port forward, a shared endpoint, a copied gateway -- so
    neither is a pin: a light read bound to it could accept the one as the other."""
    owners = {}
    for name, prints in record.items():
        for print_ in prints:
            owners.setdefault(print_, set()).add(name)
    return {name: prints for name, prints in record.items() if all(len(owners[print_]) == 1 for print_ in prints)}


def _host_keys_record(record):
    """`{gateway: [SHA256 fingerprints]}` as the one shape a recorded key set has, sorted, or None when it is not that.

    ONE validator, asked of every record the runner keeps or is handed: the lease's recorded keys a light read is bound
    to (ILAI_REPRO_HOST_KEYS, or the file form) and the record a snapshot phase leaves for the next read. A record that
    cannot be read proves nothing, so it is refused whole rather than partly.
    """
    if not isinstance(record, dict):
        return None
    out = {}
    for name, prints in record.items():
        if _light_read_name(name) is None:
            return None
        prints = _host_key_prints(prints)
        if prints is None:
            return None
        out[name] = prints
    return out


def _private_presented_keys(device, keys, connection=None, deadline=None):
    """The reported keys the ENDPOINT presents, proved once a gateway a phase (NEW P1), or None.

    The lease's record is what a snapshot proved: the keys the endpoint itself presented (`_snapshot_host_keys`, N1), so a
    gateway whose own answer names a key its sshd does not hold -- a stale or copied secondary `.pub` -- is not a changed
    gateway. Comparing the record to the ANSWER refused exactly that gateway on every read; this is the proof the record
    was made with, asked the same way (one credential-free key exchange per key type, `_private_peer_host_keys`), and
    cached: a gateway's endpoint is proved once a phase, before the first session it pins. None when the endpoint could
    not be probed, or a probe's teardown was not proved -- an unproved probe proves nothing.
    """
    name = str(getattr(device, "name", ""))
    if name in _private_ssh_phase["proved"]:
        return _private_ssh_phase["proved"][name]
    proved = None
    try:
        probe = _private_peer_host_keys(device, [kind for kind, _ in keys], connection, deadline)
    except InterruptedError:
        raise  # (a stop is a stop: never a key nobody read)
    except Exception:
        probe = None
    if probe is not None:
        presented, closed = probe
        kept = [key for key in keys if key in set(presented)]
        proved = _private_host_key_prints(kept) if kept and closed else None
    _private_ssh_phase["proved"][name] = proved
    return proved


def _private_pinned_keys(keys, pinned):
    """The key material of `keys` whose fingerprints are exactly `pinned` (NEW P0), or None when it is not exactly that.

    A narrowed COMPARISON is not a narrowed PIN: the session installs the material it is handed, so a key the record
    rightly omits -- a stale or copied secondary `.pub` -- would still be accepted by the transport if the endpoint
    presented it after the probe (a forward that moved). Only the pin's own material is returned, and the types the
    session offers are then exactly the pin's types. None when the material is not the pin: the caller refuses.
    """
    wanted = set(pinned)
    kept = []
    for key in keys:
        if _private_host_key_prints([key])[0] in wanted:
            kept.append(key)
    return kept if kept and _private_host_key_prints(kept) == sorted(wanted) else None


def _private_host_key_pin(device, keys, connection=None, deadline=None):
    """This phase's pin of the gateway's keys: the set the source's private receipt recorded (undo-write, check-write),
    else the set its first session learned. A different set refuses as a changed host key (a conflict: the lease stays
    quarantined); in undo-write and check-write, a gateway the receipt recorded no keys for is unknown.

    NEW P1: the light read's record is the set of keys the endpoint PRESENTED at a proved read, so that phase compares it
    with the keys the endpoint presents now (`_private_presented_keys`), and only when the two sets differ -- a gateway
    whose answer merely names one more key is the same gateway. Every other caller compares the answer itself, exactly as
    before.

    NEW P0: and it returns the material that IS the pin. The comparison and the material are the same set -- a key the
    record omits is not installed, so a forward that moves after the probe cannot have the session accept it.
    """
    name = str(device.name)
    prints = _private_host_key_prints(keys)
    expected = _private_ssh_phase["expected"]
    if expected is not None and name not in expected:
        raise _private_ssh_refusal(device, "host key unknown")
    pinned = expected[name] if expected is not None else _private_ssh_phase["learned"].get(name)
    if pinned is not None and pinned != prints and _private_ssh_phase["compare_proved"]:
        proved = _private_presented_keys(device, keys, connection, deadline)
        if proved is not None and proved == pinned:
            narrowed = _private_pinned_keys(keys, pinned)
            if narrowed is not None:
                keys, prints = narrowed, proved
    if pinned is not None and pinned != prints:
        raise _private_ssh_refusal(device, "host key changed")
    _private_ssh_phase["learned"][name] = prints
    return keys


def _private_ssh_pinned(device, deadline=None, connection=None):
    """The device's host keys, read through its resolved QE session and pinned for this phase, or the refusal. What it
    returns is the PIN's material (NEW P0): the keys the phase's record or first session pinned, and never another key the
    gateway's own answer named -- the session installs exactly these."""
    keys = _private_host_keys(device, deadline, connection)
    if keys is None and str(device.name) in _private_ssh_phase["deferred"]:
        return None  # an outer deferred scope owns the stop; it raises at its exit, so this read is not a refusal
    if deadline is not None and time.monotonic() >= deadline:  # (QE's read has unicon's own timeout: checked again)
        raise _private_ssh_refusal(device, "timed out")
    if keys is None:
        raise _private_ssh_refusal(device, "host key unknown")
    return _private_host_key_pin(device, keys, connection, deadline)


def _private_ssh_refusal(device, stage):
    """The refusal of a verified SSH session that did not complete: `ILAI: <gateway>: ... (<stage>)` and its stage token.
    Never the adapter's text, the address, port, user or a key fingerprint: any of them can be in an adapter error. A
    changed host key is a conflict (an impostor endpoint could forge the read-backs): the lease stays quarantined."""
    name = _private_known_secrets(str(device.name))
    line = "%s: the verified SSH session did not complete (%s)" % (name, stage)
    if stage == "host key changed":
        error = _ManagedConflict("SSH_HOST_KEY_CHANGED", line)
    else:
        error = _RunnerRefusal("VERIFIED_SSH_UNAVAILABLE", line)
    error.stage, error.line = stage, "ILAI: " + line
    _private_ssh_phase["refused"][name] = error
    if stage == "host key changed":
        _private_ssh_phase["changed"].append(error)
    return error


def _private_ssh_failure(paramiko, error, rejected, stage, pinned=()):
    """The stage token of an adapter exception (its text is never kept). `pinned`: the key types the session pinned."""
    if rejected:
        return "host key unknown"  # (_RejectUnknown flagged it before refusing)
    if isinstance(error, paramiko.BadHostKeyException):
        # (a key of a type the gateway gave none of is unknown, not changed: paramiko then names its first pin as the
        # expected key, client.py:464-468, and no pinned key differs. A different key of a type read is changed)
        try:
            read = error.key.get_name() in pinned
        except Exception:
            read = True
        return "host key changed" if read else "host key unknown"
    if isinstance(error, paramiko.AuthenticationException):
        return "authentication failed"
    if isinstance(error, (socket.timeout, TimeoutError)):
        return "timed out"
    if stage == "sftp unavailable":
        return stage
    if isinstance(error, OSError):
        return "unreachable"
    return "ssh negotiation failed"


def _private_ssh_note(result, failure=None):
    """A failed phase names the verified SSH stage that did not complete when that refusal is the phase's failure, even
    where a caller kept only its own line: failure_stage, and the gateway's ILAI: line once. A refusal is the failure
    when it is `failure` (the exception that ended the phase) or what that was raised from or while handling, when an
    error the phase failed on (not a cleanup line) holds its line, or when it ended the fenced snapshot read, which
    fails every phase that meets it (the engine's own line: "the gateways could not be read after the restore"). An
    earlier refusal the phase went on past (a delivery poll that read again) is not named: it failed for another reason."""
    if result.get("ok") is True or "failure_stage" in result:
        return
    causes = []
    while failure is not None and not any(failure is cause for cause in causes):
        causes.append(failure)
        failure = failure.__cause__ or failure.__context__
    errors = [error for error in result["errors"] if isinstance(error, str) and not error.startswith("cleanup:")]
    for refusal in _private_ssh_phase["refused"].values():
        held = any(refusal.line in error for error in errors)
        if held or getattr(refusal, "ended", False) or any(refusal is cause for cause in causes):
            result["failure_stage"] = refusal.stage
            if not held:
                result["errors"].append(_private_known_secrets(str(refusal)))
            return


def _private_ssh_details(device, connection=None):
    # BaseDevice.get_connection_details may connect on demand, installing sudoers and packages. Use only the resolved
    # connection's via (or the explicit topology default), without opening that connection.
    from pyats.utils.secret_strings import to_plaintext

    connections = device.connections
    conn = connection if connection is not None else getattr(device, "conn", None)
    owner = getattr(conn, "device", None)
    if owner is not None and owner is not device:
        raise ValueError("QE connection belongs to another device")
    via = getattr(conn, "via", None) or connections["defaults"]["via"]
    selected = connections[via]
    if selected.get("protocol") != "ssh":
        raise ValueError("no selected QE SSH connection")
    creds = selected["credentials"]["default"]
    return {"ip": str(selected["ip"]), "port": selected["port"], "username": creds["username"],
            "password": to_plaintext(creds["password"])}


def _private_wire_call(work, deadline, abort):
    """Return only a terminal result. A socket shutdown breaks even a wait inside an SSH packet."""
    done = threading.Event()
    answers = []

    def worker():
        try:
            answers.append((True, work()))
        except BaseException as error:
            answers.append((False, error))
        finally:
            done.set()

    try:
        if time.monotonic() >= deadline:
            raise TimeoutError("the verified SSH operation exceeded its deadline")
        threading.Thread(target=worker, name="ilai-ssh-io", daemon=True).start()
        if not done.wait(max(0, deadline - time.monotonic())) or time.monotonic() >= deadline:
            raise TimeoutError("the verified SSH operation exceeded its deadline")
    except BaseException:
        abort()
        raise
    success, value = answers[0]
    if not success:
        raise value
    return value


class _Streams:
    """One stream of one command as the runner keeps it: all of it up to OUTPUT_LIMIT (a reading past that is refused,
    as it always was), or the LAST `cap` bytes of it with the size it had (a shell line's output: cut, never refused).
    `kept` is `(bytes, total)`."""

    def __init__(self, cap=None):
        self.cap = cap
        self.data = bytearray()
        self.total = 0

    def add(self, chunk):
        self.total += len(chunk)
        self.data.extend(chunk)
        if self.cap is None:
            if len(self.data) > OUTPUT_LIMIT:
                raise ValueError("the verified SSH command exceeded its output limit")
            return
        if len(self.data) > self.cap:
            del self.data[:len(self.data) - self.cap]

    @property
    def kept(self):
        return bytes(self.data), self.total


class _VerifiedSSH:
    def __init__(self, client, sftp, disconnect, deadline=None):
        self.client, self.sftp, self.disconnect = client, sftp, disconnect
        self.deadline = deadline
        self.revoked = threading.Event()

    def abort(self):
        self.revoked.set()
        self.disconnect()

    def _request(self, command, timeout):
        output, errors, status = self._request_streams(command, timeout, None)
        return (output[0].decode("utf-8", "replace"), errors[0].decode("utf-8", "replace"), status)

    def _request_tail(self, command, timeout, cap):
        output, errors, status = self._request_streams(command, timeout, cap)
        # (the tail is what was kept, and its size is what the stream had: a line of 1 MiB says so, and keeps its end)
        return (output[0].decode("utf-8", "replace"), errors[0].decode("utf-8", "replace"), status, output[1], errors[1])

    def _request_streams(self, command, timeout, cap):
        """One command, its two streams as `cap` says: everything (refused past OUTPUT_LIMIT), or the last `cap` bytes of
        each with the size it had. `(data, errors, status)`, each stream a `(bytes, total)` pair."""
        if self.revoked.is_set():
            raise ValueError("the verified SSH transport has been closed")
        deadline = time.monotonic() + timeout
        if self.deadline is not None:
            deadline = min(deadline, self.deadline)

        def send_once():
            transport = self.client.get_transport()
            with transport.open_session(timeout=max(0, deadline - time.monotonic())) as session:
                session.settimeout(max(0, deadline - time.monotonic()))
                if self.revoked.is_set() or time.monotonic() >= deadline:
                    raise TimeoutError()
                session.exec_command(command)  # One request; never retry after a lost acknowledgement.
                output, errors = _Streams(cap), _Streams(cap)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0 or self.revoked.is_set():
                        raise TimeoutError()
                    if session.recv_ready():
                        output.add(session.recv(16384))
                    if session.recv_stderr_ready():
                        errors.add(session.recv_stderr(16384))
                    if session.recv_ready() or session.recv_stderr_ready():
                        continue
                    if session.closed or session.eof_received:
                        break
                    select.select([session], [], [], remaining)
                status = session.recv_exit_status()
                if status < 0:
                    raise ValueError("the verified SSH command did not return an exit status")
                return output.kept, errors.kept, status

        try:
            return _private_wire_call(send_once, deadline, self.abort)
        except InterruptedError:
            self.abort()
            raise  # (a stop is a stop, never a command that did not complete: the caller's cleanup must see it)
        except Exception:
            self.abort()
            raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "the verified SSH command did not complete; not retried") from None

    def require_privileges(self, deadline=None):
        timeout = 15 if deadline is None else max(0, min(15, deadline - time.monotonic()))
        _, _, status = self._request('test "$(id -u)" = 0 || sudo -n sh -c :', timeout)
        if status != 0:
            raise _RunnerRefusal("SSH_PRIVILEGES_UNAVAILABLE", "the verified SSH login lacks the required existing privileges")

    def run(self, command, timeout):
        script = shlex.quote(command)
        return self._request('if test "$(id -u)" = 0; then exec sh -c {0}; else exec sudo -n sh -c {0}; fi'.format(script),
                             timeout)

    def run_tail(self, command, timeout, cap):
        """The same send, bounded HERE instead of refused: the LAST `cap` bytes of each stream are kept, with the size
        each stream had, so a caller can say how much it did not keep (`(out, err, status, out_bytes, err_bytes)`).
        A shell line's output is a measurement, not a transcript: it is cut, never a reading the runner refuses."""
        script = shlex.quote(command)
        return self._request_tail(
            'if test "$(id -u)" = 0; then exec sh -c {0}; else exec sudo -n sh -c {0}; fi'.format(script), timeout, cap)

    def lstat(self, path):
        return self.sftp.lstat(path)

    def open(self, path, mode):
        return self.sftp.open(path, mode)


@contextlib.contextmanager
def _private_ssh_session(device, binary, deadline=None, setup_deadline=None, connection=None):
    # Paramiko's subsystem request waits before a usable SFTP channel exists. Bound the entire setup, not just I/O.
    try:
        import paramiko
    except ImportError:
        raise _RunnerRefusal("VERIFIED_SSH_UNAVAILABLE", "a verified SSH adapter is unavailable") from None

    class _RejectUnknown(paramiko.RejectPolicy):
        """Paramiko's rejection of an unknown host key, flagged first: never accepted, saved or logged."""
        rejected = False

        def missing_host_key(self, client, hostname, key):
            self.rejected = True
            raise paramiko.SSHException("host key unknown")

    try:
        connection = _private_session_connection(device) if connection is None else connection
        details = _private_ssh_details(device, connection)
        ip, port = details["ip"], details["port"]
        if type(port) is str and port.isdigit():
            port = int(port)
        if type(port) is not int or not 0 < port < 65536 or not ip:
            raise ValueError()
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a session that did not complete: it ends the phase, as _private_host_keys' own does)
    except Exception:
        raise _private_ssh_refusal(device, "no QE SSH details") from None
    # The trust anchor (threat model T8, as v16 does): the gateway's own host keys, through QE's open session (read once a
    # phase, on a handle of QE's used for that alone and then disconnected: _private_host_keys), pinned
    # where paramiko looks them up. No known_hosts is read or written: the operator's holds none of these testbeds'
    # keys, and a stale entry there would win over the gateway's own. RejectPolicy stays: nothing is accepted unseen.
    # The setup (QE's key read, the login, the privilege probe) ends by the tightest of its own 15 s, the session's
    # `deadline` and the caller's `setup_deadline` (a handler's budget, tighter than its phase): each is cut to it.
    limit = time.monotonic() + _SFTP_SETUP_SECONDS
    for end in (deadline, setup_deadline):
        if end is not None:
            limit = min(limit, end)
    setup_deadline = limit
    keys = _private_ssh_pinned(device, setup_deadline, connection)
    if keys is None:
        # An outer deferred scope owns a pending stop and raises at its own exit: do not establish a session here.
        raise InterruptedError("the runner was stopped")
    if time.monotonic() >= setup_deadline:
        raise _private_ssh_refusal(device, "timed out")
    ready, cancelled = threading.Event(), threading.Event()
    wire = channel = None
    established = False
    stage = "timed out"
    client = paramiko.SSHClient()
    policy = _RejectUnknown()
    kinds = {kind for kind, _ in keys}
    try:
        client.set_missing_host_key_policy(policy)
        for kind, data in keys:
            client.get_host_keys().add(ip if port == 22 else "[%s]:%d" % (ip, port), kind,
                                       paramiko.PKey.from_type_string(kind, data))
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is never a host key that cannot be read)
    except Exception:
        raise _private_ssh_refusal(device, "host key unknown") from None

    def disconnect():
        if wire is not None:
            # (U8: `InterruptedError` IS an OSError, so a stop that lands in the socket's own shutdown or close would be
            # swallowed by a bare `suppress(OSError)` -- after a group's poll passed, before the next group's dispatch.
            # The stop is re-raised FIRST, and only a plain socket error is the shutdown's own.)
            for close in (lambda: wire.shutdown(socket.SHUT_RDWR), wire.close):
                try:
                    close()
                except (InterruptedError, KeyboardInterrupt, SystemExit):
                    raise
                except OSError:
                    pass

    def transport(sock, **options):
        nonlocal wire
        wire = sock
        if cancelled.is_set() or time.monotonic() >= setup_deadline:
            disconnect()
            raise TimeoutError()
        made = paramiko.Transport(sock, **options)
        # Only the host key algorithms of the types read. paramiko moves its first pin to the front of its preference but
        # keeps offering the rest (client.py:445-449): OpenSSH 8.8+ offers an rsa key as rsa-sha2 only, so with rsa pins
        # alone, ed25519 would win and fail the check. The negotiated key is always of a type pinned.
        security = made.get_security_options()
        security.key_types = [name for name in security.key_types if _PRIVATE_HOST_KEY_ALGORITHMS.get(name) in kinds]
        return made

    def setup():
        nonlocal channel, established, stage
        try:
            remaining = setup_deadline - time.monotonic()
            if cancelled.is_set() or remaining <= 0:
                return
            stage = "ssh negotiation failed"
            client.connect(ip, port=port, username=details["username"], password=details["password"],
                           look_for_keys=False, allow_agent=False, timeout=remaining, banner_timeout=remaining,
                           auth_timeout=remaining, transport_factory=transport)
            if not cancelled.is_set():
                if binary:
                    stage = "sftp unavailable"
                    channel = client.open_sftp()
                    channel.get_channel().settimeout(15)
                established = not cancelled.is_set() and time.monotonic() < setup_deadline
            stage = None if established else "timed out"
        except Exception as error:
            # Adapter errors can expose connection details: only a fixed stage token is kept, never their text.
            stage = _private_ssh_failure(paramiko, error, policy.rejected, stage, kinds)
        finally:
            ready.set()
            if not established:
                with contextlib.suppress(Exception):
                    client.close()

    try:
        threading.Thread(target=setup, name="ilai-ssh-setup", daemon=True).start()
        if not ready.wait(max(0, setup_deadline - time.monotonic())) or time.monotonic() >= setup_deadline:
            raise _private_ssh_refusal(device, "timed out")
        if not established:
            raise _private_ssh_refusal(device, stage or "ssh negotiation failed")
        _private_ssh_phase["refused"].pop(_private_known_secrets(str(device.name)), None)
        with client:
            verified = _VerifiedSSH(client, channel, disconnect, deadline)
            try:
                verified.require_privileges(setup_deadline)
                yield verified
            finally:
                verified.abort()
    finally:
        cancelled.set()
        disconnect()


def _gateway_sftp(device):
    return _private_ssh_session(device, binary=True)


def _gateway_commands(device, *, deadline=None, setup_deadline=None, connection=None):
    return _private_ssh_session(device, binary=False, deadline=deadline, setup_deadline=setup_deadline, connection=connection)


_STOP_DEFERRED = {"depth": 0, "pending": False}
# (U8) Every stop this process took, counted. A helper whose own broad `except Exception` turns a stop into a refusal (a
# stop IS an OSError, and `_device_endpoint` reads QE's details through exactly such a catch) cannot be told from a real
# refusal by the exception it hands back; the count can. Read before and after: a moved count means the exception is the
# stop, and the caller ends the phase instead of going on.
_STOP_SEEN = {"count": 0}


def _private_stop_count():
    """How many stops this process has taken so far (a SIGTERM, or the lease timer's own): the mark a caller compares."""
    return _STOP_SEEN["count"]


def _private_stopped_since(mark):
    """(U8) Raise the stop that landed since `mark` was taken, in the CALLER's frame: a broad catch between the two
    points turned it into a refusal, and a phase must never go on past it."""
    if _STOP_SEEN["count"] != mark:
        raise InterruptedError("the runner was stopped")


@contextlib.contextmanager
def _stop_deferred():
    """A stop (QE's SIGTERM, or the lease timer's) that lands inside is held, and raised as the InterruptedError it is once
    the block has ended: the block is never cut in two, and the stop is never lost. The main thread's own: the handler
    runs there."""
    _STOP_DEFERRED["depth"] += 1
    try:
        yield
    finally:
        _STOP_DEFERRED["depth"] -= 1
    if not _STOP_DEFERRED["depth"] and _STOP_DEFERRED["pending"]:
        _STOP_DEFERRED["pending"] = False
        raise InterruptedError("the runner was stopped")


@contextlib.contextmanager
def _private_interrupts():
    # QE aborts its process group with TERM. Run the same finally path as a transport failure, and leave
    # no positive cleanup proof when a hard kill prevents the cleanup or a gateway writer cannot be joined.
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(_signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        _STOP_SEEN["count"] += 1  # (U8: recorded before anything can turn this stop into a refusal)
        if _STOP_DEFERRED["depth"]:  # (inside a step that must not be cut in two: raised at its end)
            _STOP_DEFERRED["pending"] = True
            return
        raise InterruptedError("the runner was stopped")

    old = signal.signal(signal.SIGTERM, stop)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, old)


@contextlib.contextmanager
def _artifact_batch(result):
    path = os.environ.get("ILAI_REPRO_ARTIFACT_DIR", "")
    out = os.environ.get("ILAI_REPRO_OUT", "")
    if not os.path.isabs(path) or not os.path.isabs(out) or os.path.dirname(path) != os.path.dirname(out) or path == out:
        raise ValueError("artifact staging must be private and next to the receipt")
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    kept = []
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise ValueError("artifact staging must be owned by the runner and mode 0700")
        yield fd, kept
        result["artifacts"] = kept
    except BaseException:
        for row in kept:
            os.unlink(row["name"], dir_fd=fd)
        raise
    finally:
        os.close(fd)


_SFTP_READ_SECONDS = 180


def _bounded_artifact(channel, remote, dir_fd, name, kind, maximum, sha, *, deadline=None):
    deadline = time.monotonic() + _SFTP_READ_SECONDS if deadline is None else deadline
    part = "." + name + "." + os.urandom(12).hex()
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=dir_fd)

    def receive(target):
        initial = channel.lstat(remote)
        size = initial.st_size
        if not stat.S_ISREG(initial.st_mode) or initial.st_mode & 0o777 != 0o600 or not 0 < size <= maximum:
            raise ValueError("the staged artifact is not a private regular file within its limit")
        digest, remaining = hashlib.sha256(), size
        with channel.open(remote, "rb") as source:
            def matches(info):
                return (info.st_mode, info.st_size, info.st_mtime) == (initial.st_mode, size, initial.st_mtime)

            if not matches(source.stat()):
                raise ValueError("the opened artifact changed")
            while remaining:
                if time.monotonic() >= deadline:
                    raise TimeoutError()
                chunk = source.read(min(64 * 1024, remaining))
                if not chunk or len(chunk) > remaining:
                    raise ValueError("the artifact transfer was incomplete")
                target.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            if source.read(1) or not matches(source.stat()) or not matches(channel.lstat(remote)) or digest.hexdigest() != sha:
                raise ValueError("the staged artifact changed during transfer")
        return size

    try:
        with os.fdopen(fd, "wb") as target:
            # One deadline includes lstat/open, all data and metadata replies, and close. Only this caller can publish.
            try:
                size = _private_wire_call(lambda: receive(target), deadline, channel.abort)
            except TimeoutError:
                channel.abort()
                raise _RunnerRefusal("SFTP_DEADLINE", "the private artifact transfer exceeded its deadline") from None
            except InterruptedError:
                raise
            except Exception:
                raise ValueError("the verified private artifact could not be read intact") from None
            target.flush()
            os.fsync(target.fileno())
        try:
            os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            os.rename(part, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        else:
            raise ValueError("the artifact leaf already exists")
        return {"name": name, "kind": kind, "bytes": size, "sha256": sha}
    finally:
        try:
            os.unlink(part, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


# A fixed producer, invoked through QE. Redact at the gateway, not after transferring the pcap. Support classic
# Ethernet IPv4/IPv6 TCP, UDP and ICMP echo only. Unknown, fragmented or truncated headers are omitted.
_PCAP_HEADERS = r'''
import os
import struct
import sys


def stop_at(packet):
    def u16(at):
        return int.from_bytes(packet[at:at + 2], 'big')

    length, at = len(packet), 14
    if length < at:
        return 0
    kind = u16(12)
    while kind in (0x8100, 0x88a8) and at + 4 <= length:
        kind = u16(at + 2)
        at += 4
    if kind == 0x0800 and at + 20 <= length and packet[at] >> 4 == 4:
        ip_end, protocol, size = at + u16(at + 2), packet[at + 9], (packet[at] & 15) * 4
        if size < 20 or u16(at + 6) & 0x3fff:
            return 0
        at += size
    elif kind == 0x86dd and at + 40 <= length and packet[at] >> 4 == 6:
        ip_end, protocol = at + 40 + u16(at + 4), packet[at + 6]
        at += 40
    else:
        return 0
    edge = min(length, ip_end)
    if protocol == 6 and at + 20 <= edge:
        size = (packet[at + 12] >> 4) * 4
        if size < 20:
            return 0
    elif protocol == 17 and at + 8 <= edge and u16(at + 4) >= 8 and at + u16(at + 4) <= ip_end:
        size = 8
    elif at + 8 <= edge and ((kind == 0x0800 and protocol == 1 and packet[at] in (0, 8))
                             or (kind == 0x86dd and protocol == 58 and packet[at] in (128, 129))):
        size = 8
    else:
        return 0
    return min(128, at + size) if at + size <= edge else 0


with open(sys.argv[1], 'rb') as raw, os.fdopen(os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as kept:
    header = raw.read(24)
    magics = {bytes.fromhex('d4c3b2a1'): '<', bytes.fromhex('4d3cb2a1'): '<',
              bytes.fromhex('a1b2c3d4'): '>', bytes.fromhex('a1b23c4d'): '>'}
    order = magics.get(header[:4])
    if len(header) != 24 or not order or struct.unpack(order + 'HHIIII', header[4:])[-1] != 1:
        raise ValueError('expected a classic Ethernet pcap')
    kept.write(header[:16] + struct.pack(order + 'I', 128) + header[20:])
    count = 0
    for _ in range(2001):
        record = raw.read(16)
        if not record:
            break
        sec, fraction, size, original = struct.unpack(order + 'IIII', record)
        if size > original or size > 262144:
            raise ValueError('invalid pcap record length')
        packet = raw.read(size)
        if len(packet) != size:
            raise ValueError('incomplete pcap record')
        end = stop_at(packet)
        if end:
            count += 1
            kept.write(struct.pack(order + 'IIII', sec, fraction, end, original))
            kept.write(packet[:end])
    else:
        raise ValueError('expected at most 2000 packets')
print('ILAI_PRIVATE_PACKETS %d' % count)
'''


def _shell(argv):
    return " ".join(shlex.quote(arg) for arg in argv)


def _private_remote():
    return "/tmp/ilai-private-" + os.urandom(16).hex()


_PRIVATE_STAGE_LEAF = "stage.json"


def _private_stage_quarantine():
    return _RunnerRefusal("PRIVATE_STAGE_QUARANTINED",
                          "a previous private stage has no terminal removal proof; keep the lease quarantined")


@contextlib.contextmanager
def _private_stage_scope(result):
    path, out = os.environ.get("ILAI_REPRO_STAGE_DIR", ""), os.environ.get("ILAI_REPRO_OUT", "")
    lease, fence = os.environ.get("ILAI_REPRO_STAGE_LEASE", ""), os.environ.get("ILAI_REPRO_STAGE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    refusal = _RunnerRefusal("PRIVATE_STAGE_FENCE_REQUIRED",
                             "private capture and core collection need a durable Lab stage fence")
    if (not os.path.isabs(path) or not os.path.isabs(out) or not CAPTURE_JOB.fullmatch(lease)
            or not CAPTURE_JOB.fullmatch(job) or not re.fullmatch(r"[1-9][0-9]{0,15}", fence)
            or int(fence) > 2**53 - 1
            or os.path.join(os.path.abspath(path), _PRIVATE_STAGE_LEAF) == os.path.abspath(out)):
        raise refusal
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise refusal from None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise refusal
        scope = {"lease": lease, "fence": int(fence), "job": job}
        try:
            fd = os.open(_PRIVATE_STAGE_LEAF, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        except FileNotFoundError:
            fd = None
        except OSError:
            raise _private_stage_quarantine() from None
        if fd is None:
            yield directory, scope
            return
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                    or info.st_mode & 0o777 != 0o600 or info.st_size > 2048):
                raise _private_stage_quarantine()
            try:
                prior = json.loads(handle.read(2049))
            except (ValueError, OSError, RecursionError):
                raise _private_stage_quarantine() from None
        if (isinstance(prior, dict) and set(prior) == {"lease", "fence", "job", "device", "remote", "state"}
                and prior["lease"] == lease and type(prior["fence"]) is int and prior["fence"] == int(fence)
                and isinstance(prior["job"], str) and CAPTURE_JOB.fullmatch(prior["job"])
                and isinstance(prior["device"], str) and _PRIVATE_DEVICE.fullmatch(prior["device"])
                and isinstance(prior["remote"], str) and re.fullmatch(r"/tmp/ilai-private-[a-f0-9]{32}", prior["remote"])
                and prior["state"] == "pending"):
            result["private_stage"] = prior
        # A surviving entry says who owned the stage, not that a remote writer cannot still start or resume.
        raise _private_stage_quarantine()
    finally:
        os.close(directory)


def _private_stage_claim(staging, result, device, remote):
    directory, scope = staging
    record = dict(scope, device=device, remote=remote, state="pending")
    raw = json.dumps(record)
    if any(isinstance(value, str) and _private_is_credential(value) for value in record.values()):
        raise _RunnerRefusal("PRIVATE_STAGE_SECRET", "the exact stage ownership record would expose a secret")
    try:
        fd = os.open(_PRIVATE_STAGE_LEAF, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    except FileExistsError:
        raise _private_stage_quarantine() from None
    with os.fdopen(fd, "w") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    os.fsync(directory)
    result["private_stage"] = record
    _write(result)


@contextlib.contextmanager
def _private_stage_transfer(staging, result, connection, remote):
    """Only entered after the one remote producer has returned terminal success."""
    removable = False
    try:
        yield
        removable = True
    except Exception as error:
        removable = not isinstance(error, (_RunnerRefusal, InterruptedError))
        raise
    finally:
        if removable:
            if not _remove_remote(connection, remote):
                raise _private_stage_quarantine()
            directory, _ = staging
            os.unlink(_PRIVATE_STAGE_LEAF, dir_fd=directory)
            os.fsync(directory)
            result["private_stage"]["state"] = "removed"


def _private_root(connection, command, timeout):
    output, _, status = connection.run(command, timeout)
    if status != 0:
        raise ValueError("the verified SSH command failed")
    return output


def _private_python(source, args):
    # Only this module's fixed producer text is decoded; validated arguments are quoted separately.
    encoded = base64.b64encode(source.encode("ascii")).decode("ascii")
    return 'python3 -c "$(printf %%s %s | base64 -d)" %s' % (encoded, _shell(args))


def _publish_remote(remote, leaf):
    # The root-owned directory grants traversal only; the caller can read the 0600 file but not replace it.
    path = remote + "/" + leaf
    return ('test -f {path} && test ! -L {path} && chmod 600 {path} && sha256sum -- {path}'
            ' && chown "${{SUDO_UID:-0}}" {path}').format(path=path)


def _remove_remote(device, remote):
    if not re.fullmatch(r"/tmp/ilai-private-[a-f0-9]{32}", remote):
        return False
    # A live bounded producer holds this lock. Never delete files under a writer that has not joined.
    command = ('test ! -L {0} || exit 1; if test -d {0}; then flock -w 10 {0}/lock rm -rf -- {0} || exit 1; fi; '
               'test ! -e {0} && test ! -L {0} && echo ILAI_PRIVATE_REMOVED')
    answer = _private_root(device, command.format(remote), 15)
    return re.search(r"(?m)^ILAI_PRIVATE_REMOVED\r?$", answer) is not None


def _capture_copy_state(connection, iface):
    # Refuse to borrow or toggle a Click tee: its state is not fenced to this capture.
    selection = ('[.device_config.dcfg_interfaces[]? | .intf_name as $name | select($name != null) | '
                 'select($iface | startswith($name)) | {name:$name, mode:.intf_io_mode}]')
    config = _private_root(connection, _shell(["jq", "-ces", "--arg", "iface", iface,
                                               "select(length == 1) | .[0] | " + selection, INF_CONFIG]), 15)
    rows = json.loads(config)
    if not isinstance(rows, list) or len(rows) != 1 or not isinstance(rows[0], dict) or rows[0].get("name") != iface:
        raise ValueError("the active capture interface is absent or has an ambiguous prefix")
    mode = rows[0].get("mode")
    if mode not in ("linux", "rawsocket"):
        raise _RunnerRefusal("UNSAFE_PACKET_COPY", "the verified active interface does not support native capture")
    return "native", mode


def _capture_private_produce(device, remote, spec):
    raw, clean, iface = remote + "/raw.pcap", remote + "/capture.pcap", spec["iface"]
    cap = spec["max_bytes"]
    template = ["prlimit", "--fsize=%d:%d" % (cap, cap), "--", "timeout", "-k", "5",
                str(spec["seconds"]), "tcpdump", "-Z", "root", "-nn", "-i", iface,
                "-s", "0" if spec["pcap"] == "payload" else "128", "-c", str(spec["count"]), "-w", raw]
    sniff = _shell(template + spec["tokens"])
    # Always summarize the scrubbed file, including when the separately approved artifact contains payload.
    redact = _private_python(_PCAP_HEADERS, [raw, clean])
    file = "raw.pcap" if spec["pcap"] == "payload" else "capture.pcap"
    remove_raw = ":" if spec["pcap"] == "payload" else "rm -f -- " + raw
    work = ("umask 077; %s </dev/null >/dev/null 2>&1; rc=$?; "
            "[ \"$rc\" -eq 0 ] || [ \"$rc\" -eq 124 ] || exit 1; "
            "%s 2>/dev/null && %s && "
            "tcpdump -Z root -nn -tttt -q -c 200 -r %s 2>/dev/null && %s && "
            "chmod 711 %s && echo ILAI_PRIVATE_COMPLETE") % (
                sniff, redact, remove_raw, clean, _publish_remote(remote, file), remote)
    output = _private_root(device, "mkdir -m 700 %s && flock -n %s/lock sh -c %s" % (remote, remote, shlex.quote(work)),
                           spec["seconds"] + 25)
    metadata = _private_metadata(output, remote, re.compile(r"(?:raw|capture)\.pcap"))
    count = re.search(r"(?m)^ILAI_PRIVATE_PACKETS ([0-9]{1,4})\r?$", output)
    if len(metadata) != 1 or metadata[0][0] != file or not count or int(count[1]) > spec["count"]:
        raise ValueError("tcpdump did not produce one verified private file")
    lines = [line for line in output.splitlines() if CAPTURE_LINE.match(line)]
    return lines, int(count[1]), metadata[0][1]


def _private_metadata(text, remote, leaf):
    if not re.search(r"(?m)^ILAI_PRIVATE_COMPLETE\r?$", text):
        raise ValueError("the gateway did not prove its private producer finished")
    prefix = r"^([a-f0-9]{64})  " + re.escape(remote) + "/"
    return [(match[2], match[1]) for match in re.finditer(prefix + "(" + leaf.pattern + r")\r?$", text, re.MULTILINE)]


def _private_capture(device, spec, ordinal, fd, kept, result, staging):
    remote = _private_remote()
    obs = {"started": False, "support": "not-needed", "packets": 0, "lines": [], "truncated": False,
           "copy": {"before": "unknown", "after": "unknown", "restored": False}}
    result["observations"][spec["name"]] = obs
    with _gateway_sftp(device) as channel:
        before = _capture_copy_state(channel, spec["iface"])
        obs["copy"]["before"] = before[0]
        limit = min(_CAPTURE_BYTES, _CAPTURE_TOTAL - sum(row["bytes"] for row in kept))
        if limit < 24:
            raise ValueError("the capture job has used its byte budget")
        _private_stage_claim(staging, result, device.name, remote)
        lines, packets, digest = _capture_private_produce(channel, remote, dict(spec, max_bytes=limit))
        with _private_stage_transfer(staging, result, channel, remote):
            obs.update(started=True, packets=packets, lines=[_redact(line)[:300] for line in lines[:200]],
                       truncated=packets > len(lines) or any(len(line) > 300 for line in lines[:200]))
            leaf = "raw.pcap" if spec["pcap"] == "payload" else "capture.pcap"
            kept.append(_bounded_artifact(channel, remote + "/" + leaf, fd, "capture-%d.pcap" % ordinal,
                                          "pcap", limit, digest))
        after = _capture_copy_state(channel, spec["iface"])
        restored = after == before
        obs["copy"].update(after=after[0], restored=restored)
        if not restored:
            raise ValueError("the native capture state was not independently confirmed")
        obs["support"] = "native"


def _private_captures(testbed, result):
    result["cleanup_confirmed"] = False
    if os.environ.get("ILAI_REPRO_CAPTURE_VERSION") != "2":
        raise ValueError("unsupported capture version")
    specs = _v2_captures(_json_file("ILAI_REPRO_RECIPE"))
    gateways = _testbed_gateways(testbed)
    selected = set(_devices())
    if not all(spec["device"] in selected and spec["device"] in gateways for spec in specs.values()):
        raise ValueError("capture needs selected gateways in the testbed topology")
    with _private_stage_scope(result) as staging, _artifact_batch(result) as (fd, kept):
        for ordinal, (name, spec) in enumerate(specs.items(), 1):
            try:
                _private_capture(gateways[spec["device"]], dict(spec, name=name), ordinal, fd, kept, result, staging)
            except Exception as error:
                result["observations"].setdefault(name, {})["error"] = _scrub(_private_error_message(error))[:400]
                raise
    result["cleanup_confirmed"] = True


# The existing diagnostics inventory is still text only; collection opens from the fixed /tmp directory in
# the dataplane. Stage a stable snapshot via descriptor, never copy an original pathname directly with SFTP.
_CORE_STAGE = r'''
import os
import re
import stat
import sys


def identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns


budget, count = int(sys.argv[3]), 0
root = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
with os.scandir(root) as entries:
    for index, entry in enumerate(entries):
        if index >= 8192:
            raise ValueError('the fixed core directory has too many entries')
        if len(entry.name) > 240 or not re.fullmatch(sys.argv[4], entry.name):
            continue
        initial = entry.stat(follow_symlinks=False)
        if not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_size == 0:
            continue
        if count >= 32 or initial.st_size > budget:
            raise ValueError('core evidence exceeds its limit')
        source = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
        count += 1
        with os.fdopen(source, 'rb') as src:
            if identity(initial) != identity(os.fstat(source)):
                raise ValueError('core changed before staging')
            leaf = sys.argv[2] + '/core-%d.bin' % count
            target = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(target, 'wb') as out:
                remaining = initial.st_size
                while remaining:
                    block = src.read(min(65536, remaining))
                    if not block:
                        raise ValueError('incomplete core')
                    out.write(block)
                    remaining -= len(block)
                if src.read(1) or identity(initial) != identity(os.fstat(source)):
                    raise ValueError('core changed during staging')
        budget -= initial.st_size
os.close(root)
'''


def _collect_private_produce(connection, remote):
    job = "timeout -k 5 120 " + _private_python(_CORE_STAGE, ["/tmp", remote, str(_CORE_BYTES), CORE_NAME.pattern])
    run = "umask 077; " + job + " >/dev/null 2>&1"
    layout = _private_root(connection, _private_config_choice('printf "%s\\n" "$config"'), 15).strip()
    if layout not in (INF_CONFIG, "/infgw/inf_config.json"):
        raise ValueError("the verified gateway's core inventory is not located")
    if layout == INF_CONFIG:
        container = "infiot_spoke"
        remove = "docker exec %s rm -rf -- %s" % (container, remote)
        # The container-side temp is removed even when the producer fails. The host mirror has its own cleanup.
        run = ("docker exec %s mkdir -m 700 %s && { trap %s EXIT; docker exec %s sh -c %s && "
               "docker cp %s:%s/. %s; } && %s && trap - EXIT") % (
                   container, remote, shlex.quote(remove), container, shlex.quote(run), container, remote, remote, remove)
    publish = _publish_remote(remote, '"${leaf##*/}"')
    work = ("%s && for leaf in %s; do if test -e \"$leaf\"; then %s || exit 1; fi; done && "
            "chmod 711 %s && echo ILAI_PRIVATE_COMPLETE") % (run, remote + "/core-*.bin", publish, remote)
    output = _private_root(connection, "mkdir -m 700 %s && flock -n %s/lock sh -c %s" % (remote, remote, shlex.quote(work)), 135)
    return _private_metadata(output, remote, re.compile(r"core-(?:[1-9]|[1-2][0-9]|3[0-2])\.bin"))


def _private_collect(testbed, result):
    result["cleanup_confirmed"] = False
    spec = _json_file("ILAI_REPRO_COLLECT")
    if (not isinstance(spec, dict) or set(spec) != {"device", "kind"} or not isinstance(spec["device"], str)
            or not _PRIVATE_DEVICE.fullmatch(spec["device"]) or spec["kind"] not in ("diagdump", "cores")):
        raise ValueError("collect needs one gateway and diagdump or cores")
    name, kind = spec["device"], spec["kind"]
    device = _testbed_gateways(testbed).get(name)
    if _devices() != [name] or device is None:
        raise ValueError("collection needs the selected gateway in the testbed topology")
    if kind == "diagdump":
        # infgwdiag.go generateManifest and EntryPoint write and unlink /var/log/manifest.json;
        # neither -o nor TMPDIR controls that path.
        result["failure_kind"] = "UNSAFE_DIAGNOSTIC_PRODUCER"
        result["errors"].append("ILAI: the gateway's diagnostic producer writes outside private staging; "
                                "diagdump collection is unavailable")
        return
    remote = _private_remote()
    total = _CORE_BYTES
    with _private_stage_scope(result) as staging, _artifact_batch(result) as (fd, kept), _gateway_sftp(device) as channel:
        _private_stage_claim(staging, result, name, remote)
        metadata = _collect_private_produce(channel, remote)
        with _private_stage_transfer(staging, result, channel, remote):
            if len(set(name for name, _ in metadata)) != len(metadata):
                raise ValueError("the gateway returned duplicate artifact leaves")
            deadline = time.monotonic() + _SFTP_READ_SECONDS
            for leaf, digest in metadata:
                entry = _bounded_artifact(channel, remote + "/" + leaf, fd, leaf, "core", total, digest, deadline=deadline)
                kept.append(entry)
                total -= entry["bytes"]
    result["cleanup_confirmed"] = True


def _capture_expect_problem(expect):
    if not isinstance(expect, dict) or not isinstance(expect.get("capture"), str) or not expect["capture"]:
        return "capture must name an observation"
    if set(expect) - {"capture", *CAPTURE_MATCHERS}:
        return "capture expectation has an unknown key"
    kinds = [key for key in CAPTURE_MATCHERS if key in expect]
    if len(kinds) != 1:
        return "capture expectation needs exactly one of contains/absent/min_packets/max_packets"
    kind = kinds[0]
    if kind in ("contains", "absent"):
        return None if isinstance(expect[kind], str) and expect[kind] else "%s needs a non-empty string" % kind
    return None if type(expect[kind]) is int and 0 <= expect[kind] <= 2000 else "%s needs an integer from 0 to 2000" % kind


def _capture_expect_holds(expect, record):
    if _capture_expect_problem(expect) or not isinstance(record, dict) or record.get("started") is not True or record.get("error"):
        return False
    kind = next(key for key in CAPTURE_MATCHERS if key in expect)
    want = expect[kind]
    if kind in ("min_packets", "max_packets"):
        packets = record.get("packets")
        if type(packets) is not int:
            return False
        return packets >= want if kind == "min_packets" else packets <= want
    lines = record.get("lines")
    if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
        return False
    found = any(want in line for line in lines)
    return found if kind == "contains" else not found


MATCHERS = ("equals", "not_equals", "contains", "not_contains", "regex", "not_regex")
# Runner 20 (§5.7): a bound on a number the record's field holds. R27: one bound or both (a range: each is checked on its
# own, so `{field, at_least: 5, at_most: 9}` is one declared band and not two declarations), and a field is needed.
NUMERIC_MATCHERS = ("at_least", "at_most")
# R27 (R1 part a): how many nodes a named read's pick selected. It stands alone, and it takes one number or a band.
COUNT_MATCHERS = ("count",)
NUMERIC = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
FIELD = re.compile(r"^[a-z][a-z0-9_]+$")


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _scalar_equals(actual, want):
    """A typed comparison: a number equals a number or a plain numeric string of the same value, a boolean equals a
    boolean or "true"/"false", a string equals the same trimmed string or the number it spells. Never a substring."""
    if isinstance(want, bool):
        if isinstance(actual, bool):
            return actual is want
        return isinstance(actual, str) and actual.strip().lower() == ("true" if want else "false")
    if _is_number(want):
        if _is_number(actual):
            return actual == want
        if isinstance(actual, str) and NUMERIC.match(actual.strip()):
            text = actual.strip()
            return (float(text) if "." in text else int(text)) == want
        return False
    if isinstance(want, str):
        if isinstance(actual, str):
            return actual.strip() == want.strip()
        return _is_number(actual) and str(actual) == want.strip()
    return False


def _expect_problem(expect, allowed=("field",), pick=False):
    """Why an expectation is out of shape, or None: one matcher (a numeric band is one or both bounds, R27), a field with
    any one matcher (its own text is searched: R27a's field matchers, kept by R25), a scalar to compare, a non-empty
    string to find, a regular expression Python compiles. pick says the reading is a named read's pick (R27, R1 part
    a), whose value is the pick itself: a numeric band then needs no field, and count is allowed."""
    if not isinstance(expect, dict):
        return "an expectation must be a mapping"
    extra = sorted(str(k) for k in set(expect) - set(MATCHERS) - set(NUMERIC_MATCHERS) - set(COUNT_MATCHERS)
                   - set(allowed))
    if extra:
        return "unknown expectation key %s" % ", ".join(extra)
    kinds = [k for k in MATCHERS + NUMERIC_MATCHERS + COUNT_MATCHERS if k in expect]
    bounds = [k for k in kinds if k in NUMERIC_MATCHERS]
    counts = [k for k in kinds if k in COUNT_MATCHERS]
    others = [k for k in kinds if k not in NUMERIC_MATCHERS and k not in COUNT_MATCHERS]
    if counts:
        # (R27: count is how many nodes the pick selected -- one whole number, or a band of them)
        if not pick:
            return "count belongs to a named read's pick"
        if len(kinds) != 1:
            return "count stands alone, not with %s" % " and ".join(k for k in kinds if k != "count")
        want = expect["count"]
        if isinstance(want, dict):
            if not want or set(want) - set(NUMERIC_MATCHERS):
                return "count takes a whole number, or at_least and at_most of one"
            for bound in NUMERIC_MATCHERS:
                if bound in want and not _is_count(want[bound]):
                    return "count.%s needs a whole number from 0" % bound
            return None
        return None if _is_count(want) else "count takes a whole number, or at_least and at_most of one"
    # (a numeric band is one or both bounds; any other matcher stands alone)
    if len(others) > 1 or (others and bounds) or not kinds:
        # (the message of an expectation with no numeric matcher is the one it always had)
        named = MATCHERS + NUMERIC_MATCHERS if bounds else MATCHERS
        return "exactly one of %s, not %s" % ("/".join(named), " and ".join(kinds) or "none")
    if bounds:
        if "field" not in expect and not pick:
            return "%s needs a field" % bounds[0]
        if "field" in expect and (not isinstance(expect["field"], str) or not FIELD.match(expect["field"])):
            return "field must be a plain field name"
        for bound in bounds:
            if not _is_number(expect[bound]) or expect[bound] - expect[bound] != 0:
                return "%s needs a finite number" % bound
        return None
    kind = others[0]
    want = expect[kind]
    if "field" in expect:
        if not isinstance(expect["field"], str) or not FIELD.match(expect["field"]):
            return "field must be a plain field name"
    if kind in ("equals", "not_equals"):
        return None if isinstance(want, (str, bool)) or _is_number(want) else "%s needs a string, number or boolean" % kind
    if not isinstance(want, str) or not want:
        return "%s needs a non-empty string" % kind
    if kind in ("regex", "not_regex"):
        return _regex_problem(kind, want)
    return None


def _regex_problem(kind, want):
    try:
        re.compile(want)
    except re.error as error:
        return "%s %r does not compile as a Python regular expression: %s" % (kind, _private_qe_result(want), _scrub(_private_error_message(error)))
    return None


def _expect_holds(expect, record):
    """The runner's hard precondition/proof barrier; the controller still independently judges product evidence.
    One matcher, typed: `equals: 2` is the value 2 (a field's, or the whole trimmed stdout), never "2" inside "spoke2"."""
    if isinstance(expect, dict) and "capture" in expect:
        return _capture_expect_holds(expect, record)
    if not isinstance(record, dict) or record.get("completed") is not True or record.get("exit_code") != 0:
        return False
    # (R27, R1 part a: a named read's pick is the reading -- its nodes, which count counts and the other matchers read
    # when there is one of them -- so no field names it)
    picked = record.get("picked")
    picked = picked if isinstance(picked, list) else None
    if _expect_problem(expect, pick=picked is not None) is not None:
        return False
    if picked is not None and "field" not in expect:
        return _picked_holds(expect, picked)
    kind = next(k for k in MATCHERS + NUMERIC_MATCHERS if k in expect)
    want = expect[kind]
    if "field" in expect:
        fields = record.get("fields")
        if not isinstance(fields, dict) or expect["field"] not in fields:
            return False
        if kind in NUMERIC_MATCHERS:
            # (the field's number, as _scalar_equals reads one: a number, or a plain numeric string, never a boolean; a
            # declared band is both of its bounds, R27)
            value = fields[expect["field"]]
            if isinstance(value, str) and NUMERIC.match(value.strip()):
                value = float(value.strip())
            if not _is_number(value) or value - value != 0:
                return False
            return all(value >= expect[bound] if bound == "at_least" else value <= expect[bound]
                       for bound in NUMERIC_MATCHERS if bound in expect)
        if kind in ("equals", "not_equals"):
            same = _scalar_equals(fields[expect["field"]], want)
            return same if kind == "equals" else not same
        # (R27a: a field may be searched or matched as its own text: `{field: state, regex: "^up"}` is one check of that
        # field, never of the whole answer. D25-03: a null, absent or non-text field is NO text to search -- it is never
        # read as the empty string, which a `not_contains` would pass on a value that is not there at all. An empty
        # STRING field is text, and the matcher judges it; what refuses a proof made of it is the repair decision.)
        text = fields[expect["field"]]
        if not isinstance(text, str):
            return False
    else:
        text = record.get("stdout")
    if not isinstance(text, str):
        return False
    if kind in ("equals", "not_equals"):
        # (an empty answer is no value: it neither equals nor differs from one)
        if not text.strip():
            return False
        same = _scalar_equals(text, want)
        return same if kind == "equals" else not same
    # (R32/D25B-04 and F2's v24 rule, kept together: a command that RAN and exited 0 and printed nothing is a reading,
    # so `not_contains`/`not_regex` hold on it -- the absence of the text is the reading. A positive matcher on nothing
    # is no positive proof, and that is refused where `restored` is decided (`_positive_proof`), never here, so the
    # matcher stays the shared table Ilai's controller judges with. A record that did not run, was cut, or holds no
    # stdout member at all is refused above.)
    try:
        if kind == "contains":
            return want in text
        if kind == "not_contains":
            return want not in text
        found = re.search(want, text, re.M) is not None
    except re.error:
        return False
    return found if kind == "regex" else not found


def _is_count(value):
    return type(value) is int and value >= 0


def _picked_holds(expect, picked):
    """A named read's pick (R27, R1 part a): count is how many nodes it selected; every other matcher reads the one
    node it selected. A pick that selected more than one node is no single value, so no matcher but count holds on it."""
    kind = next(k for k in MATCHERS + NUMERIC_MATCHERS + COUNT_MATCHERS if k in expect)
    if kind == "count":
        want = expect["count"]
        if isinstance(want, dict):
            return all(len(picked) >= want[bound] if bound == "at_least" else len(picked) <= want[bound]
                       for bound in NUMERIC_MATCHERS if bound in want)
        return len(picked) == want
    if len(picked) != 1:
        return False
    value = picked[0]
    if kind in NUMERIC_MATCHERS:
        number = value
        if isinstance(number, str) and NUMERIC.match(number.strip()):
            number = float(number.strip())
        if not _is_number(number) or number - number != 0:
            return False
        return all(number >= expect[bound] if bound == "at_least" else number <= expect[bound]
                   for bound in NUMERIC_MATCHERS if bound in expect)
    if kind in ("equals", "not_equals"):
        same = _picked_equals(value, expect[kind])
        return same if kind == "equals" else not same
    text = _picked_text(value)
    if kind == "contains":
        return expect["contains"] in text
    if kind == "not_contains":
        return expect["not_contains"] not in text
    try:
        found = re.search(expect[kind], text, re.M) is not None
    except re.error:
        return False
    return found if kind == "regex" else not found


def _picked_equals(value, want):
    """A picked value against a declared one, typed as a field's is (a boolean is never a number): a list or an object
    is never equal to a scalar, and a scalar follows _scalar_equals."""
    if isinstance(value, (dict, list)):
        return False
    return _scalar_equals(value, want)


def _picked_text(value):
    """A picked value as the text a matcher searches: a string is itself, anything else its canonical JSON."""
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        return ""


def _exec(device, cmd, container=False, timeout=60):
    # (QE's execute logs and returns "" on failure: an empty answer is recorded as such, never as a negative result)
    if container and "'" in cmd:
        raise ValueError("a container command cannot contain single quotes (QE wraps it in bash -c '...')")
    return device.execute(cmd, container=container, timeout=timeout) or ""


# ---- named reads and the dry run (Runner 27, R1 part a) ----
# BWAN-22753 lost four lab runs to recipe errors, and the third was a hand-written shell proof of a gateway's own JSON:
# `infcli.py --wan --json` prints a text table (the flag must come BEFORE the command), so every grep proof failed.
# Lab's own probe table already knew the fixed commands (agent/src/lab/infiot/probes.ts BASIC). A recipe may name one
# of them instead of writing shell, and pick a value out of the JSON it answers with. Each name is ONE fixed command in
# the dataplane container, and its JSON shapes are the product's own:
#   infcli.py --json --<x>   infiot R7.0.166 imginst/gw/gwinst/pkgdata/opt/infiot/bin/infcli.py (the dumps read the
#                            members the matchers address: --wan's interface/tx_bw/state, --overlays'
#                            dsps_local_up/dsps_remote_up, --pathstats' overlay_ip/tx_stats)
#   --filter_flows           the same file's filter_flow_dump (SIP/DIP/SPORT/DPORT/L4PROTO); QE builds exactly this
#                            command in dplane/infiot/topology/devices/infiot_branch.py flow_dump and counts
#                            flow["txif"] in dplane/tests/load_balance_overlay/overlay_loadbalance_basic.py
#   bgp                      FRR's own JSON summary, as Lab's probe table runs it
INFCLI = "/opt/infiot/bin/infcli.py"
READ_COMMANDS = {
    "routes": INFCLI + " --json --rt",
    "nht": INFCLI + " --json --nht",
    "bgp": '/usr/bin/vtysh -c "show bgp ipv4 summary json"',
    "overlays": INFCLI + " --json --overlays",
    "paths": INFCLI + " --json --paths",
    "qoe": INFCLI + " --json --qoe",
    "interfaces": INFCLI + " --json --show_interfaces",
    "links": INFCLI + " --json --lmon_links",
    "wan": INFCLI + " --json --wan",
    "pathstats": INFCLI + " --json --pathstats",
    "nat": INFCLI + " --json --nat",
    "pfkey": INFCLI + " --json --pfkey",
    "ha": INFCLI + " --json --ha_get",
    "policy": INFCLI + " --json --policy ALL",
    "flows": INFCLI + " --json --filter_flows",
}
READ_NAMES = tuple(sorted(READ_COMMANDS))
FLOW_READS = frozenset(("flows",))
# (the same validated 5-tuple Lab's probe table takes, in infcli's own argument names)
FLOW_FILTER = ("source", "destination", "sourcePort", "destinationPort", "protocol")
FLOW_ARGUMENTS = {"source": "SIP", "destination": "DIP", "sourcePort": "SPORT", "destinationPort": "DPORT",
                  "protocol": "L4PROTO"}
READ_TIMEOUT = 60
PICK_CHARS = 512
# (the portal's Path grammar, with a literal where it takes the operation's key: member, member[k=v], [=v], [#i])
_PICK_SEGMENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)"
                           r"(?:\[(?:#([0-9]{1,6})|([A-Za-z_][A-Za-z0-9_]*)?=([^\[\]=\s]{1,64}))\])?")
# (a read's document may BE the list, so the first segment may select out of it with no member named)
_PICK_SELECT = re.compile(r"\[(?:#([0-9]{1,6})|([A-Za-z_][A-Za-z0-9_]*)?=([^\[\]=\s]{1,64}))\]")
_PICK_CONTROL = re.compile(r"[\x00-\x20\x7f-\x9f]")


def _pick_problem(text):
    """Why a pick is off the portal path grammar, or None. A pick is the engine's Path grammar (ilai_portal_engine.Path:
    members joined by dots, each optionally selecting list elements) with a literal in place of the operation's key."""
    if not isinstance(text, str) or not text:
        return "a pick is a dotted path, such as [interface=GE3].tx_bw"
    if len(text) > PICK_CHARS:
        return "a pick is at most %d characters" % PICK_CHARS
    if _PICK_CONTROL.search(text):
        return "a pick holds no spaces or control characters"
    for position, part in enumerate(text.split(".")):
        if _pick_segment(part, position == 0) is not None:
            continue
        return "pick %s has a segment that is not the path grammar (member, member[k=v], [=v] or [#i])" % (
            _private_log_arg(text))
    return None


def _pick_segment(part, first):
    """One pick segment as (member, index, attribute, literal), or None: a member with an optional selection, and, as
    the first segment, a selection of the document itself (a read that answers with a list)."""
    match = _PICK_SEGMENT.fullmatch(part)
    if match:
        return match.groups()
    if first:
        match = _PICK_SELECT.fullmatch(part)
        if match:
            return (None,) + match.groups()
    return None


def _pick_literal(text):
    """A pick's literal: true, false, null, a number, or the text itself (a JSON value, never a pattern)."""
    if text == "true":
        return True
    if text == "false":
        return False
    if text == "null":
        return None
    if NUMERIC.match(text):
        return float(text) if "." in text else int(text)
    return text


def _pick_equal(value, wanted):
    """A JSON-typed comparison: a boolean is never a number, and a number is the number a numeric string spells."""
    if isinstance(value, bool) or isinstance(wanted, bool):
        return value is wanted
    if _is_number(value) and _is_number(wanted):
        return value == wanted
    return value == wanted if isinstance(value, str) and isinstance(wanted, str) else False


def _pick_nodes(document, text):
    """Every node a pick selects (the engine's Path walk, except that a selection may take more than one element): a
    member, the elements whose member equals a literal, the elements equal to one, or the element at an index."""
    nodes = [document]
    for position, part in enumerate(text.split(".")):
        member, index, attribute, literal = _pick_segment(part, position == 0)
        following = []
        for value in nodes:
            if member is None:
                child = value
            elif isinstance(value, dict) and member in value:
                child = value[member]
            else:
                continue
            if index is None and attribute is None and literal is None:
                following.append(child)
                continue
            if not isinstance(child, list):
                continue
            if index is not None:
                position = int(index)
                if position < len(child):
                    following.append(child[position])
                continue
            wanted = _pick_literal(literal)
            for element in child:
                if attribute is None:
                    if _pick_equal(element, wanted):
                        following.append(element)
                elif isinstance(element, dict) and attribute in element and _pick_equal(element[attribute], wanted):
                    following.append(element)
        nodes = following
    return nodes


def _flow_filter_problems(value):
    """The flows read's filter: the same validated 5-tuple Lab's probe table takes, and nothing else."""
    if not isinstance(value, dict) or not value:
        return ["a flows filter names at least one of %s" % ", ".join(FLOW_FILTER)]
    problems = []
    if set(value) - set(FLOW_FILTER):
        problems.append("a flows filter takes only %s" % ", ".join(FLOW_FILTER))
    for name in ("source", "destination"):
        if name in value and not _is_ipv4(value[name]):
            problems.append("filter.%s: a valid IPv4 address" % name)
    for name in ("sourcePort", "destinationPort"):
        if name in value and not (type(value[name]) is int and 1 <= value[name] <= 65535):
            problems.append("filter.%s: a port from 1 to 65535" % name)
    if "protocol" in value and value["protocol"] not in ("tcp", "udp", "icmp"):
        problems.append("filter.protocol: tcp, udp or icmp")
    return problems


def _is_ipv4(value):
    try:
        _ipv4(value, "filter")
    except ValueError:
        return False
    return True


def _filter_problems(item):
    """Why a named read's filter is out of shape, or []: only the flows read takes one."""
    if "filter" not in item:
        return []
    if item.get("read") not in FLOW_READS:
        return ["filter belongs to the flows read"]
    return _flow_filter_problems(item["filter"])


def _read_command(name, flow_filter=None):
    """The one fixed command a named read runs, in the container: the filter is its arguments, never its text."""
    command = READ_COMMANDS[name]
    if name in FLOW_READS and isinstance(flow_filter, dict):
        for key in FLOW_FILTER:
            if key in flow_filter:
                command += " %s %s" % (FLOW_ARGUMENTS[key], flow_filter[key])
    return command


def _read_item_problems(item, roles):
    """Why a named read is out of shape, or []: its device, its name, its filter and its pick."""
    problems = []
    if "exec" in item:
        problems.append("a read is either a named read or a command, never both")
    if not _known(item.get("dev"), roles):
        problems.append("a named read needs a known device (dev)")
    if item.get("read") not in READ_COMMANDS:
        problems.append("a read is one of %s" % ", ".join(READ_NAMES))
    problems.extend(_filter_problems(item))
    if "pick" in item:
        problem = _pick_problem(item["pick"])
        if problem:
            problems.append(problem)
    return problems


def _proof_problem(proof, roles):
    """Why a trigger's or a wait's proof is out of shape, or None: a command, or a named read, on a known device, with
    an expectation."""
    if not isinstance(proof, dict) or not _known(proof.get("dev"), roles):
        return "a proof names a known device"
    if not isinstance(proof.get("expect"), dict):
        return "a proof has an expectation"
    if "read" in proof:
        found = _read_item_problems(proof, roles)
        return found[0] if found else None
    if not isinstance(proof.get("exec"), str) or not proof["exec"]:
        return "a proof names a command or a named read"
    return None


def _read_document(device, name, flow_filter=None):
    """One named read: the fixed command in the container, and the JSON the runner parsed itself. A read that did not
    run, failed, or is not JSON raises: it is no reading, and the runner never takes it for an empty answer."""
    record = _observe(device, _read_command(name, flow_filter), True, READ_TIMEOUT)
    if record.get("completed") is not True or record.get("exit_code") != 0:
        raise ValueError("the %s read did not complete (exit %s)" % (name, record.get("exit_code")))
    try:
        return record, json.loads(record.get("stdout") or "")
    except ValueError:
        raise ValueError("the %s read is not JSON, so there is nothing to pick out of it" % name) from None


def _read_record(record, name, document, flow_filter=None, pick=None):
    """A named read's record: the command's own evidence, the name it was read by, and the nodes the pick selected."""
    nodes = [document] if pick is None else _pick_nodes(document, pick)
    out = {key: value for key, value in record.items() if key != "stdout"}
    out.update({"read": name, "picked": nodes, "count": len(nodes), "stdout": "",
                "stdout_bytes": len(record.get("stdout") or "")})
    if flow_filter is not None:
        out["filter"] = dict(flow_filter)
    if pick is not None:
        out["pick"] = pick
    return out


def _named_read(device, name, flow_filter=None, pick=None):
    """A named read as an observation: its record, and the value the pick selected."""
    record, document = _read_document(device, name, flow_filter)
    return _read_record(record, name, document, flow_filter, pick)


def _proof_reading(device, proof):
    """A trigger's or a wait's proof read: a command, or a named read (R27, R1 part a)."""
    if "read" in proof:
        return _named_read(device, proof["read"], proof.get("filter"), proof.get("pick"))
    return _observe(device, proof["exec"], proof.get("container", False), proof.get("timeout", 60))


def _recipe_reads(recipe):
    """Every named read the recipe runs, once per device and read and filter, with the picks it makes of it: the dry
    run reads each one once, whatever the recipe names it for."""
    found, order = {}, []

    def add(item):
        if not isinstance(item, dict) or "read" not in item:
            return
        flow_filter = item.get("filter") if isinstance(item.get("filter"), dict) else None
        key = (item.get("dev"), item.get("read"), json.dumps(flow_filter, sort_keys=True))
        if key not in found:
            found[key] = {"dev": item.get("dev"), "read": item.get("read"), "filter": flow_filter, "picks": []}
            order.append(key)
        if isinstance(item.get("pick"), str) and item["pick"] not in found[key]["picks"]:
            found[key]["picks"].append(item["pick"])

    for key in ("preconditions", "observe"):
        for item in _items(recipe, key):
            add(item)
    for step in _items(recipe, "trigger"):
        proof = step.get("proof")
        if isinstance(proof, dict):
            add(proof)
    return [found[key] for key in order]


def _dry_run(devices, recipe):
    """R27 (R1 part a): before setup's first write, read every named read the recipe uses once on the device it names.
    A read that does not parse, or a pick that selects nothing, is a recipe error (RECIPE_READ): nothing is written and
    there is nothing to put back. The value itself may differ -- it is the state before the change."""
    for read in _recipe_reads(recipe):
        where = "%s read on %s" % (read["read"], read["dev"])
        if read["read"] not in READ_COMMANDS:
            raise _RunnerRefusal("RECIPE_READ", "the %s: no such read" % _private_log_arg(where))
        device = devices.get(read["dev"]) if isinstance(devices, dict) else None
        if device is None:
            raise _RunnerRefusal("RECIPE_READ", "the %s: it is no device of this recipe" % _private_log_arg(where))
        try:
            _, document = _read_document(device, read["read"], read["filter"])
        except Exception as error:
            raise _RunnerRefusal("RECIPE_READ", "the %s: %s" % (
                _private_log_arg(where), _scrub(_private_error_message(error)))) from None
        for pick in read["picks"]:
            if not _pick_nodes(document, pick):
                raise _RunnerRefusal("RECIPE_READ", "the %s: pick %s selects nothing" % (
                    _private_log_arg(where), _private_log_arg(pick)))


def _ipv4(value, what):
    if not isinstance(value, str):
        raise ValueError("%s must be an IPv4 address" % _private_log_arg(what))
    try:
        ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as error:
        raise ValueError("%s must be an IPv4 address" % _private_log_arg(what)) from error
    return value


def _bgp_session(device, action, stated_before=None):
    """Default-VRF reachability and TCP direction of one explicit controller peer. No neighbor is
    created or deleted. A refresh uses QE's existing in-container FRR method, not a service restart.
    """
    if not isinstance(action, dict) or set(action) - {"device", "neighbor", "direction", "state", "refresh"}:
        raise ValueError("bgp_session: unknown or malformed field")
    neighbor = _ipv4(action.get("neighbor"), "bgp_session.neighbor")
    if action.get("direction") != "controller_initiated" or action.get("state") != "established":
        raise ValueError("bgp_session supports direction controller_initiated and state established")
    refresh = action.get("refresh", False)
    if not isinstance(refresh, bool):
        raise ValueError("bgp_session.refresh must be a boolean")

    def read():
        if not isinstance(device, dict):
            controllers = device.get_controllers()
            if not any(isinstance(c, dict) and c.get("ovlay_ipv4") == neighbor for c in controllers):
                raise ValueError("%s has no configured controller %s" % _private_log_arg((device.name, neighbor)))
        rows = device.vtysh_execute("show ip bgp vrf all neighbors json", json=True)
        if not isinstance(rows, dict):
            raise ValueError("FRR's neighbor detail is not a JSON object")
        default = rows.get("default")
        peer = default.get(neighbor) if isinstance(default, dict) else None
        if not isinstance(peer, dict):
            raise ValueError("the default-VRF BGP neighbor %s is absent or has malformed evidence" % _private_log_arg(neighbor))
        host, remote = peer.get("hostRemote"), peer.get("portRemote")
        local_port = peer.get("portLocal")
        direction = (
            host == neighbor
            and isinstance(remote, int)
            and not isinstance(remote, bool)
            and remote == 179
            and isinstance(local_port, int)
            and 0 < local_port < 65536
            and local_port != 179
        )
        established = peer.get("bgpState") == "Established"
        if not established or not direction:
            raise ValueError("BGP neighbor %s is not an established controller-initiated session" % _private_log_arg(neighbor))
        uptime = peer.get("peerUptimeMsec")
        if uptime is not None and (not isinstance(uptime, int) or isinstance(uptime, bool) or uptime < 0):
            raise ValueError("FRR gave a malformed peer uptime")
        return {
            "session": {
                "local": "%s:%s" % (peer.get("hostLocal"), local_port),
                "peer": "%s:179" % neighbor,
                "direction": "controller_initiated",
                "state": "ESTAB",
            },
            "uptime_ms": uptime,
        }

    before = read()
    if refresh:
        before_ms = before["uptime_ms"]
        if before_ms is None:
            raise ValueError("BGP refresh needs the preceding session's uptime; refusing a blind refresh")
        if stated_before is not None:
            before_ms = stated_before
        device.vtysh_execute("clear ip bgp %s" % neighbor)
        last = None
        for attempt in range(13):
            try:
                now = read()
                if now["uptime_ms"] is not None and now["uptime_ms"] < before_ms:
                    last = now
                    break
            except (ValueError, AttributeError) as error:
                last = error
            time.sleep(2)
        if not isinstance(last, dict):
            raise ValueError("BGP refresh did not re-establish %s with reset uptime" % _private_log_arg(neighbor))
        before["refreshed"] = True
        before["uptime_after_ms"] = last["uptime_ms"]
        before["session"] = last["session"]
    return {"kind": "bgp_session", "role": action.get("device"), "neighbor": neighbor, **before}


def _overlay_paths(device, peer):
    """Only actual --overlays entries through QE; path absence is not inferred from a CLI's echo."""
    rows = device.run_infcli_json("--overlays")
    if not isinstance(rows, list):
        raise ValueError("QE's --overlays answer is not a JSON list")
    fields = ("dsps_lpathid", "dsps_rpathid", "dsps_local_up", "dsps_remote_up")
    result = []
    for row in rows:
        if not isinstance(row, dict) or "dsps_overlay_ip" not in row:
            raise ValueError("QE's --overlays answer contains malformed path evidence")
        if row["dsps_overlay_ip"] == peer:
            if not all(k in row for k in fields):
                raise ValueError("the target overlay path omits a required state field")
            result.append(
                {
                    "peer": peer,
                    "local_path": row["dsps_lpathid"],
                    "remote_path": row["dsps_rpathid"],
                    "local_up": row["dsps_local_up"],
                    "remote_up": row["dsps_remote_up"],
                }
            )
    return result


def _overlay_action(device, peer, operation):
    """An explicit source-backed all-path impairment/reprovision, with the in-container CLI.
    --debug_overlay OPID provision/deprovision preserves the persistent peer. It does not fabricate
    a packet-drop counter: no dedicated impairment counter is exposed by this product interface.
    """
    _ipv4(peer, "overlay.peer")
    if operation not in ("provision", "deprovision"):
        raise ValueError("unsupported typed overlay operation")
    command = "/opt/infiot/bin/infcli.py --debug_overlay OVERLAYIP %s OPID %s" % (peer, operation)
    command_result = _observe(device, command, container=True, timeout=120)
    paths = _overlay_paths(device, peer)
    effective = (
        command_result["exit_code"] == 0
        and command_result["completed"]
        and ((operation == "deprovision" and not paths) or (operation == "provision" and bool(paths)))
    )
    return {
        "command": command_result,
        "effective": effective,
        "peer": peer,
        "paths": paths,
        **({} if effective else {"error": "overlay operation did not change the target path state as required"}),
    }


# A repair's bounds: how long its proofs are read after each attempt (s), how often, and how many attempts.
# (R27: wider bounds, and the poll interval may be 1 s, so a repair whose proofs hold is credited at once)
REPAIR_LIMITS = {"wait": (10, 3600), "interval": (1, 600), "attempts": (1, 10)}
REPAIR_PROOFS = 48  # (R27: a repair may prove as many read-only checks as the scenario needs)
REPAIR_PATH = re.compile(r"^/[A-Za-z0-9_./-]+$")


def _typed_absolute_path(value):
    return isinstance(value, str) and len(value) <= 4096 and REPAIR_PATH.fullmatch(value) and ".." not in value.split("/")


def _reprovision_peer(device, peer):
    """Only `peer`'s overlay paths on one gateway, deprovisioned then provisioned again, as tunnel_path_loss's restore
    reprovisions its owned paths (infcli.py --debug_overlay OVERLAYIP <peer> OPID deprovision|provision; the persistent
    peer is kept). Paths already absent are only provisioned. Each operation is proved by the paths' state, read again."""
    before = _overlay_paths(device, peer)
    steps = []
    if before:
        steps.append(dict(_overlay_action(device, peer, "deprovision"), operation="deprovision"))
    provision = _overlay_action(device, peer, "provision")
    steps.append(dict(provision, operation="provision"))
    return {
        "kind": "reprovision_peer",
        "peer": peer,
        "before": before,
        "steps": steps,
        "effective": provision["effective"],
        "paths": provision["paths"],
    }


def _positive_proof(expect, record):
    """Whether an expectation proves something PRESENT -- an equals, a contains, a regex, a bound -- rather than the
    absence of something (not_equals, not_contains, not_regex), and whether it has text to prove it on. R25 (D25-03,
    D25B-04): an absence reading can hold on a value that is not there at all, and an empty answer matches `^$`, so
    neither is an independent proof that a repair changed anything."""
    if not isinstance(expect, dict) or any(kind in expect for kind in ("not_equals", "not_contains", "not_regex")):
        return False
    if any(kind in expect for kind in ("contains", "regex")):
        text = record.get("fields", {}).get(expect["field"]) if "field" in expect else record.get("stdout")
        return isinstance(text, str) and bool(text.strip())
    return True


def _repair(testbed, result):
    """A quarantined testbed repaired by one bounded operation, then proved by read-only reads (ILAI_REPRO_REPAIR).

    Everything is checked before anything changes. Each attempt runs the operation, then reads every proof every
    `interval` s for up to `wait` s, and stops at the first read in which they all hold; at most `attempts` attempts.
    What was read is recorded (the first read and the last two of each attempt); `restored` is only the runner's own
    reading: the controller judges the reads itself, and a repair is never evidence about a fix.
    """
    path = _env("ILAI_REPRO_REPAIR", REPAIR_PATH)
    spec = json.loads(_private_input_text(path, follow_symlinks=True))  # Carrier-owned legacy path.
    if not isinstance(spec, dict) or set(spec) - {"devices", "op", "proof", "wait", "interval", "attempts"}:
        raise ValueError("repair: unknown or malformed field")
    roles = spec.get("devices")
    if not isinstance(roles, dict) or not roles or not all(isinstance(v, str) for v in roles.values()):
        raise ValueError("repair.devices must map roles to testbed devices")
    devices = {role: testbed.devices[name] for role, name in roles.items()}
    op = spec.get("op")
    if not isinstance(op, dict) or list(op) != ["reprovision_peer"]:
        raise ValueError("repair supports only reprovision_peer; nothing else is inferred")
    action = op["reprovision_peer"]
    if not isinstance(action, dict) or set(action) != {"device", "peer"} or action["device"] not in devices:
        raise ValueError("reprovision_peer needs a known device and a peer")
    peer = _ipv4(action["peer"], "reprovision_peer.peer")
    target = devices[action["device"]]
    if getattr(target, "type", "") != "InfiotRouter":
        raise ValueError("reprovision_peer needs a mapped Infiot gateway")
    proofs = spec.get("proof")
    if not isinstance(proofs, list) or not 1 <= len(proofs) <= REPAIR_PROOFS:
        raise ValueError("repair needs 1 to %d read-only proofs" % REPAIR_PROOFS)
    names = []
    for proof in proofs:
        if not isinstance(proof, dict) or "name" not in proof or not isinstance(proof.get("expect"), dict):
            raise ValueError("a repair proof needs a name and an expect")
        proof["name"] = _private_check_evidence_name(proof["name"])
        names.append(proof["name"])
        flow = proof.get("flow")
        if flow is not None:
            if not isinstance(flow, dict) or flow.get("device") not in devices:
                raise ValueError("a repair proof's flow needs a known device")
            _flow_args(flow)
        elif proof.get("dev") not in devices or not isinstance(proof.get("exec"), str) or not proof["exec"]:
            raise ValueError("a repair proof needs a known device and a read")
    if len(set(names)) != len(names):
        # (R32, D25B-04: a repair's readings are kept by proof name, so two proofs of one name collapse into one reading --
        # a later healthy read of the shared name would replace a failed peer's, and the repair would be called proved on
        # one of them alone.)
        raise ValueError("repair proof names must be unique: %s" % ", ".join(sorted({n for n in names if names.count(n) > 1})))
    _check_after(proofs)
    _reject_echo_assertions({"preconditions": proofs})
    # (a transient reading, `after: false`, is not read again after a cleanup, so it proves no repair either)
    skipped = [proof["name"] for proof in proofs if _after_flag(proof.get("after")) is False]
    proofs = [proof for proof in proofs if _after_flag(proof.get("after")) is not False]
    if skipped:
        result["after_skipped"] = skipped
    if not proofs:
        raise ValueError("repair needs at least one proof that is read again after a cleanup (not after: false)")

    def bound(key):
        low, high = REPAIR_LIMITS[key]
        value = spec.get(key)
        if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
            raise ValueError("repair.%s must be %d to %d" % _private_log_arg((key, low, high)))
        return value

    wait, interval, attempts = bound("wait"), bound("interval"), bound("attempts")

    def read(proof):
        try:
            if "flow" in proof:
                return _typed_flow(devices[proof["flow"]["device"]], proof["flow"])
            return _observe(devices[proof["dev"]], proof["exec"], proof.get("container", False), proof.get("timeout", 60))
        except Exception as error:
            return {"command": proof.get("exec"), "stdout": "", "stderr": _scrub(_private_error_message(error)), "exit_code": None, "completed": False}

    record = {"op": {"reprovision_peer": {"device": action["device"], "peer": peer}}, "attempts": [], "restored": False}
    result["repair"] = record
    for _ in range(attempts):
        attempt = {"op": None, "reads": []}
        record["attempts"].append(attempt)
        # (said before it changes anything: a repair cut short still says it began)
        _write(result)
        try:
            attempt["op"] = _reprovision_peer(target, peer)
        except Exception as error:
            attempt["op"] = {"kind": "reprovision_peer", "peer": peer, "effective": False, "error": _scrub(_private_error_message(error))}
        deadline = time.time() + wait
        held = False
        while True:
            records = {proof["name"]: read(proof) for proof in proofs}
            held = all(_expect_holds(proof["expect"], records[proof["name"]]) for proof in proofs)
            attempt["read_count"] = attempt.get("read_count", 0) + 1
            attempt["reads"].append({"at": time.time(), "records": records, "held": held})
            # (a bounded record: the first read, and the last two)
            if len(attempt["reads"]) > 3:
                del attempt["reads"][1]
            if held or time.time() + interval > deadline:
                break
            time.sleep(interval)
        if held:
            # (R25, D25-03: `restored` is the runner's own reading of a repair that WORKED. The operation's own reading
            # (its effective) or independent positive proofs decide: an absence reading holding while the operation did
            # not take effect proves nothing -- the value may simply not be there.)
            effective = isinstance(attempt["op"], dict) and attempt["op"].get("effective") is True
            independent = all(_positive_proof(proof["expect"], records[proof["name"]]) for proof in proofs)
            record["restored_why"] = "the operation took effect" if effective else (
                "the proofs held and prove something present" if independent else "an absence reading only")
            if effective or independent:
                record["restored"] = True
                break


def _flow_args(args):
    """An observe/precondition `flow`: (destination IPv4, port, field), or why not."""
    if not isinstance(args, dict) or set(args) - {"device", "destination", "field"}:
        raise ValueError("flow: unknown or malformed field")
    destination = args.get("destination")
    field = args.get("field", "txovl")
    if not isinstance(destination, str) or not isinstance(field, str) or not re.match(r"^[a-z][a-z0-9_]+$", field):
        raise ValueError("flow.destination/field is not valid")
    ip, sep, port = destination.rpartition(":")
    if not sep or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("flow.destination must be IPv4:port")
    _ipv4(ip, "flow.destination")
    return ip, int(port), field


def _typed_flow(device, args):
    """The latest exact destination/port flow, retaining only its requested fields. This distinguishes an
    absent flow from a flow that still has txovl/Direct. `direct_paths` is not a native product field."""
    ip, port, field = _flow_args(args)
    # The existing QE helper constructs exactly this CLI. Capture its actual exit/status and parse known stdout;
    # retaining selected fields avoids a whole terminal dump. Typed expectations address `fields`, not the command.
    command = "/opt/infiot/bin/infcli.py --json --filter_flows DIP %s DP %s" % (ip, port)
    record = _observe(device, command, container=True)
    if record["exit_code"] != 0 or not record["completed"]:
        raise ValueError("QE's exact filtered flow command failed")
    payload = record["stdout"]
    try:
        flows = json.loads(payload)
    except json.JSONDecodeError as error:
        raise ValueError("QE's filtered flow evidence is not JSON") from error
    if not isinstance(flows, list) or any(not isinstance(flow, dict) for flow in flows):
        raise ValueError("QE's filtered flow evidence is not a JSON list; absence cannot be inferred")
    latest = None
    for flow in flows:
        if "fid" not in flow:
            raise ValueError("flow evidence has no fid; latest cannot be selected")
        try:
            newer = latest is None or int(flow["fid"]) > int(latest["fid"])
        except (TypeError, ValueError):
            raise ValueError("flow evidence has an invalid fid; latest cannot be selected") from None
        if newer:
            latest = flow
    kept = {k: latest[k] for k in (field, "desttype", "pathid", "rxpkts", "txpkts") if latest and k in latest}
    if latest and field not in kept:
        raise ValueError("the matched flow does not contain requested field %s" % _private_log_arg(field))
    values = {"present": latest is not None, **kept}
    record["stdout"] = ""
    record["stdout_bytes"] = len(payload)
    return {
        **record,
        "fields": values,
        "flow": {"fid": latest["fid"], **kept} if latest is not None else None,
        "present": latest is not None,
    }


def _parse_setup(recipe, roles):
    """The validation half of the setup: every typed action and the tenant labels it implies, checked against the
    recipe's roles, before anything changes. Returns (labels, parsed controller_mode entries, bgp_session actions,
    wan_link_probe_freq specs)."""
    actions = recipe.get("setup", [])
    if not isinstance(actions, list) or len(actions) > SETUP_ENTRIES:
        raise ValueError("setup must be a typed-action list of at most %d entries" % SETUP_ENTRIES)
    raw = recipe.get("tenant_labels", [])
    labels = (raw.split(",") if raw else []) if isinstance(raw, str) else list(raw) if isinstance(raw, list) else raw
    bgp = []
    parsed = []
    for entry in actions:
        # (R27: an entry may declare several typed actions — a device step and a controller mode, say — each still its own
        # action with its own journalled change and inverse; one action per entry is still the plain form.)
        if not isinstance(entry, dict) or not entry:
            raise ValueError("a setup entry is one object with one or more typed actions")
        for key, value in entry.items():
            if key == "wan_link_probe_freq" or key in _PORTAL_KEYS + _DEVICE_KEYS:
                continue  # (the device engine's and the portal engine's own, checked there)
            if key == "bgp_session":
                if not isinstance(value, dict) or value.get("device") not in roles:
                    raise ValueError("typed setup's device is not in recipe.devices")
                bgp.append(value)
                continue
            if key != "controller_mode":
                raise ValueError("unsupported typed setup; no shell or portal fallback is inferred")
            mode = value
            if not isinstance(mode, dict) or mode.get("device") not in roles or set(mode) - {"device", "direct", "proxy"}:
                raise ValueError("controller_mode needs a known device and only direct/proxy")
            for setting in ("direct", "proxy"):
                if setting in mode:
                    if mode[setting] not in ("enable", "disable"):
                        raise ValueError("controller_mode.%s must be enable or disable" % _private_log_arg(setting))
                    if isinstance(labels, list):
                        labels.append("ns.controller.mode.%s=%s" % (setting, mode[setting]))
            parsed.append(
                {
                    "kind": "controller_mode",
                    "device": mode["device"],
                    "labels": ["ns.controller.mode.%s=%s" % (k, mode[k]) for k in ("direct", "proxy") if k in mode],
                }
            )
    labels = _tenant_labels(labels)
    _label_record(labels)  # (R33, D25B-08: the restore record of what this run adds must fit the carrier it travels in)
    # Validate every action before the managed setup changes anything.
    for action in bgp:
        if set(action) - {"device", "neighbor", "direction", "state", "refresh"}:
            raise ValueError("unsupported bgp_session; no neighbor create/delete/restart is inferred")
        _ipv4(action.get("neighbor"), "bgp_session.neighbor")
        if (
            action.get("direction") != "controller_initiated"
            or action.get("state") != "established"
            or not isinstance(action.get("refresh", False), bool)
        ):
            raise ValueError("unsupported bgp_session; no neighbor create/delete/restart is inferred")
    probes, problems = _wan_probe_specs(actions, roles)
    if problems:
        raise ValueError(problems[0][1])
    return labels, parsed, bgp, probes


def _prepare_setup(recipe, devices, result, testbed_gateways=None):
    """Parse every typed setup before any portal mutation. Then use the exact owned-label adapter, set the declared WAN
    link probe frequencies (only on tags this testbed's gateways alone use: `testbed_gateways`, name -> gateway, else the
    recipe's own gateways), verify the selected gateway's peer, and never create controller-managed BGP configuration.
    """
    labels, parsed, bgp, probes = _parse_setup(recipe, devices)
    active_devices = [device for device in devices.values() if device.name in _devices()]
    if labels:
        _tenant_labels_change(result, labels, active_devices)
    result["setup"] = parsed
    if probes:
        if testbed_gateways is None:
            testbed_gateways = {d.name: d for d in _gateways(list(devices.values()))}
        _prepare_wan_probe(result, probes, devices, testbed_gateways)
    for action in bgp:
        role = action["device"]
        device = devices[role]
        if not isinstance(device, dict):
            if getattr(device, "type", "") != "InfiotRouter":
                raise ValueError("bgp_session requires a mapped Infiot spoke/router")
        result["setup"].append(_bgp_session(devices[role], action))
    return bgp


def _restore_setup(recipe, devices, result):
    """Only refresh/provision what this run approved. Never manufacture a persistent BGP neighbor."""
    for entry in result.get("owned_overlays", []):
        restored = None
        for attempt in range(2):
            restored = _overlay_action(devices[entry["role"]], entry["peer"], "provision")
            if restored["effective"]:
                break
            time.sleep(5)
        if not restored["effective"]:
            raise ValueError("could not reprovision the target overlay after two attempts")
        entry["restored"] = True
        entry["restore"] = restored
    for entry in result.get("setup", []):
        if entry.get("kind") == "bgp_session":
            role = entry["role"]
            last = None
            for attempt in range(13):
                try:
                    _bgp_session(devices[role], {"neighbor": entry["neighbor"], "direction": "controller_initiated", "state": "established"})
                    last = None
                    break
                except (ValueError, AttributeError) as error:
                    last = error
                    time.sleep(2)
            if last is not None:
                raise ValueError("the original established BGP session was not restored: %s" % _private_error_message(last))


# A regex that is a plain literal (no metacharacter but the dot): an echo of it is an echo of the expected text.
ECHO_LITERAL = re.compile(r"^[A-Za-z0-9_. :/@=-]+$")


def _items(recipe, key):
    value = recipe.get(key) if isinstance(recipe, dict) else None
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _echo_pairs(recipe):
    """(where, command, expectation) for each expectation and the one command whose output it reads: a precondition
    and its own exec, a trigger or wait proof and its own exec, a baseline_fail/candidate_pass expectation and the exec
    of the observation it names. A marker in some other command is no echo of this one's answer."""
    for i, item in enumerate(_items(recipe, "preconditions")):
        if isinstance(item.get("exec"), str):
            yield "preconditions %s" % item.get("name", i), item["exec"], item.get("expect")
    for i, step in enumerate(_items(recipe, "trigger")):
        proof = step.get("proof")
        if isinstance(proof, dict) and isinstance(proof.get("exec"), str):
            yield "trigger[%d] proof" % i, proof["exec"], proof.get("expect")
    observations = {o["name"]: o for o in _items(recipe, "observe") if isinstance(o.get("name"), str)}
    for key in ("baseline_fail", "candidate_pass"):
        for item in _items(recipe, key):
            seen = observations.get(item.get("observe")) if isinstance(item.get("observe"), str) else None
            if seen is not None and isinstance(seen.get("exec"), str):
                yield "observe %s" % seen["name"], seen["exec"], item


def _echo_problems(recipe):
    """An expected string that its own command prints unconditionally (`echo X`, `printf X` at the start of a command
    of the line): that answer holds whatever the gateway does. `grep X`, `test && echo X` and `if ...; then echo X; fi`
    print it only on a condition; numbers, fields and equals compare a typed value and are never an echo."""
    problems, seen = [], set()
    for where, command, expect in _echo_pairs(recipe):
        if not isinstance(expect, dict):
            continue
        for key in ("contains", "regex"):
            value = expect.get(key)
            if not isinstance(value, str) or not value or (key == "regex" and not ECHO_LITERAL.match(value)):
                continue
            if (where, value) in seen:
                continue
            unconditional = r"(?:^|[;\n])\s*(?:echo|printf)\b[^;&|\n]*?(?<![\w])" + re.escape(value) + r"(?![\w])"
            if re.search(unconditional, command):
                seen.add((where, value))
                problems.append({
                    "where": where,
                    "message": "%s prints expected value %r unconditionally in its own command; read the value instead"
                    % (_private_known_secrets(where), _private_qe_result(value)),
                })
    return problems


def _reject_echo_assertions(recipe):
    problems = _echo_problems(recipe)
    if problems:
        raise ValueError(problems[0]["message"])


def _restore_owned_labels(result, devices):
    """Even when setup/preconditions stop a run, tenant changes owned by it are restored.
    This is environment cleanup, never a generic recipe cleanup that could undo an untriggered session.
    Only the devices the prepare was given are read again, and of those only the Infiot gateways.
    """
    tl = result.get("tenant_labels", {})
    owned = tl.get("added", [])
    if not owned:
        return
    names = tl.get("devices") or _devices()
    scoped = [device for device in devices if getattr(device, "name", None) in names]
    try:
        _tenant_labels_change(result, owned, scoped, remove=True)
    except Exception as error:
        result["errors"].append("cleanup: owned tenant labels were not restored: %s" % _scrub(_private_error_message(error)))
        result["outcome"] = "CLEANUP_FAILED"
    finally:
        # A replacement/restore record must never erase the original ownership, even while restoration is pending.
        result["tenant_labels"]["added"] = owned


# A WAN link's probe frequency is a property of its WAN-link tag (the portal's OverlayTag of type WANLINK,
# config.frequencyMs), shared by every gateway that uses the tag: one is changed only when every gateway using it is a
# gateway of this testbed. Its ownership is recorded before the portal write; the restore is a compare-and-swap.
WAN_PROBE_MS = (100, 30000)
WAN_PROBE_DELIVERY_WAIT = 300
WAN_PROBE_POLL = 15
KA_WAIT = 180
WAN_PROBE_ATTEMPTS = 3
WAN_PROBE_KEYS = {"device", "link", "frequency_ms", "seconds", "verify"}
WAN_PROBE_OWNED_KEYS = {"tag_id", "tag_name", "before_ms", "set_ms", "affected", "devices", "links", "role"}
WAN_TAG_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,100}$")
WAN_TAG_NAME = re.compile(r"^[^\x00-\x1f\x7f]{1,100}$")
WAN_ROLE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
# What the portal is asked of a tag: its identity, its frequency and every gateway that uses it.
TAG_PARAMS = [
    "id",
    "name",
    "type",
    "system",
    "allowedActions",
    "config { ... on OverlayTagWanLinkConfig { frequencyMs } }",
    "gateways(first: 200) { totalCount edges { node { name } } }",
]
# The gateway's overlay WAN links with a WAN-link tag, as its inf_config gives them, read-only, on the host: jq, or
# python3 where the host has no jq. One JSON line.
_WAN_LINKS_JQ = (
    "[.device_config.dcfg_interfaces[]? | select(.intf_overlay.ovly_tag_link != null) | {intf: .intf_name, "
    "tag_id: .intf_overlay.ovly_tag_link.id, tag_name: .intf_overlay.ovly_tag_link.name, "
    "probe_freq_ms: .intf_overlay.ovly_tag_link.probe_freq_ms}]"
)
_WAN_LINKS_PY = (
    "import json; c = (json.load(open(%r)).get('device_config') or {}).get('dcfg_interfaces') or []; "
    "t = [(i, (i.get('intf_overlay') or {}).get('ovly_tag_link')) for i in c if isinstance(i, dict)]; "
    "print(json.dumps([{'intf': i.get('intf_name'), 'tag_id': l.get('id'), 'tag_name': l.get('name'), "
    "'probe_freq_ms': l.get('probe_freq_ms')} for i, l in t if isinstance(l, dict)], separators=(',', ':')))"
) % INF_CONFIG
WAN_LINKS_READ = "sh -c %s" % shlex.quote(
    "if command -v jq >/dev/null 2>&1; then jq -c %s %s; else python3 -c %s; fi"
    % (shlex.quote(_WAN_LINKS_JQ), INF_CONFIG, shlex.quote(_WAN_LINKS_PY))
)


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _wan_probe_spec(action, roles):
    """One `wan_link_probe_freq` setup: {device, link?, frequency_ms | seconds, verify?}, as {device, link, ms, verify}.
    `device` is a recipe role (the run also requires an Infiot gateway); `link` an overlay WAN interface (omitted: all
    of the device's tagged WAN links, which must share one tag); the frequency 100 to 30000 ms."""
    if not isinstance(action, dict):
        raise ValueError("wan_link_probe_freq must be a mapping")
    unknown = sorted(str(key) for key in set(action) - WAN_PROBE_KEYS)
    if unknown:
        raise ValueError("wan_link_probe_freq: unknown field %s" % _private_log_arg(", ".join(unknown)))
    if not _known(action.get("device"), roles):
        raise ValueError("wan_link_probe_freq.device must be one of the recipe's roles")
    link = _strip_operand(action.get("link"))
    if link is not None and not _typed_iface(link):
        raise ValueError("wan_link_probe_freq.link must be a WAN interface name")
    if "frequency_ms" not in action and "seconds" not in action:
        raise ValueError("wan_link_probe_freq needs frequency_ms or seconds")
    by_ms = by_seconds = None
    if "frequency_ms" in action:
        by_ms = action["frequency_ms"]
        if not _int(by_ms):
            raise ValueError("wan_link_probe_freq.frequency_ms must be an integer number of milliseconds")
    if "seconds" in action:
        seconds = action["seconds"]
        if not _is_number(seconds):
            raise ValueError("wan_link_probe_freq.seconds must be a number")
        exact = seconds * 1000
        if not WAN_PROBE_MS[0] - 1 <= exact <= WAN_PROBE_MS[1] + 1:
            raise ValueError("wan_link_probe_freq is %s s; it must be 0.1 to 30 s" % _private_log_arg(seconds))
        by_seconds = int(round(exact))
        if abs(exact - by_seconds) > 1e-6:
            raise ValueError("wan_link_probe_freq.seconds must be a whole number of milliseconds")
    if by_ms is not None and by_seconds is not None and by_ms != by_seconds:
        # (R27: both units are taken when they agree — one interval, spelled twice; two different ones are no interval)
        raise ValueError("wan_link_probe_freq gives frequency_ms and seconds that differ")
    ms = by_ms if by_ms is not None else by_seconds
    if not WAN_PROBE_MS[0] <= ms <= WAN_PROBE_MS[1]:
        raise ValueError("wan_link_probe_freq is %d ms; it must be %d to %d ms" % (ms, WAN_PROBE_MS[0], WAN_PROBE_MS[1]))
    verify = action.get("verify", "delivery")
    if verify not in ("delivery", "ka"):
        raise ValueError("wan_link_probe_freq.verify must be delivery or ka")
    return {"device": action["device"], "link": link, "ms": ms, "verify": verify}


def _wan_probe_specs(actions, roles):
    """Every `wan_link_probe_freq` of a setup list, checked: (specs, [(where, message)]). One entry per device and link;
    an entry for all of a device's links is the only one for that device."""
    specs, problems, seen = [], [], {}
    for i, entry in enumerate(actions if isinstance(actions, list) else []):
        if not isinstance(entry, dict) or "wan_link_probe_freq" not in entry:
            continue
        where = "setup[%d]" % i
        try:
            spec = _wan_probe_spec(entry["wan_link_probe_freq"], roles)
        except ValueError as error:
            problems.append((where, _private_error_message(error)))
            continue
        links = seen.setdefault(spec["device"], [])
        if (spec["link"] in links) or (links and (spec["link"] is None or None in links)):
            problems.append((where, "one wan_link_probe_freq per device and link: %s %s is set twice"
                             % (spec["device"], spec["link"] or "(all links)")))
            continue
        links.append(spec["link"])
        specs.append(spec)
    return specs, problems


def _derived_ka(ms):
    """The overlay keepalive (interval ms, misses) a portal WAN-tag frequency derives, as the dataplane does it
    (infiotkeepaliveprobe.hh derive_overlay_probe_profile): integer arithmetic, the default 1000/15 outside 100-3600000."""
    if ms <= 100 or ms > 3600000:
        return 1000, 15
    ka = 1000
    while ka < 20000 and ka * ka < 10000 * ms:
        ka += 100
    return ka, max(7, (15000 + ka - 1) // ka)


def _wan_link_list(text):
    """The WAN links read: [{intf, tag_id, tag_name, probe_freq_ms}], or None when it could not be read."""
    for line in reversed(str(text or "").replace("\r", "").splitlines()):
        line = line.strip()
        if not line.startswith("["):
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if isinstance(value, list) and all(isinstance(x, dict) for x in value):
            return value
    return None


def _gateway_wan_links(device):
    """The gateway's overlay WAN links with a WAN-link tag, from its inf_config: [{intf, tag_id, tag_name,
    probe_freq_ms}]; an unreadable or malformed answer raises (it is never "no links")."""
    links = _wan_link_list(_exec(device, WAN_LINKS_READ))
    if links is None:
        raise ValueError("%s: its WAN links could not be read from %s" % _private_log_arg((device.name, INF_CONFIG)))
    out = []
    for link in links:
        intf, tag_id, tag_name, ms = (link.get(k) for k in ("intf", "tag_id", "tag_name", "probe_freq_ms"))
        if (
            not _typed_iface(intf)
            or not isinstance(tag_id, str) or not WAN_TAG_ID.match(tag_id)
            or not isinstance(tag_name, str) or not WAN_TAG_NAME.match(tag_name)
            or not (ms is None or _int(ms))
        ):
            raise ValueError("%s: its inf_config has a WAN link tag out of shape" % _private_log_arg(device.name))
        out.append({"intf": intf, "tag_id": tag_id, "tag_name": tag_name, "probe_freq_ms": ms})
    return out


def _wan_probe_api():
    """The org tenant (`_tenant_api`) and QE's two tag methods; a lab container whose bwan_apis lacks one says so."""
    utils, api = _tenant_api()
    for method in ("get_custom_tag_by_name", "update_overlay_tag"):
        if not hasattr(api, method):
            raise ValueError("QE's tenant API has no %s: a WAN link's probe frequency cannot be set here" % _private_log_arg(method))
    return utils, api


def _wan_tag(utils, api, name, tag_id):
    """The portal's WAN-link tag `name`, which must be `tag_id`: {id, name, frequency_ms, gateways (names)}."""
    tag = utils.execute_portal_apis(api.get_custom_tag_by_name, name, params_list=TAG_PARAMS)
    if not isinstance(tag, dict):
        raise ValueError("the portal has no WAN tag %s" % _private_log_arg(name))
    if tag.get("id") != tag_id:
        raise ValueError("the portal's tag %s is %s, not the gateway's tag %s" % _private_log_arg((name, tag.get("id"), tag_id)))
    if tag.get("type") != "WANLINK":
        raise ValueError("the portal's tag %s is of type %s, not WANLINK" % _private_log_arg((name, tag.get("type"))))
    config = tag.get("config")
    ms = config.get("frequencyMs") if isinstance(config, dict) else None
    if not _int(ms) or ms < 1:
        raise ValueError("the portal's WAN tag %s has no integer frequencyMs" % _private_log_arg(name))
    gateways = tag.get("gateways")
    edges = gateways.get("edges") if isinstance(gateways, dict) else None
    total = gateways.get("totalCount") if isinstance(gateways, dict) else None
    if not isinstance(edges, list) or not _int(total):
        raise ValueError("the portal did not say which gateways use WAN tag %s" % _private_log_arg(name))
    names = []
    for edge in edges:
        node = edge.get("node") if isinstance(edge, dict) else None
        gateway = node.get("name") if isinstance(node, dict) else None
        if not isinstance(gateway, str) or not gateway:
            raise ValueError("the portal gave a gateway of WAN tag %s without its name" % _private_log_arg(name))
        names.append(gateway)
    if total > len(names):
        raise ValueError("WAN tag %s is used by %d gateways; the portal listed only %d" % _private_log_arg((name, total, len(names))))
    return {"id": tag_id, "name": name, "frequency_ms": ms, "gateways": sorted(set(names))}


def _ka_paths(device, link):
    """The gateway's overlay keepalive on `link`: [{path_id, ka_interval_ms, ka_miss_count_threshold}] of its native
    (enc_type 0) paths, --keepalive joined with --overlays by path id (dsps_lpathid) and link (dsps_link)."""
    keepalive = device.run_infcli_json("--keepalive")
    overlays = device.run_infcli_json("--overlays")
    if not isinstance(keepalive, list) or not all(isinstance(row, dict) for row in keepalive):
        raise ValueError("QE's --keepalive answer is not a JSON list")
    if not isinstance(overlays, list) or not all(isinstance(row, dict) for row in overlays):
        raise ValueError("QE's --overlays answer is not a JSON list")
    on_link = {row.get("dsps_lpathid") for row in overlays if row.get("dsps_link") == link and "dsps_lpathid" in row}
    paths = []
    for row in keepalive:
        if not _int(row.get("enc_type")) or row["enc_type"] != 0 or row.get("path_id") not in on_link:
            continue
        interval, misses = row.get("ka_interval_ms"), row.get("ka_miss_count_threshold")
        if not _int(interval) or not _int(misses):
            raise ValueError("a keepalive path on %s omits its interval or miss threshold" % _private_log_arg(link))
        paths.append({"path_id": row["path_id"], "ka_interval_ms": interval, "ka_miss_count_threshold": misses})
    return paths


def _ka_read(device, links):
    """{link: its keepalive paths, or {"error"}}: evidence only, never a verdict."""
    seen = {}
    for link in links:
        try:
            seen[link] = _ka_paths(device, link)
        except Exception as error:
            seen[link] = {"error": _private_error(error)[:400]}
    return seen


def _await_ka(device, links, ms, wait=KA_WAIT):
    """Every native path on each of `links` keeping alive as `ms` derives, read every 15 s for up to `wait` s: (ok,
    seen). A link without a keepalive path is never proof."""
    want = _derived_ka(ms)
    deadline = time.time() + wait
    while True:
        seen = _ka_read(device, links)
        ok = all(
            isinstance(paths, list) and paths
            and all((p["ka_interval_ms"], p["ka_miss_count_threshold"]) == want for p in paths)
            for paths in seen.values()
        )
        if ok or time.time() + WAN_PROBE_POLL > deadline:
            return ok, seen
        time.sleep(WAN_PROBE_POLL)


def _await_wan_probe(gateways, tag_id, ms, wait=WAN_PROBE_DELIVERY_WAIT):
    """Each gateway's inf_config giving `ms` on every link of the tag (at least one), read every 15 s for up to `wait`
    s: (ok, {gateway: {links, probe_freq_ms} or {error}})."""
    seen, pending = {}, list(gateways)
    deadline = time.time() + wait
    while True:
        for gateway in list(pending):
            try:
                links = [link for link in _gateway_wan_links(gateway) if link["tag_id"] == tag_id]
            except Exception as error:
                seen[gateway.name] = {"error": _private_error(error)[:400]}
                continue
            seen[gateway.name] = {"links": [l["intf"] for l in links], "probe_freq_ms": [l["probe_freq_ms"] for l in links]}
            if links and all(l["probe_freq_ms"] == ms for l in links):
                pending.remove(gateway)
        if not pending or time.time() + WAN_PROBE_POLL > deadline:
            return not pending, seen
        time.sleep(WAN_PROBE_POLL)


def _testbed_gateways(testbed):
    """name -> each Infiot gateway of the testbed: the only gateways a WAN tag this run changes may be used by."""
    return {d.name: d for d in _gateways(list(testbed.devices.values()))}


def _wan_probe_plan(utils, api, spec, devices, testbed_gateways):
    """Read-only: the entry's device, its links on the one tag it names, the portal's tag, and the blast radius."""
    device = devices[spec["device"]]
    if not _gateways([device]):
        raise ValueError("wan_link_probe_freq.device %s is not an Infiot gateway" % _private_log_arg(spec["device"]))
    links = _gateway_wan_links(device)
    chosen = [l for l in links if spec["link"] is None or l["intf"] == spec["link"]]
    if not chosen:
        raise ValueError("%s has no overlay WAN link%s with a WAN tag" % _private_log_arg((
            device.name, " " + spec["link"] if spec["link"] else "")))
    tags = sorted({(l["tag_id"], l["tag_name"]) for l in chosen})
    if len(tags) != 1:
        raise ValueError("%s's WAN links use several WAN tags (%s): name one link" % _private_log_arg((
            device.name, ", ".join(name for _, name in tags))))
    tag_id, tag_name = tags[0]
    tag = _wan_tag(utils, api, tag_name, tag_id)
    outside = sorted(set(tag["gateways"]) - set(testbed_gateways))
    if outside:
        raise ValueError("WAN tag %s is used by gateways outside this testbed: %s" % _private_log_arg((tag_name, ", ".join(outside))))
    if device.name not in tag["gateways"]:
        raise ValueError("the portal does not list %s among the gateways of WAN tag %s" % _private_log_arg((device.name, tag_name)))
    return {
        "device": device, "tag_id": tag_id, "tag_name": tag_name, "before_ms": tag["frequency_ms"],
        "affected": tag["gateways"], "links": sorted(l["intf"] for l in links if l["tag_id"] == tag_id),
    }


class _WanProbeConflict(ValueError):
    """The tag holds a value neither this run set nor found: another writer's, never overwritten."""


def _wan_probe_change(result, entry, devices, testbed_gateways, restore=False):
    """Set one entry's WAN tag frequency (or, `restore`, put an owned record's value back), and prove it.

    Prepare: the tag must be used only by this testbed's gateways. A change is recorded as owned (and remaining) and
    written to the result before the one portal write; then the portal is read back and every affected gateway's
    inf_config polled until it carries the value; verify: ka also waits for the derived keepalive. A tag already at the
    value is recorded as "already" and owned by no one. Restore: a compare-and-swap, retried three times 15 s apart,
    the tag read first each time; the record leaves "remaining" only when the gateways prove the old value.
    """
    wp = result["wan_link_probe_freq"]
    if restore:
        return _wan_probe_restore_one(result, wp, entry, testbed_gateways)
    utils, api = _wan_probe_api()
    ms = entry["ms"]
    receipt = {
        "role": entry["device"], "link": entry["link"], "ms": ms, "verify": entry["verify"], "device": None,
        "tag_id": None, "tag_name": None, "links": [], "before_ms": None, "affected": [], "changed": False,
        "portal_after_ms": None, "delivery": {}, "delivered": False, "ka_before": {}, "ka_after": {},
        "ka_expected": dict(zip(("ka_interval_ms", "ka_miss_count_threshold"), _derived_ka(ms))), "ka_ok": None,
    }
    wp["prepare"].append(receipt)
    try:
        plan = _wan_probe_plan(utils, api, entry, devices, testbed_gateways)
        device = plan["device"]
        receipt.update({k: plan[k] for k in ("tag_id", "tag_name", "links", "before_ms", "affected")})
        receipt["device"] = device.name
        receipt["ka_before"] = _ka_read(device, plan["links"])
        facts = {
            "tag_id": plan["tag_id"], "tag_name": plan["tag_name"], "affected": list(plan["affected"]),
            "devices": [device.name], "links": list(plan["links"]), "role": entry["device"],
        }
        if plan["before_ms"] == ms:
            wp["already"].append(dict(facts, ms=ms))
            receipt["portal_after_ms"] = ms
        else:
            owned = dict(facts, before_ms=plan["before_ms"], set_ms=ms)
            wp["owned"].append(owned)
            wp["remaining"].append(dict(owned))
            # (this survives an exception or an abort after the portal changed: the controller sees it)
            _write(result)
            receipt["changed"] = True
            utils.execute_portal_apis(api.update_overlay_tag, plan["tag_name"], "WANLINK", probe_interval=ms)
            receipt["portal_after_ms"] = _wan_tag(utils, api, plan["tag_name"], plan["tag_id"])["frequency_ms"]
            if receipt["portal_after_ms"] != ms:
                raise ValueError("the portal read back WAN tag %s at %s ms, not %d ms"
                                 % _private_log_arg((plan["tag_name"], receipt["portal_after_ms"], ms)))
        _write(result)
        gateways = [testbed_gateways[name] for name in plan["affected"]]
        receipt["delivered"], receipt["delivery"] = _await_wan_probe(gateways, plan["tag_id"], ms)
        if not receipt["delivered"]:
            late = [name for name in plan["affected"] if set(receipt["delivery"].get(name, {}).get("probe_freq_ms") or []) != {ms}]
            raise ValueError("WAN tag %s's probe frequency %d ms did not reach %s within %d s"
                             % _private_log_arg((plan["tag_name"], ms, ", ".join(late), WAN_PROBE_DELIVERY_WAIT)))
        if entry["verify"] == "ka":
            receipt["ka_ok"], receipt["ka_after"] = _await_ka(device, plan["links"], ms)
            if not receipt["ka_ok"]:
                raise ValueError("%s did not keep alive at %d ms/%d misses on %s within %d s, as %d ms derives" % _private_log_arg((
                    device.name, receipt["ka_expected"]["ka_interval_ms"], receipt["ka_expected"]["ka_miss_count_threshold"],
                    ", ".join(plan["links"]), KA_WAIT, ms)))
        else:
            receipt["ka_after"] = _ka_read(device, plan["links"])
        receipt.pop("error", None)
    except Exception as error:
        receipt["error"] = _private_error(error)[:400]
        raise
    finally:
        _write(result)


def _wan_probe_restore_one(result, wp, record, testbed_gateways):
    receipt = {
        "tag_id": record["tag_id"], "tag_name": record["tag_name"], "before_ms": record["before_ms"],
        "set_ms": record["set_ms"], "attempts": 0, "current_ms": None, "wrote": False, "portal_after_ms": None,
        "delivery": {}, "delivered": False,
    }
    wp.setdefault("restore", []).append(receipt)
    before, name = record["before_ms"], record["tag_name"]
    last = None
    for attempt in range(1, WAN_PROBE_ATTEMPTS + 1):
        receipt["attempts"] = attempt
        try:
            missing = [g for g in record["affected"] if g not in testbed_gateways]
            if missing:
                raise ValueError("the gateways WAN tag %s was changed on are not this testbed's: %s" % _private_log_arg((name, ", ".join(missing))))
            utils, api = _wan_probe_api()
            # (read first on each attempt: a value an earlier attempt put back is not written twice)
            current = _wan_tag(utils, api, name, record["tag_id"])["frequency_ms"]
            receipt["current_ms"] = current
            if current == record["set_ms"]:
                receipt["wrote"] = True
                utils.execute_portal_apis(api.update_overlay_tag, name, "WANLINK", probe_interval=before)
                receipt["portal_after_ms"] = _wan_tag(utils, api, name, record["tag_id"])["frequency_ms"]
                if receipt["portal_after_ms"] != before:
                    raise ValueError("the portal read back WAN tag %s at %s ms, not the %d ms it had"
                                     % _private_log_arg((name, receipt["portal_after_ms"], before)))
            elif current == before:
                receipt["portal_after_ms"] = current
            else:
                raise _WanProbeConflict(
                    "WAN tag %s is %d ms, neither the %d ms this run set nor the %d ms it had: changed by another "
                    "writer; not overwritten" % _private_log_arg((name, current, record["set_ms"], before))
                )
            gateways = [testbed_gateways[g] for g in record["affected"]]
            receipt["delivered"], receipt["delivery"] = _await_wan_probe(gateways, record["tag_id"], before)
            if not receipt["delivered"]:
                raise ValueError("WAN tag %s's restored %d ms did not reach its gateways within %d s"
                                 % _private_log_arg((name, before, WAN_PROBE_DELIVERY_WAIT)))
            receipt.pop("error", None)
            wp["remaining"] = [r for r in wp.get("remaining", []) if r.get("tag_id") != record["tag_id"]]
            _write(result)
            return
        except _WanProbeConflict as error:
            receipt["error"] = _private_error(error)[:400]
            _write(result)
            raise
        except Exception as error:
            last = error
            receipt["error"] = _private_error(error)[:400]
            _write(result)
            if attempt < WAN_PROBE_ATTEMPTS:
                time.sleep(LABEL_RETRY_SECONDS)
    raise last


def _prepare_wan_probe(result, probes, devices, testbed_gateways):
    """Every entry planned (its tag, one entry per tag, the blast radius) before any tag changes; then each changed."""
    wp = result.setdefault("wan_link_probe_freq", {})
    wp["action"] = "prepare"
    for key in ("owned", "remaining", "already", "prepare"):
        wp.setdefault(key, [])
    utils, api = _wan_probe_api()
    tags = {}
    for spec in probes:
        plan = _wan_probe_plan(utils, api, spec, devices, testbed_gateways)
        if plan["tag_id"] in tags:
            other = tags[plan["tag_id"]]
            raise ValueError("one wan_link_probe_freq per WAN tag: %s is set by %s and %s%s" % _private_log_arg((
                plan["tag_name"], other["device"], spec["device"],
                " with different values %d and %d ms" % (other["ms"], spec["ms"]) if other["ms"] != spec["ms"] else "")))
        tags[plan["tag_id"]] = spec
    for spec in probes:
        _wan_probe_change(result, spec, devices, testbed_gateways)


def _wan_probe_restore_all(result, records, testbed_gateways):
    """Each owned record put back (latest first); every one is tried, and what failed is raised together."""
    errors = []
    for record in reversed(list(records)):
        try:
            _wan_probe_change(result, record, None, testbed_gateways, restore=True)
        except Exception as error:
            errors.append(_scrub(_private_error_message(error)))
    if errors:
        raise ValueError("; ".join(errors))


def _wan_probe_records(records):
    """The WAN tag changes a run recorded as its own (ILAI_REPRO_WAN_PROBE_B64), checked strictly."""
    if not isinstance(records, list) or len(records) > 8:
        raise ValueError("ILAI_REPRO_WAN_PROBE_B64 is not a list of at most eight WAN tag changes")
    seen = set()
    for record in records:
        if (
            not isinstance(record, dict)
            or set(record) != WAN_PROBE_OWNED_KEYS
            or not isinstance(record["tag_id"], str) or not WAN_TAG_ID.match(record["tag_id"])
            or not isinstance(record["tag_name"], str) or not WAN_TAG_NAME.match(record["tag_name"])
            or not _int(record["before_ms"]) or record["before_ms"] < 1
            or not _int(record["set_ms"]) or not WAN_PROBE_MS[0] <= record["set_ms"] <= WAN_PROBE_MS[1]
            or record["before_ms"] == record["set_ms"]
            or not isinstance(record["affected"], list) or not record["affected"]
            or not all(isinstance(g, str) and GATEWAY_NAME.match(g) for g in record["affected"])
            or not isinstance(record["devices"], list)
            or not all(isinstance(g, str) and GATEWAY_NAME.match(g) for g in record["devices"])
            or not isinstance(record["links"], list)
            or not all(_typed_iface(link) for link in record["links"])
            or not isinstance(record["role"], str) or not WAN_ROLE.match(record["role"])
            or record["tag_id"] in seen
        ):
            raise ValueError("ILAI_REPRO_WAN_PROBE_B64 has a WAN tag change out of shape")
        seen.add(record["tag_id"])
    return records


class _RunnerRefusal(ValueError):
    stage = None  # (a verified SSH session's refusal: the fixed token of the stage that did not complete)

    def __init__(self, kind, message):
        self.kind = kind
        super().__init__("ILAI: " + message)


class _ManagedConflict(_RunnerRefusal):
    def __init__(self, kind, message):
        super().__init__(kind, message + "; keep the lease quarantined")


def _managed_claim_output(result, *, check_only=False):
    out = os.environ.get("ILAI_REPRO_OUT", "")
    if not os.path.isabs(out):
        raise ValueError("a managed write needs a private durable receipt path")
    try:
        if check_only:
            if os.path.lexists(out) or os.path.lexists(_private_recovery_path(out)):
                raise FileExistsError()
        else:
            _write(result, exclusive=True)
    except FileExistsError:
        raise _RunnerRefusal("MANAGED_WRITE_REPLAY", "a managed write receipt already exists; not dispatched again") from None


_MANAGED_PORTAL_SECONDS = 30
_MANAGED_PORTAL_REPLY_LIMIT = 2 * 1024 * 1024


def _managed_portal_child(action, args, kwargs, fd, deadline):
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            os._exit(1)
        # Remain in Lab's process group. The wall timer stays armed even if the parent disappears.
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.signal(signal.SIGALRM, signal.SIG_DFL)
        signal.setitimer(signal.ITIMER_REAL, remaining)
        with open(os.devnull, "w") as null:
            os.dup2(null.fileno(), 1)
            os.dup2(null.fileno(), 2)
            sys.stdout = sys.stderr = null
            logging.disable(sys.maxsize)
            # Call the QE SDK exactly once. Do not use the stdout-capturing wrapper or retry an interrupted call.
            raw = json.dumps({"value": action(*args, **kwargs)}, allow_nan=False).encode("utf-8")
        if len(raw) > _MANAGED_PORTAL_REPLY_LIMIT:
            os._exit(1)
        with os.fdopen(fd, "wb") as reply:
            reply.write(raw)
        os._exit(0)
    except BaseException:
        os._exit(1)


def _managed_portal_reap(child, abort):
    try:
        reaped, _ = os.waitpid(child, os.WNOHANG)
    except ChildProcessError:
        return
    if reaped:
        return
    if abort:
        with contextlib.suppress(ProcessLookupError):
            os.kill(child, signal.SIGKILL)

    # Never extend the caller's deadline by joining a child that is still exiting.
    def reap():
        with contextlib.suppress(ChildProcessError):
            os.waitpid(child, 0)

    threading.Thread(target=reap, name="ilai-portal-reap", daemon=True).start()


def _managed_portal_call(action, args, kwargs=None, *, deadline=None):
    """One bounded QE SDK call, including stalls before or inside the response."""
    if deadline is None:
        deadline = time.monotonic() + _MANAGED_PORTAL_SECONDS
    if time.monotonic() >= deadline:
        raise TimeoutError("managed portal deadline expired")
    reader, writer = os.pipe()
    try:
        child = os.fork()
    except BaseException:
        os.close(reader)
        os.close(writer)
        raise
    if child == 0:
        os.close(reader)
        _managed_portal_child(action, args, kwargs or {}, writer, deadline)
    os.close(writer)
    raw, complete = bytearray(), False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([reader], [], [], remaining)[0]:
                raise TimeoutError("managed portal deadline expired")
            chunk = os.read(reader, 64 * 1024)
            if not chunk:
                break
            raw.extend(chunk)
            if len(raw) > _MANAGED_PORTAL_REPLY_LIMIT:
                raise ValueError("managed portal reply is too large")
        if time.monotonic() >= deadline:
            raise TimeoutError("managed portal deadline expired")
        try:
            result = json.loads(raw)
            if not isinstance(result, dict) or set(result) != {"value"}:
                raise ValueError()
        except (ValueError, RecursionError):
            raise ValueError("managed portal call did not return a complete reply") from None
        if time.monotonic() >= deadline:
            raise TimeoutError("managed portal deadline expired")
        complete = True
        return result["value"]
    finally:
        os.close(reader)
        _managed_portal_reap(child, abort=not complete)


def _managed_portal_read(action, args, kwargs=None, *, deadline=None):
    try:
        return _managed_portal_call(action, args, kwargs, deadline=deadline)
    except TimeoutError:
        raise _RunnerRefusal("PORTAL_READ_TIMEOUT", "the managed portal read exceeded its deadline") from None


def _managed_portal_once(action, args, kwargs=None, *, tag_id=None):
    try:
        ack = _managed_portal_call(action, args, kwargs)
    except TimeoutError:
        raise _RunnerRefusal("MANAGED_ACK_UNKNOWN", "the portal write deadline expired with unknown completion; keep the lease quarantined") from None
    except Exception:
        ack = None
    if ack is True:
        return
    if (isinstance(ack, dict) and not (ack.get("errors") or ack.get("error"))
            and ack.get("ok") is not False and ack.get("success") is not False):
        if tag_id is not None and ack.get("id") == tag_id:
            return  # WAN updates return the updated tag.
        if (tag_id is None and ack.get("completed") is True
                and ack.get("status") in (None, "completed", "succeeded", "success")):
            return  # A site ID or request receipt alone does not prove completion.
    raise _RunnerRefusal("MANAGED_ACK_UNKNOWN", "the portal did not acknowledge the write; keep the lease quarantined")


_WRITE_SHA = re.compile(r"[a-f0-9]{64}")


def _site_setting(value, roles):
    if not isinstance(value, dict) or set(value) != {"device", "labels"} or not _known(value["device"], roles):
        raise ValueError("site_labels needs one known gateway and labels")
    raw = value["labels"]
    if isinstance(raw, list):
        _private_check_exact_operands(*(label for label in raw if isinstance(label, str)))
    labels = _tenant_labels(raw)
    if (not isinstance(raw, list) or not 1 <= len(labels) <= LABELS or len(labels) != len(raw)
            or not all(TENANT_LABEL.fullmatch(label) for label in labels)
            or len({label.split("=", 1)[0] for label in labels}) != len(labels)):
        raise ValueError("site_labels needs one to %d plain labels with distinct keys" % LABELS)
    return {"device": value["device"], "labels": list(labels)}


def _site_recipe(recipe, roles):
    selected, remaining = [], []
    setup = recipe.get("setup", [])
    if "site_labels" in recipe:
        raise ValueError("site_labels belongs in a typed setup action")
    if not isinstance(setup, list) or not any(isinstance(entry, dict) and "site_labels" in entry for entry in setup):
        return selected, recipe  # Legacy setup retains its own validation and failure phase.
    if len(setup) > SETUP_ENTRIES:
        raise ValueError("setup must be a typed-action list of at most %d entries" % SETUP_ENTRIES)
    for entry in setup:
        if isinstance(entry, dict) and "site_labels" in entry:
            if set(entry) != {"site_labels"}:
                raise ValueError("site_labels must be a separate typed action")
            selected.append(_site_setting(entry["site_labels"], roles))
        else:
            remaining.append(entry)
    if recipe.get("tenant_labels") or any(not isinstance(entry, dict) or set(entry) != {"bgp_session"} for entry in remaining):
        raise _RunnerRefusal("MIXED_FENCED_PORTAL_SETUP", "site_labels cannot be combined with legacy portal setup")
    if (sum(len(spec["labels"]) for spec in selected) > LABELS or
            len({spec["device"] for spec in selected}) != len(selected) or
            not any(step == {"restore": "baseline"} for step in recipe.get("cleanup", []))):
        raise ValueError("site_labels needs up to %d labels on distinct gateways and restore: baseline" % LABELS)
    return selected, dict(recipe, setup=remaining)


def _site_portal(api, name, expected=None):
    deadline = time.monotonic() + _MANAGED_PORTAL_SECONDS
    identifier = _managed_portal_read(api.get_site_id_by_name, (name,), deadline=deadline)
    if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,96}", identifier):
        raise ValueError("the portal site identity is unreadable")
    if expected is not None and identifier != expected:
        raise _ManagedConflict("SITE_IDENTITY_CHANGED", "the leased gateway's portal site identity changed")
    site = _managed_portal_read(api.get_site_by_id, (identifier,), deadline=deadline)
    config = site.get("device_config") if isinstance(site, dict) else None
    if not isinstance(config, dict) or not isinstance(config.get("dcfg_name"), str):
        raise ValueError("the portal did not return the site's configuration")
    if config["dcfg_name"] != name:
        raise _ManagedConflict("SITE_IDENTITY_CHANGED", "the portal configuration names a different gateway")
    labels = site.get("nddb_labels")
    if not isinstance(labels, list) or len(labels) > 512 or any(not isinstance(v, str) or len(v) > 2048 for v in labels):
        raise ValueError("the site's portal labels were not readable")
    return identifier, set(labels)


def _site_selected(labels, declared):
    keys = {label.split("=", 1)[0] for label in declared}
    return {label for label in labels if label.split("=", 1)[0] in keys}


def _private_config_choice(command, ok=None):
    """`command`, run on the gateway's one active configuration, after the choice of its location. Do not use QE's
    platform probe: refuse if neither (exit 11) or both (exit 12) active config locations exist, the two codes telling
    the caller which, so that a read that is not an answer can say why (runner 26). With `ok`, before the command ONE
    fixed marker names the location it chose, and after it the command's own exit status and, when that is 0, the end
    marker `ok`: a fixed word and a number, never a path, a version or a byte of the file. Without `ok` the reply is
    exactly the command's own, as it always was."""
    host, docker = shlex.quote(INF_CONFIG), "/infgw/inf_config.json"
    if ok is None:  # (a caller whose whole answer is the command's own output: no marker of any kind)
        return ("if test -f {0} && test ! -e {1}; then config={0}; "
                "elif test -f {1} && test ! -e {0}; then config={1}; "
                "elif test -f {0}; then exit 12; else exit 11; fi; {2}").format(host, docker, command)
    return ("if test -f {0} && test ! -e {1}; then config={0}; printf 'ILAI_CFG_PATH:host\\n'; "
            "elif test -f {1} && test ! -e {0}; then config={1}; printf 'ILAI_CFG_PATH:docker\\n'; "
            "elif test -f {0}; then printf 'ILAI_CFG_PATH:both\\n'; exit 12; "
            "else printf 'ILAI_CFG_PATH:none\\n'; exit 11; fi; "
            "{{ {2}; }}; status=$?; printf 'ILAI_JQ_EXIT:%s\\n' \"$status\"; "
            "if test \"$status\" = 0; then printf '\\n{3}\\n'; else exit \"$status\"; fi").format(
                host, docker, command, ok)


def _private_config_read(connection, command, timeout):
    """(stdout, exit status) of the gateway's active-configuration read: one that ran and failed is the caller's to
    explain from its own fixed markers (runner 26), so the status is returned, never raised. One that did not come
    back raises as _private_root's does."""
    output, _, status = connection.run(command, timeout)
    return output, status


def _site_read_labels(gateway, deadline):
    # QE's negative verifier accepts a failed read. Require one parsed active config and a successful exit marker.
    select = ('select(length == 1) | .[0].device_config | select(type == "object") | '
              '{name: .dcfg_name, labels: (if has("nddb_labels") then .nddb_labels else [] end)}')
    command = _private_config_choice(_shell(["jq", "-ces", select]) + ' "$config"' + " && printf '\\nILAI_SITE_CONFIG_OK\\n'")
    with _gateway_commands(gateway, deadline=min(deadline, time.monotonic() + 15)) as connection:
        raw = _private_root(connection, command, 15)
    matches = re.findall(r"(?m)^(\{[^\r\n]*\})\r?\n(?:\r?\n)?ILAI_SITE_CONFIG_OK\r?$", raw) if len(raw) <= OUTPUT_LIMIT else []
    try:
        config = json.loads(matches[0]) if len(matches) == 1 else {}
    except ValueError:
        config = {}
    labels, name = config.get("labels"), config.get("name")
    if isinstance(name, str) and name and name != gateway.name:
        raise _ManagedConflict("SITE_IDENTITY_CHANGED", "the gateway's active configuration names a different site")
    if (name != gateway.name or not isinstance(labels, list) or len(labels) > 512
            or any(not isinstance(label, str) or len(label) > 2048 for label in labels)):
        raise ValueError("the gateway's active site labels could not be read")
    return labels


def _site_verify(gateway, declared, present, wait):
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        try:
            labels = _site_read_labels(gateway, deadline)
        except InterruptedError:
            raise
        except _RunnerRefusal as error:
            if error.kind not in ("SSH_COMPLETION_UNKNOWN", "VERIFIED_SSH_UNAVAILABLE"):
                raise
            labels = None
        except (ValueError, OSError):
            labels = None  # Unreadable is inconclusive, never evidence of absence.
        if labels is not None and _site_selected(labels, declared) == set(present) and time.monotonic() <= deadline:
            return
        if time.monotonic() + 5 >= deadline:
            break
        time.sleep(5)
    raise ValueError("the gateway did not confirm the site label state")


def _site_expect_portal(api, gateway, receipt, present):
    _, current = _site_portal(api, gateway.name, receipt["site_id"])
    if _site_selected(current, receipt["labels"]) != set(present):
        raise _ManagedConflict("SITE_LABELS_CHANGED", "the leased site's label keys do not match the expected state")


def _site_apply(api, gateways, requests, result):
    rows = result.setdefault("site_labels", {})
    for spec in requests:
        gateway, labels = gateways[spec["device"]], spec["labels"]
        identifier, current = _site_portal(api, gateway.name)
        previous = _site_selected(current, labels)
        if not previous.issubset(labels):
            raise _ManagedConflict("SITE_LABELS_CHANGED", "a declared site label key already has a different value")
        _site_verify(gateway, labels, previous, 60)  # Also verifies the gateway's own configured identity.
        rows[gateway.name] = {"labels": labels, "before": [v for v in labels if v in previous],
                              "added": [v for v in labels if v not in previous], "site_id": identifier,
                              "delivered": False, "restored": False, "write_attempted": False, "write_returned": False}
    for name, receipt in rows.items():
        gateway = gateways[name]
        try:
            _site_expect_portal(api, gateway, receipt, receipt["before"])
            receipt["write_attempted"] = bool(receipt["added"])
            _write(result)
            if receipt["write_attempted"]:
                _managed_portal_once(api.add_site_label, (gateway.name, receipt["added"]))
            receipt["write_returned"] = True
            if "write" in result:
                result["write"]["terminal"] = True
            _write(result)  # Terminal acknowledgement is not proof of delivery.
            _site_expect_portal(api, gateway, receipt, receipt["labels"])
            _site_verify(gateway, receipt["labels"], receipt["labels"], 60)
            _site_expect_portal(api, gateway, receipt, receipt["labels"])
            receipt["delivered"] = True
            _write(result)
        except _ManagedConflict:
            receipt["quarantined"] = True
            raise


def _site_check_original(gateway, receipt, send=None, *, api=None):
    labels, before, added = receipt["labels"], receipt.get("before"), receipt.get("added")
    if (not isinstance(before, list) or before != [label for label in labels if label in before]
            or added != [label for label in labels if label not in before]
            or type(receipt.get("write_attempted")) is not bool):
        raise ValueError("the site label undo receipt does not match its original scope")
    if receipt.get("quarantined") or (receipt["write_attempted"] and receipt.get("write_returned") is not True):
        raise _RunnerRefusal("SITE_WRITE_UNVERIFIED", "the site label write is not verified; keep the lease quarantined")
    if api is None:
        _, api = _tenant_api()
    _private_check_exact_operands(*added)
    _, current = _site_portal(api, gateway.name, receipt["site_id"])
    if _site_selected(current, labels) != set(before):
        if (send is None or not added or not receipt["write_attempted"]
                or _site_selected(current, labels) != set(labels)):
            raise _ManagedConflict("SITE_LABELS_CHANGED", "the original site labels were not proved and no safe inverse applies")
        send(api.delete_site_label, (gateway.name, added))
    _site_expect_portal(api, gateway, receipt, before)
    _site_verify(gateway, labels, before, 60)
    _site_expect_portal(api, gateway, receipt, before)
    receipt["restored"] = True


def _site_run_start(testbed, roles, requests, result):
    gateways = _testbed_gateways(testbed)
    lease = os.environ.get("ILAI_REPRO_SITE_LEASE", "")
    fence = os.environ.get("ILAI_REPRO_SITE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    if (not CAPTURE_JOB.fullmatch(lease) or not CAPTURE_JOB.fullmatch(job) or not re.fullmatch(r"[1-9][0-9]{0,15}", fence)
            or int(fence) > 2**53 - 1 or not 1 <= len(gateways) <= 16):
        raise ValueError("site_labels requires the carrier's held lease, fence and job")
    selected = set(_devices())
    specs = [dict(spec, device=roles[spec["device"]]) for spec in requests]
    if (len({spec["device"] for spec in specs}) != len(specs) or
            any(spec["device"] not in gateways or spec["device"] not in selected for spec in specs)):
        raise ValueError("site_labels scopes writes only to selected gateways")
    _, api = _tenant_api()
    _private_check_exact_operands(*(label for spec in specs for label in spec["labels"]))
    _managed_claim_output(result)
    result["site_fence"] = {"lease": lease, "fence": int(fence), "job": job, "restored": False,
                            "before_sha256": _managed_snapshot(gateways)}
    _write(result)
    try:
        _site_apply(api, gateways, specs, result)
    except _ManagedConflict:
        result["site_fence"]["quarantined"] = True
        raise


def _site_run_finish(testbed, result):
    try:
        _write(result)
        exact = _private_read_recovery(os.environ["ILAI_REPRO_OUT"], "run")
    except Exception:
        result["ok"] = result["cleanup_confirmed"] = False
        result["errors"].append("ILAI: the exact site recovery receipt is unavailable; keep the lease quarantined")
        return
    proof = result["site_fence"] = exact["site_fence"]
    rows = result["site_labels"] = exact.get("site_labels", {})
    gateways = _testbed_gateways(testbed)
    failures = ["the site scope changed"] if proof.get("quarantined") else []
    for name, receipt in reversed(list(rows.items())):
        def send(action, args):
            receipt["undo_ack"] = "pending"
            _write(result)
            _managed_portal_once(action, args)
            receipt["undo_ack"] = "acknowledged"
            _write(result)

        try:
            _site_check_original(gateways[name], receipt, send)
        except Exception as error:
            failures.append(_scrub(_private_error_message(error)))
    if not failures:
        try:
            if _managed_snapshot(gateways) != proof["before_sha256"]:
                raise ValueError("the gateways no longer match the fenced snapshot")
        except Exception as error:
            failures.append(_scrub(_private_error_message(error)))
    if failures:
        result["ok"] = result["cleanup_confirmed"] = False
        result["errors"].append("ILAI: site labels were not proved restored; keep the lease quarantined: " + failures[0])
    else:
        proof["restored"] = True


def _managed_scope(testbed):
    if not os.path.isabs(os.environ.get("ILAI_REPRO_OUT", "")):
        raise ValueError("a managed write needs a private durable receipt path")
    context = _json_file("ILAI_REPRO_WRITE_CONTEXT")
    if (not isinstance(context, dict) or set(context) != {"job", "lease", "fence", "setting"}
            or not all(isinstance(context[k], str) and CAPTURE_JOB.fullmatch(context[k]) for k in ("job", "lease"))
            or type(context["fence"]) is not int or not 1 <= context["fence"] <= 2**53 - 1):
        raise ValueError("a managed write needs its exact job, lease and fence")
    gateways = _testbed_gateways(testbed)
    devices = _devices()
    if not 1 <= len(devices) <= 16 or len(set(devices)) != len(devices) or set(devices) != set(gateways):
        raise ValueError("the fenced snapshot needs every gateway of this testbed")
    setting = context["setting"]
    if isinstance(setting, dict) and set(setting) in ({"portal"}, {"device"}):
        return dict(context, devices=sorted(devices)), gateways, None, None
    if isinstance(setting, dict) and "labels" in setting:
        setting, probe = _site_setting(setting, gateways), None
        _, api = _tenant_api()
        _private_check_exact_operands(*setting["labels"])
    else:
        if (not isinstance(setting, dict) or set(setting) != {"device", "link", "frequency_ms"}
                or not isinstance(setting["link"], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", setting["link"])):
            raise ValueError("a managed setting must identify a site label or a WAN interval")
        probe = _wan_probe_spec(setting, gateways)
        _, api = _wan_probe_api()
        _private_check_exact_operands(probe["ms"])
    return dict(context, devices=sorted(devices), setting=setting), gateways, probe, api


def _managed_snapshot(gateways):
    """The fenced snapshot's digest. A verified SSH session of it that did not complete ends the phase (every caller
    fails on it, the engine with a line of its own): _private_ssh_note names its stage."""
    try:
        return _managed_snapshot_read(gateways)
    except _RunnerRefusal as error:
        if error.stage is not None:
            error.ended = True
        raise


def _managed_snapshot_read(gateways):
    patterns = {"infhostd": _INFHOSTD_VERSION, "image": r"(?:sha256:)?[a-f0-9]{12,64}",
                "gitsha": r"[a-f0-9]{7,64}", "click_md5": r"([a-f0-9]{32})(?:[ \t]+/opt/infiot/sbin/click)?"}
    snapshot = []
    for name, gateway in sorted(gateways.items()):
        fields = [name]
        # Same fixed reads and container selection as InfiotConnection, without QE's lazy bootstrap/recovery.
        container_name = "infiot_ctrlr" if getattr(gateway, "role", None) == "controller" else "infiot_spoke"
        with _gateway_commands(gateway, deadline=time.monotonic() + 30) as connection:
            for key, pattern in patterns.items():
                cmd, container = SNAPSHOT[key]
                if container:
                    cmd = "docker exec %s %s" % (container_name, cmd)
                value = _snapshot_value(key, _private_root(connection, cmd, 30))
                found = re.fullmatch(pattern, value) if len(value) <= 160 else None
                if not found:
                    raise ValueError("the fenced snapshot is missing %s for %s" % _private_log_arg((key, name)))
                fields.append(found[1] if found.lastindex else found[0])
            raw = _private_root(connection, CONTROLLERS_READ, 30).strip()
        controllers = _controller_list(raw) if len(raw) < 16000 else None
        if controllers is None or len(controllers) > 32:
            raise ValueError("the fenced snapshot is missing controllers for %s" % _private_log_arg(name))
        fields.append(sorted(json.dumps(entry, sort_keys=True) for entry in controllers))
        snapshot.append(fields)
    return hashlib.sha256(json.dumps(snapshot, separators=(",", ":")).encode("utf-8")).hexdigest()


# ---- Runner 26: the light read --------------------------------------------------------------------------------------
# A read-only phase that reads a gateway's fixed observation set (LIGHT_READ_READS: SNAPSHOT's seven, and the diagnose's
# own leftover image-tag read) on a verified SSH session of its own, 8 gateways at a time, each bounded in time. Why it
# exists, measured (perf-history.md): a Lab/Autonomy snapshot job takes 206-255 s, and of the 34-119 ssh commands each
# gateway is sent in it (94-251 across the stage's two jobs, the second the runner's own diagnose) all but the seven and
# that one are QE's own setup — 10 unicon handles, the sudoer and jq/yq checks, the hardware-model temp files, repeated
# test -e/nproc reads — sent one gateway after another (infiotqe:
# dplane/infiot/testbed_manager/base_testbed.py:38-60 through
# dplane/infiot/topology/devices/infiot_device.py:364-377, dplane/infiot/connections/infiot_connection.py:78-157). A
# pyats job cannot skip that from inside the runner (it runs before any testcase: dplane/jobs/automation_job.py:529,
# dplane/infiot/core/infiot_test_discovery.py:141), so the same read is also a plain-process entry point (--light-read)
# that Lab launches without a QE aetest job at all. Nothing is written on a gateway: there is nothing to undo.
#
# What bounds it (runner 26's reviews, F1-F10 and N1-N7): the lease names the gateways (ILAI_REPRO_DEVICES) and the
# testbed's identity (ILAI_REPRO_TESTBED), and both are proved against the file BEFORE anything is sent
# (_light_read_scope: the endpoint the adapter ACTUALLY uses, the console guard, one canonical name); the pin is the
# runner's own verified SSH (threat model T8) and is bound to the lease's recorded keys -- the `{lease, fence, testbed,
# keys}` record, whose lease, fence and testbed must be this phase's own (_light_read_record_text), read from the
# environment or from a private file inside the lease's verified stage directory (_light_read_stage); every answer must
# be one of the fixed table's own shapes, and the two that are documents are exactly ONE strict document each
# (_light_read_controllers_document, _light_read_images); every command is one of the engine's own fixed commands (F4:
# engine.LIGHT_READ_TABLE, and no fallback); a gateway is read whole or is `unread` with one of a closed set of codes
# (LIGHT_READ_CODES), and one the record does not name is unread before anything is scheduled for it; every session this
# read opened is reaped -- the work it started is cancelled and JOINED in a finally, whatever way it leaves, so a stop
# still writes a receipt -- and a cleanup it cannot prove makes the receipt not ok (`cleanup-unproved`) and withholds
# every pin; the receipt is checked against ONE aggregate bound before it is written; and `--check-light-read <result>
# --expect <gateways>` proves, offline, that a receipt is ONE whole read of exactly the expected set, with the pins of
# exactly the gateways it read and controllers re-derived from their own observations.
LIGHT_READ_WORKERS = 8  # gateways read at once (a bounded pool: a hung gateway cannot hold a ninth)
LIGHT_READ_SECONDS = 60  # one gateway's whole read from the instant its worker starts: open, eight commands, close
LIGHT_READ_CLOSE_SECONDS = 5  # the teardown of what one round opened: at most this, shared (never this per session)
# The snapshot's seven reads, and the one read the snapshot's stage pays a SECOND QE job for: the diagnose's leftover
# image-tag proof (`DIAGNOSE_IMAGES`, the same text and the same parser, on the gateway's host, never in a container).
LIGHT_READ_ORDER = ("infhostd", "manifest", "image", "arch", "gitsha", "click_md5", "controllers", "images")
LIGHT_READ_READS = dict(SNAPSHOT, images=(DIAGNOSE_IMAGES, False))  # (name: the command, and in the dataplane container?)
LIGHT_READ_TEXT = 64 * 1024  # one observation's answer, the runner's own output limit
LIGHT_READ_GATEWAYS = 16  # the most gateways one lease holds (the fenced snapshot's bound)
LIGHT_READ_CONTROLLERS = 32  # the most controllers one gateway's read may name (the fenced snapshot's bound)
LIGHT_READ_IMAGES = 64  # the most image-tag rows one `docker images infiot_image` answer may name (one row per tag)
# ONE aggregate size limit: every receipt this read can produce fits it, and the checker refuses a bigger document. The
# per-command cap, the eight observations and the most gateways of a lease, doubled (a JSON string escapes a quote or a
# backslash into two bytes, and a manifest is JSON), plus one more command's worth for the receipt's own envelope (its
# names, the controllers' rows and its error lines, which are far smaller than that).
LIGHT_READ_BYTES = 2 * LIGHT_READ_TEXT * len(LIGHT_READ_ORDER) * LIGHT_READ_GATEWAYS + LIGHT_READ_TEXT
# ONE canonical name, shared by the launch, the summary and the checker: no dot, so `<gateway>.<what>` splits at exactly
# one place and no name can ever be read as another's.
LIGHT_READ_DEVICE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}")
LIGHT_READ_TESTBED = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}")
LIGHT_READ_CONTROLLER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
# One image tag of a gateway, as `docker images` names it: Repository:Tag, the one grammar a published tag has (never
# the answer's own text: an ID, a timestamp and a digest of an image are not this read's to publish).
LIGHT_READ_IMAGE_TAG = re.compile(r"[a-z0-9._/-]{1,64}:[A-Za-z0-9._-]{1,64}")
LIGHT_READ_ROLES = ("hub", "spoke")  # (a gateway of a testbed: a console host, a hypervisor and a plain router are no read)
LIGHT_READ_CONTAINERS = ("infiot_spoke", "infiot_ctrlr")  # (the only text a light read's command is ever built with)
# The fixed codes of a gateway this read did not read: a closed set, never an exception's class and never its text (both
# can carry an address, a user or a key).
LIGHT_READ_CODES = ("host-key-unproved", "host-key-changed", "ssh-unavailable", "privileges-unavailable", "timeout",
                    "command-failed", "command-unlisted", "observation-malformed", "controllers-malformed")
# The code a command that EXITED NON-ZERO gives its gateway: the table's own `command-failed`, except for the two reads
# whose answer is a document. The diagnose's own read of the image tags records an error and reads on (which would
# publish a read that failed as "no images at all"); here a half read is no read, so a non-zero answer is
# `observation-malformed`. And (b) a controllers read that could not answer is an unknown controller state, never zero
# controllers: the fixed read itself fails on anything that is not an array of objects, and that failure is
# `controllers-malformed` -- the same code its own strict parser gives an answer it cannot read.
LIGHT_READ_FAILED = {"images": "observation-malformed", "controllers": "controllers-malformed"}
LIGHT_READ_CLEANUP = ("proved", "cleanup-unproved")
LIGHT_READ_HOST_KEYS = "ILAI_REPRO_HOST_KEYS"  # (the lease's recorded host keys: see _light_read_host_keys)
# (N3: the record is BOUND to the lease it is a pin of -- its lease, its fence and its testbed -- and the phase must be
# that lease's: a map copied from a previous lease, or one written for another testbed, is no pin at all. The variables
# are the fenced ones every phase receives.)
LIGHT_READ_LEASE = "ILAI_REPRO_SITE_LEASE"
LIGHT_READ_FENCE = "ILAI_REPRO_SITE_FENCE"
# The one refusal of a record that is not this lease's: never a lease, a fence, a testbed, a gateway or a key.
LIGHT_READ_RECORD_PROBLEM = ("the lease's recorded host keys are not this lease's {lease, fence, testbed, keys} record "
                             "(%s)")
# The same record as a FILE (F16): Lab's command builder passes only plain environment values (a safe-character check: no
# braces, quotes or spaces), so the JSON cannot travel as one in every launch. Exactly one of the two may be set.
LIGHT_READ_HOST_KEYS_FILE = "ILAI_REPRO_HOST_KEYS_FILE"
LIGHT_READ_KEYS_BYTES = 64 * 1024  # the most a recorded key set may be (1-16 gateways x 1-3 fingerprints, and its JSON)
# The one refusal of a record file that is not that private regular file: never the path and never the file's content.
LIGHT_READ_KEYS_FILE_PROBLEM = ("the lease's recorded host keys file is not a private regular file of the runner's own "
                                "inside the lease's stage directory, of at most %d bytes (%s)"
                                % (LIGHT_READ_KEYS_BYTES, LIGHT_READ_HOST_KEYS_FILE))
# (NEW P1) One refusal of a receipt path that IS a record Lab handed this runner: the read would destroy its own input.
RECORD_OUTPUT_ALIAS_PROBLEM = ("the receipt's output path is a record Lab gave the runner (its recorded host keys or "
                              "site ids): publishing would replace the record it reads, so nothing was read or written")
# ((d) NEW) One refusal of a SCOPE whose names cannot be published as themselves: a gateway named like one of the testbed's
# own credentials is a mask in every published byte, so no receipt of it can name the gateways the read was asked for.
# Never a gateway's name, an address or a key.
LIGHT_READ_SCOPE_PROBLEM = ("a light read's gateway name is one of the testbed's own credentials, so the scope cannot be "
                            "published as itself; nothing was read (ILAI_REPRO_DEVICES)")


# (F9: ONE aggregate bound, the number the README states: one round of LIGHT_READ_WORKERS gateways per LIGHT_READ_SECONDS,
# then the join of what the round started and the teardown of what it opened, each at most LIGHT_READ_CLOSE_SECONDS. It is
# an ABSOLUTE deadline for the whole read -- the collection gets it less the two reserves below, the join the next one,
# and the teardown what is left -- so a worker stalled at the cutoff cannot add a second join and a third teardown to it.)
def _light_read_rounds(count):
    """The rounds `count` gateways are read in: LIGHT_READ_WORKERS at a time, and never zero workers."""
    return -(-count // max(1, min(LIGHT_READ_WORKERS, max(1, count)))) if count else 0


def _light_read_bound(count):
    """The most a light read of `count` gateways can take (seconds): its rounds' bounds, its join and its teardown."""
    return _light_read_rounds(count) * LIGHT_READ_SECONDS + 2 * LIGHT_READ_CLOSE_SECONDS


class _LightReadUnread(Exception):
    """One gateway's read that did not complete, named by one of the light read's fixed codes: never a text and never an
    exception's class (both can carry an address, a user or a key)."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _light_read_code(error):
    """The fixed code of one gateway's unread, from what the read met: never the exception's text, never its class."""
    code = getattr(error, "code", None)
    if isinstance(code, str) and code in LIGHT_READ_CODES:
        return code
    if isinstance(error, TimeoutError):
        return "timeout"
    if getattr(error, "kind", None) == "SSH_HOST_KEY_CHANGED":
        return "host-key-changed"
    stage = getattr(error, "stage", None)
    if stage == "host key changed":
        return "host-key-changed"
    if stage in ("host key unknown", "no QE SSH details"):
        return "host-key-unproved"
    if stage == "timed out":
        return "timeout"
    if stage in ("authentication failed", "unreachable", "ssh negotiation failed", "sftp unavailable"):
        return "ssh-unavailable"
    if getattr(error, "kind", None) == "SSH_PRIVILEGES_UNAVAILABLE":
        return "privileges-unavailable"
    if isinstance(error, OSError):  # (a connection that could not be opened: QE's, or this read's own session)
        return "ssh-unavailable"
    return "command-failed"


def _light_read_name(name):
    """The canonical name of a gateway a light read may name, or None: ONE grammar, asked at the launch, in the summary
    and by the checker."""
    return name if isinstance(name, str) and LIGHT_READ_DEVICE.fullmatch(name) is not None else None


def _light_read_names(names):
    """The gateways ILAI_REPRO_DEVICES names, validated as names alone: one to LIGHT_READ_GATEWAYS, each canonical, and
    none twice."""
    if not names:
        raise ValueError("a light read names at least one gateway (ILAI_REPRO_DEVICES)")
    if len(names) > LIGHT_READ_GATEWAYS:
        raise ValueError("a light read names at most %d gateways (ILAI_REPRO_DEVICES)" % LIGHT_READ_GATEWAYS)
    if any(_light_read_name(name) is None for name in names):
        raise ValueError("a light read's gateway is 1-64 letters, digits, _ or - and not starting with - "
                         "(ILAI_REPRO_DEVICES)")
    if len(set(names)) != len(names):
        raise ValueError("a light read names a gateway twice (ILAI_REPRO_DEVICES)")
    return list(names)


def _light_read_observation(key):
    """The (gateway, what) an observation's key names, or None: ONE parser, the same at the launch, in the summary and
    in the checker (a canonical name has no dot, so the key splits at exactly one place)."""
    if not isinstance(key, str) or key.count(".") != 1:
        return None
    name, what = key.split(".", 1)
    if _light_read_name(name) is None or what not in LIGHT_READ_READS:
        return None
    return name, what


class _EndpointRefused(ValueError):
    """A device's endpoint that no read may address: one fixed sentence, and never an address, a port or a topology name."""


def _device_endpoint(name, device, connection=None, outside=None):
    """The (address, port) the adapter ACTUALLY reaches a device at: ONE validator, shared by the light read and the
    snapshot phase's own key read (F1).

    `connection`: the connection the read will use, so `via` is the alias QE really selects (`conn.via`). For a VM
    testbed's device that is the console's own connection, never `connections["defaults"]["via"]` -- which is what a copied
    topology would leave pointing somewhere harmless while the adapter goes elsewhere. `outside`: Lab's own way into the
    testbed (the device context's `outside` entries, `is_outside_endpoint`), or None when Lab passed no inventory: an
    endpoint there is the hypervisor or the console host, and no device of the lease (rule B). Raises `_EndpointRefused`
    (a fixed sentence) or ValueError when the device names no SSH connection at all.
    """
    try:
        details = _private_ssh_details(device, connection)
    except Exception:
        raise ValueError("%s names no QE SSH connection in the testbed file" % _private_log_arg(name)) from None
    try:
        address = ipaddress.ip_address(str(details["ip"]).strip())
    except ValueError:
        # (`outside` is addresses only: a name QE would resolve itself cannot be compared with it, so it is no endpoint.
        # The sentence is the device steps' own, unchanged: one validator, one wording, for both readers of it.)
        raise _EndpointRefused("%s: QE reaches this device at a name, not at an address the hypervisor check can compare"
                               % _private_log_arg(name)) from None
    port = details["port"]
    port = int(port) if type(port) is str and port.isdigit() else port if type(port) is int else None
    if outside is not None and outside(str(address), port):
        raise _EndpointRefused("%s: QE reaches this device at the hypervisor or console host, which no step may address"
                               % _private_log_arg(name))
    return str(address), port


def _device_endpoints(devices, outside):
    """`{endpoint: {device names}}` for every device of a topology whose endpoint this runner can compute (F1, NEW P0).

    ONE inventory, read by both the light read's scope and the snapshot phase's own key read: an endpoint that is another
    device's is Lab's own way into the testbed (the console host, a hypervisor, a plain WAN router) or somebody else's
    identity, and neither may be addressed. A device whose endpoint cannot be computed -- no SSH selection, a name rather
    than an address -- has none to collide with, and is not indexed.

    (NEW P0) Each member's endpoint is the one its SELECTED adapter reaches, resolved WITHOUT connecting
    (`_light_read_connection`: QE's `conn`, else the manager's own adapter -- never `device.conn` alone, which is None for
    a device QE has not connected and then silently falls back to the topology's default alias: a console whose file's
    default points somewhere harmless while its manager's adapter is the endpoint a gateway answers on used to be indexed
    at the harmless default, and the key read borrowed a handle of QE's pool at the console's own way in).

    (NEW P0, round 9) And the resolver is the MANAGER-AWARE one for EVERY member, a gateway included:
    `_private_session_connection` hands a non-generic device's `conn` back unchanged -- None for a gateway of the file
    that QE has not connected yet -- so an unrequested gateway whose manager selects another gateway's endpoint was
    indexed at the harmless default, and the endpoint it really reaches looked like nobody else's.
    """
    endpoints = {}
    for other in list(devices):
        name = str(getattr(other, "name", ""))
        try:
            connection = _light_read_connection(other)  # (the adapter this runner would really reach it on)
        except InterruptedError:
            raise  # (a stop is a stop: never a member with no adapter)
        except Exception:
            connection = None
        try:
            endpoint = _device_endpoint(name, other, connection, outside)
        except ValueError:
            continue
        endpoints.setdefault(endpoint, set()).add(name)
    return endpoints


def _device_endpoint_own(name, endpoint, testbed, outside):
    """Whether `endpoint` is `name`'s OWN in its topology's inventory (NEW P0), or False when that cannot be proved.

    The one guard the light read's scope and the snapshot phase's key read both apply: a device of the file that reaches
    the same endpoint is the reason a handle of QE's pool is never borrowed there. A topology with no devices to list is
    not an inventory, and nothing proves the endpoint is this gateway's own -- so the answer is False, and the caller
    withholds what it would have published (fail closed).
    """
    devices = getattr(testbed, "devices", None)
    if not callable(getattr(devices, "values", None)):
        return False
    owners = _device_endpoints(list(devices.values()), outside)
    owners.setdefault(endpoint, set()).add(name)  # (its own resolved endpoint is its own, as the scope indexes it)
    return not (owners[endpoint] - {name})


def _light_read_outside():
    """Lab's own way into the testbed, from the device context it passes (ILAI_REPRO_DEVICE_CONTEXT), or None.

    F1: the console/hypervisor guard the device steps use (G1) is the same one here. A context that is given and cannot be
    read refuses the whole read (an inventory nobody can read proves nothing); without one the light read has only the
    topology's own inventory -- no two devices at one endpoint -- exactly as the snapshot phase has, so the light path is
    never the weaker of the two.
    """
    if not os.environ.get("ILAI_REPRO_DEVICE_CONTEXT", ""):
        return None
    return _device_context().is_outside_endpoint


def _light_read_connection(device):
    """The ONE adapter connection a gateway's read uses, resolved WITHOUT connecting it (F1).

    `device.conn` when QE already selected one, else the connection manager's own default adapter (instantiated when the
    manager has none: pyATS' constructor only, never a login). This is the connection the scope validates and the one the
    worker then uses, so the endpoint the console/outside guard refuses is the endpoint the read would really address --
    never the topology's `connections["defaults"]["via"]`, which a copied file can leave pointing somewhere harmless
    while the adapter it selects goes elsewhere. None when the device has no adapter at all: nothing of it can be read.
    """
    conn = getattr(device, "conn", None)
    if conn is not None:
        return conn
    return _private_generic_connection(device, create=True)


def _light_read_scope(testbed, names):
    """The gateways this light read reads, and the ONE connection each is read on, validated against the lease and the
    file BEFORE anything is sent.

    The file is Lab's and the lease is the carrier's: a read is of the gateways ILAI_REPRO_DEVICES names, and of them
    only. Each name is one of the file's own hub or spoke Infiot gateways, once; no two of them share an endpoint; and no
    endpoint is another device's (the console host, a hypervisor, a plain WAN router: Lab's own way into the testbed,
    rule B). The file's own name is the lease's testbed identity (ILAI_REPRO_TESTBED), so a `spoke1` of somebody else's
    topology is never read as this lease's. Nothing here logs in, connects, or reads access.

    (F1) The connection is resolved HERE, once, by `_light_read_connection`, and the endpoint validated is ITS `via`: the
    one the worker is then handed, so the two can never part ways. A gateway whose adapter cannot be resolved at all has
    no endpoint to validate and nothing to read on, so it is `unread: host-key-unproved` before it is scheduled -- and so
    is one whose endpoint cannot be computed (no SSH selection, no address to compare): a worker is never scheduled for
    an adapter nobody validated. The endpoint each gateway RESOLVED is indexed before it is compared, so a file whose
    default alias points somewhere harmless cannot turn its own gateway into a lookup that is not there.
    """
    names = _light_read_names(names)
    # ((d) NEW: a gateway whose NAME is one of the testbed's own credentials can never be published as itself -- every
    # published byte of it is a mask -- so a receipt of this scope could not name the gateways the read was asked for, and
    # a mask would stand where a gateway's name belongs. The scope is refused HERE, before a worker is scheduled and before
    # any connection is resolved, with one sentence that names no gateway: nothing is sent and nothing of it is published.)
    if any(_private_known_secrets(name) != name for name in names):
        raise _RunnerRefusal("LIGHT_READ_SCOPE", LIGHT_READ_SCOPE_PROBLEM)
    lease = os.environ.get("ILAI_REPRO_TESTBED", "")
    if LIGHT_READ_TESTBED.fullmatch(lease) is None:
        raise ValueError("a light read needs the lease's testbed identity (ILAI_REPRO_TESTBED)")
    if getattr(testbed, "name", None) != lease:
        raise ValueError("the testbed file is not the lease's testbed (ILAI_REPRO_TESTBED)")
    devices = getattr(testbed, "devices", None)
    if not callable(getattr(devices, "get", None)) or not callable(getattr(devices, "values", None)):
        raise ValueError("the testbed has no devices to read")
    outside = _light_read_outside()
    endpoints = _device_endpoints(list(devices.values()), outside)
    scope = {}
    for name in names:
        device = devices.get(name)
        if device is None:
            raise ValueError("the testbed has no device %s" % _private_log_arg(name))
        if not _gateways([device]) or getattr(device, "role", None) not in LIGHT_READ_ROLES:
            raise ValueError("%s is not a hub or spoke Infiot gateway: a light read reads gateways only"
                             % _private_log_arg(name))
        connection = _light_read_connection(device)
        if connection is None:
            scope[name] = (device, None)  # (no adapter at all: unread before it is scheduled, nothing to validate)
            continue
        try:
            endpoint = _device_endpoint(name, device, connection, outside)
        except _EndpointRefused as refused:
            raise ValueError(str(refused)) from None
        except ValueError:
            # (F1: no SSH endpoint this read can compute -- a console's own telnet selection, a device with no address: no
            # collision to check and nothing to read on either. It is not scheduled: an adapter whose endpoint nobody
            # validated is never connected, and the gateway is `unread` before a worker is started for it.)
            scope[name] = (device, None)
            continue
        # (F1: the endpoint the SCOPE resolved is indexed as this gateway's own before it is compared -- the inventory
        # above holds each device's default-alias endpoint, which a manager-selected `via` need not be, and a gateway is
        # read rather than met with a member that is not there.)
        endpoints.setdefault(endpoint, set()).add(name)
        # (N7: the refusal is one fixed sentence and names no other device: a topology's own names are unvalidated text
        # -- a copied file can put anything there -- and they would be concatenated into the receipt unbounded.)
        if endpoints[endpoint] - {name}:
            raise ValueError("%s's endpoint is another device's: a light read reads a gateway on its own address"
                             % _private_log_arg(name))
        scope[name] = (device, connection)
    return scope


def _light_read_binding():
    """The (lease, fence, testbed) THIS read is of, from the fenced variables a phase receives, or None when it has none.

    N3: a pin is only a pin when it is bound to the lease it belongs to, so a read that is not told which lease it is of
    can prove nothing about a gateway's key and reads nothing.
    """
    lease, fence = os.environ.get(LIGHT_READ_LEASE, ""), os.environ.get(LIGHT_READ_FENCE, "")
    testbed = os.environ.get("ILAI_REPRO_TESTBED", "")
    if (not CAPTURE_JOB.fullmatch(lease) or re.fullmatch(r"[1-9][0-9]{0,15}", fence) is None
            or int(fence) > 2 ** 53 - 1 or LIGHT_READ_TESTBED.fullmatch(testbed) is None):
        return None
    return lease, int(fence), testbed


def _host_keys_bound(record):
    """The `{lease, fence, testbed, keys}` record a light read is bound to, or None when it is not that shape.

    ONE shape, and no other: the lease and fence the keys were proved for, the testbed they are of, and the keys
    themselves as `_host_keys_record` reads them (the snapshot's own record is held to the same one).
    """
    if not isinstance(record, dict) or set(record) != {"lease", "fence", "testbed", "keys"}:
        return None
    keys = _host_keys_record(record["keys"])
    if not keys:
        return None
    if (not isinstance(record["lease"], str) or CAPTURE_JOB.fullmatch(record["lease"]) is None
            or type(record["fence"]) is not int or not 1 <= record["fence"] <= 2 ** 53 - 1
            or not isinstance(record["testbed"], str) or LIGHT_READ_TESTBED.fullmatch(record["testbed"]) is None):
        return None
    return record


def _light_read_record_text(text, where):
    """The record in `text` as the keys this read is bound to, or a refusal: ONE strict parser for both forms (N4).

    N4: one byte cap and no member twice -- `json.loads` is last-wins, so a repeated gateway (or a repeated `keys`) would
    be read as whatever came last. N3: the record must name THIS lease, fence and testbed (the fenced variables the phase
    received), so a map from a previous lease, or one written for another testbed, is no pin. `where` names the variable
    the record came from, and never a path or the record's own text.
    """
    if len(text) > LIGHT_READ_KEYS_BYTES:
        raise ValueError(LIGHT_READ_RECORD_PROBLEM % where)
    try:
        text.encode("utf-8")  # (a lone surrogate is no text Lab wrote)
        record = json.loads(text, object_pairs_hook=_exec_no_repeat)
    except (ValueError, RecursionError, UnicodeEncodeError):
        raise ValueError(LIGHT_READ_RECORD_PROBLEM % where) from None
    record = _host_keys_bound(record)
    binding = _light_read_binding()
    if record is None or binding is None:
        raise ValueError(LIGHT_READ_RECORD_PROBLEM % where)
    if (record["lease"], record["fence"], record["testbed"]) != binding:
        raise ValueError(LIGHT_READ_RECORD_PROBLEM % where)
    return record["keys"]


def _light_read_host_keys(text, where=LIGHT_READ_HOST_KEYS):
    """The lease's recorded host keys, `{gateway: [SHA256 fingerprints]}`, or None when Lab recorded none for it.

    The only trusted source of a gateway's key that is not the gateway's own answer is a read of this lease that is
    already proved (a previous read's receipt, kept by Lab): when it is given, every gateway's key must equal it, and one
    that does not is `unread` (`host-key-unproved` for a gateway it does not name, `host-key-changed` for a key that
    differs: a conflict, and the lease stays quarantined). A record that is not that shape, is not this lease's, or
    carries a member twice is refused whole: a record that cannot be read proves nothing.
    """
    if not text:
        return None
    return _light_read_record_text(text, where)


def _light_read_stage(problem=LIGHT_READ_KEYS_FILE_PROBLEM):
    """The lease's private stage directory (ILAI_REPRO_STAGE_DIR), opened and verified as every Lab-owned stage file is.

    N3: a stage record is authenticated by WHERE it is, so its ancestry has to be verified rather than followed: the
    directory is absolute and walked from `/` ONE COMPONENT AT A TIME, each opened O_DIRECTORY|O_NOFOLLOW relative to the
    descriptor of the component above it -- so no component of the path, and not only its last one, can be a symlink
    (`/carrier/alias/stage` whose `alias` points elsewhere is refused, never resolved), and none can be swapped between
    the check and the read. It is the runner's own user's, mode 0700, and of THIS lease and fence
    (ILAI_REPRO_STAGE_LEASE/_FENCE, as `_exec_stage` and `_device_holds` read them). Its leaf is then opened relative to
    that descriptor, so no ancestor of the record can be swapped for another -- the same checks, the same helper, as the
    runner's other Lab-owned inputs, and `problem` is the one fixed sentence the caller's own record is refused with.
    """
    path = os.environ.get("ILAI_REPRO_STAGE_DIR", "")
    lease, fence = os.environ.get(LIGHT_READ_LEASE, ""), os.environ.get(LIGHT_READ_FENCE, "")
    if (not os.path.isabs(path) or os.environ.get("ILAI_REPRO_STAGE_LEASE", "") != lease
            or os.environ.get("ILAI_REPRO_STAGE_FENCE", "") != fence):
        raise ValueError(problem)
    parts = [part for part in path.split("/") if part]
    if not parts or any(part in (".", "..") for part in parts):
        raise ValueError(problem)  # (a path is the components it names: no `.`, no `..`, never a walk above its root)
    fd = None
    try:
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)  # (the one trusted root: it is no symlink and no rename)
        for part in parts:
            opened = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = opened
    except InterruptedError:
        raise  # (a stop is not a directory that cannot be opened: it ends the phase)
    except OSError:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)  # (the component above the one that failed: this read's own, and nothing else's)
        raise ValueError(problem) from None
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise ValueError(problem)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _stage_file(path, problem, limit=LIGHT_READ_KEYS_BYTES):
    """The bytes of one of Lab's private stage records, read through ONE verified descriptor (N3/F22).

    Lab's records are authenticated by WHERE they are, so the ancestry is verified rather than followed: `path` is
    absolute, its directory IS the lease's private stage directory (ILAI_REPRO_STAGE_DIR, which `_light_read_stage`
    opens and checks: the runner's own user's, mode 0700, of this lease and fence, never a symlink), and its leaf is
    opened O_NOFOLLOW RELATIVE to that descriptor, so no ancestor of it can be swapped for another and a record from
    outside the stage has no verified ancestry at all. The leaf must be the runner's own regular file, mode 0600, with
    one link (an in-place write of a shared file is no record) and at most `limit` bytes, and it is read once. ONE place
    for those rules: the light read's host-key record and the upgrade's site ids are both read here, and every refusal
    is `problem`, one fixed sentence that names neither the path nor the content. A stop is never such a refusal.
    """
    if not isinstance(path, str) or not os.path.isabs(path):
        raise ValueError(problem)
    if os.path.dirname(os.path.normpath(path)) != os.path.normpath(os.environ.get("ILAI_REPRO_STAGE_DIR", "")):
        raise ValueError(problem)  # (a record outside the verified stage has no verified ancestry)
    leaf = os.path.basename(path)
    if leaf in ("", ".", "..") or "/" in leaf:
        raise ValueError(problem)
    stage = _light_read_stage(problem)
    try:
        try:
            raw = _private_read_record(leaf, dir_fd=stage)
        except InterruptedError:
            raise  # (a stop is not a record that cannot be read: it ends the phase)
        except (OSError, ValueError):
            raise ValueError(problem) from None
    finally:
        os.close(stage)
    if len(raw) > limit:
        raise ValueError(problem)
    return raw


def _light_read_host_keys_file(path):
    """The lease's recorded host keys from the file form of the record (LIGHT_READ_HOST_KEYS_FILE, F16).

    Lab's command builder passes only plain environment values, so the JSON record also travels as a path to a regular
    file INSIDE the lease's private stage directory: `_stage_file` is that read (the verified stage, the leaf opened
    O_NOFOLLOW relative to it, 0600, one link, at most LIGHT_READ_KEYS_BYTES), and the upgrade's own site ids are read
    through the same one. The content is held to the SAME parser as the environment form (_light_read_record_text): a
    record that is not that shape, or not this lease's, proves nothing and nothing is sent. Every refusal is one fixed
    sentence -- never the path and never the file's content -- and it happens before any login.
    """
    raw = _stage_file(path, LIGHT_READ_KEYS_FILE_PROBLEM)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(LIGHT_READ_RECORD_PROBLEM % LIGHT_READ_HOST_KEYS_FILE) from None
    return _light_read_record_text(text, LIGHT_READ_HOST_KEYS_FILE)


def _record_output_alias(out):
    """Whether `out` IS one of the records Lab handed this runner (NEW P1): the lease's recorded host keys (the file
    form) or the upgrade's site ids.

    `ILAI_REPRO_OUT` naming the recorded host keys file used to read that record and then publish the receipt OVER it:
    the read destroyed its own input, and the lease's record with it -- and a read that was refused wrote its refusal
    there too. (NEW P1) The two names are compared as the READER and the WRITER open them, never as they are spelled:
    `_record_identity` is the parent's realpath and the leaf as it is (which is where `_write` lands: `abspath`, then the
    directory opened), plus the file's own inode when that target is there. Two spellings of one file that `normpath`
    keeps apart (`<link>/stage/lease/keys.json` against `<real>/stage/lease/keys.json`) and one `stat` cannot reach (a
    `missing/../` component) are still one file.

    (NEW P1, round 9) And the file's OWN identity decides, not only its path: a directory bind-mounted elsewhere
    (`/mirror` over the lease's stage) gives the record and the receipt two parent strings and ONE `(st_dev, st_ino)`
    pair, so the `(parent, leaf, inode)` tuple let the receipt replace the record there. The locations are the same file
    when their normalized locations are equal OR their non-null `(st_dev, st_ino)` pairs match.
    """
    if not isinstance(out, str) or not os.path.isabs(out):
        return False
    mine = _record_identity(out)
    for path in (os.environ.get(LIGHT_READ_HOST_KEYS_FILE, ""), os.environ.get(UPGRADE_SITE_IDS, "")):
        if not os.path.isabs(path):
            continue
        theirs = _record_identity(path)
        if mine[:2] == theirs[:2] or (mine[2] is not None and mine[2] == theirs[2]):
            return True
    return False


def _record_identity(path):
    """The (directory, leaf, inode) a read or a write of `path` actually lands on.

    The parent is the normpath'd directory's REALPATH -- every link of the directory chain resolved, exactly as the
    kernel resolves it when the writer opens that directory -- and the leaf is the name the writer replaces, never
    followed. The inode is asked only when that target exists (a file the write would replace); a target that is not
    there is the same (directory, leaf) as any other spelling of it, so two names that would create one file are one
    file.
    """
    canonical = os.path.normpath(path)
    parent = os.path.realpath(os.path.dirname(canonical))
    leaf = os.path.basename(canonical)
    try:
        info = os.stat(os.path.join(parent, leaf))
    except OSError:
        return parent, leaf, None
    return parent, leaf, (info.st_dev, info.st_ino)


def _light_read_record():
    """The lease's recorded host keys as Lab gives them: the environment value or the file, exactly one of the two, or
    None when Lab recorded none for this lease (and then nothing is sent at all: see _light_read)."""
    text = os.environ.get(LIGHT_READ_HOST_KEYS, "")
    path = os.environ.get(LIGHT_READ_HOST_KEYS_FILE, "")
    if text and path:
        raise ValueError("the lease's recorded host keys are given twice (%s and %s): exactly one may be set"
                         % (LIGHT_READ_HOST_KEYS, LIGHT_READ_HOST_KEYS_FILE))
    # (NEW P1: the receipt this read publishes is never written over a record it reads -- before the record is read)
    if _record_output_alias(os.environ.get("ILAI_REPRO_OUT", "")):
        raise ValueError(RECORD_OUTPUT_ALIAS_PROBLEM)
    if path:
        return _light_read_host_keys_file(path)
    return _light_read_host_keys(text)


def _light_read_container(device):
    """The dataplane container of a gateway, as QE names it (InfiotConnection._container_map: a controller's is its own)."""
    return "infiot_ctrlr" if getattr(device, "role", None) == "controller" else "infiot_spoke"


def _light_read_table():
    """The exact text of every command a light read may send: SNAPSHOT's own line, and a container read in each of the
    two containers QE names. Nothing else is ever sent: the table is made here, at import, from constants alone."""
    table = {}
    for what in LIGHT_READ_ORDER:
        command, in_container = LIGHT_READ_READS[what]
        table[what] = tuple("docker exec %s bash -c '%s'" % (container, command) if in_container else command
                            for container in LIGHT_READ_CONTAINERS)
    return table


LIGHT_READ_TABLE = _light_read_table()
LIGHT_READ_FIXED = frozenset(command for commands in LIGHT_READ_TABLE.values() for command in commands)
# (NEW P1: ONE load of the engine, and one ask of its table, at a time. The module is put in `sys.modules` before it is
# executed -- as every import does -- so a reader that found it there while it was still being executed called a
# function it had not defined yet, and a gateway whose read the engine does accept was `command-unlisted`.)
_LIGHT_READ_ENGINE_LOCK = threading.Lock()


def _light_read_template_problem(command):
    """The engine's own template check of one command (R20-1 fix 10 T2), or None when the engine cannot be asked.

    (NEW P1) The load is ONE locked step, and the check is asked under the same lock: a cold parallel read of eight
    gateways used to race the import -- the second worker saw the engine in `sys.modules` before the first had finished
    executing it and reported `command-unlisted` for a command the engine does accept. `_light_read` also asks this for
    every gateway BEFORE it starts a worker, so the engine is loaded once, on its own thread.
    """
    with _LIGHT_READ_ENGINE_LOCK:
        engine = sys.modules.get(_DEVICE_MODULE)
        if engine is None:
            try:
                import importlib.util

                path = os.path.join(os.path.dirname(os.path.abspath(__file__)), _DEVICE_MODULE + ".py")
                spec = importlib.util.spec_from_file_location(_DEVICE_MODULE, path)
                engine = importlib.util.module_from_spec(spec)
                sys.modules[_DEVICE_MODULE] = engine
                try:
                    spec.loader.exec_module(engine)  # (the module alone: a light read sends no action, so no module of one)
                except BaseException:
                    sys.modules.pop(_DEVICE_MODULE, None)
                    raise
            except Exception:
                return "the engine's template check is unavailable"
        try:
            return engine.template_problem(command)
        except Exception:
            return "the engine's template check is unavailable"


def _light_read_commands(device):
    """The fixed read table: what a light read sends one gateway, in order, and nothing else.

    The container reads carry QE's own docker exec form (dplane/infiot/containers/docker.py:25-37), so the text is the
    one the snapshot phase sends through QE and the observation is the same one. Each command is held to the engine's
    own template check first, and a form the engine does not know is sent only as one of the light read's own fixed lines
    (`LIGHT_READ_TABLE`: the exact text, never a line built anywhere else -- the engine's own _EXEC_PERMIT pattern). No
    topology text is in any of them: no address, no port, no user, no ssh option. Read-only, and no temporary file: a
    command that needed one would have something to undo, and a light read has nothing to undo.
    """
    container = _light_read_container(device)
    out = []
    for what in LIGHT_READ_ORDER:
        command, in_container = LIGHT_READ_READS[what]
        if in_container:
            if "'" in command:  # (QE wraps it in bash -c '...': a quote of its own would end the wrapper early)
                raise _LightReadUnread("command-unlisted")
            command = "docker exec %s bash -c '%s'" % (container, command)
        if command not in LIGHT_READ_TABLE[what]:
            raise _LightReadUnread("command-unlisted")
        # (F4: the ENGINE's own check, and it is the only one that admits a line: the eight reads are registered there as
        # its fixed commands (`engine.LIGHT_READ_TABLE`), so a form the engine does not know -- and a missing engine, whose
        # check cannot be asked -- refuses the gateway. There is no fallback to this module's own table: membership here
        # is necessary and never sufficient.)
        problem = _light_read_template_problem(command)
        if problem is not None:
            raise _LightReadUnread("command-unlisted")
        out.append(command)
    return out


def _light_read_manifest(text):
    """A gateway's software manifest, as the snapshot publishes it (its own text: Lab hashes its whitespace-free bytes),
    and only when it is the JSON object the judgement reads.

    ONE strict document, like the two other documents of the table (`_light_read_controllers_document`,
    `_light_read_images`): `json.loads` is last-wins, so a member written twice (`{"release": "a", "release": "b"}`)
    is a document whose `release` the judgement would read as one thing and another reader as the other. That is an
    ambiguous answer, not an observation: the gateway is `unread`, never a manifest nobody can read.
    """
    stripped = text.strip()
    try:
        value = json.loads(stripped, object_pairs_hook=_exec_no_repeat)
    except (ValueError, RecursionError):
        return None
    return stripped if stripped and isinstance(value, dict) else None


def _light_read_value(what, text):
    """One observation of the fixed table: the value the read may publish, or a refusal -- never the answer's own text.

    Each observation has its own shape (LIGHT_READ_SHAPES), and what passes is published exactly as the snapshot phase
    publishes it for the same answer, so the two reads stay byte-equal for the same gateway data (`images` is this read's
    own: the diagnose's read of the same command, published as the tags it names and nothing else). An answer that is not
    that shape is no observation at all: the gateway is `unread`, never a half-read row.
    """
    if not isinstance(text, str) or len(text) > LIGHT_READ_TEXT or "\x00" in text:
        raise _LightReadUnread("observation-malformed")
    value = LIGHT_READ_SHAPES[what](text)
    if value is None:
        raise _LightReadUnread("observation-malformed")
    return value


def _light_read_images(text):
    """The leftover image tags of a gateway, as the diagnose's own read of the same command publishes them.

    The answer is held to ONE strict document per row (N5): each line is exactly one JSON object, its `Repository` and
    `Tag` are strings, and only the EXACT `"<none>"` tag means untagged -- a tag that merely contains the sentinel
    (`<none>bad`), a numeric or a null tag is no row at all, so absence is never proved from an answer nobody can read.
    The projection is the diagnose's own (`_diagnose_images`, reused, never copied), reduced to the only thing the tag
    proof reads: the tags, each held to the closed grammar.
    """
    record = {"errors": []}
    rows = _diagnose_images(text, record)
    if record["errors"]:
        return None
    published = []
    for line in str(text or "").splitlines():
        if not line.strip():
            return None  # (one JSON object per line, and nothing else: an empty line is no row of that answer)
        try:
            row = json.loads(line, object_pairs_hook=_exec_no_repeat)
        except (ValueError, RecursionError):
            return None
        if (not isinstance(row, dict) or not isinstance(row.get("Repository"), str)
                or not isinstance(row.get("Tag"), str)):
            return None
        if row["Tag"] == "<none>":
            published.append([])
        else:
            published.append(["%s:%s" % (row["Repository"], row["Tag"])])
    if [{"tags": tags} for tags in published] != [{"tags": row["tags"]} for row in rows]:
        return None  # (the strict read and the diagnose's own must name the same tags: one answer, one projection)
    return _light_read_image_tags([{"tags": tags} for tags in published])


def _light_read_image_tags(value):
    """A gateway's leftover image tags as the receipt publishes them: `[{"tags": [Repository:Tag]}]`, every tag in the
    closed grammar, or None. ONE shape, asked of the read's answer and of a receipt's member (the checker's rule)."""
    if not isinstance(value, list) or len(value) > LIGHT_READ_IMAGES:
        return None
    out = []
    for row in value:
        if not isinstance(row, dict) or set(row) != {"tags"}:
            return None
        tags = row["tags"]
        if (not isinstance(tags, list) or len(tags) > 1
                or any(not isinstance(tag, str) or LIGHT_READ_IMAGE_TAG.fullmatch(tag) is None for tag in tags)):
            return None
        out.append({"tags": list(tags)})
    return out


def _light_read_controllers(text):
    """The tenant's controllers as this gateway was given them: each row with its own id and both addresses, or a
    refusal. An answer that is not that (`[{}]`, a row without its members, an unparsable line) is no controller at all,
    so a gateway's controllers are never counted from evidence that is not there (the judgement counts them).

    F5: ONE strict document -- exactly one JSON document, nothing before or after, and typed fields -- because the
    observation publishes the answer's own text: a line before or after it (a banner, a credential) would otherwise be
    validated as if it were the tenant's controllers and published with them.
    """
    rows = _light_read_controllers_document(text)
    if rows is None:
        raise _LightReadUnread("controllers-malformed")
    return rows


def _light_read_controllers_document(text):
    """The controllers ONE answer names, or None: the stripped answer is exactly one JSON document (no member twice), a
    list of at most LIGHT_READ_CONTROLLERS rows, each exactly its own id and both addresses, each a string of its
    grammar. ONE parser, asked of the read's answer and of a receipt's observation (the checker re-derives with it)."""
    if not isinstance(text, str):
        return None
    try:
        rows = json.loads(text.strip(), object_pairs_hook=_exec_no_repeat)
    except (ValueError, RecursionError):
        return None
    if not isinstance(rows, list) or len(rows) > LIGHT_READ_CONTROLLERS:
        return None
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {"id", "ovlay_ipv4", "public_ipv4"}
                or not isinstance(row["id"], str) or LIGHT_READ_CONTROLLER.fullmatch(row["id"]) is None
                or not _light_read_ipv4(row["ovlay_ipv4"]) or not _light_read_ipv4(row["public_ipv4"])):
            return None
    return rows


def _light_read_ipv4(value):
    """True when `value` is one IPv4 address written as text: a number is no address (ipaddress accepts 169090561)."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.IPv4Address(value)
    except (ipaddress.AddressValueError, ValueError, TypeError):
        return False
    return True


# Each observation's own shape: the value a read may publish, or None when the answer is not that observation's.
LIGHT_READ_SHAPES = {
    "infhostd": lambda text: _snapshot_value("infhostd", text) if _infhostd_version(text) else None,
    "manifest": _light_read_manifest,
    "image": lambda text: text.strip() if re.fullmatch(r"(?:sha256:)?[0-9a-f]{12,64}", text.strip()) else None,
    "arch": lambda text: text.strip() if re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", text.strip()) else None,
    "gitsha": lambda text: text.strip() if re.fullmatch(r"[0-9a-f]{7,64}", text.strip()) else None,
    "click_md5": lambda text: text.strip() if re.fullmatch(r"[0-9a-f]{32}(?:\s+\S{1,4096})?", text.strip()) else None,
    "controllers": lambda text: text.strip() if text.strip() else None,  # (its own strict read: controllers-malformed)
    "images": _light_read_images,  # (the one observation whose published value is a list: see _light_read_image_tags)
}


def _light_read_connect(conn, end, tasks):
    """`conn.connect`, run as ONE task this read TRACKS (F6), waited for at most to `end`.

    The wait is bounded (`_private_wire_call`: a connect that does not return is cut at the read's own bound), but the
    connect itself is not: a late one opens its pool AFTER this read disconnected the connection, and a cleanup that had
    already said `proved` would then stand over a session that appeared later. So the task's own completion is kept in
    `tasks` and the read's cleanup joins it before it proves anything -- a connect still running at the teardown is
    `cleanup-unproved`, never a proved one.
    """
    done = threading.Event()

    def connect():
        try:
            conn.connect(retries=1, add_sudoer=False)
        finally:
            done.set()

    tasks.append(done)
    _private_wire_call(connect, end, lambda: None)


def _light_read_open(device, conn, end, opened, tasks):
    """QE's own session of a gateway, opened when nothing has opened it yet, for the host key read and nothing else.

    `conn` is the ONE connection the scope resolved and validated (F1: `_light_read_connection`), and this never resolves
    another: what the console/outside guard refused is what would have been dialled. `tasks` is the connect task it keeps
    (`_light_read_connect`), which the read's cleanup joins. A phase inside a QE job finds it open
    (QE's common setup connected every device) and returns it at once, and the runner then owns nothing. The
    `--light-read` entry point has no QE job, so it opens the connection here — QE's own, so the pin still comes through
    QE's session (threat model T8) — with QE's connect asked for no sudoer file and no package: a light read writes
    nothing on a gateway, not even what QE's bootstrap would. The connection is `opened`'s from the instant it is asked
    for, so the read reaps the whole pool it makes (the runner owns every session it opens). The connect itself is
    bounded: it runs in a worker of its own, waited for at most what is left of `end`, and a connect that does not
    return is abandoned there and its gateway is unread — never a read whose bound a stuck connect defeats. A connection
    whose connect does not take those (or a device with none) leaves the key unproved, which is a refusal to read that
    gateway, never a session without a pin.
    """
    if conn is not None and getattr(conn, "connected", None) is True:
        return conn
    connect = getattr(conn, "connect", None)
    if not callable(connect):
        return None
    try:  # (never a console or telnet session: the key read is an ssh read, as _private_ssh_details requires)
        details = device.connections
        via = getattr(conn, "via", None) or details["defaults"]["via"]
        if details[via].get("protocol") != "ssh":
            return None
    except Exception:
        return None
    if end - time.monotonic() <= 0:
        raise TimeoutError("the light read's bound ended")
    opened.append(conn)  # (owned from here: whatever the connect gives, its pool is this read's to reap)
    _light_read_connect(conn, end, tasks)
    if getattr(conn, "connected", None) is not True:
        return None
    device.conn = conn
    return conn


def _light_read_one(device, conn, seconds, opened, tasks):
    """One gateway's light read: the fixed table, read-only, on a session whose host key was proved first.

    `conn` is the connection the scope resolved and validated (F1) and is the only one this worker opens or reads on:
    `_light_read_open` and the session below are both handed it, so the adapter the guard saw is the adapter in use.
    `seconds` starts here, when the worker starts, and bounds the whole of it: the connect, the login, the privilege
    probe, the eight commands and the close. A gateway that waited in the queue is charged nothing for the wait
    (`_light_read` bounds the read as a whole). A command that does not complete in what is left of the bound raises
    rather than returning a short answer, so a gateway is read whole or not at all.
    """
    end = time.monotonic() + seconds
    try:
        _light_read_open(device, conn, end, opened, tasks)
        rows, controllers = {}, None
        with _gateway_commands(device, deadline=end, setup_deadline=end, connection=conn) as connection:
            for what, command in zip(LIGHT_READ_ORDER, _light_read_commands(device)):
                remaining = end - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("the light read's bound ended")
                try:
                    answer = _private_root(connection, command, remaining)
                except _RunnerRefusal:
                    raise  # (a verified SSH session's own refusal keeps its fixed code: _light_read_code)
                except ValueError:  # (the command ran and exited non-zero: its gateway's own code, never an observation)
                    raise _LightReadUnread(LIGHT_READ_FAILED.get(what, "command-failed")) from None
                rows[what] = _light_read_value(what, answer)
            controllers = _light_read_controllers(rows["controllers"])
        return rows, controllers
    except InterruptedError:
        raise  # (a stop is a stop: never one gateway's unread row)
    except Exception as error:
        # (a bound that ended is a timeout whatever the transport raised for it: the cut is the bound's, not the answer's)
        raise _LightReadUnread("timeout" if time.monotonic() >= end else _light_read_code(error)) from None


class _LightReadPool:
    """The read's own workers (F9): at most `limit` gateways read at once, each on a DAEMON thread of its own.

    `concurrent.futures.ThreadPoolExecutor` cannot be this read's pool: its workers are joined at interpreter exit
    whatever `shutdown(wait=False)` said (`concurrent.futures.thread._python_exit` joins every worker the executor
    registered), so ONE worker stuck in a QE `handle.execute()` that never returns would hold the process -- and the
    receipt it has just written -- forever, and Lab would never read that receipt. These threads are daemon and belong to
    no registry, so the process exits, and the receipt says what that is worth: a worker that could not be joined is
    `cleanup-unproved`, with every pin withheld and every gateway it read cleared.

    The interface is the one the read uses: `submit(work, *args) -> Future`, and a `shutdown(cancel_futures=...)` that
    cancels what it never started (a future cancelled before it ran never runs its work). At most `limit` workers hold
    the gate at once, so a ninth gateway waits exactly as it did in a pool of eight.
    """

    def __init__(self, limit):
        self.limit = max(1, int(limit))
        self.gate = threading.BoundedSemaphore(self.limit)
        self.lock = threading.Lock()
        self.futures = []
        self.closed = False

    def submit(self, work, *args):
        future = Future()
        with self.lock:
            if self.closed:
                future.cancel()  # (a pool that was shut down never starts another worker)
                return future
            self.futures.append(future)

        def run():
            with self.gate:
                if not future.set_running_or_notify_cancel():
                    return  # (cancelled before it started: this worker never does its work)
                try:
                    future.set_result(work(*args))
                except BaseException as error:  # noqa: BLE001, (its own unread row is the collector's: here its END)
                    future.set_exception(error)

        threading.Thread(target=run, name="ilai-light-read", daemon=True).start()
        return future

    def shutdown(self, wait=False, cancel_futures=True):  # noqa: ARG002, (the read never waits here: it joins futures)
        with self.lock:
            self.closed = True
            pending = list(self.futures)
        if cancel_futures:
            for future in pending:
                future.cancel()


def _light_read_pool(workers):
    """The pool the read's gateways run in (F9: `_LightReadPool`, whose workers cannot hold process exit)."""
    return _LightReadPool(workers)


def _light_read_close(conn, deadline=None):
    """A QE connection this read opened, disconnected inside its bound: True only when its disconnect returned.

    `deadline` (F9, time.monotonic()'s instant): the ONE teardown bound every session of a round shares, so sixteen
    sessions that each do not return cost the read LIGHT_READ_CLOSE_SECONDS in all, never one of those each."""

    disconnect = getattr(conn, "disconnect", None)
    if not callable(disconnect):
        return False
    done, outcome = threading.Event(), []

    def close():
        try:
            disconnect()
            outcome.append(True)
        except BaseException:
            outcome.append(False)
        finally:
            done.set()

    limit = LIGHT_READ_CLOSE_SECONDS if deadline is None else max(0.0, min(LIGHT_READ_CLOSE_SECONDS,
                                                                          deadline - time.monotonic()))
    try:
        threading.Thread(target=close, name="ilai-light-read-close", daemon=True).start()
        done.wait(limit)
    except BaseException:
        return False
    return bool(outcome and outcome[0] is True)


def _light_read_join(futures, seconds):
    """Wait, at most `seconds`, for every worker this read started to end: True only when every one of them has.

    F6: a session a worker still holds is no session this read may call reaped, so the collector joins what it started
    before it proves any teardown. A worker's own bound ends it (LIGHT_READ_SECONDS) and its teardown adds
    LIGHT_READ_CLOSE_SECONDS, so `seconds` covers every worker that keeps its bound; one that does not is not joined, and
    the read says so."""
    end = time.monotonic() + seconds
    for future in futures:
        try:
            future.result(timeout=max(0.0, end - time.monotonic()))
        except Exception:  # noqa: BLE001, (its own unread row is the collector's: here only its END is read)
            pass
        if not future.done():
            return False
    return True


def _light_read_cleanup(result, opened, joined=True, tasks=(), deadline=None):
    """Every session this read opened, ended and PROVED ended: each QE connection it opened (its whole pool), each connect
    task it started, and each key-read handle. Anything not proved makes the result not ok, with the fixed code: an
    unproved cleanup is an unknown, and Lab quarantines on it. Nothing here is ever published but the code.

    `joined`: every worker this read started has ended (F6). A worker that could not be joined still holds whatever it
    opened, so nothing is closed under it and the cleanup is not proved.

    `tasks`: the completion of every connect this read started (`_light_read_connect`). They are waited for FIRST, inside
    the round's one teardown bound: a connect still running may open its pool after the disconnects below have returned,
    so the two would part ways and the cleanup would stand over a session nobody reaped (F6).

    (c) An unproved cleanup is an unknown about the READ, not only about its pins: what a session that was not proved
    ended answered is no longer a read either, so every gateway this read read is cleared of its observations and of its
    controller projection and marked `unread: timeout` (it did not come back inside the round's own bound) -- the receipt
    says one thing twice rather than publishing observations beside pins it withheld for them, which its own checker
    would refuse. `timeout` is the closed set's word for exactly that; `cleanup: cleanup-unproved` says which bound.
    """
    if joined:
        # (one teardown bound for the whole round, and never past the read's own absolute deadline: F9)
        end = time.monotonic() + LIGHT_READ_CLOSE_SECONDS
        if deadline is not None:
            end = min(end, deadline)
        unproved = []
        for done in tasks:  # (F6: first, so a connect cannot open a session after the disconnects below returned)
            if not done.wait(max(0.0, end - time.monotonic())):
                unproved.append(False)
        unproved += [_light_read_close(conn, end) for conn in opened]
        for row in _private_ssh_phase["handles"].values():
            if row.get("close") not in ("closed", "eof"):
                unproved.append(False)
        if _private_ssh_phase["unproved"]:
            # (NEW P0: a peer probe is a session THIS read opened, and one whose transport was never proved closed is an
            # unknown -- QE's own sessions closing proves nothing about a transport still being dialled, so the cleanup
            # is unproved with the rest.)
            unproved.append(False)
    else:
        unproved = [False]
    result["cleanup"] = "proved" if all(unproved) else "cleanup-unproved"
    if result["cleanup"] != "proved":
        line = "ILAI: the light read's cleanup was not proved (cleanup-unproved)"
        if line not in result["errors"]:
            result["errors"].append(line)
        read = _light_read_read_devices(result) or set()
        for name in sorted(read):
            for what in LIGHT_READ_ORDER:
                result["observations"].pop(name + "." + what, None)
            result["controllers"].pop(name, None)
            result["unread"].setdefault(name, "timeout")


def _light_read_commit(result, name, rows, controllers):
    """One gateway's whole row, in the two members the receipt reads it from (F6): its eight observations and its own
    controller projection, committed as one step so a stop can never leave half a row behind. The caller holds the stop
    across it (`_stop_deferred`): the row is written whole, and the stop is raised at the end of that block."""
    result["observations"].update({name + "." + what: rows[what] for what in LIGHT_READ_ORDER})
    result["controllers"][name] = controllers


def _light_read(testbed, names, result):
    """The light read of every gateway the lease names: 8 at a time, each on its own session and its own bound.

    The lease's names, endpoints and testbed identity are proved against the file before anything is sent
    (_light_read_scope), and the lease's recorded host keys before the first login (_light_read_host_keys): a lease with
    no recorded key is read by nobody here, and every gateway of it is `unread: host-key-unproved`. Per-device results
    never mix: only this thread writes the result, one gateway's row at a time, named by the gateway. A gateway that times out or errors is `unread` with one fixed code and contributes no
    observation at all, so nothing is ever judged on half a read. The whole read is bounded as a whole: one round of
    `LIGHT_READ_WORKERS` gateways per `LIGHT_READ_SECONDS`, plus each round's teardown.
    """
    scope = _light_read_scope(testbed, names)
    result["testbed"] = os.environ["ILAI_REPRO_TESTBED"]
    result["gateways"] = sorted(scope)
    result["light"] = True
    result["unread"] = {}
    result["controllers"] = result.get("controllers") if isinstance(result.get("controllers"), dict) else {}
    record = _light_read_record()  # (ILAI_REPRO_HOST_KEYS, or its file form: exactly one, or neither)
    result["host_keys_recorded"] = record is not None
    result["host_keys"] = {}
    # (F6: cleanup starts UNPROVED and only the teardown itself can prove it. A stop that cut the teardown in two -- or a
    # teardown that never ran because the read was cut before it -- must leave a receipt that says so, never the initial
    # `proved` a later teardown never earned.)
    result["cleanup"] = "cleanup-unproved"
    if record is None:
        # (F3: a pin whose only source is the gateway's own answer is no pin, so a read that has no recorded key for this
        # lease reads nothing: a gateway's key is only proved against a key a proved read of this lease already pinned.
        # The FIRST read of a lease is therefore the QE job's, and every read after it can be given what it recorded.)
        result["cleanup"] = "proved"  # (nothing of this read was opened, so there is no session to prove ended)
        for name in result["gateways"]:
            result["unread"][name] = "host-key-unproved"
            result["errors"].append("ILAI: %s: the light read did not complete (host-key-unproved)"
                                    % _private_known_secrets(name))
        return result
    _private_ssh_phase["expected"] = record
    # (NEW P1: the record a snapshot made holds the keys the ENDPOINT presented, so this phase compares it with the keys
    # the endpoint presents now -- never with the whole set the gateway's own answer names, which may carry a stale
    # secondary `.pub` the snapshot rightly omitted.)
    _private_ssh_phase["compare_proved"] = True
    # (F3: a gateway the record does not name has no pin at all, so it is `unread` HERE, before a worker is scheduled for
    # it and before any QE connection of it is opened: a gateway whose key is unproved is never even dialled.)
    for name in result["gateways"]:
        # (F1: and a gateway whose adapter connection could not be resolved has nothing to read on -- it is unread here
        # too, before anything of it is scheduled, and never read on a connection the scope did not validate)
        if name not in record or scope[name][1] is None:
            result["unread"][name] = "host-key-unproved"
            result["errors"].append("ILAI: %s: the light read did not complete (host-key-unproved)"
                                    % _private_known_secrets(name))
    devices = [(name, scope[name][0], scope[name][1]) for name in result["gateways"] if name not in result["unread"]]
    # (NEW P1: the engine's table is loaded and checked ONCE, here, before a worker is scheduled -- so a cold parallel
    # read never meets a module that is still being executed, and a line the engine does not admit is `unread` before
    # anything of that gateway is dialled. The worker asks again, which is cheap and under the same lock.)
    ready = []
    for name, device, connection in devices:
        try:
            _light_read_commands(device)
        except _LightReadUnread as error:
            result["unread"][name] = error.code
            result["errors"].append("ILAI: %s: the light read did not complete (%s)"
                                    % (_private_known_secrets(name), error.code))
            continue
        ready.append((name, device, connection))
    devices = ready
    opened, tasks = [], []  # (the connections this read opened, and the completion of every connect it started: F6)
    workers = max(1, min(LIGHT_READ_WORKERS, len(devices)))
    # (F9: ONE absolute deadline for the whole read, with two LIGHT_READ_CLOSE_SECONDS reserves at its end: the join of
    # what a stalled worker still holds, and the teardown of what this read opened.)
    deadline = time.monotonic() + _light_read_bound(len(devices))
    pool = _light_read_pool(workers)
    futures = {}
    try:
        # (F6: the SUBMISSION is inside the try, so a stop that lands between two submits still reaches the finally --
        # the workers already started are cancelled and joined, and the receipt says what its cleanup is worth. And it is
        # HELD across submit-and-register: a signal that lands after `submit()` enqueued a worker but before its future
        # was registered would otherwise leave a worker nobody joins -- and a session it opens after the teardown would
        # be one this read never reaps.)
        with _stop_deferred():
            for name, device, connection in devices:
                futures[pool.submit(_light_read_one, device, connection, LIGHT_READ_SECONDS, opened, tasks)] = name
        for future in as_completed(futures, timeout=max(
                0.0, deadline - 2 * LIGHT_READ_CLOSE_SECONDS - time.monotonic())):
            name = futures[future]
            try:
                rows, controllers = future.result()
            except InterruptedError:
                raise  # (a stop is a stop: never one gateway's unread row)
            except Exception as error:
                result["unread"][name] = _light_read_code(error)
                result["errors"].append("ILAI: %s: the light read did not complete (%s)"
                                        % (_private_known_secrets(name), result["unread"][name]))
                continue
            # (F6: the row is committed as ONE step, under a HELD stop: a stop that landed between two of its
            # assignments left half a row in the receipt -- some observations, no controller projection -- which the
            # read's own checker refuses. The stop is raised once the row is whole, so the receipt has a whole row or
            # none, and every gateway this read did not read is `unread`.)
            with _stop_deferred():
                _light_read_commit(result, name, rows, controllers)
    except TimeoutError:
        pass  # (the read as a whole ended: the finally marks every gateway it did not read, and no row is half a read)
    finally:
        # (F6: on EVERY way out -- the end, the whole read's bound, a stop, a submission a stop cut -- the work this read
        # started is cancelled and joined, and then its sessions are reaped. A stop (InterruptedError) therefore leaves a
        # receipt that says what its cleanup is worth, instead of no receipt at all. The stop is HELD across that bounded
        # finalization: one that lands while the teardown waits for a stalled connect must not cut it in two and leave an
        # unproved cleanup standing over a session nobody reaped -- it is raised once the finalization has ended, and what
        # it earned is what the receipt says.)
        with _stop_deferred():
            pool.shutdown(wait=False, cancel_futures=True)
            joined = _light_read_join(futures, max(0.0, deadline - LIGHT_READ_CLOSE_SECONDS - time.monotonic()))
            _light_read_cleanup(result, opened, joined, tasks, deadline)
            # (and the receipt covers its scope exactly, whatever ended the read: a gateway it did not read -- a worker
            # that was cancelled, or one whose answer this read never took -- is `unread`, never a name in `gateways`
            # with neither an observation nor a code, which its own checker would refuse)
            read = _light_read_read_devices(result) or set()
            for name in result["gateways"]:
                if name not in result["unread"] and name not in read:
                    result["unread"][name] = "timeout"
                    result["errors"].append("ILAI: %s: the light read did not complete (timeout)"
                                            % _private_known_secrets(name))
            result["host_keys"] = ({name: prints for name, prints in _private_ssh_recorded().items() if name in read}
                                   if joined and result["cleanup"] == "proved" else {})
    _light_read_bounded(result)
    return result


def _light_read_masked_problem(result, published):
    """(d) Every reason what publication MASKED is not the read it made, or None.

    Publication masks VALUES, so a value inside an observation can change what the receipt says the read was: a controller
    id that is also a credential (`AKIA...`) becomes a mask inside its row, and the receipt then carries a document Lab's
    own checker refuses -- while a guard that looked only at map KEYS saw nothing. Every observation's masked value is
    therefore held to the shape its own read published, and a missing one is no receipt either. The shape is asked of the
    VALUE only: the KEYS are the gateways' own names, which masking may mask too (a gateway named like a credential is
    published masked, as it must be).
    """
    observations, masked = result.get("observations"), published.get("observations")
    if not isinstance(observations, dict) or not isinstance(masked, dict):
        return "the receipt's observations are not a mapping"
    for key, value in observations.items():
        named = _light_read_observation(key)
        if named is None:
            return "an observation is not <gateway>.<what>, of the light read's own fixed table"
        out = masked.get(_private_known_secrets(key))
        if out is None:
            return "the receipt's observations are not every one it read"
        if out == value:
            continue
        what = named[1]
        if what == "images":
            projected = _light_read_image_tags(out)
            if projected is None or projected != out:
                return "an observation is not one of the light read's own shapes after masking"
        elif what == "controllers":
            if _light_read_controllers_document(out) is None:
                return "an observation is not one of the light read's own shapes after masking"
        elif not isinstance(out, str) or len(out) > LIGHT_READ_TEXT or LIGHT_READ_SHAPES[what](out) != out:
            return "an observation is not one of the light read's own shapes after masking"
    return None


def _light_read_published(result):
    """N7: the receipt this read is about to publish -- its EXACT bytes, masked and indented -- fits the ONE aggregate
    bound AND is the read it made, or it is refused whole and the refusal is what is published.

    `_light_read_bounded` measures the compact form the read holds in memory, before the phase's own error lines are
    added: the number Lab's checker reads is this one, so this is where the cap belongs. A refusal receipt is bounded by
    the same rule (it carries the fixed line below and nothing else), and nothing is ever dropped from it -- a receipt
    Lab cannot read is worse than one that says it was refused.

    (d) And what masking made of it is validated here, in the one place every published byte of a light read goes
    through -- both entry points (the phase, and `--light-read`): a value publication masked inside an observation makes
    the receipt one Lab's checker refuses, so it is refused whole here -- every gateway `unread`, no observation, no pin
    -- rather than published as a success. The same holds for the receipt's SCOPE: it must name the gateways the read was
    asked for, with their OWN names (`LIGHT_READ_SCOPE_PROBLEM` refuses a scope whose names cannot be published
    unchanged, so a mask is never a gateway's name here), and the document is held to the read's own rules against that
    scope.
    """
    problem = None
    if len(_private_receipt_text(result).encode("utf-8")) > LIGHT_READ_BYTES:
        problem = "ILAI: the light read's receipt exceeds its own bound (observation-malformed)"
    else:
        published = _private_qe_result(result)
        masked = _light_read_masked_problem(result, published)
        if masked is not None:
            problem = ("ILAI: the light read's receipt is not the read it made after masking: %s "
                       "(observation-malformed)" % masked)
        elif isinstance(result.get("gateways"), list):
            problems = _light_read_problems(published, result["gateways"])
            if problems:
                problem = ("ILAI: the light read's receipt is not one its own checker accepts (%s) "
                           "(observation-malformed)" % problems[0]["where"])
    if problem is None:
        return result
    result["ok"] = False  # (a refused receipt is no read: this runs after the phase's own `ok` was worked out)
    result["observations"], result["controllers"], result["host_keys"] = {}, {}, {}
    result["unread"] = {name: "observation-malformed" for name in result.get("gateways") or []}
    if problem not in result["errors"]:
        result["errors"].append(problem)
    return result


def _light_read_bounded(result):
    """N7: the receipt this read is about to publish is one the checker accepts, and it fits the ONE aggregate bound.

    Every cap the read keeps (one answer's bytes, the gateways, the controllers, the image tags) is chosen so that it does;
    this is the guard that the sum is what it says, on the SERIALIZED bytes, before anything is written: a receipt that
    would not fit is refused whole -- no observation, no controllers, no pin, and every gateway `unread` with one fixed
    code -- rather than published as a document Lab's checker has to refuse.
    """
    if len(json.dumps(result, separators=(",", ":")).encode("utf-8")) <= LIGHT_READ_BYTES:
        return
    result["observations"], result["controllers"], result["host_keys"] = {}, {}, {}
    result["unread"] = {name: "observation-malformed" for name in result.get("gateways") or []}
    line = "ILAI: the light read's receipt exceeds its own bound (observation-malformed)"
    if line not in result["errors"]:
        result["errors"].append(line)


def _light_read_read_devices(document):
    """The gateways a light read's observations are of, or None when the observations are not a mapping to read them from."""
    observations = document.get("observations")
    if not isinstance(observations, dict):
        return None
    return {_light_read_observation(key)[0] for key in observations if _light_read_observation(key) is not None}


def _light_read_observations_problem(document):
    """Every reason the observations are not one whole fixed table per gateway, or name a gateway that was unread."""
    observations = document.get("observations")
    if not isinstance(observations, dict):
        return "the light read's observations are not a mapping"
    scope = _light_read_document_names(document)
    rows = {}
    for key, value in observations.items():
        named = _light_read_observation(key)
        if named is None:
            return "an observation is not <gateway>.<what>, of the light read's own fixed table"
        device, what = named
        if scope is not None and device not in scope:
            return "an observation names a gateway the read was not asked for"
        if what == "images":  # (the one observation whose published value is a list, and only its tags)
            projected = _light_read_image_tags(value)
            if projected is None or projected != value:
                return "an observation is not one of the light read's own shapes"
        elif what == "controllers":  # (ONE strict document, re-derived by the same parser the read uses)
            if _light_read_controllers_document(value) is None:
                return "an observation is not one of the light read's own shapes"
        elif not isinstance(value, str) or len(value) > LIGHT_READ_TEXT or "\x00" in value:
            return "an observation is not bounded text"
        elif LIGHT_READ_SHAPES[what](value) != value:
            return "an observation is not one of the light read's own shapes"
        rows.setdefault(device, set()).add(what)
    for device, whats in rows.items():
        if whats != set(LIGHT_READ_ORDER):
            return "a gateway's observations are not the whole fixed table"
    return None


def _light_read_document_names(document):
    """The gateways the receipt says it was asked for, or None when that member is not there to read."""
    gateways = document.get("gateways")
    return list(gateways) if isinstance(gateways, list) else None


def _light_read_unread_problem(document):
    """Every reason `unread` is not one fixed code per gateway that was not read."""
    unread = document.get("unread")
    if not isinstance(unread, dict):
        return "the light read's unread gateways are not a mapping"
    read = _light_read_read_devices(document)
    scope = _light_read_document_names(document)
    for name, why in unread.items():
        if _light_read_name(name) is None or (scope is not None and name not in scope):
            return "an unread entry does not name a gateway the read was asked for"
        if not isinstance(why, str) or why not in LIGHT_READ_CODES:
            return "an unread entry is not one of the light read's fixed codes"
        if read is not None and name in read:
            return "a gateway is both read and unread"
    return None


def _light_read_whole_problem(document):
    """Every reason the receipt does not cover exactly the gateways it says it was asked for, read or unread."""
    scope = document.get("gateways")
    if not isinstance(scope, list) or not scope:
        return "a light read names the gateways it was asked for (ILAI_REPRO_DEVICES)"
    if (len(scope) > LIGHT_READ_GATEWAYS or any(_light_read_name(name) is None for name in scope)
            or scope != sorted(set(scope))):
        return "the gateways a light read was asked for are 1-16 canonical names, once each"
    read = _light_read_read_devices(document)
    unread = document.get("unread")
    if read is None or not isinstance(unread, dict):
        return None  # (the observations and unread rules report what cannot be read from)
    if set(scope) != (read | set(unread)):
        return "the gateways the read was asked for are not exactly the ones it read or did not read"
    return None


def _light_read_ok_problem(document):
    """Every reason `ok` is not the answer a whole read gives: true exactly when every gateway it was asked for was
    read, its cleanup was proved, and nothing was refused."""
    if type(document.get("ok")) is not bool:
        return "ok is true or false"
    errors, unread = document.get("errors"), document.get("unread")
    if not isinstance(errors, list) or not isinstance(unread, dict) or document.get("cleanup") not in LIGHT_READ_CLEANUP:
        return None  # (the errors, unread and cleanup rules report what this rule reads)
    wanted = not unread and document["cleanup"] == "proved" \
        and not [error for error in errors if isinstance(error, str) and not error.startswith("cleanup:")]
    if document["ok"] is not wanted:
        return "ok is true exactly when every gateway was read, its cleanup was proved and nothing was refused"
    return None


def _light_read_cleanup_problem(document):
    """Every reason `cleanup` is not the truth the rest of the receipt rests on, or None.

    NEW P1: an unproved cleanup is an unknown about the READ, not only about its pins -- what a session that was not proved
    ended answered is no longer a read either. So a receipt that says `cleanup-unproved` must have every gateway of its
    scope unread and every evidence map empty (observations, controllers and pins); otherwise it says two things at once,
    and Lab would judge observations made on a session nobody proved ended.
    """
    cleanup = document.get("cleanup")
    if cleanup not in LIGHT_READ_CLEANUP:
        return "a light read says whether every session it opened was proved ended"
    if cleanup == "proved":
        return None
    scope, unread = _light_read_document_names(document), document.get("unread")
    if scope is not None and isinstance(unread, dict) and set(unread) != set(scope):
        return "a cleanup that was not proved leaves every gateway of the read unread"
    for member in ("observations", "controllers", "host_keys"):
        value = document.get(member)
        if isinstance(value, dict) and value:
            return "a cleanup that was not proved leaves no evidence: its %s must be empty" % member
    return None


def _light_read_controllers_problem(document):
    """Every reason `controllers` is not the tenant's controllers as each READ gateway was given them.

    F8: the projection is re-derived from the gateway's own `controllers` observation with the read's ONE parser, and must
    equal it -- for every read gateway, and for no other. A missing entry, a null one and one that says something the
    observation does not are all no receipt: the judgement counts controllers, so it is never handed a count nobody read.
    """
    controllers = document.get("controllers")
    if not isinstance(controllers, dict):
        return "the light read's controllers are not a mapping"
    read = _light_read_read_devices(document)
    observations = document.get("observations")
    if read is None or not isinstance(observations, dict):
        return None  # (the observations rule reports what cannot be read from)
    for name, rows in controllers.items():
        if _light_read_name(name) is None or name not in read:
            return "a controllers entry does not name a gateway the read read"
        if rows != _light_read_controllers_document(observations.get(name + ".controllers")):
            return "a gateway's controllers are not the projection its own observation gives"
    if set(controllers) != read:
        return "the light read's controllers are every gateway it read, and no other"
    return None


def _light_read_host_keys_problem(document):
    """Every reason `host_keys` is not the fingerprints this read pinned, one to three per gateway it READ.

    F10: the pins are exactly the read gateways' -- a gateway that was pinned and then did not complete is `unread`, and a
    pin for it would publish a read it never gave; a read gateway with no pin would say it was read without one."""
    keys = document.get("host_keys")
    if not isinstance(keys, dict):
        return "the light read's host keys are not a mapping"
    read = _light_read_read_devices(document)
    for name, prints in keys.items():
        if _light_read_name(name) is None or (read is not None and name not in read):
            return "a host keys entry does not name a gateway the read read"
        if (not isinstance(prints, list) or not 1 <= len(prints) <= 3
                or any(not isinstance(print_, str) or _PRIVATE_HOST_KEY_PRINT.fullmatch(print_) is None
                       for print_ in prints)):
            return "a gateway's host keys are one to three SHA256 fingerprints"
    if read is not None and set(keys) != read:
        return "the light read's host keys are the pins of exactly the gateways it read"
    return None


def _light_read_recorded_problem(document):
    """Every reason `host_keys_recorded` is not the truth a whole read tells: a read is made against the lease's
    recorded keys, so a receipt that says it had none cannot have read a gateway (F10)."""
    if type(document.get("host_keys_recorded")) is not bool:
        return "a light read says whether its keys were the lease's recorded ones"
    read = _light_read_read_devices(document)
    if document["host_keys_recorded"] is False and read:
        return "a gateway is read only against the lease's recorded keys"
    return None


# One rule per member of a light read's result: what Lab's judgement reads, as a file can hold it.
LIGHT_READ_RULES = (
    ("document", lambda document: None if isinstance(document, dict) else "a light read's result is a mapping"),
    ("phase", lambda document: None if document.get("phase") == "light-read"
     else "a light read's result says phase light-read"),
    ("light", lambda document: None if document.get("light") is True else "a light read's result says light: true"),
    ("testbed", lambda document: None if isinstance(document.get("testbed"), str)
     and LIGHT_READ_TESTBED.fullmatch(document["testbed"]) else "a light read names the lease's testbed"),
    ("gateways", _light_read_whole_problem),
    ("observations", _light_read_observations_problem),
    ("unread", _light_read_unread_problem),
    ("controllers", _light_read_controllers_problem),
    ("host_keys", _light_read_host_keys_problem),
    ("host_keys_recorded", _light_read_recorded_problem),
    ("cleanup", _light_read_cleanup_problem),
    ("ok", _light_read_ok_problem),
    ("errors", lambda document: None if isinstance(document.get("errors"), list)
     and all(isinstance(line, str) for line in document["errors"]) else "the light read's errors are lines"),
    # (F2: a light read reads no access. Access discovery reaches QE's management router, which is Lab's own way into a
    # testbed, so it stays out of this read: Lab reads access its existing way, and a receipt that carries one is refused)
    ("access", lambda document: None if "access" not in document else "a light read reads no access"),
)


def _light_read_problems(document, expected=None):
    """Every reason a light read's result is not one Lab can judge: offline, read-only, no testbed and no gateway.
    `expected`: the gateways Lab asked for, which the receipt must cover exactly (read or unread, and nothing else)."""
    if not isinstance(document, dict):
        return [{"where": "document", "message": "a light read's result is a mapping"}]
    problems = []
    for where, rule in LIGHT_READ_RULES:
        message = rule(document)
        if message:
            problems.append({"where": where, "message": message})
    if expected is not None and document.get("gateways") != expected:
        problems.append({"where": "expected",
                         "message": "the light read was asked for the gateways Lab named, and no others"})
    return problems


def _light_read_answer(result):
    """The one line a light read prints, from validated fields only: the gateways it read and the fixed codes of the ones
    it did not. Built and printed inside the masking scope, so a gateway name that is a credential is masked like every
    other published byte."""
    answer = {"runner": RUNNER_VERSION, "phase": "light-read", "ok": result.get("ok") is True,
              "read": sorted({named[0] for named in map(_light_read_observation, result.get("observations") or {})
                              if named is not None}),
              "unread": {name: why for name, why in sorted((result.get("unread") or {}).items())
                         if _light_read_name(name) is not None and why in LIGHT_READ_CODES}}
    return answer


def _light_read_main(argv):
    """`--light-read <testbed file>`: the light read as a plain process of its own, with no QE aetest job.

    QE's per-device common setup runs before any testcase of a job and cannot be skipped from inside the runner, so the
    only way a read costs a handful of commands per gateway is a process that is not that job: this one. It loads the
    same testbed with the same pyats loader, under the same fence and lease variables as a phase (ILAI_REPRO_DEVICES,
    ILAI_REPRO_TESTBED), writes the same result file (ILAI_REPRO_OUT) in the snapshot's own shape, and prints one line:
    ILAI_LIGHT_READ, the read gateways and the fixed codes of the ones it did not read. Exit 0 when every named gateway
    was read and every session it opened was proved ended, 1 when one was not, 2 when it could not start.
    """
    out = os.environ.get("ILAI_REPRO_OUT", "")
    names = _devices()
    if len(argv) != 2 or not os.path.isabs(out) or not names:
        print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(
            {"runner": RUNNER_VERSION, "phase": "light-read", "ok": False, "read": [], "unread": {},
             "error": "usage: --light-read <testbed file>"}), separators=(",", ":")))
        return 2
    if _record_output_alias(out):
        # (NEW P1: the receipt this read would publish IS a record Lab handed the runner -- before the record is read,
        # before the topology is loaded and before anything is sent, and nothing is written over it either)
        print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(
            {"runner": RUNNER_VERSION, "phase": "light-read", "ok": False, "read": [], "unread": {},
             "error": RECORD_OUTPUT_ALIAS_PROBLEM}), separators=(",", ":")))
        return 2
    # (F5: the loader runs BEFORE anything of this read -- before the redaction scope, whose secrets are the loaded
    # file's -- so its diagnostics are suppressed from before it: a line it prints or logs can carry the file's own text
    # (an address, a credential in a connection) and it is never this read's to publish. The masking scope of the receipt
    # is entered as soon as there is a testbed to mask.)
    _private_generic_log_enter()
    try:
        return _light_read_loaded(argv, out, names)
    finally:
        _private_generic_log_exit()


def _light_read_loaded(argv, out, names):
    """The read itself, once QE's transcripts are suppressed (F5): the topology is loaded inside that scope, so nothing
    the loader says is ever published, and the receipt is written and the one line printed inside it too."""
    try:
        from pyats.topology import loader

        with _light_read_loader_quiet():
            testbed = loader.load(argv[1])
    except Exception as error:  # (its text can hold a path or a credential: only the class is kept)
        print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(
            {"runner": RUNNER_VERSION, "phase": "light-read", "ok": False, "read": [], "unread": {},
             "error": "the testbed could not be loaded (%s)" % type(error).__name__}), separators=(",", ":")))
        return 2
    result = {"phase": "light-read", "ok": False, "observations": {}, "preconditions": {}, "steps": [], "errors": []}
    with _private_qe_redaction(testbed):
        _private_ssh_reset()
        # (F6: the count is taken BEFORE the read: a stop the read takes and then loses -- a held block whose
        # InterruptedError a broad handler turned into a refusal -- is still this receipt's, and says so.)
        mark = _private_stop_count()
        with _private_interrupts():
            stopped = False
            try:
                try:
                    _light_read(testbed, names, result)
                except InterruptedError:
                    # (F6: a stop is not a reason to leave Lab with no document: the receipt this read made is written,
                    # and the process exits non-zero -- `_light_read`'s own finally has already cancelled, joined and
                    # reaped)
                    line = "ILAI: the light read was stopped"
                    if line not in result["errors"]:
                        result["errors"].append(line)
                except Exception as error:
                    result["errors"].append(_light_read_refused(error))
            except InterruptedError:
                # (F6: a stop that lands inside one of those handlers is never raised out of the CLI -- Lab is owed the
                # receipt below, and the count it is made against is what says the read was stopped)
                stopped = True
            finally:
                # (F6: the receipt is made and written on EVERY way out of the read, a stop included -- one that lands
                # inside one of the handlers above, or between them and the finalization, used to leave Lab with no
                # document at all. Publication is therefore in the `finally` that encloses the read, and it is held
                # across the stop: see `_light_read_publish`.)
                try:
                    stopped = _light_read_publish(result, mark) or stopped
                except InterruptedError:
                    # (F6, round 9: a stop raised in THIS frame -- between that statement and publication's own held
                    # block -- used to escape the `finally` with the receipt never written. The publication runs again
                    # here, and cannot be cut a second time: the handler ignores every later SIGTERM.)
                    _light_read_publish(result, mark)
                    stopped = True
        print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(_light_read_answer(result)),
                                              separators=(",", ":")))
    return 1 if stopped or not result["ok"] else 0


def _light_read_publish(result, mark):
    """The receipt made and written on every way out of the read, and whether a stop ended it (F6).

    The finalization is HELD across the stop, so a signal that lands while the receipt is being made cannot cut it in
    two; one that landed BEFORE the held block was entered is raised here, and the finalization then runs again outside
    any deferral -- the handler ignores every later SIGTERM, so that run cannot be cut. Either way the receipt is on
    disk and the stop is the exit code.

    (F6, round 9) And the stop is ONE cutoff: it is read once, here, after EVERY way out of the held block (a stop raised
    on entry, inside it, or during the write), and that one value is both what the receipt on disk is made from and what
    the CLI's exit status is made from -- a receipt can never say `ok: true` while the process exits non-zero. A
    finalization whose own last count check a stop got past leaves such a receipt behind, and it is REPLACED here.
    """
    try:
        with _stop_deferred():
            said = _light_read_finish(result, mark)  # (whether the receipt it wrote already says it was stopped)
    except InterruptedError:
        said = False  # (the stop came on entry or at the end of the block: what is on disk was written before it)
    stopped = _private_stop_count() != mark
    if stopped and not said:
        # (the latched decision: this receipt says it was stopped -- and a replacement that cannot be written WITHDRAWS
        # the success the first one published, instead of leaving `ok: true` beside the CLI's non-zero exit: FS2-LR)
        _private_replaced_receipt(result, lambda: _light_read_finish(result, mark))
    return stopped


def _light_read_finish(result, mark):
    """The CLI's receipt, made and written (F6): the cleanup notes, the (d) publication guard, whether a stop landed while
    the receipt was being made, `ok`, and the write. It is called inside a held stop, so nothing here can be cut in two --
    a receipt half made is a receipt Lab does not have.

    The stop is read from the process's own count rather than from an exception, and against the mark taken BEFORE the
    read: a stop that lands inside the held block is not raised until the block ends, and one the read itself took and
    lost (a broad handler turned it into a refusal) is no less a stop -- either way the receipt says so (`ok: false`)
    instead of publishing the read as a success. And the count is read again after the write: a stop that lands DURING it
    makes the success it already wrote a receipt that would say `ok: true` while the CLI exits non-zero, so that receipt
    is REPLACED. Returns whether the receipt it wrote is one that says the read was stopped: the caller latches that
    against its own one cutoff, so the document on disk and the exit status are the same decision (F6, round 9).
    """
    _private_ssh_note(result)
    _private_key_handles_note(result)
    result["ok"] = (not (result.get("unread") or {}) and result.get("cleanup") == "proved"
                    and not [error for error in result["errors"] if not error.startswith("cleanup:")])
    # ((d) what this read is about to publish is the read it made: publication masks values and never a gateway name the
    # scope validated, and this is the guard that it did not rename or mask one entry -- a receipt or a line that differs
    # makes the read not ok, so the CLI exits non-zero instead of publishing a success)
    problem = _light_read_publication_problem(result)
    if problem is not None:
        result["ok"] = False
        line = "ILAI: the light read's publication is not the read it made (%s)" % problem
        if line not in result["errors"]:
            result["errors"].append(line)
    early = _light_read_stopped(result, mark)
    _write(result)
    late = _light_read_stopped(result, mark)
    if not early and late:
        # (the success this write just published is replaced -- and withdrawn when the replacement cannot be written --
        # because the CLI is about to exit non-zero: FS2-LR)
        _private_replaced_receipt(result)
    return early or late


def _light_read_stopped(result, mark):
    """Whether a stop landed since `mark`, said in the receipt: `ok` false and the one fixed line."""
    if _private_stop_count() == mark:
        return False
    result["ok"] = False
    line = "ILAI: the light read was stopped"
    if line not in result["errors"]:
        result["errors"].append(line)
    return True


@contextlib.contextmanager
def _light_read_loader_quiet():
    """The streams the pyats loader writes its own diagnostics to, dropped while it loads: what it says is QE's, it can
    hold the file's own text, and Lab reads this read's one line and its receipt, never a loader's."""

    class _Quiet:
        def write(self, text):
            return len(text)

        def flush(self):
            pass

    saved_out, saved_err = sys.stdout, sys.stderr
    quiet = _Quiet()
    sys.stdout, sys.stderr = quiet, quiet
    try:
        yield
    finally:
        sys.stdout, sys.stderr = saved_out, saved_err


def _light_read_publication_problem(result):
    """(d) Every reason what this read is about to publish is not the read it made, or None.

    Publication masks VALUES, and a key it masks is only ever one that is itself a loaded credential (F5: a gateway named
    like the testbed's password is not published as itself). A gateway whose canonical name merely LOOKS like a
    credential -- `token`, `secret`, `credential` -- is published under its own name, with its controller rows and its
    pins, because the scope already validated it and the name is evidence the read proved. This is the guard that the
    masking did not rename one of those entries or replace it with a mask: the receipt's three gateway-keyed members and
    the one line's `read`/`unread` must name exactly the gateways the read did -- the ORIGINAL names, never a mask of one
    (a name that masking would change is refused with the scope itself: `LIGHT_READ_SCOPE_PROBLEM`) -- or the read is not
    ok and the CLI exits non-zero. It names a MEMBER, and never a gateway, a key or a value.

    (round 9) A receipt with NO scope is a read that never started -- the scope itself was refused, with its own one
    sentence -- so there are no gateway-keyed members to guard: demanding them published a second, misleading error ("the
    receipt's controllers are not a mapping") beside the refusal, in the very receipt Lab reads. A member that is there
    with no scope to key it is still refused.
    """
    scope = result.get("gateways")
    if not isinstance(scope, list):
        if "gateways" in result:
            return "the receipt's gateways are not the scope it read"  # (there, and not a list of names)
        stray = [member for member in ("controllers", "host_keys", "unread") if member in result]
        return ("the receipt's %s are not the gateways of a scope" % stray[0]) if stray else None
    published = _private_qe_result(result)
    for member in ("controllers", "host_keys", "unread"):
        intended, out = result.get(member), published.get(member)
        if not isinstance(intended, dict) or not isinstance(out, dict):
            return "the receipt's %s are not a mapping" % member
        if set(out) != set(intended):
            return "the receipt's %s do not name the gateways it read" % member
        for name, value in intended.items():
            if out[name] == "***" and value != "***":
                return "the receipt's %s for a gateway are masked" % member
    # ((d) NEW: and the receipt's own SCOPE, and the whole document, against the gateways the read was ASKED for -- their
    # own names, never a mask: the scope is only one this read may have at all when every name is published unchanged, so
    # a document whose `gateways` is not exactly the scope it was asked for is a renamed identity and fails closed (the
    # read is not ok and the CLI exits non-zero). The document is held to the read's OWN rules here too.)
    if published.get("gateways") != scope:
        return "the receipt is not the read it made: its gateways are not the ones it was asked for"
    problems = _light_read_problems(published, scope)
    if problems:
        return ("the receipt is not the read it made: it is not one the light read's own checker accepts (%s)"
                % problems[0]["where"])
    answer = _light_read_answer(result)
    line = _private_qe_result(answer)
    if line.get("read") != answer["read"]:
        return "the read's one line does not name the gateways it read"
    if set(line.get("unread") or {}) != set(answer["unread"]):
        return "the read's one line does not name the gateways it did not read"
    # (and what masking made of the values is validated, not only its map keys: a value publication masked inside an
    # observation -- a controller id that is also a credential -- makes the receipt one the checker refuses, so it is
    # refused here, before it is written, and the CLI exits non-zero instead of publishing a success)
    masked = _light_read_masked_problem(result, published)
    if masked is not None:
        return "the receipt is not the read it made after masking (%s)" % masked
    return None


def _light_read_refused(error):
    """The one line a read that did not start leaves: the runner's own sentence for a refusal of its own (already
    masked, and it names no address or port), and `_private_error_message`'s opaque spelling for anything else -- never
    an adapter's own text. A TYPED refusal (`_RunnerRefusal`) is already the runner's own one sentence -- it begins with
    `ILAI:` -- so it is published as it is, never prefixed a second time (round 9)."""
    if isinstance(error, _RunnerRefusal):
        return _scrub(_private_error_message(error))
    return "ILAI: the light read did not start: %s" % _scrub(_private_error_message(error))




def _managed_wan_links(gateway, deadline):
    select = "select(length == 1) | .[0] | select(.device_config.dcfg_name == $gateway) | " + _WAN_LINKS_JQ
    command = _private_config_choice(_shell(["jq", "-ces", "--arg", "gateway", gateway.name, select]) + ' "$config"')
    with _gateway_commands(gateway, deadline=min(deadline, time.monotonic() + 15)) as connection:
        rows = json.loads(_private_root(connection, command, 15))
    if (not isinstance(rows, list) or len(rows) > 256 or any(
            not isinstance(row, dict) or set(row) != {"intf", "tag_id", "tag_name", "probe_freq_ms"}
            or not isinstance(row["intf"], str) or not CAPTURE_IFACE.fullmatch(row["intf"])
            or not isinstance(row.get("tag_id"), str) or not WAN_TAG_ID.fullmatch(row["tag_id"])
            or not isinstance(row.get("tag_name"), str) or not WAN_TAG_NAME.fullmatch(row["tag_name"])
            or not (row.get("probe_freq_ms") is None or _int(row["probe_freq_ms"])) for row in rows)
            or len({row["intf"] for row in rows}) != len(rows)):
        raise ValueError("the leased gateway's active WAN links are unreadable")
    return rows


def _managed_wan_portal(api, name, tag_id):
    value = _managed_portal_read(api.get_custom_tag_by_name, (name,), {"params_list": TAG_PARAMS})
    if not isinstance(value, dict):
        raise ValueError("the portal did not return the WAN tag")
    if value.get("id") != tag_id or value.get("type") != "WANLINK" or value.get("name") != name:
        raise _ManagedConflict("WAN_TAG_CHANGED", "the portal WAN tag no longer matches the gateway's tag")
    cfg, members = value.get("config"), value.get("gateways")
    ms = cfg.get("frequencyMs") if isinstance(cfg, dict) else None
    edges = members.get("edges") if isinstance(members, dict) else None
    if (not _int(ms) or ms < 1 or not isinstance(edges, list) or not 1 <= len(edges) <= 200
            or not _int(members.get("totalCount")) or members["totalCount"] != len(edges)):
        raise ValueError("the portal WAN interval or complete membership is unreadable")
    names = []
    for edge in edges:
        node = edge.get("node") if isinstance(edge, dict) else None
        gateway = node.get("name") if isinstance(node, dict) else None
        if not isinstance(gateway, str) or not GATEWAY_NAME.fullmatch(gateway):
            raise ValueError("the portal WAN membership contains an unreadable gateway")
        names.append(gateway)
    if len(set(names)) != len(names):
        raise ValueError("the portal WAN membership contains duplicates")
    return ms, sorted(names)


def _managed_wan_expect(api, row, expected=None):
    current, members = _managed_wan_portal(api, row["tag_name"], row["tag_id"])
    if members != row["affected"]:
        raise _ManagedConflict("WAN_MEMBERSHIP_CHANGED", "the WAN tag is not confined to its recorded leased members")
    if expected is not None and current != expected:
        raise _ManagedConflict("WAN_INTERVAL_CHANGED", "the portal WAN interval does not match the recorded state")
    return current


def _managed_wan_prove(api, row, gateways, ms, *, once=False):
    _managed_wan_expect(api, row, ms)
    deadline = time.monotonic() + WAN_PROBE_DELIVERY_WAIT
    try:
        while True:
            delivered = True
            for name in row["affected"]:
                if time.monotonic() >= deadline:
                    delivered = False
                    break
                try:
                    links = _managed_wan_links(gateways[name], deadline)
                except InterruptedError:
                    raise
                except (ValueError, OSError):
                    delivered = False
                    continue
                tagged = [link for link in links if link["tag_id"] == row["tag_id"]]
                if name == row["device"]:
                    selected = next((link for link in links if link["intf"] == row["link"]), None)
                    if selected is not None and (selected["tag_id"], selected["tag_name"]) != (row["tag_id"], row["tag_name"]):
                        raise _ManagedConflict("WAN_TAG_CHANGED", "the leased gateway's selected WAN link changed tags")
                    if selected is None:
                        delivered = False
                if not tagged or any(link["tag_name"] != row["tag_name"] or link["probe_freq_ms"] != ms for link in tagged):
                    delivered = False
            if delivered and time.monotonic() <= deadline:
                break
            if once or time.monotonic() + WAN_PROBE_POLL >= deadline:
                raise ValueError("the leased gateways did not confirm the WAN interval")
            time.sleep(WAN_PROBE_POLL)
    except (_ManagedConflict, InterruptedError):
        raise
    except Exception:
        _managed_wan_expect(api, row, ms)
        raise
    _managed_wan_expect(api, row, ms)


def _managed_wan_apply(api, probe, link, gateways, result):
    target = probe["device"]
    before, members = _managed_wan_portal(api, link["tag_name"], link["tag_id"])
    if target not in members or not set(members).issubset(gateways):
        raise _ManagedConflict("WAN_MEMBERSHIP_CHANGED", "the WAN tag includes a gateway outside the lease or omits the selected gateway")
    _private_check_exact_operands(before)
    ms = probe["ms"]
    row = {"device": target, "link": probe["link"], "tag_id": link["tag_id"], "tag_name": link["tag_name"],
           "before_ms": before, "set_ms": ms, "affected": members, "delivered": False,
           "apply_ack": "not-needed" if before == ms else "pending"}
    result["wan_link_probe_freq"] = {"action": "prepare", "managed": row}
    _managed_wan_expect(api, row, before)
    _write(result)
    if before != ms:
        _managed_portal_once(api.update_overlay_tag, (row["tag_name"], "WANLINK"),
                             {"probe_interval": ms}, tag_id=row["tag_id"])
        row["apply_ack"] = "acknowledged"
    result["write"]["terminal"] = True
    _write(result)
    _managed_wan_prove(api, row, gateways, ms)
    row["delivered"] = True


def _managed_wan_restore(api, probe, gateways, row, result, send, check):
    if (not isinstance(row, dict) or row.get("device") != probe["device"] or row.get("link") != probe["link"]
            or not _int(row.get("set_ms")) or row["set_ms"] != probe["ms"]
            or not _int(row.get("before_ms")) or row["before_ms"] < 1
            or not isinstance(row.get("tag_id"), str) or not WAN_TAG_ID.fullmatch(row["tag_id"])
            or not isinstance(row.get("tag_name"), str) or not WAN_TAG_NAME.fullmatch(row["tag_name"])
            or not isinstance(row.get("affected"), list) or not all(isinstance(name, str) and name in gateways for name in row["affected"])
            or row["affected"] != sorted(set(row["affected"])) or probe["device"] not in row["affected"] or row.get("apply_ack") != (
                "not-needed" if row["set_ms"] == row["before_ms"] else "acknowledged")):
        raise ValueError("the WAN undo receipt does not match the permitted fenced write")
    _private_check_exact_operands(row["before_ms"])
    result["wan_link_probe_freq"] = {"action": "check" if check else "restore", "managed": row}
    current = _managed_wan_expect(api, row)
    before = row["before_ms"]
    if current != before:
        if send is None or current != row["set_ms"]:
            raise _ManagedConflict("WAN_INTERVAL_CHANGED", "the original WAN interval was not proved and no safe inverse applies")
        links = _managed_wan_links(gateways[row["device"]], time.monotonic() + 15)
        if not any((link["intf"], link["tag_id"], link["tag_name"]) == (row["link"], row["tag_id"], row["tag_name"])
                   for link in links):
            raise _ManagedConflict("WAN_TAG_CHANGED", "the selected WAN link no longer uses the recorded tag")
        _managed_wan_expect(api, row, row["set_ms"])
        send(api.update_overlay_tag, (row["tag_name"], "WANLINK"), {"probe_interval": before}, tag_id=row["tag_id"])
    _managed_wan_prove(api, row, gateways, before, once=check)
    result["wan_link_probe_freq"]["restored"] = True


def _managed_check_wan_tag(name):
    match = _private_opaque_pattern(exact_short=True)
    if match is not None and match.search(name):
        raise _RunnerRefusal("SECRET_MANAGED_OPERAND", "a managed WAN tag contains a loaded credential")


def _managed_apply(testbed, result):
    _managed_claim_output(result, check_only=True)
    scope, gateways, probe, api = _managed_scope(testbed)
    if scope["job"] != os.environ.get("ILAI_REPRO_JOB"):
        raise ValueError("managed write context belongs to another job")
    if "portal" in scope["setting"]:
        return _portal_managed_write(scope, gateways, result)
    if _device_setting(scope["setting"]):
        return _device_managed_write(testbed, scope, result)
    if probe is not None:
        links = _managed_wan_links(gateways[probe["device"]], time.monotonic() + 15)
        link = next((entry for entry in links if entry["intf"] == probe["link"]), None)
        if link is None:
            raise ValueError("the leased gateway's selected link has no WAN tag")
        _managed_check_wan_tag(link["tag_name"])
    _managed_claim_output(result)
    proof = {**scope, "before_sha256": _managed_snapshot(gateways), "terminal": False}
    result["write"] = proof
    try:
        if probe is None:
            _site_apply(api, gateways, [scope["setting"]], result)
        else:
            _managed_wan_apply(api, probe, link, gateways, result)
    except _ManagedConflict:
        proof["quarantined"] = True
        raise


def _private_read_record(path, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                or info.st_mode & 0o777 != 0o600 or info.st_size > _PHASE_INPUT_LIMIT):
            raise ValueError("the managed receipt is not a small private regular file")
        raw = handle.read(_PHASE_INPUT_LIMIT + 1)
    if len(raw) > _PHASE_INPUT_LIMIT:
        raise ValueError("the managed receipt exceeds its input limit")
    return raw


def _private_receipt_owner(out):
    """The phase whose receipt is at this output path, or "" when there is none -- or when it is no receipt this runner
    wrote (a file another account or another tool left there is nobody's). Read through the private-record reader, so a
    receipt that is not this account's own 0600 regular file is not one either."""
    try:
        raw = _private_read_record(out)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a path that holds no receipt)
    except (OSError, ValueError):
        return ""
    try:
        published = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return ""
    phase = published.get("phase") if isinstance(published, dict) else None
    return phase if isinstance(phase, str) else ""


def _private_read_recovery(public, phase, digest=None):
    """The exact private recovery record of this public receipt, or a refusal: `publication_sha256` must be the digest
    asked for. Beside the canonical record, a publication of the upgrade keeps the record of the publication it replaced
    under `<canonical>.<that publication's digest>` until its own public receipt commits (d), so the digest Lab indexed
    always names the record it was written with -- a phase killed between the two writes strands neither."""
    canonical = _private_recovery_path(public)
    candidates = [canonical]
    if digest is not None and _WRITE_SHA.fullmatch(digest):
        candidates.append(canonical + "." + digest)
    for path in candidates:
        try:
            state = json.loads(_private_read_record(path))
        except (InterruptedError, KeyboardInterrupt, SystemExit):
            raise  # (a stop is not a record that cannot be read: the caller's own undo/recovery is not decided by it)
        except (OSError, ValueError, RecursionError):
            continue
        if (not isinstance(state, dict) or state.get("private_receipt") != 1 or state.get("runner") != RUNNER_VERSION
                or state.get("phase") != phase
                or (digest is not None and state.get("publication_sha256") != digest)):
            continue
        return state
    raise _RunnerRefusal("PRIVATE_RECOVERY_UNAVAILABLE", "the exact private recovery receipt is unreadable")


def _managed_undo_or_check(testbed, result, check):
    path, out = os.environ.get("ILAI_REPRO_WRITE_SOURCE", ""), os.environ.get("ILAI_REPRO_OUT", "")
    journal = path + ".undo.json"
    # Check this before any refusal that would normally write diagnostics to out.
    if path and out and {os.path.realpath(out), os.path.realpath(_private_recovery_path(out))} & {
            os.path.realpath(p) for p in (path, _private_recovery_path(path), journal, _device_unknowns_path(path))}:
        raise _RunnerRefusal("MANAGED_WRITE_REPLAY", "undo output must not replace its source or journal")
    if not REPAIR_PATH.fullmatch(path):
        raise ValueError("ILAI_REPRO_WRITE_SOURCE is not a plain receipt path")
    if os.environ.get("ILAI_REPRO_WRITE_STOPPED") != "1" or not os.environ.get("ILAI_REPRO_JOB"):
        raise ValueError("Lab has not proved that the cancelled work has stopped")
    indexed = os.environ.get("ILAI_REPRO_WRITE_HASH", "")
    if not _WRITE_SHA.fullmatch(indexed):
        raise ValueError("undo needs Lab's lowercase SHA-256 receipt hash")
    scope, gateways, probe, api = _managed_scope(testbed)
    raw = _private_read_record(path)
    digest = hashlib.sha256(raw).hexdigest()
    if digest != indexed:
        raise ValueError("undo source does not match Lab's indexed receipt")
    if "portal" in scope["setting"]:
        return _portal_undo_or_check(scope, gateways, path, digest, result, check)
    if _device_setting(scope["setting"]):
        return _device_undo_or_check(testbed, scope, path, digest, result, check)
    source = _private_read_recovery(path, "managed-write", digest)
    prior = source.get("write", {})
    before = prior.get("before_sha256") if isinstance(prior, dict) else None
    if (not isinstance(prior, dict) or any(prior.get(k) != v for k, v in scope.items()) or prior.get("terminal") is not True
            or prior.get("quarantined") or not isinstance(before, str) or not _WRITE_SHA.fullmatch(before)):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "no terminal, unconflicted undo receipt; keep the lease quarantined")
    if probe is not None:
        evidence = source.get("wan_link_probe_freq")
        row = evidence.get("managed") if isinstance(evidence, dict) else None
        if isinstance(row, dict) and isinstance(row.get("tag_name"), str):
            _managed_check_wan_tag(row["tag_name"])
    proof = {**scope, "before_sha256": before, "terminal": True, "source_sha256": digest, "rollback": False}
    result["write"] = proof

    def save(state, *, exclusive=False):
        record = {"source_sha256": digest, "state": state}
        _durable_runner_record(journal, json.dumps(record), exclusive=exclusive)

    try:
        undo = json.loads(_private_read_record(journal))
    except FileNotFoundError:
        undo = None
    else:
        if undo != {"source_sha256": digest, "state": "acknowledged"}:
            raise _RunnerRefusal("UNDO_UNVERIFIED", "undo completion is not verified; keep the lease quarantined")

    def send(action, args, kwargs=None, *, tag_id=None):
        try:
            save("pending", exclusive=True)
        except FileExistsError:
            raise _RunnerRefusal("UNDO_UNVERIFIED", "an undo attempt already exists; keep the lease quarantined") from None
        proof.update(terminal=False, undo_ack="pending")
        _write(result)
        _managed_portal_once(action, args, kwargs, tag_id=tag_id)
        save("acknowledged")
        proof.update(terminal=True, undo_ack="acknowledged")
        _write(result)

    inverse = send if not check and undo is None else None
    try:
        _private_ssh_expect(source, gateways)  # (the gateways' host keys as the write found them, before any inverse)
        if probe is None:
            name = scope["setting"]["device"]
            rows = source.get("site_labels")
            if (not isinstance(rows, dict) or set(rows) != {name} or not isinstance(rows[name], dict)
                    or rows[name].get("labels") != scope["setting"]["labels"] or rows[name].get("write_returned") is not True
                    or not isinstance(rows[name].get("added"), list)):
                raise ValueError("no terminal receipt for this site's label write")
            _private_check_exact_operands(*rows[name]["added"])
            result["site_labels"] = rows
            _site_check_original(gateways[name], rows[name], inverse, api=api)
        else:
            _managed_wan_restore(api, probe, gateways, row, result, inverse, check)
        if check and _managed_snapshot(gateways) != before:
            raise _ManagedConflict("FENCED_SNAPSHOT_CHANGED", "the gateways no longer match the fenced snapshot")
        _private_ssh_changed()
    except _ManagedConflict:
        save("quarantined")
        proof["quarantined"] = True
        raise
    proof["rollback"] = True


# ---- runner 19: portal configuration (ilai_portal_engine.py and its kind modules, beside this runner) ----
_PORTAL_MODULE = "ilai_portal_engine"
_PORTAL_RUN = {}  # this process's run transaction: {"txn": Transaction}
_PORTAL_KEYS = ("portal_change", "portal_sequence")


def _portal_engine():
    """The portal engine beside this runner (loaded once, by path), with its installed kind modules registered."""
    engine = sys.modules.get(_PORTAL_MODULE)
    if engine is None:
        import importlib.util

        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), _PORTAL_MODULE + ".py")
        spec = importlib.util.spec_from_file_location(_PORTAL_MODULE, path)
        engine = importlib.util.module_from_spec(spec)
        sys.modules[_PORTAL_MODULE] = engine
        try:
            spec.loader.exec_module(engine)
        except BaseException:
            sys.modules.pop(_PORTAL_MODULE, None)
            raise
    engine.load_kinds()
    return engine


def _portal_host():
    """This runner module, which the engine uses for redaction, the private SSH path and durable records."""
    for module in [sys.modules.get(__name__)] + list(sys.modules.values()):
        try:
            if module._portal_host is _portal_host:
                return module
        except Exception:  # (a module without it, or one that refuses attribute reads)
            continue
    raise _RunnerRefusal("PORTAL_UNAVAILABLE", "this runner is not loaded as a module, so it makes no portal change")


def _portal_text(error):
    text = str(error)
    return text[len("ILAI: "):] if text.startswith("ILAI: ") else text


def _portal_error(txn, error):
    """An engine refusal or quarantine as one of this runner's refusals (one ILAI: line, never a value)."""
    engine = _portal_engine()
    if txn is not None and txn.quarantined:
        line = _portal_text(txn.receipt.get("quarantine") or error)
        return _ManagedConflict("PORTAL_QUARANTINED", line.replace("; keep the lease quarantined", ""))
    if isinstance(error, engine.DeclarationError):
        return _RunnerRefusal("PORTAL_DECLARATION", "the portal change at %s: %s" % (error.where or "/", _portal_text(error)))
    return _RunnerRefusal("PORTAL_REFUSED", _portal_text(error))


def _setup_order(recipe):
    """The setup's undone actions in the order the recipe declares them: [{"n", "where", "key", "engine"}], the portal
    half of an entry as its own step. Only what a transaction undoes is here -- the device transaction's steps and the
    portal transaction's change steps. A `wait`, a `bgp_session`, a `controller_mode`, a `wan_link_probe_freq` and the
    labels are put back by neither (the labels and the probe have their own restore), so their position proves nothing
    about the order the run puts its changes back in and they are no part of it."""
    order = []
    setup = recipe.get("setup") if isinstance(recipe.get("setup"), list) else []
    for index, entry in enumerate(setup):
        if not isinstance(entry, dict):
            continue
        for key in entry:
            if key in _PORTAL_KEYS:
                engine = "portal"
            elif key in _DEVICE_KEYS:
                engine = "device"
            else:
                continue
            order.append({"n": len(order) + 1, "where": "setup[%d]" % index, "key": key, "engine": engine})
    return order


def _setup_order_problems(recipe):
    """A28's portal half, back: a portal change may ride in a setup entry beside the entry's device actions, but only in
    an order the run can prove it put back. The runner applies every portal change in its transaction first and the
    device transaction's steps after them, and undoes the device steps first and the portal's change after those (§2.5:
    the portal's restore travels over the routers' network a device step may have cut). That is exactly the reverse of
    the declared order only when every portal change precedes every device action, so any other order is refused here,
    before the lease, rather than put back in an order nobody can read. One entry declares one portal change: two would
    have no order between them."""
    problems = []
    order = _setup_order(recipe)
    first_device = next((step["n"] for step in order if step["engine"] == "device"), None)
    for step in order:
        if step["engine"] == "portal" and first_device is not None and first_device < step["n"]:
            problems.append((step["where"], "a portal change must come before every device action of the setup: the "
                                             "device steps are put back first and the portal change after them, so this "
                                             "order cannot be proved put back"))
    setup = recipe.get("setup") if isinstance(recipe.get("setup"), list) else []
    for index, entry in enumerate(setup):
        if isinstance(entry, dict) and len(set(entry) & set(_PORTAL_KEYS)) > 1:
            problems.append(("setup[%d]" % index, "a setup entry declares one portal change"))
    return problems


def _setup_journal(result, steps):
    """The setup's undone actions as the run applies them, in the entry's order (the portal half is its own step): the
    journal the restore is read against."""
    order = result.setdefault("setup_order", [])
    for step in steps:
        order.append({"n": len(order) + 1, "where": step["where"], "key": step["key"], "engine": step["engine"]})
    return order


def _setup_order_confirmed(result):
    """The run's own reading of the order it put its setup back in: the device transaction undoes its steps last first and
    the portal transaction puts its change back after them, so the restore is the reverse of the entry's order only when
    every portal change precedes every device action. False means the order cannot be proved (the screening refuses it
    before the lease, so this is the run reading what it did): nothing here is claimed clean on it, and the lease is
    held."""
    order = [step for step in (result.get("setup_order") or []) if isinstance(step, dict) and "n" in step]
    undone = ([step["n"] for step in order if step["engine"] == "device"][::-1]
              + [step["n"] for step in order if step["engine"] == "portal"][::-1])
    if undone != [step["n"] for step in reversed(order)]:
        result["ok"] = result["cleanup_confirmed"] = False
        result["errors"].append("cleanup: ILAI: the setup's order cannot be proved put back (the portal change and the "
                                "device steps were not the reverse of the entry's order); keep the lease quarantined")
        return False
    return True


def _portal_problems(recipe, roles):
    """Every portal problem of a recipe, without a portal: [(where, message)]. A portal change is a setup change (R27: on
    its own, or beside other setup actions) or a trigger with its proof, checked against the compiled schema (S1), and
    restored by restore: baseline."""
    setup = recipe.get("setup") if isinstance(recipe.get("setup"), list) else []
    trigger = recipe.get("trigger") if isinstance(recipe.get("trigger"), list) else []
    found = [("setup[%d]" % i, entry) for i, entry in enumerate(setup)
             if isinstance(entry, dict) and any(key in entry for key in _PORTAL_KEYS)]
    triggers = [i for i, step in enumerate(trigger) if isinstance(step, dict) and any(key in step for key in _PORTAL_KEYS)]
    if not found and not triggers:
        return []
    problems = []
    try:
        engine = _portal_engine()
    except Exception:
        return [("setup" if found else "trigger", "this runner has no portal configuration engine")]
    # (the transaction's own numbering: every declared change step, setup's then the trigger's; and the recipe's whole
    # map of the policies it creates, so that an assignment before its create is refused too)
    declared, steps = [], 1
    order_problems = _setup_order_problems(recipe)
    problems.extend(order_problems)
    for where, entry in found:
        # (A28's portal half: a portal change may ride beside the entry's device actions, in the one order the run can
        # prove it put back -- _setup_order_problems refuses every other order. What stays is that one entry declares
        # one portal action: two would have no order between them.)
        if len(set(entry) & set(_PORTAL_KEYS)) != 1:
            continue
        key = next(iter(set(entry) & set(_PORTAL_KEYS)))
        declared.append((where, key, entry[key], steps))
        steps += _portal_changes(entry[key], key)
    for index, step in enumerate(trigger):
        if not isinstance(step, dict) or len(set(step) & set(_PORTAL_KEYS)) != 1:
            continue
        key = "portal_change" if "portal_change" in step else "portal_sequence"
        declared.append(("trigger[%d]" % index, key, step[key], steps))
        steps += _portal_changes(step[key], key)
    creates = {}
    for _, key, value, first in declared:
        creates.update(engine.policy_creates(value, set(roles), sequence=key == "portal_sequence", first=first))
    state = engine.order_state()  # (what the change steps before this one created and assigned, for the rules)
    for where, key, value, first in declared:
        if where.startswith("trigger["):  # (its grammar and its proof by _portal_trigger_problems, never twice)
            problems.extend((where + "." + key + pointer, message)
                            for _, pointer, message in engine.static_problems(
                                value, set(roles), sequence=key == "portal_sequence", first=first, state=state,
                                creates=creates))
            continue
        problems.extend(_portal_declaration_problems(engine, value, key, roles, where, False, first, state, creates))
    if not any(isinstance(step, dict) and step.get("restore") == "baseline" for step in _items(recipe, "cleanup")):
        problems.append(("cleanup", "a recipe with a portal change needs cleanup restore: baseline"))
    # The legacy writers change what the transaction fingerprints (the tenant's labels, the gateways' labels, the WAN
    # tags) outside it, so its finish would see another writer and quarantine: none rides with a portal change.
    for writer in ("site_labels", "tenant_labels", "controller_mode", "wan_link_probe_freq"):
        if (recipe.get(writer) not in (None, [], {}) if writer == "tenant_labels" else writer in recipe) or any(
                isinstance(entry, dict) and writer in entry for entry in setup):
            problems.append(("setup", "%s cannot be combined with a portal change" % writer))
    return problems


def _portal_trigger_problems(step, roles, where):
    if set(step) - {"portal_change", "portal_sequence", "proof"} or len(set(step) & set(_PORTAL_KEYS)) != 1:
        return [(where, "a portal trigger is one portal_change or portal_sequence with its proof")]
    proof = step.get("proof")
    if (not isinstance(proof, dict) or not _known(proof.get("dev"), roles) or not isinstance(proof.get("exec"), str)
            or not proof["exec"] or not isinstance(proof.get("expect"), dict)):
        return [(where, "a portal trigger needs proof: {dev, exec, expect} read from the actual device")]
    try:
        engine = _portal_engine()
    except Exception:
        return [(where, "this runner has no portal configuration engine")]
    key = "portal_change" if "portal_change" in step else "portal_sequence"
    return _portal_declaration_problems(engine, step[key], key, roles, where, True)


def _portal_changes(value, key):
    """How many change steps one declaration writes (a transaction numbers them in declared order): its entries, or a
    sequence's across its change steps. Nothing is checked here: a declaration that does not parse has its own problem."""
    if key == "portal_change":
        return len(value) if isinstance(value, list) else 1
    return sum(len(step["change"]) for step in value if isinstance(step, dict) and isinstance(step.get("change"), list)
               ) if isinstance(value, list) else 0


def _portal_declaration_problems(engine, value, key, roles, where, proof, first=1, state=None, creates=None):
    """The S1 verdicts of one declaration, the rules the engine refuses from the declaration alone (engine.
    static_problems: a policy the recipe creates and changes before any step assigns it can never be proved
    delivered; a policy assigned before the step that creates it; a create's required fields; an add to a built field)
    and, for a sequence, its module's offline refusals (undo order, a proof wait without a proof): [(where, message)].
    `first` is the number this declaration's first change step has in the recipe, for the rules' messages; `state`
    carries what the recipe's earlier change steps did (engine.order_state); `creates` is engine.policy_creates over
    the recipe's whole portal work."""
    found = engine.declaration_problems(value, set(roles), sequence=key == "portal_sequence")
    if not found:
        found = engine.static_problems(value, set(roles), sequence=key == "portal_sequence", first=first, state=state,
                                       creates=creates)
    if not found and key == "portal_sequence":
        found = engine.sequence_problems(engine.parse_sequence(value, set(roles)), proof)
    return [(where + "." + key + pointer, message) for code, pointer, message in found]


def _portal_recipe(recipe):
    """The run's portal plan, or None without a portal change: its setup changes parsed (S1). Its triggers are
    checked with the others and run by _step."""
    if not any(any(key in item for key in _PORTAL_KEYS) for item in _items(recipe, "setup") + _items(recipe, "trigger")):
        return None
    roles = recipe.get("devices") if isinstance(recipe.get("devices"), dict) else {}
    problems = _portal_problems(recipe, roles)
    if problems:
        raise ValueError("%s: %s" % _private_log_arg(problems[0]))
    engine = _portal_engine()
    plan = []
    setup = recipe.get("setup") if isinstance(recipe.get("setup"), list) else []
    for index, entry in enumerate(setup):
        if not isinstance(entry, dict) or len(set(entry) & set(_PORTAL_KEYS)) != 1:
            continue  # (its own problem: _setup_order_problems, never two steps)
        key = next(iter(set(entry) & set(_PORTAL_KEYS)))
        item = {"where": "setup[%d]" % index, "key": key}
        if key == "portal_change":
            item["change"] = engine.parse_change(entry[key], set(roles))
        else:
            item["sequence"] = engine.parse_sequence(entry[key], set(roles))
        plan.append(item)
    return plan


def _portal_run_start(testbed, recipe, plan, result):
    """Claim the run's receipt, begin its transaction (§2.4) and apply its setup changes. The run's `finally` restores
    them (_portal_run_finish); undo-write takes the receipt of a run that was killed."""
    engine = _portal_engine()
    lease, fence = os.environ.get("ILAI_REPRO_SITE_LEASE", ""), os.environ.get("ILAI_REPRO_SITE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    if (not CAPTURE_JOB.fullmatch(lease) or not CAPTURE_JOB.fullmatch(job) or not re.fullmatch(r"[1-9][0-9]{0,15}", fence)
            or int(fence) > 2**53 - 1):
        raise _RunnerRefusal("PORTAL_FENCE_REQUIRED", "a portal change needs Lab's held lease, fence and job")
    gateways = _testbed_gateways(testbed)
    roles = {role: name for role, name in recipe["devices"].items() if name in gateways}
    for item in plan:
        if "change" in item:
            _private_check_exact_operands(*engine.operands(item["change"]))
    _managed_claim_output(result)
    txn = _PORTAL_RUN["txn"] = engine.Transaction(_portal_host(), {
        "phase": "run", "lease": lease, "fence": int(fence), "job": job, "gateways": gateways, "roles": roles,
        "out": result})
    try:
        txn.begin()
        for item in plan:
            if "change" in item:
                txn.apply(item["change"])
            else:
                engine.run_sequence(txn, item["sequence"], None)
            # (A28's portal half: the portal change is its own step in the entry's order, and the journal the restore is
            # read against)
            _setup_journal(result, [{"where": item["where"], "key": item["key"], "engine": "portal"}])
    except (engine.Refusal, engine.Unknown, engine.Conflict, engine.DeclarationError) as error:
        raise _portal_error(txn, error) from None


def _portal_trigger(devices, step, proof_required):
    """One portal trigger (§3.1): the change, applied and delivered, then its own active-state proof."""
    if not proof_required:
        raise ValueError("a portal change belongs in setup or trigger; cleanup puts it back with restore: baseline")
    engine = _portal_engine()
    txn = _PORTAL_RUN.get("txn")
    if txn is None:
        raise ValueError("a portal trigger needs the run's portal transaction")
    proof = step["proof"]

    def prove():
        reading = _observe(devices[proof["dev"]], proof["exec"], proof.get("container", False), proof.get("timeout", 60))
        return dict(reading, effective=_expect_holds(proof["expect"], reading))

    txn.trigger = True
    try:
        if "portal_change" in step:
            batch = txn.apply(engine.parse_change(step["portal_change"], set(devices)))
            action = {"kind": "portal_change", "steps": [s.n for s in batch], "completed": True, "exit_code": 0}
            reading = prove()
            action.update(effective=reading.pop("effective"), proof=reading)
        else:
            action = engine.run_sequence(txn, engine.parse_sequence(step["portal_sequence"], set(devices)), prove)
            action = dict(action) if isinstance(action, dict) else {}
            action.setdefault("kind", "portal_sequence")
            action.setdefault("exit_code", 0)
            action["effective"] = action.get("effective") is True
    except (engine.Refusal, engine.Unknown, engine.Conflict, engine.DeclarationError) as error:
        raise _portal_error(txn, error) from None
    finally:
        txn.trigger = False
    if not action["effective"]:
        action.setdefault("reason", "the trigger's direct active-state proof did not hold")
    return action


def _portal_run_finish(result):
    """Every exit of a fenced run with a portal change: put it back and prove it (§2.7), or hold the lease."""
    txn = _PORTAL_RUN.pop("txn", None)
    line = None
    if txn is None:
        line = "the run's portal transaction is unavailable"
    else:
        engine = _portal_engine()
        try:
            with contextlib.suppress(engine.Unknown, engine.Conflict):  # (they quarantine: finish says so)
                engine.cleanup(txn)
            if not txn.finish():
                line = _portal_text(txn.receipt.get("quarantine") or "the portal change was not proved restored")
        except Exception as error:
            line = _scrub(_private_error_message(error))
    if line is not None:
        result["ok"] = result["cleanup_confirmed"] = False
        result["errors"].append("ILAI: the portal change was not proved restored; keep the lease quarantined: " + line)


def _portal_managed_write(scope, gateways, result):
    """managed-write with {"portal": PortalChange}: applied, delivered and left in place for undo-write (§2.1)."""
    engine = _portal_engine()
    try:
        entries = engine.parse_change(scope["setting"]["portal"], set(gateways))
    except engine.DeclarationError as error:
        raise _portal_error(None, error) from None
    _private_check_exact_operands(*engine.operands(entries))
    _managed_claim_output(result)
    proof = result["write"] = {**scope, "before_sha256": None, "terminal": False}
    txn = engine.Transaction(_portal_host(), {
        "phase": "managed-write", "lease": scope["lease"], "fence": scope["fence"], "job": scope["job"],
        "gateways": gateways, "out": result})
    try:
        txn.begin()
        proof["before_sha256"] = txn.before["snapshot"]
        txn.apply(entries)
    except Exception as error:  # (the engine's own, or anything else once it began: its receipt is finished)
        if txn.before is not None:
            if not isinstance(error, (engine.Refusal, engine.Unknown, engine.Conflict)):
                txn.quarantine("ILAI: the portal change was interrupted (%s)" % type(error).__name__)
            txn.finish()
        elif not isinstance(error, (engine.Refusal, engine.Unknown, engine.Conflict)):
            raise
        if txn.quarantined:
            proof["quarantined"] = True
        raise _portal_error(txn, error) from None
    proof["terminal"] = True
    txn.save()


# The engine's own line when the restore's delivery was not proved within its wait (Transaction._deliver), with the
# reasons its last poll gave after it: "gateway hub1 still lists policy P after its config version V", and the like.
_RESTORE_UNDELIVERED = re.compile(
    r"ILAI: the gateways did not show the restore of step \d+(?:, \d+)* within \d+ s(?:; (?:(?!ILAI: )[^\r\n])*)?")


def _portal_restore_undelivered(path, digest):
    """Whether the source receipt, as Lab indexed it (`digest`), was quarantined by the engine's restore-delivery line
    (the first line that quarantined it): the restore was written, and the gateways did not show it in time. That is a
    delivery that was late or never came, not a restore or a testbed that is known to be wrong: check-write may prove
    it again, with the proofs as they are now."""
    try:
        raw = _private_read_record(path)
        line = json.loads(raw)["portal"]["quarantine"] if hashlib.sha256(raw).hexdigest() == digest else None
    except (OSError, ValueError, RecursionError, KeyError, TypeError):
        return False
    return isinstance(line, str) and _RESTORE_UNDELIVERED.fullmatch(line) is not None


def _portal_undo_or_check(scope, gateways, path, digest, result, check):
    """undo-write and check-write of a portal receipt: a managed-write's, or (setting {"portal": "run"}) a run's
    (§2.8). The private restore record holds what the inverse needs; check-write proves it without writing. A receipt
    quarantined by the restore's delivery alone (every step put back or written back, none known wrong) is one that
    check-write may prove, never one that undo-write writes to: a late gateway is shown late, not put back again."""
    engine = _portal_engine()
    run = scope["setting"]["portal"] == "run"
    source = _private_read_recovery(path, "run" if run else "managed-write", digest)
    portal, prior = source.get("portal"), source.get("write")
    late = check and isinstance(portal, dict) and portal.get("quarantined") is True and (
        _portal_restore_undelivered(path, digest))
    if (not isinstance(portal, dict) or portal.get("lease") != scope["lease"] or portal.get("fence") != scope["fence"]
            or portal.get("transaction") != scope["job"] or (portal.get("quarantined") is not False and not late)
            or (not run and (not isinstance(prior, dict) or (prior.get("quarantined") and not late)
                             or any(prior.get(k) != v for k, v in scope.items())))):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "no unconflicted portal receipt of this lease, fence and job; "
                                                 "keep the lease quarantined")
    proof = result["write"] = {**scope, "before_sha256": (prior or {}).get("before_sha256"), "terminal": True,
                               "source_sha256": digest, "rollback": False}
    context = {"phase": result["phase"], "lease": scope["lease"], "fence": scope["fence"], "job": scope["job"],
               "gateways": gateways, "out": result}
    try:
        txn = engine.resume(_portal_host(), context, portal)
    except engine.Refusal as error:
        raise _portal_error(None, error) from None
    # (the journal's states: a step whose restore was not written is no delivery that was late)
    if late and (not txn.steps or any(step.receipt["state"] not in ("restored", "restore_acknowledged")
                                      for step in txn.steps)):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "no unconflicted portal receipt of this lease, fence and job; "
                                                 "keep the lease quarantined")
    try:
        _private_ssh_expect(source, gateways)  # (the gateways' host keys as the write found them, before any inverse)
        try:
            done = txn.verify() if check else engine.cleanup(txn)
        except (engine.Unknown, engine.Conflict):
            done = False
        _private_ssh_changed()
    except _ManagedConflict as conflict:  # (a changed host key, refused before the inverse or met on its way)
        if conflict.stage != "host key changed":
            raise
        txn.quarantine(str(conflict).replace("; keep the lease quarantined", ""))
        done = False
    if not txn.finish(keep=not check) or not done:
        proof["quarantined"] = True
        raise _portal_error(txn, ValueError("the portal change was not proved restored"))
    proof["rollback"] = True


def _portal_read(testbed, result):
    """The read-only portal-read phase (S5): the leased gateways (ILAI_REPRO_DEVICES) and what they refer to, for
    the kinds of ILAI_REPRO_PORTAL_KINDS (default every installed kind), as result["portal"]."""
    engine = _portal_engine()
    gateways = _testbed_gateways(testbed)
    names = _devices()
    if not 1 <= len(names) <= 64 or len(set(names)) != len(names) or not set(names) <= set(gateways):
        raise ValueError("portal-read reads one to 64 gateways of this testbed (ILAI_REPRO_DEVICES)")
    raw = os.environ.get("ILAI_REPRO_PORTAL_KINDS", "")
    kinds = raw.split(",") if raw else None
    if kinds is not None and (len(kinds) > 32 or not all(engine.KIND_NAME.fullmatch(kind) for kind in kinds)):
        raise ValueError("ILAI_REPRO_PORTAL_KINDS is not a list of kind names")
    try:
        engine.portal_read(_portal_host(), {name: gateways[name] for name in names}, result, kinds)
    except engine.Refusal as error:
        raise _portal_error(None, error) from None


# ---- runner 26: the upgrade phase (a named list of gateways, each to its own release, through the lease's tenant) ----
# Lab's own upgrade moves a testbed whose gateways ALL run one release to one other release, and undoes it as one
# whole-testbed upgrade back; QE's --upgrade-sites moves every site of the testbed file at one version. Neither moves one
# gateway, and neither moves a mixed testbed (dev-vm-reg4: R7.0.145 + R7.0.151). This phase does: one portal call per
# TARGET release, with that group's site list, then each gateway's own proof; and restore-upgrade moves every site back
# to ITS OWN `from`, one call per `from`.
#
# The release of a gateway is what Lab judges an upgrade by (agent/src/autonomy/workflow.ts:832-883, `onRelease`): its
# infhostd's own version AND the release its software manifest names, both read on the gateway. Neither alone is the
# proof: a manifest the portal delivered with an infhostd that has not restarted yet is an upgrade still in flight.
_UPGRADE_RELEASE = re.compile(r"^R\d{1,12}\.\d{1,12}\.\d{1,12}(?:[-+][A-Za-z0-9.-]{1,40})?$")
_UPGRADE_ID = re.compile(r"^[0-9a-f]{24}$")
# A catalog row's manifest URL, as the portal's own catalog carries it (QE builds
# https://storage.googleapis.com/infiot-<stage>-images/<release>/swmanifest.json, hardware_testbed.py:58): https, a host
# of at least two labels, plain path segments, and a .json file at the end. No credentials, query or fragment: a URL
# with either is no manifest this phase sends.
_UPGRADE_HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
_UPGRADE_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]{1,128})+")
UPGRADE_SITES = 16  # gateways one upgrade phase moves, at most (a testbed has at most 16: _managed_scope's bound)
UPGRADE_STATES = ("planned", "sent", "upgraded", "restored", "unknown")
# Lab's own attestation of the lease it launched this phase for: the tenant id it recorded for the lease from its own
# portal read (U1). QE's token map is what the PORTAL answers with, never what Lab leased.
UPGRADE_TENANT = "ILAI_REPRO_PORTAL_TENANT"
# Lab's own record of the lease's gateway host keys, when it gives one: the SAME bound record a light read is pinned
# by (`{lease, fence, testbed, keys}`), read through the SAME function (`_light_read_record`: its environment value
# ILAI_REPRO_HOST_KEYS or its stage file ILAI_REPRO_HOST_KEYS_FILE, exactly one of the two) -- one record, one parser,
# for both phases. Nothing of it is re-read here: F22 removed the upgrade's second parser.
# The one refusal of the lease's recorded host keys for THIS phase: never a lease, a fence, a testbed, a gateway or a key.
UPGRADE_KEYS_PROBLEM = ("the lease's recorded host keys (%s, or %s) are not this lease's {lease, fence, testbed, keys} "
                        "record, one private stage file of at most %d bytes; nothing was sent"
                        % (LIGHT_READ_HOST_KEYS, LIGHT_READ_HOST_KEYS_FILE, LIGHT_READ_KEYS_BYTES))
# Lab's own record of the lease's SITE IDS (U1/(c)): an ABSOLUTE path to the private `{gateway: "<24 lowercase hex>"}`
# document Lab wrote from its own portal read of the lease's tenant. The tenant's NAME for a gateway is not its identity:
# a replacement `spoke1` under a new site id is another site, and a token map pointed at that tenant would move it while
# the leased gateway passed every baseline. The ids are Lab's, as the tenant is; the runner only compares them.
UPGRADE_SITE_IDS = "ILAI_REPRO_SITE_IDS_FILE"
# The one refusal of the site ids record: the same stage-file rules as the host-key record, one fixed sentence (never the
# path, never the record's own names or ids).
UPGRADE_SITE_IDS_PROBLEM = ("the lease's recorded site ids file is not a private regular file of the runner's own inside "
                            "the lease's stage directory, of at most %d bytes (%s)"
                            % (LIGHT_READ_KEYS_BYTES, UPGRADE_SITE_IDS))
# How long (s) one group has to show every one of its sites on its target release. This is the ONE named constant the
# phase adds, and it is QE's own: its upgrade verification waits 1800 s (testbed_workflow.py:367-370 ->
# platform_testbed.upgrade_all_sites(max_wait=1800, interval=60); upgrade_downgrade.py's verify_site_versions too). The
# interval is the engine's own delivery interval (engine.DELIVERY_POLL): no second polling machinery, no override.
UPGRADE_WAIT = 1800
# The phase's exclusive claim on its job, in the lease's private directory (as the exec phase's claims are): one file per
# (lease, fence, job, phase), so a second dispatch is refused whatever receipt path it was given.
UPGRADE_CLAIM_LEAF = "upgrade-claim-%s.json"
# (NEW P1) a FRESH attempt of a restore that durably sent nothing: its own claim, beside the first dispatch's, so that
# two attempts of one job can never both hold it (each is opened O_EXCL, by name).
UPGRADE_CLAIM_ATTEMPT_LEAF = "upgrade-claim-%s.%d.json"
_UPGRADE_CLAIM = {"key": None, "out": None, "path": None, "record": None, "reserved": False}


def _upgrade_unclaimed():
    """This invocation holds no claim on any job, and no reservation of its receipt: the receipt guard's state, reset at
    the start of every phase (a claim is one invocation's, and a later phase never inherits it)."""
    _UPGRADE_CLAIM.update(key=None, out=None, path=None, record=None, reserved=False)


def _upgrade_fence():
    """Lab's held lease, its fence, the job and the lease's testbed identity: the phase moves gateways of one lease, so
    it needs all four (as a portal change does), and the testbed is what the lease's recorded host keys are bound to
    (ILAI_REPRO_TESTBED, the same binding a light read makes)."""
    lease, fence = os.environ.get("ILAI_REPRO_SITE_LEASE", ""), os.environ.get("ILAI_REPRO_SITE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    if (not CAPTURE_JOB.fullmatch(lease) or not CAPTURE_JOB.fullmatch(job)
            or not re.fullmatch(r"[1-9][0-9]{0,15}", fence) or int(fence) > 2 ** 53 - 1
            or LIGHT_READ_TESTBED.fullmatch(os.environ.get("ILAI_REPRO_TESTBED", "")) is None):
        raise _RunnerRefusal("UPGRADE_FENCE_REQUIRED",
                             "an upgrade needs Lab's held lease, fence, job and the lease's testbed identity "
                             "(ILAI_REPRO_TESTBED)")
    return lease, int(fence), job


def _upgrade_attested():
    """Lab's own attestation of the lease's tenant (ILAI_REPRO_PORTAL_TENANT: the tenant id Lab recorded for this lease
    from its own portal read). Required, and required before anything is read for the write: QE's token map says which
    tenant the PORTAL answers, never which tenant Lab leased, so a token map pointed at another tenant -- one with its
    own `spoke1` -- would move another tenant's gateway while the leased gateway passes its baseline. The fence's
    currency is still Lab's (README)."""
    value = os.environ.get(UPGRADE_TENANT, "")
    if not _upgrade_ident(value):
        raise _RunnerRefusal("UPGRADE_FENCE_REQUIRED",
                             "an upgrade needs Lab's attested tenant of this lease (%s: the tenant id Lab recorded for it, "
                             "24 lowercase hex); nothing was read for it and nothing was sent" % UPGRADE_TENANT)
    return value


def _upgrade_recorded(name, problem):
    """Lab's own record of this lease (`ILAI_REPRO_SITE_IDS_FILE`), as its text, or None when Lab gave none: an ABSOLUTE
    path to one of Lab's private stage files, read through the SAME helper as the light read's host-key record
    (`_stage_file`: inside ILAI_REPRO_STAGE_DIR, the runner's own, 0600, one link, no symlink, at most
    LIGHT_READ_KEYS_BYTES). A record that is SUPPLIED and empty proves nothing -- it is not the same as Lab giving none,
    and an empty host-key record would silently turn the attestation it is given for off -- so it refuses whole, before a
    read. A path that is no private stage file, or a record of another shape, proves nothing either: refused before a
    read."""
    path = os.environ.get(name, "")
    refusal = _RunnerRefusal("UPGRADE_PRECONDITION", "%s; nothing was sent" % problem)
    if not path:
        if name in os.environ:
            # ((NEW P0) an EMPTY record is not no record: Lab setting the variable at all says it recorded one, and
            # reading "" as absent would silently turn the attestation it is given for off)
            raise refusal
        return None
    try:
        raw = _stage_file(path, problem)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a record that cannot be read: it ends the phase, and the lease stays as it is)
    except (OSError, ValueError):
        raise refusal from None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise refusal from None
    if not text.strip():
        raise refusal
    return text


def _upgrade_recorded_keys():
    """Lab's own record of this lease's gateway host keys, or None when Lab gave none: the SAME bound record a light
    read is pinned by, read through the SAME function (`_light_read_record`: `{lease, fence, testbed, keys}`, its
    environment form or one private stage file, exactly one of the two, bound to this phase's lease, fence and testbed).
    A record that is not that, or not this lease's, is refused whole (`UPGRADE_PRECONDITION`), before a read."""
    for name in (LIGHT_READ_HOST_KEYS, LIGHT_READ_HOST_KEYS_FILE):
        if name in os.environ and not os.environ[name]:
            # ((NEW P0) an EMPTY record is not no record: Lab setting the variable at all says it recorded one, and
            # reading "" as absent would silently turn the attestation it is given for off)
            raise _RunnerRefusal("UPGRADE_PRECONDITION", UPGRADE_KEYS_PROBLEM)
    try:
        return _light_read_record()
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a record that cannot be read: it ends the phase, and the lease stays as it is)
    except ValueError:
        raise _RunnerRefusal("UPGRADE_PRECONDITION", UPGRADE_KEYS_PROBLEM) from None


def _upgrade_ids_attested(recorded, ids):
    """Every site this phase is about to act on must be the SITE Lab recorded for the lease: its portal id EQUAL to the
    one Lab's own record names. A site the record does not name, or one the tenant answers with under another id (a
    replacement gateway of the same name is another site), refuses before a single send."""
    if recorded is None:
        return
    unnamed = sorted(name for name in ids if name not in recorded)
    changed = sorted(name for name in ids if name in recorded and recorded[name] != ids[name])
    if unnamed or changed:
        raise _RunnerRefusal("UPGRADE_SITE_ATTESTATION",
                             "%s is not the portal site Lab recorded for this lease; nothing was sent"
                             % _private_log_arg(", ".join(unnamed + changed)))


def _upgrade_recorded_ids():
    """Lab's own record of this lease's gateway site ids (ILAI_REPRO_SITE_IDS_FILE: `{gateway: "<24 hex>"}`), or None
    when Lab gave none. Every member once, every name a plain gateway name and every id a portal id: a record of another
    shape (an empty one included) proves nothing, so it is refused whole, before a read."""
    text = _upgrade_recorded(UPGRADE_SITE_IDS, UPGRADE_SITE_IDS_PROBLEM)
    if text is None:
        return None

    def once(items):
        seen = set()
        for key, _ in items:
            if key in seen:
                raise ValueError("the record holds a member twice")
            seen.add(key)
        return dict(items)

    try:
        record = json.loads(text, object_pairs_hook=once, parse_constant=_upgrade_constant)
    except (ValueError, RecursionError, TypeError):
        record = None
    if (not isinstance(record, dict) or not record
            or not all(isinstance(name, str) and CAPTURE_JOB.fullmatch(name) and _upgrade_ident(ident)
                       for name, ident in record.items())):
        raise _RunnerRefusal("UPGRADE_PRECONDITION",
                             "%s is not {gateway: <24 lowercase hex site id>}; nothing was sent" % UPGRADE_SITE_IDS)
    return record


def _upgrade_keys_pin(recorded):
    """(NEW P0) Lab's own record of the lease's gateway host keys is the phase's PIN from BEFORE the first session, never
    a comparison made after the releases have already been read off the endpoint.

    `_private_ssh_phase["expected"]` is what `_private_host_key_pin` requires every session's key read to equal, and the
    session then seeds paramiko's own host-key table with THOSE keys -- so a key that is not Lab's is refused before the
    runner authenticates and before a single command reaches the gateway (an impostor endpoint accepts the same QE
    credentials, so only the key tells it apart). A gateway the record does not name has no pin to match and is refused
    the same way, with the `VERIFIED_SSH_UNAVAILABLE` `_upgrade_keys_attested` gives it after the read.

    Without a record nothing is pinned here: the phase pins what its own first session reads, and its restore requires
    exactly that set (the receipt's `host_keys`).

    (NEW P1) The record is what a snapshot PROVED -- the keys the endpoint PRESENTED -- so this phase compares it with
    that same proof (`compare_proved`): a gateway whose own answer names one key more (a stale secondary `.pub` its sshd
    does not hold) is not a changed gateway, and the session installs only the PINNED material. Without it a valid Lab
    pin was refused at the pin itself, before the first session, and never reached the attestation that accepts it."""
    _private_ssh_phase["compare_proved"] = True
    if recorded is None:
        return
    expected = {}
    for name, prints in recorded.items():
        if (isinstance(prints, list) and 1 <= len(prints) <= 3
                and all(isinstance(print_, str) and _PRIVATE_HOST_KEY_PRINT.fullmatch(print_) for print_ in prints)):
            expected[name] = sorted(prints)
    _private_ssh_phase["expected"] = expected


def _upgrade_keys_both(source, recorded, names):
    """(NEW P0) The host keys a restore's sessions may INSTALL: for every gateway of the scope, the keys the source's
    private record AND Lab's own record BOTH name -- never a key only the source learned.

    An upgrade that ran with no Lab pin records every key its own key read NAMED (the primary A and a stale secondary
    `.pub` B), and Lab may pin just A afterwards. Comparing the two records after the reads is too late: the session's
    own host-key table already trusts B, and a forward that moves after the proof could then land on an endpoint
    presenting B, which the runner would authenticate to. So the two records are reconciled HERE, before the first
    session, and the pin is the intersection. A gateway either record does not name, and one whose two records share no
    key, refuses before any login: nothing is installed that both did not authorize (an empty pin is no pin at all).
    `recorded` None (Lab gave no record) leaves the source's record as the pin, exactly as before."""
    if recorded is None:
        return source.get("host_keys")
    keys = source.get("host_keys") if isinstance(source.get("host_keys"), dict) else {}
    both, unknown, changed = {}, [], []
    for name in sorted(names):
        mine = keys.get(name)
        theirs = recorded.get(name)
        mine = sorted(set(mine)) if isinstance(mine, list) and all(isinstance(p, str) for p in mine) else []
        theirs = sorted(set(theirs)) if isinstance(theirs, list) and all(isinstance(p, str) for p in theirs) else []
        if not mine or not theirs:  # (a record that does not name the gateway proves nothing about it)
            unknown.append(name)
        elif not set(mine) & set(theirs):
            changed.append(name)
        else:
            both[name] = sorted(set(mine) & set(theirs))
    if changed:
        raise _ManagedConflict("SSH_HOST_KEY_CHANGED",
                               "%s: the keys Lab recorded for it and the keys the upgrade recorded are not one gateway's; "
                               "nothing was sent" % _private_log_arg(", ".join(changed)))
    if unknown:
        raise _RunnerRefusal("VERIFIED_SSH_UNAVAILABLE",
                             "%s: the lease's recorded host keys do not name it, or the upgrade recorded none; nothing "
                             "was sent" % _private_log_arg(", ".join(unknown)))
    return both


def _upgrade_keys_attested(record, names, gateways=None):
    """Every gateway this phase read at its baseline must have EXACTLY the host keys Lab recorded for the lease. A
    gateway the record does not name, or whose key could not be read, is unknown; a different key is a changed host key
    (a conflict: an endpoint that is not the leased gateway could forge every read-back). Nothing has been sent yet.

    (NEW P1) The record is what a snapshot PROVED: the keys the endpoint PRESENTED, never every file the gateway's own
    answer names. So a gateway whose answer names one key more -- a stale secondary `.pub` whose private half is gone --
    is not a changed gateway: when the two differ, the same proof is asked again (`_upgrade_presented`, the peer key
    exchange a snapshot's record was made with), and only a proof that does not match the record is a changed key. A
    proof that cannot be made proves nothing, so the answer itself is compared then, exactly as before."""
    if record is None:
        return
    # ((NEW P0) with Lab's record as the phase's PIN, a key that is not Lab's is refused BEFORE the read completes, so
    # the gateway has no learned key at all and would read as merely unknown here. A key the phase's own pin found
    # CHANGED is the conflict it is: raised first, so the phase quarantines instead of reporting an unreadable gateway.)
    for name in names:
        refused = _private_ssh_phase["refused"].get(_private_known_secrets(str(name)))
        if getattr(refused, "stage", None) == "host key changed":
            raise refused
    learned = _private_ssh_recorded()
    unnamed = sorted(name for name in names if name not in record)
    missing = sorted(name for name in names if name in record and not learned.get(name))
    changed = sorted(name for name in names
                     if name in record and learned.get(name) and record[name] != sorted(learned[name])
                     and record[name] != _upgrade_presented(name, gateways))
    if changed:
        raise _ManagedConflict("SSH_HOST_KEY_CHANGED",
                               "%s is not the gateway Lab recorded the host key of (its keys changed); nothing was sent"
                               % _private_log_arg(", ".join(changed)))
    if unnamed or missing:
        raise _RunnerRefusal("VERIFIED_SSH_UNAVAILABLE",
                             "%s: the lease's recorded host keys do not name it, or its own key could not be read; "
                             "nothing was sent" % _private_log_arg(", ".join(unnamed + missing)))


def _upgrade_presented(name, gateways):
    """The keys the ENDPOINT of this gateway PRESENTS, of the ones its own answer named (`_private_presented_keys`: one
    credential-free key exchange per key type, the proof a snapshot's host key record was made with), or None when it
    could not be proved. Never a new read of the gateway: the phase's one key read is what it proves."""
    device = gateways.get(name) if isinstance(gateways, dict) else None
    keys = _private_ssh_phase["read"].get(name)
    if device is None or not keys:
        return None
    return _private_presented_keys(device, keys)


def _upgrade_stopped(what):
    """Lab's proof that the cancelled work has stopped, as undo-write requires it before an inverse: a restore sent
    beside a worker that is still moving gateways is no restore."""
    if os.environ.get("ILAI_REPRO_WRITE_STOPPED") != "1" or not os.environ.get("ILAI_REPRO_JOB"):
        raise _RunnerRefusal("UPGRADE_PRECONDITION",
                             "Lab has not proved that the cancelled work has stopped (ILAI_REPRO_WRITE_STOPPED=1 with "
                             "ILAI_REPRO_JOB); no %s is sent" % what)


def _upgrade_digest(up, host_keys=None):
    """The digest of an upgrade receipt's own payload, as the public receipt pins it: the canonical JSON of the object
    WITHOUT the member that carries it, TOGETHER with the identity the private sidecar keeps beside it -- the gateway
    host keys this phase's verified sessions read (`host_keys`), which the restore's own sessions are held to. So the
    digest is of what the receipt says and never of itself, and a sidecar whose `from`/`to` was changed is not the
    payload the indexed bytes name -- and neither is one whose top-level `host_keys` was. The public bytes are what Lab
    indexes (ILAI_REPRO_WRITE_HASH), so this digest is what authenticates the PRIVATE sidecar a restore acts on."""
    payload = {"upgrade": {key: value for key, value in up.items() if key != "private_sha256"},
               "host_keys": host_keys or {}}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                                     allow_nan=False, default=repr).encode("utf-8")).hexdigest()


def _upgrade_stage(lease, fence):
    """The lease's private directory (ILAI_REPRO_STAGE_DIR), where the upgrade keeps its claim as the exec phase keeps
    its own: the runner's own, mode 0700, of this lease and fence, or nothing is claimed and nothing is sent."""
    path = os.environ.get("ILAI_REPRO_STAGE_DIR", "")
    refusal = _RunnerRefusal("UPGRADE_PRECONDITION", "an upgrade needs the lease's private directory for its claim "
                                                     "(ILAI_REPRO_STAGE_DIR, _LEASE and _FENCE)")
    if (not os.path.isabs(path) or os.environ.get("ILAI_REPRO_STAGE_LEASE", "") != lease
            or os.environ.get("ILAI_REPRO_STAGE_FENCE", "") != str(fence)):
        raise refusal
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a directory that cannot be opened: it ends the phase, unclaimed)
    except OSError:
        raise refusal from None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise refusal
    finally:
        os.close(directory)
    return path


def _upgrade_claim_files(stage, key):
    """Every claim this job's phase holds in the lease's directory, oldest first: the first dispatch's, then one per
    fresh attempt (`upgrade-claim-<key>.2.json`, `.3`, ...). Only names of that exact shape are claims of this job's."""
    leaf = UPGRADE_CLAIM_LEAF % key
    later = re.compile(re.escape(leaf[:-len(".json")]) + r"\.([2-9]|[1-9][0-9]{1,2})\.json")
    try:
        names = os.listdir(stage)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a directory that cannot be listed)
    except OSError:
        return []
    found = [(1, leaf)] if leaf in names else []
    for name in names:
        match = later.fullmatch(name)
        if match is not None:
            found.append((int(match.group(1)), name))
    return sorted((attempt, os.path.join(stage, name)) for attempt, name in found)


def _upgrade_claim_record(path):
    """One claim file's record, or None when it is not a claim this runner wrote (a private 0600 regular file of this
    account's, one link, holding one JSON object)."""
    try:
        raw = _private_read_record(path)
        record = json.loads(raw.decode("utf-8"))
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a claim that cannot be read)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return None
    return record if isinstance(record, dict) else None


def _upgrade_restore_sent_nothing(path):
    """(NEW P1) Whether the receipt a previous restore attempt published at `path` says it sent NOTHING: a
    `restore-upgrade` receipt of this runner's that names no site at all (its reservation's publication, or a completed
    refusal before the plan -- and the plan is journalled before the first send, so a receipt without rows cannot be one
    that sent anything), or one whose every site and every group says `sent: false`; quarantined either way. Anything
    else -- another phase's receipt, a receipt of another shape -- is no proof, and a fresh attempt is refused over it."""
    if not isinstance(path, str) or not os.path.isabs(path):
        return False
    try:
        raw = _private_read_record(path)
        published = json.loads(raw.decode("utf-8"))
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a receipt that cannot be read)
    except (OSError, ValueError, UnicodeDecodeError, RecursionError):
        return False
    if not isinstance(published, dict) or published.get("phase") != "restore-upgrade":
        return False
    up = published.get("upgrade")
    sites = up.get("sites") if isinstance(up, dict) else None
    groups = up.get("groups") if isinstance(up, dict) else None
    if sites is None:
        # ((NEW P1) a receipt that names NO site at all is the reservation's own publication, or one a refusal before the
        # plan published: the plan -- every site and every group, `sent: false` -- is journalled BEFORE the first send, so
        # a receipt without rows cannot be one that sent anything. It must still say the lease is quarantined: a receipt
        # that says nothing is no proof of anything.
        return up.get("quarantined") is True and groups is None
    if not isinstance(sites, list) or not sites or not isinstance(groups, list):
        return False
    return (all(isinstance(row, dict) and row.get("sent") is False for row in sites)
            and all(isinstance(group, dict) and group.get("sent") is False for group in groups))


def _upgrade_claim_attempt(stage, key, lease, fence, job, phase, out, what):
    """(NEW P1) Which attempt of this job's phase this invocation is: 1 when the job holds no claim at all, or the next
    one when -- and only when -- this is a RESTORE and the attempt before it DURABLY sent nothing: its claim records that
    it finished, and either the claim itself records that its reservation failed (`sent_nothing`: a reservation that
    failed published no receipt at all and sent nothing) or the receipt that claim names says every site and every group
    is `sent: false`. A fresh attempt then cannot race a call nobody made. Every other existing claim is a second
    dispatch, refused before a read and before a POST (a claim without the marker is what a killed phase leaves, and
    nothing may be assumed about a phase that may still be running)."""
    claims = _upgrade_claim_files(stage, key)
    if not claims:
        return 1
    attempt, path = claims[-1]
    record = _upgrade_claim_record(path)
    if (phase == "restore-upgrade" and isinstance(record, dict) and record.get("finished") is True
            and (record.get("lease"), record.get("fence"), record.get("job")) == (lease, fence, job)
            and record.get("out") != out
            and (record.get("sent_nothing") is True or _upgrade_restore_sent_nothing(record.get("out")))):
        return attempt + 1
    raise _RunnerRefusal("MANAGED_WRITE_REPLAY", "this job already has a private %s record; not dispatched again" % what)


def _upgrade_claim_finished():
    """(NEW P1) The claim's own last word, written by a restore after its LAST publication: this attempt ENDED, and the
    receipt it published is the one it ended with. A fresh attempt of the same job is permitted only over a claim that
    says this -- and only when that receipt says it sent nothing -- so nothing is ever assumed about a phase that may
    still be running. Returns "" when the last word was written, or WHY it was not.

    ((NEW P0) A last word that cannot be written NEVER raises: it is not this phase's failure. Its refusal used to
    become the phase's `failure_kind`, and a receipt published with `SECRET_MANAGED_OPERAND` is a receipt written
    WITHOUT its sidecar (`_write`) -- so a restore that had just published a matched pair had its public bytes rewritten
    alone, away from the digest the sidecar on disk names, and no restore could read that pair again. It also used to
    REPLACE the error being reported: a phase that is already refusing reports its own, and this attempt simply stays
    unfinished -- which is what keeps the job's retry refused, fail closed, until an operator decides.)"""
    claim = _UPGRADE_CLAIM
    if not claim.get("path") or not isinstance(claim.get("record"), dict):
        return ""
    record = dict(claim["record"], finished=True)
    # ((NEW P0) the LAST WORD is a claim write too, and it is written after the initial claim's own screen: the members
    # this write adds (`finished`, and `sent_nothing` for a failed reservation) are screened exactly as the initial
    # claim's are -- a loaded credential that is literally one of those names would otherwise be written as a JSON KEY
    # of a claim record. A last word that cannot be written is not written, and its reason is the caller's to report.)
    try:
        _upgrade_claim_screen(record)
        _durable_runner_record(claim["path"], json.dumps(record, sort_keys=True))
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is not a last word that could not be written: the attempt keeps no last word, as a kill does)
    except _RunnerRefusal:
        return "a claim field screens as a loaded credential"
    except OSError:
        return "the claim file could not be written"
    return ""


def _upgrade_claim_ended(up, result):
    """(NEW P0) The claim's last word for the ONE caller that PUBLISHED its last receipt: the restore, after it wrote
    `RESTORED`. A last word that cannot be written leaves the attempt unfinished -- a fresh attempt stays refused, fail
    closed, and an operator decides -- and is reported as a NOTICE, never as the phase's failure: the restore IS proved,
    and `ok`/`outcome` stay what they are. The notice is published WITH its sidecar in ONE write, so the pair on disk
    stays the matched pair the restore published; a notice that would itself screen the receipt out (a credential in
    it), or a write that fails, leaves the receipt exactly as the restore published it -- and the pair is untouched."""
    why = _upgrade_claim_finished()
    if not why:
        return
    up.setdefault("notices", []).append(
        "ILAI: this restore's attempt is not recorded as ended (%s); the restore is proved, and a fresh attempt of the "
        "job stays refused until an operator decides" % why)
    try:
        _upgrade_screen(up)
    except _RunnerRefusal:
        up["notices"].pop()  # (a notice that would screen the receipt out is not published: the pair stays matched)
        return
    try:
        _write(result)  # (one write: the notice and the sidecar that belongs to those bytes)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is a stop)
    except (_RunnerRefusal, OSError, ValueError):
        # ((NEW P0) the notice is never worth the restore that is PROVED: the receipt on disk stays the one the restore
        # published, and the claim's unfinished state is what keeps the retry refused)
        up["notices"].pop()


def _upgrade_claim_screen(record):
    """The ONE secret screen over a claim record about to be written: every loaded credential, on the RAW values (a
    member's NAME included, so a credential that is literally `sent_nothing` is seen) and then on the serialized text (a
    short credential is a whole TOKEN there, so an output path that carries one as a component is refused too). Both
    claim writes -- the initial claim and its last word -- go through it: a claim with a credential in it is no claim,
    and nothing is written (NEW P0)."""
    text = json.dumps(record, sort_keys=True)
    if not _private_raw_screened(record) or _private_known_secrets(text) != text:
        raise _RunnerRefusal("SECRET_MANAGED_OPERAND", "a claim field contains a loaded credential")


def _upgrade_claim(lease, fence, job, phase, what):
    """The phase's exclusive, durable claim on its job: ONE file in the lease's private directory, keyed by the lease,
    the fence, the job and the phase, opened O_EXCL and fsynced BEFORE the phase reads anything for its write. A claim
    that already exists is a second dispatch: refused before a read and before a POST, whatever ILAI_REPRO_OUT it was
    given (the claim's place is the lease's, never the receipt path's). Its fields are screened with every loaded
    credential first: a job, lease or receipt path that IS one is refused, and no claim that would carry it is written.

    The ONE exception is a restore's fresh attempt over an attempt that durably sent nothing (`_upgrade_claim_attempt`):
    it takes the next claim file of its own, O_EXCL as the first dispatch did."""
    _upgrade_unclaimed()  # (this invocation claims nothing until its own claim is on disk)
    stage = _upgrade_stage(lease, fence)
    key = hashlib.sha256("\0".join((lease, str(fence), job, phase)).encode("utf-8")).hexdigest()
    out = os.path.abspath(os.environ.get("ILAI_REPRO_OUT", ""))
    attempt = _upgrade_claim_attempt(stage, key, lease, fence, job, phase, out, what)
    path = os.path.join(stage, UPGRADE_CLAIM_LEAF % key if attempt == 1
                        else UPGRADE_CLAIM_ATTEMPT_LEAF % (key, attempt))
    record = {"claim": key, "lease": lease, "fence": fence, "job": job, "phase": phase, "runner": RUNNER_VERSION,
              "attempt": attempt, "finished": False, "out": out}
    # (no loaded credential in a claim, ever: the exact operands first, then every field as the receipt screen reads it --
    # a short credential is a whole TOKEN there, so an output path that carries one as a component is refused too)
    _private_check_exact_operands(lease, job, phase, out, path)
    _upgrade_claim_screen(record)
    parent = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fd = os.open(os.path.basename(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                         dir_fd=parent)
        except FileExistsError:
            raise _RunnerRefusal("MANAGED_WRITE_REPLAY", "this job already has a private %s record; not dispatched "
                                                         "again" % what) from None
        with os.fdopen(fd, "w") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.fsync(parent)
    finally:
        os.close(parent)
    _UPGRADE_CLAIM.update(key=key, out=out, path=path, record=record)


def _upgrade_input():
    """Lab's one JSON line (ILAI_REPRO_UPGRADE): {"sites": [{"name", "from", "to"}], "downgrade": bool}."""
    return _upgrade_json(os.environ.get("ILAI_REPRO_UPGRADE", ""))


def _upgrade_constant(name):
    """JSON's non-JSON constants (NaN, Infinity, -Infinity): no JSON document the phase reads may hold one."""
    raise ValueError("a JSON document holds the non-JSON constant %s" % _private_log_arg(str(name)[:20]))


def _upgrade_json(text):
    """One JSON object (the phase's input, or --check-upgrade's argument), or ValueError: nothing is read from it but
    the object itself, and its text is never published. JSON's own constants only: NaN and Infinity are no JSON, and a
    line that holds one is no line (a lenient parse would carry a float no field of it may hold)."""
    try:
        value = json.loads(text, parse_constant=_upgrade_constant)
    except (ValueError, RecursionError):
        raise ValueError("ILAI_REPRO_UPGRADE is not a JSON object: %r" % _private_log_arg(str(text)[:200])) from None
    if not isinstance(value, dict):
        raise ValueError("ILAI_REPRO_UPGRADE is not a JSON object")
    return value


def _upgrade_once(result):
    """One dispatch per job: this phase's own receipt (its result and its private record) is claimed exclusively, and a
    second dispatch to the same path is refused before a single read of a gateway, as the portal phases refuse theirs."""
    out = os.environ.get("ILAI_REPRO_OUT", "")
    if not os.path.isabs(out):
        raise ValueError("an upgrade needs a private durable receipt path")
    if os.path.lexists(out) or os.path.lexists(_private_recovery_path(out)):
        raise _RunnerRefusal("MANAGED_WRITE_REPLAY",
                             "this job already has a private upgrade record; not dispatched again")


def _upgrade_reserve(result):
    """The output pair (the public receipt and its private sidecar), reserved EXCLUSIVELY before the phase reads
    anything for its write (N1). Two dispatches of one path can both pass a fresh-path check, and only the one that
    reserved the pair may replace it: a reservation that fails leaves this invocation holding none, so its error
    epilogue writes no receipt at all (the reserver's is the receipt Lab indexed, and it is the restore's only source).

    (NEW P1) A failed reservation is a DEFINITE no-send, and it is recorded in the claim (`sent_nothing`) before the
    error goes on: the reservation is taken before the source receipt is read and before anything is sent, so a restore
    whose output path was wrong is a fresh attempt of its job and never a dead end."""
    _UPGRADE_CLAIM["reserved"] = True  # (this invocation's own reservation is what it may write)
    try:
        _managed_claim_output(result)
    except BaseException:
        _UPGRADE_CLAIM["reserved"] = False  # (it lost the pair: no receipt of its own, ever)
        # ((NEW P1) a reservation that failed is a DEFINITE no-send -- the pair is reserved before the source receipt is
        # read and before anything is sent -- and it published no receipt at all, so the claim is the only record of it.
        # Without this a restore whose output path was wrong could never be attempted again: its receipt does not exist,
        # and the corrected retry was refused as a replay of a phase that read nothing.)
        record = _UPGRADE_CLAIM.get("record")
        if isinstance(record, dict):
            record["sent_nothing"] = True
        raise


def _upgrade_endpoints(gateways):
    """(NEW P0) The console/hypervisor guard, on the connection a session will ACTUALLY use, for every gateway this
    phase is about to touch -- before a single command is sent on it, in BOTH phases. The key read is itself a command
    (`_private_host_keys` sends it through QE's open session), so comparing Lab's own record of the keys afterwards is
    too late: the console would already have been addressed.

    It is the light read's ONE validator (`_device_endpoint`, F1), with Lab's own way into the testbed as `outside` (the
    device context's `outside` entries): an endpoint there is the hypervisor or the console host, which no device of the
    lease is (rule B). A gateway whose endpoint is no SSH selection at all is left to its session's own refusal, exactly
    as the light read leaves it; a stop is never a refusal.
    """
    outside = _light_read_outside()
    for name in sorted(gateways):
        device = gateways[name]
        mark = _private_stop_count()
        try:
            connection = _private_session_connection(device)
        except (InterruptedError, KeyboardInterrupt, SystemExit):
            raise  # (a stop is not a connection that could not be resolved)
        except Exception:
            connection = None
        try:
            _device_endpoint(name, device, connection, outside)
        except _EndpointRefused as refused:
            raise _RunnerRefusal("UPGRADE_PRECONDITION", "%s; nothing was sent" % refused) from None
        except ValueError:
            # ((U8) `_device_endpoint` reads QE's details through ONE broad `except Exception`, so a stop that lands
            # inside that read comes back here as a ValueError -- the same one a device with no QE SSH selection gives.
            # Going on would leave a gateway this guard never validated, and a later session would reach it: the stop is
            # raised instead, and the phase ends.)
            _private_stopped_since(mark)
            continue  # (no QE SSH selection: its session's own refusal names it, and connects to nothing)
        _private_stopped_since(mark)


def _upgrade_lease(testbed):
    """The gateways of this lease: ILAI_REPRO_DEVICES, each one a gateway of the testbed (a name the topology does not
    have is no gateway of this lease). Nothing else is a site of an upgrade."""
    gateways, names = _testbed_gateways(testbed), _devices()
    if not 1 <= len(names) <= 64 or len(set(names)) != len(names):
        raise ValueError("an upgrade names its lease's gateways (ILAI_REPRO_DEVICES)")
    outside = sorted(name for name in names if name not in gateways)
    if outside:
        raise ValueError("%s is not a gateway of this testbed" % _private_log_arg(", ".join(outside)))
    return {name: gateways[name] for name in names}


def _upgrade_numbers(release):
    """The three numbers of a release (R7.0.145 -> (7, 0, 145)); its build suffix is no part of the order."""
    return tuple(int(part) for part in release[1:].split("-")[0].split("+")[0].split("."))


def _upgrade_change(have, want):
    """What moving a gateway from `have` to `want` is: "upgrade", "downgrade", "same" (the same release) or
    "suffix" (the same three numbers under another build: no version change this phase can prove)."""
    if have == want:
        return "same"
    old, new = _upgrade_numbers(have), _upgrade_numbers(want)
    if old == new:
        return "suffix"
    return "downgrade" if new < old else "upgrade"


def _upgrade_spec(value):
    """The upgrade input, parsed and bounded, with nothing read from a portal or a gateway: {"sites": [{name, from, to,
    change}], "downgrade": bool, "keep": bool}. Every site is exactly {name, from, to}; a name is a plain gateway name
    (which lease it belongs to is the phase's own check); a release is _UPGRADE_RELEASE; no site is named twice; a move
    to an older release needs downgrade: true. Only keep: true allows from == to, a repair of a mismatched host."""
    if set(value) - {"sites", "downgrade", "keep"} or "sites" not in value:
        raise ValueError("ILAI_REPRO_UPGRADE is not a JSON object of sites, downgrade and keep")
    raw = value["sites"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= UPGRADE_SITES:
        raise ValueError("an upgrade names 1 to %d sites" % UPGRADE_SITES)
    downgrade = value.get("downgrade", False)
    if type(downgrade) is not bool:
        raise ValueError("downgrade is true or false")
    keep = value.get("keep", False)
    if type(keep) is not bool:
        raise ValueError("keep is true or false")
    sites, seen = [], set()
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"name", "from", "to"}:
            raise ValueError("a site is {name, from and to} and nothing else")
        name, have, want = entry["name"], entry["from"], entry["to"]
        if not isinstance(name, str) or not CAPTURE_JOB.fullmatch(name):
            raise ValueError("a site's name is a plain gateway name")
        if name in seen:
            raise ValueError("the upgrade names a site twice")
        seen.add(name)
        for release in (have, want):
            if not isinstance(release, str) or not _UPGRADE_RELEASE.fullmatch(release):
                raise ValueError("%s: a site's release is not a release (R<major>.<minor>.<patch>)" % _private_log_arg(name))
        change = _upgrade_change(have, want)
        if change == "same" and not keep:
            raise ValueError("%s: its from and its to are the same release" % _private_log_arg(name))
        if change == "suffix":
            raise ValueError("%s: its from and its to are the same release with another suffix, which this phase cannot "
                             "prove" % _private_log_arg(name))
        if change == "downgrade" and not downgrade:
            raise ValueError("%s: a downgrade to %s needs downgrade: true" % (_private_log_arg(name), want))
        sites.append({"name": name, "from": have, "to": want, "change": change})
    return {"sites": sites, "downgrade": downgrade, "keep": keep}


def _upgrade_groups(sites, key):
    """The sites by their release (`key`: "to" for an upgrade, "from" for a restore): each group's sites in name
    order, and the groups in the releases' own order (the numbers, then the release's text) -- the plan's fixed order,
    never the input's."""
    grouped = {}
    for site in sites:
        grouped.setdefault(site[key], []).append(site["name"])
    return [{key: release, "sites": sorted(grouped[release])}
            for release in sorted(grouped, key=lambda release: (_upgrade_numbers(release), release))]


def _upgrade_plan(spec):
    """The plan `--check-upgrade` prints, and the one the phase journals: the groups in the order they are sent, and
    each site's own move."""
    return {"downgrade": spec["downgrade"], "groups": _upgrade_groups(spec["sites"], "to"),
            "sites": [{"name": site["name"], "from": site["from"], "to": site["to"], "change": site["change"]}
                      for site in spec["sites"]]}


def _upgrade_release(gateway, deadline=None):
    """What a gateway runs, as Lab judges an upgrade by it: its infhostd's own version and the release its software
    manifest names, both read on the gateway over the runner's verified SSH path. A read that is not a release, or a
    manifest that is no object with a version, is "" for that member: no release, never a guess.

    (NEW P1) `deadline` is the caller's absolute bound (time.monotonic()), and it bounds the PROOF, not only the read's
    start: a reply received just before it can cross it during the session's teardown or this parse, and a reading that
    completed after it proves nothing about the gateway. It is then no reading at all (the refusal `_upgrade_read`
    turns into an empty one), never a proof the phase accepted after the wait it promised."""
    with _gateway_commands(gateway, deadline=deadline) as connection:
        version = _private_root(connection, SNAPSHOT["infhostd"][0], 30)
        text = _private_root(connection, SNAPSHOT["manifest"][0], 30)
    reading = {"infhostd": _upgrade_version(version), "manifest": _upgrade_manifest(text)}
    if deadline is not None and time.monotonic() >= deadline:
        raise _RunnerRefusal("UPGRADE_UNPROVED", "its own read completed after the phase's deadline")
    return reading


def _upgrade_version(text):
    """A gateway's infhostd version, parsed strictly: the read's ONE line that is a version, and that line a release.
    Two version lines are two releases and no reading (the last one is no proof of either), and so is a read with
    none: a version the gateway did not print is never assumed. Only line ENDINGS are normalised (a CRLF is one
    ending): a bare carriage return is a line's end too, so a version text is never glued across two lines."""
    found = [line.strip() for line in str(text or "").replace("\r\n", "\n").splitlines()
             if re.fullmatch(_INFHOSTD_VERSION, line.strip())]
    if len(found) != 1 or not _UPGRADE_RELEASE.fullmatch(found[0]):
        return ""
    return found[0]


def _upgrade_manifest(text):
    """A gateway's software manifest, parsed strictly: ONE JSON object with no member twice anywhere and ONE
    `manifest_ver` that is a release. A duplicate member (the last one wins in a lenient parse) and two versions are
    no reading at all, and so is a document that holds a non-JSON constant."""
    def once(items):
        seen = set()
        for key, _ in items:
            if key in seen:
                raise ValueError("the manifest holds a member twice")
            seen.add(key)
        return dict(items)

    try:
        value = json.loads(text, object_pairs_hook=once, parse_constant=_upgrade_constant)
    except (ValueError, RecursionError, TypeError):
        return ""
    named = value.get("manifest_ver") if isinstance(value, dict) else None
    named = named.strip() if isinstance(named, str) else ""
    return named if _UPGRADE_RELEASE.fullmatch(named) else ""


def _upgrade_valid(reading):
    """Whether a gateway's own reads are a reading this phase may decide on: BOTH of them a release. A gateway whose
    two reads disagree (an upgrade in flight) is still a reading; a member that is no release is no reading at all."""
    return bool(reading["infhostd"]) and bool(reading["manifest"])


def _upgrade_agrees(reading):
    """Whether a gateway's own two reads agree on exactly ONE release: a gateway whose infhostd and manifest name two
    releases (an upgrade in flight) is no settlement, in either phase."""
    return bool(reading["infhostd"]) and reading["infhostd"] == reading["manifest"]


def _upgrade_foreign(reading, want, own):
    """The first release a restore's readings name that is neither of this site's own two (`own`: its `from` and its
    `to`), or "" when they name only its own. A gateway on a THIRD release is not this job's change to undo, and no
    reading of it authorizes a send: the site is `unknown`, and the lease is quarantined."""
    for release in (reading["infhostd"], reading["manifest"], want):
        if release and release not in own:
            return release
    return ""


def _upgrade_on(reading, release):
    """Whether a gateway's own reads say `release`: BOTH of them, as Lab requires of an upgraded gateway."""
    return reading["infhostd"] == release and reading["manifest"] == release


def _upgrade_read(gateways, names, deadline=None):
    """{name: {infhostd, manifest}}, or {name: {infhostd: "", manifest: "", error: why}} for a gateway whose own
    reads did not complete: a read that failed is no release, never an assumed one. A stop is not a read that did not
    complete (an InterruptedError is an OSError): it ends the phase, so the job's quarantine stays what it is.

    (NEW P1) `deadline` is the CALLER's own absolute bound (time.monotonic()), and no read outlives it: a poll's last
    read, starting just before its wait is over, gets what is left of it and never a fresh 60 s budget."""
    readings, end = {}, time.monotonic() + 60
    if deadline is not None:
        end = min(end, deadline)
    for name in names:
        try:
            readings[name] = _upgrade_release(gateways[name], deadline=end)
        except (InterruptedError, KeyboardInterrupt, SystemExit):
            raise
        except (ValueError, OSError, _RunnerRefusal) as error:
            readings[name] = {"infhostd": "", "manifest": "", "error": _scrub(_private_error_message(error))}
    return readings


def _await_upgrade(gateways, names, release, wait=None):
    """These gateways' last readings: polled at the engine's own delivery interval until every one of them says
    `release` (as _upgrade_on reads it) or `wait` s (default UPGRADE_WAIT) is over. What each one says is the caller's
    own verdict on the readings: this function decides nothing. The bound is absolute: every read of the poll is given
    the poll's own deadline (R:9615-9641), so a read starting near its end never extends it."""
    engine = _portal_engine()
    deadline = time.monotonic() + (UPGRADE_WAIT if wait is None else wait)
    while True:
        readings = _upgrade_read(gateways, names, deadline)
        late = [name for name in names if not _upgrade_on(readings[name], release)]
        if not late or time.monotonic() + engine.DELIVERY_POLL > deadline:
            return readings
        time.sleep(engine.DELIVERY_POLL)


def _upgrade_items(api, path, params=None):
    """Every object of a REST v2 list on the tenant, through the engine's own client (engine.list_pages). A list the
    portal did not answer completely is no list: refused, nothing sent."""
    engine = _portal_engine()

    def read(query):
        reply = api.read(path, query)
        if reply.error is not None:
            raise engine.NoAnswer("the portal list did not answer", reply.error)
        return reply.status, reply.data

    try:
        return engine.list_pages(read, path, params)
    except engine.NoAnswer as error:
        raise _RunnerRefusal("UPGRADE_PRECONDITION", "the tenant's %s list could not be read: %s; not upgrading"
                                                     % (_private_log_arg(path), error.reason)) from None


def _upgrade_ident(value):
    """A portal id (a tenant's, a site's): 24 lowercase hex characters, and nothing else is one."""
    return isinstance(value, str) and bool(_UPGRADE_ID.fullmatch(value))


def _upgrade_manifest_url(value):
    """Whether a catalog row's manifest is a URL this phase sends: https, a host of at least two labels, a path of
    plain segments ending in .json, and no credentials, query or fragment in it."""
    if not isinstance(value, str) or not 1 <= len(value) <= 2000 or not value.startswith("https://"):
        return False
    if "@" in value or "?" in value or "#" in value:
        return False
    host, slash, path = value[len("https://"):].partition("/")
    if not slash or not _UPGRADE_HOST.fullmatch(host) or not _UPGRADE_PATH.fullmatch("/" + path):
        return False
    segments = path.split("/")
    return (all(segment not in (".", "..") for segment in segments)
            and segments[-1].endswith(".json") and len(segments[-1]) > len(".json"))


def _upgrade_desired(row):
    """The release the portal ITSELF has for a gateway: its desired dcfg_general.dcfg_sw_version (the REST v2
    object's device_config_raw, as QE's get_device_configs reads it), or "" when it is not a release. It is the only
    read-only evidence the portal gives of a delivery it still holds."""
    raw = row.get("device_config_raw")
    general = raw.get("dcfg_general") if isinstance(raw, dict) else None
    want = general.get("dcfg_sw_version") if isinstance(general, dict) else None
    return want if isinstance(want, str) and _UPGRADE_RELEASE.fullmatch(want) else ""


def _upgrade_desired_manifest(row):
    """The manifest URL the portal ITSELF holds for a gateway's desired release (dcfg_general.dcfg_sw_manifest_url), or ""
    when it holds none. It is never recorded -- the release is, and the tenant resolves the manifest -- so what a record
    pins is its DIGEST (`_upgrade_manifest_identity`): the identity of the delivery the phase is about to overwrite is
    then provable without publishing a URL.

    (NEW P0) A nonempty value this phase cannot read as one URL (over the length bound, or no string at all) is None, not
    "": ABSENT is "the portal holds none, so there is nothing to compare", and reading an unreadable delivery as absent
    turns the baseline comparison off for that site for good."""
    raw = row.get("device_config_raw")
    general = raw.get("dcfg_general") if isinstance(raw, dict) else None
    value = general.get("dcfg_sw_manifest_url") if isinstance(general, dict) else None
    if value is None or value == "":
        return ""
    return value if isinstance(value, str) and len(value) <= 2000 else None


def _upgrade_manifest_identity(url):
    """What an upgrade receipt pins of the portal's own manifest URL for a site's desired release ("" when it held none)."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest() if url else ""


def _upgrade_baseline_held(manifest, baseline):
    """(b) Whether the portal's OWN manifest for a site's desired release is the delivery the upgrade's receipt pinned
    (`baseline`: the identity of the portal's manifest URL when the upgrade took the site over; "" when it held none,
    and then there is nothing to compare). A site is settled on its `from` only when the delivery the portal holds for
    it is that same one: another manifest is another delivery, and calling the site restored would report somebody
    else's queued move as this job's own. This is the comparison with the RECEIPT's pinned baseline -- the state the
    restore settles a site on and the state its last proof requires -- never with what a phase read at its preflight:
    that one is `_upgrade_delivery_same`.

    (NEW P0) `manifest` None is an UNREADABLE delivery (`_upgrade_desired_manifest`), which is held by nobody: it proves
    no delivery absent, so it is never the one a record pinned."""
    if manifest is None:
        return False
    return not baseline or _upgrade_manifest_identity(manifest) == baseline


def _upgrade_delivery_same(manifest, preflight):
    """(NEW P0) Whether the portal's OWN manifest for a site's desired release, read FRESH, is EXACTLY the delivery the
    phase itself read at its preflight (`preflight`: that read's own value -- "" when the portal held none, None when it
    held one the phase cannot read). Absence is compared too: a manifest that APPEARED where the preflight read none is
    another delivery, and a send would write this phase's delivery over a move it did not queue; so is one that
    vanished. An unreadable read on either side is no delivery this phase can compare, so it is never the same one."""
    if manifest is None or preflight is None:
        return False
    return _upgrade_manifest_identity(manifest) == _upgrade_manifest_identity(preflight)


def _upgrade_sites(api, names):
    """{name: {"id", "want", "manifest"}} for these gateways, from the tenant's own gateway list: each named once, its id
    a portal id, and no two names one id (two gateways of the portal are two sites). `want` is the release the portal
    itself has for it, and `manifest` the manifest URL that release was delivered with ("" when the portal holds none,
    and None when it holds one this phase cannot read: an unreadable delivery is not an absent one).
    A list the portal did not answer completely is no list: refused, nothing sent."""
    found, ids, rows = {}, {}, _upgrade_items(api, "/v2/gateways")
    for row in rows:
        name = row.get("name")
        if name not in names:
            continue
        if name in found:
            raise _RunnerRefusal("UPGRADE_PRECONDITION",
                                 "the tenant lists %s twice; not upgrading" % _private_log_arg(name))
        if not _upgrade_ident(row.get("id")):
            raise _RunnerRefusal("UPGRADE_PRECONDITION",
                                 "the tenant's %s has no id; not upgrading" % _private_log_arg(name))
        if row["id"] in ids:
            raise _RunnerRefusal("UPGRADE_PRECONDITION", "the tenant gives %s and %s one id; not upgrading" % (
                _private_log_arg(ids[row["id"]]), _private_log_arg(name)))
        ids[row["id"]] = name
        found[name] = {"id": row["id"], "want": _upgrade_desired(row),
                       "manifest": _upgrade_desired_manifest(row)}
    missing = sorted(name for name in names if name not in found)
    if missing:
        raise _RunnerRefusal("UPGRADE_PRECONDITION",
                             "the tenant does not list %s; not upgrading" % _private_log_arg(", ".join(missing)))
    return found


def _upgrade_catalog_name(name):
    """A catalog row's display name with QE's own normalisation and nothing more: ONE leading `R`. QE's
    `displayname.strip('R')` strips BOTH ends, so `R7.0.151-b` and `R7.0.151-bR` would fold into one release and a
    target could be sent another release's manifest; a build suffix is part of the release."""
    return name[1:] if name.startswith("R") else name


def _upgrade_manifests(api, releases):
    """{release: the manifest URL the tenant lists for it}: a release the tenant does not list EXACTLY ONCE, or lists
    with a manifest that is no plain https URL, is refused before anything is sent (the portal takes the manifest with
    the version). Two rows whose display names normalise to one release are ambiguous, and this phase sends neither,
    and so are two releases of the line that would resolve to one row (the mapping is injective over the line). The
    URL is sent and never recorded."""
    rows = {}
    for row in _upgrade_items(api, "/v2/software-versions"):
        name = row.get("name") if isinstance(row.get("name"), str) else row.get("version")
        if isinstance(name, str):
            rows.setdefault(_upgrade_catalog_name(name), []).append(row)
    found, keys = {}, {}
    for release in releases:
        key = _upgrade_catalog_name(release)
        if key in keys:
            raise _RunnerRefusal("UPGRADE_PRECONDITION", "%s and %s name one catalog release (%s); not upgrading" % (
                _private_log_arg(keys[key]), _private_log_arg(release), _private_log_arg(key)))
        keys[key] = release
        matches = rows.get(key, [])
        if len(matches) > 1:
            raise _RunnerRefusal("UPGRADE_PRECONDITION", "%s is ambiguous: the tenant lists %d software versions for "
                                                         "it; not upgrading" % (_private_log_arg(release), len(matches)))
        url = matches[0].get("manifest_url") if matches else None
        if not _upgrade_manifest_url(url):
            raise _RunnerRefusal("UPGRADE_PRECONDITION", "%s is not a software version the tenant lists with a plain "
                                                         "https manifest; not upgrading" % _private_log_arg(release))
        found[release] = url
    return found


def _upgrade_baseline_manifests(rows, urls):
    """(b) The manifest the PORTAL itself held for a site's desired release is the delivery a rollback has to be able to
    write back: the tenant's own catalog for that same release must be that same manifest, or the restore would write
    ANOTHER one and still report RESTORED. Compared on the identity the record pins -- the SHA-256 of the URL, never the
    URL -- and a site whose portal held no manifest has nothing to compare.

    `rows`: [(name, the release to write back, the identity the receipt pinned)]. Checked before the upgrade's first
    send, and again before the restore's (where the tenant's catalog is read afresh)."""
    changed = sorted(name for name, release, baseline in rows
                     if baseline and _upgrade_manifest_identity(urls[release]) != baseline)
    if changed:
        raise _RunnerRefusal("UPGRADE_BASELINE",
                             "the tenant's catalog manifest for the release %s is not the one the portal itself held for "
                             "%s, so writing it back is not the delivery this phase takes over; nothing was sent" % (
                                 _private_log_arg(", ".join(sorted({release for name, release, _ in rows
                                                                    if name in changed}))),
                                 _private_log_arg(", ".join(changed))))


def _upgrade_send(api, ids, release, url):
    """ONE GraphQL v3 updateGateways (the portal's own bulk gateway update): these site ids, this release, its manifest.
    Exactly one request, never repeated. Its answer is the portal's AGGREGATE success count: when it equals the number
    dispatched, `acked` is the dispatched set (evidence and never the proof -- the gateways' own reads are); a different
    count is `why: "count"` with no per-site acknowledgement, because a count cannot say WHICH sites moved. The
    resolver reports a per-site failure as GraphQL errors AND its count, so a short count is still `count`; errors with a
    full count are `unknown` and never acknowledged. Any other non-200 answer, a malformed answer and a transport
    failure are `unknown` (nothing the portal says is copied into a record). The group's `sent` is the phase's own
    journal of the dispatch, and no answer of the portal's changes it."""
    reply = api.upgrade(ids, release, url)
    if reply.error == "graphql":
        # (the resolver's own per-site failure: errors AND its aggregate count. A short count is evidence; a full count
        # beside errors is never an acknowledgement.)
        if type(reply.data) is int and reply.data != len(ids):
            return {"why": "count", "acked": []}
        return {"why": "unknown", "acked": []}
    if reply.error is not None:
        return {"why": "unknown" if reply.error in ("malformed", "answer") else reply.error, "acked": []}
    if reply.status != 200:
        # (an HTTP error's body is no answer of the upgrade's, whatever JSON it happens to hold)
        return {"why": "unknown", "acked": []}
    if type(reply.data) is not int:
        return {"why": "unknown", "acked": []}
    if reply.data != len(ids):
        return {"why": "count", "acked": []}
    return {"why": "", "acked": list(ids)}


def _upgrade_unknown(up, result, why, readings=None):
    """(NEW P0) An unknown state, PERSISTED BEFORE the refusal that reports it: the affected site rows say `unknown`
    (with the fresh reading, when this group took one), the lease is quarantined, and the receipt is written -- so the
    error epilogue's own write publishes a receipt that already says the lease is not unconflicted. `why`: {name: the
    reason}, which is the refusal's own message."""
    up["quarantined"] = True
    result["outcome"] = "BLOCKED"
    for row in up["sites"]:
        if row["name"] in why:
            if readings is not None:
                row["proof"] = readings[row["name"]]
            row["state"] = "unknown"
    _write(result)


def _upgrade_group_sites(api, names, up, result):
    """(NEW P0) A group's own list recheck, with a FAILURE PERSISTED as the unknown state it is before the refusal: two
    503s, or a list the site is gone from, raise inside `_upgrade_sites`, and the receipt on disk -- journalled
    unconflicted, because nothing has been sent yet for the first group -- would otherwise be published by the error
    epilogue as `quarantined: false` while the tenant's own gateway list could not be read at all."""
    try:
        return _upgrade_sites(api, names)
    except _RunnerRefusal:
        _upgrade_unknown(up, result, {name: "the tenant's gateway list could not be read again" for name in names})
        raise


def _upgrade_group_baseline(api, gateways, spec, sites, group, up, result):
    """N2: one group's own baseline, read AGAIN immediately before its send. The preflight's reads are minutes old by
    the time a later group is dispatched, and what it read then is what authorizes the send: the portal's site id (a
    replacement site under a new id is another site), the portal's desired release (KNOWN and still the site's `from`,
    as (b) requires before any send), the DELIVERY the portal holds for that release (compared with what THIS phase's
    preflight read, ABSENCE included: the same release under another manifest, or a manifest that appeared where the
    preflight read none, is somebody else's queued move) and the gateways' own reads (still `from`). A
    reading on a THIRD release -- neither the site's `from` nor the group's `to` -- is an unknown state: the site is
    `unknown`, the lease is quarantined, and nothing is sent for the group."""
    names = group["sites"]
    mine = {site["name"]: site for site in spec["sites"] if site["name"] in names}
    fresh = _upgrade_group_sites(api, names, up, result)
    replaced = sorted(name for name in names if fresh[name]["id"] != sites[name]["id"])
    if replaced:
        # ((NEW P0) a replaced site is an unknown state: persisted, quarantined, BEFORE the refusal)
        _upgrade_unknown(up, result, {name: "it is not the portal site this phase planned to move" for name in replaced})
        raise _RunnerRefusal("UPGRADE_SITE_ATTESTATION",
                             "%s is not the portal site this phase planned to move; nothing was sent for it"
                             % _private_log_arg(", ".join(replaced)))
    off = sorted(name for name in names if fresh[name]["want"] != mine[name]["from"])
    if off:
        # ((NEW P0) the portal's own record of the site moved under this group: a THIRD desired release is an unknown
        # state, persisted and quarantined before the refusal -- never a plan that reads as unconflicted)
        _upgrade_unknown(up, result, {name: "the portal's desired release for it is not its from" for name in off})
        raise _RunnerRefusal("UPGRADE_BASELINE",
                             "the portal's desired release for %s is not its from (%s); nothing was sent for it" % (
                                 _private_log_arg(", ".join(off)),
                                 ", ".join("%s: %s" % (name, fresh[name]["want"] or "not known") for name in off)))
    moved = sorted(name for name in names
                   if not _upgrade_delivery_same(fresh[name]["manifest"], sites[name]["manifest"]))
    if moved:
        # ((NEW P0) the SAME release under another delivery: the portal's own delivery for the site moved under this
        # group (another manifest, or one that appeared where the preflight read none), and sending the plan's manifest
        # would write over a move this job did not queue -- persisted and quarantined before the refusal, as the third
        # release above)
        _upgrade_unknown(up, result, {name: "the delivery the portal holds for it is not the one this phase read"
                                      for name in moved})
        raise _RunnerRefusal("UPGRADE_BASELINE",
                             "the delivery the portal holds for %s is not the one this phase read at its preflight (the "
                             "same release, another delivery); nothing was sent for it" % _private_log_arg(", ".join(moved)))
    readings = _upgrade_read(gateways, names)
    unknown = {}
    for name in names:
        foreign = _upgrade_foreign(readings[name], fresh[name]["want"], (mine[name]["from"], group["to"]))
        if spec["keep"]:
            # A one-way repair accepts any READABLE infhostd, but the manifest and the portal's desired release must
            # still be the recorded from; a different delivery or an unreadable reading is never overwritten.
            if not _upgrade_valid(readings[name]) or readings[name]["manifest"] != mine[name]["from"]:
                unknown[name] = "its manifest is not its from, or its own release could not be read"
            else:
                # The host is an independent reading: a newer one still needs downgrade consent, and a suffix-only
                # move is never one this phase can prove. Check again HERE, immediately before this group's send.
                host_change = _upgrade_change(readings[name]["infhostd"], group["to"])
                if host_change == "suffix":
                    unknown[name] = "its infhostd is the same release with another suffix, which this phase cannot prove"
                elif host_change == "downgrade" and not spec["downgrade"]:
                    unknown[name] = "its infhostd is newer than this group's to; a downgrade needs downgrade: true"
        elif foreign:
            unknown[name] = "it is on %s, which is neither its from nor this group's to" % foreign
        elif not _upgrade_on(readings[name], mine[name]["from"]):
            unknown[name] = "it is not on its from any more (%s)" % (readings[name]["infhostd"] or "not read")
    if unknown:
        _upgrade_unknown(up, result, unknown, readings)
        raise _ManagedConflict("UPGRADE_UNPROVED", "%s; nothing is sent for it" % "; ".join(
            "%s: %s" % (name, why) for name, why in sorted(unknown.items())))


def _restore_group_baseline(api, gateways, rows, sites, group, up, result):
    """N2 (the restore's half): one rollback group's own baseline, read AGAIN immediately before it is journalled and
    sent. The preflight's reads are minutes old by the time a later group is dispatched (an earlier group polls for up to
    UPGRADE_WAIT), and what it read then is what authorizes the send: the portal's site id (a replacement site under a
    new id is another site), the portal's desired release, the DELIVERY the portal holds for that release (compared with
    what THIS phase's preflight read, absence included) and the gateways' own reads. A reading on a THIRD release --
    neither the site's `from` nor the upgrade's `to`, on either of them -- is an unknown state: the site is `unknown`,
    the lease is quarantined, and nothing is sent for the group.

    (NEW P0) The delivery is compared with the one THIS PHASE's preflight read (`sites`, its own read of the tenant),
    never with the delivery the upgrade's receipt pinned: the portal's own delivery FOLLOWS the release its mutation
    sends, so after a normal round trip the live intent is the upgrade's `to` and its manifest -- and comparing it with
    the original `from` delivery refused the inverse of every normal round trip and left the gateway upgraded. The
    receipt's `baseline` is what validates the rollback CATALOG and the state the restore proves at the end.

    (NEW P0) And what is compared is the PAIR -- the portal's desired release AND the delivery it holds for it -- exactly
    as this phase's preflight read it, absence included: a desired release that moved from the site's `from` to its `to`
    between the preflight and this group's dispatch is a change inside the site's OWN two releases, which the delivery
    comparison cannot see, and the rollback would write this restore's release over an intent it never read."""
    names = group["sites"]
    mine = {row["name"]: row for row in rows if row["name"] in names}
    fresh = _upgrade_group_sites(api, names, up, result)
    replaced = sorted(name for name in names if fresh[name]["id"] != mine[name]["id"])
    if replaced:
        # ((NEW P0) the same here: a replaced site is unknown, quarantined and persisted before the refusal)
        _upgrade_unknown(up, result, {name: "it is not the portal site this receipt recorded" for name in replaced})
        raise _RunnerRefusal("WRITE_UNVERIFIED",
                             "%s is not the portal site this receipt recorded; nothing was sent for it"
                             % _private_log_arg(", ".join(replaced)))
    moved = sorted(name for name in names
                   if not _upgrade_delivery_same(fresh[name]["manifest"], sites[name]["manifest"]))
    if moved:
        # ((NEW P0) the same release under another manifest: a rollback would write this restore's delivery back over a
        # move this job did not queue, and report the site restored -- persisted and quarantined before the refusal)
        _upgrade_unknown(up, result, {name: "the delivery the portal holds for it is not the one this restore read"
                                      for name in moved})
        raise _ManagedConflict("UPGRADE_UNPROVED",
                               "the delivery the portal holds for %s is not the one this restore read (the same "
                               "release, another manifest); nothing is sent for it" % _private_log_arg(", ".join(moved)))
    pair = sorted(name for name in names if fresh[name]["want"] != sites[name]["want"])
    if pair:
        # ((NEW P0) the portal's own PAIR moved: its desired release is no longer the one this restore's preflight read,
        # and it moved INSIDE the site's own two releases -- so the delivery comparison above cannot see it, and a
        # rollback would write this restore's release over an intent this phase never read. Persisted and quarantined
        # before the refusal, exactly as a third release and another delivery are)
        _upgrade_unknown(up, result, {name: "the portal's desired release for it is not the one this restore read"
                                      for name in pair})
        raise _ManagedConflict("UPGRADE_UNPROVED",
                               "the portal's desired release for %s is not the one this restore read at its preflight "
                               "(%s); nothing is sent for it" % (
                                   _private_log_arg(", ".join(pair)),
                                   ", ".join("%s: %s" % (name, fresh[name]["want"] or "not known") for name in pair)))
    readings = _upgrade_read(gateways, names)
    unknown = {}
    for name in names:
        own = (mine[name]["from"], mine[name]["to"])
        foreign = _upgrade_foreign(readings[name], "", own)
        want = fresh[name]["want"]
        if foreign:
            unknown[name] = "it is on %s, which is neither its from nor the upgrade's to" % foreign
        elif not _upgrade_valid(readings[name]):
            unknown[name] = "its own release could not be read"
        elif not _upgrade_agrees(readings[name]):
            unknown[name] = "its own two reads do not agree on one release"
        elif want and want not in own:
            unknown[name] = "the portal's desired release for it is %s, which is neither" % want
    if unknown:
        _upgrade_unknown(up, result, unknown, readings)
        raise _ManagedConflict("UPGRADE_UNPROVED", "%s; nothing is sent for it" % "; ".join(
            "%s: %s" % (name, why) for name, why in sorted(unknown.items())))


def _upgrade_screen(up):
    """The secret screen, over the upgrade receipt before it is written: the engine's own (engine.scan: every spelling
    of every secret this phase pinned, a short one as a whole token only, so a gateway name is never mistaken for one)
    AND the runner's own loaded credentials (_private_known_secrets), which cover a QE token or a phase input the engine
    never registered. A receipt that carries one refuses as a whole: a masked receipt would be no evidence, and no
    secret may be in a record."""
    engine = _portal_engine()
    text = json.dumps(up, sort_keys=True, ensure_ascii=False, default=repr)
    # (the engine's own screen covers the portal tokens it registered; the runner's covers EVERY credential it loaded --
    # a QE token or a phase input's value that the engine never registered is a secret of the receipt too -- and it reads
    # the RAW values first: a credential the serializer would escape is invisible in the text)
    if engine.scan(text) or not _private_raw_screened(up) or _private_known_secrets(text) != text:
        raise _RunnerRefusal("SECRET_MANAGED_OPERAND", "an upgrade receipt field contains a loaded credential")


def _upgrade_tenant(api, result, what):
    """The lease's own tenant, pinned; the served-tenant guard, unchanged (`yes` refuses, `unknown` proceeds with the
    engine's own notice); and the notice kept in the phase's receipt. Returns the tenant id."""
    engine = _portal_engine()
    try:
        tenant = engine.pin_tenant(_portal_host(), api)
    except engine.Refusal as error:
        raise _portal_error(None, error) from None
    if not _upgrade_ident(tenant):
        raise _RunnerRefusal("UPGRADE_PRECONDITION", "the testbed's portal tenant did not answer with an id; nothing "
                                                      "was sent")
    served, why = engine.served_state(api)
    if served == "yes":
        raise _RunnerRefusal("UPGRADE_REFUSED", "another tenant serves the testbed's tenant, whose MTHubs fetch this "
                                                 "tenant's gateways, so %s would reach another tenant's gateway; "
                                                 "nothing was sent" % what)
    if served == "unknown":
        result.setdefault("upgrade", {}).setdefault("notices", []).append(
            "ILAI: served-tenant state not reported by the portal: %s; proceeding on the operator's decision that these "
            "testbeds are isolated" % why)
    return tenant


def _upgrade(testbed, result):
    """The upgrade phase: a named list of this lease's gateways, each to its own target release, one portal call per
    target release, then each site's own proof. A site not on its target at the bound is a half-upgraded gateway -- an
    unknown state -- so the phase is BLOCKED and the lease is quarantined, and nothing is ever retried silently."""
    engine = _portal_engine()
    _upgrade_unclaimed()  # (nothing of an earlier phase's claim survives into this one)
    lease, fence, job = _upgrade_fence()
    attested = _upgrade_attested()  # (Lab's tenant of this lease: the phase refuses without it, before a read)
    recorded = _upgrade_recorded_keys()  # (Lab's own host key record of the lease, or None when it gave none)
    recorded_ids = _upgrade_recorded_ids()  # (Lab's own site ids of the lease, or None when it gave none)
    _upgrade_once(result)  # (one dispatch per job, before a single read of a gateway)
    _upgrade_claim(lease, fence, job, "upgrade", "upgrade")  # (durable, and before anything is read for it)
    spec = _upgrade_spec(_upgrade_input())  # (the line's own shape: no read, and no receipt reserved for it)
    gateways = _upgrade_lease(testbed)
    names = [site["name"] for site in spec["sites"]]
    outside = sorted(name for name in names if name not in gateways)
    if outside:
        raise ValueError("%s is not a gateway of this lease" % _private_log_arg(", ".join(outside)))
    # ((NEW P0) the console guard, on the connection each of THEM will really use, before a single command is sent)
    _upgrade_endpoints({name: gateways[name] for name in names})
    _upgrade_reserve(result)  # (the output pair, O_EXCL, before the preflight: only the reserver may replace it)
    # ((NEW P0) Lab's recorded keys are this phase's PIN before the first session, not a comparison after the reads: an
    # endpoint that is not the gateway Lab recorded is refused at the key exchange, so nothing of it is read)
    _upgrade_keys_pin(recorded)
    # (every site is on the release Lab's own snapshot read of it, on BOTH of its own reads: a gateway somebody else
    # moved, or whose release cannot be read, is not one this phase moves. Read before anything is sent, and every
    # gateway read here must be the one Lab recorded the host keys of)
    before = _upgrade_read(gateways, names)
    _upgrade_keys_attested(recorded, names, gateways)
    moved = [site["name"] for site in spec["sites"] if (
        before[site["name"]]["manifest"] != site["from"] or not before[site["name"]]["infhostd"]
        if spec["keep"] else not _upgrade_on(before[site["name"]], site["from"]))]
    if moved:
        raise _RunnerRefusal("UPGRADE_PRECONDITION", "%s is not on its recorded from (%s); this phase moves only a "
                                                      "gateway it found there, and nothing was sent" % (
                                                          _private_log_arg(", ".join(sorted(moved))),
                                                          ", ".join("%s: infhostd %s, manifest %s" % (
                                                              name, before[name]["infhostd"] or "not read",
                                                              before[name]["manifest"] or "not read")
                                                                    for name in sorted(moved))))
    if spec["keep"]:
        # `from` is the manifest/portal baseline. The independently read host still governs downgrade consent and
        # suffix ambiguity; Lab normally decides this first, but the runner is its own fence for every direct caller.
        for site in spec["sites"]:
            host_change = _upgrade_change(before[site["name"]]["infhostd"], site["to"])
            if host_change == "suffix":
                raise _RunnerRefusal("UPGRADE_PRECONDITION",
                                     "%s: its infhostd is the same release with another suffix, which this phase cannot "
                                     "prove; nothing was sent" % _private_log_arg(site["name"]))
            if host_change == "downgrade" and not spec["downgrade"]:
                raise _RunnerRefusal("UPGRADE_PRECONDITION",
                                     "%s: its infhostd is newer than %s; a downgrade needs downgrade: true, and nothing "
                                     "was sent" % (_private_log_arg(site["name"]), site["to"]))
    api = engine.portal_api(_portal_host())
    tenant = _upgrade_tenant(api, result, "an upgrade of %s" % _private_log_arg(", ".join(sorted(names))))
    if tenant != attested:  # (the tenant QE's token map answers with is not Lab's lease: another tenant's site)
        raise _RunnerRefusal("UPGRADE_FENCE_REQUIRED",
                             "the portal's tenant is %s and the tenant Lab attested for this lease is %s; a gateway of "
                             "another tenant is not this lease's, and nothing was sent" % (tenant, attested))
    sites = _upgrade_sites(api, names)  # (the tenant's own gateways: one id per site, and what it wants for each)
    # (U1: the tenant's NAME for a gateway is no identity -- a replacement site under a new id is another site, and it is
    # the one a token map pointed at another tenant would answer with. Every id must be the one Lab recorded, and this is
    # checked before a single send)
    _upgrade_ids_attested(recorded_ids, {name: sites[name]["id"] for name in names})
    # (b: the portal's OWN desired release is the intent an upgrade overwrites. A gateway still on .145 whose portal
    # already wants .160 is a delivery somebody else queued: moving it to .151 would overwrite that intent, and the
    # restore would write .145 -- neither the state Lab found nor the one it asked for. So the desired release must be
    # KNOWN and be the site's `from`, and what the portal held is pinned in the record (its manifest's identity))
    off = sorted(site["name"] for site in spec["sites"] if sites[site["name"]]["want"] != site["from"])
    if off:
        raise _RunnerRefusal("UPGRADE_BASELINE",
                             "the portal's desired release for %s is not its from (%s); an upgrade would overwrite a "
                             "delivery this phase did not queue, and nothing was sent" % (
                                 _private_log_arg(", ".join(off)),
                                 ", ".join("%s: %s" % (name, sites[name]["want"] or "not known") for name in off)))
    # ((NEW P0) and the DELIVERY the portal holds for that desired release must be one this phase can read: a nonempty
    # value that is no URL of the bound is an unreadable delivery, never `the portal holds none` -- reading it as absent
    # would pin an empty baseline and turn the comparison off for that site for good)
    unreadable = sorted(site["name"] for site in spec["sites"] if sites[site["name"]]["manifest"] is None)
    if unreadable:
        raise _RunnerRefusal("UPGRADE_BASELINE",
                             "the manifest the portal holds for the desired release of %s is not one this phase can read; "
                             "an upgrade would overwrite a delivery it cannot compare, and nothing was sent"
                             % _private_log_arg(", ".join(unreadable)))
    groups = _upgrade_groups(spec["sites"], "to")
    # (Every release the line can still WRITE is preflighted in the tenant's catalog before the first send. An ordinary
    # change also needs each site's `from`, so a restore it could never make is refused here. A kept change has no
    # restore: its old release is a readable baseline, not a rollback source, and needs no catalog row.)
    urls = _upgrade_manifests(api, sorted({group["to"] for group in groups} |
                                          (set() if spec["keep"] else {site["from"] for site in spec["sites"]})))
    if not spec["keep"]:
        # ((b) and the catalog's manifest for each site's `from` must be the one the portal itself held for it: the
        # restore writes that manifest back, and another one would be no rollback of the delivery it takes over)
        _upgrade_baseline_manifests([(site["name"], site["from"],
                                      _upgrade_manifest_identity(sites[site["name"]]["manifest"]))
                                     for site in spec["sites"]], urls)
    # (the plan is durable before the first send, and the receipt is claimed exclusively: one dispatch per job)
    up = result["upgrade"] = {
        **result.get("upgrade", {}), "lease": lease, "fence": fence, "job": job, "tenant": tenant,
        "host": api.host, "downgrade": spec["downgrade"], "keep": spec["keep"], "restored": False,
        "quarantined": False,
        "sites": [{"name": site["name"], "from": site["from"], "to": site["to"], "state": "planned",
                   "sent": False, "proof": before[site["name"]],
                   "baseline": _upgrade_manifest_identity(sites[site["name"]]["manifest"])} for site in spec["sites"]],
        "groups": [{**group, "ids": [sites[name]["id"] for name in group["sites"]], "sent": False, "acked": [],
                    "why": ""} for group in groups],
    }
    result["outcome"] = "UPGRADING"
    _upgrade_screen(up)  # (the receipt through the runner's secret screen, before a byte of it is written)
    for group in up["groups"]:
        # (N2: the group's own baseline, read again immediately before its send: the preflight is minutes old by now)
        _upgrade_group_baseline(api, gateways, spec, sites, group, up, result)
        # (journalled as sent BEFORE the call: a phase killed inside it leaves a receipt the restore may act on, and
        # quarantined with it -- a delivery that may be in flight is an unknown state until a read proves it is not)
        group["sent"] = True
        for row in up["sites"]:
            if row["name"] in group["sites"]:
                row["state"], row["sent"] = "sent", True
        up["quarantined"] = True
        _write(result)
        group.update(_upgrade_send(api, group["ids"], group["to"], urls[group["to"]]))
        readings = _await_upgrade(gateways, group["sites"], group["to"])
        late = []
        for row in up["sites"]:
            if row["name"] in group["sites"]:
                row["proof"] = readings[row["name"]]
                row["state"] = "upgraded" if _upgrade_on(readings[row["name"]], group["to"]) else "sent"
                if row["state"] != "upgraded":
                    late.append(row["name"])
        if late:
            # (the failed proof and the quarantine in ONE write: a kill between two writes would leave a receipt that
            # looks unconflicted while a gateway is half upgraded)
            up["quarantined"] = True
            result["outcome"] = "BLOCKED"
            _write(result)
            raise _ManagedConflict(
                "UPGRADE_UNPROVED",
                "%s did not show %s within %d s (its own infhostd and manifest read %s); a half-upgraded gateway is an "
                "unknown state, and nothing is retried" % (
                    _private_log_arg(", ".join(sorted(late))), group["to"], UPGRADE_WAIT,
                    ", ".join("%s: %s" % (name, readings[name]["infhostd"] or "not read") for name in sorted(late))))
        _write(result)
    # (the last read of EVERY site, the earlier groups' included: UPGRADED only when every one of them says its target
    # now, and the quarantine of a send that may still be in flight is cleared only then)
    final = _upgrade_read(gateways, names)
    wrong = [row["name"] for row in up["sites"] if not _upgrade_on(final[row["name"]], row["to"])]
    for row in up["sites"]:
        row["proof"] = final[row["name"]]
        if row["name"] in wrong and row["state"] == "upgraded":
            # (a state update with its new proof, and `sent` kept: the receipt says `unknown`, never `upgraded` over a
            # reading that does not prove it -- its own restore must still be able to act on this receipt)
            row["state"] = "unknown"
    if wrong:
        up["quarantined"] = True
        result["outcome"] = "BLOCKED"
        _write(result)
        raise _ManagedConflict(
            "UPGRADE_UNPROVED",
            "%s does not show its own target on the last read (its own infhostd and manifest read %s); a half-upgraded "
            "gateway is an unknown state, and nothing is retried" % (
                _private_log_arg(", ".join(sorted(wrong))),
                ", ".join("%s: %s" % (name, final[name]["infhostd"] or "not read") for name in sorted(wrong))))
    up["quarantined"] = False
    result["outcome"] = "UPGRADED"
    result["ok"] = True
    _write(result)


def _upgrade_proof(proof):
    """Whether a receipt row's proof is the reading this runner writes: its two members (and, for a read that did not
    complete, the error it says), each a string, and neither member anything but "" or a release."""
    if not isinstance(proof, dict) or not {"infhostd", "manifest"} <= set(proof) <= {"infhostd", "manifest", "error"}:
        return False
    for member in ("infhostd", "manifest"):
        if not isinstance(proof[member], str) or (proof[member] and not _UPGRADE_RELEASE.fullmatch(proof[member])):
            return False
    return isinstance(proof.get("error", ""), str) and len(proof.get("error", "")) <= 400


def _upgrade_record(up, lease, fence, job):
    """An upgrade receipt's own claims, in ONE validator before a restore acts on it: this lease, fence, job, tenant
    and host; 1 to UPGRADE_SITES sites, each exactly {name, from, to, state, sent, proof} with `sent` its state's own and
    an `upgraded` site proved on its `to`; and every site in exactly one group, whose ids are portal ids -- one per site,
    the same everywhere, and the acknowledged ones from that group's own. Returns (the tenant, the rows with their site
    ids). A receipt that is not exactly that is no receipt."""
    def broken(why):
        return _RunnerRefusal("WRITE_UNVERIFIED", "%s; keep the lease quarantined" % why)

    if not isinstance(up, dict):
        raise broken("the receipt holds no upgrade of this lease, fence and job")
    if "keep" in up and type(up["keep"]) is not bool:
        raise broken("the receipt's keep is not true or false")
    sites, groups = up.get("sites"), up.get("groups")
    if (up.get("lease") != lease or up.get("fence") != fence or up.get("job") != job
            or not _upgrade_ident(up.get("tenant"))
            or not isinstance(up.get("host"), str) or not up["host"] or len(up["host"]) > 255
            or not isinstance(sites, list) or not 1 <= len(sites) <= UPGRADE_SITES
            or not isinstance(groups, list) or not groups):
        raise broken("no upgrade receipt of this lease, fence and job")
    rows = []
    for row in sites:
        if (not isinstance(row, dict) or set(row) != {"name", "from", "to", "state", "sent", "proof", "baseline"}
                or not isinstance(row.get("name"), str) or not CAPTURE_JOB.fullmatch(row["name"])
                or not isinstance(row.get("from"), str) or not _UPGRADE_RELEASE.fullmatch(row["from"])
                or not isinstance(row.get("to"), str) or not _UPGRADE_RELEASE.fullmatch(row["to"])
                or row.get("state") not in UPGRADE_STATES
                # ((NEW P1) `sent` is the journal of what THIS phase dispatched: false for a site it never sent -- a
                # `planned` one, and an `unknown` one (a later group whose baseline recheck refused, or whose own reads
                # were no reading) -- and true for every state a send leaves. A receipt this runner writes is always one
                # its own restore can act on, so this is the shape, not a state's name)
                or type(row.get("sent")) is not bool
                or (row["state"] == "planned" and row["sent"])
                or (row["state"] in ("sent", "upgraded", "restored") and not row["sent"])
                or not _upgrade_proof(row.get("proof"))
                or (row["state"] == "upgraded" and not _upgrade_on(row["proof"], row["to"]))
                or not isinstance(row.get("baseline"), str) or not (row["baseline"] == ""
                                                                    or _WRITE_SHA.fullmatch(row["baseline"]))):
            raise broken("the upgrade receipt's sites are not in the shape this runner writes")
        rows.append({"name": row["name"], "from": row["from"], "to": row["to"], "state": row["state"],
                     "sent": row["sent"], "baseline": row["baseline"]})
    if len({row["name"] for row in rows}) != len(rows):
        raise broken("the upgrade receipt names a site twice")
    by_name, ids, seen = {row["name"]: row for row in rows}, {}, set()
    for group in groups:
        if (not isinstance(group, dict) or set(group) != {"to", "sites", "ids", "sent", "acked", "why"}
                or not isinstance(group.get("to"), str) or not _UPGRADE_RELEASE.fullmatch(group["to"])
                or not isinstance(group.get("sites"), list) or not group["sites"]
                or not isinstance(group.get("ids"), list) or len(group["ids"]) != len(group["sites"])
                or type(group.get("sent")) is not bool
                or not isinstance(group.get("acked"), list) or not isinstance(group.get("why"), str)
                or len(group["why"]) > 40):
            raise broken("the upgrade receipt's groups are not in the shape this runner writes")
        for name, ident in zip(group["sites"], group["ids"]):
            if (not isinstance(name, str) or name in seen or name not in by_name or by_name[name]["to"] != group["to"]
                    or not _upgrade_ident(ident) or ident in ids.values()):
                raise broken("the upgrade receipt's groups and sites do not agree")
            seen.add(name)
            ids[name] = ident
        if not all(ident in group["ids"] or ident == "unknown" for ident in group["acked"]):
            raise broken("the upgrade receipt's acknowledged ids are not this group's ids")
        if any(by_name[name]["sent"] is not group["sent"] for name in group["sites"]):
            # (a group is sent as one: its own `sent` and every one of its sites' say the same thing)
            raise broken("the upgrade receipt's groups are not in the shape this runner writes: a group and its sites "
                         "disagree about what was sent")
    if seen != set(by_name):
        raise broken("the upgrade receipt's groups do not hold every site")
    return up["tenant"], [dict(row, id=ids[row["name"]]) for row in rows]


def _restore_upgrade(testbed, result):
    """`restore-upgrade`: every site of an upgrade's private receipt back to ITS OWN `from`, one portal call per `from`,
    each proved on its own gateway. A site already on its `from` is proved and nothing is sent for it; a site whose own
    release cannot be read, or whose restore cannot be proved, is `unknown`, and the lease is quarantined.

    (NEW P1) A refusal that COMPLETES the attempt is the attempt's end, whatever it refused for: it records that in its
    claim (`_upgrade_claim_finished`), so a corrected retry is a fresh attempt of the job instead of a replay of a phase
    that is over. An interrupted attempt (a stop, a kill) records nothing: nothing may be assumed about a phase that may
    still be running. What still keeps the job is the receipt itself -- a retry is permitted only over one that durably
    sent nothing."""
    try:
        _restore_upgrade_once(testbed, result)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop is no completed attempt: its claim keeps no last word, and the retry stays refused)
    except BaseException:
        # ((NEW P0) the last word never replaces the error being raised: a claim that cannot be written leaves the
        # attempt unfinished -- which keeps the retry refused -- and the phase reports its OWN failure)
        _upgrade_claim_finished()
        raise


def _restore_upgrade_once(testbed, result):
    """The restore itself, under `_restore_upgrade`'s own attempt: one dispatch per job, one claim, one receipt."""
    engine = _portal_engine()
    _upgrade_unclaimed()
    lease, fence, job = _upgrade_fence()
    attested = _upgrade_attested()  # (Lab's tenant of this lease: the receipt's tenant must be it, too)
    recorded = _upgrade_recorded_keys()  # (Lab's own host key record of the lease, or None when it gave none)
    recorded_ids = _upgrade_recorded_ids()  # (Lab's own site ids of the lease, or None when it gave none)
    path, out = os.environ.get("ILAI_REPRO_WRITE_SOURCE", ""), os.environ.get("ILAI_REPRO_OUT", "")
    if not REPAIR_PATH.fullmatch(path):
        raise ValueError("ILAI_REPRO_WRITE_SOURCE is not a plain receipt path")
    if out and {os.path.realpath(out), os.path.realpath(_private_recovery_path(out))} & {
            os.path.realpath(p) for p in (path, _private_recovery_path(path))}:
        raise _RunnerRefusal("MANAGED_WRITE_REPLAY", "a restore's output must not replace its source receipt")
    indexed = os.environ.get("ILAI_REPRO_WRITE_HASH", "")
    if not _WRITE_SHA.fullmatch(indexed):
        raise ValueError("a restore needs Lab's lowercase SHA-256 receipt hash")
    _upgrade_once(result)
    _upgrade_claim(lease, fence, job, "restore-upgrade", "restore")  # (before the source receipt is read)
    # (U7: the reservation is a PUBLICATION of its own -- the bytes Lab indexes when a restore dies before it has read
    # even its source -- so the lease is quarantined in it, before the receipt is reserved and not after the plan exists:
    # a receipt that says nothing must never read as "unconflicted")
    result["upgrade"] = {**result.get("upgrade", {}), "quarantined": True}
    _upgrade_reserve(result)  # (the output pair, O_EXCL, before the preflight: only the reserver may replace it)
    # (the source is the receipt Lab indexed: its own BYTES, as a portal restore verifies its own, the private record's
    # digest of those same bytes, and the private PAYLOAD's digest inside the public one -- a missing or changed public
    # receipt, or a sidecar whose from/to changed, is no source at all)
    try:
        raw = _private_read_record(path)
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise
    except (OSError, ValueError):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the receipt at the restore's source is not a private regular file "
                                                  "this phase can read; keep the lease quarantined") from None
    if hashlib.sha256(raw).hexdigest() != indexed:
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the receipt at the restore's source is not the one Lab indexed; keep "
                                                  "the lease quarantined")
    try:
        published = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the receipt at the restore's source is no JSON document; keep the "
                                                  "lease quarantined") from None
    pinned = published.get("upgrade") if isinstance(published, dict) else None
    pinned = pinned.get("private_sha256") if isinstance(pinned, dict) else None
    if not isinstance(pinned, str) or not _WRITE_SHA.fullmatch(pinned):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the receipt at the restore's source pins no digest of its private "
                                                  "payload; keep the lease quarantined")
    source = _private_read_recovery(path, "upgrade", indexed)
    if _upgrade_digest(source.get("upgrade") if isinstance(source.get("upgrade"), dict) else {},
                       source.get("host_keys")) != pinned:
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the private payload is not the one the indexed receipt names (it was "
                                                  "changed after the phase wrote it); keep the lease quarantined")
    tenant, rows = _upgrade_record(source.get("upgrade"), lease, fence, job)
    if source["upgrade"].get("keep") is True:
        raise _RunnerRefusal("UPGRADE_KEPT", "a kept change has no restore; keep the lease quarantined")
    gateways = _upgrade_lease(testbed)
    outside = sorted(row["name"] for row in rows if row["name"] not in gateways)
    if outside:
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the receipt records %s, which this lease does not hold; keep the lease "
                                                  "quarantined" % _private_log_arg(", ".join(outside)))
    # ((NEW P0) the console guard, on the connection each of them will really use, before the key preflight reads any)
    _upgrade_endpoints({row["name"]: gateways[row["name"]] for row in rows})
    # (each gateway's SSH identity is the one the upgrade read at its baseline: a re-created gateway is another one.
    # (NEW P0) Lab's own record and the source's are reconciled BEFORE the first session, and the pin is the keys BOTH
    # name: an unpinned upgrade records every key its own read NAMED, and a key only it learned is never installed. And
    # the comparison is the one a snapshot made -- the keys the endpoint PRESENTS (`compare_proved`) -- so a gateway
    # whose answer names a stale secondary `.pub` is not a changed gateway, and the session installs the pin's own
    # material only.)
    _private_ssh_phase["compare_proved"] = True
    _private_ssh_expect(dict(source, host_keys=_upgrade_keys_both(source, recorded, [row["name"] for row in rows])),
                        {row["name"]: gateways[row["name"]] for row in rows})
    api = engine.portal_api(_portal_host())
    if api.host != source["upgrade"]["host"]:
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the restore's portal is not the one this receipt recorded; keep the "
                                                  "lease quarantined")
    tenant_now = _upgrade_tenant(api, result, "a restore of %s" % _private_log_arg(", ".join(sorted(
        row["name"] for row in rows))))
    if tenant_now != tenant or tenant_now != attested:
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the restore's portal tenant is not the tenant this receipt recorded "
                                                  "and Lab attested (another tenant has gateways of these names); keep "
                                                  "the lease quarantined")
    sites = _upgrade_sites(api, [row["name"] for row in rows])
    changed = sorted(row["name"] for row in rows if sites[row["name"]]["id"] != row["id"])
    if changed:
        raise _RunnerRefusal("WRITE_UNVERIFIED", "%s is not the portal site this receipt recorded; keep the lease "
                                                  "quarantined" % _private_log_arg(", ".join(changed)))
    # (U1: and the sites Lab recorded for the lease, again: the ids the receipt holds are the ones the upgrade verified
    # against Lab's own record, and a restore acts on nothing else)
    _upgrade_ids_attested(recorded_ids, {row["name"]: row["id"] for row in rows})
    # (each site's own release is read before anything is sent. A site is SETTLED only when its own two reads agree on
    # ONE release AND the portal's desired release is known and is the same `from` -- an unknown desired release proves
    # no delivery absent, so it settles nothing. One the upgrade DID send is sent back (even when it reads its from,
    # while the portal still wants it moved, because that delivery may land afterwards); one the receipt never sent, one
    # whose reads are no reading, and one on a THIRD release -- neither its from nor the upgrade's to, so not this job's
    # change to undo -- is unknown, and nothing is sent for it)
    readings = _upgrade_read(gateways, [row["name"] for row in rows])
    # (F22: Lab's own host-key record, when it gives one, is read by the SAME function and held to the SAME rule as the
    # upgrade's -- what this restore's own sessions read must be exactly the lease's recorded keys -- so a receipt whose
    # gateways Lab's record does not describe is refused here, before anything is sent)
    _upgrade_keys_attested(recorded, [row["name"] for row in rows], gateways)
    settled, sending, held = [], [], {}
    for row in rows:
        name, reading = row["name"], readings[row["name"]]
        want = sites[name]["want"]
        foreign = _upgrade_foreign(reading, want, (row["from"], row["to"]))
        if not _upgrade_valid(reading):
            held[name] = "its own release could not be read"
        elif not _upgrade_agrees(reading):
            held[name] = "its own two reads do not agree on one release"
        elif foreign:
            held[name] = "it is on %s, which is neither its from nor the upgrade's to" % foreign
        elif _upgrade_on(reading, row["from"]) and want == row["from"]:
            # ((b) already on its from and the portal wants that from -- but a settled site is settled on the DELIVERY
            # too: a portal that now holds another manifest for the release is another delivery, and this receipt did
            # not take it over)
            if _upgrade_baseline_held(sites[name]["manifest"], row["baseline"]):
                settled.append(row)
            else:
                held[name] = "the delivery the portal holds for it is not the one this receipt took over"
        elif not row["sent"]:
            # ((NEW P1) what authorizes an inverse is that THIS job SENT the site, never what its state says: an upgrade
            # whose later group was never dispatched leaves its site `unknown` with `sent: false`, and a restore undoes no
            # change this job did not make -- whatever the row's state calls it)
            held[name] = ("the upgrade never sent it, and the portal's desired release for it is not known"
                          if _upgrade_on(reading, row["from"])
                          else "the upgrade never sent it, and it is not on its from (%s)" % reading["infhostd"])
        else:
            sending.append(row)
    groups = _upgrade_groups(sending, "from")
    up = result["upgrade"] = {
        **result.get("upgrade", {}), "lease": lease, "fence": fence, "job": job, "tenant": tenant,
        "host": api.host, "source_sha256": indexed, "restored": False,
        # (U7: a restore is quarantined from its FIRST publication and cleared only on its last proof, so a phase killed --
        # or refused by a read that does not answer -- after it leaves a receipt that says so, never one that looks
        # unconflicted while the restore is unproved)
        "quarantined": True,
        "downgrade": source["upgrade"].get("downgrade") is True,
        "sites": [{"name": row["name"], "from": row["from"], "to": row["to"],
                   "state": "unknown" if row["name"] in held else "restored" if row in settled else "planned",
                   "sent": False, "proof": readings[row["name"]], "baseline": row["baseline"]} for row in rows],
        "groups": [{**group, "ids": [sites[name]["id"] for name in group["sites"]], "sent": False, "acked": [],
                    "why": ""} for group in groups],
    }
    result["outcome"] = "RESTORING"
    _upgrade_screen(up)
    # ((NEW P1) the plan is durable BEFORE the checks below can refuse it and before the first send: every completed
    # refusal leaves a receipt that says `sent: false` for every site and every group, which is what a corrected retry
    # reads -- and a refusal cannot publish a plan that looks unconflicted either, since `quarantined` is already true)
    _write(result)
    urls = _upgrade_manifests(api, [group["from"] for group in groups]) if groups else {}
    if groups:
        # ((b) the same identity again, on the catalog this restore has just read: the manifest it is about to write back
        # must be the one the portal held when the upgrade took the site over)
        _upgrade_baseline_manifests([(row["name"], row["from"], row["baseline"]) for row in sending], urls)
        # (Lab's proof that the cancelled work has stopped, before ANY restore call, as undo-write requires it: a restore
        # sent beside a worker that is still moving gateways is no restore)
        _upgrade_stopped("restore call")
    if held:
        up["quarantined"] = True
        result["outcome"] = "BLOCKED"
        _write(result)
        # ((NEW P1) nothing of this attempt was sent, and this attempt is over: a fresh one may be taken later, over
        # exactly that receipt. (NEW P0) Its reason, when the last word cannot be written, is not this refusal's: the
        # phase reports its own, and the unfinished claim is what keeps the retry refused.)
        _upgrade_claim_finished()
        raise _ManagedConflict(
            "UPGRADE_UNPROVED",
            "%s; nothing is sent for it, and the restore is not proved" % "; ".join(
                "%s: %s" % (name, why) for name, why in sorted(held.items())))
    late, timed_out = {}, set()  # (a site whose own GROUP's proof timed out, kept apart: no later read clears it)
    for group in up["groups"]:
        # (N2: the group's own baseline, read AGAIN immediately before its send: an earlier group's poll is minutes long,
        # and a site that moved to a third release meanwhile is not this job's to move back)
        _restore_group_baseline(api, gateways, rows, sites, group, up, result)
        group["sent"] = True
        for row in up["sites"]:
            if row["name"] in group["sites"]:
                row["state"], row["sent"] = "sent", True
        up["quarantined"] = True  # (durable BEFORE the call, and before the next group is dispatched)
        _write(result)
        group.update(_upgrade_send(api, group["ids"], group["from"], urls[group["from"]]))
        readings = _await_upgrade(gateways, group["sites"], group["from"])
        for row in up["sites"]:
            if row["name"] in group["sites"]:
                row["proof"] = readings[row["name"]]
                row["state"] = "restored" if _upgrade_on(readings[row["name"]], group["from"]) else "unknown"
                if row["state"] != "restored":
                    late[row["name"]] = (group["from"], readings[row["name"]]["infhostd"])
                    timed_out.add(row["name"])
        if late:
            # (a group that left a site unknown is durably quarantined before the next group is dispatched: a kill
            # during the next one must not leave a receipt that looks unconflicted)
            result["outcome"] = "BLOCKED"
        _write(result)
    # (the last read of EVERY site, the earlier groups' included: RESTORED only when every one of them says its own from
    # now, the portal's own desired release is that from again, and the portal's site is STILL the one the receipt
    # recorded -- the last list is a fresh read of the tenant, and a same-name site under a new id whose desired release
    # is `from` is another site, not this job's restore. What the proof used is recorded)
    final = _upgrade_read(gateways, [row["name"] for row in up["sites"]])
    desired = _upgrade_sites(api, [row["name"] for row in up["sites"]])
    up["proved"] = []  # (c: the id and the desired release each site's last proof used)
    elsewhere, other_delivery = [], []
    recorded_sites = {row["name"]: row["id"] for row in rows}
    for row in up["sites"]:
        name = row["name"]
        row["proof"] = final[name]
        same_site = desired[name]["id"] == recorded_sites[name]
        # ((b) the last proof holds the site to the DELIVERY too: a portal that now holds another manifest for the site's
        # from has a move of somebody else's queued, and a release comparison alone would call this job's restore proved)
        same_delivery = _upgrade_baseline_held(desired[name]["manifest"], row["baseline"])
        up["proved"].append({"name": name, "id": desired[name]["id"], "desired": desired[name]["want"]})
        proved = (same_site and same_delivery and _upgrade_on(final[name], row["from"])
                  and desired[name]["want"] == row["from"])
        # ((NEW P1) a group whose own proof TIMED OUT is that group's verdict: this last read never CLEARS it. A gateway
        # that reaches its `from` after its group's bound is a LATE read, and a late read is an unknown state -- the
        # site stays `unknown` and the lease stays quarantined, never a restore reported proved over a group whose own
        # bound it failed. (It used to be popped out of `late`, the phase's own record of the timeout.))
        if proved and name not in late:
            if row["state"] != "planned":
                row["state"] = "restored"
            continue
        late[name] = (row["from"], final[name]["infhostd"], desired[name]["want"])
        if not same_site:
            elsewhere.append(name)
        if not same_delivery:
            other_delivery.append(name)
        if row["state"] != "planned":
            row["state"] = "unknown"  # (a state update with its new proof, and `sent` kept)
    if late:
        # (every group was sent: a group that failed says nothing about the others, and the testbed is better restored
        # than not. Each site's own state says what it was left on, and the lease is quarantined on it)
        up["quarantined"] = True
        result["outcome"] = "BLOCKED"
        _write(result)
        _upgrade_claim_finished()  # ((NEW P1) this attempt ended; what it sent is in the receipt beside it. (NEW P0)
        # its reason, when the last word cannot be written, never replaces the refusal below)
        raise _ManagedConflict(
            "UPGRADE_UNPROVED",
            "%s did not show its own from within %d s (its own infhostd and manifest read %s, and the portal's desired "
            "release is %s)%s%s%s; the restore is not proved, and nothing is retried" % (
                _private_log_arg(", ".join(sorted(late))), UPGRADE_WAIT,
                ", ".join("%s: %s" % (name, late[name][1] or "not read") for name in sorted(late)),
                ", ".join("%s: %s" % (name, late[name][2] or "not known") for name in sorted(late)),
                ", and %s: its own group's proof timed out and this later read does not clear that"
                % _private_log_arg(", ".join(sorted(timed_out))) if timed_out else "",
                ", and %s is not the portal site this receipt recorded" % _private_log_arg(", ".join(sorted(elsewhere)))
                if elsewhere else "",
                ", and the delivery the portal holds for %s is not the one this receipt pinned"
                % _private_log_arg(", ".join(sorted(other_delivery))) if other_delivery else ""))
    up["quarantined"] = False
    up["restored"] = True
    result["outcome"] = "RESTORED"
    result["ok"] = True
    _write(result)
    _upgrade_claim_ended(up, result)  # ((NEW P1) the claim's own last word: this attempt ended, and what it published;
    # (NEW P0) a last word that cannot be written is a NOTICE published with this receipt's sidecar, never a failure)


# ---- runner 20: client and router actions (ilai_device_engine.py and its action modules, beside this runner) ----
_DEVICE_MODULE = "ilai_device_engine"


def _device_engine():
    """The device engine beside this runner (loaded once, by path), with its installed action modules registered."""
    engine = sys.modules.get(_DEVICE_MODULE)
    if engine is None:
        import importlib.util

        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), _DEVICE_MODULE + ".py")
        spec = importlib.util.spec_from_file_location(_DEVICE_MODULE, path)
        engine = importlib.util.module_from_spec(spec)
        sys.modules[_DEVICE_MODULE] = engine
        try:
            spec.loader.exec_module(engine)
        except BaseException:
            sys.modules.pop(_DEVICE_MODULE, None)
            raise
    engine.load_actions()
    return engine


def _device_host():
    """This runner module, which the engine uses for its durable records, its refusals and its version."""
    for module in [sys.modules.get(__name__)] + list(sys.modules.values()):
        try:
            if module._device_host is _device_host:
                return module
        except Exception:  # (a module without it, or one that refuses attribute reads)
            continue
    raise _RunnerRefusal("DEVICE_UNAVAILABLE", "this runner is not loaded as a module, so it makes no device change")


_DEVICE_KEYS = ("traffic", "impair", "router_link", "router_op")
_DEVICE_RUN = {}  # this process's run transaction: {"txn": Transaction, "runtime": Runtime, "timer": Timer}
class _MonotonicClock:
    """The clock every device deadline is counted on (a test moves it): time.monotonic(), so that no wall-clock step
    moves a deadline; `from_wall(instant)` maps a wall-clock instant (the lease's end) onto it."""

    @staticmethod
    def time():
        return time.monotonic()

    @staticmethod
    def sleep(seconds):
        time.sleep(seconds)

    @staticmethod
    def from_wall(instant):
        return time.monotonic() + (instant - time.time())


_DEVICE_CLOCK = _MonotonicClock()


def _device_setting(setting):
    """Whether a managed setting is a device one, {"device": DeviceStep | "run"}: its one member (a site label's setting
    and a WAN interval's have a `device` of their own, a gateway's name, with others beside it)."""
    return isinstance(setting, dict) and set(setting) == {"device"}


def _device_where(pointer):
    """An RFC 6901 pointer as the runner names a place in a recipe: `trigger[0].impair.loss_pct`."""
    where = ""
    for part in pointer.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        where += "[%s]" % part if part.isdigit() else ("." if where else "") + part
    return where


def _device_context():
    """Lab's device context for this phase (D5): ILAI_REPRO_DEVICE_CONTEXT, a 0600 file of this process's owner."""
    path = os.environ.get("ILAI_REPRO_DEVICE_CONTEXT", "")
    if not path:
        raise _RunnerRefusal("DEVICE_CONTEXT_REQUIRED", "a device step needs Lab's device context (ILAI_REPRO_DEVICE_CONTEXT)")
    engine = _device_engine()
    try:
        return engine.load_context(_private_read_record(path))
    except engine.Refusal as error:
        raise _RunnerRefusal("DEVICE_CONTEXT", _portal_text(error)) from None
    except (OSError, ValueError, RecursionError):
        raise _RunnerRefusal("DEVICE_CONTEXT", "the device context is unreadable") from None


def _device_holds(lease, fence):
    """The lease's hold store (G3: one holder per interface across every job of the lease): the persistent private directory
    Lab keeps for the lease (ILAI_REPRO_STAGE_DIR, with its _LEASE and _FENCE, which are the phase's own). Without it a
    device change is refused, before any device is touched: a hold that cannot be kept is no hold."""
    path = os.environ.get("ILAI_REPRO_STAGE_DIR", "")
    refusal = _RunnerRefusal("DEVICE_HOLDS_REQUIRED", "a device change needs the lease's private directory for its holds "
                                                     "(ILAI_REPRO_STAGE_DIR, _LEASE and _FENCE: one holder per interface)")
    if (not os.path.isabs(path) or os.environ.get("ILAI_REPRO_STAGE_LEASE", "") != lease
            or os.environ.get("ILAI_REPRO_STAGE_FENCE", "") != str(fence)):
        raise refusal
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise refusal from None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise refusal
    finally:
        os.close(directory)
    return _device_engine().HoldStore(_device_host(), path, lease)


def _device_error(txn, error):
    """An engine refusal or quarantine as one of this runner's refusals (one ILAI: line, never a value)."""
    engine = _device_engine()
    if txn is not None and txn.quarantined:
        line = _portal_text(txn.receipt.get("quarantine") or error)
        return _ManagedConflict("DEVICE_QUARANTINED", line.replace("; keep the lease quarantined", ""))
    if isinstance(error, engine.DeclarationError):
        return _RunnerRefusal("DEVICE_DECLARATION", "the device step at %s: %s" % (_device_where(error.where) or "/", error))
    return _RunnerRefusal("DEVICE_REFUSED", _portal_text(error))


# A docker testbed's device (a recipe run only) is reached by the runner's own `docker exec`, one process of its own per
# command (R20-1 fix 9): never QE's handle, never a fork of the runner, never a shell. The argv is a list (`docker exec
# <container> sh -c <command>`, the container the device's name), stdin is /dev/null, and stdout and stderr are pipes
# the runner alone reads, each to OUTPUT_LIMIT bytes. Its pid is the runner's own unreaped child, and a pidfd of it is
# opened right after the spawn (os.pidfd_open): the pid cannot name another process before the runner reaps it, and the
# pidfd names that one process after. A command that has not ended by its timeout, or says more than OUTPUT_LIMIT, is
# killed through the pidfd (pidfd_send_signal, SIGKILL) and reaped (waitpid); it did not complete, is never retried, and
# its session is closed for good: the engine opens another for the next command (the command itself, on the box, is
# its send marker's to settle). The docker CLI is looked up where the runner runs (_DOCKER on PATH); without it, or when
# it cannot be started, the device's session is refused before anything is sent.
# The launch is gated (R20-1 fix 10 T4): the runner's child is first /bin/sh running _DOCKER_GATE, with a pipe of the
# runner's as its fd 3 (given as its stdin, moved to 3, stdin then /dev/null), and the docker argv after the script as its
# "$@" (never in the script's text). The runner opens the child's pidfd, and only then writes the one line the shell
# waits for; the shell then execs docker in its own process, the pid the pidfd names. When the pidfd cannot be opened,
# the runner closes the pipe instead: `read` sees EOF, the shell exits without exec, and nothing was sent. Once the
# line's write has begun (R20-1 fix 11 U3), anything that goes wrong (a stop's InterruptedError, a signal handler's raise,
# a failed write, anything) means the command may have been sent: the child is killed and reaped through its pidfd, and
# the command did not complete (a stop goes on as the stop it is), never "nothing was sent".
_DOCKER = "docker"
_DOCKER_GATE = 'exec 3<&0 0</dev/null; read -r _ <&3 && exec "$@" 3<&-'
_DOCKER_SHELL = "/bin/sh"
_DOCKER_CONTAINER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_DOCKER_REAP_SECONDS = 5  # (how long the teardown waits for a killed docker CLI to exit before it reaps it)


def _private_docker_binary():
    """The docker CLI where the runner runs (an absolute path), or None."""
    import shutil

    found = shutil.which(_DOCKER)
    return found if found and os.path.isabs(found) else None


def _private_docker_refusal(name):
    return _device_engine().Refusal("docker", "%s: the docker CLI isn't usable where the runner runs, so this testbed's "
                                              "docker devices take no device step; nothing was sent" % _private_known_secrets(name))


def _private_docker_spawn(binary, args):
    """The runner's own docker CLI with `args` (a list), gated (see above): (child, pidfd, release), the child the runner's
    own unreaped Popen, its pidfd opened before docker could run, and the gate's write end, for _private_docker_go. A child
    that cannot be started is (None, None, None); one whose pidfd cannot be opened is ended without docker ever running,
    (child, None, None): nothing was sent. Its stdout and stderr are pipes the runner alone reads."""
    import subprocess

    gate, release = os.pipe()
    try:
        try:
            child = subprocess.Popen([_DOCKER_SHELL, "-c", _DOCKER_GATE, "ilai-docker", binary] + list(args), stdin=gate,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
        finally:
            os.close(gate)
    except OSError:
        os.close(release)
        return None, None, None
    try:
        pidfd = os.pidfd_open(child.pid)  # (the runner's own child, unreaped, still the gated shell: docker has not run)
    except (AttributeError, OSError):
        os.close(release)  # (no line, EOF: `read` fails and the shell exits without exec)
        with contextlib.suppress(Exception):
            child.wait(timeout=_DOCKER_REAP_SECONDS)  # (reaped: an unreaped child's pid names no other process)
        if child.returncode is None:
            with contextlib.suppress(Exception):
                child.kill()
                child.wait(timeout=_DOCKER_REAP_SECONDS)
        for stream in (child.stdout, child.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        return child, None, None
    return child, pidfd, release


def _private_docker_go(child, pidfd, release, deadline):
    """Write the gate's one line (the shell execs docker now, in the process the pidfd names) and read the answer. From the
    line's write on, the command may have been sent (R20-1 fix 11 U3): a stop is raised as it is, any other failure of
    the write did not complete; the caller kills and reaps the child through its pidfd either way."""
    try:
        try:
            os.write(release, b"go\n")
        finally:
            os.close(release)
    except InterruptedError:
        raise
    except OSError:
        raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "the docker command may have been sent and did not complete; not "
                                                       "retried") from None
    return _private_docker_answer(child, pidfd, deadline)


class _DeviceDockerSession:
    """A docker testbed device: each command the runner's own `docker exec` (see above), its answer the runner's alone,
    sent to `container`, the container's full ID this phase pinned (R20-1 fix 10 T3: _private_docker_pinned), or by its
    name when none is given (a test's own session)."""

    def __init__(self, device, binary, container=None):
        name = str(getattr(device, "name", ""))
        if not _DOCKER_CONTAINER.fullmatch(name) or (container is not None and not _DOCKER_ID.fullmatch(container)):
            raise _device_engine().Refusal("docker", "a docker device's name is no container name docker takes")
        self.name, self.binary, self.closed = name, binary, False
        self.target = container or name

    def run(self, command, timeout):
        if self.closed:
            raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "an earlier command of this session did not complete: the session "
                                                           "is closed; nothing more is sent on it")
        if not isinstance(command, str) or "\x00" in command:
            raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "a docker device's command is one string")
        deadline = time.monotonic() + max(0.0, timeout)
        child, pidfd, release = _private_docker_spawn(self.binary, ["exec", self.target, "sh", "-c", command])
        if child is None:
            self.closed = True
            raise _private_docker_refusal(self.name)
        if pidfd is None:  # (the gate was closed: the shell ended without running docker)
            self.closed = True
            raise _device_engine().Refusal("docker", "%s: the runner can't hold a process handle of its docker exec here, "
                                                     "so it ran nothing; nothing was sent" % _private_known_secrets(self.name))
        try:
            return _private_docker_go(child, pidfd, release, deadline)
        except BaseException:  # (from the line's write on: it may have been sent; killed and reaped through the pidfd)
            self.closed = True
            if child.returncode is None:
                _private_docker_end(child, pidfd)
            raise
        finally:
            for stream in (child.stdout, child.stderr):
                with contextlib.suppress(OSError):
                    stream.close()
            os.close(pidfd)



def _private_docker_answer(child, pidfd, deadline):
    """(stdout, stderr, status) of a gated docker child (_private_docker_spawn), read to `deadline` (time.monotonic()) and
    OUTPUT_LIMIT; a refusal otherwise (it did not complete), the child then the caller's to end."""
    streams = {child.stdout.fileno(): bytearray(), child.stderr.fileno(): bytearray()}
    open_fds = set(streams)
    while open_fds:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "the command did not complete in its time; not retried")
        ready, _, _ = select.select(sorted(open_fds), [], [], remaining)
        for fd in ready:
            chunk = os.read(fd, 65536)
            if not chunk:
                open_fds.discard(fd)
                continue
            streams[fd].extend(chunk)
            if len(streams[fd]) > OUTPUT_LIMIT:
                raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "the command exceeded its output limit; not retried")
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not select.select([pidfd], [], [], remaining)[0]:
        raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "the command did not complete in its time; not retried")
    status = child.wait()  # (it has exited: its pidfd is readable)
    if status < 0:
        raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "the command did not complete; not retried")
    out, err = (bytes(streams[stream.fileno()]).decode("utf-8", "replace") for stream in (child.stdout, child.stderr))
    return out, err, status


def _private_docker_end(child, pidfd):
    """The teardown of a docker command that did not end: SIGKILL through its pidfd (never a pid number), and its reaping
    (waitpid, through Popen), once its pidfd says it has exited or _DOCKER_REAP_SECONDS have passed."""
    if pidfd is not None:
        with contextlib.suppress(OSError):
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        with contextlib.suppress(OSError, ValueError):
            select.select([pidfd], [], [], _DOCKER_REAP_SECONDS)
    with contextlib.suppress(Exception):
        child.wait(timeout=_DOCKER_REAP_SECONDS)


# A docker device's container identity (R20-1 fix 10 T3): its full ID, as `docker inspect --type container --format
# {{.Id}} <name>` gives it through the runner's own gated docker (_private_docker_spawn), read when each session to the
# device opens. The first a phase reads is its pin ("learned"), journalled with the run's private record ("containers")
# before anything is sent to it (_DeviceTransport.pinned); undo-write and check-write take the record's ("expected") and
# read it again before any inverse. Every command is sent to that ID, never the name, so a container replaced under the
# same name gets nothing; another ID than the pin is a conflict ("container changed"): no inverse, quarantine.
_DOCKER_ID = re.compile(r"[0-9a-f]{64}")
_private_docker_phase = {"learned": {}, "expected": None, "changed": []}


def _private_docker_reset():
    _private_docker_phase.update(learned={}, expected=None, changed=[])


def _private_docker_identity(binary, name, deadline):
    """The container's full ID (64 hex digits), or None when docker never ran (its gate closed) or answered no ID. From
    the go line's write on, a failure did not complete (R20-1 fix 12 P1-b): a stop is raised as it is, any other is
    SSH_COMPLETION_UNKNOWN, never "nothing was sent"; the child killed and reaped through its pidfd either way."""
    child, pidfd, release = _private_docker_spawn(binary, ["inspect", "--type", "container", "--format", "{{.Id}}", name])
    if child is None or pidfd is None:
        return None
    try:
        out, _, status = _private_docker_go(child, pidfd, release, deadline)
    except BaseException as error:
        if child.returncode is None:
            _private_docker_end(child, pidfd)
        if not isinstance(error, Exception) or isinstance(error, (InterruptedError, _RunnerRefusal)):
            raise  # (a stop is a stop; _private_docker_go's own refusal is completion-unknown already)
        raise _RunnerRefusal("SSH_COMPLETION_UNKNOWN", "%s: the container's identity read may have been sent and did not "
                             "complete; not retried" % _private_known_secrets(name)) from None
    finally:
        for stream in (child.stdout, child.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        os.close(pidfd)
    found = out.strip()
    return found if status == 0 and _DOCKER_ID.fullmatch(found) else None


def _private_docker_conflict(name):
    error = _ManagedConflict("DOCKER_CONTAINER_CHANGED", "%s is not the container the run's first action ran in (it was "
                                                         "replaced): nothing is sent to it" % _private_known_secrets(name))
    error.stage = "container changed"
    _private_docker_phase["changed"].append(error)
    return error


def _private_docker_pinned(name, binary, deadline):
    """(the container's full ID, whether this phase learned it now): read and held to this phase's pin, the record's in
    undo-write and check-write. Unreadable, or no ID recorded for it: refused, nothing sent; another: a conflict."""
    found = _private_docker_identity(binary, name, deadline)
    if found is None:
        raise _RunnerRefusal("DOCKER_CONTAINER_UNKNOWN", "%s: the container's identity could not be read; nothing was sent"
                             % _private_known_secrets(name))
    expected = _private_docker_phase["expected"]
    if expected is not None and name not in expected:
        raise _RunnerRefusal("DOCKER_CONTAINER_UNKNOWN", "%s: the source's private record holds no container identity for "
                             "it; nothing was sent" % _private_known_secrets(name))
    pinned = expected[name] if expected is not None else _private_docker_phase["learned"].get(name)
    if pinned is not None and pinned != found:
        raise _private_docker_conflict(name)
    _private_docker_phase["learned"][name] = found
    return found, pinned is None


def _private_docker_recorded():
    return dict(sorted(_private_docker_phase["learned"].items()))


def _private_docker_expect(source, devices, deadline):
    """undo-write and check-write, before any inverse or read-back: each docker device of the scope is the container the
    source's private record names (its "containers"), read again now. Another is a conflict; none recorded refuses."""
    recorded = source.get("containers")
    expected = {name: value for name, value in recorded.items()
                if isinstance(value, str) and _DOCKER_ID.fullmatch(value)} if isinstance(recorded, dict) else {}
    _private_docker_phase["expected"] = expected
    binary = _private_docker_binary() if devices else None
    if devices and binary is None:
        raise _private_docker_refusal(sorted(devices)[0])
    for name in sorted(devices):
        _private_docker_pinned(name, binary, deadline)


def _private_docker_changed():
    """Raise this phase's first replaced container again: a caller that kept it as an unreadable device still quarantines."""
    if _private_docker_phase["changed"]:
        raise _private_docker_phase["changed"][0]


class _DeviceTemplates:
    """A device session as the engine is given it: only the engine's fixed templates go through (engine.Template, and its
    text one of the engine's shapes: engine.template_problem, R20-1 fix 10 T2), a raw command line or another executable
    is refused here, at the runner, before it reaches the session (R20-1 fix 9, F2)."""

    def __init__(self, session, name):
        self.session, self.name = session, name

    def run(self, command, timeout):
        engine = _device_engine()
        if not isinstance(command, engine.Template) or engine.template_problem(command) is not None:
            raise engine.Refusal("template", "%s: only the engine's fixed command templates are sent to a device; a raw "
                                             "command line is refused, and nothing was sent" % _private_known_secrets(self.name))
        return self.session.run(command, timeout)


class _DeviceTransport:
    """The engine's Transport over this testbed's QE devices: the verified SSH session of every device Lab reaches by SSH
    (its host keys pinned, one request per command, never retried), the runner's own `docker exec` for a docker device
    (_DeviceDockerSession)."""

    def __init__(self, testbed, ctx):
        self.testbed, self.ctx = testbed, ctx
        self.connections = {}  # (recovery's validated aliases, reused by its key preflight and every later SSH setup)
        self.pinned = None  # (the run's: called once a docker device's container is pinned, to journal it before it is sent)

    def _refuse_the_console(self, name, device, connection=None):
        """G1: QE reaches a VM testbed's devices at the console's address, a port each (F6). An endpoint that is the
        hypervisor's or the console host's own is no device of the lease: refused before anything connects, with no
        address in the line.

        F1: the endpoint is the one the adapter ACTUALLY uses (the connection's own `via`), read by the ONE validator the
        light read reads too (`_device_endpoint`), so the two can never disagree about which address is Lab's way in.
        """
        try:
            _device_endpoint(name, device, connection, self.ctx.is_outside_endpoint)
        except _EndpointRefused as refused:
            raise _device_engine().Refusal("hypervisor", str(refused)) from None
        except ValueError:  # (no QE SSH selection: the session's own refusal names it, and connects to nothing)
            return

    @contextlib.contextmanager
    def session(self, name, deadline=None, setup=None):
        """`deadline`: the phase's end, an instant of _DEVICE_CLOCK: no request of the session outlives it. `setup`: the end
        of what asked for the session (a handler's budget, or the phase's end), an instant of _DEVICE_CLOCK: the SSH setup
        (QE's key read, the login, the privilege probe) is cut to it, to `deadline` and to its own 15 s. A docker device's
        commands are each cut to their own timeout; a docker device is refused when the docker CLI isn't usable here."""
        device = self.testbed.devices.get(name)
        if device is None:
            raise _RunnerRefusal("DEVICE_UNAVAILABLE", "%s is no device of this testbed" % _private_known_secrets(name))
        if self.ctx.devices[name].connection == "docker":
            binary = _private_docker_binary()
            if binary is None:
                raise _private_docker_refusal(name)
            now, clock = time.monotonic(), _DEVICE_CLOCK.time()
            ends = [end for end in (deadline, setup) if end is not None]
            limit = now + min([_SFTP_SETUP_SECONDS] + [max(0.0, end - clock) for end in ends])
            container, new = _private_docker_pinned(name, binary, limit)
            if new and self.pinned is not None:
                self.pinned()  # (the pin journalled, or this raises: nothing is sent to an identity not on disk)
            yield _DeviceTemplates(_DeviceDockerSession(device, binary, container), name)
        else:
            if name in self.connections:
                connection = self.connections[name]
            else:
                connection = self.connections[name] = _private_session_connection(device)
            self._refuse_the_console(name, device, connection)
            now, clock = time.monotonic(), _DEVICE_CLOCK.time()
            limit = None if deadline is None else now + max(0.0, deadline - clock)
            setup_limit = None if setup is None else now + max(0.0, setup - clock)
            with _gateway_commands(device, deadline=limit, setup_deadline=setup_limit, connection=connection) as session:
                yield _DeviceTemplates(session, name)


def _device_wanted(recipe):
    """Whether a recipe holds anything of the device grammar: a step or traffic observation (by its key), a numeric
    expectation or expect_portal_loss. A recipe with none never loads the engine: runner 19's recipes run as they did."""
    if not isinstance(recipe, dict):
        return False
    if "expect_portal_loss" in recipe:
        return True
    for key in ("setup", "trigger", "observe", "cleanup", "preconditions", "baseline_fail", "candidate_pass"):
        for item in _items(recipe, key):
            if set(item) & set(_DEVICE_KEYS + NUMERIC_MATCHERS):
                return True
    return False


def _device_problems(recipe):
    """Every device problem of a recipe without a testbed: [(where, message)] (--check-recipe, _recipe_problems)."""
    if not _device_wanted(recipe):
        return []
    try:
        engine = _device_engine()
    except Exception as error:  # (an engine that cannot be loaded does not make a device recipe pass: it cannot be run)
        return [("recipe", "this runner's device engine could not be loaded (%s): a recipe with a device step, a traffic "
                           "observation or a numeric expectation cannot be run" % type(error).__name__)] + \
            _device_raw_problems(recipe)
    # (an expectation's own shape and the observation it names are checked by _recipe_problems itself)
    return [(_device_where(pointer) or "recipe", message) for code, pointer, message in engine.parse_recipe(recipe, None)[0]
            if code not in ("expectation", "observe-unknown")] + _device_raw_problems(recipe)


def _device_trigger_problems(step, roles, where):
    try:
        engine = _device_engine()
    except Exception:
        return [(where, "this runner has no device engine")]
    names = {role: (roles[role] if isinstance(roles, dict) else role) for role in roles}
    names = {role: (device if isinstance(device, str) else getattr(device, "name", role)) for role, device in names.items()}
    problems = [(where + ("." + _device_where(pointer) if pointer else ""), message)
                for _, pointer, message in engine.step_list_problems(step, names, None)]
    # (R27: an entry may hold several device actions; each is its own step and its own read-back, so no other key of the
    # entry is a proof of it: a device step's proof is what the engine reads back.)
    other = sorted(set(step) - set(engine.ACTION_KINDS)) if isinstance(step, dict) else []
    if other:
        problems.append((where, "a device step's proof is its own read-back: %s is no part of it" % other[0]))
    return problems


def _device_recipe(recipe):
    """The run's device plan with Lab's context, or None without a device step or traffic observation: every name is
    checked against the testbed before any device call, whatever the step (T3, T10, G1)."""
    if not _device_wanted(recipe):
        return None
    engine = _device_engine()
    problems, plan = engine.parse_recipe(recipe, None)
    if problems:
        raise _RunnerRefusal("DEVICE_DECLARATION", "%s: %s" % (_device_where(problems[0][1]) or "recipe", problems[0][2]))
    if not plan.steps and not plan.observations:
        return None
    ctx = _device_context()
    problems, plan = engine.parse_recipe(recipe, ctx)
    if problems:
        raise _RunnerRefusal("DEVICE_DECLARATION", "%s: %s" % (_device_where(problems[0][1]) or "recipe", problems[0][2]))
    _private_check_exact_operands(*engine.operands(plan))
    return ctx, plan


# A recipe with any device item holds no raw command at all (R20-1 fix 4): no command screen, which is a denylist, stands
# between such a run and a device's shell. What each kind of raw command is replaced by, in the line that refuses it.
_DEVICE_TYPED = {
    "preconditions": "a traffic observation (each device step is read back by the engine itself)",
    "trigger": "a typed device step (traffic, impair, router_link or router_op)",
    "observe": "a traffic, capture or flow observation",
    "cleanup": "nothing: the engine undoes every device step itself",
    "proof": "a device step's own read-back, or a traffic, capture or flow observation",
    "ping": "a traffic step with tool ping",
}


def _device_raw_problems(recipe):
    """(where, message) of every raw command of a recipe with device items, in the recipe's order: an `exec` of any shape
    in any item or proof of its preconditions, trigger, observe or cleanup, and a ping step."""
    found = []
    for key in ("preconditions", "trigger", "observe", "cleanup"):
        for i, item in enumerate(_items(recipe, key)):
            where = "%s[%d]" % (key, i)
            if "exec" in item:
                found.append((where, _DEVICE_TYPED[key]))
            elif "ping" in item and key in ("trigger", "cleanup"):
                found.append((where, _DEVICE_TYPED["cleanup" if key == "cleanup" else "ping"]))
            proofs = item.get("proof")
            for proof in proofs if isinstance(proofs, list) else [proofs]:
                if isinstance(proof, dict) and "exec" in proof and "exec" not in item:
                    found.append((where + ".proof", _DEVICE_TYPED["proof"]))
                    break
    return [(where, "is not allowed in a recipe with device items: use %s instead" % typed) for where, typed in found]


def _device_lines(recipe):
    """Every device item of a recipe, in the recipe's order: (where, kind, body) -- the traffic steps and observations of
    `setup`, `trigger` and `observe`, each with the object it declared. What `--check-recipe` classifies offline (F9)."""
    found = []
    for key in ("setup", "trigger"):
        for index, item in enumerate(_items(recipe, key)):
            for kind in item:
                if kind in _DEVICE_KEYS:
                    found.append(("%s[%d]" % (key, index), kind, item[kind]))
    for index, item in enumerate(_items(recipe, "observe")):
        if "traffic" in item:
            found.append(("observe[%d]" % index, "traffic", item["traffic"]))
    return found


def _device_classifications(recipe):
    """The device items a recipe declares, as `--check-recipe` prints them offline (F9): where each one is, its kind, and,
    for a traffic step, its tool and the executables of the fixed command templates it runs. Never a value, a device, an
    address or a command line: a typed step's plan is the engine's, and this says what it does on a box, not on which one.
    A recipe with no device item answers what runner 19 did: no member at all."""
    try:
        engine = _device_engine()
    except Exception:
        return []
    found = []
    for where, kind, body in _device_lines(recipe):
        entry = {"where": where, "kind": kind}
        if kind == "traffic" and isinstance(body, dict) and body.get("tool") in engine.TRAFFIC_COMMANDS:
            entry["tool"] = body["tool"]
            entry["commands"] = list(engine.TRAFFIC_COMMANDS[body["tool"]])
        found.append(entry)
    return found


def _exec_lines(recipe):
    """Every `exec` line of a recipe, in the recipe's order: (where, line), from the items of preconditions, trigger,
    observe and cleanup and from their proofs. What `--check-recipe` classifies offline (F3)."""
    found = []
    for key in ("preconditions", "trigger", "observe", "cleanup"):
        for i, item in enumerate(_items(recipe, key)):
            if not isinstance(item, dict):
                continue
            where = "%s[%d]" % (key, i)
            if isinstance(item.get("exec"), str):
                found.append((where, item["exec"]))
            proofs = item.get("proof")
            for j, proof in enumerate(proofs if isinstance(proofs, list) else [proofs]):
                if isinstance(proof, dict) and isinstance(proof.get("exec"), str):
                    found.append((where + (".proof[%d]" % j if isinstance(proofs, list) else ".proof"), proof["exec"]))
    return found


def _exec_classifications(recipe):
    """The runner's own classification of every `exec` line of a recipe, without a testbed (`--check-recipe`, F3).

    Offline there is no lease: the classifier is given no device facts and no context, so what it prints is the floor --
    the class the line would have on a box the runner knows nothing about. A read is a read there; every change is
    `refused`/`guard` (its effect on the runner's own connection cannot be proved without the interface and the networks
    Lab reaches the testbed by) and every destination is `refused`/`host` (no address is known to be the lease's own).
    The line itself is never printed -- its sha256 and length are -- so a recipe's line cannot become a secret in a log.
    A classification is no approval: a recipe's raw command is still no exec line, and only the exec phase sends one."""
    try:
        engine = _device_engine()
        handler = engine.exec_handler()
    except Exception:
        engine, handler = None, None
    found = []
    for where, line in _exec_lines(recipe if isinstance(recipe, dict) else {}):
        entry = {"where": where, "line_sha256": _exec_digest(line) if _is_text(line) else None,
                 "line_length": len(line), "offline": True, "class": None, "reasons": [], "sendable": False}
        if handler is None:
            entry["error"] = "this runner has no exec module it was released with beside it, so it classifies no line"
            found.append(entry)
            continue
        device = engine.Device("offline", "unknown", "ssh", (), None, {})  # (no kind, no interface, no context)
        verdict = handler.classify(line, device, None)
        entry.update({"class": verdict["class"], "reasons": list(verdict["reasons"]),
                      "sendable": verdict["class"] in engine.EXEC_SENDABLE})
        found.append(entry)
    return found


def _is_text(value):
    try:
        value.encode("utf-8")
        return True
    except (UnicodeEncodeError, AttributeError):
        return False


def _device_screen(recipe):
    """A recipe with any device item (a step, a traffic observation, a numeric expectation, expect_portal_loss) holds no
    raw command, or the run is refused, in one plain line, before anything is read or changed. A recipe with no device
    item never comes here: runner 19's run as they did."""
    problems = _device_raw_problems(recipe)
    if problems:
        where, message = problems[0]
        raise _RunnerRefusal("DEVICE_DECLARATION", "the raw command at %s %s" % (where, message))


def _device_run_start(testbed, recipe, ctx, plan, result):
    """Begin the run's device transaction (its receipt is claimed with the run's) and apply its setup steps. The run's
    cleanup undoes them, every step last first (_device_run_undo); undo-write takes the receipt of a run that was killed."""
    engine = _device_engine()
    lease, fence = os.environ.get("ILAI_REPRO_SITE_LEASE", ""), os.environ.get("ILAI_REPRO_SITE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    if (not CAPTURE_JOB.fullmatch(lease) or not CAPTURE_JOB.fullmatch(job) or not re.fullmatch(r"[1-9][0-9]{0,15}", fence)
            or int(fence) > 2**53 - 1):
        raise _RunnerRefusal("DEVICE_FENCE_REQUIRED", "a device change needs Lab's held lease, fence and job")
    try:
        engine.check_scope(ctx, job, lease, int(fence))  # (G5 first: a stale context is no reason to look for a store)
    except engine.Refusal as error:
        raise _device_error(None, error) from None
    holds = _device_holds(lease, int(fence))
    transport = _DeviceTransport(testbed, ctx)
    runtime = engine.Runtime(_device_host(), ctx, transport, roles=recipe["devices"], phase="run",
                             expect_portal_loss=plan.expect_portal_loss, clock=_DEVICE_CLOCK,
                             deadline=_DEVICE_CLOCK.from_wall(ctx.until))
    txn = engine.Transaction(_device_host(), {"out": result, "runtime": runtime, "phase": "run", "job": job, "lease": lease,
                                              "fence": int(fence), "holds": holds})
    transport.pinned = lambda: txn.sync() if txn.receipt is not None else None
    runtime.stop = lambda: _DEVICE_RUN.get("stop", False)
    _DEVICE_RUN.update(txn=txn, runtime=runtime, roles=dict(recipe["devices"]))
    try:
        txn.begin()
        _device_arm(txn)
        for index, step in plan.setup:
            txn.apply(step)
            _device_arm(txn)
            if result.get("setup_order") is not None:
                # (its own step of the entry's order, after the portal change that precedes it:
                # _setup_order_problems. Journalled only when a portal change is in the setup, because that is the order
                # the run has to prove it put back; a recipe with no portal change keeps runner 24's receipt)
                _setup_journal(result, [{"where": "setup[%d]" % index, "key": step.kind, "engine": "device"}])
    except (engine.Refusal, engine.DeclarationError) as error:
        if txn.receipt is None:  # (refused before its receipt: nothing of this run is left for the next in the process)
            _DEVICE_RUN.clear()
            runtime.close()
        raise _device_error(txn, error) from None


def _device_reserve(txn):
    """The time the run's cleanup needs from its start: every action held now, read, undone and read back, each touched
    device's fingerprint once (the Runtime holds each part to its bound, so this is the most it takes)."""
    live = [action for action in txn.actions if action.state != "undone"]
    return _device_engine().cleanup_seconds(len(live), len({name for action in live for name in action.plan.devices}))


_DEVICE_STOP_LOCK = threading.Lock()  # (the timer's decision to stop the run, and a disarm: one at a time)


def _device_arm(txn):
    """A job cannot run past its lease: a timer stops the run (the SIGTERM of QE's own stop, so the one path that puts a
    device back first) when only the cleanup's time is left before the lease's end. Armed after every change, for what is
    then held; every exit cancels it. Each timer has a generation: only the current one may stop the run, and it decides
    under the lock a disarm takes (so a callback that is already running cannot stop a run whose disarm has returned).
    The old timer's cancel and the new one's start are one step, under the lock, with a stop held to its end: a SIGTERM
    that lands in it (QE's, or the old timer's own) is raised once the new timer runs, never swallowed."""
    delay = min(max(0.0, _DEVICE_CLOCK.from_wall(txn.ctx.until) - _DEVICE_CLOCK.time() - _device_reserve(txn)),
                threading.TIMEOUT_MAX)
    with _stop_deferred(), _DEVICE_STOP_LOCK:
        _device_cancel_timer()
        generation = _DEVICE_RUN["generation"] = _DEVICE_RUN.get("generation", 0) + 1
        timer = threading.Timer(delay, lambda: _device_stop(txn, generation))
        timer.daemon = True
        _DEVICE_RUN["timer"] = timer
        timer.start()


def _device_cancel_timer():
    _DEVICE_RUN["generation"] = _DEVICE_RUN.get("generation", 0) + 1  # (first: whatever follows, no timer is current)
    timer = _DEVICE_RUN.pop("timer", None)
    if timer is not None:
        timer.cancel()


def _device_disarm():
    """No timer stops the run after this returns. Only the cleanup disarms (the run's undo and its finish): a stop that
    lands while it waits for the lock is held to its end and then dropped, as the cleanup is what the stop asks for (the
    handler has made SIGTERM ignored already)."""
    try:
        with _stop_deferred(), _DEVICE_STOP_LOCK:
            _device_cancel_timer()
    except InterruptedError:
        pass  # (the stop of a run that is already in its cleanup)


def _device_stop(txn, generation):
    """The timer's own thread: the stop, unless this timer was disarmed or replaced (an exit, a later change) first. The
    decision, the flag and the signal are one step under the lock."""
    with _DEVICE_STOP_LOCK:
        if _DEVICE_RUN.get("generation") != generation or _DEVICE_RUN.get("txn") is not txn:
            return
        _DEVICE_RUN["generation"] = generation + 1
        _DEVICE_RUN.pop("timer", None)
        _DEVICE_RUN["stop"] = True  # (the signal can be swallowed by a request that was in flight: nothing more is sent anyway)
        os.kill(os.getpid(), signal.SIGTERM)


def _device_trigger(devices, step, proof_required):
    """One device trigger: the step journalled, sent once and read back. Its read-back is its proof (§5.1)."""
    if not proof_required:
        raise ValueError("a device step belongs in setup or trigger; its undo is the engine's, never a cleanup step")
    engine = _device_engine()
    txn = _DEVICE_RUN.get("txn")
    if txn is None:
        raise ValueError("a device trigger needs the run's device transaction")
    actions = []
    try:
        for parsed in engine.parse_steps(step, _DEVICE_RUN["roles"], txn.ctx):  # (one action, or several: each its own)
            record = txn.apply(parsed)
            _device_arm(txn)
            action = {"kind": parsed.kind, "dev": txn.actions[-1].plan.device, "n": txn.actions[-1].n, "completed": True,
                      "exit_code": 0, "effective": True}
            if record is not None:
                action.update(record=record, effective=record["completed"] is True, exit_code=record["exit_code"])
                if not action["effective"]:
                    action["reason"] = "the traffic did not complete"
            actions.append(action)
    except (engine.Refusal, engine.DeclarationError) as error:
        raise _device_error(txn, error) from None
    return actions


def _device_observe(item):
    """A traffic observation: measured through the run's transaction, in the shape of any other observation."""
    engine = _device_engine()
    txn = _DEVICE_RUN.get("txn")
    if txn is None:
        raise ValueError("a traffic observation needs the run's device transaction")
    try:
        parsed = engine.parse_step({"traffic": item["traffic"]}, _DEVICE_RUN["roles"], txn.ctx)
        record = txn.apply(parsed, name=item["name"])
        _device_arm(txn)
    except (engine.Refusal, engine.DeclarationError) as error:
        raise _device_error(txn, error) from None
    return dict(record, command="traffic %s" % record["tool"], stdout="", stderr="")


def _device_run_undo(result):
    """The run's cleanup, before the recipe's own cleanup steps: every device step undone, last first, each read back
    and every touched device's fingerprint against its first. A failure is a cleanup line, and holds the lease.

    True when the undo is proved (or there is nothing to undo): only then may a later restore run, those travel over the
    routers' network, which a change still on a device may have cut. A stop (InterruptedError) in the middle of it is no
    failure of the undo: the stop handler has made SIGTERM ignored, so the undo is run again at once, and a probe before
    every inverse keeps the retry from sending one twice."""
    txn = _DEVICE_RUN.get("txn")
    if txn is None:
        return True
    _device_disarm()  # (the cleanup has begun: nothing stops it again)
    for attempt in range(3):
        with _DEVICE_STOP_LOCK:
            _DEVICE_RUN.pop("stop", None)
        try:
            proved = txn.undo_all()
        except InterruptedError:
            continue  # (the stop landed in the undo: SIGTERM is ignored now, the same undo goes on)
        except Exception as error:  # (an SSH failure: the finish below reads again)
            result["errors"].append("cleanup: ILAI: the device change was not put back (%s)" % _scrub(_private_error_message(error)))
            return False
        _DEVICE_RUN["undone"] = True  # (the finish does not read every fingerprint a second time: that would double the bound)
        if not proved:
            result["errors"].append("cleanup: " + (txn.receipt.get("quarantine") or "ILAI: the device change was not proved restored"))
        return bool(proved)
    result["errors"].append("cleanup: ILAI: the device change was not put back (the undo was stopped again and again)")
    return False


def _device_later_restores_skipped(result):
    result["errors"].append("cleanup: ILAI: the labels, the WAN probe and the recipe's cleanup were not run: the device change "
                            "is not proved put back and they travel over its network")


def _device_run_finish(result):
    """Every exit of a fenced run with device steps: put them back and prove it, or hold the lease. True only when the
    device change is proved put back: the portal's and the site's restores run after it, and only then."""
    _device_disarm()
    txn = _DEVICE_RUN.pop("txn", None)
    runtime = _DEVICE_RUN.pop("runtime", None)
    _DEVICE_RUN.pop("roles", None)
    _DEVICE_RUN.pop("stop", None)
    _DEVICE_RUN.pop("generation", None)
    undone = _DEVICE_RUN.pop("undone", False)
    line = None
    if txn is None:
        line = "the run's device transaction is unavailable"
    else:
        try:
            if not undone:
                txn.undo_all()
            if not txn.finish():
                line = _portal_text(txn.receipt.get("quarantine") or "the device change was not proved restored")
        except Exception as error:
            line = _scrub(_private_error_message(error))
    if runtime is not None:
        runtime.close()
    if line is not None:
        result["ok"] = result["cleanup_confirmed"] = False
        result["errors"].append("ILAI: the device change was not proved restored; keep the lease quarantined: " + line)
    return line is None


def _device_later_finishes_skipped(result):
    """The device undo is not proved: the portal's and the site's restores travel over the routers' network, which the change
    still on a device may have cut, so they are not run. Their receipts are left as they are (not restored, each with its own
    recovery record for undo-write), the device receipt says so, and the lease stays quarantined."""
    held = [name for name, key in (("portal's restore", "portal"), ("site labels' restore", "site_fence")) if key in result]
    _PORTAL_RUN.pop("txn", None)  # (nothing of this run's portal change is left for the next run of the process)
    if not held:
        return
    line = ("ILAI: the %s %s not run: the device change is not proved put back and they travel over its network; keep "
            "the lease quarantined" % (" and the ".join(held), "were" if len(held) > 1 else "was"))
    result["ok"] = result["cleanup_confirmed"] = False
    result["errors"].append(line)
    receipt = result.get("device")
    if (isinstance(receipt, dict) and isinstance(receipt.get("errors"), list) and line not in receipt["errors"]
            and len(receipt["errors"]) < _device_engine().JOURNAL_LINES):
        receipt["errors"].append(line)


def _device_managed_write(testbed, scope, result):
    """managed-write with {"device": DeviceStep}: applied, read back and left in place for undo-write (§5.8)."""
    engine = _device_engine()
    ctx = _device_context()
    try:
        step = engine.parse_step(scope["setting"]["device"], {name: name for name in ctx.devices}, ctx)
    except engine.DeclarationError as error:
        raise _device_error(None, error) from None
    _private_check_exact_operands(*engine.operands(step))
    try:
        engine.check_scope(ctx, scope["job"], scope["lease"], scope["fence"])
    except engine.Refusal as error:
        raise _device_error(None, error) from None
    holds = _device_holds(scope["lease"], scope["fence"])
    _managed_claim_output(result)
    proof = result["write"] = {**scope, "before_sha256": None, "terminal": False}
    # (F25, c: the outer deadline holds the step's START and the time its apply spends on the box -- a traffic flow's
    # measurement, a link cycle's sequence of edges -- and it is the engine's ONE rule for that time, never a list of
    # kinds here that a later action would have to be added to.)
    runtime = engine.Runtime(_device_host(), ctx, _DeviceTransport(testbed, ctx), phase="managed-write", clock=_DEVICE_CLOCK,
                             deadline=min(_DEVICE_CLOCK.from_wall(ctx.until), _DEVICE_CLOCK.time() + engine.START_BOUND_SECONDS
                                          + engine.step_seconds(step)))
    txn = engine.Transaction(_device_host(), {"out": result, "runtime": runtime, "phase": "managed-write", "job": scope["job"],
                                              "lease": scope["lease"], "fence": scope["fence"], "holds": holds})
    try:
        txn.begin()
        txn.apply(step)
    except Exception as error:  # (the engine's own, or anything else once it began: its receipt is finished)
        if txn.receipt is None:
            runtime.close()
            if not isinstance(error, (engine.Refusal, engine.DeclarationError)):
                raise
            raise _device_error(None, error) from None
        if not isinstance(error, (engine.Refusal, engine.DeclarationError)):
            txn.quarantine("ILAI: the device change was interrupted (%s)" % type(error).__name__)
        stopped = None
        try:
            txn.undo_all()  # (whatever may have been sent is put back and read back; nothing is left held)
        except InterruptedError as stop:
            # (F45, the fault sweep: a STOP that lands in the cleanup is a stop, never suppressed into the failure that came
            # first -- `contextlib.suppress(Exception)` swallowed it, so the phase went on as though nothing had been
            # asked of it. The receipt is still closed and the runtime still released, and the stop is raised after them.)
            stopped = stop
        except Exception:
            pass
        txn.finish()
        runtime.close()
        if txn.quarantined:
            proof["quarantined"] = True
        if stopped is not None:
            raise stopped
        raise _device_error(txn, error) from None
    runtime.close()
    proof["terminal"] = True
    txn.sync()


def _device_undo_state(view):
    rows = view["receipt"]["actions"]
    if view.get("quarantined"):
        return "quarantined"
    return "undone" if rows and all(row["state"] == "undone" for row in rows) else "pending"


def _device_undo_save(journal, digest, view):
    """The undo's own journal, beside the receipt it undoes: where each action is, and whether it quarantined. Durable at
    every state of the undo, so that a recovery that is killed leaves what it did (and a later check sees it)."""
    _durable_runner_record(journal, json.dumps({"source_sha256": digest, "state": _device_undo_state(view), "device": view},
                                               separators=(",", ":")))


def _device_undo_journal(journal, digest, view, check):
    """The view an undo starts from: an earlier undo's journal of this receipt when there is one (its states are later
    than the receipt's own), else the receipt's. A journal of another receipt, or one that does not say what the receipt
    says, is refused before any device is touched. An undo that quarantined is no state a later phase may clear: neither
    another undo nor the check goes on from it, whatever the box shows now (someone may have put it back by hand). A check
    reads the same journal, to refuse, and goes on from the receipt's own view, with the sends the undo has not settled:
    a send it settled is out of its journal, and its directories off the boxes (asking for them again would find none)."""
    try:
        recorded = json.loads(_private_read_record(journal))
    except FileNotFoundError:
        return view
    except (OSError, ValueError, RecursionError):
        raise _RunnerRefusal("UNDO_UNVERIFIED", "the undo journal is unreadable; keep the lease quarantined") from None
    try:
        again = recorded["device"]
        rows, first = again["receipt"]["actions"], view["receipt"]["actions"]
        same = (recorded["source_sha256"] == digest and recorded["state"] in ("pending", "undone", "quarantined")
                and recorded["state"] == _device_undo_state(again)
                and [(r["n"], r["kind"], r["device"]) for r in rows] == [(r["n"], r["kind"], r["device"]) for r in first]
                and {k: v.get("before") for k, v in again["receipt"]["fingerprints"].items()}
                == {k: v.get("before") for k, v in view["receipt"]["fingerprints"].items()}
                and sorted(again["private"]) == sorted(view["private"]))
    except (KeyError, TypeError, AttributeError):
        same = False
    if not same:
        raise _RunnerRefusal("UNDO_UNVERIFIED", "the undo journal is not this receipt's; keep the lease quarantined")
    if recorded["state"] == "quarantined":
        raise _RunnerRefusal("UNDO_UNVERIFIED", "an earlier undo of this receipt quarantined; keep the lease quarantined")
    if not check:
        return again
    view = copy.deepcopy(view)
    for n, record in view["private"].items():
        if isinstance(record, dict) and isinstance(again["private"].get(n), dict):
            record["sends"] = copy.deepcopy(again["private"][n].get("sends", []))
    return view


def _device_unknowns_path(path):
    """The undo journal's append-only part (R20-1 fix 6 S2): every unknown an undo-write or a check-write of the receipt
    at `path` found, one line each, `{"source_sha256", "n", "token"}` (token null: the action's read-back), or the
    receipt's own (R20-1 fix 7 U3), `{"receipt", "source_sha256"}` (an unreadable final fingerprint:
    engine.RECEIPT_UNKNOWNS)."""
    return path + ".undo.unknown"


def _device_unknown_append(ledger, digest, n, token):
    """Append one unknown to the ledger, durably (the line fsynced, and the directory when the ledger is new), before
    the phase's receipt says it. Only ever appended: no line is rewritten or removed, and nothing else is touched (a
    check-write's verification consumes no proof by it). `n` None: the receipt's own unknown, `token` saying which."""
    if n is None:
        if token not in _device_engine().RECEIPT_UNKNOWNS:
            raise ValueError("no receipt-level unknown")
        row = {"receipt": token, "source_sha256": digest}
    else:
        row = {"source_sha256": digest, "n": n, "token": token}
    line = (json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")
    parent = os.open(os.path.dirname(ledger) or ".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        leaf = os.path.basename(ledger)
        try:
            fd = os.open(leaf, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW, dir_fd=parent)
            made = False
        except FileNotFoundError:
            fd = os.open(leaf, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
            made = True
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid()
                    or info.st_mode & 0o777 != 0o600 or info.st_size + len(line) > _PHASE_INPUT_LIMIT):
                raise ValueError("the undo journal's unknowns are not a small private regular file")
            if os.write(fd, line) != len(line):
                raise OSError("the unknown was not appended whole")
            os.fsync(fd)
        finally:
            os.close(fd)
        if made:
            os.fsync(parent)
    finally:
        os.close(parent)


def _device_unknowns(ledger, digest, view):
    """(the view with every unknown of the ledger in it, the receipt-level unknowns): an action's read-back unknown
    (state `unknown`), a send's unknown (its `unknown`; a token the view no longer holds makes the action unknown), and
    the receipt's own (R20-1 fix 7 U3: the recovery carries them, and proves nothing). A ledger that is unreadable, out
    of shape (a line cut short included) or not this receipt's is refused before any device is touched."""
    receipt = set()
    try:
        raw = _private_read_record(ledger)
    except FileNotFoundError:
        return view, receipt
    except (OSError, ValueError):
        raise _RunnerRefusal("UNDO_UNVERIFIED", "the undo journal's unknowns are unreadable; keep the lease quarantined") from None
    view = copy.deepcopy(view)
    try:
        text = raw.decode("ascii")
        if not text.endswith("\n"):
            raise ValueError()
        rows = {str(row["n"]): row for row in view["receipt"]["actions"]}
        for line in text[:-1].split("\n"):
            found = json.loads(line)
            if isinstance(found, dict) and "receipt" in found:
                if (sorted(found) != ["receipt", "source_sha256"] or found["source_sha256"] != digest
                        or found["receipt"] not in _device_engine().RECEIPT_UNKNOWNS):
                    raise ValueError()
                receipt.add(found["receipt"])
                continue
            n, token = found["n"], found["token"]
            if (sorted(found) != ["n", "source_sha256", "token"] or found["source_sha256"] != digest
                    or type(n) is not int or str(n) not in rows or str(n) not in view["private"]
                    or not (token is None or (isinstance(token, str) and re.fullmatch(r"[a-f0-9]{32}", token)))):
                raise ValueError()
            sends = [send for send in view["private"][str(n)].get("sends", []) if send.get("token") == token]
            for send in sends:
                send["unknown"] = True
            if token is None or not sends:
                rows[str(n)]["state"] = "unknown"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise _RunnerRefusal("UNDO_UNVERIFIED", "the undo journal's unknowns are not this receipt's; keep the lease "
                                                "quarantined") from None
    return view, sorted(receipt)


def _device_undo_or_check(testbed, scope, path, digest, result, check):
    """undo-write and check-write of a device receipt: a managed-write's, or (setting {"device": "run"}) a run's. The
    private recovery record holds what the inverse needs; every undo is journalled in this phase's own receipt before it
    is sent and each is settled by a read-back, so a recovery that is killed may be run again. check-write proves the
    result without a write to any device."""
    engine = _device_engine()
    run = scope["setting"]["device"] == "run"
    source = _private_read_recovery(path, "run" if run else "managed-write", digest)
    view, prior = source.get("device"), source.get("write")
    if (not isinstance(view, dict) or view.get("quarantined") is not False or not isinstance(view.get("receipt"), dict)
            or (not run and (not isinstance(prior, dict) or prior.get("quarantined")
                             or any(prior.get(k) != v for k, v in scope.items())))):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "no unconflicted device receipt of this lease, fence and job; "
                                                 "keep the lease quarantined")
    ctx = _device_context()
    try:  # (G5 before anything: a context of another job, lease or fence reaches no device, not even for a read)
        engine.check_scope(ctx, scope["job"], scope["lease"], scope["fence"])
    except engine.Refusal as error:
        raise _device_error(None, error) from None
    try:
        touched = {name for record in view["private"].values() for name in record["devices"]}
        recorded, containers = source.get("host_keys"), source.get("containers")
        names = sorted(touched | (set(recorded) if isinstance(recorded, dict) else set())
                       | (set(containers) if isinstance(containers, dict) else set()))
    except (KeyError, TypeError, AttributeError):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "the device receipt is out of shape; keep the lease quarantined") from None
    scope_devices = {name: testbed.devices[name] for name in names if name in testbed.devices}
    if set(scope_devices) != set(names) or not set(names) <= set(ctx.devices):
        raise _RunnerRefusal("WRITE_UNVERIFIED", "a device of the receipt is no device of this testbed; keep the lease quarantined")
    transport = _DeviceTransport(testbed, ctx)
    for name in sorted(scope_devices):  # (G1 before the host-key read: QE's endpoint of each device is no outside one)
        if ctx.devices[name].connection != "docker":
            try:
                # Resolve the manager alias once. This exact connection is guarded, prefetched and reused by SSH setup.
                connection = _private_session_connection(scope_devices[name])
                transport.connections[name] = connection
                transport._refuse_the_console(name, scope_devices[name], connection)
            except engine.Refusal as error:
                raise _device_error(None, error) from None
    journal = path + ".undo.json"
    proof = result["write"] = {**scope, "before_sha256": None, "terminal": True, "source_sha256": digest, "rollback": False}
    try:
        view = _device_undo_journal(journal, digest, view, check)  # (an earlier undo's own journal first: where it got to)
        # (then every unknown an earlier undo-write or check-write of this receipt found: final, whatever the rest says)
        view, carried = _device_unknowns(_device_unknowns_path(path), digest, view)
    except _RunnerRefusal:
        proof["quarantined"] = True
        raise
    runtime = engine.Runtime(_device_host(), ctx, transport, phase=result["phase"], clock=_DEVICE_CLOCK,
                             deadline=_DEVICE_CLOCK.time() + engine.cleanup_seconds(
                                 len(view["receipt"]["actions"]), max(1, len(view["receipt"]["fingerprints"]))))
    config = {"out": result, "runtime": runtime, "phase": result["phase"], "job": scope["job"], "lease": scope["lease"],
              "fence": scope["fence"],
              "unknowns": lambda n, token: _device_unknown_append(_device_unknowns_path(path), digest, n, token),
              "receipt_unknowns": carried}
    if not check:
        config["journal"] = lambda recovery: _device_undo_save(journal, digest, recovery)
        config["holds"] = _device_holds(scope["lease"], scope["fence"])  # (an undo gives back what the action held)
    try:
        txn = engine.resume(_device_host(), config, view)
    except engine.Refusal as error:
        runtime.close()
        raise _device_error(None, error) from None
    txn.sync()
    try:
        # (the SSH devices' host keys as the write found them, and each docker device's container, before any inverse; each
        # read ends with the phase's deadline. R20-1 fix 10 T3: host keys for the SSH devices only)
        end = time.monotonic() + max(0.0, runtime.deadline - _DEVICE_CLOCK.time())
        docker = {name for name in scope_devices if ctx.devices[name].connection == "docker"}
        _private_ssh_expect(source, {name: device for name, device in scope_devices.items() if name not in docker}, end,
                            transport.connections)
        _private_docker_expect(source, docker, end)
        try:
            done = txn.verify() if check else txn.undo_all()
        except (engine.Unknown, engine.Conflict):
            done = False
        _private_ssh_changed()
        _private_docker_changed()
    except _ManagedConflict as conflict:  # (a changed host key or container, refused before the inverse or met on its way)
        if conflict.stage not in ("host key changed", "container changed"):
            raise
        txn.quarantine(str(conflict).replace("; keep the lease quarantined", ""))
        done = False
    except _RunnerRefusal as refusal:  # (a verified session that timed out: unknown, so the lease stays quarantined)
        if getattr(refusal, "stage", None) != "timed out":
            raise
        txn.quarantine("%s; no inverse was sent" % str(refusal).replace("; keep the lease quarantined", ""))
        done = False
    finally:
        runtime.close()
    if not txn.finish() or not done:
        proof["quarantined"] = True
        raise _device_error(txn, ValueError("the device change was not proved restored"))
    proof["rollback"] = True


DEVICE_READ_DEVICES = 128  # (R27: one read-only device-read phase may read more devices; its seconds are unchanged)


def _device_read(testbed, result):
    """The read-only device-read phase (D5): each device of Lab's context (or ILAI_REPRO_DEVICES) as `device_read`: its
    kind against QE's, its interfaces against the context's, the pairs by link, its fingerprint and the tools' versions."""
    engine = _device_engine()
    ctx = _device_context()
    names = _devices() or sorted(ctx.devices)
    if not 1 <= len(names) <= DEVICE_READ_DEVICES or len(set(names)) != len(names) or not set(names) <= set(ctx.devices):
        raise ValueError("device-read reads one to %d devices of Lab's device context (ILAI_REPRO_DEVICES)"
                         % DEVICE_READ_DEVICES)
    missing = [name for name in names if name not in testbed.devices]
    if missing:
        raise _RunnerRefusal("DEVICE_UNAVAILABLE", "%s is no device of this testbed" % _private_known_secrets(missing[0]))
    report = result["device_read"] = {"runner": RUNNER_VERSION, "pairs": engine.pairs(ctx), "devices": {}}
    runtime = engine.Runtime(_device_host(), ctx, _DeviceTransport(testbed, ctx), phase="device-read", clock=_DEVICE_CLOCK,
                             deadline=_DEVICE_CLOCK.time() + engine.DEVICE_READ_SECONDS)
    try:
        for name in names:
            device = testbed.devices[name]
            if runtime.remaining() <= 0:  # (the read's total budget: a device it leaves no time for is reported, not read)
                row = {"kind": ctx.devices[name].kind, "error": "ILAI: %s was not read: the device-read time ran out" % (
                    _private_known_secrets(name))}
                result["errors"].append(row["error"])
                report["devices"][name] = row
                continue
            try:
                row = engine.read_device(runtime, name, {"type": getattr(device, "type", None), "role": getattr(device, "role", None)})
            except InterruptedError:
                raise
            except Exception as error:
                text = _scrub(_private_error_message(error))
                row = {"kind": ctx.devices[name].kind, "error": text if text.startswith("ILAI: ") else "ILAI: " + text}
                result["errors"].append(row["error"])
            report["devices"][name] = row
    finally:
        runtime.close()


def _device_exec(testbed, result):
    """The exec phase (D5, Q3; runner 25's F3): ONE plain argv on ONE device, and nothing else.

    Lab sends `ILAI_REPRO_EXEC` ({"line", "class", "seconds"} and an optional "token", parsed strictly), one device by
    `ILAI_REPRO_DEVICES`, and the lease's job, fence and lease in `ILAI_REPRO_SITE_LEASE`/`_SITE_FENCE`/`ILAI_REPRO_JOB`,
    which must be the device context's own as a device step's must (G5); the lease's private directory
    (ILAI_REPRO_STAGE_DIR) holds the phase's claim.

    The line is a plain argv and nothing else: `ilai_device_exec.shape_problem` refuses every shell metacharacter, every
    quote, a backslash, an `=`, a newline, a tab, any control/format/bidi/surrogate character and any non-ASCII character,
    so there is no shell to lex and no redirection to follow (a run writes to the scratch directory through the runner's
    own capture, never through `>`). The runner re-derives the line's class itself (`ilai_device_exec._classify_command`)
    and sends ONLY a line it reads as `read`, `benign` or `reversible`, at or below Lab's stamp: a refused line is
    DEVICE_EXEC_REFUSED whatever Lab stamped and whoever approved it (the deny table comes first, and an unknown program is
    refused), and a class above the stamp is DEVICE_EXEC_CLASS. The runner can only be as safe as what it models.

    Before anything is dispatched the phase takes an exclusive, durable claim on the line -- sha256(device, lease, fence,
    job, the token Lab gave or the line's digest), opened O_EXCL, fsynced, state `unknown`, with the send's token and a
    per-run id in it -- so one line is never sent twice for one lease and fence: a claim that exists is
    DEVICE_EXEC_REPLAY, and nothing is sent, whether Lab named the token or not. The claim is written BEFORE the send and
    settled after it, and an interrupted send (SIGTERM, a stop, a crash) leaves it `unknown` -- the phase's own `finally`
    settles it and journals the receipt on the way out. What it does send runs as the plain argv it is, wrapped in its own
    `timeout -k 5 <seconds>` (never past the lease's end), inside the same send marker, journal and interface guard a
    handler's command runs in (the engine's `Runtime.exec_line`); the box is then asked whether the send ended, and anything
    but `ended` leaves the claim and the receipt unknown and the lease quarantined, and nothing is ever retried.

    A docker device, and a device of a kind Lab never writes to, take no exec line. The published receipt holds no raw line:
    its sha256 and length, the class and reasons, the device, the exit status, the durations and a bounded, redacted
    output (in bytes, as the stream carried them)."""
    engine = _device_engine()
    handler = engine.exec_handler()
    if handler is None:
        raise _RunnerRefusal("DEVICE_EXEC_REFUSED", "this runner has no exec module it was released with beside it, so a "
                                                    "command line is refused (R20-1 fix 9)")
    line, stamped, seconds, lab_token = _exec_request()
    names = _devices()
    if len(names) != 1:
        raise _RunnerRefusal("DEVICE_EXEC_REFUSED", "the exec phase names exactly one device (ILAI_REPRO_DEVICES)")
    name = names[0]
    ctx = _device_context()
    if name not in ctx.devices or name not in testbed.devices:
        raise _RunnerRefusal("DEVICE_UNAVAILABLE", "%s is no device of this testbed" % _private_known_secrets(name))
    if ctx.devices[name].kind in ("unknown", "link_monitor"):
        raise _RunnerRefusal("DEVICE_EXEC_REFUSED", "%s is a device of a kind Lab never writes to, so it takes no "
                                                    "attended line (§1.3)" % _private_known_secrets(name))
    if ctx.devices[name].connection == "docker":
        raise _RunnerRefusal("DEVICE_EXEC_REFUSED", "%s is a docker device: an exec line runs on a device the runner "
                                                    "reaches by SSH, and a docker device takes no held action or "
                                                    "attended line" % _private_known_secrets(name))
    lease, fence = os.environ.get("ILAI_REPRO_SITE_LEASE", ""), os.environ.get("ILAI_REPRO_SITE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    if (not CAPTURE_JOB.fullmatch(lease) or not CAPTURE_JOB.fullmatch(job)
            or not re.fullmatch(r"[1-9][0-9]{0,15}", fence) or int(fence) > 2 ** 53 - 1):
        raise _RunnerRefusal("DEVICE_FENCE_REQUIRED", "an exec line needs Lab's held lease, fence and job")
    try:
        engine.check_scope(ctx, job, lease, int(fence))  # (G5 first: a stale context is no reason to look further)
    except engine.Refusal as error:
        raise _device_error(None, error) from None
    claim_path, claim_key = _exec_claim_path(_exec_stage(lease, int(fence)), name, line, lease, int(fence), job,
                                             lab_token)
    run_id = os.urandom(16).hex()  # (one id per invocation: what the claim, the receipt and the send all name)
    receipt = result["device_exec"] = {"runner": RUNNER_VERSION, "device": name, "run": run_id,
                                      "line_sha256": _exec_digest(line), "line_length": len(line), "stamped": stamped,
                                      "class": None, "reasons": [], "inverse": [], "changed": [], "sendable": None,
                                      "seconds": seconds, "exit_code": None, "output": "", "output_bytes": 0,
                                      "truncated": 0, "settle": None, "outcome": "unknown", "duration_ms": None,
                                      "claim": claim_key, "send": None}
    taken = {"token": None}  # (the claim's send token, once it is taken: the only thing that settles it)

    def claim():
        # (the exclusive claim, durably, before anything is dispatched: it holds the send's token and this run's id, so a
        # later invocation reads it and never resends; an interrupted send leaves it `unknown`)
        token = _exec_claim(claim_path, claim_key, name, line, lease, int(fence), job, run_id)
        taken["token"] = token
        receipt["send"] = {"claim": claim_key, "run": run_id, "devices": [], "opened": {}}
        _exec_journal(result)
        return token

    def journal(send):
        # (the send, by its claim: the token itself stays in the 0600 claim file, where the redaction of every published
        # byte cannot turn it into a mask and a person can read it)
        receipt["send"] = {"claim": claim_key, "run": run_id, "devices": list(send["devices"]),
                           "opened": dict(send["opened"])}
        _exec_journal(result)

    runtime = engine.Runtime(_device_host(), ctx, _DeviceTransport(testbed, ctx), phase="exec", clock=_DEVICE_CLOCK,
                             deadline=_DEVICE_CLOCK.time() + engine.EXEC_PHASE_SECONDS)
    started = _DEVICE_CLOCK.time()
    row, settled = None, False
    try:
        try:
            row = handler.run(runtime, {"name": name, "line": line, "stamped": stamped, "seconds": seconds,
                                        "claim": claim, "journal": journal})
        except engine.Refusal as error:
            # (nothing was sent: the classifier's refusals, a class above Lab's stamp, the lease's end, or a guard)
            if error.code == "class":
                raise _RunnerRefusal("DEVICE_EXEC_CLASS", _portal_text(error)) from None  # (R20-4's own code, below)
            if error.code in engine.EXEC_REFUSALS or error.code in ("not-modelled", "time"):
                raise _RunnerRefusal("DEVICE_EXEC_REFUSED", _portal_text(error)) from None
            raise _device_error(None, error) from None
        output, cut = _limit_output(row["stdout"] or "")
        receipt.update({"class": row["class"], "reasons": list(row["reasons"]), "inverse": list(row["inverse"]),
                        "changed": list(row["changed"]), "sendable": row["sendable"], "exit_code": row["exit_code"],
                        "seconds_used": row["seconds_used"], "truncated": cut,
                        "output_bytes": len((row["stdout"] or "").encode("utf-8", "surrogateescape")),
                        "output": _redact(output)[-DIAG_LIMIT:], "settle": row["settle"], "outcome": row["outcome"],
                        "duration_ms": int((_DEVICE_CLOCK.time() - started) * 1000),
                        "send": {"claim": claim_key, "run": run_id, "devices": list(row["send"]["devices"]),
                                 "opened": dict(row["send"]["opened"])}})
        if row["stderr"]:
            receipt["stderr"] = _redact(_limit_output(row["stderr"])[0])[-DIAG_LIMIT:]
        if row["failure"]:
            receipt["failure"] = _redact(str(row["failure"]))[:400]  # (the transport's own, masked as everything else)
        try:
            _exec_claim_settle(claim_path, claim_key, row["send"]["token"], row["outcome"], row["settle"])
        except Exception as error:  # (a claim that cannot be settled stays `unknown`, which is what it says)
            receipt["claim_error"] = _redact(_private_error_message(error))[:200]
        settled = True
    finally:
        runtime.close()
        if taken["token"] is not None and not settled:
            # (P1-6: an interrupted send -- a SIGTERM, a stop, a crash of the send -- is settled on the way out, `unknown`
            # and never resent, and the receipt says so before anything else reads it)
            try:
                _exec_claim_settle(claim_path, claim_key, taken["token"], "unknown", "interrupted")
            except Exception:
                pass  # (a claim that cannot be settled stays `unknown`, which is what it says)
            receipt.update({"outcome": "unknown", "settle": "interrupted",
                            "duration_ms": int((_DEVICE_CLOCK.time() - started) * 1000)})
            try:
                _exec_journal(result)
            except Exception:
                pass
    if row["outcome"] != "ran":
        raise _ManagedConflict("DEVICE_QUARANTINED", "%s: the exec line is not known to have ended on the box (%s)%s" % (
            _private_known_secrets(name), row["settle"] or "the check did not answer",
            ": " + receipt["failure"] if receipt.get("failure") else ""))


EXEC_KEYS = ("line", "class", "seconds")
EXEC_OPTIONAL = ("token",)
EXEC_CLAIM_LEAF = "device-exec-%s.json"


def _exec_digest(text):
    """The sha256 of one line, as the receipt and the claim record it: its bytes, strictly (a lone surrogate is no text,
    and is refused before it is ever digested)."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _exec_no_repeat(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise ValueError("a repeated key")
        found[key] = value
    return found


def _exec_no_constant(name):
    raise ValueError("not strict JSON")


def _exec_request():
    """ILAI_REPRO_EXEC (D5, Q3): ONE JSON object {"line", "class", "seconds"} and an optional "token", parsed strictly, and
    one line of strict UTF-8. Unknown keys, a wrong type, a repeated key, a line that is not one plain argv of up to 500
    characters (or that does not encode as UTF-8: a lone surrogate is no text), a class that is no class, seconds outside
    1..120 and a token that is not 32 hexadecimal digits are all refused, before anything is read from a device."""
    engine = _device_engine()
    refusal = _RunnerRefusal("DEVICE_EXEC_REFUSED", "the exec phase needs Lab's one line: ILAI_REPRO_EXEC as "
                                                    "{\"line\", \"class\", \"seconds\"}")
    text = os.environ.get("ILAI_REPRO_EXEC", "")
    if not text or len(text) > 8192:
        raise refusal
    try:
        text.encode("utf-8")  # (the variable itself is strict UTF-8: no surrogateescape byte reaches the classifier)
    except UnicodeEncodeError:
        raise refusal from None
    try:
        found = json.loads(text, object_pairs_hook=_exec_no_repeat, parse_constant=_exec_no_constant)
    except (ValueError, RecursionError):
        raise refusal from None
    if not isinstance(found, dict):
        raise refusal
    keys = set(found)
    if not set(EXEC_KEYS) <= keys or keys - set(EXEC_KEYS) - set(EXEC_OPTIONAL):
        raise refusal  # (every member, and no other)
    line, stamped, seconds = found["line"], found["class"], found["seconds"]
    if not isinstance(line, str) or not 1 <= len(line) <= engine.EXEC_LINE:
        raise refusal
    try:
        line.encode("utf-8")  # (a lone surrogate (`\udcff`) is no line Lab wrote)
    except UnicodeEncodeError:
        raise refusal from None
    if (not isinstance(stamped, str) or stamped not in engine.EXEC_CLASSES
            or type(seconds) is not int or not 1 <= seconds <= engine.EXEC_SECONDS):
        raise refusal
    token = found.get("token")
    if token is not None and (not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token)):
        raise refusal
    return line, stamped, seconds, token


def _exec_journal(result, what="an exec line"):
    """The exec phase's journal: its receipt, on disk and fsynced, before anything is sent (T1: journal first, then act).
    Without a durable receipt path the phase refuses, as a device step refuses without its journal."""
    out = os.environ.get("ILAI_REPRO_OUT", "")
    if not out:
        raise _RunnerRefusal("DEVICE_EXEC_REFUSED", "%s needs the phase's receipt path (ILAI_REPRO_OUT)" % what)
    out = os.path.abspath(out)
    if out.endswith((".private.json", ".undo.json")):
        raise ValueError("published output must not replace a private receipt or undo journal")
    _durable_runner_record(out, _private_receipt_text(result))


def _exec_stage(lease, fence, what="an exec line", code="DEVICE_EXEC_REFUSED"):
    """The lease's private directory (ILAI_REPRO_STAGE_DIR), where the exec phase keeps its claims as the device holds are
    kept: the runner's own, mode 0700, of this lease and fence, or nothing is claimed and nothing is sent."""
    path = os.environ.get("ILAI_REPRO_STAGE_DIR", "")
    refusal = _RunnerRefusal(code, "%s needs the lease's private directory for its claim "
                                   "(ILAI_REPRO_STAGE_DIR, _LEASE and _FENCE)" % what)
    if (not os.path.isabs(path) or os.environ.get("ILAI_REPRO_STAGE_LEASE", "") != lease
            or os.environ.get("ILAI_REPRO_STAGE_FENCE", "") != str(fence)):
        raise refusal
    try:
        directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        raise refusal from None
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o777 != 0o700:
            raise refusal
    finally:
        os.close(directory)
    return path


def _exec_claim_path(stage, name, line, lease, fence, job, token=None, leaf=EXEC_CLAIM_LEAF):
    """(the claim's path, its key): sha256(device, lease, fence, job, the token Lab gave or the line's digest), one file per
    claim in the lease's private directory. A token Lab names makes the phase idempotent by name: the same token is the
    same claim, and a claim that exists is never sent again."""
    identity = "token:" + token if token is not None else "line:" + _exec_digest(line)
    key = _exec_digest("\0".join((name, lease, str(fence), job, identity)))
    return os.path.join(stage, leaf % key), key


def _exec_claim_state(path):
    """What a claim on disk says: its state, or `unreadable`."""
    try:
        with open(path) as handle:
            return str(json.load(handle).get("state"))
    except (OSError, ValueError, AttributeError):
        return "unreadable"


def _exec_claim(path, key, name, line, lease, fence, job, run_id, code="DEVICE_EXEC_REPLAY", what="line"):
    """The exec phase's exclusive, durable claim on ONE line: opened O_EXCL and fsynced with state `unknown`, this run's id
    and the send's token before anything is dispatched. A claim that already exists refuses (replay: the line is never
    resent for this lease and fence) and reports the state it is in. Returns the send's token."""
    token = os.urandom(16).hex()
    record = {"claim": key, "token": token, "state": "unknown", "device": name, "run": run_id,
              "line_sha256": _exec_digest(line), "line_length": len(line), "lease": lease, "fence": fence, "job": job,
              "runner": RUNNER_VERSION}
    parent = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fd = os.open(os.path.basename(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        except FileExistsError:
            raise _RunnerRefusal(code, "%s: this %s is already claimed for this lease and fence (state "
                                      "%s); it is never resent" % (
                                          _private_known_secrets(name), what, _exec_claim_state(path))) from None
        with os.fdopen(fd, "w") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.fsync(parent)
    finally:
        os.close(parent)
    return token


def _exec_claim_settle(path, key, token, outcome, settle):
    """Write what the phase found into its claim, atomically and durably, for the person who reads it: the state (`ended`
    or `unknown`), the send's token and the box's word. Only the phase that made the claim writes it."""
    try:
        with open(path) as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return
    if not isinstance(record, dict) or record.get("claim") != key or record.get("token") != token:
        return  # (not this phase's claim: it is never rewritten)
    record.update(state="ended" if outcome == "ran" else "unknown", settle=settle, outcome=outcome)
    parent = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temp = ".exec-claim-" + os.urandom(8).hex()
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        with os.fdopen(fd, "w") as handle:
            json.dump(record, handle, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, os.path.basename(path), src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(temp, dir_fd=parent)
        except FileNotFoundError:
            pass
        os.close(parent)

# ---- the shell phase (runner 29): ANY line on ONE device, and the files it needs in and brings back ----
SHELL_KEYS = ("device", "where", "line", "seconds")
SHELL_OPTIONAL = ("put", "fetch", "token")
SHELL_WHERE = ("host", "container")
SHELL_LINE = 16384  # characters of one line (a heredoc-free line is far shorter; this is the receipt's own bound)
SHELL_SECONDS = 1800  # the longest a line may run on the box (its own `timeout -k 10`), as a device step's
SHELL_MARGIN_SECONDS = 30  # the runner's own wait past the box's bound (its timeout, the answer's travel)
SHELL_OUTPUT = OUTPUT_LIMIT  # bytes kept of each stream -- its TAIL; the size each stream had is kept too
SHELL_PUT_FILES = 16
SHELL_PUT_BYTES = 256 * 1024 * 1024  # a put's total, all files together
SHELL_FETCH_FILES = 16
SHELL_FETCH_BYTES = 2 * 1024 * 1024 * 1024  # a fetch's total, all files together: a perf.data or a core included
SHELL_CLAIM_LEAF = "device-shell-%s.json"
SHELL_LEAF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
# (one absolute path: plain segments, at most 16 of them, no glob and no shell word -- shell syntax belongs in the line)
SHELL_PATH = re.compile(r"/(?:[A-Za-z0-9._@+,:%~=+-]{1,255}/?){1,16}")


def _device_shell(testbed, result):
    """The shell phase (runner 29): ANY shell line on ONE device of the testbed, and the files it needs in and back.

    This is the one phase with no allowlist and no classification: the line is sent as it is, under `bash -lc`, because a
    person approved debugging on this lease and performance, core and memory work needs `perf`, `gdb`, `strace`, per-thread
    CPU and a process's own /proc files -- none of which a typed table can cover. What is bounded is the RUN, never what
    the line may do: the line runs inside its own `timeout -k 10 <seconds>` on the box (1 to SHELL_SECONDS, never past the
    lease's end when the device context gives it), the runner waits SHELL_MARGIN_SECONDS past that, and each stream is kept
    as its last SHELL_OUTPUT bytes with the size it had (`truncated` says how much was cut).

    `where` says where the line runs: `host` on the gateway VM itself (the runner's verified SSH login, as root or through
    `sudo -n`, the same session the device engine's own changes use), or `container` inside the gateway's dataplane
    container, which is `infiot_spoke` or, for a controller, `infiot_ctrlr` (QE's own names) -- with a `timeout` on both
    sides of `docker exec`, because the client dying is not the container's process dying. The devices this reaches are
    the ones the runner reaches by SSH and SFTP: a gateway, a client, a router -- every kind of the testbed's own devices.
    `where: container` is a gateway's (only it has a dataplane container), the hypervisor and the console host are no
    device of the testbed, and a docker device has no SFTP session: each is refused before a byte is sent.

    `put` uploads files Lab left in the lease's private stage (ILAI_REPRO_STAGE_DIR) by SFTP before the line, and `fetch`
    copies named remote files back into that stage after it, each with its sha256, within SHELL_FETCH_BYTES in all -- so
    the chat can run `perf report` or `gdb` on them locally, with a binary of its own `put`. Nothing of that is published
    but what `_redact` leaves: the line, the output, and each file's name, size and digest.

    Before anything is sent the phase takes its exclusive, durable claim on the line -- sha256(device, lease, fence, job,
    Lab's token or the line's digest) in the lease's stage, opened O_EXCL and fsynced with state `unknown`, the send's
    token and this run's id -- so one line is never sent twice for one lease and fence: a claim that exists is
    DEVICE_SHELL_REPLAY, and nothing is sent. The claim is written BEFORE the send and settled after it; a line whose send
    did not answer leaves it `unknown`, the receipt `unknown`, and the lease quarantined (DEVICE_QUARANTINED), and nothing
    is ever retried. The receipt is journalled, fsynced, before the first byte and at every step of the way.

    The device is marked changed by hand in the result (`hand_changed`) with each `put` destination: Lab's restore of the
    lease recreates the container and removes those, and a change made on the host is the person's, which Lab says plainly.
    """
    spec = _shell_request()
    name, where, line, seconds = spec["device"], spec["where"], spec["line"], spec["seconds"]
    device = testbed.devices.get(name)
    if device is None:
        raise _RunnerRefusal("DEVICE_UNAVAILABLE", "%s is no device of this testbed" % _private_known_secrets(name))
    lease, fence = os.environ.get("ILAI_REPRO_SITE_LEASE", ""), os.environ.get("ILAI_REPRO_SITE_FENCE", "")
    job = os.environ.get("ILAI_REPRO_JOB", "")
    if (not CAPTURE_JOB.fullmatch(lease) or not CAPTURE_JOB.fullmatch(job)
            or not re.fullmatch(r"[1-9][0-9]{0,15}", fence) or int(fence) > 2 ** 53 - 1):
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "a shell line needs Lab's held lease, fence and job")
    ctx = _shell_context(name, job, lease, int(fence))
    if ctx is not None and ctx.devices[name].connection == "docker":
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s is a docker device: a shell line runs on a device the runner "
                                                    "reaches by SSH, and a docker device has no SFTP session" % (
                                                        _private_known_secrets(name)))
    effective = _shell_seconds(seconds, ctx)
    container = _shell_container(name, where, device, ctx)
    stage = _exec_stage(lease, int(fence), what="a shell line", code="DEVICE_SHELL_REFUSED")
    claim_path, claim_key = _exec_claim_path(stage, name, line, lease, int(fence), job, spec["token"],
                                             leaf=SHELL_CLAIM_LEAF)
    run_id = os.urandom(16).hex()  # (one id per invocation: what the claim, the receipt and the send all name)
    receipt = result["shell"] = {
        "runner": RUNNER_VERSION, "device": name, "where": where, "run": run_id, "line": _redact(line)[:2000],
        "line_sha256": _exec_digest(line), "line_length": len(line), "seconds": seconds, "seconds_used": effective,
        "exit_code": None, "output": "", "output_bytes": 0, "truncated": 0, "stderr": "", "stderr_bytes": 0,
        "stderr_truncated": 0, "put": [], "put_destinations": [], "fetch": [], "hand_changed": [name],
        "duration_ms": None, "claim": claim_key, "send": None, "outcome": "unknown", "settle": None,
    }
    taken = {"token": None}  # (the claim's send token, once it is taken: the only thing that settles it)
    state = {"sent": False, "answered": False}

    def claim():
        # (the exclusive claim, durably, before anything is dispatched: it holds the send's token and this run's id, so a
        # later invocation reads it and never resends; an interrupted send leaves it `unknown`)
        token = _exec_claim(claim_path, claim_key, name, line, lease, int(fence), job, run_id,
                            code="DEVICE_SHELL_REPLAY", what="line")
        taken["token"] = token
        receipt["send"] = {"claim": claim_key, "run": run_id}
        _exec_journal(result, what="a shell line")
        return token

    started = time.monotonic()
    settled = False
    try:
        claim()
        with _gateway_sftp(device) as channel:  # one verified session for the uploads, the line and the fetches
            put = []
            for item in spec["put"]:
                put.append(_shell_put_file(channel, stage, item))
            receipt["put"] = put
            receipt["put_destinations"] = [item["to"] for item in put]
            state["sent"] = True
            output, errors, status, out_bytes, err_bytes = channel.run_tail(
                _shell_command(line, effective, container), effective + SHELL_MARGIN_SECONDS, SHELL_OUTPUT)
            state["answered"] = True
            receipt.update({
                "exit_code": status, "output": _redact(output)[-SHELL_OUTPUT:],
                "output_bytes": out_bytes, "truncated": max(0, out_bytes - SHELL_OUTPUT),
                "stderr": _redact(errors)[-SHELL_OUTPUT:], "stderr_bytes": err_bytes,
                "stderr_truncated": max(0, err_bytes - SHELL_OUTPUT),
            })
            fetched, total = [], 0
            for at, path in enumerate(spec["fetch"], 1):
                row = _shell_fetch_file(channel, stage, path, at, SHELL_FETCH_BYTES - total)
                fetched.append(row)
                total += row["bytes"]
                receipt["fetch"] = list(fetched)
            receipt["fetch"] = fetched
        receipt.update({"outcome": "ran", "settle": "ended",
                        "duration_ms": int((time.monotonic() - started) * 1000)})
        _exec_claim_settle(claim_path, claim_key, taken["token"], "ran", "ended")
        settled = True
    except InterruptedError:
        raise  # (a stop ends the phase: the `finally` settles the claim `unknown` and journals it)
    except BaseException as error:
        receipt.update({"outcome": "unknown", "settle": "unknown",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                        "failure": _redact(_private_error_message(error))[:400]})
        try:
            _exec_claim_settle(claim_path, claim_key, taken["token"], "unknown", "unknown")
            settled = True
        except Exception:
            pass  # (a claim that cannot be settled stays `unknown`, which is what it says)
        try:
            _exec_journal(result, what="a shell line")
        except Exception:
            pass
        if state["sent"] and not state["answered"]:
            # (a byte reached the box and its answer did not: what the line did there is not known, and nothing is retried)
            raise _ManagedConflict("DEVICE_QUARANTINED", "%s: the shell line is not known to have ended (%s)" % (
                _private_known_secrets(name), _redact(_private_error_message(error))[:200])) from None
        raise
    finally:
        if taken["token"] is not None and not settled:
            try:
                _exec_claim_settle(claim_path, claim_key, taken["token"], "unknown", "interrupted")
            except Exception:
                pass  # (a claim that cannot be settled stays `unknown`, which is what it says)
            receipt.update({"outcome": "unknown", "settle": "interrupted",
                            "duration_ms": int((time.monotonic() - started) * 1000)})
            try:
                _exec_journal(result, what="a shell line")
            except Exception:
                pass


def _shell_request():
    """ILAI_REPRO_SHELL (runner 29): ONE JSON object {"device", "where", "line", "seconds"} with an optional "put",
    "fetch" and "token", parsed strictly: unknown keys, a repeated key, a constant, a device name that is no plain name, a
    `where` that is neither host nor container, a line that is empty, longer than SHELL_LINE characters or not UTF-8 (a
    lone surrogate, a NUL), seconds outside 1..SHELL_SECONDS, a put or a fetch that is not the list of plain absolute paths
    this phase reads, and a token that is not 32 hexadecimal digits are all refused before anything is read from a
    device."""
    refusal = _RunnerRefusal("DEVICE_SHELL_REFUSED", "the shell phase needs Lab's one line: ILAI_REPRO_SHELL as "
                                                    "{\"device\", \"where\", \"line\", \"seconds\"}")
    text = os.environ.get("ILAI_REPRO_SHELL", "")
    if not text:
        # (a phases file's env holds plain words only: the same object arrives base64url, as the WAN probe's does)
        encoded = os.environ.get("ILAI_REPRO_SHELL_B64", "")
        if not encoded:
            raise refusal
        try:
            found = _decoded_b64_text(encoded)
        except (ValueError, TypeError, RecursionError):
            raise refusal from None
        return _shell_spec(found, refusal)
    if len(text) > _PHASE_INPUT_LIMIT:
        raise refusal
    try:
        text.encode("utf-8")  # (the variable itself is strict UTF-8: no surrogateescape byte reaches the box)
    except UnicodeEncodeError:
        raise refusal from None
    try:
        found = json.loads(text, object_pairs_hook=_exec_no_repeat, parse_constant=_exec_no_constant)
    except (ValueError, RecursionError):
        raise refusal from None
    return _shell_spec(found, refusal)


def _shell_spec(found, refusal):
    """The object the shell phase reads, checked member by member: every key it needs and no other, a device name, a
    place, one line and its bound, the files it puts and fetches, and the token Lab names it by."""
    if not isinstance(found, dict):
        raise refusal
    keys = set(found)
    if not set(SHELL_KEYS) <= keys or keys - set(SHELL_KEYS) - set(SHELL_OPTIONAL):
        raise refusal  # (every member, and no other)
    name, where, line, seconds = found["device"], found["where"], found["line"], found["seconds"]
    if not isinstance(name, str) or not _PRIVATE_DEVICE.fullmatch(name):
        raise refusal
    if where not in SHELL_WHERE:
        raise refusal
    if not isinstance(line, str) or not 1 <= len(line) <= SHELL_LINE or "\x00" in line:
        raise refusal
    try:
        line.encode("utf-8")  # (a lone surrogate (`\udcff`) is no line Lab wrote)
    except UnicodeEncodeError:
        raise refusal from None
    if type(seconds) is not int or not 1 <= seconds <= SHELL_SECONDS:
        raise refusal
    put = _shell_put(found.get("put"), refusal)
    fetch = _shell_fetch_paths(found.get("fetch"), refusal)
    token = found.get("token")
    if token is not None and (not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{32}", token)):
        raise refusal
    return {"device": name, "where": where, "line": line, "seconds": seconds, "put": put, "fetch": fetch,
            "token": token}


def _shell_put(value, refusal):
    """A put: up to SHELL_PUT_FILES `{from, to}` pairs, `from` a plain leaf of the lease's private stage and `to` an
    absolute path on the device (each named once: one file is uploaded to one place, and one place is written once)."""
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > SHELL_PUT_FILES:
        raise refusal
    files = []
    for item in value:
        if (not isinstance(item, dict) or set(item) != {"from", "to"}
                or not isinstance(item["from"], str) or not SHELL_LEAF.fullmatch(item["from"])
                or not _shell_path(item["to"])):
            raise refusal
        files.append({"from": item["from"], "to": item["to"]})
    if len({row["from"] for row in files}) != len(files) or len({row["to"] for row in files}) != len(files):
        raise refusal
    return files


def _shell_fetch_paths(value, refusal):
    """A fetch: up to SHELL_FETCH_FILES absolute paths on the device, each named once."""
    if value is None:
        return []
    if (not isinstance(value, list) or len(value) > SHELL_FETCH_FILES
            or not all(_shell_path(path) for path in value) or len(set(value)) != len(value)):
        raise refusal
    return list(value)


def _shell_path(value):
    """An absolute path on the device: plain segments only, no `.` or `..`, no control character, no glob, no shell word
    (the line is where shell syntax belongs)."""
    return (isinstance(value, str) and 1 <= len(value) <= 4096 and SHELL_PATH.fullmatch(value) is not None
            and all(part not in (".", "..") for part in value.split("/")))


def _shell_context(name, job, lease, fence):
    """The lease's device context, when Lab gives one (ILAI_REPRO_DEVICE_CONTEXT): the device is one of the lease's own,
    the job, lease and fence are the context's, and its `until` is the lease's end, which no line outlives. None when Lab
    gives none: the claim and the box's own `timeout` are then the whole bound."""
    if not os.environ.get("ILAI_REPRO_DEVICE_CONTEXT"):
        return None
    ctx = _device_context()
    try:
        _device_engine().check_scope(ctx, job, lease, fence)
    except Exception as error:  # (a stale context is no reason to look further: the engine's own refusal)
        raise _device_error(None, error) from None
    if name not in ctx.devices:
        raise _RunnerRefusal("DEVICE_UNAVAILABLE", "%s is no device of the lease's context" % _private_known_secrets(name))
    return ctx


def _shell_seconds(seconds, ctx):
    """The seconds the line gets on the box: its own, never past the lease's end less SHELL_MARGIN_SECONDS (as a device
    step is held to the lease). None left is a refusal, and nothing is sent."""
    if ctx is None:
        return seconds
    left = _DEVICE_CLOCK.from_wall(ctx.until) - _DEVICE_CLOCK.time()
    effective = min(seconds, int(left - SHELL_MARGIN_SECONDS))
    if effective <= 0:
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "the lease ends within %d seconds, so no line is started" % (
            SHELL_MARGIN_SECONDS))
    return effective


def _shell_container(name, where, device, ctx):
    """The dataplane container a `where: container` line runs in, as QE names it (infiot_spoke, or infiot_ctrlr for a
    controller), or None for the host. A gateway's only: a client or a router has no dataplane container, and the
    context says which kind a device is when Lab gives one."""
    if where != "container":
        return None
    if ctx is not None and ctx.devices[name].kind != "gateway":
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s is a %s: only a gateway has a dataplane container, so a line "
                                                    "runs on it as where: host" % (_private_known_secrets(name),
                                                                                  ctx.devices[name].kind))
    return _light_read_container(device)


def _shell_command(line, seconds, container):
    """The one command the box is sent: the line under `bash -lc`, inside its own `timeout -k 10 <seconds>` -- and, in a
    container, inside a second one after `docker exec`, so a line that outlives its bound is ended in the container too
    (the docker client dying is not the container's process dying). The line is quoted whole: no shell of the runner's
    reads it, and no word of it is ever split."""
    inner = "timeout -k 10 %d bash -lc %s" % (seconds, shlex.quote(line))
    if container is None:
        return inner
    return "timeout -k 10 %d docker exec %s %s" % (seconds, container, inner)


def _shell_put_file(channel, stage, item):
    """One file Lab left in the lease's private stage, uploaded to the device by SFTP before the line: a plain 0600 file
    of the runner's own in that stage, read as it is and written whole, its sha256 what the receipt says was sent."""
    source = os.path.join(stage, item["from"])
    try:
        fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s: the lease's stage holds no such file to put" % item["from"]) from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o777 != 0o600 or info.st_uid != os.getuid():
            raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s is no private file of this lease's stage" % item["from"])
        if not 0 < info.st_size <= SHELL_PUT_BYTES:
            raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s is not a file of 1 byte to %d" % (
                item["from"], SHELL_PUT_BYTES))
        digest, sent = hashlib.sha256(), 0
        with os.fdopen(fd, "rb", closefd=False) as local:
            with channel.open(item["to"], "wb") as remote:
                while True:
                    chunk = local.read(1024 * 1024)
                    if not chunk:
                        break
                    remote.write(chunk)
                    digest.update(chunk)
                    sent += len(chunk)
                remote.flush()
        if sent != info.st_size:
            raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s changed while it was uploaded" % item["from"])
    finally:
        os.close(fd)
    try:
        channel.chmod(item["to"], 0o600)  # (a file the person brought is not a file others on the box read)
    except Exception:
        pass  # (an SFTP server that cannot chmod keeps the mode its umask gave it: the bytes are what matter)
    return {"from": item["from"], "to": item["to"], "bytes": sent, "sha256": digest.hexdigest()}


def _shell_fetch_file(channel, stage, path, at, budget):
    """One named remote file, copied back into the lease's private stage with its sha256: a plain regular file of the
    device, read whole within what is left of SHELL_FETCH_BYTES and its own deadline, published at `<n>-<leaf>` (0600,
    one name per fetch, so two files of one leaf never overwrite each other)."""
    leaf = re.sub(r"[^A-Za-z0-9._-]", "-", posixpath.basename(path))[:48].lstrip(".-") or "file"
    name = "%d-%s" % (at, leaf)
    if not SHELL_LEAF.fullmatch(name):  # (unreachable: the leaf is made of the set above)
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s has no name a fetched file can keep" % path)
    try:
        info = channel.lstat(path)
    except Exception:
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s: the device has no such file to fetch" % path) from None
    if not stat.S_ISREG(info.st_mode):
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s is no plain file of the device" % path)
    if not 0 < info.st_size <= max(0, budget):
        raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s is %d bytes, and a fetch keeps at most %d in all" % (
            path, info.st_size, SHELL_FETCH_BYTES))
    parent = os.open(stage, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    part = ".shell-fetch-" + os.urandom(8).hex()
    deadline = time.monotonic() + _SFTP_READ_SECONDS
    digest = hashlib.sha256()

    def receive(target):
        remaining = info.st_size
        with channel.open(path, "rb") as source:
            while remaining:
                if time.monotonic() >= deadline:
                    raise TimeoutError()
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk or len(chunk) > remaining:
                    raise ValueError("the fetched file was not read whole")
                target.write(chunk)
                digest.update(chunk)
                remaining -= len(chunk)
            if source.read(1):
                raise ValueError("the fetched file grew while it was read")
        return info.st_size

    try:
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=parent)
        with os.fdopen(fd, "wb") as target:
            try:
                size = _private_wire_call(lambda: receive(target), deadline, channel.abort)
            except TimeoutError:
                channel.abort()
                raise _RunnerRefusal("SFTP_DEADLINE", "the fetched file exceeded its deadline") from None
            except InterruptedError:
                raise
            except Exception:
                raise _RunnerRefusal("DEVICE_SHELL_REFUSED", "%s could not be read whole from the device" % path) from None
            target.flush()
            os.fsync(target.fileno())
        os.rename(part, name, src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
    finally:
        try:
            os.unlink(part, dir_fd=parent)
        except FileNotFoundError:
            pass
        os.close(parent)
    return {"path": path, "name": name, "bytes": size, "sha256": digest.hexdigest()}


def _portal_published(result):
    """The published projection, its portal receipt's secret markers kept as S2 gives them, scanned for every secret of
    this process's portal transactions (§2.14)."""
    engine = _portal_engine()
    whole = dict(result, runner=RUNNER_VERSION)
    published = engine.keep_markers(whole, _private_qe_result(whole))
    return engine.published(published, lambda value: json.dumps(value, indent=1), result.get("portal"))


def _encoded_restore_wan_probe():
    return _wan_probe_records(_decoded_b64("ILAI_REPRO_WAN_PROBE_B64", 20000))


def _restore_owned_wan_probe(result, devices):
    """Every exit of a run puts back the WAN tag frequencies it owns (`devices`: name -> the testbed's gateways).
    A failure is a cleanup error: the run's cleanup is not confirmed and the testbed is held, as for labels."""
    wp = result.get("wan_link_probe_freq") or {}
    remaining = list(wp.get("remaining") or [])
    if not remaining:
        return
    owned = list(wp.get("owned") or [])
    try:
        _wan_probe_restore_all(result, remaining, devices)
    except Exception as error:
        result["errors"].append("cleanup: owned WAN link probe frequency was not restored: %s" % _scrub(_private_error_message(error)))
        result["outcome"] = "CLEANUP_FAILED"
    finally:
        # (a restore record must never erase the original ownership, even while restoration is pending)
        result["wan_link_probe_freq"]["owned"] = owned
        _write(result)


def _known(value, roles):
    return isinstance(value, str) and value in roles


def _strip_operand(value):
    return value.strip() if isinstance(value, str) else value


def _typed_iface(value):
    return isinstance(value, str) and value not in (".", "..") and CAPTURE_IFACE.fullmatch(value) is not None


def _typed_ping_target(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 253:
        return False
    address, scoped, zone = value.partition("%")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        if scoped:
            return False
        host = value[:-1] if value.endswith(".") else value
        return all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                   for part in host.split("."))
    return not scoped or (ip.version == 6 and _typed_iface(zone))


def _typed_step_operands(step):
    """Return exactly the shell-bound operands validated here, without altering the input recipe."""
    normalized = dict(step)
    if "iface" in step:
        iface, state = _strip_operand(step["iface"]), _strip_operand(step.get("state"))
        if not _typed_iface(iface) or state not in ("up", "down"):
            raise ValueError("iface needs a plain interface name and state up or down")
        normalized.update(iface=iface, state=state)
    if "ping" in step:
        target = _strip_operand(step["ping"])
        if not _typed_ping_target(target):
            raise ValueError("ping needs a plain hostname or IP address")
        count = _strip_operand(step.get("count", 10))
        if isinstance(count, str) and re.fullmatch(r"[0-9]{1,5}", count):
            count = int(count)
        if type(count) is not int or not 1 <= count <= PING_COUNT:
            raise ValueError("ping.count must be an integer from 1 to %d" % PING_COUNT)
        normalized.update(ping=target, count=count)
    if "tunnel_path_loss" in step:
        action = step["tunnel_path_loss"]
        if not isinstance(action, dict):
            raise ValueError("tunnel_path_loss needs a typed action")
        _ipv4(action.get("peer"), "tunnel_path_loss.peer")
    return normalized


def _private_check_evidence_name(name):
    if name is None:
        raise ValueError("an evidence name must be a string, number or boolean")
    name = _private_json_key(name)
    if _private_is_credential(name) or _private_known_secrets(name) != name:
        raise _RunnerRefusal("SECRET_EVIDENCE_NAME", "an evidence name matches a loaded credential")
    return name


def _private_normalize_recipe_names(recipe):
    for key in ("observe", "preconditions"):
        for item in _items(recipe, key):
            if "name" in item:
                item["name"] = _private_check_evidence_name(item["name"])
            elif key == "observe":
                _private_check_evidence_name("capture" if "capture" in item else "flow")
    for key in ("baseline_fail", "candidate_pass"):
        for item in _items(recipe, key):
            for field in ("observe", "capture"):
                if field in item:
                    item[field] = _private_check_evidence_name(item[field])


def _typed_operand_problems(recipe):
    """Check shell-bound typed operands before setup, including cleanup and observations."""
    roles = recipe.get("devices", {})
    if not isinstance(roles, dict):
        roles = {}
    problems = []
    for key in ("trigger", "cleanup", "observe", "preconditions"):
        items = recipe.get(key, [])
        for i, item in enumerate(items if isinstance(items, list) else []):
            if not isinstance(item, dict):
                continue
            try:
                if key in ("trigger", "cleanup"):
                    _typed_step_operands(item)
                elif "capture" in item:
                    _capture_spec(item["capture"], roles)
                elif "flow" in item:
                    _flow_args(item["flow"])
            except ValueError as error:
                problems.append(("%s[%d]" % (key, i), _private_error_message(error)))
    return problems


def _trigger_problems(steps, roles):
    """Every trigger step's shape, checked before one can run: [(where, message)]. A proposal is also checked by the
    controller, but the runner is the independent barrier: malformed steps execute no trigger and invent no cleanup."""
    if not isinstance(steps, list):
        return [("trigger", "trigger must be a list of steps")]
    problems = []
    for i, step in enumerate(steps):
        where = "trigger[%d]" % i
        if not isinstance(step, dict):
            problems.append((where, "a trigger step must be a mapping"))
            continue
        if "restore" in step:
            problems.append((where, "restore belongs in cleanup, never trigger"))
            continue
        if "wait" in step:
            if _wait_seconds(step["wait"]) is None:
                problems.append((where, "a wait is a number of seconds, or a duration such as 90s, 2m or 1m30s"))
            proof = step.get("proof")
            if proof is not None and _proof_problem(proof, roles):
                problems.append((where, "a wait's proof must read its known device and have an expectation"))
            continue
        if any(key in step for key in _PORTAL_KEYS):
            problems.extend(_portal_trigger_problems(step, roles, where))
            continue
        if any(key in step for key in _DEVICE_KEYS):
            problems.extend(_device_trigger_problems(step, roles, where))
            continue
        if "tunnel_path_loss" in step:
            action = step["tunnel_path_loss"]
            if (
                not isinstance(action, dict)
                or set(action) - {"device", "peer", "preserve_peer"}
                or not _known(action.get("device"), roles)
                or action.get("preserve_peer") is not True
            ):
                problems.append((where, "tunnel_path_loss needs its known device, peer, and preserve_peer:true"))
            else:
                try:
                    _ipv4(action.get("peer"), "tunnel_path_loss.peer")
                except ValueError as error:
                    problems.append((where, _private_error_message(error)))
            continue
        if not _known(step.get("dev"), roles) or not any(k in step for k in ("exec", "iface", "ping")):
            problems.append((where, "a mutating trigger needs a known device and a supported action"))
            continue
        if _proof_problem(step.get("proof"), roles):
            problems.append((where, "a mutating trigger needs proof: {dev, exec, expect} read from the actual device"))
    return problems


def _execs(recipe):
    """(where, item) for every command a recipe runs: its reads, trigger steps and their proofs, and cleanup steps."""
    for key in ("preconditions", "observe", "trigger", "cleanup"):
        for i, item in enumerate(_items(recipe, key)):
            if isinstance(item.get("exec"), str):
                yield "%s[%d]" % (key, i), item
            proof = item.get("proof")
            if isinstance(proof, dict) and isinstance(proof.get("exec"), str):
                yield "%s[%d].proof" % (key, i), proof


PING_COUNT = 20000  # (R27: a ping may count more packets; its target grammar and the lease's deadlines are unchanged)
WAIT_SECONDS = 3600  # (R27: a wait is still bounded, and a duration may be spelled 90s, 2m, 1m30s or as a number)
DURATION = re.compile(r"^(?:[0-9]{1,6}h)?(?:[0-9]{1,6}m)?(?:[0-9]{1,6}(?:\.[0-9]{1,3})?s)?$")


def _wait_seconds(value):
    """The seconds a wait asks for: a number, or a duration ("90s", "2m", "1m30s", "1h"); None when it is neither, or
    longer than WAIT_SECONDS. Never a command: the text is parsed here, and only its number is slept."""
    if _is_number(value):
        return float(value) if 0 <= value <= WAIT_SECONDS else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or not DURATION.match(text):
        return None
    seconds, found = 0.0, False
    for part in re.findall(r"[0-9.]+[hms]", text):
        unit = part[-1]
        seconds += float(part[:-1]) * {"h": 3600, "m": 60, "s": 1}[unit]
        found = True
    return seconds if found and seconds <= WAIT_SECONDS else None


def _after_flag(value):
    """A precondition's `after` as a recipe may spell it (R27): true/false, "true"/"false", "after"/"before", 1/0; None when
    it is none of those. `after: false` still means the same thing it always did: read before the trigger only."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in ("true", "false", "after", "before"):
        return value.strip().lower() in ("true", "after")
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return None


def _check_after(preconditions):
    for item in preconditions if isinstance(preconditions, list) else []:
        if isinstance(item, dict) and "after" in item and _after_flag(item["after"]) is None:
            raise ValueError("precondition %s: after must be true or false" % _private_log_arg(item.get("name")))


# After a cleanup, a precondition that does not hold yet is read again this often, for up to ILAI_REPRO_AFTER_WAIT s.
AFTER_INTERVAL = 15


def _after_wait():
    value = os.environ.get("ILAI_REPRO_AFTER_WAIT", "")
    return min(int(value), 600) if re.match(r"^[0-9]{1,6}$", value) else 90


# ---- Ilai's unattended raw-command screen (recipecheck.ts) ----
_SCREEN_MUTATIONS = [
    (re.compile(r"\bclear\s+(?:ip\s+)?bgp\b", re.ASCII), "bgp"),
    (re.compile(r"\biptables\b[^;&|\n]*\s-[AIDRF]\b", re.ASCII), "iptables"),
    (re.compile(r"\btc\s+qdisc\s+(?:add|del|replace)\b", re.ASCII), "qdisc"),
    (re.compile(r"\bip\s+(?:-\S+\s+)*link\s+set\b", re.ASCII), "link"),
    (re.compile(r"\bip\s+(?:-\S+\s+)*(?:addr|address|route)\s+(?:add|del|delete)\b", re.ASCII), "address/route"),
    (re.compile(r"\b(?:systemctl|supervisorctl)\s+(?:start|stop|restart)\b", re.ASCII), "service"),
    (re.compile(r"--debug_overlay\b", re.ASCII), "overlay"),
    (re.compile(r"\bconntrack\s+-[DF]\b", re.ASCII), "conntrack"),
]
_SCREEN_PROXY_VARIABLE = re.compile(r"^(?:https?|ftp|all|no)_proxy=", re.IGNORECASE | re.ASCII)
_SCREEN_CONTROL = {"if", "then", "elif", "else", "fi", "while", "until", "do", "done", "{", "}", "!"}
_SCREEN_WRAPPERS = {
    "sh", "bash", "dash", "zsh", "ksh", "env", "sudo", "nohup", "timeout", "xargs", "setsid", "command",
    "builtin", "exec", "nice", "stdbuf", "time", "source", ".",
}
_SCREEN_TRANSFERS = {"curl", "wget", "nc", "ncat", "socat", "scp", "sftp", "rsync", "ssh", "telnet", "ftp", "tftp"}
_SCREEN_REBOOT = {"reboot", "shutdown", "halt", "poweroff"}
_SCREEN_DISKS = {"fdisk", "parted", "wipefs"}
_SCREEN_ACCOUNTS = {"passwd", "useradd", "usermod"}
_SCREEN_MODULES = {"modprobe", "insmod"}
_SCREEN_SCHEDULE = {"crontab", "at"}
_SCREEN_OPTION_VALUE = {
    "-H", "-d", "-F", "-o", "-O", "-u", "-U", "-A", "-b", "-c", "-e", "-E", "-m", "-P", "-w", "-X",
    "--request", "--header", "--data", "--data-raw", "--data-binary", "--data-ascii", "--form", "--output",
    "--output-document", "--user", "--user-agent", "--referer", "--cookie", "--cookie-jar", "--connect-timeout",
    "--max-time", "--retry", "--retry-delay", "--cacert", "--capath", "--ca-certificate", "--cert", "--certificate",
    "--key", "--private-key", "--write-out", "--netrc-file", "--interface", "--post-data", "--post-file",
    "--load-cookies", "--save-cookies", "--timeout", "--tries", "--wait", "--password",
}
_SCREEN_TARGET_OPTION = {"-x", "--proxy", "--url", "-J", "--proxyjump"}


def _screen_commands(recipe):
    """Every raw exec, in Ilai's command order, with its recipe location and cleanup/mutation role."""
    out = []
    order = 0

    def add(where, value, kind):
        nonlocal order
        if not isinstance(value, dict):
            return
        if isinstance(value.get("exec"), str) and isinstance(value.get("dev"), str):
            out.append({
                "where": where, "role": value["dev"], "exec": value["exec"],
                "container": bool(value.get("container")), "kind": kind, "order": order,
            })
            order += 1

    for i, item in enumerate(_items(recipe, "preconditions")):
        add("preconditions[%d]" % i, item, "precondition")
    for i, item in enumerate(_items(recipe, "trigger")):
        add("trigger[%d]" % i, item, "trigger")
        add("trigger[%d].proof" % i, item.get("proof"), "proof")
    for i, item in enumerate(_items(recipe, "observe")):
        add("observe[%d]" % i, item, "observe")
    for i, item in enumerate(_items(recipe, "cleanup")):
        add("cleanup[%d]" % i, item, "cleanup")
        add("cleanup[%d].proof" % i, item.get("proof"), "proof")
    return out


def _screen_shell_tokens(text):
    """Ilai's deliberately small shell lexer: quote removal, static words and operators, never execution."""
    tokens = []
    word = ""
    opaque = False
    quote = None

    def emit():
        nonlocal word, opaque
        if not word and not opaque:
            return
        tokens.append({"text": word, "op": False, "opaque": opaque})
        word = ""
        opaque = False

    i = 0
    while i < len(text):
        ch = text[i]
        if quote == "'":
            if ch == "'":
                quote = None
            else:
                word += ch
            i += 1
            continue
        if ch == '"':
            quote = None if quote == '"' else '"'
            i += 1
            continue
        if ch == "'":
            quote = "'"
            i += 1
            continue
        if ch == "\\":
            if i + 1 >= len(text):
                return {"error": "a trailing escape"}
            i += 1
            following = text[i]
            if following == "\n":
                i += 1
                continue
            if quote == '"' and following not in ("$", "`", '"', "\\"):
                word += "\\" + following
            else:
                word += following
            i += 1
            continue
        following = text[i + 1] if i + 1 < len(text) else ""
        if ch == "`" or (ch == "$" and following in ("(", "'", '"')):
            return {"error": "command substitution or encoded quoting"}
        if not quote and ch in (" ", "\t", "\n", "\r"):
            emit()
            i += 1
            continue
        if ch == "$" and (text.startswith("$IFS", i) or text.startswith("${IFS}", i)):
            emit()
            i += 6 if text.startswith("${IFS}", i) else 4
            continue
        if ch == "$":
            opaque = True
            word += ch
            i += 1
            continue
        rest = text[i:]
        operator = next((op for op in ("&>>", "<<-") if rest.startswith(op)), None)
        if operator is None:
            operator = next((op for op in ("&&", "||", ">>", "<<", ">&", "<&", "<>", ">|", "&>")
                             if rest.startswith(op)), None)
        if operator is None and ch in (";", "|", "&", ">", "<"):
            operator = ch
        if operator and not quote:
            emit()
            tokens.append({"text": operator, "op": True, "opaque": False})
            i += len(operator)
            continue
        if not quote and ch in ("(", ")"):
            return {"error": "a subshell or process substitution"}
        if not quote and ch == "#" and not word:
            break
        word += ch
        i += 1
    if quote:
        return {"error": "an unterminated quote"}
    emit()
    return {"tokens": tokens}


def _screen_shell_commands(tokens):
    out = {"commands": [], "redirects": [], "background": False, "heredoc": False}
    part = []

    def finish():
        nonlocal part
        words = []
        i = 0
        while i < len(part):
            token = part[i]
            if not token["op"]:
                words.append(token)
                i += 1
                continue
            if not re.fullmatch(r"(?:&>>|>>|>|>&|<|<<-|<<|<&|<>|>\||&>)", token["text"]):
                i += 1
                continue
            if token["text"] in ("<<-", "<<"):
                out["heredoc"] = True
            i += 1
            target = part[i] if i < len(part) else None
            if target is None or target["op"] or target["opaque"]:
                out["error"] = "a missing or dynamic redirection target"
                return
            out["redirects"].append({"target": target["text"], "output": ">" in token["text"]})
            i += 1
        part = []
        while words and words[0]["text"] in _SCREEN_CONTROL:
            words.pop(0)
        while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]["text"], re.ASCII):
            if _SCREEN_PROXY_VARIABLE.match(words[0]["text"]):
                out["error"] = "a proxy variable, which sends transfers through a host outside the testbed"
                return
            words.pop(0)
        if words:
            command = {
                "name": words[0]["text"].split("/")[-1].lower(), "args": words[1:],
                "dynamic": words[0]["opaque"],
            }
            out["commands"].append(command)

    for token in tokens:
        if token["op"] and token["text"] in (";", "|", "||", "&&", "&"):
            finish()
            if out.get("error"):
                return out
            if token["text"] == "&":
                out["background"] = True
        else:
            part.append(token)
    finish()
    return out


def _screen_parse_shell(text):
    lexed = _screen_shell_tokens(text)
    if "tokens" in lexed:
        return _screen_shell_commands(lexed["tokens"])
    return {"commands": [], "redirects": [], "background": False, "heredoc": False, "error": lexed["error"]}


def _screen_protected_path(path, roots):
    normalized = posixpath.normpath(path if path.startswith("/") else "/" + path)
    if normalized.startswith("//"):
        normalized = "/" + normalized.lstrip("/")
    return any(normalized == root or (root != "/" and normalized.startswith(root + "/")) for root in roots)


def _screen_ipv4_number(text):
    try:
        if re.fullmatch(r"0[xX][0-9a-fA-F]+", text):
            return int(text[2:], 16)
        if re.fullmatch(r"[0-9]+", text):
            return int(text, 8 if len(text) > 1 and text.startswith("0") else 10)
    except ValueError:
        pass
    return None


def _screen_canonical_host(host):
    """The URL host canonicalisation the transfer allowlist needs, without DNS or any other I/O."""
    host = host.lower()
    try:
        address = ipaddress.ip_address(host)
        return address.compressed.lower()
    except ValueError:
        pass
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts.pop()
    numbers = [_screen_ipv4_number(part) for part in parts]
    if numbers and all(number is not None for number in numbers) and len(numbers) <= 4:
        if any(number > 255 for number in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
            return None
        value = sum(number * 256 ** (3 - i) for i, number in enumerate(numbers[:-1]))
        value += numbers[-1]
        return str(ipaddress.IPv4Address(value))
    if not host or re.search(r"[\s\[\]/%]", host):
        return None
    return host


def _screen_url_host(text):
    try:
        parsed = urlparse(text)
        parsed.port  # urllib otherwise postpones an invalid port, while URL refuses the whole destination.
        if not parsed.hostname:
            return None
        return _screen_canonical_host(parsed.hostname)
    except (ValueError, UnicodeError):
        return None


def _screen_normalized_host(raw):
    text = raw.strip()
    if not text or re.search(r"[$&;|<>]", text):
        return None
    if re.match(r"^[A-Z][A-Z0-9_-]*:", text) and "//" not in text:
        text = re.sub(r"^[A-Z][A-Z0-9_-]*:", "", text, count=1)
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if re.match(r"^[a-z][a-z0-9+.-]*://", text, re.IGNORECASE) or text.startswith("//"):
        return _screen_url_host("http:" + text if text.startswith("//") else text)
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            return None
        text = text[1:end]
    else:
        colon = text.find(":")
        if colon >= 0 and text.find(":", colon + 1) < 0:
            text = text[:colon]
    if not text:
        return None
    return _screen_url_host("http://[%s]" % text if ":" in text else "http://" + text)


def _screen_host_allowed(host, own):
    return host == "localhost" or host == "::1" or host.startswith("127.") or host == "::ffff:7f00:1" or host in own


def _screen_transfer_targets(command, args):
    targets = []
    i = 0
    while i < len(args):
        word = args[i]
        if word["opaque"]:
            return {"error": "a dynamic transfer destination"}
        text = word["text"]
        if re.search(r"proxycommand|--?(?:config|resolve|connect-to)(?:=|$)|^-K.", text, re.IGNORECASE):
            return {"error": "a transfer config, proxy command or address override"}
        if command == "wget" and (re.match(r"^-[A-Za-z]*e", text)
                                  or re.match(r"^--(?:e|ex|exe|exec|execu|execut|execute)(?:=|$)", text)):
            return {"error": "a wget execution option, which can redirect traffic through a proxy"}
        if re.match(r"^(?:--proxy|--url)=", text):
            targets.append(text.split("=", 1)[1])
            i += 1
            continue
        if re.match(r"^-x.+", text):
            targets.append(text[2:])
            i += 1
            continue
        if text in _SCREEN_OPTION_VALUE:
            i += 1
            if i >= len(args) or args[i]["opaque"]:
                return {"error": "a missing or dynamic transfer option"}
            i += 1
            continue
        if text in _SCREEN_TARGET_OPTION:
            i += 1
            if i >= len(args) or args[i]["opaque"]:
                return {"error": "a missing or dynamic transfer option"}
            targets.append(args[i]["text"])
            i += 1
            continue
        if text.startswith("-"):
            i += 1
            continue
        if command in ("scp", "sftp", "rsync"):
            if ":" in text or text.startswith("//"):
                targets.append(text)
        elif command == "socat":
            if re.match(r"^[A-Z][A-Z0-9_-]*:", text) and not re.search(r"(?:LISTEN|RECV|READ|LOCAL)", text):
                targets.append(text)
        elif command == "ssh":
            if targets:
                return {"error": "a remote command over ssh (its shell is not inspectable)"}
            targets.append(text)
        elif not re.fullmatch(r"\d+", text):
            targets.append(text)
        i += 1
    return {"targets": targets}


def _screen_option(arg, short, long):
    return not arg["opaque"] and (arg["text"] == long
                                    or (arg["text"].startswith("-") and not arg["text"].startswith("--")
                                        and short in arg["text"]))


def _screen_command_problems(command, own):
    out = []
    name, args = command["name"], command["args"]
    words = [arg["text"] for arg in args]
    if command["dynamic"]:
        out.append("uses a dynamic command name, which cannot be screened")
    if name in _SCREEN_WRAPPERS:
        out.append("uses %s, whose nested command cannot be proven safe" % name)
    if any(_SCREEN_PROXY_VARIABLE.match(word) for word in words):
        out.append("sets a proxy variable, which sends transfers through a host outside the testbed")
    if name in ("nohup", "setsid", "disown"):
        out.append("uses %s to leave a background process" % name)
    if name == "eval":
        out.append("uses eval, whose evaluated text cannot be screened")
    if name == "base64" and any(_screen_option(arg, "d", "--decode") for arg in args):
        out.append("decodes a base64 payload")
    if name == "xxd" and any(_screen_option(arg, "r", "--reverse") for arg in args):
        out.append("reverse-converts a payload")
    if name in ("python", "python3", "node", "perl", "ruby") and any(re.fullmatch(r"-(?:c|e|E)", word) for word in words):
        out.append("runs inline interpreter code, which is not a screenable shell command")
    if name == "find" and any(word in ("-exec", "-execdir", "-delete") for word in words):
        out.append("uses find to execute or delete, which hides the affected paths")
    if name == "rm" and any(_screen_option(arg, "r", "--recursive") for arg in args):
        if any(arg["opaque"] for arg in args):
            out.append("recursively removes a dynamic path")
        elif any(_screen_protected_path(word, ["/", "/infroot", "/opt", "/etc", "/var", "/usr", "/boot"])
                 for word in words):
            out.append("recursively removes a protected system path")
    if name.startswith("mkfs") or name in _SCREEN_DISKS:
        out.append("runs the disk/partition tool %s" % name)
    if name == "dd" and any(word.startswith("of=") and _screen_protected_path(word[3:], ["/dev"]) for word in words):
        out.append("writes dd output to a device")
    if name in _SCREEN_REBOOT:
        out.append("runs %s, which stops the device" % name)
    if name == "systemctl" and any(word in ("disable", "mask") for word in words):
        out.append("disables or masks a service")
    if name in _SCREEN_ACCOUNTS:
        out.append("changes accounts with %s" % name)
    if name == "iptables" and any(_screen_option(arg, "F", "--flush") for arg in args):
        out.append("flushes iptables")
    if name == "nft" and "flush" in words:
        out.append("flushes nftables")
    if name == "infhostd" and any(word in ("upgrade", "install") for word in words):
        out.append("upgrades or installs infhostd outside the deploy adapter")
    all_words = [name] + words
    if any(re.search(r"factory[-_]?reset", word, re.IGNORECASE)
           or (word == "factory" and i + 1 < len(all_words) and all_words[i + 1] == "reset")
           for i, word in enumerate(all_words)):
        out.append("requests a factory reset")
    if name == "docker" and any(word in ("rm", "rmi", "prune") for word in words):
        out.append("removes docker state")
    if name in _SCREEN_MODULES:
        out.append("loads a kernel module")
    if name == "sysctl" and any(_screen_option(arg, "w", "--write") for arg in args):
        out.append("writes kernel settings")
    if name in _SCREEN_SCHEDULE:
        out.append("schedules work outside the run")
    if any(re.search(r"(?:^|/)(?:py)?bwan(?:\.py)?$", word, re.IGNORECASE)
           or re.search(r"/api/(?:[^\s]*/)?(?:portal|controllers?|tenants?|infiot)(?:[/?]|$)", word, re.IGNORECASE)
           for word in all_words):
        out.append("uses bwan/pybwan or a portal API path")
    for word in words:
        file = re.split(r"[?#]", word)[0].split("/")[-1]
        if (re.search(r"(?:\.pem|\.key)$", file, re.IGNORECASE)
                or file in ("id_rsa", "shadow", "sudoers", "authorized_keys", "gsaccount.json")):
            out.append("reads or changes credentials/system account files")
            break
    if name in _SCREEN_TRANSFERS:
        found = _screen_transfer_targets(name, args)
        if found.get("error"):
            out.append(found["error"])
        for target in found.get("targets", []):
            host = _screen_normalized_host(target)
            if not host:
                out.append("has a transfer destination %s that cannot be parsed confidently" % json.dumps(_private_qe_result(target)))
            elif not _screen_host_allowed(host, own):
                out.append("transfer destination %s is outside the testbed; only loopback or an address/name of its own devices is allowed" % host)
    return out


def _screen_mutation(command):
    name, words = command["name"], [arg["text"] for arg in command["args"]]
    if name == "ip" and "link" in words and "set" in words and "down" in words:
        return {"kind": "link down", "key": " ".join(word for word in words if word != "down"), "inverse": "up"}
    if name == "tc" and words and words[0] == "qdisc" and len(words) > 1 and words[1] in ("add", "replace"):
        dev = words.index("dev") if "dev" in words else -1
        device = words[dev + 1] if dev + 1 < len(words) else ""
        return {"kind": "qdisc add", "key": device, "inverse": "tc qdisc del dev %s" % (device or "?")}
    if name == "iptables":
        at = next((i for i, word in enumerate(words) if word in ("-A", "-I")), -1)
        if at >= 0:
            return {"kind": "iptables add", "key": " ".join(word for i, word in enumerate(words) if i != at),
                    "inverse": "iptables -D with the same rule"}
    if name in ("systemctl", "supervisorctl"):
        at = next((i for i, word in enumerate(words) if word in ("stop", "restart")), -1)
        if at >= 0:
            return {"kind": "service stop/restart", "key": " ".join(word for i, word in enumerate(words) if i != at),
                    "inverse": "start"}
    if name == "ip" and any(word in ("addr", "address", "route") for word in words):
        at = words.index("add") if "add" in words else -1
        if at >= 0:
            return {"kind": "address/route add", "key": " ".join(word for i, word in enumerate(words) if i != at),
                    "inverse": "the same address/route with del"}
    return None


def _screen_inverse_holds(mutation, cleanups):
    for command in cleanups:
        words = [arg["text"] for arg in command["args"]]
        if (mutation["kind"] == "link down" and command["name"] == "ip" and "up" in words
                and " ".join(word for word in words if word != "up") == mutation["key"]):
            return True
        if (mutation["kind"] == "qdisc add" and command["name"] == "tc" and len(words) > 1
                and words[0] == "qdisc" and words[1] == "del"):
            dev = words.index("dev") if "dev" in words else -1
            device = words[dev + 1] if dev + 1 < len(words) else None
            if device == mutation["key"]:
                return True
        if mutation["kind"] == "iptables add" and command["name"] == "iptables" and "-D" in words:
            at = words.index("-D")
            if " ".join(word for i, word in enumerate(words) if i != at) == mutation["key"]:
                return True
        if mutation["kind"] == "service stop/restart" and command["name"] != "ip" and "start" in words:
            at = words.index("start")
            if " ".join(word for i, word in enumerate(words) if i != at) == mutation["key"]:
                return True
        if mutation["kind"] == "address/route add" and command["name"] == "ip":
            at = next((i for i, word in enumerate(words) if word in ("del", "delete")), -1)
            if at >= 0 and " ".join(word for i, word in enumerate(words) if i != at) == mutation["key"]:
                return True
    return False


RAW_COMMAND_CHARS = 4000  # (R27: a fully parsed raw command may be longer; its one-line, parse and screen checks and
#                            the carrier's own size limits are unchanged)


def _screen_recipe(recipe, testbed=None):
    """Ilai's raw-command refusals, without QE, DNS or network access: [{where, message}]."""
    out = []
    parsed = {}
    if testbed is None:
        # Standalone --check-recipe has the recipe's device names, not the QE catalog's connection addresses. An address
        # it cannot prove belongs to a named device remains refused (never fail open); the controller supplies the catalog.
        names = list(recipe.get("devices", {}).values()) if isinstance(recipe.get("devices"), dict) else []
        addresses = []
    else:
        names = list(testbed.get("devices", {}))
        addresses = [address for values in testbed.get("addresses", {}).values() for address in values]
    own = {str(name).lower() for name in names}
    own.update(host for host in (_screen_normalized_host(str(address)) for address in addresses) if host)
    commands = _screen_commands(recipe)
    for command in commands:
        found = []

        def add(message):
            if message in found:
                return
            found.append(message)
            out.append({"where": command["where"], "message": message})

        text = command["exec"]
        if not text.strip():
            add("is empty")
        if len(text) > RAW_COMMAND_CHARS:
            add("is %d characters; a raw command may be at most %d" % (len(text), RAW_COMMAND_CHARS))
        if re.search(r"[\r\n]", text):
            add("must be one line; a heredoc, continuation or second line is not allowed")
        parsed_command = _screen_parse_shell(text)
        parsed[command["order"]] = parsed_command
        if parsed_command["heredoc"]:
            add("uses a heredoc")
        if parsed_command["background"]:
            add("uses & to leave a background process")
        if parsed_command.get("error"):
            add("cannot be parsed confidently (%s)" % parsed_command["error"])
        for redirect in parsed_command["redirects"]:
            if redirect["output"] and _screen_protected_path(redirect["target"], ["/etc", "/dev"]):
                add("redirects into %s" % redirect["target"])
        if not parsed_command.get("error"):
            for shell_command in parsed_command["commands"]:
                for message in _screen_command_problems(shell_command, own):
                    add(message)
    cleanups = [command for command in commands if command["kind"] == "cleanup"]
    restored = any(isinstance(step, dict) and step.get("restore") == "baseline" for step in _items(recipe, "cleanup"))
    for trigger in (command for command in commands if command["kind"] == "trigger"):
        normalized = " ; ".join(" ".join([command["name"]] + [arg["text"] for arg in command["args"]])
                                for command in parsed.get(trigger["order"], {}).get("commands", []))
        if not any(pattern.search(normalized) for pattern, _ in _SCREEN_MUTATIONS) or restored:
            continue
        compatible = [shell_command for cleanup in cleanups if cleanup["role"] == trigger["role"]
                      for shell_command in parsed.get(cleanup["order"], {}).get("commands", [])]
        for shell_command in parsed.get(trigger["order"], {}).get("commands", []):
            mutation = _screen_mutation(shell_command)
            if not mutation:
                out.append({
                    "where": trigger["where"],
                    "message": "changes state that a raw cleanup cannot prove it reverses; cleanup must restore the baseline",
                })
                continue
            if not _screen_inverse_holds(mutation, compatible):
                out.append({
                    "where": trigger["where"],
                    "message": "%s has no matching inverse: cleanup must use %s on %s, or restore the baseline"
                               % (mutation["kind"], mutation["inverse"], trigger["role"]),
                })
    return out


def _recipe_problems(recipe):
    """Every problem the runner would refuse this recipe for, collected without raising and without a testbed, a portal
    or a network: [{where, message}]."""
    problems = []

    def add(where, message):
        entry = {"where": where, "message": _scrub(str(message))}
        if entry not in problems:
            problems.append(entry)

    if not isinstance(recipe, dict):
        add("recipe", "a recipe is a mapping")
        return problems
    recipe = copy.deepcopy(recipe)
    try:
        _private_normalize_recipe_names(recipe)
    except ValueError as error:
        add("recipe", error)
        return problems
    devices = recipe.get("devices")
    if not isinstance(devices, dict) or not devices or not all(isinstance(v, str) and v for v in devices.values()):
        add("devices", "devices maps each role to a testbed device")
    roles = set(devices) if isinstance(devices, dict) else set()
    for problem in _echo_problems(recipe):
        add(problem["where"], problem["message"])
    try:
        _tenant_labels(recipe.get("tenant_labels", []))
    except ValueError as error:
        add("tenant_labels", error)
    for where, message in _wan_probe_specs(recipe.get("setup", []), roles)[1]:
        add(where, message)
    try:
        _, screened = _site_recipe(recipe, roles)
        _parse_setup(screened, roles)
    except Exception as error:  # (collected, never raised: a malformed setup is one problem)
        if not any(p["message"] == _private_error_message(error) for p in problems):
            add("setup", error)
    for where, message in _trigger_problems(recipe.get("trigger", []), roles) + _typed_operand_problems(recipe):
        add(where, message)
    for where, message in _portal_problems(recipe, roles):
        add(where, message)
    for where, message in _device_problems(recipe):
        add(where, message)
    for key in ("preconditions", "observe", "cleanup", "baseline_fail", "candidate_pass"):
        if not isinstance(recipe.get(key, []), list):
            add(key, "%s must be a list" % key)
    capture_items = [item for item in _items(recipe, "observe") if "capture" in item]
    if _capture_count_problem(len(capture_items)) is not None:
        add("observe", "at most %d packet captures belong to one recipe" % CAPTURES)
    capture_names = {item.get("name", "capture") for item in capture_items}
    for key in ("preconditions", "observe"):
        for i, item in enumerate(recipe.get(key) if isinstance(recipe.get(key), list) else []):
            where = "%s[%d]" % (key, i)
            if not isinstance(item, dict):
                add(where, "a read must be a mapping")
                continue
            if key == "preconditions" and not isinstance(item.get("name"), str):
                add(where, "a precondition needs a name")
            # (R27, R1 part a: a pick and a filter are a named read's, never a hand-written command's)
            for name, message in (("pick", "pick belongs to a named read"),
                                  ("filter", "filter belongs to a named read")):
                if name in item and "read" not in item:
                    add(where, message)
            if "capture" in item:
                try:
                    _capture_spec(item["capture"], roles)
                except (ValueError, AttributeError, TypeError) as error:
                    add(where, error)
                if key == "preconditions":
                    add(where, "a packet capture belongs in observe, where trigger timing is defined")
            elif "flow" in item:
                try:
                    _flow_args(item["flow"])
                except ValueError as error:
                    add(where, error)
                if not isinstance(item["flow"], dict) or not _known(item["flow"].get("device"), roles):
                    add(where, "flow.device must be one of the recipe's roles")
            elif key == "observe" and "traffic" in item:
                pass  # (a traffic observation: the device engine's checks, above)
            elif "read" in item:  # (R27, R1 part a: a named read, never a command of its own)
                for message in _read_item_problems(item, roles):
                    add(where, message)
            elif not _known(item.get("dev"), roles) or not isinstance(item.get("exec"), str) or not item["exec"]:
                add(where, "a read needs a known device (dev) and a command (exec)")
            if key == "preconditions":
                problem = _expect_problem(item.get("expect"), pick="read" in item)
                if problem:
                    add(where + ".expect", problem)
                if "after" in item and _after_flag(item["after"]) is None:
                    add(where, "after must be true or false")
    for i, step in enumerate(_items(recipe, "trigger")):
        proof = step.get("proof")
        if isinstance(proof, dict) and isinstance(proof.get("expect"), dict):
            problem = _expect_problem(proof["expect"], pick="read" in proof)
            if problem:
                add("trigger[%d].proof.expect" % i, problem)
    observed = {
        o.get("name", "capture" if "capture" in o else "read" if "read" in o else "flow")
        for o in _items(recipe, "observe")
        if isinstance(o.get("name", "capture" if "capture" in o else "read" if "read" in o else "flow"), str)
    }
    # (R27: an expectation on a named read's pick may count its nodes; on anything else, count is no matcher)
    picked = {o.get("name") for o in _items(recipe, "observe")
              if isinstance(o.get("read"), str) and "pick" in o}
    for key in ("baseline_fail", "candidate_pass"):
        for i, item in enumerate(recipe.get(key) if isinstance(recipe.get(key), list) else []):
            where = "%s[%d]" % (key, i)
            if isinstance(item, dict) and "capture" in item:
                problem = _capture_expect_problem(item)
                if problem:
                    add(where, problem)
                if item.get("capture") not in capture_names:
                    add(where, "expectation names an unknown capture; use the capture observation's name")
                continue
            problem = _expect_problem(item, allowed=("field", "observe"),
                                      pick=isinstance(item, dict) and item.get("observe") in picked)
            if problem:
                add(where, problem)
            if isinstance(item, dict) and item.get("observe") not in observed:
                add(where, "observe must name one of the recipe's observations")
    # (every regular expression as Python compiles it, also one beside a second matcher)
    expects = [("preconditions[%d].expect" % i, p.get("expect")) for i, p in enumerate(_items(recipe, "preconditions"))]
    expects += [
        ("trigger[%d].proof.expect" % i, s["proof"].get("expect"))
        for i, s in enumerate(_items(recipe, "trigger"))
        if isinstance(s.get("proof"), dict)
    ]
    for key in ("baseline_fail", "candidate_pass"):
        expects += [("%s[%d]" % (key, i), e) for i, e in enumerate(_items(recipe, key))]
    for where, expect in expects:
        for kind in ("regex", "not_regex"):
            want = expect.get(kind) if isinstance(expect, dict) else None
            if isinstance(want, str) and want:
                problem = _regex_problem(kind, want)
                if problem:
                    add(where, problem)
    for where, item in _execs(recipe):
        if item.get("container") and "'" in item["exec"]:
            add(where, "a container command cannot contain single quotes (QE wraps it in bash -c '...')")
    if "controller_peer" in recipe:
        try:
            _controller_peer_spec(recipe["controller_peer"])
        except ValueError as error:
            add("controller_peer", error)
    for problem in _screen_recipe(recipe):
        add(problem["where"], problem["message"])
    return problems


def _load_recipe(path, *, follow_symlinks=False):
    """A recipe file: JSON as the controller writes it, or the YAML it was written in when PyYAML is there. The run
    phase accepts an existing link (Carrier-supplied, as v16), so a reader that must see what the run sees follows one
    too."""
    text = _private_input_text(path, follow_symlinks=follow_symlinks)
    try:
        return json.loads(text)
    except ValueError as error:
        try:
            import yaml
        except ImportError:
            raise ValueError("not JSON: %s" % _scrub(_private_error_message(error))) from error
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as yaml_error:
            raise ValueError("neither JSON nor YAML: %s" % _scrub(_private_error_message(yaml_error))) from yaml_error


# The tenant's controllers through the portal's REST v2 API (mgmt site controller service): one controller per operator
# nrn and per public IPv4 in a tenant; create/update/delete need privSiteOpsWrite. Reads use the org tenant token QE's
# `bwan <testbed>` selected; writes use QE's sys token on the same tenant URL. A token is never stored.
CONTROLLER_ID = re.compile(r"^[0-9a-f]{24}$")
CONTROLLER_PEERS = 16  # (R27: one controller-peer phase may ask for more controllers; ownership and release proofs stay)
OPERATOR_NRN = re.compile(r"^nrn:[A-Za-z0-9_-]+:site:[A-Za-z0-9_-]*:[A-Za-z0-9_-]*:controller-operator:[A-Za-z0-9_-]+$")
CONTROLLER_VERSION = re.compile(r"^R?\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]{1,40})?$")
JOB = re.compile(r"^[A-Za-z0-9._-]{1,80}$")
GATEWAY_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
PEER_POLL = 20
PEER_READY_WAIT = 600
PEER_RELEASE_WAIT = 900
PEER_DELIVERY_WAIT = 600
GATEWAY_POLL = 15
PEER_RESOURCES = {"cpu": 50, "mem": 104857600}
CAN_WRITE_QUERY = "query { controllers { edges { node { id allowedActions } } } }"
OWNED_KEYS = {
    "id", "nrn", "overlay_id", "overlay_ip", "operator_nrn", "public_ipv4", "version", "generation", "created_at",
    "created_by", "job", "asn", "gateways",
}


class TransportError(ValueError):
    """A request whose answer never came back: a write may or may not have happened."""


def _controller_peer_spec(value):
    """A recipe's `controller_peer`: {count 1..4, asn?, version?: "match" | a version, operator?: nrn}, nothing else."""
    if not isinstance(value, dict) or set(value) - {"count", "asn", "version", "operator"}:
        raise ValueError("controller_peer takes only count, asn, version and operator")
    count = value.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= CONTROLLER_PEERS:
        raise ValueError("controller_peer.count must be 1 to %d" % CONTROLLER_PEERS)
    asn = value.get("asn")
    if asn is not None and (not isinstance(asn, int) or isinstance(asn, bool) or not 1 <= asn <= 4294967295):
        raise ValueError("controller_peer.asn must be a BGP AS number")
    version = value.get("version", "match")
    if version != "match" and not (isinstance(version, str) and CONTROLLER_VERSION.match(version)):
        raise ValueError("controller_peer.version must be match or a version such as R6.4.327")
    operator = value.get("operator")
    if operator is not None and not (isinstance(operator, str) and OPERATOR_NRN.match(operator)):
        raise ValueError("controller_peer.operator must be a controller-operator nrn")
    return {"count": count, "asn": asn, "version": version, "operator": operator}


def _owned_controllers(records):
    """The controllers a controller-peer phase recorded as its own (ILAI_REPRO_CONTROLLER_PEER_B64), checked strictly."""
    if not isinstance(records, list) or len(records) > CONTROLLER_PEERS:
        raise ValueError("ILAI_REPRO_CONTROLLER_PEER_B64 is not a list of at most %d controllers" % CONTROLLER_PEERS)
    for record in records:
        if (
            not isinstance(record, dict)
            or set(record) - OWNED_KEYS
            or not CONTROLLER_ID.match(str(record.get("id", "")))
            or not OPERATOR_NRN.match(str(record.get("operator_nrn", "")))
            or not isinstance(record.get("asn"), int)
            or isinstance(record.get("asn"), bool)
            or not isinstance(record.get("gateways", []), list)
            or not all(isinstance(g, str) and GATEWAY_NAME.match(g) for g in record.get("gateways", []))
        ):
            raise ValueError("ILAI_REPRO_CONTROLLER_PEER_B64 has a controller record out of shape")
        _ipv4(record.get("overlay_ip"), "an owned controller's overlay_ip")
    return records


def _encoded_restore_controllers():
    return _owned_controllers(_decoded_b64("ILAI_REPRO_CONTROLLER_PEER_B64", 20000 * CONTROLLER_PEERS // 4))


def _controller_apis():
    """The org tenant's REST URL with its token (reads) and QE's sys token (writes), as `bwan <testbed>` set them up."""
    from infiot.utils import utils

    org = utils.get_api()
    base = str(getattr(org, "rest_uri", "") or "").rstrip("/")
    read = str(getattr(org, "api_token", "") or "")
    if base.endswith("/v2"):
        base = base[:-3]
    if not base.startswith("https://") or not read or read.lower() == "none":
        raise ValueError("the tenant's REST API is not configured through QE's bwan <testbed> setup")
    SECRETS.add(read)
    write = ""
    try:
        write = str(getattr(utils.get_api("sys"), "api_token", "") or "")
    except (InterruptedError, KeyboardInterrupt, SystemExit):
        raise  # (a stop during the optional system-token lookup is a stop, never "no sys tenant")
    except Exception:  # (no sys tenant in this environment: reads still work)
        write = ""
    if write.lower() == "none":
        write = ""
    if write:
        SECRETS.add(write)
    host = urlparse(base).hostname or ""
    gql = urlparse(str(getattr(org, "gql_uri", "") or "")).hostname or host.replace(".api.", ".", 1)
    return {
        "base": base, "read": read, "write": write, "tenant": host.split(".")[0],
        "gql": "https://%s/bwan/api/v3/graphql" % gql,
    }


def _request(method, url, token, body=None, params=None, deadline=None):
    """(status, JSON or None). A read is tried up to three times; a write exactly once (TransportError if unanswered).
    `deadline` (a monotonic instant) is ONE absolute cutoff for the whole call (R30b, L4): every attempt and every retry
    is bounded by it -- a call with nothing left is not started, and one that would run past it is cut there."""
    import requests

    attempts = 3 if method == "GET" else 1
    for attempt in range(attempts):
        left = None if deadline is None else deadline - time.monotonic()
        if left is not None and left < 0:  # (a read AT the deadline is still the read at the deadline: _met's own rule)
            raise TransportError(_scrub("%s %s: the proof's deadline passed before the request was sent"
                                        % (method, _private_known_secrets(urlparse(url).path))))
        try:
            response = requests.request(
                method, url, headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
                json=body, params=params, timeout=60 if left is None else max(0.001, min(60, left)),
            )
        except Exception as error:
            if attempt + 1 < attempts:
                time.sleep(5)
                continue
            raise TransportError(_scrub("%s %s: %s" % (method, _private_known_secrets(urlparse(url).path), _private_error(error)))) from None
        status = int(getattr(response, "status_code", 0) or 0)
        if method == "GET" and status >= 500 and attempt + 1 < attempts:
            time.sleep(5)
            continue
        try:
            data = response.json()
        except Exception:
            data = None
        return status, data
    raise TransportError("%s %s: no answer" % _private_log_arg((method, urlparse(url).path)))


def _v2(base, token, method, path, body=None, params=None):
    """One REST v2 call on the tenant: plain requests, 60 s, never repeated for POST/PATCH/DELETE."""
    return _request(method, base + path, token, body, params)


def _api_error(what, status, data):
    message = (data.get("message") or data.get("error") or "") if isinstance(data, dict) else ""
    return ValueError(_scrub("%s answered %s%s" % (what, status, ": %s" % _private_qe_result(message) if message else "")))


def _v2_list(base, token, path, params=None):
    """Every page of a REST v2 list (page_info.end_cursor/has_next, passed back as `after`). A page that says there is
    another one must name the cursor that reads it: no cursor, one that is not a cursor or one already read is no
    complete list (R30, P1-2), never the end of the list."""
    items, cursor, seen = [], None, set()
    for _ in range(50):
        query = dict(params or {})
        if cursor is not None:
            query["after"] = cursor
        status, data = _v2(base, token, "GET", path, params=query or None)
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("data"), list):
            raise _api_error("GET %s" % _private_log_arg(path), status, data)
        items.extend(item for item in data["data"] if isinstance(item, dict))
        page = data.get("page_info") if isinstance(data.get("page_info"), dict) else {}
        has_next = page.get("has_next")
        if has_next is None or has_next is False:
            return items
        if has_next is not True:
            raise ValueError("GET %s: page_info is out of shape" % _private_log_arg(path))
        cursor = page.get("end_cursor")
        if not isinstance(cursor, str) or not cursor or cursor in seen:
            raise ValueError("GET %s: has_next without a new cursor" % _private_log_arg(path))
        seen.add(cursor)
    raise ValueError("GET %s has more than 50 pages" % _private_log_arg(path))


def _epoch(text):
    """An RFC 3339 time as seconds, or None."""
    if not isinstance(text, str) or not text:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.strip()).replace("Z", "+00:00")
    try:
        moment = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp()


def _rfc3339(seconds):
    moment = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _complete(controller):
    """A controller that serves the tenant: an operator, a public IPv4 and an overlay public key."""
    keys = ("operator_nrn", "public_ipv4", "overlay_pubkey")
    return all(isinstance(controller.get(k), str) and controller.get(k) for k in keys)


def _controller_summary(controller):
    keys = ("id", "operator_nrn", "public_ipv4", "overlay_ip", "version", "generation", "provision", "created_at")
    return dict({k: controller.get(k) for k in keys}, complete=_complete(controller))


def _operator_ip(operator, used_ips):
    """The operator's public IPv4 for a new controller, if no controller of the tenant uses it."""
    for ip in [operator.get("public_ipv4")] + list(operator.get("public_ipv4s") or []):
        if isinstance(ip, str) and ip and ip not in used_ips:
            try:
                return _ipv4(ip, "operator public_ipv4")
            except ValueError:
                continue
    return None


def _free_operators(operators, controllers, preferred=None):
    """Operators whose nrn and public IPv4 no controller of the tenant uses, best first: the recipe's, then one that is
    not the default, then the most recently modified. [(operator, public_ipv4)]"""
    used_nrns = {c.get("operator_nrn") for c in controllers if c.get("operator_nrn")}
    used_ips = {c.get("public_ipv4") for c in controllers if c.get("public_ipv4")}

    def order(operator):
        return (
            0 if preferred and operator.get("nrn") == preferred else 1,
            1 if operator.get("default") else 0,
            -(_epoch(operator.get("modified_at")) or 0),
        )

    free = []
    for operator in sorted(operators, key=order):
        nrn = operator.get("nrn")
        if not isinstance(nrn, str) or not OPERATOR_NRN.match(nrn) or nrn in used_nrns:
            continue
        ip = _operator_ip(operator, used_ips)
        if ip:
            free.append((operator, ip))
    return free


def _can_write(apis):
    """Whether QE's sys token may create, update and delete the tenant's controllers (privSiteOpsWrite): the GraphQL v3
    read of the controllers' allowedActions. (True|False|None, why): None when it cannot be told."""
    if not apis.get("write"):
        return None, "QE's environment has no sys token"
    try:
        # (frontql takes an API token only as {"auc_token": ...}; rest-gateway rewrites a raw one, frontql does not)
        status, data = _request("POST", apis["gql"], json.dumps({"auc_token": apis["write"]}, separators=(",", ":")),
                                {"query": CAN_WRITE_QUERY})
    except TransportError as error:
        return None, _private_error_message(error)
    if status != 200 or not isinstance(data, dict) or data.get("errors") or not isinstance(data.get("data"), dict):
        return None, _scrub("the GraphQL read answered %s: %s" % (status, json.dumps(_private_qe_result(data))[:200] if data else ""))
    edges = (data["data"].get("controllers") or {}).get("edges") or []
    actions = [
        set(edge["node"].get("allowedActions") or [])
        for edge in edges
        if isinstance(edge, dict) and isinstance(edge.get("node"), dict)
    ]
    if not actions:
        return None, "the tenant has no controller to read the allowed actions of"
    return any({"controller:update", "controller:delete"} <= a for a in actions), ""


def _portal_controllers(need, portal):
    """The `controllers=N` part of the portal probe, read-only: how many complete controllers the tenant has, which
    operators are free for one more, and whether QE's sys token may write controllers."""
    answer = {"need": need, "have": None, "ids": [], "free_operators": [], "can_write": None}
    if not portal.get("ok"):
        answer["error"] = "the portal tenant does not answer"
        return answer
    try:
        apis = _controller_apis()
    except Exception as error:
        answer["error"] = _private_error(error)[:400]
        return answer
    try:
        controllers = _v2_list(apis["base"], apis["read"], "/v2/controllers")
        operators = _v2_list(apis["base"], apis["read"], "/v2/controller-operators")
        complete = [c for c in controllers if _complete(c)]
        answer["have"] = len(complete)
        answer["ids"] = [c.get("id") for c in complete]
        answer["free_operators"] = [
            {"nrn": o.get("nrn"), "display_name": o.get("display_name"), "public_ipv4": ip, "default": bool(o.get("default"))}
            for o, ip in _free_operators(operators, controllers)
        ]
    except Exception as error:
        answer["error"] = _private_error(error)[:400]
    answer["can_write"], why = _can_write(apis)
    if why:
        answer["can_write_error"] = why
    return answer


def _gateway_controller_ips(device):
    """The controllers' overlay IPs the gateway was given (QE's get_controllers, its inf_config), or None."""
    try:
        rows = device.get_controllers()
    except Exception:
        return None
    return sorted({r.get("ovlay_ipv4") for r in rows or [] if isinstance(r, dict) and r.get("ovlay_ipv4")})


def _frr_peers(device):
    try:
        out = device.vtysh_execute("show ip bgp summary json", json=True)
    except Exception:
        return {}
    peers = ((out.get("ipv4Unicast") or {}).get("peers")) if isinstance(out, dict) else None
    return peers if isinstance(peers, dict) else {}


def _await_gateways(gateways, ips, present=True, wait=PEER_DELIVERY_WAIT):
    """Each gateway given every one of `ips` (or none of them), read every 15 s for up to `wait` s: (ok, seen)."""
    seen, pending = {}, list(gateways)
    deadline = time.time() + wait
    while True:
        for gateway in list(pending):
            have = _gateway_controller_ips(gateway)
            seen[gateway.name] = have
            if have is not None and all((ip in have) == present for ip in ips):
                pending.remove(gateway)
        if not pending or time.time() + GATEWAY_POLL > deadline:
            return not pending, seen
        time.sleep(GATEWAY_POLL)


def _click_running(device):
    identity = _click_identity(device)
    pid = identity["pid"]
    md5 = _in_md5(device, "/proc/%d/exe" % pid) if pid else ""
    return identity["state"] == "RUNNING" and bool(pid) and bool(re.match(r"^[0-9a-f]{32}$", md5))


def _await_click(gateways, wait=PEER_DELIVERY_WAIT):
    """Click running again on each gateway (a new controller can restart the dataplane): (ok, {name: ready})."""
    ready = {}
    deadline = time.time() + wait
    while True:
        for gateway in gateways:
            if not ready.get(gateway.name):
                try:
                    ready[gateway.name] = _click_running(gateway)
                except Exception:
                    ready[gateway.name] = False
        if all(ready.values()) or time.time() + 10 > deadline:
            return all(ready.values()), ready
        time.sleep(10)


def _bgp_pairs(gateways, ips, asn, negative=False):
    """QE's FRR neighbourship check for every gateway and controller: (all held, {gateway: {ip: held}}). The pairs share
    one 10-minute window (each later one waits only what is left of it, at least 30 s): sessions come up together, and
    a lab job is killed after an hour."""
    from infiot.helpers import verify_helper

    pairs = {}
    deadline = time.time() + 600
    for gateway in gateways:
        for ip in ips:
            wait = max(30, min(600, int(deadline - time.time())))
            try:
                ok, _ = verify_helper.verify_bgp_neighbourship_on_frr(
                    gateway, ip, asn, max_wait=wait, interval=15, negative_check=negative, assertion=False
                )
            except Exception:
                ok = False
            pairs.setdefault(gateway.name, {})[ip] = bool(ok)
    return all(held for row in pairs.values() for held in row.values()), pairs


def _controller_state(apis, controller_id):
    """(status, controller, operator_status) as the tenant reads them now."""
    status, controller = _v2(apis["base"], apis["read"], "GET", "/v2/controllers/%s" % controller_id)
    if status != 200 or not isinstance(controller, dict):
        return status, None, None
    _, operator = _v2(apis["base"], apis["read"], "GET", "/v2/controllers/%s/operator_status" % controller_id)
    return status, controller, operator if isinstance(operator, dict) else {}


def _await_provisioned(apis, owned):
    """A new controller provisioned by its operator: an overlay public key, the operator's status at the controller's
    generation and no error. Read every 20 s for up to 10 minutes: (ok, why)."""
    deadline = time.time() + PEER_READY_WAIT
    while True:
        status, controller, operator = _controller_state(apis, owned["id"])
        if controller is not None:
            owned["generation"] = controller.get("generation", owned.get("generation"))
            current = operator.get("generation") == controller.get("generation")
            if current and operator.get("error"):
                return False, _scrub("the controller operator reported an error: %s" % operator["error"])
            if controller.get("overlay_pubkey") and current:
                return True, ""
        elif status == 404:
            return False, "the controller is gone"
        if time.time() + PEER_POLL > deadline:
            return False, "the controller operator did not provision it within 10 minutes"
        time.sleep(PEER_POLL)


def _unpeer(apis, owned, gateways, proof):
    """Remove one controller this run created, and prove it: refused unless it is still the one recorded; then
    provision:false, the operator's release (can_delete at the current generation), DELETE, and the read-back — the
    API answers 404, the list lacks it, no gateway is given its overlay IP, and FRR has no session to it."""
    controller_id = owned["id"]
    status, controller, operator = _controller_state(apis, controller_id)
    if status == 404:
        proof["already_gone"] = True
    elif controller is None:
        raise _api_error("GET /v2/controllers/%s" % _private_log_arg(controller_id), status, None)
    else:
        differ = [k for k in ("operator_nrn", "created_by", "overlay_ip") if controller.get(k) != owned.get(k)]
        if differ:
            raise ValueError(
                "refusing to remove controller %s: its %s differ from what this run recorded" % _private_log_arg((controller_id, ", ".join(differ)))
            )
        if controller.get("provision") is not False:
            status, _ = _v2(apis["base"], apis["write"], "PATCH", "/v2/controllers/%s" % controller_id, {"provision": False})
            if status != 200:
                raise _api_error("PATCH /v2/controllers/%s" % _private_log_arg(controller_id), status, None)
            proof["unprovisioned"] = True
        deadline = time.time() + PEER_RELEASE_WAIT
        while True:
            status, controller, operator = _controller_state(apis, controller_id)
            if status == 404:
                break
            released = controller is not None and operator.get("can_delete") is True
            if released and operator.get("generation") == controller.get("generation"):
                break
            if time.time() + PEER_POLL > deadline:
                raise ValueError("the controller operator did not release controller %s within 15 minutes" % _private_log_arg(controller_id))
            time.sleep(PEER_POLL)
        if status != 404:
            status, data = _v2(apis["base"], apis["write"], "DELETE", "/v2/controllers/%s" % controller_id)
            if status not in (200, 204, 404):
                raise _api_error("DELETE /v2/controllers/%s" % _private_log_arg(controller_id), status, data)
            proof["deleted"] = True
    status, _ = _v2(apis["base"], apis["read"], "GET", "/v2/controllers/%s" % controller_id)
    proof["api_404"] = status == 404
    proof["listed"] = any(c.get("id") == controller_id for c in _v2_list(apis["base"], apis["read"], "/v2/controllers"))
    proof["gateways_lack_it"], proof["gateways"] = _await_gateways(gateways, [owned["overlay_ip"]], present=False)
    proof["frr_lacks_it"], proof["frr"] = _bgp_pairs(gateways, [owned["overlay_ip"]], owned["asn"], negative=True)
    proof["removed"] = proof["api_404"] and not proof["listed"] and proof["gateways_lack_it"] and proof["frr_lacks_it"]
    if not proof["removed"]:
        raise ValueError("controller %s was not proved removed (API, list, gateways, FRR)" % _private_log_arg(controller_id))
    return proof


def _preexisting(apis, gateways, asn, excluded):
    """Every controller this run did not create still given to the gateways, with an established BGP session."""
    controllers = [c for c in _v2_list(apis["base"], apis["read"], "/v2/controllers") if c.get("id") not in excluded]
    ips = [c.get("overlay_ip") for c in controllers if _complete(c) and c.get("overlay_ip")]
    delivered, seen = _await_gateways(gateways, ips)
    established, pairs = _bgp_pairs(gateways, ips, asn) if ips else (True, {})
    return {"ips": ips, "delivered": delivered, "gateways": seen, "bgp": pairs, "ok": delivered and established}


def _peer_gateways(testbed, names):
    devices = [testbed.devices[n] for n in dict.fromkeys(names) if n in testbed.devices]
    return _gateways(devices), _skipped(devices)


def _remove_owned(apis, record, owned, gateways, result):
    """Each of `owned` removed and proved removed; the ones that are not stay in record["remaining"]."""
    for entry in owned:
        proof = {"id": entry["id"]}
        record["removals"].append(proof)
        try:
            _unpeer(apis, entry, gateways, proof)
            record["remaining"] = [i for i in record["remaining"] if i != entry["id"]]
        except Exception as error:
            proof["error"] = _private_error(error)[:400]
            result["errors"].append(_scrub("controller %s was not removed: %s" % (_private_known_secrets(entry["id"]), _scrub(_private_error_message(error)))))
        _write(result)


def _controller_peer(testbed, result):
    """Phase controller-peer: the tenant made to have `count` complete controllers, each given to every plan gateway
    with an established BGP session. What this run creates is recorded as its own before and after the write."""
    recipe = _json_file("ILAI_REPRO_RECIPE")
    spec = _controller_peer_spec(recipe.get("controller_peer") if isinstance(recipe, dict) else None)
    job = next((v for v in (os.environ.get("ILAI_REPRO_JOB", ""), os.environ.get("ILAI_REPRO_TAG", "")) if JOB.match(v)), "")
    roles = recipe.get("devices") if isinstance(recipe.get("devices"), dict) else {}
    gateways, skipped = _peer_gateways(testbed, [n for n in roles.values() if isinstance(n, str)] or _devices())
    record = {
        "action": "prepare", "spec": spec, "job": job, "gateways": [g.name for g in gateways], "skipped": skipped,
        "intents": [], "owned": [], "removals": [], "remaining": [], "ok": False,
    }
    result["controller_peer"] = record
    if not gateways:
        raise ValueError("controller_peer needs at least one Infiot gateway in the plan")
    apis = _controller_apis()
    record["tenant"] = apis["tenant"]
    # (1) what there is: the API's controllers, what each gateway was given, and FRR's sessions
    controllers = _v2_list(apis["base"], apis["read"], "/v2/controllers")
    complete = sorted((c for c in controllers if _complete(c)), key=lambda c: _epoch(c.get("created_at")) or 0)
    frr = {g.name: _frr_peers(g) for g in gateways}
    record["discover"] = {
        "api": [_controller_summary(c) for c in controllers],
        "gateways": {g.name: _gateway_controller_ips(g) for g in gateways},
        "frr": {
            name: {ip: {"state": p.get("state"), "remoteAs": p.get("remoteAs")} for ip, p in peers.items() if isinstance(p, dict)}
            for name, peers in frr.items()
        },
    }
    asn, record["asn_why"] = spec["asn"], "the recipe gives it"
    for controller in complete if asn is None else []:
        for name, peers in frr.items():
            remote = (peers.get(controller.get("overlay_ip")) or {}).get("remoteAs")
            if isinstance(remote, int) and not isinstance(remote, bool) and asn is None:
                asn = remote
                record["asn_why"] = "FRR on %s peers controller %s as AS %d" % (name, controller.get("overlay_ip"), remote)
    record["asn"] = asn
    if asn is None:
        raise ValueError("the controllers' BGP AS number is not known (no FRR session to one): give controller_peer.asn")
    ips = [c.get("overlay_ip") for c in complete]
    if len(complete) < spec["count"]:
        need = spec["count"] - len(complete)
        if not apis["write"]:
            raise ValueError("QE's environment has no sys token to create a controller with")
        # (3) an operator for each: one whose nrn and public IPv4 no controller of the tenant uses
        operators = _v2_list(apis["base"], apis["read"], "/v2/controller-operators")
        free = _free_operators(operators, controllers, spec["operator"])
        if len(free) < need:
            raise ValueError(
                "no unused controller operator for tenant %s (%d needed, %d free)" % _private_log_arg((apis["tenant"], need, len(free)))
            )
        if spec["operator"] and not any(o.get("nrn") == spec["operator"] for o, _ in free[:need]):
            record["operator_note"] = "the recipe's operator is in use or unknown: another free one was chosen"
        record["operators"] = [
            {
                "nrn": o.get("nrn"), "public_ipv4": ip,
                "why": "; ".join(
                    (["the recipe names it"] if o.get("nrn") == spec["operator"] else [])
                    + ["no controller of the tenant uses its nrn or %s" % ip]
                    + (["not the default operator"] if not o.get("default") else ["the default operator"])
                    + ["modified %s" % o.get("modified_at")]
                ),
            }
            for o, ip in free[:need]
        ]
        # (4) the version: the existing controller's, or the recipe's, known to the portal
        if spec["version"] == "match":
            if not complete:
                raise ValueError("controller_peer.version match needs an existing controller: give a version")
            version, record["version_why"] = complete[0].get("version"), "the version of controller %s" % complete[0].get("id")
        else:
            version, record["version_why"] = spec["version"], "the recipe gives it"
        known = _v2_list(apis["base"], apis["read"], "/v2/software-versions", {"filter": 'version eq "%s"' % version})
        if not isinstance(version, str) or not any(v.get("version") == version for v in known):
            raise ValueError("version %r is not a software version the portal knows" % _private_qe_result(version))
        record["version"] = version
        before_ids = sorted(str(c.get("id")) for c in controllers)
        for operator, public_ipv4 in free[:need]:
            owned = _create_controller(apis, record, result, operator["nrn"], public_ipv4, version, job, before_ids, gateways)
            # (8) provisioned by its operator, or removed again at once
            ok, why = _await_provisioned(apis, owned)
            _write(result)
            if not ok:
                _remove_owned(apis, record, [owned], gateways, result)
                record["preexisting"] = _preexisting(apis, gateways, asn, {o["id"] for o in record["owned"]})
                raise ValueError("controller %s was not provisioned (%s); it was removed again" % _private_log_arg((owned["id"], why)))
            ips.append(owned["overlay_ip"])
    else:
        record["why"] = "the tenant already has %d complete controllers: none is added" % len(complete)
    # (9) every plan gateway given every controller, Click running, and a BGP session to each
    record["delivered"], record["delivery"] = _await_gateways(gateways, ips)
    record["click_ready"], record["click"] = _await_click(gateways)
    established, record["bgp"] = _bgp_pairs(gateways, ips, asn)
    record["ok"] = record["delivered"] and record["click_ready"] and established
    if not record["ok"]:
        raise ValueError("the controllers did not all reach the gateways with established BGP sessions; see controller_peer")


def _create_controller(apis, record, result, operator_nrn, public_ipv4, version, job, before_ids, gateways):
    """(5)-(7): the intent written before the POST; the controller recorded as owned as soon as it exists. On 409, or
    no answer, the list is read again: a controller is owned only if it has our operator, was not there before and was
    created after the intent."""
    started = time.time()
    intent = {"operator_nrn": operator_nrn, "started_at": _rfc3339(started), "job": job, "before_ids": before_ids}
    record["intents"].append(intent)
    _write(result)
    body = {
        "operator_nrn": operator_nrn, "public_ipv4": public_ipv4, "version": version, "replicas": 1, "provision": True,
        "resource_request": dict(PEER_RESOURCES),
    }
    try:
        status, created = _v2(apis["base"], apis["write"], "POST", "/v2/controllers", body)
    except TransportError as error:
        status, created, intent["post_error"] = None, None, _private_error_message(error)
    intent["post_status"] = status
    if status not in (200, 201) or not isinstance(created, dict) or not CONTROLLER_ID.match(str(created.get("id", ""))):
        if status not in (409, None):
            raise _api_error("POST /v2/controllers", status, created)
        adopted = [
            c for c in _v2_list(apis["base"], apis["read"], "/v2/controllers")
            if c.get("operator_nrn") == operator_nrn
            and str(c.get("id")) not in before_ids
            and (_epoch(c.get("created_at")) or 0) >= started - 0.001
        ]
        if len(adopted) != 1 or not CONTROLLER_ID.match(str(adopted[0].get("id", ""))):
            raise ValueError(
                "POST /v2/controllers answered %s and no controller of operator %s was created by this run: "
                "refusing to own one" % _private_log_arg((status, operator_nrn))
            )
        created = adopted[0]
        intent["adopted"] = created.get("id")
    owned = {
        "id": str(created["id"]), "nrn": created.get("nrn"), "overlay_id": created.get("overlay_id"),
        "overlay_ip": created.get("overlay_ip"), "operator_nrn": created.get("operator_nrn", operator_nrn),
        "public_ipv4": created.get("public_ipv4", public_ipv4), "version": created.get("version", version),
        "generation": created.get("generation"), "created_at": created.get("created_at"),
        "created_by": created.get("created_by"), "job": job, "asn": record["asn"], "gateways": record["gateways"],
    }
    record["owned"].append(owned)
    record["remaining"].append(owned["id"])
    _write(result)
    _ipv4(owned["overlay_ip"], "the new controller's overlay_ip")
    return owned


def _restore_controller_peer(testbed, result):
    """Phase restore-controller-peer: only the controllers a controller-peer phase recorded as its own are removed
    (ILAI_REPRO_CONTROLLER_PEER_B64), each proved gone; every other controller is left and proved still serving."""
    owned = _encoded_restore_controllers()
    record = {"action": "restore", "owned": owned, "removals": [], "remaining": [o["id"] for o in owned], "ok": False}
    result["controller_peer"] = record
    if not owned:
        record["ok"] = True
        return
    names = _devices() or [g for o in owned for g in o.get("gateways", [])]
    gateways, record["skipped"] = _peer_gateways(testbed, names)
    record["gateways"] = [g.name for g in gateways]
    apis = _controller_apis()
    if not apis["write"]:
        raise ValueError("QE's environment has no sys token to remove a controller with")
    _remove_owned(apis, record, owned, gateways, result)
    record["preexisting"] = _preexisting(apis, gateways, owned[0]["asn"], {o["id"] for o in owned})
    if not record["preexisting"]["ok"]:
        result["errors"].append("a controller this run did not create is no longer given to the gateways with a BGP session")
    record["ok"] = not record["remaining"] and record["preexisting"]["ok"]


class CommonSetup(aetest.CommonSetup):
    @aetest.subsection
    def connect(self):
        pass


# A phase of a run of several, and the variables a phase may set (only the runner's own).
PHASE = re.compile(r"^[a-z][a-z-]{0,40}$")
PHASES = 100  # (R27: a run of several phases may plan more of them; each phase is still its own QE job and result file)
VARIABLE = re.compile(r"^ILAI_REPRO_[A-Z0-9_]{1,40}$")


def _phases(path):
    """The phases a run of several does (ILAI_REPRO_PHASES), each `{phase, out, env, after}`, or why not."""
    plan = json.loads(_private_input_text(path))
    if not isinstance(plan, list) or not plan or len(plan) > PHASES:
        raise ValueError("ILAI_REPRO_PHASES is not a list of 1 to %d phases: %r" % (PHASES, _private_known_secrets(path)))
    outs = {}
    for entry in plan:
        env = entry.get("env", {}) if isinstance(entry, dict) else None
        if (
            not isinstance(entry, dict)
            or not PHASE.match(str(entry.get("phase", "")))
            or not isinstance(entry.get("out"), str)
            or not entry["out"]
            or not isinstance(env, dict)
            or not all(VARIABLE.match(str(k)) and isinstance(v, str) for k, v in env.items())
            or entry.get("after", "ok") != "ok"
        ):
            raise ValueError("ILAI_REPRO_PHASES has a phase out of shape: %s" % repr(_private_qe_result(entry))[:200])
        # ((f) a phase's receipt that a LATER phase acts on is its own: an upgrade's is what its restore reads by digest,
        # and a plan that would have another phase replace it is refused whole, before its first write. Two ordinary
        # phases reusing one path is the legacy batch shape and stays allowed (nothing acts on those bytes). The path is
        # never printed: a path may carry a value)
        resolved = os.path.realpath(entry["out"])
        if resolved in outs and "upgrade" in (entry["phase"], outs[resolved]):
            raise ValueError("ILAI_REPRO_PHASES names one output path for an upgrade and for %s; an upgrade's receipt is "
                             "its restore's source, and each phase's receipt is its own" % (
                                 outs[resolved] if entry["phase"] == "upgrade" else entry["phase"]))
        outs.setdefault(resolved, entry["phase"])
    return plan


def _phase_recipes(plan):
    """R25 (D25B-08b): every phase's recipe, resolved ONCE here -- the same file the phase itself will read -- so the
    aggregate preflight reads exactly what the run reads. A symlink is followed (the run phase follows one), and a
    recipe this cannot read REFUSES the whole run: a preflight that skipped it would pass a run the carrier cannot
    restore."""
    for entry in plan:
        path = entry.get("env", {}).get("ILAI_REPRO_RECIPE", "")
        if not path:
            continue
        try:
            resolved = os.path.realpath(path)
            recipe = _load_recipe(resolved, follow_symlinks=True)
        except (OSError, ValueError, _RunnerRefusal) as error:
            raise ValueError("a phase's recipe could not be read, so this run's restore record cannot be checked: %s"
                             % _private_log_arg(_private_error_message(error))) from None
        entry["env"] = dict(entry["env"], ILAI_REPRO_RECIPE=resolved)
        yield recipe


def _batched_labels(plan):
    """Every tenant label the phases of a batched run declare, read from their own recipes BEFORE any of them runs: the
    additions of all of them travel in ONE restore record (R25, D25B-08a)."""
    labels = []
    for recipe in _phase_recipes(plan):
        labels.extend(label for label in _declared_labels(recipe) if label not in labels)
    return labels


class IlaiRepro(aetest.Testcase):
    @aetest.test
    def phase(self, testbed):
        # (several phases in one run, in order, each with its own variables and its own result file: QE's job sets itself
        # up once a run — its plugins, a connection to every gateway — a minute and a half each time)
        path = os.environ.get("ILAI_REPRO_PHASES", "")
        with _private_qe_redaction(testbed):
            try:
                results = self._several(testbed, path) if path else [self._run_phase(testbed)]
            except Exception as error:
                # A failing output write may escape the phase; do not hand its raw exception to QE.
                errors = [_private_error(error)]
            else:
                failed = next((r for r in results if r.get("ok") is not True), None)
                if failed is None:
                    return
                errors = _private_qe_result(failed.get("errors", [])[:1])
            prefix = _private_known_secrets("the reproduction runner failed: ")
            self.failed(_private_final_text(prefix + str(errors)))

    def _several(self, testbed, path):
        """Each phase of ILAI_REPRO_PHASES as a run of its own would do it, its variables set for it alone. One marked
        `after: ok` runs only when every phase before it was ok; else its result says it was not run."""
        try:
            plan = _phases(path)
            # (R25, D25B-08: what every phase of this run adds travels in one restore record: a run whose aggregate does
            # not fit the carrier is refused here, before its first write, and not at its restore after all of them)
            _label_preflight(_batched_labels(plan))
        except Exception as error:
            result = {"phase": "phases", "ok": False, "observations": {}, "preconditions": {}, "steps": [], "errors": []}
            if isinstance(error, _RunnerRefusal):
                result["failure_kind"] = error.kind
                result["errors"].append(_private_error_message(error))
            else:
                result["errors"].append(_private_error(error))
            _write(result)
            return [result]
        results = []
        kept = dict(os.environ)
        owned_labels = []
        owned_controllers = []
        owned_wan_probe = []
        for entry in plan:
            mark = _private_stop_count()  # (a stop this phase takes is the run's end, never a failed result)
            env = dict(entry.get("env", {}))
            # A baseline-only recipe has no later full restore stage. Its batched restore-labels uses exactly what this
            # recipe just added, so an already-present tenant label neither becomes owned nor is removed.
            if entry["phase"] == "restore-labels" and not env.get("ILAI_REPRO_TENANT_LABELS_B64"):
                env["ILAI_REPRO_TENANT_LABELS_B64"] = _encoded_labels(owned_labels)
            # (the same for controllers: a batched restore-controller-peer removes exactly what this run created)
            if entry["phase"] == "restore-controller-peer" and not env.get("ILAI_REPRO_CONTROLLER_PEER_B64"):
                env["ILAI_REPRO_CONTROLLER_PEER_B64"] = _encoded_labels(owned_controllers)
            # (and WAN tag frequencies: a batched restore-wan-probe puts back exactly what a run left unrestored)
            if entry["phase"] == "restore-wan-probe" and not env.get("ILAI_REPRO_WAN_PROBE_B64"):
                env["ILAI_REPRO_WAN_PROBE_B64"] = _encoded_labels(owned_wan_probe)
            os.environ.update(env)
            os.environ["ILAI_REPRO_PHASE"] = entry["phase"]
            os.environ["ILAI_REPRO_OUT"] = entry["out"]
            # ((NEW P0) the validator's own default: a phase that omits `after` is `after: ok`, and runs only when every
            # phase before it was ok -- never unconditionally, which is what an omission used to mean here)
            skipped = entry.get("after", "ok") == "ok" and any(r.get("ok") is not True for r in results)
            try:
                if skipped:
                    result = {"phase": entry["phase"], "ok": False, "observations": {}, "preconditions": {}, "steps": []}
                    result["errors"] = ["not run: a phase before it in this run failed"]
                    result["skipped"] = True
                    _write(result)
                else:
                    result = self._run_phase(testbed)
            finally:
                os.environ.clear()
                os.environ.update(kept)
            # The process still holds the exact state. Never parse its published projection for the handoff.
            if isinstance(result.get("tenant_labels", {}).get("added"), list):
                owned_labels.extend(label for label in result["tenant_labels"]["added"] if label not in owned_labels)
            peer = result.get("controller_peer", {})
            if peer.get("action") == "prepare":
                for owned in peer.get("owned") or []:
                    known = [o.get("id") for o in owned_controllers]
                    if owned.get("id") in (peer.get("remaining") or []) and owned.get("id") not in known:
                        owned_controllers.append(owned)
            wan = result.get("wan_link_probe_freq", {})
            if wan.get("action") == "prepare":
                for record in wan.get("remaining") or []:
                    if isinstance(record, dict) and record.get("tag_id") not in [o.get("tag_id") for o in owned_wan_probe]:
                        owned_wan_probe.append(record)
            results.append(result)
            # ((NEW P0) a stop this process took inside that phase ends the RUN, whatever the phase made of it: `_one_inner`
            # turns a SIGTERM into the phase's failed result, so a batch went on to dispatch the next entry -- a cancelled
            # run dispatched its next upgrade. The stop is raised here, in the batch's own frame, and nothing more runs.)
            _private_stopped_since(mark)
        return results

    def _one(self, testbed):
        """The publishable result for callers outside the runner's phase dispatch."""
        with _private_qe_redaction(testbed):
            return _published_result(self._run_phase(testbed))

    def _run_phase(self, testbed):
        if os.environ.get("ILAI_REPRO_SITE_LEASE"):
            with _private_interrupts():
                return self._one_inner(testbed)
        return self._one_inner(testbed)

    def _one_inner(self, testbed):
        """One phase (ILAI_REPRO_PHASE), its result written to ILAI_REPRO_OUT, and returned."""
        phase = os.environ.get("ILAI_REPRO_PHASE", "")
        result = {"phase": phase, "ok": False, "observations": {}, "preconditions": {}, "steps": [], "errors": []}
        failure = None  # (the exception that ended the phase, if one did: _private_ssh_note's evidence)
        _private_ssh_reset()
        _upgrade_unclaimed()  # (and no upgrade claim: one is its own invocation's, never an earlier phase's)
        _PRIVATE_PHASE_RESULT["result"] = result  # a pre-launch cleanup handoff may publish its masked line before rollback
        if phase == "run" and os.environ.get("ILAI_REPRO_CAPTURE_VERSION"):
            result["cleanup_confirmed"] = False
        try:
            if phase == "snapshot":
                if os.environ.get("ILAI_REPRO_TESTBED"):
                    result["access"] = _access(testbed)
                result["host_keys"] = {}
                for name in os.environ.get("ILAI_REPRO_DEVICES", "").split(","):
                    if not name:
                        continue
                    device = testbed.devices[name]
                    for what, (cmd, container) in SNAPSHOT.items():
                        result["observations"][name + "." + what] = _snapshot_value(what, _exec(device, cmd, container))
                    # (the tenant's controllers as this gateway was given them: a list, or null if unreadable)
                    result.setdefault("controllers", {})[name] = _controller_list(result["observations"][name + ".controllers"])
                    # (F16: the keys it presented, so Lab has the record a light read of this lease is bound to. A gateway
                    # whose key cannot be read is absent: the fast path is unavailable for it, never the snapshot failed)
                    _snapshot_host_keys(result, device, testbed)
                # (published only as the one shape a recorded key set has -- the validator the light read's own record
                # gets -- and without a key two gateways share: N1, one key under two names proves neither of them)
                result["host_keys"] = _unique_host_keys(_host_keys_record(result["host_keys"]) or {})
            elif phase == "light-read":
                # (Runner 26: the snapshot's own seven reads and the diagnose's leftover-tag read, each gateway on a
                # verified SSH session of its own, 8 at a time — _light_read. Read-only: nothing is written on a gateway,
                # so there is nothing to undo. The lease's gateways and testbed identity are proved against the file
                # before anything is sent, and access is NOT read here: access discovery reaches QE's management router,
                # which is Lab's own way into a testbed, so Lab reads it its existing way — the light read is no second
                # way in.)
                _light_read(testbed, _devices(), result)
            elif phase == "restore":
                path = _env("ILAI_REPRO_PATH", BIN_PATH) if os.environ.get("ILAI_REPRO_PATH") else ""
                for name in os.environ.get("ILAI_REPRO_DEVICES", "").split(","):
                    if not name:
                        continue
                    device = testbed.devices[name]
                    # (restart-container asks infhost for a new container and returns while the old one still runs: it
                    # is recreated when its id changes)
                    before = _line(_exec(device, "docker inspect -f {{.Id}} infiot_spoke"), r"[0-9a-f]{64}")
                    result["observations"][name + ".container_id_before"] = before
                    _exec(device, "/bin/infhostd restart-container", False, 300)
                    up = now = ""
                    deadline = time.time() + 600
                    while time.time() < deadline:
                        now = _line(_exec(device, "docker inspect -f {{.Id}} infiot_spoke"), r"[0-9a-f]{64}")
                        up = _exec(device, "docker ps --filter name=infiot_spoke --format {{.Status}}", False).strip()
                        click = _click_identity(device)["pid"]
                        if before and now and now != before and up.startswith("Up") and click:
                            break
                        time.sleep(15)
                    result["observations"][name + ".container_id"] = now
                    result["observations"][name + ".container"] = up
                    result["observations"][name + ".click_md5"] = _exec(device, "md5sum /opt/infiot/sbin/click", True).strip()
                    # (a Go daemon's file, swapped by deploy-container-bin: the new container's is the image's)
                    if path:
                        result["observations"][name + ".path_md5"] = _in_md5(device, path)
            elif phase == "install":
                _install(testbed, result)
            elif phase == "deploy-infhostd":
                _deploy_infhostd(testbed, result)
            elif phase == "restore-infhostd":
                _restore_infhostd(testbed, result)
            elif phase == "deploy-container-bin":
                _deploy_container_bin(testbed, result)
            elif phase == "click-ready":
                _click_ready(testbed, result)
            elif phase == "diagnose":
                _diagnose(testbed, result)
            elif phase == "deploy-image":
                _deploy_image(testbed, result)
            elif phase == "restore-image":
                _restore_image(testbed, result)
            elif phase == "repair":
                _repair(testbed, result)
            elif phase == "controller-peer":
                _controller_peer(testbed, result)
            elif phase == "restore-controller-peer":
                _restore_controller_peer(testbed, result)
            elif phase == "restore-wan-probe":
                records = _encoded_restore_wan_probe()
                result["wan_link_probe_freq"] = {
                    "action": "restore", "owned": records, "remaining": [dict(r) for r in records], "already": [],
                    "prepare": [], "restore": [],
                }
                if records:
                    _wan_probe_restore_all(result, records, _testbed_gateways(testbed))
            elif phase == "restore-labels":
                labels = _encoded_restore_labels()
                devices = [device for device in (testbed.devices.get(name) for name in _devices()) if device is not None]
                if not labels:
                    # Equality is no outside change: no portal read or gateway connection is needed for an empty delta.
                    result["tenant_labels"] = {
                        "action": "restore", "added": [], "remaining": [],
                        "restore": {
                            "labels": [], "portal_before": [], "changed": [], "portal_after_ok": None, "verified": [],
                            "skipped": _skipped(devices), "attempts": 0,
                        },
                    }
                else:
                    # (only the Infiot gateways are read: a WAN router of the topology has no inf_config)
                    _tenant_labels_change(result, labels, devices, remove=True)
            elif phase == "collect":
                with _private_interrupts():
                    _private_collect(testbed, result)
            elif phase == "managed-write":
                _managed_apply(testbed, result)
            elif phase == "portal-read":
                _portal_read(testbed, result)
            elif phase == "upgrade":
                _upgrade(testbed, result)
            elif phase == "restore-upgrade":
                _restore_upgrade(testbed, result)
            elif phase == "device-read":
                _device_read(testbed, result)
            elif phase == "exec":
                _device_exec(testbed, result)
            elif phase == "shell":
                _device_shell(testbed, result)
            elif phase in ("undo-write", "check-write"):
                _managed_undo_or_check(testbed, result, phase == "check-write")
            elif phase == "run" and os.environ.get("ILAI_REPRO_CAPTURE_VERSION"):
                with _private_interrupts():
                    _private_captures(testbed, result)
            elif phase == "run":
                if os.environ.get("ILAI_REPRO_SITE_LEASE"):
                    _managed_claim_output(result, check_only=True)
                # Carrier-supplied, like v16: resolve relative to the runner's cwd and allow existing links.
                recipe = json.loads(_private_input_text(os.environ["ILAI_REPRO_RECIPE"], follow_symlinks=True))
                if not isinstance(recipe, dict):
                    raise ValueError("a recipe is a mapping")
                _private_normalize_recipe_names(recipe)
                problems = _typed_operand_problems(recipe)
                if problems:
                    raise ValueError("%s: %s" % _private_log_arg(problems[0]))
                capture_items = [item for item in _items(recipe, "observe") if "capture" in item]
                if len(capture_items) > 3:
                    raise ValueError("a recipe has at most three packet captures")
                job = os.environ.get("ILAI_REPRO_JOB") or "job"
                if capture_items and not CAPTURE_JOB.fullmatch(job):
                    raise ValueError("capture job is not a plain bounded name")
                devices = {role: testbed.devices[name] for role, name in recipe["devices"].items()}
                if _device_wanted(recipe):  # (a recipe with any device item holds no raw command, or none of it runs)
                    _device_screen(recipe)
                site_requests, recipe = _site_recipe(recipe, recipe["devices"])
                portal_plan = _portal_recipe(recipe)
                device_plan = _device_recipe(recipe)
                wan_gateways = _testbed_gateways(testbed)
                result["outcome"] = "SETUP_INCOMPLETE"
                _reject_echo_assertions(recipe)
                _check_after(recipe.get("preconditions", []))
                # R27 (R1 part a): the dry run. Every named read the recipe uses is read once on the device it names
                # before setup's first write, so a read that does not parse or a pick that selects nothing refuses the
                # run as a recipe error: nothing is written, and there is nothing to put back.
                try:
                    _dry_run(devices, recipe)
                except _RunnerRefusal as refusal:
                    result["failure_kind"] = result["outcome"] = refusal.kind
                    result["errors"].append(_private_error_message(refusal))
                    result["cleanup_confirmed"] = True
                    _write(result)
                    return result
                if site_requests:
                    _parse_setup(recipe, devices)
                    self._check_triggers(devices, recipe.get("trigger", []))
                    _site_run_start(testbed, recipe["devices"], site_requests, result)
                elif portal_plan is not None:
                    _parse_setup(recipe, devices)
                    self._check_triggers(devices, recipe.get("trigger", []))
                    _portal_run_start(testbed, recipe, portal_plan, result)
                elif os.environ.get("ILAI_REPRO_SITE_LEASE"):
                    _managed_claim_output(result)
                if device_plan is not None:  # (a device step runs fenced: the receipt is claimed above, with the lease)
                    _device_run_start(testbed, recipe, device_plan[0], device_plan[1], result)
                try:
                    _prepare_setup(recipe, devices, result, wan_gateways)
                except Exception as error:
                    result["failure_kind"] = "SETUP_FAILED"
                    result["errors"].append("setup: %s" % _scrub(_private_error_message(error)))
                    if _device_run_undo(result):  # (§2.5: the device steps first, before every later restore)
                        _restore_owned_labels(result, list(devices.values()))
                        _restore_owned_wan_probe(result, wan_gateways)
                    else:
                        _device_later_restores_skipped(result)
                    _write(result)
                    return result

                captures = {
                    item.get("name", "capture"): _new_capture(
                        devices[item["capture"]["dev"]], _capture_spec(item["capture"], recipe["devices"]),
                        item.get("name", "capture"), number, job,
                    )
                    for number, item in enumerate(capture_items, 1)
                }

                def observe(item):
                    if "traffic" in item:
                        return _device_observe(item)
                    if "capture" in item:
                        capture = captures[item.get("name", "capture")]
                        _start_capture(capture)
                        return _collect_capture(capture)
                    if "flow" in item:
                        return _typed_flow(devices[item["flow"]["device"]], item["flow"])
                    if "read" in item:  # (R27, R1 part a: a named read, its JSON parsed by the runner itself)
                        return _named_read(devices[item["dev"]], item["read"], item.get("filter"), item.get("pick"))
                    return _observe(devices[item["dev"]], item["exec"], item.get("container", False), item.get("timeout", 60))

                failed_preconditions = []
                for item in recipe.get("preconditions", []):
                    try:
                        captured = observe(item)
                    except Exception as error:
                        captured = {"command": item.get("exec"), "stdout": "", "stderr": _scrub(_private_error_message(error)), "exit_code": None, "completed": False}
                    result["preconditions"][item["name"]] = captured
                    if not _expect_holds(item["expect"], captured):
                        failed_preconditions.append(item["name"])
                if failed_preconditions:
                    result["failure_kind"] = "PRECONDITION_FAILED"
                    result["errors"].append("preconditions did not hold: %s" % ", ".join(failed_preconditions))
                    if _device_run_undo(result):
                        _restore_owned_labels(result, list(devices.values()))
                        _restore_owned_wan_probe(result, wan_gateways)
                    else:
                        _device_later_restores_skipped(result)
                    _write(result)
                    return result
                # Check all trigger shapes first: an unproved command has not run, so generic cleanup must not run either.
                try:
                    self._check_triggers(devices, recipe.get("trigger", []))
                except Exception as error:
                    result["outcome"] = result["failure_kind"] = "TRIGGER_FAILED"
                    result["trigger_receipt"] = {"applied": False, "effective": False, "steps": []}
                    result["errors"].append("trigger: %s" % _scrub(_private_error_message(error)))
                    if _device_run_undo(result):
                        _restore_owned_labels(result, list(devices.values()))
                        _restore_owned_wan_probe(result, wan_gateways)
                    else:
                        _device_later_restores_skipped(result)
                    _write(result)
                    return result
                # A default capture is already running when the first trigger starts. `now` retains observation-local timing.
                for capture in captures.values():
                    if capture["spec"]["when"] == "trigger":
                        _start_capture(capture)
                # (said before the trigger, and written: a run killed between its trigger and its cleanup — a timeout, the
                # QE container restarting — still tells the controller it may have left the testbed changed)
                result["triggered"] = True
                _write(result)
                result["trigger_receipt"] = {"applied": False, "effective": False, "steps": []}
                result["outcome"] = "TRIGGER_IN_PROGRESS"
                try:
                    for step in recipe.get("trigger", []):
                        # (R27: one entry may hold several device actions, and a device trigger answers with each of
                        # them -- each is its own step and its own read-back, so each is its own receipt step)
                        for captured in self._step_actions(self._step(devices, step, True, result)):
                            result["steps"].append(captured)
                            if "effective" in captured:
                                result["trigger_receipt"]["steps"].append(captured)
                    actions = result["trigger_receipt"]["steps"]
                    applied = any(step.get("kind") != "wait" for step in actions)
                    mutations = any("wait" not in step for step in recipe.get("trigger", []))
                    result["trigger_receipt"]["applied"] = applied
                    # Setup/preconditions/observe/cleanup are a read-only recipe: no mutation receipt is required.
                    # A wait or any actual action still cannot be promoted to a successful effective mutation merely
                    # because it produced no active-state check. A background-only wait is not an impairment.
                    result["trigger_receipt"]["effective"] = (
                        all(x["effective"] is True for x in actions) if not mutations else applied and all(x["effective"] is True for x in actions)
                    )
                    if not result["trigger_receipt"]["effective"]:
                        kind = "TRIGGER_FAILED" if any(x.get("exit_code") != 0 for x in actions) or mutations and not applied else "TRIGGER_INEFFECTIVE"
                        result["failure_kind"] = kind
                        result["outcome"] = kind
                        result["errors"].append("trigger: every mutation needs command success and direct active-state proof")
                    else:
                        result["outcome"] = "RUN_COMPLETE"
                    for item in recipe.get("observe", []):
                        name = item.get("name", "capture" if "capture" in item else
                                        "read" if "read" in item else "flow")
                        try:
                            result["observations"][name] = observe(item)
                        except InterruptedError:
                            raise  # (a stop is no command that did not complete: it ends the run, cleanup follows)
                        except Exception as error:
                            # (one reading that never completes is that reading alone, as for a precondition: it records
                            # nothing it did not read, holds no assertion, adds no trigger error, and the next is taken)
                            result["observations"][name] = {
                                "command": item.get("exec"), "stdout": "", "stderr": _scrub(_private_error_message(error)),
                                "exit_code": None, "completed": False,
                            }
                except Exception as error:
                    result["failure_kind"] = "TRIGGER_FAILED"
                    result["outcome"] = "TRIGGER_FAILED"
                    result["errors"].append("trigger: %s" % _scrub(_private_error_message(error)))
                finally:
                    # The trigger (or another observation) may have raised: collect every started capture, remove its
                    # file, and disable any tee this run enabled before generic cleanup changes the gateway again.
                    for capture in captures.values():
                        _collect_capture(capture)
                        result["observations"][capture["name"]] = capture["result"]
                    device_proved = device_plan is None or _device_run_undo(result)  # (first, last first, before the recipe's own cleanup)
                    if not device_proved:
                        _device_later_restores_skipped(result)
                    for step in recipe.get("cleanup", []) if device_proved else []:
                        try:
                            for cleaned in self._step_actions(self._step(devices, step, False, result)):
                                result["steps"].append(cleaned)
                                if cleaned.get("exit_code") not in (None, 0):
                                    result["errors"].append(
                                        "cleanup: command exited %s on %s" % (cleaned["exit_code"], cleaned.get("dev", "step"))
                                    )
                        except Exception as error:  # cleanup goes on past a failed step
                            result["errors"].append("cleanup: %s" % _scrub(_private_error_message(error)))
                    # (the testbed as the recipe found it? each precondition read again: a link the cleanup could not
                    # bring back — QE's toggle never raises — shows here, and the controller holds the testbed. One
                    # that held before and fails now is read again every 15 s for up to ILAI_REPRO_AFTER_WAIT s, so a
                    # state that settles is not taken for one the cleanup left; `after: false` is not read again.)
                    preconditions = [p for p in recipe.get("preconditions", []) if isinstance(p, dict)]
                    result["after_skipped"] = [p["name"] for p in preconditions if p.get("after") is False]
                    pending = [p for p in preconditions if p.get("after") is not False] if device_proved else []
                    after, failures, reads = {}, {}, 0
                    deadline = time.time() + _after_wait()
                    while True:
                        reads += 1
                        failures = {}
                        for item in pending:
                            try:
                                after[item["name"]] = observe(item)
                            except Exception as error:
                                failures[item["name"]] = error
                                after[item["name"]] = {
                                    "command": item.get("exec"), "stdout": "", "stderr": _scrub(_private_error_message(error)),
                                    "exit_code": None, "completed": False,
                                }
                        pending = [
                            p for p in pending
                            if p["name"] in failures
                            or (
                                _expect_holds(p["expect"], result["preconditions"].get(p["name"]))
                                and not _expect_holds(p["expect"], after[p["name"]])
                            )
                        ]
                        if not pending or time.time() + AFTER_INTERVAL > deadline:
                            break
                        time.sleep(AFTER_INTERVAL)
                    for name, error in failures.items():
                        result["errors"].append("cleanup: %s could not be read again: %s" % (name, _scrub(_private_error_message(error))))
                    result["after"] = after
                    result["after_reads"] = reads
                    # (the WAN tag frequencies this run set, put back and proved on every gateway of the tag)
                    if device_proved:
                        _restore_owned_wan_probe(result, wan_gateways)
                    result["cleanup_confirmed"] = not any(e.startswith("cleanup:") for e in result["errors"])
            else:
                raise ValueError("unknown ILAI_REPRO_PHASE %r" % _private_known_secrets(phase))
            failed_installs = [
                k for k, v in result["observations"].items() if (k.endswith(".install") or k.endswith(".swapped")) and v != "ok"
            ]
            result["ok"] = not [e for e in result["errors"] if not e.startswith("cleanup:")] and not failed_installs
            if phase == "diagnose":
                diagnosis = result.get("diagnosis", {})
                result["ok"] = bool(diagnosis) and all("container" in record for record in diagnosis.values())
        except _RunnerRefusal as error:
            failure = error
            result["failure_kind"] = error.kind
            if error.stage is not None:
                result["failure_stage"] = error.stage
            result["errors"].append(_private_error_message(error))
            if error.kind == "MANAGED_WRITE_REPLAY":
                return result  # Do not replace the first attempt's indexed receipt.
        except Exception as error:
            failure = error
            result["errors"].append(_private_error(error))
            private = phase == "collect" or (phase == "run" and os.environ.get("ILAI_REPRO_CAPTURE_VERSION"))
            if not private:
                result["errors"].append(_private_traceback(error, error.__traceback__)[-2000:])
            if phase == "run" and not private:
                if _device_run_undo(result):  # (§2.5: before the WAN tag frequencies, which travel over the routers' network)
                    # (a run stopped by an exception still puts back the WAN tag frequencies it owns)
                    try:
                        wan_gateways = _testbed_gateways(testbed)
                    except Exception as gateways_error:
                        wan_gateways = {}
                        result["errors"].append("cleanup: the testbed's gateways could not be listed: %s" % _scrub(_private_error_message(gateways_error)))
                    _restore_owned_wan_probe(result, wan_gateways)
                else:
                    _device_later_restores_skipped(result)
        finally:
            _PRIVATE_PHASE_RESULT["result"] = None  # the handoff window is closed before the phase's own final note
            # §2.5: the device steps are put back first, on every way out: the portal's and the site's restores travel
            # over the routers' network, which a device step may have cut.
            device_restored = True
            if phase == "run" and "device" in result:
                device_restored = _device_run_finish(result)
                _write(result)
            if not device_restored:
                _device_later_finishes_skipped(result)
                _write(result)
            if phase == "run" and "portal" in result and device_restored:
                _portal_run_finish(result)
                # (A28: the order the setup was applied in, read back against the order it was put back in)
                _setup_order_confirmed(result)
                _write(result)
            if "site_fence" in result and device_restored:
                _site_run_finish(testbed, result)
                _write(result)
        _private_ssh_note(result, failure)
        _private_key_handles_note(result)
        _private_phase_receipt(result)
        return result

    def _check_triggers(self, devices, steps):
        """Validate every trigger before one can run (`_trigger_problems`): the first problem is raised."""
        problems = _trigger_problems(steps, devices)
        if problems:
            raise ValueError(problems[0][1])

    @staticmethod
    def _step_actions(captured):
        """_step's answer: one action, or the several one device entry holds (each is its own step, R27)."""
        return list(captured) if isinstance(captured, list) else [captured]

    def _step(self, devices, step, proof_required=False, result=None):
        step = _typed_step_operands(step)
        if "wait" in step:
            time.sleep(float(step["wait"]))
            action = {"kind": "wait", "wait": step["wait"], "completed": True, "exit_code": 0}
            proof = step.get("proof")
            if proof is not None:
                if devices.get(proof.get("dev")) is None or not isinstance(proof.get("expect"), dict) or not (
                        isinstance(proof.get("exec"), str) or isinstance(proof.get("read"), str)):
                    raise ValueError("a wait's proof must read its known device and have an expectation")
                reading = _proof_reading(devices[proof["dev"]], proof)
                action["proof"] = reading
                action["effective"] = _expect_holds(proof["expect"], reading)
                if not action["effective"]:
                    action["reason"] = "the wait's observation proof did not hold"
            return action
        if "restore" in step:
            if proof_required:
                raise ValueError("restore belongs in cleanup, never trigger")
            if step["restore"] != "baseline" or result is None:
                raise ValueError("cleanup.restore supports only this run's captured baseline")
            _restore_setup(step, devices, result)
            return {"kind": "restore", "restore": "baseline", "confirmed": True}
        if any(key in step for key in _PORTAL_KEYS):
            return _portal_trigger(devices, step, proof_required)
        if any(key in step for key in _DEVICE_KEYS):
            return _device_trigger(devices, step, proof_required)
        if proof_required and "tunnel_path_loss" not in step:
            proof = step.get("proof")
            if _proof_problem(proof, devices):
                raise ValueError("a mutating trigger needs proof: {dev, exec, expect} read from the actual device")
        if "tunnel_path_loss" in step:
            action = step["tunnel_path_loss"]
            if (
                not isinstance(action, dict)
                or set(action) - {"device", "peer", "preserve_peer"}
                or action.get("device") not in devices
                or action.get("preserve_peer") is not True
            ):
                raise ValueError("tunnel_path_loss needs its known device, peer, and preserve_peer:true")
            role = action["device"]
            peer = _ipv4(action.get("peer"), "tunnel_path_loss.peer")
            device = devices[role]
            before = _overlay_paths(device, peer)
            if not before:
                raise ValueError("tunnel_path_loss needs existing target paths; it will not invent or provision an absent peer")
            # Ownership is durable before the mutation. Even a failed/busy command can have partially deprovisioned
            # paths, so restoration is allowed despite a command/proof exception. Reprovision need not reuse path IDs.
            owner = {"role": role, "peer": peer, "before": before, "restored": False}
            result["owned_overlays"] = result.get("owned_overlays", [])
            result["owned_overlays"].append(owner)
            _write(result)
            answer = _overlay_action(device, peer, "deprovision")
            if not answer["effective"]:
                return {
                    "kind": "tunnel_path_loss",
                    "dev": role,
                    "peer": peer,
                    "before": before,
                    **answer,
                    "completed": True,
                    "exit_code": answer["command"]["exit_code"],
                    "effective": False,
                }
            return {
                "kind": "tunnel_path_loss",
                "dev": role,
                "peer": peer,
                "before": before,
                **answer,
                "completed": True,
                "exit_code": 0,
                "effective": True,
                "preserve_peer": True,
            }
        device = devices[step["dev"]]
        if "iface" in step:
            device.toggle_interface_state(step["iface"], step["state"])
            action = {
                "dev": step["dev"], "iface": step["iface"], "state": step["state"],
                "api": "QE.toggle_interface_state", "stdout": "", "stderr": "",
                "exit_code": 0, "completed": True,
            }
        elif "ping" in step:
            cmd = "ping -c %d -W 1 %s" % (step["count"], step["ping"])
            action = _observe(device, cmd, False, 120)
            action.update({"dev": step["dev"], "ping": step["ping"]})
        elif "exec" in step:
            action = _observe(device, step["exec"], step.get("container", False), step.get("timeout", 60))
            action.update({"dev": step["dev"], "exec": step["exec"]})
        else:
            raise ValueError("a step must be a supported typed action, exec, iface, ping, wait, or restore")
        if not proof_required:
            return action
        proof = step.get("proof")
        if _proof_problem(proof, devices):
            # Ideally proposal validation rejects this before a lease. Keep the runner's independent hard barrier too.
            raise ValueError("a mutating trigger needs proof: {dev, exec, expect} read from the actual device")
        proof_result = _proof_reading(devices[proof["dev"]], proof)
        effective = _expect_holds(proof["expect"], proof_result)
        action["proof"] = proof_result
        action["effective"] = effective
        if not effective:
            action["reason"] = "the trigger's direct active-state proof did not hold"
        return action


class CommonCleanup(aetest.CommonCleanup):
    @aetest.subsection
    def done(self):
        pass


def _main(argv):
    """Outside pyATS, one line each, read-only:
      --portal-access <testbed> [controllers=N]  the portal probe ("ILAI_PORTAL {json}"), exit 0, or 2 on bad arguments
      --check-recipe <path>                     the recipe's problems ("ILAI_RECIPE {json}"), exit 1 if any, 0 if none,
                                                2 on bad arguments. A recipe holding an `exec` line also gets `exec`:
                                                every one of them classified offline by the runner's own classifier
                                                (F3), with no testbed and no device facts
      --check-upgrade <json>                    one ILAI_REPRO_UPGRADE line's problems and the plan it would send
                                                ("ILAI_UPGRADE {json}": the groups in the order they are sent, each
                                                site's from/to and the move, the downgrade flag), exit 1 if any, 0 if
                                                none, 2 on bad arguments. Offline: the lease, the tenant and the
                                                gateways are the phase's own checks, and nothing is sent
      --check-light-read <path> [--expect a,b]  a light read's result problems ("ILAI_LIGHT_READ {json}"), exit 1 if
                                                any, 0 if none, 2 on bad arguments (Runner 26, offline). The expected
                                                gateways are --expect's, or ILAI_REPRO_DEVICES': the receipt must
                                                cover exactly them, read or unread
      --light-read <testbed file>               the light read as a plain process, no QE aetest job (Runner 26): the
                                                gateways of ILAI_REPRO_DEVICES, of the testbed ILAI_REPRO_TESTBED,
                                                read into ILAI_REPRO_OUT; prints "ILAI_LIGHT_READ {json}", exit 0
                                                read, 1 not read, 2 not started
      --portal-fields                           the portal field manifest ("ILAI_PORTAL_FIELDS {json}", S3), exit 0,
                                                or 2 on bad arguments
      --device-fields                           the device manifest ("ILAI_DEVICE_FIELDS {json}", D3), exit 0, or 2
    Any other arguments (pyATS's own) do nothing here."""
    if argv[:1] == ["--portal-fields"]:
        if len(argv) != 1:
            print("ILAI_PORTAL_FIELDS " + json.dumps({"runner": RUNNER_VERSION, "error": "usage: --portal-fields"}))
            return 2
        print(_portal_engine().manifest_line(RUNNER_VERSION))
        return 0
    if argv[:1] == ["--device-fields"]:
        if len(argv) != 1:
            print("ILAI_DEVICE_FIELDS " + json.dumps({"runner": RUNNER_VERSION, "error": "usage: --device-fields"}))
            return 2
        print(_device_engine().manifest_line(RUNNER_VERSION))
        return 0
    if argv[:1] == ["--check-upgrade"]:
        answer = {"runner": RUNNER_VERSION, "problems": [], "plan": None}
        if len(argv) != 2:
            answer["problems"] = [{"where": "arguments", "message": "usage: --check-upgrade <json>"}]
            print("ILAI_UPGRADE " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
            return 2
        try:
            answer["plan"] = _upgrade_plan(_upgrade_spec(_upgrade_json(argv[1])))
        except ValueError as error:
            answer["problems"] = [{"where": "upgrade", "message": _scrub(_private_error_message(error))}]
        print("ILAI_UPGRADE " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
        return 1 if answer["problems"] else 0
    if argv[:1] == ["--check-recipe"]:
        answer = {"runner": RUNNER_VERSION, "problems": []}
        if len(argv) != 2:
            answer["problems"] = [{"where": "arguments", "message": "usage: --check-recipe <path>"}]
            print("ILAI_RECIPE " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
            return 2
        try:
            recipe = _load_recipe(argv[1])
        except OSError as error:
            answer["problems"] = [{"where": "arguments", "message": "not a readable recipe file: %s" % _scrub(str(error.strerror))}]
            print("ILAI_RECIPE " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
            return 2
        except ValueError as error:
            answer["problems"] = [{"where": "recipe", "message": _scrub(_private_error_message(error))}]
        else:
            answer["problems"] = _recipe_problems(recipe)
            # (F3: every `exec` line of the recipe, classified offline by the runner's own classifier. A classification is
            # no approval, and it is no problem of the recipe: it is what the runner would read the line as, and why. A
            # recipe with none answers exactly what runner 19 did: no member at all)
            classifications = _exec_classifications(recipe)
            if classifications:
                answer["exec"] = classifications
            # (F9: the device items the recipe declares, classified offline: where each one is, its kind, and a traffic
            # step's tool and the fixed commands it runs. A recipe with none answers exactly what runner 19 did)
            devices = _device_classifications(recipe)
            if devices:
                answer["device"] = devices
        print("ILAI_RECIPE " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
        return 1 if answer["problems"] else 0
    if argv[:1] == ["--check-light-read"]:
        answer = {"runner": RUNNER_VERSION, "problems": []}
        usage = "usage: --check-light-read <path> [--expect <comma list of gateways>]"
        paths, expected = [], None
        rest = list(argv[1:])
        while rest:
            item = rest.pop(0)
            if item == "--expect" and rest:
                expected = rest.pop(0)
            elif item.startswith("--expect="):
                expected = item.split("=", 1)[1]
            else:
                paths.append(item)
        if expected is None:
            expected = os.environ.get("ILAI_REPRO_DEVICES", "")
        try:
            wanted = sorted(_light_read_names([name for name in expected.split(",") if name]))
        except ValueError:
            wanted = None
        if len(paths) != 1 or wanted is None:
            # (a receipt cannot be judged as ONE whole read of a set nobody named: the set is Lab's, and it is required)
            answer["problems"] = [{"where": "arguments", "message": usage}]
            print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
            return 2
        try:
            with open(paths[0], "rb") as handle:
                raw = handle.read(LIGHT_READ_BYTES + 1)
        except OSError as error:
            answer["problems"] = [{"where": "arguments",
                                   "message": "not a readable light read result: %s" % _scrub(str(error.strerror))}]
            print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
            return 2
        try:
            if len(raw) > LIGHT_READ_BYTES:
                raise ValueError()
            # (N6: ONE document, and no member twice: `json.loads` is last-wins, so a repeated `gateways` (or any other
            # member) would be read as whatever came last -- the runner's own duplicate-rejecting parser refuses it)
            document = json.loads(raw.decode("utf-8"), object_pairs_hook=_exec_no_repeat)
        except (ValueError, RecursionError):
            # (NEW P1: a document nested deeply enough is far below the byte cap and raises RecursionError, not the
            # ValueError a malformed document raises: both are a document no parser can read, and the checker reports it
            # as malformed input instead of dying on it.)
            answer["problems"] = [{"where": "document",
                                   "message": "a light read's result is a bounded JSON document (%d bytes at most)"
                                              % LIGHT_READ_BYTES}]
        else:
            answer["problems"] = _light_read_problems(document, wanted)
        print("ILAI_LIGHT_READ " + json.dumps(_private_qe_result(answer), separators=(",", ":")))
        return 1 if answer["problems"] else 0
    if argv[:1] == ["--light-read"]:
        return _light_read_main(argv)
    if argv[:1] != ["--portal-access"] or len(argv) not in (2, 3):
        return None
    if not re.match(r"^[A-Za-z0-9_.-]{1,80}$", argv[1]):
        print("ILAI_PORTAL " + json.dumps({"portal": {"configured": None, "ok": False, "error": "not a testbed name"}}))
        return 2
    if len(argv) == 3 and not re.match(r"^controllers=[1-4]$", argv[2]):
        print("ILAI_PORTAL " + json.dumps({"portal": {"configured": None, "ok": False, "error": "not controllers=1 to 4"}}))
        return 2
    portal = _portal_access(argv[1])
    if len(argv) == 3:
        portal["controllers"] = _portal_controllers(int(argv[2].split("=", 1)[1]), portal)
    print("ILAI_PORTAL " + json.dumps(_private_qe_result({"portal": portal, "runner": RUNNER_VERSION})))
    return 0


if __name__ == "__main__":
    code = _main(sys.argv[1:])
    if code is not None:
        sys.exit(code)
