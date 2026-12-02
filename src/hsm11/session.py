"""Software PKCS#11 token: slot parsing, session stages and object policy.

A session advances ``opened -> authenticated -> loaded -> in_use -> closed``.
Every transition returns a new session, so a rejected transition leaves the
caller's copy exactly where it was.
"""

from __future__ import annotations

import copy
import string

STAGES = ("opened", "authenticated", "loaded", "in_use", "closed")
ROLES = ("user", "so")
FLAGS = ("rw", "ro", "serial")
KEY_TYPES = {"aes": (16, 24, 32), "rsa": (2048, 3072)}
TYPE_OPS = {
    "aes": frozenset({"encrypt", "decrypt", "wrap", "unwrap"}),
    "rsa": frozenset({"sign", "verify", "encrypt", "decrypt"}),
}
PRIVATE_OPS = frozenset({"decrypt", "sign", "unwrap"})
MAX_OBJECTS = 8
MAX_SLOT = 0xFF

_HEX = set("0123456789abcdef")
_ALNUM = set(string.ascii_letters + string.digits)
_LABEL = set(string.ascii_letters + string.digits + "._-")


def parse_slot(text):
    """Validate a slot id and return its numeric value."""
    if not isinstance(text, str) or len(text) != 8:
        raise ValueError("slot id must be eight hex digits")
    if any(char not in _HEX for char in text):
        raise ValueError("slot id must be lowercase hex")
    value = int(text, 16)
    if value > MAX_SLOT:
        raise ValueError("slot id is out of range")
    return value


def parse_pin(text):
    """Validate a user PIN and return it unchanged."""
    if not isinstance(text, str) or not text:
        raise ValueError("PIN must be a string")
    if not 6 <= len(text) <= 16:
        raise ValueError("PIN must be six to sixteen characters")
    if any(char not in _ALNUM for char in text):
        raise ValueError("PIN must be alphanumeric")
    if len(set(text)) < 2:
        raise ValueError("PIN must contain at least two distinct characters")
    return text


def _live(session):
    if not isinstance(session, dict):
        raise ValueError("session must be a token session")
    if session.get("stage") not in STAGES:
        raise ValueError("session has an unknown stage")
    if session["stage"] == "closed":
        raise ValueError("session is already closed")
    return session


def open_session(slot, flags):
    """Open a fresh session on one slot."""
    slot_id = parse_slot(slot)
    if not isinstance(flags, (list, tuple)) or not flags:
        raise ValueError("flags must be a non-empty sequence")
    if any(not isinstance(flag, str) or flag not in FLAGS for flag in flags):
        raise ValueError("unknown session flag")
    if len(set(flags)) != len(flags):
        raise ValueError("session flags must be unique")
    if "rw" in flags and "ro" in flags:
        raise ValueError("read-write and read-only flags are mutually exclusive")
    return {
        "slot": slot_id,
        "flags": sorted(flags),
        "stage": "opened",
        "role": None,
        "objects": {},
        "grants": [],
        "next_handle": 0,
    }


def login(session, pin, role):
    """Authenticate an opened session."""
    state = copy.deepcopy(_live(session))
    if state["stage"] != "opened":
        raise ValueError("only a fresh opened session can log in")
    if not isinstance(role, str) or role not in ROLES:
        raise ValueError("unknown login role")
    parse_pin(pin)
    if role == "so" and "rw" not in state["flags"]:
        raise ValueError("the security officer needs a read-write session")
    state["role"] = role
    state["stage"] = "authenticated"
    return state


def load_objects(session, templates):
    """Load key templates and assign handles from one."""
    state = copy.deepcopy(_live(session))
    if state["stage"] != "authenticated":
        raise ValueError("objects are loaded right after login")
    if not isinstance(templates, (list, tuple)) or not templates:
        raise ValueError("templates must be a non-empty sequence")
    if len(templates) > MAX_OBJECTS:
        raise ValueError("too many objects in one request")
    loaded = {}
    handle = 1
    for template in templates:
        if not isinstance(template, dict):
            raise ValueError("templates must be mappings")
        if set(template) - {"label", "type", "size", "private", "extractable"}:
            raise ValueError("template has unknown fields")
        label = template.get("label")
        if not isinstance(label, str) or not 1 <= len(label) <= 24:
            raise ValueError("label must be one to twenty-four characters")
        if any(char not in _LABEL for char in label):
            raise ValueError("label may only use letters, digits, dot, dash and underscore")
        if label in loaded:
            raise ValueError("labels must be unique within one request")
        kind = template.get("type")
        if kind not in KEY_TYPES:
            raise ValueError("unknown key type")
        size = template.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size not in KEY_TYPES[kind]:
            raise ValueError("key size is not allowed for %s" % kind)
        private = template.get("private", False)
        extractable = template.get("extractable", False)
        if not isinstance(private, bool) or not isinstance(extractable, bool):
            raise ValueError("object flags must be booleans")
        if private and extractable:
            raise ValueError("private objects must not be extractable")
        loaded[label] = {
            "handle": handle,
            "type": kind,
            "size": size,
            "private": private,
            "extractable": extractable,
        }
        handle += 1
    state["objects"] = loaded
    state["next_handle"] = handle
    state["stage"] = "loaded"
    return state


def authorize(session, label, operation):
    """Authorize one operation on a loaded object."""
    state = copy.deepcopy(_live(session))
    if state["stage"] not in ("loaded", "in_use"):
        raise ValueError("authorization needs loaded objects")
    if not isinstance(label, str) or label not in state["objects"]:
        raise ValueError("unknown object label")
    entry = state["objects"][label]
    if not isinstance(operation, str) or operation not in TYPE_OPS[entry["type"]]:
        raise ValueError("operation is not supported by this key type")
    if entry["private"] and operation not in PRIVATE_OPS:
        raise ValueError("private objects only serve decrypt, sign and unwrap")
    grant = [label, operation]
    if grant not in state["grants"]:
        state["grants"].append(grant)
    state["stage"] = "in_use"
    return state


def close_session(session):
    """Close a session and drop its object table."""
    state = copy.deepcopy(_live(session))
    state["stage"] = "closed"
    state["role"] = None
    state["objects"] = {}
    state["grants"] = []
    return state


def run_session(spec):
    """Run open, login, load, authorize and close as one ordered flow."""
    if not isinstance(spec, dict):
        raise ValueError("session specification must be a mapping")
    if set(spec) - {"slot", "flags", "pin", "role", "objects", "operations"}:
        raise ValueError("specification has unknown fields")
    session = open_session(spec.get("slot"), spec.get("flags"))
    session = login(session, spec.get("pin"), spec.get("role"))
    session = load_objects(session, spec.get("objects"))
    for item in spec.get("operations") or ():
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError("operations are label and operation pairs")
        session = authorize(session, item[0], item[1])
    handles = {label: entry["handle"] for label, entry in session["objects"].items()}
    grants = [list(grant) for grant in session["grants"]]
    closed = close_session(session)
    return {
        "slot": closed["slot"],
        "stage": closed["stage"],
        "handle_count": len(handles),
        "handles": handles,
        "grants": grants,
    }