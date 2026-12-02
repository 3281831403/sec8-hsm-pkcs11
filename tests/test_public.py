"""Public contract tests for the software PKCS#11 token."""

from __future__ import annotations

import pytest

from hsm11 import (
    authorize,
    close_session,
    load_objects,
    login,
    open_session,
    parse_pin,
    parse_slot,
    run_session,
)

PIN = "4821ab"
RSA_PRIVATE = {"label": "sig-key", "type": "rsa", "size": 2048, "private": True, "extractable": False}


def opened(flags=("rw",)):
    return open_session("0000000a", list(flags))


def logged(flags=("rw",), role="user", pin=PIN):
    return login(opened(flags), pin, role)


def loaded(template=None):
    return load_objects(logged(), [template or dict(RSA_PRIVATE)])


def test_slot_and_pin_are_canonical() -> None:
    assert parse_slot("0000000a") == 10
    assert parse_slot("000000ff") == 255
    for bad in ("000000AB", "0000000", "0000000g", "", 10):
        with pytest.raises(ValueError):
            parse_slot(bad)
    with pytest.raises(ValueError):
        parse_slot("00000100")
    assert parse_pin(PIN) == PIN
    with pytest.raises(ValueError):
        parse_pin("12345")
    with pytest.raises(ValueError):
        parse_pin("12345678901234567")
    with pytest.raises(ValueError):
        parse_pin("111111")
    with pytest.raises(ValueError):
        parse_pin("12 456")


def test_flags_and_login_stages() -> None:
    session = opened()
    with pytest.raises(ValueError):
        open_session("0000000a", ["rw", "ro"])
    with pytest.raises(ValueError):
        open_session("0000000a", ["rw", "rw"])
    state = login(session, PIN, "user")
    assert state["stage"] == "authenticated"
    assert session["stage"] == "opened"
    with pytest.raises(ValueError):
        login(state, PIN, "user")
    with pytest.raises(ValueError):
        login(session, PIN, "USER")
    with pytest.raises(ValueError):
        login(session, "12345", "user")


def test_handles_and_template_policy() -> None:
    first = {"label": "enc-key", "type": "aes", "size": 32, "private": False, "extractable": True}
    second = dict(RSA_PRIVATE)
    state = load_objects(logged(), [first, second])
    assert state["stage"] == "loaded"
    assert state["objects"]["enc-key"]["handle"] == 1
    assert state["objects"]["sig-key"]["handle"] == 2
    with pytest.raises(ValueError):
        load_objects(logged(), [first, dict(first)])
    with pytest.raises(ValueError):
        load_objects(logged(), [dict(second, extractable=True)])
    with pytest.raises(ValueError):
        load_objects(logged(), [dict(first, size=20)])
    with pytest.raises(ValueError):
        load_objects(opened(), [first])


def test_authorization_respects_type_and_privacy() -> None:
    state = loaded()
    granted = authorize(state, "sig-key", "sign")
    assert granted["stage"] == "in_use"
    assert granted["grants"] == [["sig-key", "sign"]]
    again = authorize(granted, "sig-key", "sign")
    assert again["grants"] == [["sig-key", "sign"]]
    with pytest.raises(ValueError):
        authorize(state, "sig-key", "encrypt")
    with pytest.raises(ValueError):
        authorize(logged(), "sig-key", "sign")
    with pytest.raises(ValueError):
        authorize(state, "missing", "sign")


def test_full_run_is_ordered_and_repeatable() -> None:
    spec = {
        "slot": "0000000b",
        "flags": ["rw"],
        "pin": PIN,
        "role": "user",
        "objects": [
            {"label": "wrap-key", "type": "aes", "size": 32, "private": True, "extractable": False},
            {"label": "pub-key", "type": "rsa", "size": 3072, "private": False, "extractable": True},
        ],
        "operations": [("wrap-key", "unwrap"), ("pub-key", "verify")],
    }
    result = run_session(spec)
    assert result["stage"] == "closed"
    assert result["slot"] == 11
    assert result["handles"] == {"wrap-key": 1, "pub-key": 2}
    assert result["handle_count"] == 2
    assert result["grants"] == [["wrap-key", "unwrap"], ["pub-key", "verify"]]
    assert run_session(spec) == result
    with pytest.raises(ValueError):
        run_session(dict(spec, operations=[("wrap-key", "sign")]))
    with pytest.raises(ValueError):
        run_session(dict(spec, slot="000000AB"))