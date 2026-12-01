"""Public smoke tests for credential issuance."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from walletvc import (
    check_request,
    digest_claim,
    digest_credential,
    issue,
    make_disclosure,
    parse_request,
    status_used,
)


def manual_disclosure(name, value, salt):
    payload = json.dumps([salt, name, value], separators=(",", ":"))
    return base64.urlsafe_b64encode(payload.encode()).rstrip(b"=").decode("ascii")


def manual_digest(disclosure):
    raw = hashlib.sha256(disclosure.encode("ascii")).digest()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def request(**overrides):
    value = {
        "holder": "h1",
        "vct": "https://vc.example/identity",
        "claims": {"given_name": "Ada", "birthdate": "2000-01-01"},
        "selection": ["given_name", "birthdate"],
        "salt": "s1",
        "status_index": 3,
    }
    value.update(overrides)
    return value


def policy(**overrides):
    value = {"vct": ["https://vc.example/identity"], "max_status": 10}
    value.update(overrides)
    return value


def test_request_requires_a_holder():
    parsed = parse_request(request())
    assert parsed["holder"] == "h1"
    with pytest.raises(ValueError):
        parse_request(request(holder=""))
    with pytest.raises(ValueError):
        parse_request(request(claims={}))
    with pytest.raises(ValueError):
        parse_request(request(status_index=-1))


def test_type_and_claim_checks():
    assert check_request(parse_request(request()), policy())["ok"] is True
    near = parse_request(request(vct="https://vc.example/identity-plus"))
    assert check_request(near, policy())["reason"] == "vct"
    reserved = parse_request(request(claims={"iss": "evil", "given_name": "Ada"}))
    assert check_request(reserved, policy())["reason"] == "reserved"


def test_disclosure_format_and_digest():
    disclosure = make_disclosure("given_name", "Ada", "s1:given_name")
    assert disclosure == manual_disclosure("given_name", "Ada", "s1:given_name")
    assert " " not in disclosure
    assert digest_claim(disclosure) == manual_digest(disclosure)


def test_disclosures_follow_claim_name_order():
    parsed = parse_request(request(selection=["given_name", "birthdate"]))
    result = issue(request(selection=["given_name", "birthdate"]), policy(), {})
    assert result["ok"] is True
    first = json.loads(base64.urlsafe_b64decode(
        result["credential"]["disclosures"][0] + "=="
    ))
    assert first[1] == "birthdate"
    assert parsed["selection"] == ["given_name", "birthdate"]


def test_issue_burns_the_status_index_once():
    state = {}
    result = issue(request(), policy(), state)
    assert result["ok"] is True
    assert result["digest"] == digest_credential(result["credential"])
    assert status_used(state, 3)["used"] is True
    assert state["stats"] == {"issued": 1, "refused": 0}
    second = issue(request(holder="h2"), policy(), state)
    assert second["ok"] is False
    assert second["reason"] == "burned"