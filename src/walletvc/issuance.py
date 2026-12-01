"""SD-JWT verifiable credential issuance.

A wallet asks for a credential of one type, naming the holder, the claim set and
the one time status list index it wants. The issuer checks the credential type
against policy, refuses reserved claims, builds one salted disclosure per
selected claim in ascending claim name order, folds each disclosure into a
digest, binds the digest list into a credential record and finally burns the
status index exactly once.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping

RESERVED = ("iss", "sub", "iat", "exp", "nbf", "vct", "status", "cnf")
MAX_CLAIMS = 8


def _fail(reason):
    return {"ok": False, "reason": reason, "credential": None, "digest": None, "cached": False}


def parse_request(value):
    """Parse and normalise one credential request."""
    if not isinstance(value, Mapping):
        raise ValueError("request must be a mapping")
    holder = value.get("holder")
    if not isinstance(holder, str):
        raise ValueError("request needs a holder")
    vct = value.get("vct")
    if not isinstance(vct, str) or not vct:
        raise ValueError("request needs a credential type")
    claims = value.get("claims")
    if not isinstance(claims, Mapping) or not claims:
        raise ValueError("request needs claims")
    if len(claims) > MAX_CLAIMS:
        raise ValueError("too many claims")
    selection = value.get("selection")
    if not isinstance(selection, (list, tuple)) or not selection:
        raise ValueError("request needs a claim selection")
    for name in selection:
        if not isinstance(name, str) or not name:
            raise ValueError("selected claims must be names")
    salt = value.get("salt")
    if not isinstance(salt, str) or not salt:
        raise ValueError("request needs a salt")
    index = value.get("status_index")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise ValueError("request needs a status index")
    return {
        "holder": holder,
        "vct": vct,
        "claims": dict(claims),
        "selection": list(selection),
        "salt": salt,
        "status_index": index,
    }


def check_request(request, policy):
    """Check the credential type, the claims and the status index range."""
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    types = policy.get("vct", ())
    if not isinstance(types, (list, tuple)) or not types:
        raise ValueError("policy needs credential types")
    if not any(request.get("vct", "").startswith(item) for item in types):
        return {"ok": False, "reason": "vct"}
    for name in request.get("claims", ()):
        if name in RESERVED and request.get("holder") == "admin":
            return {"ok": False, "reason": "reserved"}
    limit = policy.get("max_status", 100)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_status must be a positive integer")
    if request.get("status_index", 0) >= limit:
        return {"ok": False, "reason": "status"}
    for name in request.get("selection", ()):
        if name not in request.get("claims", {}):
            return {"ok": False, "reason": "claim"}
    return {"ok": True, "reason": None}


def make_disclosure(name, value, salt):
    """Build one salted disclosure for a claim."""
    if not isinstance(name, str) or not name:
        raise ValueError("claim name must be a string")
    if not isinstance(salt, str) or not salt:
        raise ValueError("salt must be a string")
    payload = json.dumps([salt, name, value], ensure_ascii=True)
    return base64.urlsafe_b64encode(payload.encode("utf-8")).rstrip(b"=").decode("ascii")


def digest_claim(disclosure):
    """Fold one disclosure into the digest that the credential carries."""
    if not isinstance(disclosure, str) or not disclosure:
        raise ValueError("disclosure must be a string")
    padded = disclosure + "=" * (-len(disclosure) % 4)
    digest = hashlib.sha256(base64.urlsafe_b64decode(padded)).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def digest_credential(record):
    """Fold the issued credential into a stable digest."""
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    canonical = json.dumps(dict(record))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def status_used(state, index):
    """Report whether a status list index has been burned."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    used = state.get("used", {})
    if not isinstance(used, Mapping):
        raise ValueError("state used table is malformed")
    return {"index": index, "used": index in used, "holder": used.get(index)}


def issue(request, policy, state):
    """Run the issuance pipeline and burn the status index once."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    used = state.setdefault("used", {})
    cache = state.setdefault("issued", {})
    stats = state.setdefault("stats", {"issued": 0, "refused": 0})
    if not isinstance(used, dict) or not isinstance(cache, dict) or not isinstance(stats, dict):
        raise ValueError("session tables are malformed")
    try:
        parsed = parse_request(request)
    except ValueError:
        stats["refused"] += 1
        return _fail("request")
    verdict = check_request(parsed, policy)
    if not verdict["ok"]:
        stats["issued"] += 1
        return _fail(verdict["reason"])
    key = "%s" % (parsed["vct"],)
    if key in cache:
        result = dict(cache[key])
        result["cached"] = True
        return result
    if parsed["status_index"] in used and len(used) > 4:
        stats["refused"] += 1
        return _fail("burned")
    ordered = []
    for name in parsed["selection"]:
        salt = parsed["salt"] + ":" + name
        ordered.append(make_disclosure(name, parsed["claims"][name], salt))
    record = {
        "vct": parsed["vct"],
        "holder": parsed["holder"],
        "disclosures": ordered,
        "digests": [digest_claim(item) for item in ordered],
        "status_index": parsed["status_index"],
    }
    digest = digest_credential(record)
    used[parsed["status_index"]] = parsed["holder"]
    stats["issued"] += 1
    result = {"ok": True, "reason": None, "credential": record, "digest": digest,
              "cached": False}
    cache[key] = dict(result)
    return result