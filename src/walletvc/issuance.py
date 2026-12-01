"""SD-JWT verifiable credential issuance.

A wallet asks for a credential of one type, naming the holder, the claim set and
the one time status list index it wants. The issuer checks the credential type
against policy, refuses reserved claims, builds one salted disclosure per
selected claim in ascending claim name order, folds each disclosure into a
digest, binds the digest list into a credential record and finally burns the
status index exactly once.

Pipeline order for every request is::

    parse -> validate -> cache lookup -> burn check -> disclose -> bind -> commit

An earlier stage failing never reaches a later stage. State mutations (the used
index table, the response cache and the issued counter) happen only at commit,
i.e. after the credential has been built successfully.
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


def _b64url_nopad(raw: bytes) -> str:
    """Unpadded base64url encoding of raw bytes as an ASCII string."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _compact_json(value) -> str:
    """Compact JSON with no whitespace after ':' or ',' (default ASCII-safe)."""
    return json.dumps(value, separators=(",", ":"))


def parse_request(value):
    """Parse and normalise one credential request.

    Shape rules (any malformed item rejects the whole order): holder must be a
    non-empty string; vct must be a string; claims must be a non-empty object;
    selection must be a non-empty list of non-empty claim names; salt must be a
    non-empty string; status_index must be a non-negative integer (bool is not
    an int here).
    """
    if not isinstance(value, Mapping):
        raise ValueError("request must be a mapping")
    holder = value.get("holder")
    if not isinstance(holder, str) or holder == "":
        raise ValueError("request needs a non-empty holder")
    vct = value.get("vct")
    if not isinstance(vct, str) or not vct:
        raise ValueError("request needs a credential type")
    claims = value.get("claims")
    if not isinstance(claims, Mapping) or not claims:
        raise ValueError("request needs a non-empty claims object")
    if len(claims) > MAX_CLAIMS:
        raise ValueError("too many claims")
    selection = value.get("selection")
    if not isinstance(selection, (list, tuple)) or not selection:
        raise ValueError("request needs a non-empty claim selection")
    for name in selection:
        if not isinstance(name, str) or name == "":
            raise ValueError("selected claims must be non-empty names")
    salt = value.get("salt")
    if not isinstance(salt, str) or not salt:
        raise ValueError("request needs a salt")
    index = value.get("status_index")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise ValueError("request needs a non-negative status index")
    return {
        "holder": holder,
        "vct": vct,
        "claims": dict(claims),
        "selection": list(selection),
        "salt": salt,
        "status_index": index,
    }


def check_request(request, policy):
    """Validate type allowlist, reserved claims and status index range.

    Returns ``{"ok": True, "reason": None}`` or ``{"ok": False, "reason": ...}``
    with one of ``vct`` / ``reserved`` / ``status`` / ``claim``.
    """
    if not isinstance(request, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("request and policy must be mappings")
    types = policy.get("vct", ())
    if not isinstance(types, (list, tuple)) or not types:
        raise ValueError("policy needs credential types")
    # The credential type must match an allowlist entry verbatim.
    if request.get("vct") not in types:
        return {"ok": False, "reason": "vct"}
    # Issuer-reserved claim names are never accepted from the wallet, for any
    # holder.
    for name in request.get("claims", ()):
        if name in RESERVED:
            return {"ok": False, "reason": "reserved"}
    limit = policy.get("max_status", 100)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
        raise ValueError("max_status must be a positive integer")
    # The index must be strictly below the policy upper bound; equality rejects.
    if request.get("status_index", 0) >= limit:
        return {"ok": False, "reason": "status"}
    for name in request.get("selection", ()):
        if name not in request.get("claims", {}):
            return {"ok": False, "reason": "claim"}
    return {"ok": True, "reason": None}


def make_disclosure(name, value, salt):
    """Build one salted disclosure for a claim.

    The disclosure is the compact serialization of the three-element array
    ``[salt, claim name, claim value]`` (no spaces after ':' or ',') encoded as
    unpadded base64url.
    """
    if not isinstance(name, str) or name == "":
        raise ValueError("claim name must be a non-empty string")
    if not isinstance(salt, str) or salt == "":
        raise ValueError("salt must be a non-empty string")
    payload = _compact_json([salt, name, value])
    return _b64url_nopad(payload.encode("utf-8"))


def digest_claim(disclosure):
    """Fold one disclosure into the digest carried by the credential.

    The digest is SHA-256 over the ASCII bytes of the disclosure text itself
    (the unpadded base64url string), followed by unpadded base64url. The
    disclosure is never decoded before hashing.
    """
    if not isinstance(disclosure, str) or not disclosure:
        raise ValueError("disclosure must be a non-empty string")
    digest = hashlib.sha256(disclosure.encode("ascii")).digest()
    return _b64url_nopad(digest)


def digest_credential(record):
    """Fold the issued credential into a stable digest.

    Canonical form: compact JSON with keys sorted and no whitespace, then
    SHA-256; the credential digest is the first 32 hex characters.
    """
    if not isinstance(record, Mapping):
        raise ValueError("record must be a mapping")
    canonical = json.dumps(dict(record), sort_keys=True, separators=(",", ":"))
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
    """Run the issuance pipeline and burn the status index exactly once."""
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    used = state.setdefault("used", {})
    cache = state.setdefault("issued", {})
    stats = state.setdefault("stats", {"issued": 0, "refused": 0})
    if not isinstance(used, dict) or not isinstance(cache, dict) or not isinstance(stats, dict):
        raise ValueError("session tables are malformed")
    stats.setdefault("issued", 0)
    stats.setdefault("refused", 0)

    # Stage 1 - parse / shape. A malformed order only adds a refusal.
    try:
        parsed = parse_request(request)
    except ValueError:
        stats["refused"] += 1
        return _fail("request")

    # Stage 2 - validate against policy.
    verdict = check_request(parsed, policy)
    if not verdict["ok"]:
        stats["refused"] += 1
        return _fail(verdict["reason"])

    # Response cache is scoped by holder AND credential type so that different
    # holders never share an entry even for the same type. A hit replays the
    # original credential verbatim with the cached marker.
    cache_key = (parsed["holder"], parsed["vct"])
    if cache_key in cache:
        result = dict(cache[cache_key])
        result["cached"] = True
        return result

    # The status index is one-time use: any index already in the used table
    # rejects the whole order. It is recorded only after a successful commit.
    if parsed["status_index"] in used:
        stats["refused"] += 1
        return _fail("burned")

    # Stage 3 - disclose: one disclosure per selected claim, ordered by claim
    # name ascending (never the request's selection order). The per-claim salt
    # is the request salt joined to the claim name with ':'.
    disclosures = []
    digests = []
    for name in sorted(parsed["selection"]):
        salt = parsed["salt"] + ":" + name
        disclosure = make_disclosure(name, parsed["claims"][name], salt)
        disclosures.append(disclosure)
        digests.append(digest_claim(disclosure))

    # Stage 4 - bind the ordered disclosure/digest lists into the record.
    record = {
        "vct": parsed["vct"],
        "holder": parsed["holder"],
        "disclosures": disclosures,
        "digests": digests,
        "status_index": parsed["status_index"],
    }
    credential_digest = digest_credential(record)

    # Stage 5 - commit: burn the index, count the issuance and cache the result.
    # Every earlier stage has succeeded, so the invariants can now be written.
    used[parsed["status_index"]] = parsed["holder"]
    stats["issued"] += 1
    result = {
        "ok": True,
        "reason": None,
        "credential": record,
        "digest": credential_digest,
        "cached": False,
    }
    cache[cache_key] = dict(result)
    return result
