"""QUIC version negotiation transcripts and compatible version adoption.

A transcript is a newline separated set of hexadecimal packets.  The packet
whose fixed bit is clear is a Version Negotiation packet: the first byte holds
only the high bit, the version field is zero and the tail lists four byte
versions.  The packet whose fixed bit is set is an Initial packet: the type
bits and the reserved bits are zero, the version is non zero, two connection
ids follow and a hexadecimal token closes the packet.

Inspection walks parse, canonical, version, token, policy and settle.  The
first refusing stage ends the walk, and a refused transcript reports neither
packets nor a digest.
"""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid version transcript"

STAGES = ["parse", "canonical", "version", "token", "policy", "settle"]

VN_BYTE = 0x80
VN_VERSION = 0
CID_MIN = 8
CID_HARD_MAX = 20
TOKEN_HARD_MAX = 255
VERSIONS_HARD_MAX = 32
MAX_LINES = 8
HEX = "0123456789abcdefABCDEF"

VN_GROUP = "quic-v1"
COMPAT = {0x00000001: VN_GROUP, 0x6B3343CF: VN_GROUP}

PROFILES = {
    "edge": {"max_versions": 8, "max_cid": 16, "token_max": 64, "grease": False},
    "core": {"max_versions": 16, "max_cid": 20, "token_max": 128, "grease": True},
    "lab": {"max_versions": 32, "max_cid": 20, "token_max": 255, "grease": True},
}
DEFAULT_PROFILE = "edge"


def version_policy(profile=DEFAULT_PROFILE):
    """Return the caps that a transcript inspected under this profile obeys."""
    if profile not in PROFILES:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    return {
        "profile": profile,
        "max_versions": entry["max_versions"],
        "max_cid": entry["max_cid"],
        "cid_bytes": (CID_MIN, entry["max_cid"]),
        "token_max": entry["token_max"],
        "grease": entry["grease"],
    }


def is_grease(version):
    """Reserved versions follow the 0x?a?a?a?a shape."""
    value = int(version)
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(ERROR)
    return (
        ((value >> 24) & 0x0F) == 0x0A
        and ((value >> 16) & 0x0F) == 0x0A
        and ((value >> 8) & 0x0F) == 0x0A
        and (value & 0x0F) == 0x0A
    )


def _take(text, at, count):
    chunk = text[at : at + count * 2]
    if len(chunk) != count * 2:
        raise ValueError(ERROR)
    return chunk, at + count * 2


def _parse_vn(raw):
    first, at = _take(raw, 0, 1)
    head = int(first, 16)
    if head != VN_BYTE:
        raise ValueError(ERROR)
    version, at = _take(raw, at, 4)
    if int(version, 16) != VN_VERSION:
        raise ValueError(ERROR)
    length, at = _take(raw, at, 1)
    size = int(length, 16)
    if not CID_MIN <= size <= CID_HARD_MAX:
        raise ValueError(ERROR)
    dcid, at = _take(raw, at, size)
    length, at = _take(raw, at, 1)
    size = int(length, 16)
    if size > CID_HARD_MAX:
        raise ValueError(ERROR)
    scid, at = _take(raw, at, size)
    tail = raw[at:]
    if not tail or len(tail) % 8 or len(tail) // 8 > VERSIONS_HARD_MAX:
        raise ValueError(ERROR)
    versions = [int(tail[index : index + 8], 16) for index in range(0, len(tail), 8)]
    if VN_VERSION in versions:
        raise ValueError(ERROR)
    return {"kind": "vn", "dcid": dcid, "scid": scid, "versions": versions}


def _parse_initial(raw):
    first, at = _take(raw, 0, 1)
    head = int(first, 16)
    if head & 0x40 == 0 or head & 0x3C:
        raise ValueError(ERROR)
    version, at = _take(raw, at, 4)
    value = int(version, 16)
    if value == 0:
        raise ValueError(ERROR)
    length, at = _take(raw, at, 1)
    size = int(length, 16)
    if not CID_MIN <= size <= CID_HARD_MAX:
        raise ValueError(ERROR)
    dcid, at = _take(raw, at, size)
    length, at = _take(raw, at, 1)
    size = int(length, 16)
    if size > CID_HARD_MAX:
        raise ValueError(ERROR)
    scid, at = _take(raw, at, size)
    length, at = _take(raw, at, 1)
    size = int(length, 16)
    token, at = _take(raw, at, size)
    if at != len(raw):
        raise ValueError(ERROR)
    return {
        "kind": "initial",
        "version": value,
        "dcid": dcid,
        "scid": scid,
        "token": token,
    }


def parse_transcript(document):
    """Read the two packets of a negotiation transcript."""
    if isinstance(document, (bytes, bytearray)):
        try:
            text = bytes(document).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(ERROR) from exc
    else:
        text = str(document)
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not 2 <= len(lines) <= MAX_LINES:
        raise ValueError(ERROR)
    packets = []
    for line in lines:
        if not line or len(line) % 2 or len(line) < 18:
            raise ValueError(ERROR)
        if any(ch not in HEX for ch in line):
            raise ValueError(ERROR)
        head = int(line[:2], 16)
        if head & 0x40:
            packets.append(_parse_initial(line))
        else:
            packets.append(_parse_vn(line))
    return {"packets": packets}


def _filter_versions(versions, profile):
    caps = version_policy(profile)
    kept = [int(value) for value in versions]
    unique = []
    for value in kept:
        if value not in unique:
            unique.append(value)
    if not caps["grease"]:
        unique = [value for value in unique if not is_grease(value)]
    if not unique:
        raise ValueError(ERROR)
    return sorted(unique)


def _canonical_packet(packet, profile):
    if packet["kind"] == "vn":
        return {
            "kind": "vn",
            "dcid": str(packet["dcid"]).lower(),
            "scid": str(packet["scid"]).lower(),
            "versions": _filter_versions(packet["versions"], profile),
        }
    return {
        "kind": "initial",
        "version": int(packet["version"]),
        "dcid": str(packet["dcid"]).lower(),
        "scid": str(packet["scid"]).lower(),
        "token": str(packet["token"]).lower(),
    }


def canonical_transcript(record, profile=DEFAULT_PROFILE):
    """Normalise both packets, fold repetition and demand one of each."""
    packets = [_canonical_packet(packet, profile) for packet in record["packets"]]
    packets.sort(key=lambda item: (item["kind"], item["dcid"], item["scid"]))
    folded = []
    for packet in packets:
        if folded and folded[-1]["kind"] == packet["kind"] and (
            folded[-1]["dcid"],
            folded[-1]["scid"],
        ) == (packet["dcid"], packet["scid"]):
            if folded[-1] != packet:
                raise ValueError(ERROR)
            continue
        folded.append(packet)
    offers = [packet for packet in folded if packet["kind"] == "vn"]
    starts = [packet for packet in folded if packet["kind"] == "initial"]
    if len(offers) != 1 or len(starts) != 1:
        raise ValueError(ERROR)
    return {"vn": offers[0], "initial": starts[0]}


def transcript_digest(record):
    """A stable fingerprint of a canonical transcript."""
    offer = record["vn"]
    start = record["initial"]
    payload = json.dumps(
        {
            "vn": {
                "dcid": offer["dcid"],
                "scid": offer["scid"],
                "versions": [int(value) for value in offer["versions"]],
            },
            "initial": {
                "version": int(start["version"]),
                "dcid": start["dcid"],
                "scid": start["scid"],
            },
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _compat(version, candidates):
    group = COMPAT.get(int(version))
    if not group:
        return None
    for candidate in candidates:
        if COMPAT.get(int(candidate)) == group:
            return int(candidate)
    return None


def negotiate(offered, supported, profile=DEFAULT_PROFILE):
    """Pick one version from the client preference order."""
    caps = version_policy(profile)
    wanted = [int(value) for value in offered]
    offered_by_server = [int(value) for value in supported]
    if not wanted or not offered_by_server:
        raise ValueError(ERROR)
    for value in wanted + offered_by_server:
        if not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(ERROR)
    if not caps["grease"]:
        offered_by_server = [
            value for value in offered_by_server if not is_grease(value)
        ]
        if not offered_by_server:
            raise ValueError(ERROR)
    for value in wanted:
        if value in offered_by_server:
            return {
                "chosen": value,
                "compatible": False,
                "group": COMPAT.get(value, ""),
                "supported": offered_by_server,
            }
    for value in wanted:
        matched = _compat(value, offered_by_server)
        if matched is not None:
            return {
                "chosen": matched,
                "compatible": True,
                "group": COMPAT.get(value, ""),
                "supported": offered_by_server,
            }
    raise ValueError(ERROR)


def adopt_version(transcript, profile=DEFAULT_PROFILE):
    """Move from the attempted version to the version the next flight uses."""
    version_policy(profile)
    attempted = int(transcript["initial"]["version"])
    supported = [int(value) for value in transcript["vn"]["versions"]]
    if attempted in supported:
        return {
            "version": attempted,
            "compatible": False,
            "reissue": False,
            "rollback": False,
        }
    matched = _compat(attempted, supported)
    if matched is None:
        raise ValueError(ERROR)
    return {
        "version": matched,
        "compatible": True,
        "reissue": True,
        "rollback": True,
    }


def check_token(initial, decision, profile=DEFAULT_PROFILE):
    """A token is bound to the version it was issued for."""
    caps = version_policy(profile)
    token = str(initial["token"]).lower()
    if len(token) % 2:
        raise ValueError(ERROR)
    size = len(token) // 2
    if size > caps["token_max"]:
        raise ValueError(ERROR)
    if decision["compatible"]:
        if size:
            raise ValueError(ERROR)
        return {"bound": None, "bytes": 0}
    if not size:
        return {"bound": None, "bytes": 0}
    if size < 16:
        raise ValueError(ERROR)
    return {"bound": int(decision["version"]), "bytes": size}


def inspect_transcript(document, profile=DEFAULT_PROFILE):
    """Run the six stage walk and report the first refusing stage."""
    caps = version_policy(profile)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "profile": profile,
        "version": None,
        "compatible": None,
        "token": None,
        "vn": None,
        "initial": None,
        "digest": None,
    }
    attempted = ["parse"]
    try:
        record = parse_transcript(document)
    except ValueError:
        result.update(reason="malformed_transcript", stages=list(attempted))
        return result
    result["stage"] = "canonical"
    attempted.append("canonical")
    try:
        record = canonical_transcript(record, profile)
    except ValueError:
        result.update(reason="noncanonical_transcript", stages=list(attempted))
        return result
    result["stage"] = "version"
    attempted.append("version")
    try:
        decision = adopt_version(record, profile)
    except ValueError:
        result.update(reason="version_unavailable", stages=list(attempted))
        return result
    result["stage"] = "token"
    attempted.append("token")
    try:
        binding = check_token(record["initial"], decision, profile)
    except ValueError:
        result.update(reason="token_version_mismatch", stages=list(attempted))
        return result
    result["stage"] = "policy"
    attempted.append("policy")
    if len(record["vn"]["versions"]) > caps["max_versions"]:
        result.update(reason="too_many_versions", stages=list(attempted))
        return result
    cid_oversized = (
        len(record["initial"]["dcid"]) // 2 > caps["max_cid"]
        or len(record["initial"]["scid"]) // 2 > caps["max_cid"]
    )
    if cid_oversized:
        result.update(reason="oversized_connection_id", stages=list(attempted))
        return result
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="selected",
        reason="",
        stages=list(attempted),
        version=decision["version"],
        compatible=decision["compatible"],
        token=binding,
        vn=record["vn"],
        initial=record["initial"],
        digest=transcript_digest(record),
    )
    return result