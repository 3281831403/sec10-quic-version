"""Public smoke tests for QUIC version negotiation."""

from __future__ import annotations

import pytest

from quicver import (
    STAGES,
    adopt_version,
    canonical_transcript,
    check_token,
    inspect_transcript,
    negotiate,
    parse_transcript,
    transcript_digest,
    version_policy,
)

V1 = 0x00000001
V2 = 0x6B3343CF
GREASE = 0x0A0A0A0A
GREASE_TWO = 0x1A2A3A4A
DCID = "0a1b2c3d4e5f6071"
SCID = "a1b2c3d4e5f60718"


def vn(versions, dcid=DCID, scid=SCID, first=0x80):
    tail = "".join("%08x" % value for value in versions)
    return (
        "%02x" % first
        + "00000000"
        + "%02x" % (len(dcid) // 2)
        + dcid
        + "%02x" % (len(scid) // 2)
        + scid
        + tail
    )


def initial(version=V1, dcid=DCID, scid=SCID, token="", first=0xC0):
    return (
        "%02x" % first
        + "%08x" % version
        + "%02x" % (len(dcid) // 2)
        + dcid
        + "%02x" % (len(scid) // 2)
        + scid
        + "%02x" % (len(token) // 2)
        + token
    )


def transcript(*lines):
    return "\n".join(lines)


def bound_token(version, filler="aa", repeat=12):
    return "%08x" % version + filler * repeat


def test_policy_caps_follow_the_profile() -> None:
    edge = version_policy()
    assert edge["profile"] == "edge"
    assert (edge["max_versions"], edge["max_cid"], edge["token_max"]) == (8, 16, 64)
    assert edge["grease"] is False
    core = version_policy("core")
    assert (core["max_versions"], core["max_cid"], core["token_max"]) == (16, 20, 128)
    assert core["grease"] is True
    assert core["cid_bytes"] == (8, 20)
    assert version_policy("lab")["max_versions"] == 32
    assert version_policy("lab")["token_max"] == 255
    for bad in ("EDGE", "", "mesh"):
        with pytest.raises(ValueError):
            version_policy(bad)


def test_transcript_headers_are_checked_at_parse() -> None:
    parsed = parse_transcript(transcript(vn([V1]), initial()))
    assert [packet["kind"] for packet in parsed["packets"]] == ["vn", "initial"]
    for bad in (vn([V1], first=0x85), vn([V1], first=0x40)):
        with pytest.raises(ValueError):
            parse_transcript(transcript(bad, initial()))
    for bad in (initial(first=0xC8), initial(first=0xE0), initial(version=0)):
        with pytest.raises(ValueError):
            parse_transcript(transcript(vn([V1]), bad))
    refused = inspect_transcript(transcript(vn([V1]), initial(first=0xC8)))
    assert refused["stage"] == "parse"
    assert refused["reason"] == "malformed_transcript"
    assert refused["stages"] == ["parse"]
    assert refused["vn"] is None
    assert refused["digest"] is None


def test_canonical_form_is_case_and_order_insensitive() -> None:
    left = transcript(vn([V2, V1], dcid=DCID.upper()), initial(scid=SCID.upper()))
    right = transcript(initial(scid=SCID.upper()), vn([V2, V1], dcid=DCID.upper()))
    first = canonical_transcript(parse_transcript(left))
    assert first["vn"]["dcid"] == DCID
    assert first["vn"]["versions"] == [V1, V2]
    assert first["initial"]["scid"] == SCID
    second = canonical_transcript(parse_transcript(right))
    assert second == first
    assert transcript_digest(first) == transcript_digest(second)
    assert len(transcript_digest(first)) == 64


def test_repeated_packets_fold_and_conflicting_ones_are_refused() -> None:
    folded = inspect_transcript(
        transcript(vn([V1]), vn([V1], dcid=DCID.upper()), initial())
    )
    assert folded["state"] == "selected"
    assert folded["stages"] == STAGES
    assert len(folded["vn"]["versions"]) == 1
    conflict = transcript(vn([V1]), vn([V2, V1]), initial())
    with pytest.raises(ValueError):
        canonical_transcript(parse_transcript(conflict))
    refused = inspect_transcript(conflict)
    assert refused["stage"] == "canonical"
    assert refused["reason"] == "noncanonical_transcript"
    assert refused["stages"] == ["parse", "canonical"]
    assert refused["vn"] is None
    assert refused["initial"] is None
    assert refused["digest"] is None


def test_compatible_adoption_requires_a_fresh_token() -> None:
    exact = inspect_transcript(transcript(vn([V1]), initial()))
    assert exact["state"] == "selected"
    assert exact["version"] == V1
    assert exact["compatible"] is False
    assert exact["token"] == {"bound": None, "bytes": 0}
    assert exact["stages"] == STAGES
    compatible = inspect_transcript(transcript(vn([V2]), initial(V1)))
    assert compatible["state"] == "selected"
    assert compatible["version"] == V2
    assert compatible["compatible"] is True
    carried = transcript(vn([V2]), initial(V1, token=bound_token(V1)))
    refused = inspect_transcript(carried)
    assert refused["stage"] == "token"
    assert refused["reason"] == "token_version_mismatch"
    assert refused["stages"] == ["parse", "canonical", "version", "token"]
    kept = inspect_transcript(transcript(vn([V1]), initial(V1, token=bound_token(V1))))
    assert kept["state"] == "selected"
    assert kept["token"] == {"bound": V1, "bytes": 16}
    plain = canonical_transcript(parse_transcript(transcript(vn([V1]), initial())))
    assert adopt_version(plain)["version"] == V1
    tokened = canonical_transcript(
        parse_transcript(transcript(vn([V1]), initial(V1, token=bound_token(V1))))
    )
    with pytest.raises(ValueError):
        check_token(tokened["initial"], {"version": V2, "compatible": True})
    assert negotiate([V2, V1], [V1])["chosen"] == V1