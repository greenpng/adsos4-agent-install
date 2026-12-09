#!/usr/bin/env python3
"""AdsOS 4.0 cluster-agent trusted installer (module cluster-agent, 4.0).

Single-file, Python 3 standard-library-only installer for the normal 4.0
Agent product chain:

    download signed candidate -> VERIFY EVERYTHING BEFORE ANY EXECUTION ->
    install the verified agent binary -> enroll -> bootstrap -> install
    systemd unit -> start.

It NEVER executes downloaded bytes before verification: the only program it
runs is the Python interpreter itself (this file) and, after full
verification, the verified `adsos4-agent` binary with a fixed argument list.
It never runs a shell, never disables TLS or signature checks, never trusts
keys or policy values that arrived over the download wire, and never takes a
private signing key.

Provenance of the verification logic (port, not a new weaker format):
  - DSSE envelope rules (PAE, Ed25519-only, keyid = sha256 of canonical
    SubjectPublicKeyInfo DER, duplicate-keyid/trailing-data/strict-base64
    rejection): port of services/alliance-base/src/dsse/dsse.go at
    feat/v4-cluster-agent HEAD d9ae634f181e37842136a1eac08ff69f75061b0f.
  - Candidate manifest/policy/directory verification (format
    adsos4.candidate.v1, payload type application/vnd.adsos4.candidate.v1+json,
    canonical module digest "adsos4-candidate-v1\\0" + strict JSON of the
    manifest, file set/mode/size/hash/link checks, extra-file walk):
    port of services/alliance-base/src/candidate/candidate_linux.go at the
    same commit. The digest recomputation reproduces Go json.Marshal of the
    Manifest struct byte for byte (struct field order, RFC3339Nano UTC
    timestamps, no whitespace).
  - Ed25519 verification: the system OpenSSL CLI (pkeyutl, one-shot -rawin).
    A built-in RFC 8032 section 7.1 TEST 1 vector self-test runs before any
    download; if the local OpenSSL cannot verify Ed25519 the installer
    refuses with a precise diagnostic (fail closed), never confusing a
    tooling failure with an invalid signature.

Dependencies on the customer host: python3 (>= 3.8) standard library plus the
system OpenSSL command line (Ed25519 capable; developed against OpenSSL 3.x).
No pip, no downloaded toolchain.

The operator supplies the trust anchor out of band: --policy carries the
pinned Ed25519 release public key(s) and the exact expected module digest,
version, minimum serial and environment target from the trusted
renderer/operator configuration. The policy.json object distributed next to
the candidate is downloaded only to be COMPARED against this pinned policy;
it is never a source of trust. See api/install-entry.md in this repository.

This installer installs the Agent only. It does not preinstall K3s, the
base service or any database, and it never claims an installed or healthy
state that did not actually happen.
"""

import argparse
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

PAYLOAD_TYPE = "application/vnd.adsos4.candidate.v1+json"
ENVELOPE_NAME = "candidate.dsse.json"
POLICY_NAME = "policy.json"
DIGEST_PREFIX = "adsos4-candidate-v1\x00"
MAX_METADATA = 1 << 20          # envelope and payload JSON bound (as in candidate.go)
MAX_FILES = 1024
MAX_ENVELOPE_BYTES = 1 << 20
MAX_POLICY_BYTES = 64 << 10
MAX_TOTAL_BYTES_LIMIT = 64 << 30

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
VERSION_RE = re.compile(r"^4\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
FILE_RE = re.compile(r"^[a-z0-9][a-z0-9._/-]*$")
KEYID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$")
SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")

AGENT_BINARY_NAME = "adsos4-agent"
DEFAULT_STATE_DIR = "/var/lib/adsos4/agent"
DEFAULT_BINARY_PATH = "/usr/local/bin/adsos4-agent"
DEFAULT_DOWNLOAD_ROOT = "/var/lib/adsos4/install-staging"
SERVICE_NAME = "adsos4-agent.service"
DEFAULT_UNIT_PATH = "/etc/systemd/system/" + SERVICE_NAME
DEFAULT_RETAIN_ROOT = "/var/lib/adsos4/retained"
# The operator release keys verified at install time are pinned here for the
# Agent's own later candidate checks (base runtime install). Public keys only.
DEFAULT_RELEASE_TRUST_PATH = "/etc/adsos4/agent/release-trust.json"
RELEASE_TRUST_FORMAT = "adsos4.release-trust.v1"

# 状态目录与安装路径不允许落在这些系统基目录本身上。3.0 遗留（adsos-agent*）与 K3s（rancher/k3s）
# 路径成分的拒绝在 check_target_path 中逐成分执行。
_RESERVED_BASES = {"/", "/etc", "/usr", "/var", "/tmp", "/boot", "/dev", "/proc",
                   "/sys", "/run", "/lib", "/opt", "/root", "/home", "/bin", "/sbin"}

ENVELOPE_KEYS = {"payload", "payloadType", "signatures"}
SIGNATURE_KEYS = {"keyid", "sig"}
MANIFEST_KEYS = {"format", "module", "application", "version", "os", "arch", "environment",
                 "source_commit", "source_dirty", "serial", "issued_at", "expires_at", "files",
                 "module_digest"}
FILE_KEYS = {"path", "size", "mode", "sha256"}
POLICY_KEYS = {"version", "module", "application", "release_version", "os", "arch", "environment",
               "expected_digest", "min_serial", "threshold", "public_keys_spki_base64", "max_total_bytes"}


class Refused(Exception):
    """A validation, integrity or safety refusal; the message is safe to print."""


# ---------------------------------------------------------------------------
# Ed25519 verification via the system OpenSSL CLI (pkeyutl, one-shot -rawin).
#
# The trusted installer is Python 3 stdlib + system OpenSSL only. A built-in
# RFC 8032 section 7.1 TEST 1 vector self-test runs before any download: if
# the local OpenSSL cannot verify Ed25519 (too old, missing binary), the
# installer refuses with a precise diagnostic instead of mistaking a tooling
# failure for an invalid signature or, worse, proceeding unverified.
# ---------------------------------------------------------------------------

_OPENSSL_SELF_TEST_PK = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
_OPENSSL_SELF_TEST_MSG = b"\x72"
_OPENSSL_SELF_TEST_SIG = bytes.fromhex(
    "1b79abc415a34efe5915b4c1b53d2435e731b3c92d0ba440de29cab2999fa885"
    "bd0eb3c71dfd8df6fbecf8c0ef403e8902dec8e2abd00ab9b04b1df027929609")

_openssl_checked = False


def _openssl_ed25519_available():
    """Fail-closed capability self-test with a fixed Ed25519 test vector.

    The vector uses the RFC 8032 section 7.1 TEST 1 public key and an
    OpenSSL-generated signature over the one-byte message 0x72 under the
    corresponding TEST 1 seed key (pkeyutl cannot process a zero-length
    message). It proves only that the local OpenSSL can verify Ed25519.
    """
    global _openssl_checked
    if _openssl_checked:
        return
    if not ed25519_verify(_OPENSSL_SELF_TEST_PK, _OPENSSL_SELF_TEST_MSG, _OPENSSL_SELF_TEST_SIG):
        raise Refused("the system OpenSSL cannot verify Ed25519 signatures "
                      "(openssl missing or too old for pkeyutl -rawin); refusing to proceed")
    _openssl_checked = True


def ed25519_verify(public32, message, signature):
    """Verify one Ed25519 signature with the system OpenSSL CLI. True only on success."""
    if len(public32) != 32 or len(signature) != 64:
        return False
    der = SPKI_ED25519_PREFIX + public32
    with tempfile.TemporaryDirectory(prefix="adsos4-verify-") as work:
        key_path = os.path.join(work, "key.der")
        msg_path = os.path.join(work, "message")
        sig_path = os.path.join(work, "signature")
        for path, data in ((key_path, der), (msg_path, message), (sig_path, signature)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", key_path,
             "-rawin", "-in", msg_path, "-sigfile", sig_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        return result.returncode == 0


# ---------------------------------------------------------------------------
# Strict JSON and DSSE envelope (port of alliance-base dsse.go + candidate
# DecodeJSON: duplicate keys at every depth, unknown fields, depth, trailing
# data and non-canonical base64 are refused).
# ---------------------------------------------------------------------------

def _strict_json(raw, what, max_bytes, allowed_top_keys=None):
    if isinstance(raw, str):
        text = raw
        if len(text) > max_bytes:
            raise Refused("%s: oversized JSON" % what)
    else:
        if len(raw) == 0 or len(raw) > max_bytes:
            raise Refused("%s: empty or oversized JSON" % what)
        text = bytes(raw).decode("utf-8", "strict")
    if not text.lstrip().startswith("{"):
        raise Refused("%s: the JSON root must be an object" % what)

    def hook(pairs_list):
        seen = set()
        for key, _ in pairs_list:
            folded = key.lower()
            if folded in seen:
                raise Refused("%s: duplicate JSON key %r" % (what, key))
            seen.add(folded)
        return dict(pairs_list)

    try:
        value = json.loads(text, object_pairs_hook=hook)
    except Refused:
        raise
    except ValueError as exc:
        raise Refused("%s: invalid JSON: %s" % (what, exc))
    if _depth(value) > 32:
        raise Refused("%s: JSON nesting too deep" % what)
    if allowed_top_keys is not None:
        if set(value) != allowed_top_keys:
            raise Refused("%s: unexpected or missing JSON fields" % what)
    return value


def _depth(value, level=0):
    if level > 32:
        return level
    if isinstance(value, dict):
        return max((_depth(v, level + 1) for v in value.values()), default=level)
    if isinstance(value, list):
        return max((_depth(v, level + 1) for v in value), default=level)
    return level


def _canonical_b64(text, what):
    if not isinstance(text, str):
        raise Refused("%s: base64 value must be a string" % what)
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise Refused("%s: not standard base64" % what)
    if len(raw) == 0 or base64.b64encode(raw).decode("ascii") != text:
        raise Refused("%s: base64 must be non-empty and canonical (strict)" % what)
    return raw


def _parse_envelope(raw):
    env = _strict_json(raw, "candidate envelope", MAX_ENVELOPE_BYTES, ENVELOPE_KEYS)
    payload_type = env["payloadType"]
    if not isinstance(payload_type, str) or payload_type == "":
        raise Refused("candidate envelope: payloadType must be a non-empty string")
    signatures = env["signatures"]
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= 16:
        raise Refused("candidate envelope: signatures must be a list of 1..16 entries")
    parsed = []
    seen = set()
    for i, sig in enumerate(signatures):
        if not isinstance(sig, dict) or set(sig) != SIGNATURE_KEYS:
            raise Refused("candidate envelope: signature %d has unexpected fields" % i)
        keyid, encoded = sig["keyid"], sig["sig"]
        if not isinstance(keyid, str) or not KEYID_RE.match(keyid):
            raise Refused("candidate envelope: signature %d keyid must be sha256:<64 hex>" % i)
        if keyid in seen:
            raise Refused("candidate envelope: duplicate keyid %s" % keyid)
        seen.add(keyid)
        parsed.append((keyid, _canonical_b64(encoded, "candidate envelope signature %d" % i)))
    payload = _canonical_b64(env["payload"], "candidate envelope payload")
    return payload_type, payload, parsed


def _pae(payload_type, payload):
    return b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type.encode() + b" " + \
        str(len(payload)).encode() + b" " + payload


def _spki_public_key(encoded):
    """Pinned Ed25519 public key: canonical SubjectPublicKeyInfo DER -> raw 32 bytes."""
    if not isinstance(encoded, str):
        raise Refused("trust policy: public keys must be base64 strings")
    der = _canonical_b64(encoded, "trust policy public key")
    if not der.startswith(SPKI_ED25519_PREFIX) or len(der) != len(SPKI_ED25519_PREFIX) + 32:
        raise Refused("trust policy: public keys must be canonical Ed25519 SubjectPublicKeyInfo")
    return der[-32:], "sha256:" + hashlib.sha256(der).hexdigest()


def _verify_envelope(payload_type, payload, signatures, trusted, threshold):
    if payload_type != PAYLOAD_TYPE:
        raise Refused("candidate envelope: unexpected payloadType %r" % payload_type)
    message = _pae(payload_type, payload)
    valid = []
    for keyid, sig in signatures:
        if keyid in trusted and keyid not in valid and ed25519_verify(trusted[keyid], message, sig):
            valid.append(keyid)
    if len(valid) < threshold:
        raise Refused("candidate envelope: only %d of %d required signatures verified with the pinned keys"
                      % (len(valid), threshold))
    return valid


# ---------------------------------------------------------------------------
# Go-compatible manifest canonicalization and digest.
# ---------------------------------------------------------------------------

def _parse_time(text, what):
    """Returns (aware UTC datetime base, nanosecond fraction int, canonical form)."""
    if not isinstance(text, str):
        raise Refused("%s: timestamp must be a string" % what)
    match = TIME_RE.match(text)
    if not match:
        raise Refused("%s: %r is not an RFC 3339 timestamp" % (what, text))
    year, month, day, hour, minute, second = (int(match.group(i)) for i in range(1, 7))
    fraction, offset = match.group(7) or "", match.group(8)
    try:
        if offset in ("Z", "z"):
            base = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        else:
            offset_hours, offset_minutes = int(offset[1:3]), int(offset[4:6])
            if offset_hours >= 24 or offset_minutes >= 60:
                raise ValueError("invalid offset")
            delta_minutes = offset_hours * 60 + offset_minutes
            if offset[0] == "-":
                delta_minutes = -delta_minutes
            base = datetime(year, month, day, hour, minute, second,
                            tzinfo=timezone(delta_minutes * 60))
    except ValueError as exc:
        raise Refused("%s: invalid timestamp %r: %s" % (what, text, exc))
    utc = base.astimezone(timezone.utc)
    emitted = utc.strftime("%Y-%m-%dT%H:%M:%S")
    trimmed = fraction[1:].rstrip("0")  # Go RFC3339Nano trims trailing zeros
    if trimmed:
        emitted += "." + trimmed
    nanos = int((fraction[1:] + "000000000")[:9]) if fraction else 0
    return utc, nanos, emitted + "Z"


def _epoch_nanos(text, what):
    utc, nanos, _ = _parse_time(text, what)
    return int(utc.timestamp()) * 1000000000 + nanos


def _go_string(value, what):
    if not isinstance(value, str) or any(ch < " " or ch > "~" or ch in "\"\\" for ch in value):
        raise Refused("%s: must be plain printable ASCII without quotes or backslashes" % what)
    return '"' + value + '"'


def _uint(value, what, bits):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << bits):
        raise Refused("%s: must be a non-negative %d-bit integer" % (what, bits))
    return value


def _int64(value, what):
    if isinstance(value, bool) or not isinstance(value, int) or not -(1 << 63) <= value < (1 << 63):
        raise Refused("%s: must be a 64-bit integer" % what)
    return value


def _plain_string(value, what):
    if not isinstance(value, str):
        raise Refused("%s: must be a string" % what)
    return value


def _module_digest(manifest):
    """sha256 of Go json.Marshal of the Manifest struct with module_digest cleared.

    Field order is the Go struct order; accepted strings contain no characters
    needing JSON escapes, so the hand-built encoding is byte-identical to Go's
    encoder output for every manifest that passes the manifest checks.
    """
    parts = [
        '"format":' + _go_string(manifest["format"], "manifest format"),
        '"module":' + _go_string(manifest["module"], "manifest module"),
        '"application":' + _go_string(manifest["application"], "manifest application"),
        '"version":' + _go_string(manifest["version"], "manifest version"),
        '"os":' + _go_string(manifest["os"], "manifest os"),
        '"arch":' + _go_string(manifest["arch"], "manifest arch"),
        '"environment":' + _go_string(manifest["environment"], "manifest environment"),
        '"source_commit":' + _go_string(manifest["source_commit"], "manifest source_commit"),
        '"source_dirty":' + ("true" if manifest["source_dirty"] else "false"),
        '"serial":' + str(_uint(manifest["serial"], "manifest serial", 64)),
        '"issued_at":' + _go_string(_parse_time(manifest["issued_at"], "manifest issued_at")[2], "manifest issued_at"),
        '"expires_at":' + _go_string(_parse_time(manifest["expires_at"], "manifest expires_at")[2], "manifest expires_at"),
        '"files":[' + ",".join(
            '{"path":' + _go_string(entry["path"], "manifest file path") +
            ',"size":' + str(_int64(entry["size"], "manifest file size")) +
            ',"mode":' + str(_uint(entry["mode"], "manifest file mode", 32)) +
            ',"sha256":' + _go_string(entry["sha256"], "manifest file digest") + "}"
            for entry in manifest["files"]) + "]",
    ]
    body = ("{" + ",".join(parts) + "}").encode()
    return "sha256:" + hashlib.sha256(DIGEST_PREFIX.encode() + body).hexdigest()


def _clean(path):
    # Equivalent to Go path.Clean for the relative paths accepted by FILE_RE.
    if path == "":
        return "."
    rooted = path.startswith("/")
    out = []
    for part in [p for p in path.split("/") if p and p != "."]:
        if part == "..":
            if out and out[-1] != "..":
                out.pop()
            elif not rooted:
                out.append("..")
        else:
            out.append(part)
    cleaned = "/".join(out)
    if rooted:
        cleaned = "/" + cleaned
    return cleaned or "."


def _check_product_gate(manifest):
    """Product gate: only the reviewed agent binary is installable from a
    candidate; no other file shapes, scripts or payloads are accepted."""
    if [(f["path"], f["mode"]) for f in manifest["files"]] != [("bin/" + AGENT_BINARY_NAME, 0o755)]:
        raise Refused("the candidate manifest must carry exactly bin/%s with mode 0755" % AGENT_BINARY_NAME)


def _check_manifest(manifest, policy, now_nanos):
    """Port of candidate.checkManifest plus the exact-shape decode checks."""
    digest = _module_digest(manifest)
    issued = _epoch_nanos(manifest["issued_at"], "manifest issued_at")
    expires = _epoch_nanos(manifest["expires_at"], "manifest expires_at")
    if manifest["format"] != "adsos4.candidate.v1" or manifest["module"] != policy["module"] or \
            manifest["application"] != policy["application"] or manifest["version"] != policy["release_version"] or \
            manifest["os"] != policy["os"] or manifest["arch"] != policy["arch"] or \
            manifest["environment"] != policy["environment"] or \
            not COMMIT_RE.match(manifest["source_commit"]) or \
            (policy["environment"] == "production" and manifest["source_dirty"]) or \
            manifest["serial"] < policy["min_serial"] or issued > now_nanos or \
            not expires > now_nanos or not expires > issued or \
            digest != manifest["module_digest"] or digest != policy["expected_digest"]:
        raise Refused("candidate manifest does not match the pinned trust policy")
    files = manifest["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise Refused("candidate manifest: the file set must hold 1..%d entries" % MAX_FILES)
    total, previous = 0, ""
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != FILE_KEYS:
            raise Refused("candidate manifest: file entries must carry exactly path/size/mode/sha256")
        path = entry["path"]
        _plain_string(path, "manifest file path")
        _int64(entry["size"], "manifest file size")
        _uint(entry["mode"], "manifest file mode", 32)
        _plain_string(entry["sha256"], "manifest file digest")
        if len(path) > 255 or not FILE_RE.match(path) or _clean(path) != path or "\\" in path or \
                path.startswith("/") or path == "." or path.count("/") > 15 or path == ENVELOPE_NAME or \
                entry["size"] < 0 or entry["size"] > policy["max_total_bytes"] - total or \
                entry["mode"] not in (0o644, 0o755) or not DIGEST_RE.match(entry["sha256"]):
            raise Refused("candidate manifest: file entry %r is not acceptable" % path)
        if previous and (path <= previous or path.startswith(previous + "/")):
            raise Refused("candidate manifest: file entries must be strictly ordered and non-nested")
        for part in path.split("/"):
            if part in ("", ".", ".."):
                raise Refused("candidate manifest: file path %r has an unsafe path element" % path)
        total += entry["size"]
        previous = path
    return total, digest


# ---------------------------------------------------------------------------
# Trust policy (operator-supplied, out-of-band pinned).
# ---------------------------------------------------------------------------

def validate_policy(policy):
    """Full validation of the operator trust policy; returns pinned keys by keyid."""
    if _uint(policy["version"], "policy version", 32) != 1:
        raise Refused("trust policy: version must be 1")
    module = _plain_string(policy["module"], "policy module")
    application = _plain_string(policy["application"], "policy application")
    if module != "cluster-agent" or application != "cluster-agent":
        # Product gate: this installer only ever installs the cluster Agent.
        raise Refused("trust policy: this installer only accepts module/application cluster-agent")
    version = _plain_string(policy["release_version"], "policy release_version")
    if not VERSION_RE.match(version) or len(version) > 64:
        raise Refused("trust policy: release_version is not an acceptable 4.x version")
    if _plain_string(policy["os"], "policy os") != "linux" or _plain_string(policy["arch"], "policy arch") != "amd64":
        raise Refused("trust policy: only linux/amd64 candidates are accepted")
    environment = _plain_string(policy["environment"], "policy environment")
    if environment not in ("development", "production"):
        raise Refused("trust policy: environment must be development or production")
    if not DIGEST_RE.match(_plain_string(policy["expected_digest"], "policy expected_digest")):
        raise Refused("trust policy: expected_digest must be sha256:<64 hex>")
    if _uint(policy["min_serial"], "policy min_serial", 64) < 1:
        raise Refused("trust policy: min_serial must be at least 1")
    keys = policy["public_keys_spki_base64"]
    if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
        raise Refused("trust policy: 1..16 pinned public keys are required")
    threshold = _uint(policy["threshold"], "policy threshold", 32)
    if threshold < 1 or threshold > len(keys):
        raise Refused("trust policy: threshold must be 1..len(public_keys_spki_base64)")
    if _uint(policy["max_total_bytes"], "policy max_total_bytes", 64) < 1 or \
            policy["max_total_bytes"] > MAX_TOTAL_BYTES_LIMIT:
        raise Refused("trust policy: max_total_bytes must be 1..64GiB")
    trusted = {}
    for encoded in keys:
        raw_key, keyid = _spki_public_key(encoded)
        if keyid in trusted:
            raise Refused("trust policy: duplicate pinned public key")
        trusted[keyid] = raw_key
    return trusted


def load_policy(path):
    if not os.path.isabs(path):
        raise Refused("the trust policy file must be an absolute path")
    raw = _read_regular_file(path, MAX_POLICY_BYTES)
    policy = _strict_json(raw, "trust policy", MAX_POLICY_BYTES, POLICY_KEYS)
    validate_policy(policy)
    return policy


def _read_regular_file(path, max_bytes):
    if os.path.islink(path) or os.path.basename(path) in (".", ".."):
        raise Refused("%s: must be a plain file (no links)" % path)
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise Refused("%s: must be a plain regular file (no links)" % path)
    if info.st_size > max_bytes:
        raise Refused("%s: file exceeds %d bytes" % (path, max_bytes))
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise Refused("%s: file exceeds %d bytes" % (path, max_bytes))
    return data


# ---------------------------------------------------------------------------
# Candidate directory verification (port of candidate.Verify, minus nothing).
# ---------------------------------------------------------------------------

def verify_candidate_directory(directory, policy, now_nanos):
    """Full verification of a downloaded candidate directory. Never executes anything."""
    _openssl_ed25519_available()
    trusted = validate_policy(policy)
    if not os.path.isabs(directory) or os.path.islink(directory) or not os.path.isdir(directory):
        raise Refused("candidate directory must be an absolute, non-linked directory")
    root_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        envelope_raw = _read_dir_file(root_fd, ENVELOPE_NAME, MAX_ENVELOPE_BYTES)
        _strict_json(envelope_raw, "candidate envelope", MAX_ENVELOPE_BYTES)
        payload_type, payload, signatures = _parse_envelope(envelope_raw)
        signers = _verify_envelope(payload_type, payload, signatures, trusted, policy["threshold"])
        manifest = _strict_json(payload, "candidate manifest", MAX_METADATA, MANIFEST_KEYS)
        _plain_shape(manifest)
        _check_source_dirty_literal(payload)
        total, digest = _check_manifest(manifest, policy, now_nanos)
        listed = {ENVELOPE_NAME}
        for wanted in manifest["files"]:
            listed.add(wanted["path"])
            _verify_directory_file(root_fd, wanted)
        _walk_no_extras(directory, listed)
        return {"module": manifest["module"], "application": manifest["application"],
                "version": manifest["version"], "module_digest": digest, "files": len(manifest["files"]),
                "bytes": total, "signers": signers, "integrity_verified": True,
                "installation_performed": False}
    finally:
        os.close(root_fd)


def _plain_shape(manifest):
    for key in ("format", "module", "application", "version", "os", "arch", "environment",
                "source_commit", "issued_at", "expires_at", "module_digest"):
        if key not in manifest:
            raise Refused("candidate manifest: missing field %s" % key)
        _plain_string(manifest[key], "manifest field %s" % key)
    if not isinstance(manifest.get("source_dirty"), bool):
        raise Refused("candidate manifest: source_dirty must be a JSON boolean")
    _uint(manifest["serial"], "manifest serial", 64)
    if not isinstance(manifest["files"], list):
        raise Refused("candidate manifest: files must be a list")


def _check_source_dirty_literal(payload):
    # The manifest must encode source_dirty as the literal JSON true/false token.
    text = payload.decode("utf-8", "strict")
    if not re.search(r'"source_dirty"[ \t\r\n]*:[ \t\r\n]*(true|false)(?=[,\}])', text):
        raise Refused("candidate manifest: source_dirty must be the literal true or false")


def _is_regular(info):
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and \
        not info.st_mode & (stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)


def _read_dir_file(root_fd, name, max_bytes):
    info = os.lstat(name, dir_fd=root_fd)
    if not _is_regular(info):
        raise Refused("candidate file %s is not a plain unlinked regular file" % name)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=root_fd)
    try:
        data = b""
        while len(data) <= max_bytes:
            block = os.read(fd, 64 << 10)
            if not block:
                break
            data += block
        if len(data) > max_bytes:
            raise Refused("%s: exceeds %d bytes" % (name, max_bytes))
        after = os.fstat(fd)
        if not _is_regular(after) or after.st_size != len(data) or \
                after.st_mtime_ns != info.st_mtime_ns or after.st_ino != info.st_ino:
            raise Refused("%s: changed while being read" % name)
        return data
    finally:
        os.close(fd)


def _verify_directory_file(root_fd, wanted):
    path, want_size, want_mode, want_sha = wanted["path"], wanted["size"], wanted["mode"], wanted["sha256"]
    parts = path.split("/")
    for i in range(1, len(parts)):
        prefix = "/".join(parts[:i])
        info = os.lstat(prefix, dir_fd=root_fd)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise Refused("candidate file %s: parent path is not a plain directory" % path)
    info = os.lstat(path, dir_fd=root_fd)
    if not _is_regular(info):
        raise Refused("candidate file %s is not a plain unlinked regular file" % path)
    if info.st_size != want_size or stat.S_IMODE(info.st_mode) != want_mode:
        raise Refused("candidate file %s: size or mode differs from the signed manifest" % path)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=root_fd)
    try:
        digest = hashlib.sha256()
        remaining = want_size + 1
        while remaining > 0:
            block = os.read(fd, min(64 << 10, remaining))
            if not block:
                break
            digest.update(block)
            remaining -= len(block)
        read_total = want_size + 1 - remaining
        after = os.fstat(fd)
        if after.st_size != want_size or stat.S_IMODE(after.st_mode) != want_mode or \
                after.st_mtime_ns != info.st_mtime_ns or after.st_ino != info.st_ino or \
                not _is_regular(after):
            raise Refused("candidate file %s: changed while being read" % path)
        if read_total != want_size or "sha256:" + digest.hexdigest() != want_sha:
            raise Refused("candidate file %s: content does not match the signed digest" % path)
    finally:
        os.close(fd)


def _walk_no_extras(directory, listed):
    count = 0

    def visit(path):
        nonlocal count
        for entry in os.scandir(path):
            count += 1
            if count > 32768:
                raise Refused("candidate directory holds too many entries")
            if entry.is_symlink():
                raise Refused("candidate directory holds a symlink: %s" % entry.path)
            if entry.is_dir(follow_symlinks=False):
                visit(entry.path)
            elif entry.is_file(follow_symlinks=False):
                if os.path.relpath(entry.path, directory) not in listed:
                    raise Refused("candidate directory holds an unlisted file: %s" % entry.path)
            else:
                raise Refused("candidate directory holds a non-regular entry: %s" % entry.path)

    visit(directory)


# ---------------------------------------------------------------------------
# Strict HTTPS download (no credentials, no redirects, no cross-origin
# forwarding, fixed authorized origin, bounded sizes, network-error retries
# only; integrity failures are always fatal).
# ---------------------------------------------------------------------------

class Downloader:
    def __init__(self, base_url, layout, ca_file=None, timeout=60, attempts=3, sleeper=time.sleep,
                 connection_factory=None):
        self.layout = layout
        self.timeout = timeout
        self.attempts = attempts
        self.sleeper = sleeper
        self.connection_factory = connection_factory
        self.base = self._base(base_url)
        self.context = self._tls(ca_file)

    @staticmethod
    def _base(base_url):
        if not isinstance(base_url, str) or not base_url:
            raise Refused("the distribution URL must be a non-empty string")
        parts = urlsplit(base_url)
        if parts.scheme != "https":
            raise Refused("the distribution URL must be https")
        if parts.hostname is None or parts.username is not None or parts.password is not None:
            raise Refused("the distribution URL must carry a plain https host, no credentials")
        if parts.query or parts.fragment:
            raise Refused("the distribution URL must not carry a query or fragment")
        path = parts.path or "/"
        if not path.startswith("/") or "\\" in path:
            raise Refused("the distribution URL path must be a plain absolute path")
        segments = [s for s in path.split("/") if s]
        if any(s in (".", "..") for s in segments):
            raise Refused("the distribution URL path must not contain . or .. elements")
        if not path.endswith("/"):
            path += "/"
        host = parts.hostname.lower()
        return {"host": host, "port": parts.port, "path": path, "origin": "https://" + host +
                (":" + str(parts.port) if parts.port is not None else "")}

    @staticmethod
    def _tls(ca_file):
        if ca_file:
            if not os.path.isabs(ca_file) or os.path.islink(ca_file):
                raise Refused("the distribution CA file must be an absolute plain path")
            context = ssl.create_default_context(cafile=ca_file)
        else:
            context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        return context

    def relative_url(self, name):
        # A manifest path only reaches here after the strict file-path
        # validation in _check_manifest; even then it is joined and re-checked.
        if self.layout == "github":
            name = name.removeprefix("candidate/").replace("/", "__")
        relative = self.base["path"] + name
        if not relative.startswith(self.base["path"]) or ".." in relative.split("/"):
            raise Refused("refusing an unsafe download path: %r" % name)
        return relative

    def fetch(self, name, dest_path, size_cap, expected_size=None, expected_sha=None):
        """Download one object to dest_path (written 0600).

        Retries only transient network errors; any status/size/digest mismatch
        is fatal and never retried, and nothing outside dest_path is touched.
        """
        target = self.relative_url(name)
        last_error = None
        for attempt in range(self.attempts):
            if attempt:
                self.sleeper(min(2 ** attempt, 8))
            try:
                return self._fetch_once(target, dest_path, size_cap, expected_size, expected_sha)
            except _Transient as exc:
                last_error = exc
                if dest_path is not None and os.path.exists(dest_path):
                    os.unlink(dest_path)
        raise Refused("downloading %s failed after %d attempts: %s" % (target, self.attempts, last_error))

    def _fetch_once(self, target, dest_path, size_cap, expected_size, expected_sha):
        connection = self.connection_factory(self.base["host"], self.base["port"], self.context, self.timeout) \
            if self.connection_factory else http.client.HTTPSConnection(
                self.base["host"], self.base["port"], context=self.context, timeout=self.timeout)
        try:
            connection.request("GET", target)
            response = connection.getresponse()
            if response.status != 200:
                # Any redirect, auth challenge or error is fatal; never follow.
                raise Refused("downloading %s returned HTTP %d; only 200 is accepted" % (target, response.status))
            declared = response.getheader("Content-Length")
            if declared is None:
                raise Refused("downloading %s: a declared Content-Length is required" % target)
            try:
                declared = int(declared)
            except ValueError:
                raise Refused("downloading %s: invalid Content-Length" % target)
            if declared < 0 or declared > size_cap:
                raise Refused("downloading %s: Content-Length %d exceeds the %d byte bound"
                              % (target, declared, size_cap))
            if expected_size is not None and declared != expected_size:
                raise Refused("downloading %s: Content-Length %d does not match the signed manifest size %d"
                              % (target, declared, expected_size))
            digest = hashlib.sha256()
            total = 0
            handle = None
            try:
                if dest_path is not None:
                    handle = open(dest_path, "wb")
                    os.chmod(dest_path, 0o600)
                while True:
                    block = response.read(64 << 10)
                    if not block:
                        break
                    total += len(block)
                    if total > declared:
                        raise _Transient("more bytes than the declared Content-Length arrived")
                    digest.update(block)
                    if handle is not None:
                        handle.write(block)
                if total != declared:
                    raise _Transient("connection closed after %d of %d bytes" % (total, declared))
            finally:
                if handle is not None:
                    handle.close()
            actual = "sha256:" + digest.hexdigest()
            if expected_sha is not None and actual != expected_sha:
                # Wrong bytes are never retried and never trusted.
                raise Refused("downloaded %s has digest %s, want %s" % (target, actual, expected_sha))
            return total
        except Refused:
            raise
        except (ConnectionError, TimeoutError, OSError, ssl.SSLError, http.client.HTTPException) as exc:
            raise _Transient(str(exc))
        finally:
            connection.close()


class _Transient(Exception):
    pass


# ---------------------------------------------------------------------------
# Host guards and typed install steps.
# ---------------------------------------------------------------------------

def check_target_path(path, what, base_name=None):
    if not isinstance(path, str) or not path or not os.path.isabs(path):
        raise Refused("the %s must be an absolute path" % what)
    if os.path.normpath(path) != path or path.endswith("/"):
        raise Refused("the %s must be a clean absolute path" % what)
    parts = [p for p in path.split("/") if p]
    for component in parts:
        if component.startswith("adsos-agent"):
            raise Refused("the %s must not touch 3.0 adsos-agent* paths" % what)
        if component in ("rancher", "k3s"):
            raise Refused("the %s must not touch K3s or rancher paths" % what)
    if path in _RESERVED_BASES:
        raise Refused("the %s must be a dedicated leaf path, not %s itself" % (what, path))
    if base_name is not None and parts[-1] != base_name:
        raise Refused("the %s must end in %s" % (what, base_name))
    return path


def fresh_staging_dir(root):
    if not os.path.isabs(root):
        raise Refused("the download directory root must be an absolute path")
    if any(component.startswith("adsos-agent") or component in ("rancher", "k3s")
           for component in root.split("/") if component):
        raise Refused("the download directory must not touch 3.0 or K3s paths")
    os.makedirs(root, mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    staging = os.path.join(root, "candidate-%d-%s" % (int(time.time()), os.urandom(6).hex()))
    os.mkdir(staging, 0o700)
    return staging


def install_binary(source_path, binary_path, expected_sha):
    """Atomically place verified bytes at binary_path; returns the installed digest."""
    check_target_path(binary_path, "agent binary path", AGENT_BINARY_NAME)
    directory = os.path.dirname(binary_path)
    os.makedirs(directory, 0o755, exist_ok=True)
    digest = hashlib.sha256()
    fd, temporary = tempfile.mkstemp(prefix=".adsos4-agent.tmp-", dir=directory)
    placed = False
    try:
        source = open(source_path, "rb")
        try:
            with os.fdopen(fd, "wb") as dst:
                while True:
                    block = source.read(64 << 10)
                    if not block:
                        break
                    digest.update(block)
                    dst.write(block)
                dst.flush()
                os.fsync(dst.fileno())
                if os.geteuid() == 0:
                    os.fchown(dst.fileno(), 0, 0)
                os.fchmod(dst.fileno(), 0o755)
        finally:
            source.close()
        if "sha256:" + digest.hexdigest() != expected_sha:
            raise Refused("the staged agent binary changed after verification; refusing to install")
        os.rename(temporary, binary_path)
        placed = True
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if not placed:
            os.unlink(temporary)
    os.chmod(binary_path, 0o755)
    return "sha256:" + digest.hexdigest()


class CommandRunner:
    """Typed command execution: fixed argv lists only, never a shell."""

    def __init__(self, dry_run=False):
        self.executed = []
        self.dry_run = dry_run

    def run(self, argv):
        self.executed.append(list(argv))
        if self.dry_run:
            return 0, "{}"
        result = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=600)
        combined = (result.stdout or b"") + (result.stderr or b"")
        return result.returncode, combined.decode("utf-8", "replace")

    def service_identity(self, opts, allow_absent=False):
        argv = ["systemctl", "show", SERVICE_NAME, "--property=LoadState,ActiveState,MainPID"]
        code, output = self.run(argv)
        fields = {}
        for line in output.splitlines():
            key, separator, value = line.partition("=")
            if not separator or key not in ("LoadState", "ActiveState", "MainPID") or key in fields:
                raise Refused("Agent service identity is malformed; refusing activation")
            fields[key] = value
        if set(fields) != {"LoadState", "ActiveState", "MainPID"} or \
                not re.fullmatch(r"0|[1-9][0-9]*", fields["MainPID"]):
            raise Refused("Agent service identity is unavailable; refusing activation")
        pid = int(fields["MainPID"])
        if fields["LoadState"] == "not-found" and allow_absent and \
                fields["ActiveState"] == "inactive" and pid == 0:
            repeated_code, repeated = self.run(argv)
            if repeated_code != code or repeated != output:
                raise Refused("Agent service identity changed during inspection; refusing activation")
            return {"active": False, "pid": 0}
        if code != 0 or fields["LoadState"] != "loaded":
            raise Refused("Agent service is not a loaded unit; refusing activation")
        if fields["ActiveState"] in ("inactive", "failed") and pid == 0:
            return {"active": False, "pid": 0}
        if fields["ActiveState"] != "active" or pid == 0:
            raise Refused("Agent service is transitioning; refusing activation")
        identity = agent_process_identity(pid, opts)
        code, repeated = self.run(argv)
        if code != 0 or repeated != output:
            raise Refused("Agent service identity changed during inspection; refusing activation")
        return identity


def agent_process_identity(pid, opts, proc_root="/proc"):
    """Bind the running executable and state directory before restarting a unit."""
    process = os.path.join(proc_root, str(pid))
    try:
        executable = os.readlink(os.path.join(process, "exe"))
        if executable.endswith(" (deleted)"):
            executable = executable[:-10]
        with open(os.path.join(process, "cmdline"), "rb") as handle:
            command = handle.read(8193)
        if len(command) > 8192 or not command.endswith(b"\0"):
            raise Refused("running Agent command line is malformed; refusing activation")
        argv = [part.decode("utf-8") for part in command.split(b"\0")[:-1]]
        if executable != opts["binary_path"] or not argv or argv[0] != opts["binary_path"] or \
                argv.count("--state-dir") != 1:
            raise Refused("running Agent does not match this installation; refusing activation")
        index = argv.index("--state-dir")
        if index + 1 >= len(argv) or argv[index + 1] != opts["state_dir"]:
            raise Refused("running Agent state directory differs; refusing activation")
        digest = hashlib.sha256()
        with open(os.path.join(process, "exe"), "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
                raise Refused("running Agent executable is not trusted; refusing activation")
            for block in iter(lambda: handle.read(64 << 10), b""):
                digest.update(block)
    except (OSError, UnicodeError):
        raise Refused("running Agent identity could not be verified; refusing activation")
    return {"active": True, "pid": pid, "sha256": "sha256:" + digest.hexdigest()}


# ---------------------------------------------------------------------------
# Product install chain.
# ---------------------------------------------------------------------------

def check_origin(origin, what):
    if not isinstance(origin, str) or not origin:
        raise Refused("the %s must be set" % what)
    parts = urlsplit(origin)
    if parts.scheme != "https" or not parts.hostname or parts.path not in ("", "/") or \
            parts.query or parts.fragment or parts.username is not None or parts.password is not None:
        raise Refused("the %s must be a plain https origin like https://host[:port]" % what)
    return origin


def check_private_ticket(path):
    """The enrollment ticket is private: 0600 plain file; contents are never read here."""
    if not os.path.isabs(path):
        raise Refused("the ticket file must be an absolute path")
    if os.path.islink(path):
        raise Refused("the ticket file must not be a symlink")
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
        raise Refused("the ticket file must be a 0600 regular file (the Agent refuses anything else)")
    return path


def check_ca_file(path, what):
    if not os.path.isabs(path):
        raise Refused("the %s must be an absolute path" % what)
    if os.path.islink(path):
        raise Refused("the %s must not be a symlink" % what)
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > (1 << 20):
        raise Refused("the %s must be a plain file of at most 1MiB" % what)
    return path


def check_display_name(name):
    if not name or len(name) > 64 or any(not (ch.isalnum() and ch.isascii()) and ch not in "_-"
                                         for ch in name):
        raise Refused("the display name must be 1..64 letters, digits, _ or -")
    return name


def check_rebind_node(value):
    if value and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", value):
        raise Refused("--rebind-node must be an existing node ID: 1..64 letters, digits, _ or -, starting with a letter or digit")
    return value


def enroll_argv(binary, opts):
    argv = [binary, "enroll", "--state-dir", opts["state_dir"], "--site", opts["site"],
            "--ticket-file", opts["ticket_file"], "--name", opts["name"]]
    if opts["site_ca_file"]:
        argv += ["--ca-file", opts["site_ca_file"]]
    if opts.get("rebind_node"):
        argv += ["--rebind-node", opts["rebind_node"]]
    return argv


def bootstrap_argv(binary, opts):
    argv = [binary, "bootstrap", "--state-dir", opts["state_dir"], "--site", opts["site"],
            "--ticket-file", opts["ticket_file"]]
    if opts["site_ca_file"]:
        argv += ["--ca-file", opts["site_ca_file"]]
    if opts["node_api_origin"]:
        argv += ["--node-api-origin", opts["node_api_origin"], "--node-api-ca-file", opts["node_api_ca_file"]]
        if opts["action_keys_file"]:
            argv += ["--action-keys-file", opts["action_keys_file"]]
    if opts.get("observe_only"):
        argv += ["--observe-only"]
    return argv


def install_service_argv(binary, opts):
    argv = [binary, "install-service", "--state-dir", opts["state_dir"]]
    if opts["action_keys_file"] and not opts["node_api_origin"]:
        argv += ["--action-keys-file", opts["action_keys_file"]]
    else:
        # A foundation pin is saved in the node-wire state by bootstrap. The
        # daemon reads it from that state; it is not a manual configure mode.
        argv += ["--node-wire"]
    if opts.get("observe_only"):
        argv += ["--observe-only"]
    if opts["panel_origin"]:
        argv += ["--panel-origin", opts["panel_origin"], "--panel-ca-file", opts["panel_ca_file"]]
    return argv


def status_argv(binary, opts):
    return [binary, "status", "--state-dir", opts["state_dir"]]


def _parse_openssl_asn1_time_nanos(value, what):
    text = value.strip()
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%Y%m%d%H%M%SZ"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
            return int(dt.timestamp()) * 1000000000
        except ValueError:
            continue
    raise Refused("%s: unparseable X.509 timestamp %r" % (what, value))


def _private_regular_file(path, max_bytes, what):
    if os.path.islink(path) or os.path.basename(path) in (".", ".."):
        raise Refused("%s: must be a plain regular file (no links)" % what)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        raise Refused("%s is missing; --ticket-file is required for initial node enrollment" % what)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or \
            stat.S_IMODE(info.st_mode) != 0o600:
        raise Refused("%s: must be an owner-only 0600 regular file" % what)
    if info.st_size == 0 or info.st_size > max_bytes:
        raise Refused("%s: invalid file size" % what)
    with open(path, "rb") as handle:
        data = handle.read(max_bytes + 1)
    if len(data) == 0 or len(data) > max_bytes:
        raise Refused("%s: invalid file size" % what)
    return data


def verify_enrolled_node_identity(state_dir, now_nanos, expected_site="", expected_name=""):
    """Verify state_dir holds a registered node identity + valid non-expired mTLS client cert & key."""
    _openssl_ed25519_available()
    if os.path.islink(state_dir) or not os.path.isdir(state_dir):
        raise Refused("state directory %s has no enrolled node; --ticket-file is required" % state_dir)
    dir_info = os.lstat(state_dir)
    if dir_info.st_uid != os.geteuid() or (stat.S_IMODE(dir_info.st_mode) & 0o077):
        raise Refused("state directory %s must be owner-private (0700)" % state_dir)

    reg_path = os.path.join(state_dir, "registration.json")
    reg_raw = _private_regular_file(reg_path, 32768, "registration.json")
    record = _strict_json(reg_raw, "registration.json", 32768)
    if record.get("state") != "registered":
        raise Refused("node in %s is not registered (state=%r); --ticket-file is required" %
                      (state_dir, record.get("state")))
    snapshot = record.get("registration_snapshot")
    if not isinstance(snapshot, dict) or snapshot.get("removed") is True:
        raise Refused("registration.json has no active node snapshot; --ticket-file is required")
    node_id = snapshot.get("node_id", "")
    cluster_id = snapshot.get("cluster_id", "")
    if not isinstance(node_id, str) or not re.fullmatch(r"nd_[A-Za-z0-9_-]{1,96}", node_id) or \
            not isinstance(cluster_id, str) or not cluster_id:
        raise Refused("registration.json carries an invalid node_id or cluster_id")
    saved_site = _plain_string(record.get("site", ""), "registration site").rstrip("/")
    saved_name = _plain_string(record.get("display_name", ""), "registration display_name")
    check_origin(saved_site, "registered website origin")
    check_display_name(saved_name)
    if expected_site and expected_site.rstrip("/") != saved_site:
        raise Refused("--site does not match the registered website origin")
    if expected_name and expected_name != saved_name:
        raise Refused("--name does not match the registered node display_name")

    runtime_dir = os.path.join(state_dir, "runtime")
    key_candidates = [p for p in (os.path.join(state_dir, "identity.key"),
                                  os.path.join(runtime_dir, "identity.key")) if os.path.lexists(p)]
    if not key_candidates:
        raise Refused("node identity private key is missing; --ticket-file is required")
    key_bytes_list = [_private_regular_file(p, 16384, "node identity key") for p in key_candidates]
    if len(key_bytes_list) == 2 and key_bytes_list[0] != key_bytes_list[1]:
        raise Refused("state and runtime identity.key files disagree; refusing upgrade")
    key_path = key_candidates[0]

    cert_path = ""
    for cand in (os.path.join(runtime_dir, "node.crt"), os.path.join(state_dir, "node.crt")):
        if os.path.lexists(cand):
            cert_path = cand
            break
    if not cert_path:
        raise Refused("node mTLS client certificate is missing; --ticket-file is required")
    _private_regular_file(cert_path, 65536, "node mTLS client certificate")

    key_pub = subprocess.run(
        ["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if key_pub.returncode != 0 or not key_pub.stdout:
        raise Refused("node identity key could not be parsed as a private key")
    key_spki_der = key_pub.stdout
    fingerprint = "sha256:" + hashlib.sha256(key_spki_der).hexdigest()
    if record.get("fingerprint") and record["fingerprint"] != fingerprint:
        raise Refused("node identity key fingerprint does not match registration.json")

    cert_pub_pem = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-pubkey"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if cert_pub_pem.returncode != 0 or not cert_pub_pem.stdout:
        raise Refused("node mTLS client certificate is malformed")
    cert_pub_der = subprocess.run(
        ["openssl", "pkey", "-pubin", "-outform", "DER"],
        input=cert_pub_pem.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if cert_pub_der.returncode != 0 or cert_pub_der.stdout != key_spki_der:
        raise Refused("node mTLS client certificate public key does not match identity.key")

    dates_proc = subprocess.run(
        ["openssl", "x509", "-in", cert_path, "-noout", "-startdate", "-enddate"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    if dates_proc.returncode != 0:
        raise Refused("could not inspect node mTLS client certificate validity window")
    not_before_ns = None
    not_after_ns = None
    for line in dates_proc.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("notBefore="):
            not_before_ns = _parse_openssl_asn1_time_nanos(line.split("=", 1)[1], "node.crt notBefore")
        elif line.startswith("notAfter="):
            not_after_ns = _parse_openssl_asn1_time_nanos(line.split("=", 1)[1], "node.crt notAfter")
    if not_before_ns is None or not_after_ns is None:
        raise Refused("node mTLS client certificate is missing validity timestamps")
    if now_nanos < not_before_ns or now_nanos >= not_after_ns:
        raise Refused("node mTLS client certificate is expired or not yet valid; re-enroll with a fresh --ticket-file")

    observe_only = False
    node_wire = True
    enr_path = os.path.join(runtime_dir, "enrollment.json")
    if os.path.lexists(enr_path):
        enr_raw = _private_regular_file(enr_path, 32768, "runtime/enrollment.json")
        enr = _strict_json(enr_raw, "runtime/enrollment.json", 32768)
        node_wire = bool(enr.get("node_wire", False))
        observe_only = bool(enr.get("observe_only", False))

    return {
        "node_id": node_id,
        "cluster_id": cluster_id,
        "site": saved_site,
        "name": saved_name,
        "fingerprint": fingerprint,
        "node_wire": node_wire,
        "observe_only": observe_only,
    }


def _read_existing_unit_flags(unit_path="/etc/systemd/system/" + SERVICE_NAME):
    """Read non-secret flags from an existing systemd unit so in-place upgrade preserves them."""
    out = {"action_keys_file": "", "panel_origin": "", "panel_ca_file": "", "observe_only": False}
    try:
        if os.path.islink(unit_path) or not os.path.isfile(unit_path):
            return out
        with open(unit_path, "r", encoding="utf-8") as handle:
            text = handle.read(16384)
    except OSError:
        return out
    for line in text.splitlines():
        if not line.startswith("ExecStart="):
            continue
        tokens = line[len("ExecStart="):].split()
        if "--observe-only" in tokens:
            out["observe_only"] = True
        for flag, key in (("--action-keys-file", "action_keys_file"),
                          ("--panel-origin", "panel_origin"),
                          ("--panel-ca-file", "panel_ca_file")):
            if flag in tokens:
                idx = tokens.index(flag)
                if idx + 1 < len(tokens):
                    out[key] = tokens[idx + 1]
    return out


def download_and_verify(policy, distribution_url, layout, ca_file, download_root, now_nanos, log):
    """Download the fixed candidate layout and fully verify it. Returns the staged paths and result."""
    _openssl_ed25519_available()
    staging = fresh_staging_dir(download_root)
    candidate_dir = os.path.join(staging, "candidate")
    os.mkdir(candidate_dir, 0o700)
    downloader = Downloader(distribution_url, layout, ca_file)
    try:
        wire_policy_path = os.path.join(staging, "wire-policy.json")
        downloader.fetch(POLICY_NAME, wire_policy_path, MAX_POLICY_BYTES)
        wire_policy = _strict_json(_read_regular_file(wire_policy_path, MAX_POLICY_BYTES),
                                   "distributed policy.json", MAX_POLICY_BYTES)
        if wire_policy != policy:
            # The distributed policy is only ever compared against the pinned
            # operator policy; any difference is a refusal, never a trust source.
            raise Refused("the distributed policy.json does not match the pinned operator policy")
        envelope_path = os.path.join(candidate_dir, ENVELOPE_NAME)
        downloader.fetch("candidate/" + ENVELOPE_NAME, envelope_path, MAX_ENVELOPE_BYTES)
        envelope_raw = _read_regular_file(envelope_path, MAX_ENVELOPE_BYTES)
        payload_type, payload, signatures = _parse_envelope(envelope_raw)
        trusted = validate_policy(policy)
        signers = _verify_envelope(payload_type, payload, signatures, trusted, policy["threshold"])
        manifest = _strict_json(payload, "candidate manifest", MAX_METADATA, MANIFEST_KEYS)
        _plain_shape(manifest)
        _check_source_dirty_literal(payload)
        total, digest = _check_manifest(manifest, policy, now_nanos)
        _check_product_gate(manifest)
        binary_entry = manifest["files"][0]
        binary_path = os.path.join(candidate_dir, "bin", AGENT_BINARY_NAME)
        os.mkdir(os.path.join(candidate_dir, "bin"), 0o700)
        downloader.fetch("candidate/" + binary_entry["path"], binary_path, policy["max_total_bytes"],
                         expected_size=binary_entry["size"], expected_sha=binary_entry["sha256"])
        # All bytes now match the signed manifest; only now may the executable
        # bit exist anywhere in the staging tree (it is still never executed).
        os.chmod(binary_path, 0o755)
        result = verify_candidate_directory(candidate_dir, policy, now_nanos)
        log("verified candidate %s; signed by %s" % (result["module_digest"], ",".join(result["signers"])))
        return {"staging": staging, "candidate_dir": candidate_dir, "binary_path": binary_path,
                "result": result, "binary_sha256": binary_entry["sha256"]}
    except BaseException:
        # Keep the staging tree for diagnosis on failure; it is never reused
        # (the next run creates a fresh one) and nothing in it is executable
        # unless every signed byte already matched.
        raise


def release_trust_bytes(policy):
    """Canonical public release trust derived from a fully validated operator policy."""
    validate_policy(policy)
    doc = {"format": RELEASE_TRUST_FORMAT, "environment": policy["environment"],
           "threshold": policy["threshold"],
           "public_keys_spki_base64": sorted(policy["public_keys_spki_base64"])}
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def persist_release_trust(policy, path):
    """Pin the release trust once; an identical re-run is a no-op, any change is refused.

    Rotating release keys is a separate reviewed procedure, never a side effect
    of re-running the installer with a different policy.
    """
    if not os.path.isabs(path) or os.path.normpath(path) != path or path in _RESERVED_BASES:
        raise Refused("the release trust file must be a clean absolute path")
    data = release_trust_bytes(policy)
    directory = os.path.dirname(path)
    os.makedirs(directory, 0o755, exist_ok=True)
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        info = None
    if info is not None:
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid() or \
                stat.S_IMODE(info.st_mode) & 0o022 or info.st_size > MAX_POLICY_BYTES:
            raise Refused("the pinned release trust file is not a plain, owner-writable-only file; refusing")
        with open(path, "rb") as handle:
            existing = handle.read(MAX_POLICY_BYTES + 1)
        if existing != data:
            raise Refused("the pinned release trust differs from this policy; release key rotation is not "
                          "an installer operation")
        return {"path": path, "changed": False}
    fd, temporary = tempfile.mkstemp(prefix=".release-trust.tmp-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as dst:
            dst.write(data)
            dst.flush()
            os.fchmod(dst.fileno(), 0o644)
            os.fsync(dst.fileno())
        # link() refuses an existing target, so a concurrent pin cannot be overwritten.
        os.link(temporary, path)
    except FileExistsError:
        raise Refused("the release trust file appeared concurrently; re-run the installer")
    finally:
        os.unlink(temporary)
    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
    return {"path": path, "changed": True}


def _require_root():
    if os.geteuid() != 0:
        raise Refused("install must run as root: it writes system paths and runs systemctl")


def run_install(args, log, runner=None, now_nanos=None):
    """Full product chain or ticketless in-place binary upgrade when already enrolled."""
    _require_root()
    upgrade_requested = getattr(args, "command", "install") == "upgrade" or \
        bool(getattr(args, "upgrade", False)) or not bool(getattr(args, "ticket_file", ""))
    if upgrade_requested and getattr(args, "ticket_file", "") and getattr(args, "command", "") == "upgrade":
        raise Refused("upgrade does not accept --ticket-file; use install for ticketed re-enrollment")
    if upgrade_requested:
        return run_upgrade(args, log, runner=runner, now_nanos=now_nanos)

    policy = load_policy(args.policy)
    if not getattr(args, "site", "") or not getattr(args, "name", ""):
        raise Refused("--site and --name are required when installing with --ticket-file")
    opts = {
        "state_dir": check_target_path(args.state_dir, "state directory"),
        "binary_path": check_target_path(args.binary_path, "agent binary path", AGENT_BINARY_NAME),
        "site": check_origin(args.site, "website origin"),
        "ticket_file": check_private_ticket(args.ticket_file),
        "site_ca_file": check_ca_file(args.ca_file, "website CA file") if args.ca_file else "",
        "node_api_origin": check_origin(args.node_api_origin, "node API origin") if args.node_api_origin else "",
        "node_api_ca_file": check_ca_file(args.node_api_ca_file, "node API CA file") if args.node_api_ca_file else "",
        "action_keys_file": check_ca_file(args.action_keys_file, "action keys file") if args.action_keys_file else "",
        "panel_origin": check_origin(args.panel_origin, "panel origin") if args.panel_origin else "",
        "panel_ca_file": check_ca_file(args.panel_ca_file, "panel CA file") if args.panel_ca_file else "",
        "name": check_display_name(args.name),
        "release_trust_file": getattr(args, "release_trust_file", DEFAULT_RELEASE_TRUST_PATH),
        "observe_only": getattr(args, "observe_only", False),
        "rebind_node": check_rebind_node(getattr(args, "rebind_node", "")),
    }
    if bool(opts["node_api_origin"]) != bool(opts["node_api_ca_file"]):
        raise Refused("the node API origin and its CA file must be set together")
    if bool(opts["panel_origin"]) != bool(opts["panel_ca_file"]):
        raise Refused("the panel origin and panel CA file must be set together")
    runner = runner or CommandRunner()
    if opts["observe_only"]:
        if not opts["node_api_origin"] or opts["panel_origin"] or opts["action_keys_file"]:
            raise Refused("observation-only mode needs the node API and excludes panel and action options")
        # An existing daemon keeps its old privileges until it exits. Never
        # replace the binary or treat systemctl start of that daemon as success.
        code, state = runner.run(["systemctl", "is-active", SERVICE_NAME])
        if (code, state.strip()) not in ((3, "inactive"), (4, "inactive"), (4, "unknown")):
            raise Refused("stop the existing Agent service and confirm it is inactive before observation-only installation")
    now = now_nanos if now_nanos is not None else time.time_ns()
    report = {"installed": False, "ready": False, "notes": [], "steps": {}}
    staged = download_and_verify(policy, args.distribution_url, args.layout, args.dist_ca_file,
                                 args.download_root, now, log)
    try:
        # Do not replace a binary or persist candidate trust over an unrelated
        # live Agent. An absent service is allowed only before installation.
        runner.service_identity(opts, allow_absent=True)
        report["steps"]["release_trust"] = persist_release_trust(policy, opts["release_trust_file"])
        installed_digest = install_binary(staged["binary_path"], opts["binary_path"], staged["binary_sha256"])
        report["steps"]["install_binary"] = {"path": opts["binary_path"], "sha256": installed_digest,
                                             "version": staged["result"]["version"],
                                             "module_digest": staged["result"]["module_digest"]}
        report["installed"] = True
    finally:
        shutil.rmtree(staged["staging"])
    _install_chain(opts, args, runner, report)
    print(json.dumps(report, sort_keys=True))
    return report


def _parse_rfc3339_nanos(value, what):
    text = _plain_string(value, what)
    match = TIME_RE.fullmatch(text)
    if not match:
        raise Refused("%s: invalid RFC3339 timestamp %r" % (what, value))
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise Refused("%s: invalid RFC3339 timestamp %r" % (what, value))
    return int(dt.astimezone(timezone.utc).timestamp()) * 1000000000


def load_release_trust(path):
    """Load the locally pinned release trust file (adsos4.release-trust.v1)."""
    if not os.path.isabs(path) or os.path.normpath(path) != path or path in _RESERVED_BASES:
        raise Refused("the release trust file must be a clean absolute path")
    if not os.path.lexists(path):
        raise Refused("pinned release trust file %s is missing; pass --policy explicitly" % path)
    info = os.lstat(path)
    if os.path.islink(path) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or \
            info.st_uid != os.geteuid() or (stat.S_IMODE(info.st_mode) & 0o022):
        raise Refused("the pinned release trust file is not a plain, owner-writable-only file; refusing")
    raw = _read_regular_file(path, MAX_POLICY_BYTES)
    trust = _strict_json(raw, "pinned release trust", MAX_POLICY_BYTES,
                         {"format", "environment", "threshold", "public_keys_spki_base64"})
    if trust.get("format") != RELEASE_TRUST_FORMAT:
        raise Refused("pinned release trust format mismatch")
    if trust.get("environment") not in ("development", "production"):
        raise Refused("pinned release trust environment is invalid")
    keys = trust.get("public_keys_spki_base64")
    if not isinstance(keys, list) or not 1 <= len(keys) <= 16:
        raise Refused("pinned release trust keys are invalid")
    threshold = _uint(trust.get("threshold"), "pinned release trust threshold", 32)
    if threshold < 1 or threshold > len(keys):
        raise Refused("pinned release trust threshold is invalid")
    for encoded in keys:
        _spki_public_key(encoded)
    return trust


def _default_upgrade_distribution_url(site, target_version):
    return site.rstrip("/") + "/downloads/cluster-agent/cluster-agent/" + target_version + "/"


def _resolve_upgrade_policy_and_url(args, enrolled):
    target_version = getattr(args, "version", "") or ""
    if target_version:
        target_version = _plain_string(target_version, "--version")
        if not VERSION_RE.fullmatch(target_version) or len(target_version) > 64:
            raise Refused("--version is not an acceptable 4.x version")
    policy_path = getattr(args, "policy", "") or ""
    dist_url = getattr(args, "distribution_url", "") or ""
    layout = getattr(args, "layout", "") or "object"
    if policy_path:
        policy = load_policy(policy_path)
        if target_version and policy["release_version"] != target_version:
            raise Refused("--version %r does not match pinned --policy release_version %r" %
                          (target_version, policy["release_version"]))
        if not dist_url:
            dist_url = _default_upgrade_distribution_url(enrolled["site"], policy["release_version"])
        return policy, dist_url, layout

    if not target_version:
        raise Refused("--policy or --version is required for upgrade")
    trust_path = getattr(args, "release_trust_file", DEFAULT_RELEASE_TRUST_PATH)
    trust = load_release_trust(trust_path)
    if not dist_url:
        dist_url = _default_upgrade_distribution_url(enrolled["site"], target_version)
    downloader = Downloader(dist_url, layout, getattr(args, "dist_ca_file", ""))
    with tempfile.TemporaryDirectory(prefix="adsos4-upg-policy-") as work:
        wire_path = os.path.join(work, "policy.json")
        downloader.fetch(POLICY_NAME, wire_path, MAX_POLICY_BYTES)
        wire_raw = _read_regular_file(wire_path, MAX_POLICY_BYTES)
    wire_policy = _strict_json(wire_raw, "upgrade policy.json", MAX_POLICY_BYTES, POLICY_KEYS)
    validate_policy(wire_policy)
    if wire_policy["release_version"] != target_version:
        raise Refused("distributed policy release_version %r does not match requested --version %r" %
                      (wire_policy["release_version"], target_version))
    if wire_policy["environment"] != trust["environment"] or \
            wire_policy["threshold"] != trust["threshold"] or \
            sorted(wire_policy["public_keys_spki_base64"]) != sorted(trust["public_keys_spki_base64"]):
        raise Refused("distributed policy trust keys/threshold/environment do not match locally pinned release-trust.json")
    return wire_policy, dist_url, layout


def run_upgrade(args, log, runner=None, now_nanos=None):
    """Ticketless in-place Agent binary & systemd unit upgrade for an already-enrolled node."""
    _require_root()
    now = now_nanos if now_nanos is not None else time.time_ns()
    if getattr(args, "rebind_node", ""):
        raise Refused("--rebind-node requires an enrollment ticket and cannot be used in ticketless upgrade")
    state_dir = check_target_path(args.state_dir, "state directory")
    binary_path = check_target_path(args.binary_path, "agent binary path", AGENT_BINARY_NAME)
    expected_site = check_origin(args.site, "website origin") if getattr(args, "site", "") else ""
    expected_name = check_display_name(args.name) if getattr(args, "name", "") else ""
    action_keys_file = check_ca_file(args.action_keys_file, "action keys file") if getattr(args, "action_keys_file", "") else ""
    panel_origin = check_origin(args.panel_origin, "panel origin") if getattr(args, "panel_origin", "") else ""
    panel_ca_file = check_ca_file(args.panel_ca_file, "panel CA file") if getattr(args, "panel_ca_file", "") else ""
    if bool(panel_origin) != bool(panel_ca_file):
        raise Refused("the panel origin and panel CA file must be set together")

    # Fail closed BEFORE any download or host write if node is not enrolled or mTLS cert is missing/expired.
    enrolled = verify_enrolled_node_identity(state_dir, now, expected_site=expected_site, expected_name=expected_name)
    policy, dist_url, layout = _resolve_upgrade_policy_and_url(args, enrolled)
    unit_defaults = _read_existing_unit_flags(getattr(args, "unit_path", "/etc/systemd/system/" + SERVICE_NAME))
    observe_only = bool(getattr(args, "observe_only", False)) or enrolled["observe_only"] or unit_defaults["observe_only"]
    if not action_keys_file and not enrolled["node_wire"]:
        action_keys_file = unit_defaults["action_keys_file"]
    if not panel_origin and unit_defaults["panel_origin"] and unit_defaults["panel_ca_file"]:
        panel_origin = unit_defaults["panel_origin"]
        panel_ca_file = unit_defaults["panel_ca_file"]
    if observe_only and (panel_origin or action_keys_file):
        raise Refused("observation-only mode excludes panel and action options")

    opts = {
        "state_dir": state_dir,
        "binary_path": binary_path,
        "site": enrolled["site"],
        "name": enrolled["name"],
        "node_api_origin": "",
        "node_api_ca_file": "",
        "action_keys_file": action_keys_file,
        "panel_origin": panel_origin,
        "panel_ca_file": panel_ca_file,
        "release_trust_file": getattr(args, "release_trust_file", DEFAULT_RELEASE_TRUST_PATH),
        "observe_only": observe_only,
    }
    runner = runner or CommandRunner()
    report = {
        "installed": False,
        "upgraded": False,
        "ready": False,
        "node_id": enrolled["node_id"],
        "registration_state": "registered",
        "notes": [],
        "steps": {
            "verify_enrolled_identity": {
                "node_id": enrolled["node_id"],
                "cluster_id": enrolled["cluster_id"],
                "fingerprint": enrolled["fingerprint"],
            }
        },
    }
    staged = download_and_verify(policy, dist_url, layout, getattr(args, "dist_ca_file", ""),
                                 args.download_root, now, log)
    try:
        before = runner.service_identity(opts, allow_absent=True)
        if before["active"] and getattr(args, "no_start", False):
            raise Refused("--no-start cannot upgrade a running Agent; the service was left running")
        report["steps"]["release_trust"] = persist_release_trust(policy, opts["release_trust_file"])
        installed_digest = install_binary(staged["binary_path"], opts["binary_path"], staged["binary_sha256"])
        report["steps"]["install_binary"] = {"path": opts["binary_path"], "sha256": installed_digest,
                                             "version": staged["result"]["version"],
                                             "module_digest": staged["result"]["module_digest"]}
        report["installed"] = True
    finally:
        shutil.rmtree(staged["staging"])
    _upgrade_chain(opts, args, runner, report, before, enrolled, now)
    print(json.dumps(report, sort_keys=True))
    return report


def _upgrade_chain(opts, args, runner, report, before, enrolled, now_nanos):
    """install-service -> restart/start -> status without requiring ticket/enroll/bootstrap."""

    def step(name, argv):
        code, output = runner.run(argv)
        report["steps"][name] = {"exit_code": code}
        if code != 0:
            raise Refused("%s failed (exit %d): %s" % (name, code, output.strip()[:2000]))
        return output

    step("install_service", install_service_argv(opts["binary_path"], opts))
    report["steps"]["install_service"] = {"service": SERVICE_NAME, "enabled": True, "started": False}
    if getattr(args, "no_start", False):
        report["upgraded"] = True
        report["notes"].append("the upgraded binary and unit were installed (--no-start); "
                               "ready stays false until a real start is observed")
        return
    expected = report["steps"]["install_binary"]["sha256"]
    if not isinstance(expected, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise Refused("verified binary digest is unavailable; refusing activation")
    activation = "restart" if before.get("active") else "start"
    step("systemctl_" + activation, ["systemctl", activation, SERVICE_NAME])
    code, active = runner.run(["systemctl", "is-active", SERVICE_NAME])
    report["steps"]["start"] = {"service": SERVICE_NAME, "systemctl_is_active": active.strip(),
                                "activation": activation, "started": False}
    if code != 0 or active.strip() != "active":
        report["notes"].append("the service did not reach active state; check journalctl -u %s; "
                               "no healthy state is claimed" % SERVICE_NAME)
        return
    running = runner.service_identity(opts)
    if not running["active"] or running["sha256"] != expected:
        raise Refused("the running Agent is not the verified binary; no upgrade success is claimed")
    report["steps"]["start"].update({"started": True, "running_sha256": running["sha256"],
                                     "pid": running["pid"]})
    status_output = step("status", status_argv(opts["binary_path"], opts))
    try:
        status = json.loads(status_output)
    except ValueError:
        raise Refused("post-upgrade adsos4-agent status did not return valid JSON")
    if status.get("registration_state") != "registered":
        raise Refused("post-upgrade node registration_state is %r, want 'registered'" % status.get("registration_state"))
    snap_node = (status.get("registration_snapshot") or {}).get("node_id", "")
    if snap_node != enrolled["node_id"]:
        raise Refused("post-upgrade node_id %r does not match enrolled seat %r" % (snap_node, enrolled["node_id"]))
    status_fp = status.get("fingerprint", "")
    if status_fp != enrolled["fingerprint"]:
        raise Refused("post-upgrade identity fingerprint %r does not match enrolled fingerprint %r" %
                      (status_fp, enrolled["fingerprint"]))
    target_version = report["steps"]["install_binary"]["version"]
    reported_version = status.get("agent_version", "")
    if reported_version != target_version:
        raise Refused("post-upgrade agent_version %r does not match target version %r" %
                      (reported_version, target_version))
    if status.get("mtls_cert_present") is not True:
        raise Refused("post-upgrade status reports mTLS certificate absent")
    cert_expires_at = status.get("cert_expires_at", "")
    exp_nanos = _parse_rfc3339_nanos(cert_expires_at, "status.cert_expires_at")
    if exp_nanos <= now_nanos:
        raise Refused("post-upgrade node mTLS certificate is expired")

    report["registration_state"] = "registered"
    report["node_id"] = snap_node
    report["fingerprint"] = status_fp
    report["seat_preserved"] = True
    report["agent_version"] = reported_version
    report["mtls_cert_present"] = True
    report["cert_expires_at"] = cert_expires_at
    report["nodewire_tls_hot_reload_supported"] = bool(status.get("nodewire_tls_hot_reload_supported", False))
    report["action_keys_loaded"] = bool(status.get("action_keys_loaded", False))
    report["systemd_active"] = True
    report["upgraded"] = True
    if opts.get("observe_only"):
        report["agent_started"] = True
        report["service_execution_enabled"] = False
        report["notes"].append("observation-only Agent upgraded in place; service execution is disabled")
    else:
        report["ready"] = True
    report["notes"].append("in-place Agent binary upgrade completed without re-enrollment; "
                           "verified target agent_version, preserved seat/fingerprint, valid mTLS cert, and systemd active")


def _install_chain(opts, args, runner, report):
    """enroll -> bootstrap -> install-service -> start -> status, in order, idempotent.

    Every step calls the verified adsos4-agent binary (or systemctl) with a
    fixed argv. A failure stops the chain with a clear diagnostic; nothing is
    deleted and the identity/seat is preserved for the next re-entry.
    """

    def step(name, argv):
        code, output = runner.run(argv)
        report["steps"][name] = {"exit_code": code}
        if code != 0:
            raise Refused("%s failed (exit %d): %s" % (name, code, output.strip()[:2000]))
        return output

    enroll_output = step("enroll", enroll_argv(opts["binary_path"], opts))
    try:
        enroll_result = json.loads(enroll_output)
    except ValueError:
        raise Refused("enroll did not return a JSON status")
    if enroll_result.get("registration_state") != "registered":
        raise Refused("the node is not registered after enroll (state %r); do not proceed on an idle or "
                      "pending registration" % enroll_result.get("registration_state"))
    report["steps"]["enroll"] = {"registration_state": enroll_result["registration_state"],
                                 "fingerprint": enroll_result.get("fingerprint", "")}
    # A running daemon holds the runtime state lock for its whole life, so
    # bootstrap of an upgraded node can only run after that daemon has stopped.
    current = runner.service_identity(opts, allow_absent=True)
    paused = False
    if current["active"]:
        if args.no_start:
            raise Refused("--no-start cannot upgrade a running Agent; the service was left running")
        step("systemctl_stop", ["systemctl", "stop", SERVICE_NAME])
        paused = True
        report["steps"]["pause"] = {"service": SERVICE_NAME, "stopped_pid": current["pid"],
                                    "stopped_sha256": current.get("sha256", "")}
    try:
        if paused and runner.service_identity(opts)["active"]:
            raise Refused("the running Agent did not stop; bootstrap was not attempted")
        _bootstrap_and_activate(opts, args, runner, report, step, enroll_result)
    finally:
        if paused and "systemctl_start" not in report["steps"] and \
                "systemctl_restart" not in report["steps"]:
            # The node was serving before this run; bring the unit back once
            # rather than leaving it offline. This is never reported as success.
            code, _ = runner.run(["systemctl", "start", SERVICE_NAME])
            report["steps"]["resume_after_incomplete_upgrade"] = {"exit_code": code}
            report["notes"].append("the upgrade did not complete; the Agent service was started again "
                                   "and no upgrade success is claimed")


def _bootstrap_and_activate(opts, args, runner, report, step, enroll_result):
    bootstrap_output = step("bootstrap", bootstrap_argv(opts["binary_path"], opts))
    try:
        bootstrap_result = json.loads(bootstrap_output)
    except ValueError:
        raise Refused("bootstrap did not return a JSON result")
    observe_only = opts.get("observe_only", False)
    foundation_pin = bool(opts["action_keys_file"] and opts["node_api_origin"])
    if observe_only and (bootstrap_result.get("observe_only") is not True or
                         bootstrap_result.get("node_api_saved") is not True or
                         bootstrap_result.get("material_version") != 0 or
                         bootstrap_result.get("material_unavailable") is not False or
                         not (bootstrap_result.get("certificate_saved") is True or
                              bootstrap_result.get("certificate_reused") is True)):
        raise Refused("Agent did not confirm observation-only credentials; service was not installed")
    report["steps"]["bootstrap"] = {"certificate_saved": bootstrap_result.get("certificate_saved", False),
                                    "material_version": bootstrap_result.get("material_version", 0),
                                    "material_unavailable": bootstrap_result.get("material_unavailable", False),
                                    "node_api_saved": bootstrap_result.get("node_api_saved", False),
                                    "action_keys_saved": bootstrap_result.get("action_keys_saved", False),
                                    "note": bootstrap_result.get("note", "")}
    if observe_only:
        report["observe_only"] = True
        report["service_execution_enabled"] = False
    if foundation_pin:
        if (bootstrap_result.get("material_unavailable") is not True or
                bootstrap_result.get("material_version") != 0 or
                bootstrap_result.get("node_api_saved") is not True or
                bootstrap_result.get("action_keys_saved") is not True or
                not (bootstrap_result.get("certificate_saved") is True or
                     bootstrap_result.get("certificate_reused") is True)):
            raise Refused("Agent did not confirm the foundation action-key pin and node API; service was not installed")
        report["foundation_action_key_pinned"] = True
        report["service_execution_enabled"] = True
    elif bootstrap_result.get("material_unavailable"):
        # Without an explicitly confirmed foundation pin, unavailable legacy
        # material remains NOT ready and must never start an execution daemon.
        report["notes"].append("bootstrap material is not published for this cluster yet; the certificate "
                               "is saved and the seat is kept, but the node is NOT ready and the service "
                               "was not started; re-run the installer after the website shows the node ready")
        report["registration_state"] = enroll_result["registration_state"]
        return
    step("install_service", install_service_argv(opts["binary_path"], opts))
    report["steps"]["install_service"] = {"service": SERVICE_NAME, "enabled": True, "started": False}
    if args.no_start:
        report["notes"].append("the service was installed and enabled but not started (--no-start); "
                               "ready stays false until a real start is observed")
        return
    expected = report["steps"]["install_binary"]["sha256"]
    if not isinstance(expected, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", expected):
        raise Refused("verified binary digest is unavailable; refusing activation")
    before = runner.service_identity(opts)
    activation = "restart" if before["active"] and before["sha256"] != expected else "start"
    step("systemctl_" + activation, ["systemctl", activation, SERVICE_NAME])
    code, active = runner.run(["systemctl", "is-active", SERVICE_NAME])
    report["steps"]["start"] = {"service": SERVICE_NAME, "systemctl_is_active": active.strip(),
                                "activation": activation, "started": False}
    if code != 0 or active.strip() != "active":
        report["notes"].append("the service did not reach active state; check journalctl -u %s; "
                               "no healthy state is claimed" % SERVICE_NAME)
        return
    running = runner.service_identity(opts)
    if not running["active"] or running["sha256"] != expected:
        raise Refused("the running Agent is not the verified binary; no upgrade success is claimed")
    report["steps"]["start"].update({"started": True, "running_sha256": running["sha256"],
                                     "pid": running["pid"]})
    report["notes"].append("the service unit is active; this says nothing about control-plane "
                           "connectivity or node health")
    status_output = step("status", status_argv(opts["binary_path"], opts))
    try:
        status = json.loads(status_output)
        report["registration_state"] = status.get("registration_state")
        report["node_id"] = (status.get("registration_snapshot") or {}).get("node_id", "")
    except ValueError:
        report["registration_state"] = "unknown"
    if observe_only:
        report["agent_started"] = True
        report["notes"].append("observation-only Agent active; service execution is disabled")
    else:
        report["ready"] = True
    report["notes"].append("installed and started is not verified health; domestic operation "
                           "acceptance is a separate step")


def _paths_overlap(base, candidate):
    """Return True if candidate is equal to or inside base (after resolving symlinks)."""
    try:
        real_base = os.path.realpath(base)
        real_candidate = os.path.realpath(candidate)
        return os.path.commonpath([real_base, real_candidate]) == real_base
    except ValueError:
        return False


def _unlink_leaf_if_present(path, retain_root):
    if _paths_overlap(retain_root, path) or _paths_overlap(path, retain_root):
        raise Refused("refusing to touch path overlapping --retain-root: %s" % path)
    if not os.path.lexists(path):
        return False
    info = os.lstat(path)
    if stat.S_ISDIR(info.st_mode):
        raise Refused("refusing to unlink directory %s" % path)
    os.unlink(path)
    return True


def run_uninstall(args, log, runner=None):
    """Uninstall the Agent cleanly, preserving --retain-root (supports --dry-run, --force, --purge-state)."""
    state_dir = check_target_path(args.state_dir, "state directory")
    binary_path = check_target_path(args.binary_path, "agent binary path", AGENT_BINARY_NAME)
    unit_path = check_target_path(args.unit_path, "systemd unit path", SERVICE_NAME)
    release_trust_file = check_target_path(args.release_trust_file, "release trust file")
    retain_root = check_target_path(args.retain_root, "retain root")

    if args.purge_state and (_paths_overlap(state_dir, retain_root) or _paths_overlap(retain_root, state_dir)):
        raise Refused("--purge-state cannot remove --retain-root or a parent containing it")

    dry_run = bool(getattr(args, "dry_run", False))
    force = bool(getattr(args, "force", False))
    purge_state = bool(getattr(args, "purge_state", False))

    if not dry_run:
        _require_root()

    runner = runner or CommandRunner(dry_run=dry_run)
    report = {
        "command": "uninstall",
        "dry_run": dry_run,
        "force": force,
        "purge_state": purge_state,
        "uninstalled": False,
        "retain_root": retain_root,
        "retain_root_preserved": True,
        "paths": {
            "state_dir": state_dir,
            "binary_path": binary_path,
            "unit_path": unit_path,
            "release_trust_file": release_trust_file,
            "retain_root": retain_root,
        },
        "planned_actions": [],
        "steps": {},
        "notes": [],
    }

    agent_argv = [binary_path, "uninstall", "--state-dir", state_dir]
    if force:
        report["steps"]["agent_uninstall"] = {"skipped": True, "reason": "force"}
        report["notes"].append("--force bypassed adsos4-agent uninstall node.leave confirmation")
    elif dry_run:
        report["planned_actions"].append({"step": "agent_uninstall", "argv": agent_argv})
        report["steps"]["agent_uninstall"] = {"dry_run": True, "argv": agent_argv}
    else:
        if os.path.islink(binary_path) or not os.path.isfile(binary_path) or not os.path.isdir(state_dir):
            raise Refused("agent binary or state directory is missing; pass --force to clean up without node.leave confirmation")
        code, output = runner.run(agent_argv)
        report["steps"]["agent_uninstall"] = {"exit_code": code, "argv": agent_argv}
        if code != 0:
            raise Refused("agent uninstall refused (exit %d): %s" % (code, output.strip()[:2000]))

    disable_argv = ["systemctl", "disable", "--now", SERVICE_NAME]
    if dry_run:
        report["planned_actions"].append({"step": "systemctl_disable", "argv": disable_argv})
        report["steps"]["systemctl_disable"] = {"dry_run": True, "argv": disable_argv}
    else:
        unit_existed = os.path.lexists(unit_path)
        code, output = runner.run(disable_argv)
        report["steps"]["systemctl_disable"] = {"exit_code": code, "argv": disable_argv}
        if code != 0 and unit_existed and not force:
            raise Refused("systemctl disable --now %s failed (exit %d): %s" %
                          (SERVICE_NAME, code, output.strip()[:2000]))

    unit_removed = False
    for step_name, target in (
        ("remove_unit", unit_path),
        ("remove_binary", binary_path),
        ("remove_release_trust", release_trust_file),
    ):
        if _paths_overlap(retain_root, target) or _paths_overlap(target, retain_root):
            raise Refused("refusing to touch path overlapping --retain-root: %s" % target)
        exists = os.path.lexists(target)
        if dry_run:
            report["planned_actions"].append({"step": step_name, "path": target, "exists": exists})
            report["steps"][step_name] = {"dry_run": True, "path": target, "would_remove": exists}
        else:
            removed = _unlink_leaf_if_present(target, retain_root)
            report["steps"][step_name] = {"removed": removed, "absent": not removed, "path": target}
            if step_name == "remove_unit":
                unit_removed = removed

    reload_argv = ["systemctl", "daemon-reload"]
    if dry_run:
        report["planned_actions"].append({"step": "systemctl_daemon_reload", "argv": reload_argv})
        report["steps"]["systemctl_daemon_reload"] = {"dry_run": True, "argv": reload_argv}
    elif unit_removed:
        code, output = runner.run(reload_argv)
        report["steps"]["systemctl_daemon_reload"] = {"exit_code": code, "argv": reload_argv}
        if code != 0 and not force:
            raise Refused("systemctl daemon-reload failed (exit %d): %s" % (code, output.strip()[:2000]))

    if purge_state:
        if _paths_overlap(state_dir, retain_root) or _paths_overlap(retain_root, state_dir):
            raise Refused("--purge-state cannot remove --retain-root or a parent containing it")
        if dry_run:
            exists = os.path.islink(state_dir) or os.path.isdir(state_dir) or os.path.lexists(state_dir)
            report["planned_actions"].append({"step": "purge_state", "path": state_dir, "exists": exists})
            report["steps"]["purge_state"] = {"dry_run": True, "path": state_dir, "would_remove": exists}
        else:
            removed_state = False
            if os.path.islink(state_dir):
                os.unlink(state_dir)
                removed_state = True
            elif os.path.isdir(state_dir):
                shutil.rmtree(state_dir)
                removed_state = True
            elif os.path.lexists(state_dir):
                os.unlink(state_dir)
                removed_state = True
            report["steps"]["purge_state"] = {"removed": removed_state, "path": state_dir}
    else:
        report["steps"]["purge_state"] = {"removed": False, "preserved": True, "path": state_dir}
        report["notes"].append("state directory preserved (pass --purge-state to remove %s)" % state_dir)

    report["uninstalled"] = not dry_run
    log("uninstall %s (force=%s purge_state=%s dry_run=%s)" %
        ("planned" if dry_run else "completed", force, purge_state, dry_run))
    print(json.dumps(report, sort_keys=True))
    return report


def run_verify(args, log, now_nanos=None):
    """Download and fully verify only; no install, no host operations, no root needed."""
    policy = load_policy(args.policy)
    now = now_nanos if now_nanos is not None else time.time_ns()
    staged = download_and_verify(policy, args.distribution_url, args.layout, args.ca_file,
                                 args.download_dir, now, log)
    shutil.rmtree(staged["staging"])
    verified = staged["result"]
    verified["installation_performed"] = False
    print(json.dumps(verified, sort_keys=True))
    return 0


def _log(message):
    print(message, file=sys.stderr)


def build_parser():
    parser = argparse.ArgumentParser(prog="adsos4_agent_install", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    install = commands.add_parser("install", help="download, verify, install the Agent and complete enrollment (or upgrade in place when already enrolled)")
    install.add_argument("--policy", required=True, help="operator trust policy JSON (pinned key + expected digest/version/serial/environment)")
    install.add_argument("--distribution-url", required=True, help="authorized https distribution base URL (release key base)")
    install.add_argument("--layout", required=True, choices=("object", "github"), help="distribution layout: R2/S3 object keys or GitHub release assets")
    install.add_argument("--dist-ca-file", default="", help="explicit CA PEM for the distribution origin (default: system roots)")
    install.add_argument("--site", default="", help="website HTTPS origin (required for initial enrollment)")
    install.add_argument("--ticket-file", default="", help="private 0600 enrollment ticket file (required unless node is already enrolled)")
    install.add_argument("--name", default="", help="node display name (1..64 chars; required for initial enrollment)")
    install.add_argument("--upgrade", action="store_true", help="in-place binary upgrade using existing enrolled node identity without --ticket-file")
    install.add_argument("--ca-file", default="", help="explicit website server CA PEM (optional)")
    install.add_argument("--node-api-origin", default="", help="node mTLS API https origin (optional, explicit only)")
    install.add_argument("--node-api-ca-file", default="", help="node mTLS API server CA PEM (with --node-api-origin)")
    install.add_argument("--action-keys-file", default="", help="manual compatibility mode: action keys PEM (default: node-wire mode)")
    install.add_argument("--observe-only", action="store_true", help="enroll and report to the node API without legacy execution")
    install.add_argument("--rebind-node", default="", help="explicitly rebind this machine to an existing node of the same account (reinstall)")
    install.add_argument("--panel-origin", default="", help="cluster-panel HTTPS origin (optional)")
    install.add_argument("--panel-ca-file", default="", help="cluster-panel CA PEM (with --panel-origin)")
    install.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help="fresh 4.0 agent state directory")
    install.add_argument("--binary-path", default=DEFAULT_BINARY_PATH, help="where the verified agent binary is installed")
    install.add_argument("--download-root", default=DEFAULT_DOWNLOAD_ROOT, help="0700 staging root for downloads")
    install.add_argument("--release-trust-file", default=DEFAULT_RELEASE_TRUST_PATH,
                         help="where the verified release public keys are pinned for later Agent candidate checks")
    install.add_argument("--no-start", action="store_true", help="install and enable the unit but do not start it")

    upgrade = commands.add_parser("upgrade", help="ticketless in-place Agent binary upgrade for an already-enrolled node")
    upgrade.add_argument("--version", default="", help="target cluster-agent release version (e.g. 4.0.1)")
    upgrade.add_argument("--policy", default="", help="operator trust policy JSON (optional when --version and pinned release-trust.json are used)")
    upgrade.add_argument("--distribution-url", default="", help="authorized https distribution base URL (optional when --version and saved site are used)")
    upgrade.add_argument("--layout", default="object", choices=("object", "github"), help="distribution layout: R2/S3 object keys or GitHub release assets")
    upgrade.add_argument("--dist-ca-file", default="", help="explicit CA PEM for the distribution origin (default: system roots)")
    upgrade.add_argument("--site", default="", help="optional website HTTPS origin check against registration.json")
    upgrade.add_argument("--name", default="", help="optional node display name check against registration.json")
    upgrade.add_argument("--action-keys-file", default="", help="manual compatibility mode: action keys PEM")
    upgrade.add_argument("--observe-only", action="store_true", help="preserve observation-only systemd mode")
    upgrade.add_argument("--panel-origin", default="", help="cluster-panel HTTPS origin (optional)")
    upgrade.add_argument("--panel-ca-file", default="", help="cluster-panel CA PEM (with --panel-origin)")
    upgrade.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help="existing 4.0 agent state directory")
    upgrade.add_argument("--binary-path", default=DEFAULT_BINARY_PATH, help="where the verified agent binary is installed")
    upgrade.add_argument("--download-root", default=DEFAULT_DOWNLOAD_ROOT, help="0700 staging root for downloads")
    upgrade.add_argument("--release-trust-file", default=DEFAULT_RELEASE_TRUST_PATH,
                         help="where the verified release public keys are pinned for later Agent candidate checks")
    upgrade.add_argument("--no-start", action="store_true", help="install and enable the unit but do not start/restart it")

    verify = commands.add_parser("verify-candidate", help="download and fully verify a candidate only; no install")
    verify.add_argument("--policy", required=True)
    verify.add_argument("--distribution-url", required=True)
    verify.add_argument("--layout", required=True, choices=("object", "github"))
    verify.add_argument("--ca-file", default="", help="explicit CA PEM for the distribution origin")
    verify.add_argument("--download-dir", required=True, help="0700 staging root; a fresh subdirectory is created per run")

    uninstall = commands.add_parser("uninstall", help="uninstall the Agent cleanly while preserving retained data")
    uninstall.add_argument("--state-dir", default=DEFAULT_STATE_DIR, help="Agent state directory")
    uninstall.add_argument("--binary-path", default=DEFAULT_BINARY_PATH, help="installed Agent binary path")
    uninstall.add_argument("--unit-path", default=DEFAULT_UNIT_PATH, help="systemd unit file path")
    uninstall.add_argument("--release-trust-file", default=DEFAULT_RELEASE_TRUST_PATH, help="pinned release trust file path")
    uninstall.add_argument("--retain-root", default=DEFAULT_RETAIN_ROOT, help="retained data root (never deleted or touched)")
    uninstall.add_argument("--dry-run", action="store_true", help="print JSON uninstall plan without mutating the host")
    uninstall.add_argument("--force", action="store_true", help="skip adsos4-agent uninstall node.leave confirmation")
    uninstall.add_argument("--purge-state", action="store_true", help="delete --state-dir after uninstall (never touches --retain-root)")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "install":
            run_install(args, _log)
            return 0
        if args.command == "upgrade":
            run_upgrade(args, _log)
            return 0
        if args.command == "uninstall":
            run_uninstall(args, _log)
            return 0
        return run_verify(args, _log)
    except Refused as exc:
        print("REFUSED: %s" % exc, file=sys.stderr)
        return 2
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("FAILED: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
