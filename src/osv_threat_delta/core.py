from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import fcntl
import hashlib
import json
import os
import re
import socket
import stat as stat_module
from pathlib import Path
from time import monotonic
from typing import Any, Callable, ContextManager, Dict, Iterator, Mapping, Sequence, Tuple
from urllib import error, request
from urllib.parse import quote

from .filesystem import atomic_write_text, ensure_private_directory
from .network import PinnedPublicHTTPSHandler


THREAT_DELTA_VERSION = "osv-threat-delta-v2"
SUPPORTED_PREVIOUS_VERSIONS = frozenset(
    ("osv-threat-delta-v1", THREAT_DELTA_VERSION)
)
OSV_ENDPOINT = "https://api.osv.dev/v1/querybatch"
OSV_VULN_ENDPOINT = "https://api.osv.dev/v1/vulns/"
MAX_LOCK_BYTES = 2_000_000
MAX_PACKAGES = 1_024
MAX_REQUEST_BYTES = 1_000_000
MAX_RESPONSE_BYTES = 8_000_000
MAX_HYDRATED_VULNS = 1_024
MAX_HYDRATED_BYTES = 64_000_000
MAX_HYDRATION_SECONDS = 120.0
MAX_REPORT_BYTES = 32_000_000
MAX_SUMMARY_CHARACTERS = 2_000
MAX_ALIASES = 64
MAX_FIX_VERSIONS = 64
_PACKAGE_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)"
    r"(?:\[[A-Za-z0-9][A-Za-z0-9._-]*(?:,[A-Za-z0-9][A-Za-z0-9._-]*)*\])?=="
    r"([A-Za-z0-9](?:[A-Za-z0-9.!+_-]*[A-Za-z0-9])?)\s+\\$"
)
_HASH_LINE_RE = re.compile(r"^\s+--hash=sha256:([0-9a-f]{64})(?:\s+\\)?$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_AUTHORITY = {
    "remediation_allowed": False,
    "installation_allowed": False,
    "quarantine_allowed": False,
    "deployment_allowed": False,
    "publication_allowed": False,
    "security_assurance_granted": False,
}
_BOUNDARY = (
    "OSV findings for the exact pinned lock at one observation time; not runtime exposure, "
    "vulnerability absence, exploitability, containment, or remediation authority"
)


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: str
    hashes: Tuple[str, ...]

    def as_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "version": self.version, "hashes": list(self.hashes)}


class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise error.HTTPError(req.full_url, code, "OSV redirects are denied", headers, fp)


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _canonical_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _absolute_lexical_path(path: Path | str) -> Path:
    return Path(os.path.abspath(os.path.expanduser(str(path))))


def _assert_outside_git_worktrees(path: Path) -> None:
    lexical = _absolute_lexical_path(path)
    resolved = lexical.resolve(strict=False)
    for candidate in (lexical, resolved):
        for ancestor in (candidate, *candidate.parents):
            marker = ancestor / ".git"
            if marker.exists() or marker.is_symlink():
                raise ValueError(
                    "threat runtime state must remain outside every Git worktree"
                )


def _open_directory_no_symlinks(path: Path, *, create: bool) -> int:
    target = _absolute_lexical_path(path)
    required = ("O_DIRECTORY", "O_NOFOLLOW")
    missing = tuple(name for name in required if not hasattr(os, name))
    if missing:
        raise OSError(f"safe state access requires {', '.join(missing)}")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    descriptor = os.open(target.anchor, flags)
    try:
        for part in target.parts[1:]:
            try:
                next_descriptor = os.open(part, flags, dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, mode=0o700, dir_fd=descriptor)
                next_descriptor = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        if create:
            os.fchmod(descriptor, 0o700)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read_file_no_symlinks(path: Path, *, maximum: int, label: str) -> bytes:
    target = _absolute_lexical_path(path)
    parent_fd = _open_directory_no_symlinks(target.parent, create=False)
    file_fd = -1
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        try:
            file_fd = os.open(target.name, flags, dir_fd=parent_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"{label} must not be a symlink") from exc
            raise
        if not stat_module.S_ISREG(os.fstat(file_fd).st_mode):
            raise ValueError(f"{label} is not a regular file")
        with os.fdopen(file_fd, "rb") as handle:
            file_fd = -1
            raw = handle.read(maximum + 1)
        if len(raw) > maximum:
            raise ValueError(f"{label} exceeds the bounded size limit")
        return raw
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        os.close(parent_fd)


def _strict_json_loads(raw: bytes, label: str) -> Any:
    def reject_duplicates(pairs: Sequence[Tuple[str, Any]]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"{label} contains duplicate key {key!r}")
            result[key] = value
        return result

    try:
        return json.loads(raw, object_pairs_hook=reject_duplicates)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise ValueError(f"{label} is not valid UTF-8 JSON") from exc


@contextmanager
def _state_lock(state_dir: Path, *, exclusive: bool) -> Iterator[None]:
    directory_fd = _open_directory_no_symlinks(
        state_dir.resolve(strict=False), create=exclusive
    )
    lock_fd = -1
    try:
        flags = os.O_NOFOLLOW
        if exclusive:
            flags |= os.O_RDWR | os.O_CREAT
        else:
            flags |= os.O_RDONLY
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        lock_fd = os.open(".threat-delta.lock", flags, 0o600, dir_fd=directory_fd)
        if exclusive:
            os.fchmod(lock_fd, 0o600)
        try:
            mode = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
            fcntl.flock(lock_fd, mode | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ValueError("threat runtime state is busy") from exc
        yield
    finally:
        if lock_fd >= 0:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
        os.close(directory_fd)


def _exclusive_state_lock(state_dir: Path) -> ContextManager[None]:
    return _state_lock(state_dir, exclusive=True)


def _shared_state_lock(state_dir: Path) -> ContextManager[None]:
    return _state_lock(state_dir, exclusive=False)


def _normalized_timestamp(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty timestamp")
    candidate = value.strip()
    parsed_value = candidate[:-1] + "+00:00" if candidate.endswith("Z") else candidate
    try:
        parsed = datetime.fromisoformat(parsed_value)
    except ValueError as exc:
        raise ValueError(f"{label} must be ISO-8601") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"{label} must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_requirements_lock(path: Path) -> Tuple[Tuple[LockedPackage, ...], str]:
    lexical_path = _absolute_lexical_path(path)
    # macOS exposes trusted system aliases such as /var -> /private/var. Resolve
    # the existing parent, but retain and open the final lockfile leaf with
    # O_NOFOLLOW so a symlinked requirements.lock is still rejected.
    safe_path = lexical_path.parent.resolve(strict=True) / lexical_path.name
    raw = _read_file_no_symlinks(
        safe_path,
        maximum=MAX_LOCK_BYTES,
        label="requirements lock",
    )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("requirements lock must be UTF-8") from exc

    packages: list[LockedPackage] = []
    pending: tuple[str, str, list[str]] | None = None
    seen: set[str] = set()
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        package_match = _PACKAGE_RE.fullmatch(line)
        hash_match = _HASH_LINE_RE.fullmatch(line)
        if pending is None and package_match:
            pending = (
                _canonical_name(package_match.group(1)),
                package_match.group(2),
                [],
            )
            continue
        if pending is not None and hash_match:
            name, version, hashes = pending
            digest = hash_match.group(1)
            if digest in hashes:
                raise ValueError(
                    f"requirements lock contains duplicate hash for package {name}"
                )
            hashes.append(digest)
            if not line.rstrip().endswith("\\"):
                if name in seen:
                    raise ValueError(
                        f"requirements lock contains duplicate package {name}"
                    )
                seen.add(name)
                packages.append(
                    LockedPackage(name=name, version=version, hashes=tuple(hashes))
                )
                pending = None
            continue
        raise ValueError(f"requirements lock line {line_number} is outside the bounded grammar")
    if pending is not None:
        raise ValueError("requirements lock ends before the package hash")
    if not packages:
        raise ValueError("requirements lock contains no packages")
    if len(packages) > MAX_PACKAGES:
        raise ValueError("requirements lock exceeds the bounded package limit")
    return tuple(sorted(packages, key=lambda item: item.name)), _sha256(raw)


def build_osv_request(packages: Sequence[LockedPackage]) -> bytes:
    body = _canonical_json(
        {
            "queries": [
                {
                    "package": {"ecosystem": "PyPI", "name": package.name},
                    "version": package.version,
                }
                for package in packages
            ]
        }
    )
    if len(body) > MAX_REQUEST_BYTES:
        raise ValueError("OSV request exceeds the bounded size limit")
    return body


def _default_opener(resolver: Callable[..., Any]) -> Any:
    return request.build_opener(
        request.ProxyHandler({}),
        _NoRedirect(),
        PinnedPublicHTTPSHandler(resolver, error_prefix="osv_endpoint"),
    )


def fetch_osv_batch(
    request_body: bytes,
    *,
    opener: Any | None = None,
    resolver: Callable[..., Any] = socket.getaddrinfo,
    timeout_seconds: float = 30.0,
) -> bytes:
    active_opener = opener or _default_opener(resolver)
    req = request.Request(
        OSV_ENDPOINT,
        data=request_body,
        method="POST",
        headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Content-Type": "application/json",
            "User-Agent": "osv-threat-delta/0.2.0",
        },
    )
    with active_opener.open(req, timeout=timeout_seconds) as response:
        status = getattr(response, "status", None)
        if status is None:
            status = response.getcode()
        if status != 200:
            raise ValueError(f"OSV returned HTTP {status}")
        if response.geturl() != OSV_ENDPOINT:
            raise ValueError("OSV response URL differs from the pinned endpoint")
        content_type = response.headers.get_content_type()
        if content_type != "application/json":
            raise ValueError("OSV response content type is not application/json")
        content_encoding = response.headers.get("Content-Encoding", "identity").lower()
        if content_encoding != "identity":
            raise ValueError("OSV response content encoding is not identity")
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            try:
                parsed_content_length = int(content_length)
            except ValueError as exc:
                raise ValueError("OSV response Content-Length is invalid") from exc
            if parsed_content_length < 0:
                raise ValueError("OSV response Content-Length is invalid")
            if parsed_content_length > MAX_RESPONSE_BYTES:
                raise ValueError("OSV response exceeds the bounded size limit")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("OSV response exceeds the bounded size limit")
    return raw


def _validated_vulnerability_id(value: Any) -> str:
    vulnerability_id = _bounded_string(value, "OSV id", maximum=128)
    if ".." in vulnerability_id or not _ID_RE.fullmatch(vulnerability_id):
        raise ValueError("OSV id has an invalid identifier")
    encoded = quote(vulnerability_id, safe="._:-")
    if encoded != vulnerability_id:
        raise ValueError("OSV id is not path-safe")
    return vulnerability_id


def fetch_osv_vulnerability(
    vulnerability_id: str,
    *,
    opener: Any | None = None,
    resolver: Callable[..., Any] = socket.getaddrinfo,
    timeout_seconds: float = 30.0,
) -> bytes:
    requested_id = _validated_vulnerability_id(vulnerability_id)
    endpoint = f"{OSV_VULN_ENDPOINT}{requested_id}"
    active_opener = opener or _default_opener(resolver)
    req = request.Request(
        endpoint,
        method="GET",
        headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "User-Agent": "osv-threat-delta/0.2.0",
        },
    )
    with active_opener.open(req, timeout=timeout_seconds) as response:
        status = getattr(response, "status", None)
        if status is None:
            status = response.getcode()
        if status != 200:
            raise ValueError(f"OSV returned HTTP {status} for {requested_id}")
        if response.geturl() != endpoint:
            raise ValueError("OSV response URL differs from the pinned vulnerability endpoint")
        if response.headers.get_content_type() != "application/json":
            raise ValueError("OSV response content type is not application/json")
        content_encoding = response.headers.get("Content-Encoding", "identity").lower()
        if content_encoding != "identity":
            raise ValueError("OSV response content encoding is not identity")
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            try:
                parsed_content_length = int(content_length)
            except ValueError as exc:
                raise ValueError("OSV response Content-Length is invalid") from exc
            if parsed_content_length < 0 or parsed_content_length > MAX_RESPONSE_BYTES:
                raise ValueError("OSV response exceeds the bounded size limit")
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("OSV response exceeds the bounded size limit")
    payload = _strict_json_loads(raw, f"OSV vulnerability {requested_id}")
    if not isinstance(payload, Mapping):
        raise ValueError("OSV vulnerability response must be an object")
    if payload.get("id") != requested_id:
        raise ValueError("OSV vulnerability response id differs from the requested id")
    return raw


def _batch_payload(raw: bytes, package_count: int) -> Mapping[str, Any]:
    payload = _strict_json_loads(raw, "OSV response")
    if not isinstance(payload, Mapping):
        raise ValueError("OSV response must be an object")
    results = payload.get("results")
    if not isinstance(results, list) or len(results) != package_count:
        raise ValueError("OSV result count differs from the lock package count")
    for result in results:
        if not isinstance(result, Mapping):
            raise ValueError("OSV result entry must be an object")
        if result.get("next_page_token") not in (None, ""):
            raise ValueError("OSV result contains an unconsumed next_page_token")
    return payload


def _hydration_ids(raw: bytes, packages: Sequence[LockedPackage]) -> Tuple[str, ...]:
    payload = _batch_payload(raw, len(packages))
    identifiers: set[str] = set()
    for result in payload["results"]:
        vulnerabilities = result.get("vulns", [])
        if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 512:
            raise ValueError("OSV vulnerabilities must be a bounded list")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, Mapping):
                raise ValueError("OSV vulnerability must be an object")
            vulnerability_id = _validated_vulnerability_id(vulnerability.get("id"))
            # Production querybatch stubs currently contain only id and modified.
            # Optional detail fields may be absent from a genuine full record, so
            # classify the known stub shape rather than refetching valid records.
            if "affected" not in vulnerability:
                identifiers.add(vulnerability_id)
                if len(identifiers) > MAX_HYDRATED_VULNS:
                    raise ValueError("OSV hydration set exceeds the bounded limit")
    return tuple(sorted(identifiers))


def _merge_hydrated_response(
    raw: bytes,
    packages: Sequence[LockedPackage],
    hydrated: Mapping[str, bytes],
) -> bytes:
    payload = _batch_payload(raw, len(packages))
    decoded: Dict[str, Mapping[str, Any]] = {}
    for vulnerability_id, hydrated_raw in hydrated.items():
        safe_id = _validated_vulnerability_id(vulnerability_id)
        record = _strict_json_loads(hydrated_raw, f"OSV vulnerability {safe_id}")
        if not isinstance(record, Mapping) or record.get("id") != safe_id:
            raise ValueError("OSV vulnerability response id differs from the requested id")
        decoded[safe_id] = record

    merged_results = []
    used: set[str] = set()
    for result in payload["results"]:
        merged_result = dict(result)
        merged_vulnerabilities = []
        for vulnerability in result.get("vulns", []):
            vulnerability_id = _validated_vulnerability_id(vulnerability.get("id"))
            if vulnerability_id in decoded:
                full = dict(vulnerability)
                full.update(decoded[vulnerability_id])
                merged_vulnerabilities.append(full)
                used.add(vulnerability_id)
            else:
                merged_vulnerabilities.append(dict(vulnerability))
        merged_result["vulns"] = merged_vulnerabilities
        merged_result.pop("next_page_token", None)
        merged_results.append(merged_result)
    if used != set(decoded):
        raise ValueError("hydrated OSV evidence is not bound to a batch finding")
    merged_payload = dict(payload)
    merged_payload["results"] = merged_results
    return _canonical_json(merged_payload)


def _bounded_string(value: Any, label: str, *, maximum: int) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum:
        raise ValueError(f"{label} must be a non-empty bounded string")
    return value


def _optional_timestamp(value: Any, label: str) -> str:
    if value in (None, ""):
        return ""
    return _normalized_timestamp(_bounded_string(value, label, maximum=64), label)


def _normalize_string_list(value: Any, label: str, *, maximum: int) -> Tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > maximum:
        raise ValueError(f"{label} must be a bounded list")
    result = []
    for index, item in enumerate(value):
        text = _bounded_string(item, f"{label}[{index}]", maximum=256)
        if not _ID_RE.fullmatch(text):
            raise ValueError(f"{label}[{index}] has an invalid identifier")
        result.append(text)
    return tuple(sorted(set(result)))


def _fix_versions(vulnerability: Mapping[str, Any], package: LockedPackage) -> Tuple[str, ...]:
    fixes: set[str] = set()
    affected_rows = vulnerability.get("affected", [])
    if not isinstance(affected_rows, list) or len(affected_rows) > 4_096:
        raise ValueError("OSV affected must be a bounded list")
    for affected in affected_rows:
        if not isinstance(affected, Mapping):
            raise ValueError("OSV affected entry must be an object")
        package_row = affected.get("package", {})
        if not isinstance(package_row, Mapping):
            raise ValueError("OSV affected package must be an object")
        if package_row.get("ecosystem") != "PyPI":
            continue
        if _canonical_name(str(package_row.get("name", ""))) != package.name:
            continue
        ranges = affected.get("ranges", [])
        if not isinstance(ranges, list) or len(ranges) > 1_024:
            raise ValueError("OSV affected ranges must be a bounded list")
        for range_row in ranges:
            if not isinstance(range_row, Mapping):
                raise ValueError("OSV range entry must be an object")
            range_type = range_row.get("type")
            if range_type not in (None, "ECOSYSTEM", "SEMVER"):
                continue
            events = range_row.get("events", [])
            if not isinstance(events, list) or len(events) > 4_096:
                raise ValueError("OSV range events must be a bounded list")
            for event in events:
                if not isinstance(event, Mapping):
                    raise ValueError("OSV range event must be an object")
                fixed = event.get("fixed")
                if fixed is not None:
                    fixes.add(_bounded_string(fixed, "OSV fixed version", maximum=128))
                    if len(fixes) > MAX_FIX_VERSIONS:
                        raise ValueError("OSV fix versions exceed the bounded limit")
    return tuple(sorted(fixes))


def normalize_osv_response(
    raw: bytes, packages: Sequence[LockedPackage]
) -> Tuple[Dict[str, Any], ...]:
    payload = _batch_payload(raw, len(packages))
    results = payload["results"]

    findings: list[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for package, result in zip(packages, results):
        if not isinstance(result, Mapping):
            raise ValueError("OSV result entry must be an object")
        vulnerabilities = result.get("vulns", [])
        if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 512:
            raise ValueError("OSV vulnerabilities must be a bounded list")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, Mapping):
                raise ValueError("OSV vulnerability must be an object")
            vulnerability_id = _validated_vulnerability_id(vulnerability.get("id"))
            key = (package.name, vulnerability_id)
            if key in seen:
                raise ValueError("OSV response contains a duplicate package finding")
            seen.add(key)
            summary = vulnerability.get("summary", "")
            if summary:
                summary = _bounded_string(
                    summary, "OSV summary", maximum=MAX_SUMMARY_CHARACTERS
                )
            finding: Dict[str, Any] = {
                "package": package.name,
                "version": package.version,
                "id": vulnerability_id,
                "aliases": list(
                    _normalize_string_list(
                        vulnerability.get("aliases"),
                        "OSV aliases",
                        maximum=MAX_ALIASES,
                    )
                ),
                "published": _optional_timestamp(
                    vulnerability.get("published"), "OSV published"
                ),
                "modified": _optional_timestamp(
                    vulnerability.get("modified"), "OSV modified"
                ),
                "withdrawn": _optional_timestamp(
                    vulnerability.get("withdrawn"), "OSV withdrawn"
                ),
                "summary": summary,
                "fix_versions": list(_fix_versions(vulnerability, package)),
                "malicious_package": vulnerability_id.startswith("MAL-"),
            }
            finding["finding_sha256"] = _sha256(_canonical_json(finding))
            findings.append(finding)
    return tuple(sorted(findings, key=lambda item: (item["package"], item["id"])))


def _package_delta(
    current_packages: Sequence[LockedPackage],
    previous: Mapping[str, Any] | None,
) -> Dict[str, Any]:
    current = {package.name: package.version for package in current_packages}
    if previous is None:
        return {
            "added": [
                {"name": name, "version": current[name]} for name in sorted(current)
            ],
            "upgraded": [],
            "removed": [],
            "complete": True,
        }
    inventory = previous.get("inventory")
    rows = inventory.get("packages") if isinstance(inventory, Mapping) else None
    if not isinstance(rows, list):
        return {"added": [], "upgraded": [], "removed": [], "complete": False}
    old: Dict[str, str] = {}
    for row in rows:
        if not isinstance(row, Mapping):
            raise ValueError("previous threat report package inventory is invalid")
        name = row.get("name")
        version = row.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or name in old:
            raise ValueError("previous threat report package inventory is invalid")
        old[name] = version
    return {
        "added": [
            {"name": name, "version": current[name]}
            for name in sorted(current.keys() - old.keys())
        ],
        "upgraded": [
            {"name": name, "from": old[name], "to": current[name]}
            for name in sorted(current.keys() & old.keys())
            if current[name] != old[name]
        ],
        "removed": [
            {"name": name, "version": old[name]}
            for name in sorted(old.keys() - current.keys())
        ],
        "complete": True,
    }


def compare_reports(
    current_findings: Sequence[Mapping[str, Any]],
    previous: Mapping[str, Any] | None,
    lock_sha256: str,
    current_packages: Sequence[LockedPackage] = (),
) -> Dict[str, Any]:
    current = {
        (str(item["package"]), str(item["id"])): item
        for item in current_findings
        if not item.get("withdrawn")
    }
    if previous is None:
        new = sorted(f"{package}:{finding_id}" for package, finding_id in current)
        return {
            "baseline": "INITIAL_BASELINE",
            "new": new,
            "changed": [],
            "resolved": [],
            "notify": bool(new),
            "package_delta": _package_delta(current_packages, None),
        }
    if previous.get("version") not in SUPPORTED_PREVIOUS_VERSIONS:
        raise ValueError("previous threat report has an unsupported version")
    previous_inventory = previous.get("inventory")
    if not isinstance(previous_inventory, Mapping):
        raise ValueError("previous threat report inventory is invalid")
    previous_findings = previous.get("findings")
    if not isinstance(previous_findings, list):
        raise ValueError("previous threat report findings are invalid")
    old = {
        (str(item["package"]), str(item["id"])): item
        for item in previous_findings
        if isinstance(item, Mapping) and not item.get("withdrawn")
    }
    new_keys = sorted(current.keys() - old.keys())
    resolved_keys = sorted(old.keys() - current.keys())
    changed_keys = sorted(
        key
        for key in current.keys() & old.keys()
        if current[key].get("finding_sha256") != old[key].get("finding_sha256")
    )
    render = lambda keys: [f"{package}:{finding_id}" for package, finding_id in keys]
    lock_changed = previous_inventory.get("lock_sha256") != lock_sha256
    return {
        "baseline": "LOCK_CHANGED" if lock_changed else "COMPARABLE",
        "new": render(new_keys),
        "changed": render(changed_keys),
        "resolved": render(resolved_keys),
        "notify": lock_changed or bool(new_keys or changed_keys or resolved_keys),
        "package_delta": _package_delta(current_packages, previous),
    }


def compile_report(
    *,
    packages: Sequence[LockedPackage],
    lock_path: Path,
    lock_sha256: str,
    raw_response: bytes,
    observed_at: str,
    previous: Mapping[str, Any] | None = None,
    hydrated_responses: Mapping[str, bytes] | None = None,
) -> Dict[str, Any]:
    hydrated = dict(hydrated_responses or {})
    if sum(len(value) for value in hydrated.values()) > MAX_HYDRATED_BYTES:
        raise ValueError("OSV hydrated evidence exceeds the aggregate size limit")
    required_hydration = set(_hydration_ids(raw_response, packages))
    if set(hydrated) != required_hydration:
        raise ValueError("OSV hydration evidence differs from the batch stub set")
    merged_response = _merge_hydrated_response(raw_response, packages, hydrated)
    findings = normalize_osv_response(merged_response, packages)
    active_count = sum(1 for item in findings if not item["withdrawn"])
    previous_report_sha256 = ""
    if previous is not None:
        previous_report_sha256 = str(previous.get("report_sha256", ""))
        if not _SHA256_RE.fullmatch(previous_report_sha256):
            raise ValueError("previous threat report hash is invalid")
    report: Dict[str, Any] = {
        "version": THREAT_DELTA_VERSION,
        "observed_at": _normalized_timestamp(observed_at, "observed_at"),
        "state": (
            "APPLICABLE_FINDINGS_REPORTED"
            if active_count
            else "NO_KNOWN_APPLICABLE_FINDINGS_AT_QUERY_TIME"
        ),
        "inventory": {
            "ecosystem": "PyPI",
            "lock_ref": lock_path.name,
            "lock_sha256": lock_sha256,
            "package_count": len(packages),
            "packages": [
                {"name": package.name, "version": package.version}
                for package in packages
            ],
        },
        "source": {
            "provider": "OSV.dev",
            "endpoint": OSV_ENDPOINT,
            "response_sha256": _sha256(raw_response),
            "response_bytes": len(raw_response),
            "hydrated_vulns": [
                {
                    "id": vulnerability_id,
                    "response_sha256": _sha256(hydrated[vulnerability_id]),
                    "response_bytes": len(hydrated[vulnerability_id]),
                }
                for vulnerability_id in sorted(hydrated)
            ],
        },
        "result": {
            "finding_count": len(findings),
            "active_finding_count": active_count,
            "malicious_package_count": len(
                {
                    item["package"]
                    for item in findings
                    if item["malicious_package"] and not item["withdrawn"]
                }
            ),
        },
        "findings": list(findings),
        "delta": compare_reports(findings, previous, lock_sha256, packages),
        "comparison": {
            "previous_report_sha256": previous_report_sha256,
        },
        "authority": dict(_AUTHORITY),
        "boundary": _BOUNDARY,
    }
    report["report_sha256"] = _sha256(_canonical_json(report))
    return report


def _load_previous(path: Path) -> Mapping[str, Any] | None:
    try:
        raw = _read_file_no_symlinks(
            path,
            maximum=MAX_REPORT_BYTES,
            label="previous threat report",
        )
    except FileNotFoundError:
        return None
    try:
        value = _strict_json_loads(raw, "previous threat report")
    except (OSError, ValueError) as exc:
        raise ValueError("previous threat report is unreadable") from exc
    if not isinstance(value, Mapping):
        raise ValueError("previous threat report must be an object")
    envelope_errors = _validate_report_envelope(value, allow_legacy=True)
    if envelope_errors:
        raise ValueError(f"previous threat report failed integrity: {', '.join(envelope_errors)}")
    return value


def _validate_report_envelope(
    report: Mapping[str, Any], *, allow_legacy: bool = False
) -> list[str]:
    errors: list[str] = []
    report_copy = dict(report)
    claimed_report_hash = report_copy.pop("report_sha256", "")
    if not isinstance(claimed_report_hash, str) or not _SHA256_RE.fullmatch(
        claimed_report_hash
    ):
        errors.append("report hash format is invalid")
    elif claimed_report_hash != _sha256(_canonical_json(report_copy)):
        errors.append("report hash mismatch")
    allowed_versions = (
        SUPPORTED_PREVIOUS_VERSIONS if allow_legacy else {THREAT_DELTA_VERSION}
    )
    if report.get("version") not in allowed_versions:
        errors.append("unsupported report version")
    if report.get("authority") != _AUTHORITY:
        errors.append("authority differs from the all-false contract")
    if report.get("boundary") != _BOUNDARY:
        errors.append("report boundary differs from the bounded contract")
    observed_at = report.get("observed_at")
    try:
        if _normalized_timestamp(observed_at, "observed_at") != observed_at:
            errors.append("observed_at is not canonical UTC")
    except (TypeError, ValueError):
        errors.append("observed_at is invalid")
    return errors


def scan_lock(
    *,
    root: Path,
    lock_path: Path,
    state_dir: Path,
    opener: Any | None = None,
    observed_at: str | None = None,
) -> Dict[str, Any]:
    root = root.resolve()
    lock_path = _absolute_lexical_path(lock_path)
    lexical_state_dir = _absolute_lexical_path(state_dir)
    _assert_outside_git_worktrees(lexical_state_dir)
    state_dir = lexical_state_dir.resolve(strict=False)
    if not _inside(lock_path, root):
        raise ValueError("requirements lock must remain inside the repository")
    if _inside(state_dir, root):
        raise ValueError("threat runtime state must remain outside every Git worktree")
    packages, lock_sha256 = parse_requirements_lock(lock_path)
    output = ensure_private_directory(state_dir)
    with _exclusive_state_lock(output):
        previous_path = output / "current.json"
        previous = _load_previous(previous_path)
        raw_dir = ensure_private_directory(output / "raw")
        if previous is not None:
            _validate_previous_evidence(
                previous,
                raw_dir=raw_dir,
                current_packages=packages,
                current_lock_path=lock_path,
                current_lock_hash=lock_sha256,
                label="previous threat report",
            )
        request_body = build_osv_request(packages)
        active_opener = opener or _default_opener(socket.getaddrinfo)
        raw_response = fetch_osv_batch(request_body, opener=active_opener)
        hydrated_responses: Dict[str, bytes] = {}
        hydrated_bytes = 0
        hydration_deadline = monotonic() + MAX_HYDRATION_SECONDS
        for vulnerability_id in _hydration_ids(raw_response, packages):
            remaining_seconds = hydration_deadline - monotonic()
            if remaining_seconds <= 0:
                raise ValueError("OSV hydration exceeded the aggregate time limit")
            hydrated_raw = fetch_osv_vulnerability(
                vulnerability_id,
                opener=active_opener,
                timeout_seconds=min(30.0, remaining_seconds),
            )
            if monotonic() > hydration_deadline:
                raise ValueError("OSV hydration exceeded the aggregate time limit")
            hydrated_bytes += len(hydrated_raw)
            if hydrated_bytes > MAX_HYDRATED_BYTES:
                raise ValueError("OSV hydrated evidence exceeds the aggregate size limit")
            hydrated_responses[vulnerability_id] = hydrated_raw
        report = compile_report(
            packages=packages,
            lock_path=lock_path,
            lock_sha256=lock_sha256,
            raw_response=raw_response,
            observed_at=observed_at or datetime.now(timezone.utc).isoformat(),
            previous=previous,
            hydrated_responses=hydrated_responses,
        )
        _store_raw_response(raw_dir, raw_response, label="raw OSV response")
        for vulnerability_id in sorted(hydrated_responses):
            _store_raw_response(
                raw_dir,
                hydrated_responses[vulnerability_id],
                label=f"raw OSV vulnerability {vulnerability_id}",
            )
        if previous is not None:
            atomic_write_text(
                output / "previous.json",
                json.dumps(previous, indent=2, sort_keys=True) + "\n",
            )
        atomic_write_text(
            previous_path,
            json.dumps(report, indent=2, sort_keys=True) + "\n",
        )
        return report


def _store_raw_response(raw_dir: Path, raw: bytes, *, label: str) -> str:
    response_hash = _sha256(raw)
    raw_path = raw_dir / f"{response_hash}.json"
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} must be UTF-8") from exc
    if raw_path.is_symlink():
        raise ValueError(f"{label} path must not be a symlink")
    if raw_path.exists():
        existing_raw = _read_file_no_symlinks(
            raw_path,
            maximum=MAX_RESPONSE_BYTES,
            label=label,
        )
        if existing_raw != raw:
            raise ValueError(f"existing {label} content differs from its hash binding")
    else:
        atomic_write_text(raw_path, text)
    return response_hash


def _validate_inventory(
    report: Mapping[str, Any],
    packages: Sequence[LockedPackage],
    lock_path: Path,
    lock_hash: str,
    *,
    label: str,
) -> None:
    expected = {
        "ecosystem": "PyPI",
        "lock_ref": lock_path.name,
        "lock_sha256": lock_hash,
        "package_count": len(packages),
    }
    if report.get("version") == THREAT_DELTA_VERSION:
        expected["packages"] = [
            {"name": package.name, "version": package.version}
            for package in packages
        ]
    if report.get("inventory") != expected:
        raise ValueError(f"{label} inventory differs from the current lock inventory")


def _packages_from_v2_inventory(
    report: Mapping[str, Any], *, label: str
) -> Tuple[LockedPackage, ...]:
    inventory = report.get("inventory")
    if not isinstance(inventory, Mapping) or set(inventory) != {
        "ecosystem",
        "lock_ref",
        "lock_sha256",
        "package_count",
        "packages",
    }:
        raise ValueError(f"{label} package inventory is invalid")
    lock_ref = inventory.get("lock_ref")
    lock_hash = inventory.get("lock_sha256")
    rows = inventory.get("packages")
    package_count = inventory.get("package_count")
    if (
        inventory.get("ecosystem") != "PyPI"
        or not isinstance(lock_ref, str)
        or not lock_ref
        or Path(lock_ref).name != lock_ref
        or not isinstance(lock_hash, str)
        or not _SHA256_RE.fullmatch(lock_hash)
        or type(package_count) is not int
        or not isinstance(rows, list)
        or package_count != len(rows)
        or len(rows) > MAX_PACKAGES
    ):
        raise ValueError(f"{label} package inventory is invalid")
    packages = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, Mapping) or set(row) != {"name", "version"}:
            raise ValueError(f"{label} package inventory is invalid")
        name = _bounded_string(row.get("name"), f"{label} package name", maximum=256)
        version = _bounded_string(
            row.get("version"), f"{label} package version", maximum=256
        )
        if _canonical_name(name) != name or name in seen:
            raise ValueError(f"{label} package inventory is invalid")
        seen.add(name)
        packages.append(LockedPackage(name=name, version=version, hashes=()))
    return tuple(packages)


def _validate_previous_evidence(
    previous: Mapping[str, Any],
    *,
    raw_dir: Path,
    current_packages: Sequence[LockedPackage],
    current_lock_path: Path,
    current_lock_hash: str,
    label: str,
) -> None:
    inventory = previous.get("inventory")
    if not isinstance(inventory, Mapping):
        raise ValueError(f"{label} inventory is invalid")
    same_lock = inventory.get("lock_sha256") == current_lock_hash
    if previous.get("version") == THREAT_DELTA_VERSION:
        previous_packages = (
            current_packages
            if same_lock
            else _packages_from_v2_inventory(previous, label=label)
        )
        if same_lock:
            _validate_inventory(
                previous,
                current_packages,
                current_lock_path,
                current_lock_hash,
                label=label,
            )
        _normalized_findings_from_report(
            previous,
            previous_packages,
            raw_dir,
            label=label,
        )
        return
    if not same_lock:
        raise ValueError(
            f"{label} legacy evidence cannot be verified across a changed lock"
        )
    _validate_inventory(
        previous,
        current_packages,
        current_lock_path,
        current_lock_hash,
        label=label,
    )
    _normalized_findings_from_report(
        previous,
        current_packages,
        raw_dir,
        label=label,
    )


def _normalized_findings_from_report(
    report: Mapping[str, Any],
    packages: Sequence[LockedPackage],
    raw_dir: Path,
    *,
    label: str,
) -> Tuple[Dict[str, Any], ...]:
    source = report.get("source")
    if not isinstance(source, Mapping):
        raise ValueError(f"{label} source metadata is invalid")
    response_hash = source.get("response_sha256")
    if not isinstance(response_hash, str) or not _SHA256_RE.fullmatch(response_hash):
        raise ValueError(f"{label} response hash is invalid")
    raw_path = raw_dir / f"{response_hash}.json"
    raw_response = _read_file_no_symlinks(
        raw_path,
        maximum=MAX_RESPONSE_BYTES,
        label=f"{label} raw OSV response",
    )
    if _sha256(raw_response) != response_hash:
        raise ValueError(f"{label} raw OSV response hash mismatch")
    hydrated_bindings = source.get("hydrated_vulns", [])
    if report.get("version") == THREAT_DELTA_VERSION:
        if not isinstance(hydrated_bindings, list):
            raise ValueError(f"{label} hydrated evidence bindings are invalid")
    elif "hydrated_vulns" in source:
        raise ValueError(f"{label} legacy source metadata is invalid")
    hydrated: Dict[str, bytes] = {}
    expected_bindings = []
    hydrated_bytes = 0
    for binding in hydrated_bindings:
        if not isinstance(binding, Mapping) or set(binding) != {
            "id",
            "response_sha256",
            "response_bytes",
        }:
            raise ValueError(f"{label} hydrated evidence binding is invalid")
        vulnerability_id = _validated_vulnerability_id(binding.get("id"))
        hydrated_hash = binding.get("response_sha256")
        if not isinstance(hydrated_hash, str) or not _SHA256_RE.fullmatch(
            hydrated_hash
        ):
            raise ValueError(f"{label} hydrated response hash is invalid")
        if vulnerability_id in hydrated:
            raise ValueError(f"{label} hydrated evidence contains a duplicate id")
        hydrated_raw = _read_file_no_symlinks(
            raw_dir / f"{hydrated_hash}.json",
            maximum=MAX_RESPONSE_BYTES,
            label=f"{label} raw OSV vulnerability {vulnerability_id}",
        )
        if _sha256(hydrated_raw) != hydrated_hash:
            raise ValueError(f"{label} hydrated OSV response hash mismatch")
        if binding.get("response_bytes") != len(hydrated_raw):
            raise ValueError(f"{label} hydrated OSV response byte count differs")
        hydrated_bytes += len(hydrated_raw)
        if hydrated_bytes > MAX_HYDRATED_BYTES:
            raise ValueError(f"{label} hydrated evidence exceeds the aggregate size limit")
        record = _strict_json_loads(
            hydrated_raw,
            f"{label} OSV vulnerability {vulnerability_id}",
        )
        if not isinstance(record, Mapping) or record.get("id") != vulnerability_id:
            raise ValueError(f"{label} hydrated OSV response id differs")
        hydrated[vulnerability_id] = hydrated_raw
        expected_bindings.append(
            {
                "id": vulnerability_id,
                "response_sha256": hydrated_hash,
                "response_bytes": len(hydrated_raw),
            }
        )
    if hydrated_bindings != sorted(expected_bindings, key=lambda item: item["id"]):
        raise ValueError(f"{label} hydrated evidence bindings are not canonical")
    if report.get("version") == THREAT_DELTA_VERSION:
        required_hydration = set(_hydration_ids(raw_response, packages))
        if set(hydrated) != required_hydration:
            raise ValueError(f"{label} hydrated evidence differs from the batch stub set")
    elif _hydration_ids(raw_response, packages):
        raise ValueError(
            f"{label} legacy batch stubs cannot be verified without hydrated evidence"
        )
    expected_source = {
        "provider": "OSV.dev",
        "endpoint": OSV_ENDPOINT,
        "response_sha256": response_hash,
        "response_bytes": len(raw_response),
    }
    if report.get("version") == THREAT_DELTA_VERSION:
        expected_source["hydrated_vulns"] = expected_bindings
    if source != expected_source:
        raise ValueError(f"{label} source metadata differs from the raw OSV response")
    merged_response = (
        _merge_hydrated_response(raw_response, packages, hydrated)
        if report.get("version") == THREAT_DELTA_VERSION
        else raw_response
    )
    findings = normalize_osv_response(merged_response, packages)
    if report.get("findings") != list(findings):
        raise ValueError(f"{label} findings differ from the normalized raw OSV response")
    return findings


def _load_bound_previous(
    report: Mapping[str, Any],
    *,
    previous_report_path: Path,
    raw_dir: Path,
    packages: Sequence[LockedPackage],
    lock_path: Path,
    lock_hash: str,
) -> Mapping[str, Any] | None:
    comparison = report.get("comparison")
    if not isinstance(comparison, Mapping) or set(comparison) != {
        "previous_report_sha256"
    }:
        raise ValueError("report comparison binding is invalid")
    previous_hash = comparison.get("previous_report_sha256")
    if previous_hash == "":
        return None
    if not isinstance(previous_hash, str) or not _SHA256_RE.fullmatch(previous_hash):
        raise ValueError("report predecessor hash is invalid")
    previous = _load_previous(previous_report_path)
    if previous is None or previous.get("report_sha256") != previous_hash:
        raise ValueError("bound previous threat report is missing or differs")
    _validate_previous_evidence(
        previous,
        raw_dir=raw_dir,
        current_packages=packages,
        current_lock_path=lock_path,
        current_lock_hash=lock_hash,
        label="previous threat report",
    )
    return previous


def verify_report(
    *,
    report_path: Path,
    raw_dir: Path,
    lock_path: Path,
    previous_report_path: Path | None = None,
) -> Dict[str, Any]:
    errors: list[str] = []
    receipt: Dict[str, Any] = {
        "report_sha256": "",
        "lock_sha256": "",
        "response_sha256": "",
        "hydrated_count": 0,
        "findings": 0,
    }
    try:
        report_input = _absolute_lexical_path(report_path)
        state_dir = report_input.parent.resolve(strict=False)
        report_path = state_dir / report_input.name
        raw_input = _absolute_lexical_path(raw_dir)
        if raw_input.parent.resolve(strict=False) != state_dir:
            raise ValueError("raw OSV directory must share the report state directory")
        raw_dir = state_dir / raw_input.name
        previous_input = _absolute_lexical_path(
            previous_report_path or state_dir / "previous.json"
        )
        if previous_input.parent.resolve(strict=False) != state_dir:
            raise ValueError("previous report must share the report state directory")
        previous_report_path = _absolute_lexical_path(
            state_dir / previous_input.name
        )
        _assert_outside_git_worktrees(state_dir)
        packages, lock_hash = parse_requirements_lock(lock_path)
        receipt["lock_sha256"] = lock_hash
        report_raw = _read_file_no_symlinks(
            report_path,
            maximum=MAX_REPORT_BYTES,
            label="threat report",
        )
        report = _strict_json_loads(report_raw, "threat report")
        if not isinstance(report, Mapping):
            raise ValueError("report must be an object")
        receipt["report_sha256"] = str(report.get("report_sha256", ""))
        source = report.get("source")
        if isinstance(source, Mapping):
            receipt["response_sha256"] = str(source.get("response_sha256", ""))
            hydrated_bindings = source.get("hydrated_vulns", [])
            if isinstance(hydrated_bindings, list):
                receipt["hydrated_count"] = len(hydrated_bindings)
        envelope_errors = _validate_report_envelope(report)
        if envelope_errors:
            raise ValueError(", ".join(envelope_errors))
        with _shared_state_lock(state_dir):
            locked_report_raw = _read_file_no_symlinks(
                report_path,
                maximum=MAX_REPORT_BYTES,
                label="threat report",
            )
            if locked_report_raw != report_raw:
                raise ValueError("threat report changed while verification began")
            _validate_inventory(
                report,
                packages,
                lock_path,
                lock_hash,
                label="report",
            )
            findings = _normalized_findings_from_report(
                report,
                packages,
                raw_dir,
                label="report",
            )
            receipt["findings"] = len(findings)
            active_count = sum(1 for item in findings if not item["withdrawn"])
            expected_result = {
                "finding_count": len(findings),
                "active_finding_count": active_count,
                "malicious_package_count": len(
                    {
                        item["package"]
                        for item in findings
                        if item["malicious_package"] and not item["withdrawn"]
                    }
                ),
            }
            if report.get("result") != expected_result:
                raise ValueError("report result counts differ from normalized findings")
            expected_state = (
                "APPLICABLE_FINDINGS_REPORTED"
                if active_count
                else "NO_KNOWN_APPLICABLE_FINDINGS_AT_QUERY_TIME"
            )
            if report.get("state") != expected_state:
                raise ValueError("report state differs from normalized findings")
            previous = _load_bound_previous(
                report,
                previous_report_path=previous_report_path,
                raw_dir=raw_dir,
                packages=packages,
                lock_path=lock_path,
                lock_hash=lock_hash,
            )
            expected_delta = compare_reports(findings, previous, lock_hash, packages)
            if report.get("delta") != expected_delta:
                raise ValueError("report delta differs from the bound predecessor")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append(str(exc))
    return {
        "version": "osv-threat-delta-audit-v1",
        "status": "PASS_BOUNDED" if not errors else "HOLD_INTEGRITY",
        "passed": not errors,
        "errors": errors,
        "authority": dict(_AUTHORITY),
        **receipt,
    }


def summarize(report: Mapping[str, Any]) -> str:
    result = report["result"]
    delta = report["delta"]
    lines = [
        f"THREAT_DELTA: {report['state']}",
        f"packages={report['inventory']['package_count']} "
        f"active_findings={result['active_finding_count']} "
        f"malicious_packages={result['malicious_package_count']}",
        f"baseline={delta['baseline']} new={len(delta['new'])} changed={len(delta['changed'])} "
        f"resolved={len(delta['resolved'])} notify={str(delta['notify']).lower()}",
        "authority=remediation_allowed=false installation_allowed=false quarantine_allowed=false "
        "deployment_allowed=false publication_allowed=false security_assurance_granted=false",
        f"boundary={report['boundary']}",
    ]
    new = set(delta["new"])
    changed = set(delta["changed"])
    detail_lines = []
    for finding in report.get("findings", []):
        if not isinstance(finding, Mapping) or finding.get("withdrawn"):
            continue
        key = f"{finding.get('package')}:{finding.get('id')}"
        label = "NEW" if key in new else "CHANGED" if key in changed else "ACTIVE"
        aliases = _bounded_list_display(finding.get("aliases", []), empty="none")
        fixes = _bounded_list_display(finding.get("fix_versions", []), empty="unknown")
        detail_lines.append(
            f"{label} {finding.get('package')}=={finding.get('version')} "
            f"id={finding.get('id')} aliases={aliases} fix={fixes}"
        )
    for key in delta.get("resolved", []):
        detail_lines.append(f"RESOLVED {key}")
    maximum_details = 50
    lines.extend(detail_lines[:maximum_details])
    if len(detail_lines) > maximum_details:
        lines.append(f"TRUNCATED remaining_findings={len(detail_lines) - maximum_details}")
    return "\n".join(lines)


def _bounded_list_display(values: Any, *, empty: str, maximum: int = 240) -> str:
    if not isinstance(values, list) or not values:
        return empty
    rendered = ",".join(str(value) for value in values)
    if len(rendered) <= maximum:
        return rendered
    return rendered[: maximum - 12] + "...truncated"


def _markdown_cell(value: Any, *, maximum: int = 240) -> str:
    text = " ".join(str(value).split())
    if len(text) > maximum:
        text = text[: maximum - 1] + "…"
    return text.replace("|", "\\|")


def format_markdown(
    report: Mapping[str, Any], audit: Mapping[str, Any] | None = None
) -> str:
    delta = report["delta"]
    new = set(delta.get("new", []))
    changed = set(delta.get("changed", []))
    rows = []
    present_keys = set()
    for finding in report.get("findings", []):
        if not isinstance(finding, Mapping):
            continue
        key = f"{finding.get('package')}:{finding.get('id')}"
        present_keys.add(key)
        if finding.get("withdrawn"):
            label = "WITHDRAWN"
        elif key in new:
            label = "NEW"
        elif key in changed:
            label = "CHANGED"
        else:
            label = "ACTIVE"
        aliases = [str(alias) for alias in finding.get("aliases", [])]
        cves = [alias for alias in aliases if alias.startswith("CVE-")]
        identifier = str(finding.get("id"))
        if cves:
            identifier += " / " + ", ".join(cves)
        rows.append(
            (
                label,
                finding.get("package", ""),
                finding.get("version", ""),
                identifier,
                ", ".join(str(value) for value in finding.get("fix_versions", []))
                or "unknown",
                finding.get("summary", ""),
            )
        )
    for key in delta.get("resolved", []):
        if key not in present_keys:
            package, _, finding_id = str(key).partition(":")
            rows.append(("RESOLVED", package, "", finding_id, "", ""))

    output = [
        "# OSV Threat Delta",
        "",
        f"- **State:** `{_markdown_cell(report.get('state', ''))}`",
        f"- **Baseline:** `{_markdown_cell(delta.get('baseline', ''))}`",
        f"- **Notify:** `{str(bool(delta.get('notify'))).lower()}`",
    ]
    if audit is not None:
        output.extend(
            (
                f"- **Verification:** `{_markdown_cell(audit.get('status', ''))}`",
                f"- **Report SHA-256:** `{_markdown_cell(audit.get('report_sha256', ''))}`",
                f"- **Lock SHA-256:** `{_markdown_cell(audit.get('lock_sha256', ''))}`",
                f"- **Batch SHA-256:** `{_markdown_cell(audit.get('response_sha256', ''))}`",
                f"- **Hydrated advisories:** `{audit.get('hydrated_count', 0)}`",
            )
        )
    output.extend(
        (
            "",
            "| Delta | Package | Version | ID / CVE | Fix Versions | Summary |",
            "| --- | --- | --- | --- | --- | --- |",
        )
    )
    for row in rows[:200]:
        output.append("| " + " | ".join(_markdown_cell(value) for value in row) + " |")
    if not rows:
        output.append("| NONE | — | — | — | — | No applicable findings |")
    if len(rows) > 200:
        output.append(
            f"\n_Table truncated: {len(rows) - 200} additional finding rows "
            "are in the JSON report._"
        )
    output.extend(
        (
            "",
            "> **Authority:** `remediation_allowed=false`, `installation_allowed=false`, "
            "`quarantine_allowed=false`, `deployment_allowed=false`, "
            "`publication_allowed=false`, `security_assurance_granted=false`",
            f"> **Boundary:** {_markdown_cell(report.get('boundary', ''), maximum=600)}",
        )
    )
    return "\n".join(output)


def format_audit_summary(audit: Mapping[str, Any]) -> str:
    lines = [
        f"THREAT_DELTA_AUDIT: {audit['status']}",
        f"report_sha256={audit.get('report_sha256', '')} "
        f"lock_sha256={audit.get('lock_sha256', '')}",
        f"response_sha256={audit.get('response_sha256', '')} "
        f"hydrated_count={audit.get('hydrated_count', 0)} findings={audit.get('findings', 0)}",
        "authority=remediation_allowed=false installation_allowed=false quarantine_allowed=false "
        "deployment_allowed=false publication_allowed=false security_assurance_granted=false",
    ]
    lines.extend(f"- {issue}" for issue in audit.get("errors", []))
    return "\n".join(lines)


def load_verified_report(
    path: Path, *, expected_sha256: str | None = None
) -> Mapping[str, Any]:
    raw = _read_file_no_symlinks(
        path,
        maximum=MAX_REPORT_BYTES,
        label="threat report",
    )
    report = _strict_json_loads(raw, "threat report")
    if not isinstance(report, Mapping):
        raise ValueError("report must be an object")
    errors = _validate_report_envelope(report)
    if errors:
        raise ValueError(", ".join(errors))
    if expected_sha256 is not None and report.get("report_sha256") != expected_sha256:
        raise ValueError("threat report changed after verification")
    return report
