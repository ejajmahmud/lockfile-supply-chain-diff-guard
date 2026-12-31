"""Core parsers and supply-chain checks for npm, poetry, and pip lockfiles."""
import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse


POPULAR_PACKAGES: Tuple[str, ...] = (
    "requests",
    "urllib3",
    "numpy",
    "pandas",
    "fastapi",
    "pydantic",
    "pytest",
    "cryptography",
    "boto3",
    "django",
    "flask",
    "sqlalchemy",
    "httpx",
    "lodash",
    "express",
    "react",
    "axios",
    "typescript",
    "webpack",
    "chalk",
    "commander",
    "zod",
)

TRUSTED_REGISTRIES = frozenset({
    "registry.npmjs.org",
    "pypi.org",
    "files.pythonhosted.org",
})

RISKY_NPM_SCRIPTS = frozenset({"preinstall", "install", "postinstall", "prepare"})
SEMVER_RE = re.compile(r"^[v~^=<>!]*?(\d+)(?:\.(\d+))?(?:\.(\d+))?")
REQ_LINE_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*(.*)$")


class LockfileAuditError(ValueError):
    """Raised when lockfile format or content is invalid."""


@dataclass(frozen=True)
class LockedPackage:
    """Normalized locked dependency record."""

    name: str
    version: str
    resolved_url: str = ""
    integrity: str = ""
    scripts: Tuple[str, ...] = ()
    pinned: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "resolved_url": self.resolved_url,
            "integrity": self.integrity,
            "scripts": list(self.scripts),
            "pinned": self.pinned,
        }


@dataclass(frozen=True)
class SupplyChainFinding:
    """Single supply-chain security or hygiene finding."""

    code: str
    severity: str
    package: str
    message: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "package": self.package,
            "message": self.message,
        }


@dataclass(frozen=True)
class LockfileDiffAuditReport:
    """Complete diff audit across before and after lockfile states."""

    safe: bool
    lockfile_type: str
    added_packages: Tuple[str, ...]
    removed_packages: Tuple[str, ...]
    upgraded_packages: Tuple[str, ...]
    findings: Tuple[SupplyChainFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "safe": self.safe,
            "lockfile_type": self.lockfile_type,
            "added_packages": list(self.added_packages),
            "removed_packages": list(self.removed_packages),
            "upgraded_packages": list(self.upgraded_packages),
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


def damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment Damerau-Levenshtein distance."""
    la, lb = len(a), len(b)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def _detect_lockfile_type(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith("package-lock.json"):
        return "package-lock.json"
    if lower.endswith("poetry.lock"):
        return "poetry.lock"
    if lower.endswith(".txt") or "requirements" in lower:
        return "requirements.txt"
    raise LockfileAuditError(f"Unsupported lockfile type for '{filename}'")


def _parse_package_lock(content: str) -> Dict[str, LockedPackage]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise LockfileAuditError(f"Invalid package-lock.json: {exc}") from exc
    if not isinstance(data, dict):
        raise LockfileAuditError("package-lock.json root must be an object")

    packages: Dict[str, LockedPackage] = {}
    if isinstance(data.get("packages"), dict):
        for pkg_path, meta in data["packages"].items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or pkg_path.split("node_modules/")[-1]
            scripts_dict = meta.get("scripts") if isinstance(meta.get("scripts"), dict) else {}
            risky = tuple(sorted(k for k in scripts_dict if k in RISKY_NPM_SCRIPTS))
            if meta.get("hasInstallScript") and not risky:
                risky = ("install",)
            packages[str(name)] = LockedPackage(
                name=str(name),
                version=str(meta.get("version", "")),
                resolved_url=str(meta.get("resolved", "")),
                integrity=str(meta.get("integrity", "")),
                scripts=risky,
                pinned=True,
            )
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            if not isinstance(meta, dict):
                continue
            packages[str(name)] = LockedPackage(
                name=str(name),
                version=str(meta.get("version", "")),
                resolved_url=str(meta.get("resolved", "")),
                integrity=str(meta.get("integrity", "")),
                scripts=(),
                pinned=True,
            )
    return packages


def _parse_poetry_lock(content: str) -> Dict[str, LockedPackage]:
    packages: Dict[str, LockedPackage] = {}
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", content)
    for block in blocks[1:]:
        name_m = re.search(r'(?m)^name\s*=\s*"([^"]+)"', block)
        ver_m = re.search(r'(?m)^version\s*=\s*"([^"]+)"', block)
        if not name_m:
            continue
        name = name_m.group(1)
        version = ver_m.group(1) if ver_m else ""
        url_m = re.search(r'(?m)^url\s*=\s*"([^"]+)"', block)
        hash_m = re.search(r'(sha256:[0-9a-fA-F]+)', block)
        packages[name] = LockedPackage(
            name=name,
            version=version,
            resolved_url=url_m.group(1) if url_m else "",
            integrity=hash_m.group(1) if hash_m else "",
            pinned=bool(version),
        )
    return packages


def _parse_requirements(content: str) -> Dict[str, LockedPackage]:
    packages: Dict[str, LockedPackage] = {}
    global_index_url = ""
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith(("--index-url", "-i ", "--extra-index-url")):
            parts = line.split(None, 1)
            if len(parts) == 2:
                global_index_url = parts[1].strip()
            continue
        if line.startswith("-"):
            continue

        if " @ " in line or line.startswith(("git+", "http://", "https://")):
            if " @ " in line:
                name_part, url_part = line.split(" @ ", 1)
                name = name_part.split("[", 1)[0].strip()
                url = url_part.strip()
            else:
                name = line.rsplit("/", 1)[-1].split("#", 1)[0]
                url = line
            packages[name] = LockedPackage(
                name=name,
                version="vcs",
                resolved_url=url,
                integrity="",
                pinned=False,
            )
            continue

        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        name = m.group(1).split("[", 1)[0].strip()
        spec = m.group(2).strip()
        pinned = "==" in spec and not spec.endswith("*")
        ver = spec.split("==", 1)[1].split(";")[0].split("\\")[0].strip() if "==" in spec else spec
        hash_m = re.search(r"--hash=([^\s\\]+)", line)
        packages[name] = LockedPackage(
            name=name,
            version=ver,
            resolved_url=global_index_url,
            integrity=hash_m.group(1) if hash_m else "",
            pinned=pinned,
        )
    return packages


def parse_lockfile(filename: str, content: str) -> Tuple[str, Dict[str, LockedPackage]]:
    """Parse package-lock.json, poetry.lock, or requirements.txt into LockedPackage map."""
    if not isinstance(content, str):
        raise LockfileAuditError("lockfile content must be a string")
    lock_type = _detect_lockfile_type(filename)
    if lock_type == "package-lock.json":
        return lock_type, _parse_package_lock(content)
    if lock_type == "poetry.lock":
        return lock_type, _parse_poetry_lock(content)
    return lock_type, _parse_requirements(content)


def _major_version(ver: str) -> Optional[int]:
    m = SEMVER_RE.match(ver.strip())
    return int(m.group(1)) if m else None


def _check_registry_url(pkg: LockedPackage, allowed_registries: Sequence[str]) -> List[SupplyChainFinding]:
    findings: List[SupplyChainFinding] = []
    if not pkg.resolved_url:
        return findings
    url = pkg.resolved_url.strip()
    if url.startswith(("git+", "ssh://", "file:")):
        findings.append(
            SupplyChainFinding(
                "VCS_OR_LOCAL_DEPENDENCY",
                "critical",
                pkg.name,
                f"Package '{pkg.name}' resolves from non-registry source '{url}'",
            )
        )
        return findings

    parsed = urlparse(url)
    if parsed.scheme == "http":
        findings.append(
            SupplyChainFinding(
                "INSECURE_REGISTRY_HTTP",
                "critical",
                pkg.name,
                f"Insecure http:// registry URL '{url}' for '{pkg.name}'",
            )
        )
    host = (parsed.hostname or "").lower()
    if host:
        try:
            ipaddress.ip_address(host)
            findings.append(
                SupplyChainFinding(
                    "RAW_IP_REGISTRY_URL",
                    "critical",
                    pkg.name,
                    f"Registry URL '{url}' uses raw IP host '{host}'",
                )
            )
            return findings
        except ValueError:
            pass
        if host not in allowed_registries:
            findings.append(
                SupplyChainFinding(
                    "UNEXPECTED_REGISTRY_HOST",
                    "critical",
                    pkg.name,
                    f"Registry host '{host}' is not in allowed registries {sorted(allowed_registries)}",
                )
            )
    return findings


def audit_lockfile_diff(
    filename: str,
    before_content: str,
    after_content: str,
    allowed_registries: Sequence[str] = tuple(sorted(TRUSTED_REGISTRIES)),
    popular_catalog: Sequence[str] = POPULAR_PACKAGES,
) -> LockfileDiffAuditReport:
    """Audit supply-chain risks across a lockfile diff."""
    lock_type, before_pkgs = parse_lockfile(filename, before_content)
    _, after_pkgs = parse_lockfile(filename, after_content)

    added = sorted(set(after_pkgs) - set(before_pkgs))
    removed = sorted(set(before_pkgs) - set(after_pkgs))
    common = sorted(set(before_pkgs) & set(after_pkgs))
    upgraded: List[str] = []
    findings: List[SupplyChainFinding] = []

    norm_catalog = {p.lower().replace("_", "-"): p for p in popular_catalog}

    for name in added:
        pkg = after_pkgs[name]
        norm_name = name.lower().replace("_", "-")
        if norm_name not in norm_catalog:
            for ref_norm, ref_orig in norm_catalog.items():
                dist = damerau_levenshtein(norm_name, ref_norm)
                if 1 <= dist <= 2 and len(norm_name) >= 4:
                    findings.append(
                        SupplyChainFinding(
                            "SUSPECTED_TYPOSQUAT",
                            "critical",
                            name,
                            f"New package '{name}' is edit-distance {dist} from popular package '{ref_orig}'",
                        )
                    )
                    break

        findings.extend(_check_registry_url(pkg, allowed_registries))

        if pkg.scripts:
            findings.append(
                SupplyChainFinding(
                    "LIFECYCLE_INSTALL_SCRIPT",
                    "critical",
                    name,
                    f"Package '{name}' defines lifecycle install scripts {list(pkg.scripts)}",
                )
            )

        if not pkg.pinned or pkg.version in ("*", "latest", ""):
            findings.append(
                SupplyChainFinding(
                    "UNPINNED_OR_WILDCARD_VERSION",
                    "error",
                    name,
                    f"Package '{name}' uses unpinned/wildcard version '{pkg.version}'",
                )
            )

        if lock_type in ("package-lock.json", "poetry.lock") and not pkg.integrity:
            findings.append(
                SupplyChainFinding(
                    "MISSING_INTEGRITY_HASH",
                    "error",
                    name,
                    f"New locked package '{name}' is missing cryptographic integrity hash",
                )
            )

    for name in common:
        old_pkg = before_pkgs[name]
        new_pkg = after_pkgs[name]
        if old_pkg.version != new_pkg.version:
            upgraded.append(name)
            old_maj = _major_version(old_pkg.version)
            new_maj = _major_version(new_pkg.version)
            if old_maj is not None and new_maj is not None and new_maj > old_maj:
                findings.append(
                    SupplyChainFinding(
                        "MAJOR_VERSION_JUMP",
                        "warning",
                        name,
                        f"Major version jump for '{name}': {old_pkg.version} -> {new_pkg.version}",
                    )
                )
        findings.extend(_check_registry_url(new_pkg, allowed_registries))
        if new_pkg.scripts and not old_pkg.scripts:
            findings.append(
                SupplyChainFinding(
                    "NEW_LIFECYCLE_SCRIPT_ADDED",
                    "critical",
                    name,
                    f"Upgrade added lifecycle install scripts {list(new_pkg.scripts)} to '{name}'",
                )
            )

    has_blocking = any(f.severity in ("critical", "error") for f in findings)
    return LockfileDiffAuditReport(
        safe=not has_blocking,
        lockfile_type=lock_type,
        added_packages=tuple(added),
        removed_packages=tuple(removed),
        upgraded_packages=tuple(upgraded),
        findings=tuple(findings),
    )
