#!/usr/bin/env python3
"""
scan_repo_supply_chain.py

Usage:
  python3 scan_repo_supply_chain.py owner/repo
  python3 scan_repo_supply_chain.py https://github.com/owner/repo
  python3 scan_repo_supply_chain.py owner/repo --ref main
  python3 scan_repo_supply_chain.py /path/to/local/repo

What it checks:
- direct dependencies in package.json
- nested/dependency trees in package-lock.json
- pnpm-lock.yaml entries
- yarn.lock entries
- GitHub workflow / Docker / shell / text files for suspicious strings

Current IOC set from the user:
- axios@1.14.1
- axios@0.30.4
- plain-crypto-js@4.2.1
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence
from urllib.parse import urlparse


SUSPICIOUS_PACKAGES = {
    "axios": {"1.14.1", "0.30.4"},
    "plain-crypto-js": {"4.2.1"},
}

TEXT_IOCS = [
    "plain-crypto-js",
    "axios@1.14.1",
    "axios@0.30.4",
    "plain-crypto-js@4.2.1",
]

SCAN_FILE_NAMES = {
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "Dockerfile",
}

SCAN_SUFFIXES = {
    ".yml",
    ".yaml",
    ".sh",
    ".bash",
    ".zsh",
    ".txt",
}

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".next",
    ".turbo",
    ".pnpm-store",
}

MAX_TEXT_SCAN_BYTES = 2 * 1024 * 1024
REPO_SPEC_RE = re.compile(r"^[^/\s]+/[^/\s]+$")


@dataclass(frozen=True)
class Finding:
    kind: str
    file: str
    detail: str
    line: int | None = None


def run(cmd: Sequence[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(cmd),
        cwd=str(cwd) if cwd else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )


def is_repo_spec(value: str) -> bool:
    candidate = Path(value)
    if candidate.exists():
        return False
    if ":" in value:
        return False
    if value.startswith((".", "/", "~")):
        return False
    return REPO_SPEC_RE.fullmatch(value) is not None


def normalize_remote_target(value: str) -> str:
    value = value.strip()

    if is_repo_spec(value):
        return value

    if value.startswith(("http://", "https://")):
        parsed = urlparse(value)
        if parsed.netloc.lower() != "github.com":
            return value
        path = parsed.path.strip("/")
        if path.endswith(".git"):
            path = path[:-4]
        parts = [part for part in path.split("/") if part]
        if len(parts) >= 2:
            candidate = "/".join(parts[:2])
            if is_repo_spec(candidate):
                return candidate
        return value

    if value.startswith("git@github.com:"):
        candidate = value[len("git@github.com:") :].strip("/")
        if candidate.endswith(".git"):
            candidate = candidate[:-4]
        if is_repo_spec(candidate):
            return candidate

    return value


def ensure_gh_available() -> None:
    if shutil.which("gh") is None:
        print("[ERROR] GitHub CLI 'gh' is not installed or not in PATH.", file=sys.stderr)
        sys.exit(2)


def clone_repo(repo: str, ref: str | None) -> Path:
    ensure_gh_available()

    tmp_root = Path(tempfile.mkdtemp(prefix="repo_scan_"))
    dest = tmp_root / repo.split("/")[-1]

    cmd = ["gh", "repo", "clone", repo, str(dest), "--", "--depth", "1"]
    if ref:
        cmd.extend(["--branch", ref])

    result = run(cmd)
    if result.returncode != 0:
        print("[ERROR] Failed to clone repo with gh.", file=sys.stderr)
        print(result.stderr.strip(), file=sys.stderr)
        shutil.rmtree(tmp_root, ignore_errors=True)
        sys.exit(2)

    return dest


def walk_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        base = Path(dirpath)
        for name in filenames:
            path = base / name
            if name in SCAN_FILE_NAMES or path.suffix.lower() in SCAN_SUFFIXES:
                files.append(path)
    return sorted(files)


def safe_read_text(path: Path) -> str:
    try:
        if path.stat().st_size > MAX_TEXT_SCAN_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return ""


def add_finding(findings: List[Finding], seen: set[Finding], finding: Finding) -> None:
    if finding not in seen:
        findings.append(finding)
        seen.add(finding)


def normalize_version(raw: str) -> str:
    raw = raw.strip().strip('"').strip("'")
    raw = raw.lstrip("^~<>= ")
    return raw


def relative_display_path(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def scan_package_json(path: Path, root: Path, findings: List[Finding], seen: set[Finding]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        add_finding(
            findings,
            seen,
            Finding("parse_error", relative_display_path(path, root), f"Could not parse package.json: {exc}"),
        )
        return

    dep_sections = [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "overrides",
        "resolutions",
    ]

    for section in dep_sections:
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg, version in block.items():
            if not isinstance(version, str):
                continue
            if pkg not in SUSPICIOUS_PACKAGES:
                continue

            normalized = normalize_version(version)
            if normalized in SUSPICIOUS_PACKAGES[pkg]:
                add_finding(
                    findings,
                    seen,
                    Finding(
                        "suspicious_dependency",
                        relative_display_path(path, root),
                        f"{section}: {pkg} -> {version}",
                    ),
                )
            else:
                add_finding(
                    findings,
                    seen,
                    Finding(
                        "watch_dependency",
                        relative_display_path(path, root),
                        f"{section}: {pkg} -> {version}",
                    ),
                )


def scan_package_lock(path: Path, root: Path, findings: List[Finding], seen: set[Finding]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        add_finding(
            findings,
            seen,
            Finding("parse_error", relative_display_path(path, root), f"Could not parse package-lock.json: {exc}"),
        )
        return

    display = relative_display_path(path, root)
    lockfile_version = data.get("lockfileVersion")
    packages = data.get("packages")

    if isinstance(lockfile_version, int) and lockfile_version >= 2 and isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not isinstance(meta, dict):
                continue
            name = meta.get("name")
            version = meta.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                continue
            if name not in SUSPICIOUS_PACKAGES:
                continue

            kind = "suspicious_lock_entry" if version in SUSPICIOUS_PACKAGES[name] else "watch_lock_entry"
            add_finding(
                findings,
                seen,
                Finding(kind, display, f"packages[{pkg_path!r}] => {name}@{version}"),
            )
        return

    def walk_dependencies(node: Dict[str, Any], prefix: str = "") -> None:
        deps = node.get("dependencies")
        if not isinstance(deps, dict):
            return
        for name, meta in deps.items():
            if not isinstance(meta, dict):
                continue
            version = meta.get("version")
            location = f"{prefix}/{name}" if prefix else name
            if isinstance(version, str) and name in SUSPICIOUS_PACKAGES:
                kind = "suspicious_lock_entry" if version in SUSPICIOUS_PACKAGES[name] else "watch_lock_entry"
                add_finding(
                    findings,
                    seen,
                    Finding(kind, display, f"dependencies[{location}] => {name}@{version}"),
                )
            walk_dependencies(meta, location)

    walk_dependencies(data)


def _scan_pnpm_entries(text: str) -> Iterable[tuple[str, str]]:
    pattern = re.compile(r"^\s*/?(?P<name>(?:@[^/\s:@]+/)?[^@\s:]+)@(?P<version>[^:(\s]+)(?::|\()", re.MULTILINE)
    for match in pattern.finditer(text):
        yield match.group("name"), match.group("version")


def scan_pnpm_lock(path: Path, root: Path, findings: List[Finding], seen: set[Finding]) -> None:
    text = safe_read_text(path)
    if not text:
        return

    display = relative_display_path(path, root)
    seen_packages: Dict[str, set[str]] = {}
    for name, version in _scan_pnpm_entries(text):
        seen_packages.setdefault(name, set()).add(version)
        if name not in SUSPICIOUS_PACKAGES:
            continue
        kind = "suspicious_pnpm_lock_entry" if version in SUSPICIOUS_PACKAGES[name] else "watch_pnpm_lock_entry"
        add_finding(findings, seen, Finding(kind, display, f"{name}@{version}"))


def _extract_yarn_entries(text: str) -> Iterable[tuple[str, str, int]]:
    current_selector: str | None = None
    selector_line = 0
    version: str | None = None

    lines = text.splitlines()
    for index, line in enumerate(lines, start=1):
        if line and not line.startswith((" ", "\t")) and line.endswith(":"):
            if current_selector and version is not None:
                yield current_selector, version, selector_line
            current_selector = line[:-1]
            selector_line = index
            version = None
            continue

        if current_selector is None:
            continue

        match = re.match(r'^\s+version\s+"([^"]+)"\s*$', line)
        if match:
            version = match.group(1)

    if current_selector and version is not None:
        yield current_selector, version, selector_line


def selector_mentions_package(selector: str, package_name: str) -> bool:
    plain = selector.replace('"', "")
    for part in [item.strip() for item in plain.split(",")]:
        if part == package_name:
            return True
        if part.startswith(f"{package_name}@"):
            return True
    return False


def scan_yarn_lock(path: Path, root: Path, findings: List[Finding], seen: set[Finding]) -> None:
    text = safe_read_text(path)
    if not text:
        return

    display = relative_display_path(path, root)
    for selector, version, line in _extract_yarn_entries(text):
        for package_name, bad_versions in SUSPICIOUS_PACKAGES.items():
            if not selector_mentions_package(selector, package_name):
                continue
            kind = "suspicious_yarn_lock_entry" if version in bad_versions else "watch_yarn_lock_entry"
            add_finding(findings, seen, Finding(kind, display, f"{package_name}@{version}", line=line))


def scan_text_file(path: Path, root: Path, findings: List[Finding], seen: set[Finding]) -> None:
    text = safe_read_text(path)
    if not text:
        return

    display = relative_display_path(path, root)
    lines = text.splitlines()

    for line_no, line in enumerate(lines, start=1):
        for ioc in TEXT_IOCS:
            if ioc in line:
                add_finding(findings, seen, Finding("ioc_text_match", display, ioc, line=line_no))

    install_line_re = re.compile(r"\b(?:npm\s+(?:install|i)|yarn\s+install|pnpm\s+install)\b")
    suspicious_ref_re = re.compile(r"\b(?:axios|plain-crypto-js)\b")

    for idx, line in enumerate(lines):
        if not install_line_re.search(line):
            continue

        window = "\n".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)])
        if suspicious_ref_re.search(window):
            add_finding(
                findings,
                seen,
                Finding(
                    "install_reference",
                    display,
                    "install command near suspicious package reference",
                    line=idx + 1,
                ),
            )


def scan_repo(root: Path) -> List[Finding]:
    findings: List[Finding] = []
    seen: set[Finding] = set()

    for path in walk_files(root):
        name = path.name

        if name == "package.json":
            scan_package_json(path, root, findings, seen)
        elif name == "package-lock.json":
            scan_package_lock(path, root, findings, seen)
        elif name == "pnpm-lock.yaml":
            scan_pnpm_lock(path, root, findings, seen)
        elif name == "yarn.lock":
            scan_yarn_lock(path, root, findings, seen)
        else:
            scan_text_file(path, root, findings, seen)

    return findings


def summarize(findings: List[Finding]) -> tuple[int, int]:
    bad = 0
    watch = 0
    for finding in findings:
        if finding.kind.startswith("suspicious") or finding.kind == "ioc_text_match":
            bad += 1
        elif finding.kind.startswith("watch"):
            watch += 1
    return bad, watch


def print_report(findings: List[Finding]) -> None:
    if not findings:
        print("No matching indicators found.")
        return

    print("Findings:")
    for finding in findings:
        location = finding.file
        if finding.line is not None:
            location = f"{location}:{finding.line}"
        print(f"- [{finding.kind}] {location} :: {finding.detail}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Scan a repo for suspicious npm package/version indicators.")
    parser.add_argument("target", help="owner/repo for gh clone, or local repo path")
    parser.add_argument("--ref", help="branch or tag to clone when target is owner/repo")
    parser.add_argument("--keep-clone", action="store_true", help="keep temporary clone directory")
    args = parser.parse_args()

    cleanup_root: Path | None = None

    normalized_target = normalize_remote_target(args.target)

    if is_repo_spec(normalized_target):
        repo_root = clone_repo(normalized_target, args.ref)
        cleanup_root = repo_root.parent
        print(f"[INFO] Cloned {normalized_target} into {repo_root}")
    else:
        repo_root = Path(args.target).expanduser().resolve()
        if not repo_root.exists():
            print(f"[ERROR] Path does not exist: {repo_root}", file=sys.stderr)
            sys.exit(2)
        if not repo_root.is_dir():
            print(f"[ERROR] Path is not a directory: {repo_root}", file=sys.stderr)
            sys.exit(2)

    findings = scan_repo(repo_root)
    print_report(findings)

    bad, watch = summarize(findings)
    print()
    print(f"Summary: {bad} suspicious hit(s), {watch} watch hit(s)")

    if cleanup_root and not args.keep_clone:
        shutil.rmtree(cleanup_root, ignore_errors=True)

    if bad > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
