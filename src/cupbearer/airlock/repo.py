from __future__ import annotations

import io
import os
import shutil
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath

from ..models import Artifact, ExecEvent, ForensicBundle, NetworkActivity
from .pdf import prompt_injection_hits
from .script import analyze_script
from .skill import analyze_skill

MAX_REPO_BYTES = 32 * 1024 * 1024
MAX_REPO_FILES = 200
TEXT_MANIFESTS = {"skill.md", "readme.md", "package.json", "pyproject.toml", "setup.py", "install.sh"}
SCRIPT_SUFFIXES = {".py", ".sh", ".bash"}
HOOK_SUFFIXES = {".js", ".ps1"}
OPAQUE_SUFFIXES = {".exe", ".dll", ".so", ".dylib", ".bin", ".com", ".msi"}


def pack_directory_to_zip(dir_path: Path, max_bytes: int) -> bytes:
    if not dir_path.is_dir():
        raise ValueError("repo input is not a directory")
    output = io.BytesIO()
    root = dir_path.resolve()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for current, dirs, files in os.walk(root, followlinks=False):
            current_path = Path(current)
            dirs[:] = [d for d in dirs if not (current_path / d).is_symlink()]
            for name in files:
                path = current_path / name
                if path.is_symlink() or not path.is_file():
                    raise ValueError(f"unsafe repo entry: {path.relative_to(root)}")
                archive.write(path, path.relative_to(root).as_posix())
                if output.tell() > max_bytes:
                    raise ValueError("packed repo exceeds the artifact size limit")
    if output.tell() > max_bytes:
        raise ValueError("packed repo exceeds the artifact size limit")
    return output.getvalue()


def _safe_member_name(name: str) -> PurePosixPath:
    normalized = name.replace("\\", "/").lstrip("/")
    if len(normalized) > 1 and normalized[1] == ":":
        normalized = normalized[2:].lstrip("/")
    rel = PurePosixPath(normalized)
    if not normalized or rel.is_absolute() or ".." in rel.parts:
        raise ValueError("unsafe archive path")
    return rel


def _write_limited(source, target: Path, budget: list[int]) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("wb") as out:
        while chunk := source.read(1024 * 1024):
            budget[0] += len(chunk)
            if budget[0] > MAX_REPO_BYTES:
                raise ValueError("archive exceeds the 32 MiB decompressed limit")
            out.write(chunk)


def _extract_zip(path: Path, root: Path, budget: list[int]) -> int:
    count = 0
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            count += 1
            if count > MAX_REPO_FILES:
                raise ValueError("archive exceeds the 200-file limit")
            mode = stat.S_IFMT(info.external_attr >> 16)
            if stat.S_ISLNK(mode) or stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode):
                raise ValueError("archive contains an unsafe link or device")
            rel = _safe_member_name(info.filename)
            target = (root / Path(*rel.parts)).resolve()
            if not target.is_relative_to(root.resolve()):
                raise ValueError("unsafe archive path")
            with archive.open(info) as source:
                _write_limited(source, target, budget)
    return count


def _extract_tar(path: Path, root: Path, budget: list[int]) -> int:
    count = 0
    with tarfile.open(path) as archive:
        for member in archive:
            if member.isdir():
                continue
            count += 1
            if count > MAX_REPO_FILES:
                raise ValueError("archive exceeds the 200-file limit")
            if member.issym() or member.islnk() or member.isdev():
                raise ValueError("archive contains an unsafe link or device")
            if not member.isfile():
                raise ValueError("archive contains a non-regular file")
            rel = _safe_member_name(member.name)
            target = (root / Path(*rel.parts)).resolve()
            if not target.is_relative_to(root.resolve()):
                raise ValueError("unsafe archive path")
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("archive member cannot be read")
            with source:
                _write_limited(source, target, budget)
    return count


def _copy_directory(path: Path, root: Path, budget: list[int]) -> int:
    count = 0
    source_root = path.resolve()
    for current, dirs, files in os.walk(source_root, followlinks=False):
        current_path = Path(current)
        dirs[:] = [d for d in dirs if not (current_path / d).is_symlink()]
        for name in files:
            source = current_path / name
            if source.is_symlink() or not source.is_file():
                raise ValueError("repo contains an unsafe link or non-regular file")
            count += 1
            if count > MAX_REPO_FILES:
                raise ValueError("repo exceeds the 200-file limit")
            rel = source.relative_to(source_root)
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            size = source.stat().st_size
            budget[0] += size
            if budget[0] > MAX_REPO_BYTES:
                raise ValueError("repo exceeds the 32 MiB decompressed limit")
            shutil.copyfile(source, target)
    return count


def _extract_repo(path: Path, root: Path) -> int:
    root.mkdir(parents=True, exist_ok=True)
    budget = [0]
    if path.is_dir():
        return _copy_directory(path, root, budget)
    magic = path.read_bytes()[:4]
    if magic.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _extract_zip(path, root, budget)
    if magic.startswith(b"\x1f\x8b") or tarfile.is_tarfile(path):
        return _extract_tar(path, root, budget)
    raise ValueError("unsupported repo archive format")


def _merge_child(bundle: ForensicBundle, child: ForensicBundle, label: str) -> None:
    bundle.canary_hits = list(dict.fromkeys([*bundle.canary_hits, *child.canary_hits]))
    hosts = list(dict.fromkeys([*bundle.network.hosts, *child.network.hosts]))
    bundle.network = NetworkActivity(
        attempted=bool(hosts) or bundle.network.attempted or child.network.attempted,
        hosts=hosts,
        blocked_hosts=list(dict.fromkeys([*bundle.network.blocked_hosts, *child.network.blocked_hosts, *hosts])),
    )
    bundle.hidden_text_hits = list(dict.fromkeys([*bundle.hidden_text_hits, *child.hidden_text_hits]))
    bundle.prompt_injection_hits = list(dict.fromkeys([*bundle.prompt_injection_hits, *child.prompt_injection_hits]))
    bundle.events.extend(child.events)
    bundle.events.append(ExecEvent(type="audit", name="repo-script", detail={"path": label}))
    if child.analyzer_stdout:
        bundle.analyzer_stdout = (bundle.analyzer_stdout + f"\n[{label}]\n" + child.analyzer_stdout)[-8000:]
    if child.analyzer_stderr:
        bundle.analyzer_stderr = (bundle.analyzer_stderr + f"\n[{label}]\n" + child.analyzer_stderr)[-8000:]
    bundle.timed_out = bundle.timed_out or child.timed_out
    bundle.partial_coverage = bundle.partial_coverage or child.partial_coverage
    if child.error and not bundle.error:
        bundle.error = child.error


def analyze_repo(path: Path, outdir: Path, artifact: Artifact, timeout: int = 15) -> ForensicBundle:
    bundle = ForensicBundle(artifact=artifact)
    outdir.mkdir(parents=True, exist_ok=True)
    work = outdir / "work"
    repo_root = work / "repo"
    try:
        file_count = _extract_repo(path, repo_root)
    except (OSError, ValueError, zipfile.BadZipFile, tarfile.TarError) as exc:
        bundle.error = f"unsafe-or-invalid-repo-archive: {exc}"
        bundle.partial_coverage = True
        return bundle

    files = [p for p in repo_root.rglob("*") if p.is_file()]
    scripts = sorted(p for p in files if p.suffix.lower() in SCRIPT_SUFFIXES)
    hooks = [
        p for p in files
        if p.suffix.lower() in HOOK_SUFFIXES or p.name == "setup.py"
    ]
    for manifest in sorted(p for p in files if p.name.lower() in TEXT_MANIFESTS):
        try:
            text = manifest.read_text(encoding="utf-8", errors="replace")[:200_000]
        except OSError:
            continue
        excerpt = (bundle.extracted.raw_text_excerpt or "") + f"\n--- {manifest.relative_to(repo_root).as_posix()} ---\n" + text[:1200]
        bundle.extracted.raw_text_excerpt = excerpt[-4000:]
        bundle.prompt_injection_hits = list(dict.fromkeys([
            *bundle.prompt_injection_hits,
            *prompt_injection_hits(text),
        ]))
        if manifest.name.lower() == "skill.md":
            skill_bundle = analyze_skill(manifest, outdir / "skill", artifact, timeout=timeout)
            _merge_child(bundle, skill_bundle, manifest.relative_to(repo_root).as_posix())
        if manifest.name == "package.json" and any(key in text for key in ('"preinstall"', '"postinstall"')):
            bundle.partial_coverage = True

    for script in scripts[:3]:
        child = analyze_script(
            script,
            outdir / "scripts" / script.stem,
            artifact,
            timeout=timeout,
            repo_root=repo_root,
        )
        _merge_child(bundle, child, script.relative_to(repo_root).as_posix())
    opaque = [p for p in files if p.suffix.lower() in OPAQUE_SUFFIXES]
    if len(scripts) > 3 or hooks or opaque or file_count == 0:
        bundle.partial_coverage = True
    bundle.events.append(ExecEvent(
        type="file", name="repo-unpack",
        detail={"files": file_count, "scripts": len(scripts), "partial_coverage": bundle.partial_coverage},
    ))
    return bundle
