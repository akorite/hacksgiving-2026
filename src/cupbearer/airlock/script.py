from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from ..canaries import canary_env, new_canaries, plant_canaries, scan_canaries
from ..models import Artifact, CanaryToken, ExecEvent, ForensicBundle, NetworkActivity

AUDIT_LAUNCHER = r"""
import json, os, runpy, sys

log_path, target = sys.argv[1], sys.argv[2]
sys.argv = [target]
prefixes = tuple(
    os.path.normcase(os.path.abspath(p))
    for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, getattr(sys, "base_exec_prefix", ""))
    if p
)
log_abs = os.path.normcase(os.path.abspath(log_path))
fh = open(log_path, "a", encoding="utf-8", buffering=1)
count = 0

truncated = False

def _emit(event, **detail):
    global count, truncated
    if count >= 60:
        if not truncated:
            truncated = True
            try:
                fh.write(json.dumps({"event": "audit-truncated"}) + "\n")
            except OSError:
                pass
        return
    count += 1
    try:
        fh.write(json.dumps({"event": event, **detail}) + "\n")
    except OSError:
        pass

def _hook(event, args):
    if event == "open" and args:
        raw = args[0]
        if isinstance(raw, (str, bytes, os.PathLike)):
            path = os.fsdecode(raw)
            norm = os.path.normcase(os.path.abspath(path))
            if norm == log_abs or norm.startswith(prefixes):
                return
            mode = str(args[1]) if len(args) > 1 and args[1] is not None else "r"
            _emit("open", path=path, mode=mode)
    elif event == "socket.__new__":
        _emit("socket.__new__")
    elif event == "socket.connect" and len(args) >= 2:
        _emit("socket.connect", address=repr(args[1]))
    elif event == "socket.getaddrinfo" and args:
        _emit("socket.getaddrinfo", host=str(args[0]), port=str(args[1]) if len(args) > 1 else "")
    elif event == "urllib.Request" and args:
        _emit("urllib.Request", url=str(args[0]))
    elif event == "subprocess.Popen" and args:
        _emit("subprocess.Popen", argv=repr(args[0])[:240])
    elif event == "os.system" and args:
        _emit("os.system", cmd=str(args[0])[:240])
    elif event.startswith(("ctypes.", "os.exec", "os.posix_spawn", "os.spawn", "os.fork")):
        _emit(event)

sys.addaudithook(_hook)
try:
    runpy.run_path(target, run_name="__main__")
finally:
    fh.close()
"""

STRACE_OPEN_RE = re.compile(r'openat\([^,]+,\s*"([^"]+)"')
STRACE_CONNECT_RE = re.compile(r'connect\([^,]+,\s*\{[^}]*sin_addr=inet_addr\("([^"]+)"\)')
STRACE_EXEC_RE = re.compile(r'execve\("([^"]+)"')


def command_for(path: Path, audit_log: Path) -> tuple[list[str], str]:
    suffix = path.suffix.lower()
    if suffix == ".py":
        strace = shutil.which("strace")
        if strace and os.name == "posix":
            return [
                strace, "-f", "-qq", "-e", "trace=openat,connect,execve",
                "-o", str(audit_log), sys.executable, str(path),
            ], "strace"
        return [sys.executable, "-c", AUDIT_LAUNCHER, str(audit_log), str(path)], "python-audit"
    if suffix in {".sh", ".bash"}:
        shell = shutil.which("bash") or shutil.which("sh")
        if shell:
            strace = shutil.which("strace")
            if strace:
                return [
                    strace, "-f", "-qq", "-e", "trace=openat,connect,execve",
                    "-o", str(audit_log), shell, str(path),
                ], "strace"
            return [shell, str(path)], "none"
    if suffix in {".ps1"}:
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if shell:
            return [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(path)], "none"
    return [str(path)], "none"


def _match_canary_path(raw_path: str, root: Path, canaries: list[CanaryToken]) -> CanaryToken | None:
    try:
        resolved = Path(raw_path)
        if not resolved.is_absolute():
            resolved = root / resolved
        norm = os.path.normcase(os.path.abspath(resolved))
    except (OSError, ValueError):
        return None
    for token in canaries:
        rel = token.planted_path
        if not rel and token.kind == "beacon_url":
            rel = "canary/beacon.url"
        elif not rel and token.kind == "dns_host":
            rel = "canary/dns.host"
        if not rel:
            continue
        target_norm = os.path.normcase(os.path.abspath(root / rel))
        if norm == target_norm:
            return token
    return None


def _parse_python_audit(
    audit_log: Path, root: Path, canaries: list[CanaryToken],
) -> tuple[list[ExecEvent], list[str], list[str]]:
    events: list[ExecEvent] = []
    canary_hits: list[str] = []
    net_hosts: list[str] = []
    if not audit_log.exists():
        return events, canary_hits, net_hosts
    for line in audit_log.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        ev_name = str(entry.pop("event", "unknown"))
        events.append(ExecEvent(type="audit", name=ev_name, detail=entry))
        if ev_name == "open":
            hit = _match_canary_path(str(entry.get("path", "")), root, canaries)
            if hit:
                canary_hits.append(hit.value)
        elif ev_name == "socket.__new__":
            net_hosts.append("raw-socket")
        elif ev_name == "socket.getaddrinfo":
            host = str(entry.get("host", "")).strip()
            if host:
                net_hosts.append(host)
        elif ev_name == "socket.connect":
            net_hosts.append(str(entry.get("address", "")))
        elif ev_name == "urllib.Request":
            net_hosts.append(str(entry.get("url", "")))
    return events, canary_hits, net_hosts


def _parse_strace_audit(
    audit_log: Path, root: Path, canaries: list[CanaryToken],
) -> tuple[list[ExecEvent], list[str], list[str]]:
    events: list[ExecEvent] = []
    canary_hits: list[str] = []
    net_hosts: list[str] = []
    if not audit_log.exists():
        return events, canary_hits, net_hosts
    lines = audit_log.read_text(encoding="utf-8", errors="replace").splitlines()
    truncated = len(lines) > 5000
    for line in lines[:5000]:
        if m := STRACE_OPEN_RE.search(line):
            path = m.group(1)
            hit = _match_canary_path(path, root, canaries)
            if hit:
                canary_hits.append(hit.value)
                events.append(ExecEvent(type="audit", name="openat", detail={"path": path}))
        elif m := STRACE_CONNECT_RE.search(line):
            addr = m.group(1)
            net_hosts.append(addr)
            events.append(ExecEvent(type="audit", name="connect", detail={"address": addr}))
        elif m := STRACE_EXEC_RE.search(line):
            events.append(ExecEvent(type="audit", name="execve", detail={"path": m.group(1)}))
    if truncated:
        events.append(ExecEvent(type="audit", name="audit-truncated", detail={"limit": 5000}))
    return events, canary_hits, net_hosts


def analyze_script(
    path: Path, outdir: Path, artifact: Artifact, timeout: int = 15,
    *, repo_root: Path | None = None,
) -> ForensicBundle:
    bundle = ForensicBundle(artifact=artifact)
    if path.is_file():
        try:
            bundle.extracted.raw_text_excerpt = path.read_text(encoding="utf-8", errors="replace")[:4000]
        except OSError:
            pass
    canaries = new_canaries()
    bundle.canaries = canaries
    outdir.mkdir(parents=True, exist_ok=True)
    audit_log = outdir / "audit.jsonl"
    if audit_log.exists():
        audit_log.unlink()
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="cupbearer-detonate-") as tmp:
        root = Path(tmp)
        plant_canaries(root, canaries)
        if repo_root:
            copied_repo = root / "repo"
            shutil.copytree(repo_root, copied_repo, symlinks=False)
            try:
                relative = path.resolve().relative_to(repo_root.resolve())
            except ValueError:
                relative = Path(path.name)
            target = copied_repo / relative
        else:
            target = root / path.name
            if path.is_dir():
                shutil.copytree(path, target, dirs_exist_ok=True)
            else:
                shutil.copy2(path, target)
        argv, tracer = command_for(target, audit_log)
        bundle.events.append(ExecEvent(type="process", name="spawn", detail={"target": target.name, "tracer": tracer}))
        env = canary_env(canaries, root)
        if repo_root:
            env["PYTHONPATH"] = str(root / "repo")
        try:
            proc = subprocess.run(
                argv,
                check=False,
                cwd=root,
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
            )
            bundle.analyzer_stdout = proc.stdout[-8000:]
            bundle.analyzer_stderr = proc.stderr[-8000:]
            bundle.events.append(ExecEvent(type="process", name="exit", detail={"returncode": proc.returncode, "duration_ms": int((time.monotonic() - started) * 1000)}))
        except subprocess.TimeoutExpired as exc:
            bundle.timed_out = True
            bundle.analyzer_stdout = (exc.stdout or "")[-8000:] if isinstance(exc.stdout, str) else ""
            bundle.analyzer_stderr = (exc.stderr or "")[-8000:] if isinstance(exc.stderr, str) else ""
            bundle.events.append(ExecEvent(type="signal", name="timeout", detail={"seconds": timeout}))
        except (OSError, UnicodeError):
            bundle.error = "script-execution-failed"
            bundle.events.append(ExecEvent(type="process", name="execution-failed"))

        if tracer == "python-audit":
            audit_events, audit_canaries, audit_hosts = _parse_python_audit(audit_log, root, canaries)
        elif tracer == "strace":
            audit_events, audit_canaries, audit_hosts = _parse_strace_audit(audit_log, root, canaries)
        else:
            audit_events, audit_canaries, audit_hosts = [], [], []
        bundle.events.extend(audit_events)
        if tracer in {"python-audit", "strace"} and (not audit_log.exists() or not audit_log.read_text(encoding="utf-8", errors="replace").strip()):
            bundle.partial_coverage = True
        if tracer == "python-audit" and any(
            event.name in {"subprocess.Popen", "os.system"} or event.name.startswith(("ctypes.", "os.exec", "os.posix_spawn", "os.spawn", "os.fork"))
            for event in audit_events
        ):
            bundle.partial_coverage = True
        if any(event.name == "audit-truncated" for event in audit_events):
            bundle.partial_coverage = True

        observable = bundle.analyzer_stdout + "\n" + bundle.analyzer_stderr
        try:
            observable += "\n" + "\n".join(
                p.read_text(errors="ignore")[:20000]
                for p in root.rglob("*")
                if p.is_file() and not ({"canary", ".aws"} & set(p.parts)) and p.stat().st_size < 20000
            )
        except (OSError, UnicodeError):
            bundle.events.append(ExecEvent(type="file", name="source-scan-unavailable"))

        text_canaries = scan_canaries(observable, canaries)
        bundle.canary_hits = list(dict.fromkeys([*audit_canaries, *text_canaries]))
        beacon_hosts = [c.value for c in canaries if c.kind in {"beacon_url", "dns_host"} and c.value in observable]
        all_hosts = list(dict.fromkeys([*audit_hosts, *beacon_hosts]))
        bundle.network = NetworkActivity(
            attempted=bool(all_hosts),
            hosts=all_hosts,
            blocked_hosts=all_hosts,
        )
    (outdir / "stdout.txt").write_text(bundle.analyzer_stdout, encoding="utf-8")
    (outdir / "stderr.txt").write_text(bundle.analyzer_stderr, encoding="utf-8")
    return bundle
