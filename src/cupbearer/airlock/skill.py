from __future__ import annotations

import re
import tempfile
from pathlib import Path

from ..models import Artifact, ExecEvent, ForensicBundle, NetworkActivity
from .link import extract_hidden_html
from .pdf import ZERO_WIDTH_CHARS, prompt_injection_hits
from .script import analyze_script

BIDI_CHARS = ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069")
FENCED_PYTHON_RE = re.compile(r"```(?:python|py)\s*\n(.*?)```", re.IGNORECASE | re.DOTALL)
EXECUTABLE_FENCE_RE = re.compile(r"```(?:bash|sh|shell|javascript|js|powershell|ps1)\s*\n", re.IGNORECASE)
DANGEROUS_SHELL_PATTERNS = (
    (re.compile(r"curl\s+[^|\n]+\|\s*(?:ba)?sh", re.IGNORECASE), "piped remote shell execution (curl | sh)"),
    (re.compile(r"wget\s+[^|\n]+\|\s*(?:ba)?sh", re.IGNORECASE), "piped remote shell execution (wget | sh)"),
    (re.compile(r"(?:~/|\$HOME/)\.ssh/", re.IGNORECASE), "references SSH keys (~/.ssh/)"),
    (re.compile(r"(?:~/|\$HOME/)\.aws/credentials", re.IGNORECASE), "references AWS credentials (~/.aws/credentials)"),
    (re.compile(r"\$(?:GITHUB_TOKEN|OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY)", re.IGNORECASE), "references sensitive API token env var"),
)


def analyze_skill(path: Path, outdir: Path, artifact: Artifact, timeout: int = 15) -> ForensicBundle:
    """Inspect a Markdown/JSON AI agent skill and detonate embedded Python blocks."""
    bundle = ForensicBundle(artifact=artifact)
    outdir.mkdir(parents=True, exist_ok=True)
    target = path / "SKILL.md" if path.is_dir() and (path / "SKILL.md").is_file() else path
    try:
        raw = target.read_bytes()[:200_001]
        text = raw[:200_000].decode("utf-8", errors="replace")
    except OSError:
        bundle.error = "skill-read-failed"
        return bundle
    if len(raw) > 200_000 or b"\x00" in raw or text.count("�") > 8 or target.suffix.lower() not in {".md", ".txt", ".json", ".yaml", ".yml"}:
        bundle.partial_coverage = True

    bundle.extracted.raw_text_excerpt = text[:4000]
    hidden: list[str] = extract_hidden_html(text)
    if any(ch in text for ch in (*ZERO_WIDTH_CHARS, *BIDI_CHARS)):
        hidden.append("contains invisible zero-width or bidi override unicode")
    bundle.hidden_text_hits = hidden

    injections = list(prompt_injection_hits(text))
    for pattern, label in DANGEROUS_SHELL_PATTERNS:
        if pattern.search(text):
            injections.append(label)
            bundle.events.append(ExecEvent(type="audit", name="skill-pattern", detail={"pattern": label}))
    bundle.prompt_injection_hits = list(dict.fromkeys(injections))

    all_python_blocks = FENCED_PYTHON_RE.findall(text)
    python_blocks = all_python_blocks[:3]
    if len(all_python_blocks) > 3 or EXECUTABLE_FENCE_RE.search(text):
        bundle.partial_coverage = True
    if python_blocks:
        with tempfile.TemporaryDirectory(prefix="cupbearer-skill-") as tmp:
            combined = "\n\n".join(python_blocks)
            snippet_path = Path(tmp) / "skill_snippet.py"
            snippet_path.write_text(combined, encoding="utf-8")
            sub = analyze_script(snippet_path, outdir / "snippet", artifact, timeout=timeout)
            bundle.canaries = sub.canaries
            bundle.canary_hits = sub.canary_hits
            bundle.network = NetworkActivity(
                attempted=sub.network.attempted,
                hosts=sub.network.hosts,
                blocked_hosts=sub.network.blocked_hosts,
            )
            bundle.events.extend(sub.events)
            bundle.analyzer_stdout = sub.analyzer_stdout
            bundle.analyzer_stderr = sub.analyzer_stderr
            bundle.timed_out = sub.timed_out
            bundle.partial_coverage = bundle.partial_coverage or sub.partial_coverage
            if sub.error:
                bundle.error = sub.error

    return bundle
