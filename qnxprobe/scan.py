"""Static scanner: finds real-time hazards in QNX/embedded C sources.

All checks are text/heuristic based (no compiler needed). Comments and string
literals are masked out before analysis so offsets stay line-accurate.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, asdict

SOURCE_EXT = (".c", ".h", ".cc", ".cpp", ".hpp")
SKIP_DIRS = {".git", ".svn", "__pycache__", "build", "node_modules", ".venv", "obj"}

RULES = {
    "malloc-free": "dynamic memory (malloc/calloc/realloc/free) - not real-time safe",
    "stdio": "stdio call (printf/puts/...) - blocking I/O in RT context",
    "unbounded-loop": "unbounded loop with no break/return/goto",
    "isr-volatile": "global used from ISR and elsewhere without volatile",
    "qnx-include": "QNX API used without #include <sys/neutrino.h>",
}

HEAP_FUNCS = ("malloc", "calloc", "realloc", "free", "strdup")
STDIO_FUNCS = (
    "printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf",
    "puts", "fputs", "putchar", "putc", "fputc", "getchar", "scanf",
    "fscanf", "sscanf", "gets", "perror",
)
# QNX Neutrino APIs declared in <sys/neutrino.h>
QNX_APIS = (
    "ChannelCreate", "ChannelDestroy", "ConnectAttach", "ConnectDetach",
    "MsgSend", "MsgSendv", "MsgReceive", "MsgReceivev", "MsgReply", "MsgReplyv",
    "MsgError", "MsgSendPulse", "MsgDeliverEvent", "MsgCurrent",
    "InterruptAttach", "InterruptAttachEvent", "InterruptDetach", "InterruptWait",
    "InterruptMask", "InterruptUnmask", "InterruptLock", "InterruptUnlock",
    "ThreadCtl", "ThreadCtlExt", "TraceEvent", "SchedCtl",
    "SyncTypeCreate", "SyncDestroy", "SyncMutexLock", "SyncCondvarWait",
    "SIGEV_INTR_INIT", "SIGEV_PULSE_INIT", "SIGEV_UNBLOCK_INIT",
)

HEAP_RE = re.compile(r"\b(%s)\s*\(" % "|".join(HEAP_FUNCS))
STDIO_RE = re.compile(r"\b(%s)\s*\(" % "|".join(STDIO_FUNCS))
LOOP_RE = re.compile(r"\bwhile\s*\(\s*(?:1|true|TRUE)\s*\)|\bfor\s*\(\s*;\s*;\s*\)")
NONVOLATILE_GLOBAL_RE = re.compile(
    r"^[ \t]*(?:static[ \t]+|extern[ \t]+|const[ \t]+|struct[ \t]+\w+[ \t]+|"
    r"enum[ \t]+\w+[ \t]+|union[ \t]+\w+[ \t]+|unsigned[ \t]+|signed[ \t]+|long[ \t]+|"
    r"short[ \t]+)*[\w\*]+(?:[ \t]+[\w\*]+)*[ \t]+([A-Za-z_]\w*)[ \t]*(?:\[[^\]]*\])?[ \t]*(?:=|;)"
)
FUNC_RE = re.compile(
    r"^[ \t]*(?:[A-Za-z_]\w*[\s\*]+)+\*?[ \t]*([A-Za-z_]\w*)[ \t]*\(([^;{}]*)\)[ \t\r\n]*\{",
    re.MULTILINE,
)
KEYWORDS = {"if", "else", "while", "for", "switch", "do", "return", "sizeof", "case"}
ISR_NAME_RE = re.compile(r"(?i)(isr|irq|interrupt|handler|sig)")
PREPROC_RE = re.compile(r"(?m)^[ \t]*#[^\n]*(?:\\\n[^\n]*)*")


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    severity: str  # error | warning
    message: str

    def to_dict(self) -> dict:
        return asdict(self)


def _mask(src: str) -> str:
    """Blank out comments + string/char literals, preserving offsets and newlines."""
    out = list(src)
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                out[i] = " "
                i += 1
        elif c == "/" and i + 1 < n and src[i + 1] == "*":
            out[i] = out[i + 1] = " "
            i += 2
            while i < n - 1 and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
            if i + 1 < n:
                out[i + 1] = " "
            i += 2
        elif c in "\"'":
            quote = c
            out[i] = " "
            i += 1
            while i < n and src[i] != quote:
                if src[i] == "\\" and i + 1 < n:
                    out[i] = " "
                    i += 1
                if src[i] != "\n":
                    out[i] = " "
                i += 1
            if i < n:
                out[i] = " "
                i += 1
        else:
            i += 1
    return "".join(out)


def _brace_match(text: str, idx: int) -> int:
    """Index of the '}' matching the '{' at idx, or len(text)."""
    depth = 0
    for i in range(idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _span(text: str, start: int) -> int:
    """End of the statement/body starting at `start` (skips whitespace, handles braces)."""
    i = start
    while i < len(text) and text[i].isspace():
        i += 1
    if i < len(text) and text[i] == "{":
        return _brace_match(text, i)
    j = text.find(";", i)
    return len(text) if j < 0 else j


def _functions(nopre: str) -> list[tuple[str, int, int]]:
    """[(name, start, end)] for every top-level function definition."""
    out = []
    for m in FUNC_RE.finditer(nopre):
        name = m.group(1)
        if name in KEYWORDS or nopre[: m.start()].count("{") != nopre[: m.start()].count("}"):
            continue
        out.append((name, m.start(), _brace_match(nopre, nopre.index("{", m.end() - 1))))
    return out


def scan_source(src: str, filename: str = "<mem>") -> list[Finding]:
    """Scan one C source text and return findings."""
    code = _mask(src)
    nopre = PREPROC_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), code)

    line_starts = [0] + [m.end() for m in re.finditer(r"\n", src)]

    def line_of(off: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= off:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    # ponytail: textual ISR detection (name + 'interrupt' nearby); swap for a
    # clang -ast-dump pass if a real parser is ever available on the host.
    funcs = _functions(nopre)
    isr_funcs = [
        (n, s, e) for (n, s, e) in funcs
        if ISR_NAME_RE.search(n) or "interrupt" in nopre[max(0, s - 200):s].lower()
    ]
    func_names = {n for n, _, _ in funcs}

    def in_isr(off: int) -> bool:
        return any(s <= off <= e for _, s, e in isr_funcs)

    findings: list[Finding] = []

    def add(off: int, rule: str, severity: str, msg: str) -> None:
        findings.append(Finding(filename, line_of(off), rule, severity, msg))

    # (1) dynamic memory
    for m in HEAP_RE.finditer(code):
        fn = m.group(1)
        isr = in_isr(m.start())
        add(m.start(), "malloc-free",
            "error" if isr else "warning",
            f"{fn}() at line {line_of(m.start())}: heap use is not real-time safe"
            + (" and is inside an ISR" if isr else ""))

    # (2) stdio
    for m in STDIO_RE.finditer(code):
        fn = m.group(1)
        isr = in_isr(m.start())
        add(m.start(), "stdio",
            "error" if isr else "warning",
            f"{fn}() at line {line_of(m.start())}: blocking/libc stdio, not RT-safe"
            + (" and is inside an ISR" if isr else ""))

    # (3) unbounded loops
    for m in LOOP_RE.finditer(code):
        body_start = m.end()
        end = _span(nopre, body_start)
        body = nopre[body_start:end]
        if not re.search(r"\b(break|return|goto)\b", body):
            add(m.start(), "unbounded-loop", "warning",
                f"{m.group(0).strip()} at line {line_of(m.start())}: no break/return/goto in body")

    # (4) globals shared with an ISR without volatile
    global_decls: dict[str, tuple[int, bool]] = {}
    depth = 0
    line_no = 0
    for line in nopre.splitlines(keepends=True):
        line_no += 1
        off = line_starts[line_no - 1] if line_no - 1 < len(line_starts) else 0
        inside_fn = any(s <= off <= e for _, s, e in funcs)
        if depth == 0 and not inside_fn and line.strip():
            m = NONVOLATILE_GLOBAL_RE.match(line)
            if m:
                name = m.group(1)
                if name not in func_names and name not in KEYWORDS:
                    global_decls.setdefault(name, (line_no, "volatile" in line))
        depth += line.count("{") - line.count("}")
        depth = max(depth, 0)

    if isr_funcs:
        isr_ids = {m.group(0) for _, s, e in isr_funcs for m in re.finditer(r"\b[A-Za-z_]\w*\b", nopre[s:e])}
        other_ids = {m.group(0) for n, s, e in funcs if (n, s, e) not in isr_funcs
                     for m in re.finditer(r"\b[A-Za-z_]\w*\b", nopre[s:e])}
        for name, (ln, is_volatile) in sorted(global_decls.items(), key=lambda kv: kv[1][0]):
            if is_volatile or name not in isr_ids:
                continue
            shared = name in other_ids
            add(line_starts[ln - 1] if ln - 1 < len(line_starts) else 0, "isr-volatile",
                "error" if shared else "warning",
                f"global '{name}' declared at line {ln} has no volatile"
                + (" but is read/written by both an ISR and non-ISR code" if shared
                   else " and is used inside an ISR"))

    # (5) QNX API without <sys/neutrino.h>
    # ponytail: per-file include check only (no include-graph resolution); an
    # include in a shared project header would be a false positive.
    has_include = bool(re.search(r'#\s*include\s*[<"]sys/neutrino\.h[>"]', code))
    if not has_include:
        used, first = [], None
        for api in QNX_APIS:
            m = re.search(r"\b%s\b" % re.escape(api), code)
            if m:
                used.append(api)
                first = m.start() if first is None else min(first, m.start())
        if used:
            add(first, "qnx-include", "warning",
                "QNX API used without #include <sys/neutrino.h>: " + ", ".join(sorted(used)))

    # dedupe (repeat includes / .c + .h copies) and sort
    uniq = {(f.line, f.rule, f.message): f for f in findings}
    return sorted(uniq.values(), key=lambda f: (f.line, f.rule, f.message))


def iter_sources(root: str) -> list[str]:
    if os.path.isfile(root):
        return [root]
    paths = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        paths += [os.path.join(dirpath, f) for f in filenames if f.endswith(SOURCE_EXT)]
    return sorted(paths)


def scan_path(root: str, as_json: bool = False) -> dict:
    """Scan a file or directory tree. Returns the report dict (also used for --json)."""
    root = os.path.abspath(root)
    if not os.path.exists(root):
        raise FileNotFoundError(root)
    findings: list[Finding] = []
    files = iter_sources(root)
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            continue
        rel = os.path.relpath(path, root if os.path.isdir(root) else os.path.dirname(root))
        findings += scan_source(text, rel)

    summary = {"total": len(findings), "by_severity": {}, "by_rule": {}, "files_scanned": len(files)}
    for f in findings:
        summary["by_severity"][f.severity] = summary["by_severity"].get(f.severity, 0) + 1
        summary["by_rule"][f.rule] = summary["by_rule"].get(f.rule, 0) + 1
    return {
        "tool": "qnxprobe",
        "root": root,
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }


def format_text(report: dict) -> str:
    """Human-readable rendering of a report dict."""
    lines = [
        f"qnxprobe: scanned {report['summary']['files_scanned']} file(s) under {report['root']}",
        "",
    ]
    if not report["findings"]:
        lines.append("no hazards found.")
        return "\n".join(lines)
    for f in report["findings"]:
        lines.append(f"{f['file']}:{f['line']}: {f['severity'].upper():7s} [{f['rule']}] {f['message']}")
    s = report["summary"]
    lines += ["", f"{s['total']} finding(s): " + ", ".join(
        f"{k}={v}" for k, v in sorted(s["by_severity"].items()))]
    return "\n".join(lines)


def dumps(report: dict) -> str:
    return json.dumps(report, indent=2)
