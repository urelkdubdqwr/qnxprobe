"""pytest suite for qnxprobe. Fixtures are real C sources under fixtures/."""

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qnxprobe.scan import Finding, format_text, scan_path, scan_source  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures")
ROOT = os.path.dirname(HERE)


def load(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as fh:
        return fh.read()


def rules(name):
    return [f.rule for f in scan_source(load(name), name)]


def by_rule(name, rule):
    return [f for f in scan_source(load(name), name) if f.rule == rule]


# --- rule 1: dynamic memory -------------------------------------------------

def test_malloc_flagged():
    f = by_rule("hazard.c", "malloc-free")
    assert f, "malloc/free not detected"
    assert any("malloc" in x.message for x in f)
    assert any("free" in x.message for x in f)


def test_malloc_in_isr_is_error():
    f = by_rule("hazard.c", "malloc-free")
    assert all(x.severity == "error" for x in f), "heap inside ISR must be an error"


def test_malloc_line_numbers():
    f = sorted(by_rule("hazard.c", "malloc-free"), key=lambda x: x.line)
    assert f[0].line == 9  # char *buf = malloc(64);


def test_malloc_outside_isr_is_warning():
    src = "int main(void) {\n    void *p = malloc(8);\n    return 0;\n}\n"
    [f] = scan_source(src, "x.c")
    assert (f.rule, f.severity, f.line) == ("malloc-free", "warning", 2)


# --- rule 2: stdio ----------------------------------------------------------

def test_stdio_flagged():
    f = by_rule("hazard.c", "stdio")
    fns = {m for x in f for m in ("printf", "puts") if m + "(" in x.message}
    assert "printf" in fns
    assert any(x.severity == "error" for x in f)   # printf inside ISR


def test_puts_detected():
    [f] = scan_source("void f(void) { puts(\"hi\"); }\n", "y.c")
    assert f.rule == "stdio" and "puts" in f.message


def test_clean_file_has_no_stdio():
    assert by_rule("clean.c", "stdio") == []


# --- rule 3: unbounded loops ------------------------------------------------

def test_unbounded_while_flagged():
    f = by_rule("hazard.c", "unbounded-loop")
    assert len(f) == 1 and f[0].line == 21


def test_unbounded_for_flagged():
    [f] = scan_source("void f(void) {\n  for (;;) { g(); }\n}\n", "z.c")
    assert f.rule == "unbounded-loop" and f.line == 2


def test_loop_with_break_not_flagged():
    assert scan_source("void f(void) { while (1) { if (x) break; } }\n", "z.c") == []


def test_loop_with_return_not_flagged():
    assert by_rule("clean.c", "unbounded-loop") == []


def test_nested_unbounded_loop_inner_flagged():
    src = "void f(void) {\n  while (1) { if (x) break; for (;;) { g(); } }\n}\n"
    [f] = scan_source(src, "z.c")
    assert f.line == 2 and "for" in f.message


# --- rule 4: ISR globals without volatile ----------------------------------

def test_nonvolatile_shared_global_flagged():
    f = by_rule("hazard.c", "isr-volatile")
    assert len(f) == 1
    assert f[0].severity == "error" and "samples" in f[0].message and f[0].line == 4


def test_volatile_global_ok():
    src = "#include <sys/neutrino.h>\nstatic volatile int t;\nvoid isr(void) { t++; }\nint main(void) { return t; }\n"
    assert scan_source(src, "v.c") == []


def test_global_only_used_in_main_ok():
    assert by_rule("hazard.c", "isr-volatile")[0].message.count("local_only") == 0
    assert not any("local_only" in f.message for f in scan_source(load("hazard.c"), "hazard.c"))


def test_isr_only_global_is_warning():
    src = "static int flag;\nvoid my_isr(void) { flag = 1; }\n"
    [f] = scan_source(src, "i.c")
    assert (f.rule, f.severity) == ("isr-volatile", "warning")


# --- rule 5: QNX API without <sys/neutrino.h> -------------------------------

def test_missing_neutrino_include_flagged():
    f = by_rule("hazard.c", "qnx-include")
    assert len(f) == 1 and "InterruptAttach" in f[0].message


def test_neutrino_include_present_ok():
    src = "#include <sys/neutrino.h>\nint f(void) { return MsgSend(1, 0, 0, 0, 0); }\n"
    assert scan_source(src, "n.c") == []


def test_msg_api_needs_include():
    src = "int f(void) { return ChannelCreate(0); }\n"
    [f] = scan_source(src, "n.c")
    assert f.rule == "qnx-include"


# --- comment / string masking ----------------------------------------------

def test_comments_and_strings_ignored():
    assert scan_source(load("comments.c"), "comments.c") == []


# --- tree scan / report / CLI ----------------------------------------------

def test_scan_path_tree(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "a.c").write_text("int main(void){ void *p = malloc(1); return 0; }\n")
    (tmp_path / "b.h").write_text("static int g;\n")
    (tmp_path / "skip.txt").write_text("malloc(1);\n")
    report = scan_path(str(tmp_path))
    assert report["summary"]["files_scanned"] == 2
    assert {f["file"] for f in report["findings"]} == {"sub/a.c"}


def test_clean_tree_has_no_findings():
    report = scan_path(os.path.join(FIXTURES, "clean.c"))
    assert report["summary"]["total"] == 0
    assert format_text(report).endswith("no hazards found.")


def test_report_json_shape():
    report = scan_path(FIXTURES)
    assert report["tool"] == "qnxprobe"
    assert report["summary"]["total"] == len(report["findings"])
    assert sum(report["summary"]["by_severity"].values()) == report["summary"]["total"]
    json.dumps(report)


def test_missing_path_raises():
    with pytest.raises(FileNotFoundError):
        scan_path("/nope/definitely/missing")


def test_cli_text_and_json():
    base = [sys.executable, "-m", "qnxprobe", FIXTURES]
    env = dict(os.environ, PYTHONPATH=ROOT)
    text = subprocess.run(base, capture_output=True, text=True, env=env, cwd=ROOT)
    assert text.returncode == 0, text.stderr
    assert "malloc-free" in text.stdout and "finding(s)" in text.stdout

    js = subprocess.run(base + ["--json"], capture_output=True, text=True, env=env, cwd=ROOT)
    payload = json.loads(js.stdout)
    assert payload["summary"]["files_scanned"] == 3


def test_cli_fail_on_error_exit_code():
    env = dict(os.environ, PYTHONPATH=ROOT)
    res = subprocess.run([sys.executable, "-m", "qnxprobe", FIXTURES, "--fail-on", "error"],
                         capture_output=True, text=True, env=env, cwd=ROOT)
    assert res.returncode == 1

    ok = subprocess.run([sys.executable, "-m", "qnxprobe",
                         os.path.join(FIXTURES, "clean.c"), "--fail-on", "warning"],
                        capture_output=True, text=True, env=env, cwd=ROOT)
    assert ok.returncode == 0


def test_cli_bad_path_exit_code():
    env = dict(os.environ, PYTHONPATH=ROOT)
    res = subprocess.run([sys.executable, "-m", "qnxprobe", "/nope/x"],
                         capture_output=True, text=True, env=env, cwd=ROOT)
    assert res.returncode == 2 and "no such file" in res.stderr
