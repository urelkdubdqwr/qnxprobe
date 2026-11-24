# qnxprobe

Host-based static scanner that flags **real-time hazards** in QNX 8.0 / embedded C
projects. Pure Python 3 (stdlib only), runs on your dev host — no target, no
compiler, no QNX SDK required.

## Install / run

**Environment:** QNX version scanned — 8.0. Target — host dev machine (no QNX
target board or QEMU; the scanner reads QNX 8.0 / embedded C sources). Toolchain —
CPython 3.11+ (stdlib only; `pytest` sole dev dependency).

```sh
pip install -r requirements.txt      # pytest, for the tests only
python -m qnxprobe <dir>             # human-readable report
python -m qnxprobe <dir> --json      # machine-readable JSON
```

Single files work too (`python -m qnxprobe src/gpio.c`). Scans `.c .h .cc .cpp .hpp`
recursively, skipping `.git`, `build`, `obj`, `node_modules`, `.venv` and dotdirs.

## Checks

| rule            | what it catches                                                     | severity |
|-----------------|---------------------------------------------------------------------|----------|
| `malloc-free`   | `malloc/calloc/realloc/free/strdup` — heap is not real-time safe     | error inside an ISR, else warning |
| `stdio`         | `printf/fprintf/sprintf/snprintf/puts/putchar/scanf/perror/...`      | error inside an ISR, else warning |
| `unbounded-loop`| `while(1)` / `while(true)` / `for(;;)` with no `break`/`return`/`goto` in the body | warning |
| `isr-volatile`  | file-scope global written/read by an ISR (and by non-ISR code) with no `volatile` | error when shared with non-ISR code, else warning |
| `qnx-include`   | Neutrino API (`MsgSend`, `InterruptAttach`, `ChannelCreate`, `ThreadCtl`, ...) used without `#include <sys/neutrino.h>` | warning |

Comments and string literals are masked before matching, so `printf(` inside a
comment or `"free("` inside a string is not reported. Every finding carries the
file, the line and the offending call/declaration.

## How the heuristics work

* **ISR detection** — a function is treated as an ISR when its name suggests one
  (`isr`, `irq`, `interrupt`, `handler`, `sig`) or the 200 characters before its
  definition mention `interrupt`. Findings *inside* an ISR are escalated to
  `error`; the same call in a plain thread is a `warning`.
* **Globals** — declarations at brace-depth 0 (outside every function body) are
  collected, then intersected with the identifiers used inside ISR bodies.
  `volatile` in the declaration suppresses the finding.
* The checks are textual heuristics: they deliberately trade precision for a
  zero-setup scan. See `ponytail:` notes in `qnxprobe/scan.py` for the known
  ceilings.

## Output

Human:

```
hazard.c:9:  ERROR   [malloc-free] malloc() at line 9: heap use is not real-time safe and is inside an ISR
hazard.c:21: WARNING [unbounded-loop] while (1) at line 21: no break/return/goto in body
```

JSON (`--json`): `{"tool", "root", "summary": {total, by_severity, by_rule, files_scanned}, "findings": [{file, line, rule, severity, message}]}`.

## Exit codes

`0` clean (default), `1` when `--fail-on error|warning` matches a finding,
`2` when the path does not exist. Handy in CI:

```sh
python -m qnxprobe src --fail-on error
```

## API

```python
from qnxprobe import scan_path, scan_source
scan_path("src")                       # -> report dict
scan_source(open("isr.c").read(), "isr.c")   # -> [Finding, ...]
```

## Tests

```sh
python -m pytest tests -q
```

`tests/fixtures/*.c` are real C sources (hazardous, clean, comment-noise) used by
the suite; `tests/test_scan.py` covers each rule, line numbers, severity
escalation, masking, tree scanning and the CLI (text, JSON, exit codes).
