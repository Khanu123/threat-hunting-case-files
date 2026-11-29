"""Run a hunt and print its evidence as Markdown.

    python -m hunt case01
    python -m hunt all
"""

from __future__ import annotations

import sys

from .hunts import HUNTS, Finding


def render(f: Finding) -> str:
    lines = [f"## {f.case_id}: {f.title}", "", f"**Verdict:** {f.verdict}", ""]
    lines += [f"**Hosts:** {', '.join(sorted(f.hosts))}  ", f"**Accounts:** {', '.join(sorted(f.users)) or '-'}", ""]
    lines += ["### Timeline (generated from the logs)", "", "| Time | Host | Source | What happened |", "|---|---|---|---|"]
    for t in f.timeline:
        lines.append(f"| {t.time} | {t.host} | {t.source} | {t.detail.replace('|', '&#124;')} |")
    lines += ["", "### Indicators", ""]
    for kind, values in sorted(f.iocs.items()):
        for v in sorted(values):
            lines.append(f"- **{kind}:** `{v}`")
    lines += ["", "### MITRE ATT&CK", ""] + [f"- {a}" for a in f.attack]
    if f.notes:
        lines += ["", "### Analyst notes", ""] + [f"- {n}" for n in f.notes]
    return "\n".join(lines) + "\n"


def main(argv: list[str]) -> int:
    if len(argv) != 1 or (argv[0] != "all" and argv[0] not in HUNTS):
        print(f"usage: python -m hunt [{'|'.join(HUNTS)}|all]", file=sys.stderr)
        return 2
    cases = list(HUNTS) if argv[0] == "all" else [argv[0]]
    for case in cases:
        print(render(HUNTS[case]()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
