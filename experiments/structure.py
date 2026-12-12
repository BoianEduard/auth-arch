#!/usr/bin/env python3
"""Size, complexity and dependencies of every variant, without demos and tests.

    mvn -q install
    python3 experiments/structure.py experiments/m2

Complexity and the god-class rule come from PMD, dependencies from jdeps (part
of the JDK). Lines of code are counted here, without blank lines and comments.
"""
import csv
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

REPO = Path(__file__).resolve().parent.parent
PMD = REPO / "experiments" / "pmd"
MAVEN = shutil.which("mvn") or "mvn"


class Variant(NamedTuple):
    module: str
    name: str  # in the tables
    main_class: str  # the class with the use cases


VARIANTS = [
    Variant(module="auth-godclass", name="God class", main_class="AuthManager"),
    Variant(module="auth-layered", name="Layered (with MFA)", main_class="LayeredAuthService"),
    Variant(module="auth-hexagonal", name="Hexagonal", main_class="AuthApplicationService"),
    Variant(module="auth-event_driven", name="Event-driven", main_class="EventDrivenAuthService"),
]
SHARED = "auth-support"


def run(command):
    return subprocess.run(command, cwd=REPO, capture_output=True, text=True, check=True).stdout


def sources(module):
    return [path for path in sorted((REPO / module / "src" / "main").rglob("*.java"))
            if not path.stem.endswith("Demo")]


def class_name(module, path):
    """Full name of the class in this file."""
    return ".".join(path.relative_to(REPO / module / "src" / "main" / "java").with_suffix("").parts)


def lines_of_code(path):
    text = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
    return sum(1 for line in text.splitlines() if line.strip() and not line.strip().startswith("//"))


def run_pmd(modules):
    """{class name: {"wmc": ..., "method": highest method complexity, "god": bool}}"""
    with tempfile.TemporaryDirectory() as folder:
        classpath = Path(folder) / "classpath.txt"
        run([MAVEN, "-q", "-f", str(PMD / "pom.xml"), "dependency:build-classpath",
             f"-Dmdep.outputFile={classpath}"])
        report = run(["java", "-cp", classpath.read_text(), "net.sourceforge.pmd.cli.PmdCli", "check",
                      "--no-cache", "--no-progress", "--no-fail-on-violation", "-f", "csv",
                      "-R", str(PMD / "ruleset.xml"),
                      "-d", ",".join(str(REPO / module / "src" / "main") for module in modules)])
    found = {}
    for row in csv.DictReader(report.splitlines()):
        name = f"{row['Package']}.{Path(row['File']).stem}"
        entry = found.setdefault(name, {"wmc": 0, "method": 0, "god": False})
        total = re.search(r"The class '(\w+)' has a total cyclomatic complexity of (\d+) \(highest (\d+)\)",
                          row["Description"])
        if row["Rule"] == "GodClass":
            entry["god"] = True
        elif total and name.endswith("." + total.group(1)):
            entry["wmc"], entry["method"] = int(total.group(2)), int(total.group(3))
    return found


def dependencies(module, main_class):
    """How many types the main class uses from auth-api, auth-support and its own module."""
    classpath = os.pathsep.join(str(REPO / m / "target" / "classes") for m in ["auth-api", SHARED])
    output = run(["jdeps", "-v", "-cp", classpath, str(REPO / module / "target" / "classes")])
    used = set()
    for source, target in re.findall(r"^ +(\S+) +-> +(\S+)", output, flags=re.M):
        target = target.split("$")[0]  # nested types count as their outer type
        if source.split("$")[0] == main_class and target != main_class and target.startswith("com.saps.auth."):
            used.add(target)
    api = sum(name.startswith("com.saps.auth.api.") for name in used)
    support = sum(name.startswith("com.saps.auth.support.") for name in used)
    return api, support, len(used) - api - support


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    complexity = run_pmd([variant.module for variant in VARIANTS] + [SHARED])
    rows = []
    for variant in VARIANTS:
        files = sources(variant.module)
        main_file = next(path for path in files if path.stem == variant.main_class)
        main_class = class_name(variant.module, main_file)
        api, support, own = dependencies(variant.module, main_class)
        rows.append({
            "variant": variant.name, "files": len(files), "lines": sum(map(lines_of_code, files)),
            "main_class": main_file.stem, "main_class_lines": lines_of_code(main_file),
            "complexity": complexity[main_class]["wmc"], "highest_method": complexity[main_class]["method"],
            "uses_api": api, "uses_support": support, "uses_own_module": own,
            "god_class_rule": "yes" if complexity[main_class]["god"] else "no",
        })
    flagged = sorted(name.rsplit(".", 1)[1] for name, entry in complexity.items() if entry["god"])
    shared = sources(SHARED)

    with (folder / "structure.csv").open("w", newline="") as file:
        writer = csv.DictWriter(file, rows[0].keys(), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    lines = ["# Structure summary", "", "Generated by `experiments/structure.py`, do not edit.", "",
             "| Variant | Files | Lines of code | Class with the use cases | Lines | Complexity | Most complex method "
             "| Uses from auth-api / auth-support / own module | Flagged as god class |",
             "|---|---:|---:|---|---:|---:|---:|---|---|"]
    for row in rows:
        lines.append(f"| {row['variant']} | {row['files']} | {row['lines']} | `{row['main_class']}` "
                     f"| {row['main_class_lines']} | {row['complexity']} | {row['highest_method']} "
                     f"| {row['uses_api']} / {row['uses_support']} / {row['uses_own_module']} "
                     f"| {row['god_class_rule']} |")
    lines += ["", f"The three structured variants also share `auth-support`: {len(shared)} files, "
              f"{sum(map(lines_of_code, shared))} lines. The god class has its own copy of that logic inside.", "",
              f"Classes flagged by the PMD `GodClass` rule in all modules: {', '.join(flagged) or 'none'}."]
    (folder / "structure.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
