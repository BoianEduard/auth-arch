#!/usr/bin/env python3
"""Runs the JMH benchmarks on all variants and keeps the raw results.

Every round measures each configuration once, in a new JVM, and the order is
shuffled in every round. If the machine gets slower during the run (temperature,
background work), all variants are affected, not only the last one.

    mvn -q install
    python3 experiments/run_benchmarks.py --out experiments/m2

Finished rounds are skipped, so an interrupted run can be continued.
"""
import argparse
import json
import os
import platform
import random
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
JAR = REPO / "auth-benchmarks" / "target" / "benchmarks.jar"

VARIANTS = ["GOD_CLASS", "LAYERED", "HEXAGONAL", "EVENT_DRIVEN"]
OPERATIONS = ["verify", "refresh", "login", "loginWrongPassword"]

# Login is compared only between variants with the same MFA support. These two do
# not have MFA yet, so their login does less work than the others.
NOT_COMPARABLE = {("login", "HEXAGONAL"), ("login", "EVENT_DRIVEN")}

SCENARIOS = {
    "avgt": ["-bm", "avgt", "-tu", "ns", "-t", "1"],      # mean latency, one client
    "sample": ["-bm", "sample", "-tu", "ns", "-t", "1"],  # latency percentiles, one client
    "thrpt": ["-bm", "thrpt", "-tu", "s", "-t", "4"],     # throughput, four clients
}


def run(command):
    return subprocess.run(command, cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()


def run_jmh(operation, variant, scenario, iterations):
    with tempfile.TemporaryDirectory() as folder:
        result = Path(folder) / "result.json"
        command = ["java", "-jar", str(JAR), f"AuthBenchmark.{operation}$", "-p", f"variant={variant}",
                   "-f", "1", "-w", "1", "-r", "1", *iterations, *SCENARIOS[scenario],
                   "-foe", "true", "-rf", "json", "-rff", str(result)]
        process = subprocess.run(command, cwd=REPO, capture_output=True, text=True)
        if process.returncode != 0 or not result.exists():
            sys.exit(f"JMH failed for {operation} {variant} {scenario}:\n{process.stdout}\n{process.stderr}")
        entry = json.loads(result.read_text())[0]
    entry["jvm"] = "java"  # the local path is not useful to anyone else
    return entry


def environment():
    cpu = platform.processor()
    memory = None
    power = None
    if sys.platform == "darwin":
        cpu = run(["sysctl", "-n", "machdep.cpu.brand_string"])
        memory = int(run(["sysctl", "-n", "hw.memsize"]))
        power = run(["pmset", "-g", "batt"]).splitlines()[0]
    elif sys.platform.startswith("linux"):
        cpu = next((line.split(":")[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")), cpu)
        memory = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    java = subprocess.run(["java", "-version"], capture_output=True, text=True).stderr.strip().splitlines()
    return {
        "startedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cpu": cpu,
        "logicalCores": os.cpu_count(),
        "memoryBytes": memory,
        "os": platform.platform(),
        "power": power,
        "java": java,
        "commit": run(["git", "rev-parse", "--short=10", "HEAD"]),
        "uncommittedChanges": bool(run(["git", "status", "--porcelain", "--", "*.java", "*pom.xml"])),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True, help="folder for the results")
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=4, help="warm-up iterations of 1 s")
    parser.add_argument("--iterations", type=int, default=5, help="measured iterations of 1 s")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()
    if not JAR.exists():
        sys.exit("benchmarks.jar is missing, run: mvn -q install")

    raw = args.out / "raw"
    raw.mkdir(parents=True, exist_ok=True)
    environment_file = args.out / "environment.json"
    if not environment_file.exists():
        environment_file.write_text(json.dumps(environment(), indent=2) + "\n")

    configurations = [(operation, variant, scenario)
                      for operation in OPERATIONS for variant in VARIANTS for scenario in SCENARIOS
                      if (operation, variant) not in NOT_COMPARABLE]
    for number in range(1, args.rounds + 1):
        target = raw / f"round-{number:02d}.json"
        if target.exists():
            continue
        order = configurations[:]
        random.Random(args.seed + number).shuffle(order)
        started = time.time()
        iterations = ["-wi", str(args.warmup), "-i", str(args.iterations)]
        results = [run_jmh(operation, variant, scenario, iterations)
                   for operation, variant, scenario in order]
        lines = ",\n".join(json.dumps(result, separators=(",", ":")) for result in results)
        target.write_text(f"[\n{lines}\n]\n")
        print(f"round {number}/{args.rounds} done in {(time.time() - started) / 60:.1f} min", flush=True)


if __name__ == "__main__":
    main()
