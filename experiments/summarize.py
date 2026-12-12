#!/usr/bin/env python3
"""Turns the raw JMH results into tables and charts.

    python3 experiments/summarize.py experiments/m2

One round is one observation: the mean of its iterations, all from one JVM.
Iterations inside the same JVM are not independent, so they are not counted
separately. The difference from the god class is computed inside each round.

The tables show the median over the rounds, because a program that wakes up
during the run can spoil one round and would move the mean. The interval goes
between two of the sorted observations, chosen so that it contains the true
median with at least 95% confidence (needs six rounds or more).
"""
import csv
import json
import math
import statistics
import sys
from pathlib import Path

VARIANTS = ["GOD_CLASS", "LAYERED", "HEXAGONAL", "EVENT_DRIVEN"]
OPERATIONS = ["verify", "refresh", "login", "loginWrongPassword"]
VARIANT_NAMES = {"GOD_CLASS": "God class", "LAYERED": "Layered",
                 "HEXAGONAL": "Hexagonal", "EVENT_DRIVEN": "Event-driven"}
OPERATION_NAMES = {"verify": "verify", "refresh": "refresh", "login": "login",
                   "loginWrongPassword": "login, wrong password"}
BASELINE = "GOD_CLASS"
PARTS = {"checkToken": "check an access token (in `verify`)",
         "issueToken": "issue an access token (in `refresh` and `login`)",
         "checkPassword": "check a password (in every login)",
         "publishEvent": "publish one event (all variants except the god class)"}


def interval(values):
    """Median and its 95% confidence interval, from the sorted observations."""
    ordered = sorted(values)
    count = len(ordered)
    cut = 0  # observations left out at each end
    while 2 * sum(math.comb(count, i) for i in range(cut + 2)) <= 0.05 * 2 ** count:
        cut += 1
    return statistics.median(ordered), ordered[cut], ordered[count - 1 - cut]


def relative_difference(values, baseline):
    """Difference from the baseline in percent, paired by round."""
    return interval([100 * (value / base - 1) for value, base in zip(values, baseline)])


def load(folder):
    """{(mode, operation, variant): [one JMH result per round]}"""
    data = {}
    rounds = sorted((folder / "raw").glob("round-*.json"))
    for path in rounds:
        for result in json.loads(path.read_text()):
            key = (result["mode"], result["benchmark"].rsplit(".", 1)[1], result["params"]["variant"])
            data.setdefault(key, []).append(result["primaryMetric"])
    for key, results in data.items():
        if len(results) != len(rounds):
            sys.exit(f"{key} has {len(results)} results for {len(rounds)} rounds")
    return data, len(rounds)


def build_rows(data):
    rows = []
    for mode in ("avgt", "thrpt"):
        for operation in OPERATIONS:
            baseline = [m["score"] for m in data[(mode, operation, BASELINE)]]
            for variant in VARIANTS:
                metrics = data.get((mode, operation, variant))
                if metrics is None:
                    continue
                values = [m["score"] for m in metrics]
                median, low, high = interval(values)
                row = {"mode": mode, "operation": operation, "variant": variant, "rounds": len(values),
                       "unit": metrics[0]["scoreUnit"], "median": median, "ci95_low": low, "ci95_high": high}
                if variant != BASELINE:
                    diff, diff_low, diff_high = relative_difference(values, baseline)
                    row.update(diff_percent=diff, diff_low=diff_low, diff_high=diff_high)
                if mode == "avgt":
                    samples = data[("sample", operation, variant)]
                    for percentile in ("50.0", "95.0", "99.0"):
                        row["p" + percentile[:2]] = statistics.median(
                            m["scorePercentiles"][percentile] for m in samples)
                rows.append(row)
    return rows


def write_csv(rows, path):
    fields = ["mode", "operation", "variant", "rounds", "unit", "median", "ci95_low", "ci95_high",
              "diff_percent", "diff_low", "diff_high", "p50", "p95", "p99"]
    with path.open("w", newline="") as file:
        writer = csv.DictWriter(file, fields, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({k: f"{v:.3f}" if isinstance(v, float) else v for k, v in row.items()})


def difference_text(row):
    if "diff_percent" not in row:
        return "baseline"
    # adding 0.0 turns -0.0 into 0.0
    diff, low, high = (round(row[key], 1) + 0.0 for key in ("diff_percent", "diff_low", "diff_high"))
    return f"{diff:+.1f}% ({low:+.1f} to {high:+.1f})"


def parts_lines(path):
    """Parts of the operations measured on their own (PartsBenchmark), if there are any."""
    if not path.exists():
        return []
    results = {result["benchmark"].rsplit(".", 1)[1]: result for result in json.loads(path.read_text())}
    lines = ["", "## Parts of the operations, measured on their own", "", "| Part | Mean latency (µs) |",
             "|---|---:|"]
    for name, text in PARTS.items():
        median = statistics.median(statistics.mean(fork) for fork in results[name]["primaryMetric"]["rawData"])
        lines.append(f"| {text} | {median / 1000:.3f} |")
    return lines


def write_markdown(rows, path):
    lines = ["# Benchmark summary", "", "Generated by `experiments/summarize.py`, do not edit. "
             f"Median over {rows[0]['rounds']} rounds.", "",
             "## Latency, one client", "",
             "| Operation | Variant | Mean latency (µs) | Difference from god class (95% CI) | p50 | p95 | p99 |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for row in rows:
        if row["mode"] == "avgt":
            lines.append(f"| {OPERATION_NAMES[row['operation']]} | {VARIANT_NAMES[row['variant']]} "
                         f"| {row['median'] / 1000:.2f} | {difference_text(row)} "
                         f"| {row['p50'] / 1000:.2f} | {row['p95'] / 1000:.2f} | {row['p99'] / 1000:.2f} |")
    lines += ["", "## Throughput, four clients", "",
              "| Operation | Variant | Thousand operations/s | Difference from god class (95% CI) |",
              "|---|---|---:|---:|"]
    for row in rows:
        if row["mode"] == "thrpt":
            lines.append(f"| {OPERATION_NAMES[row['operation']]} | {VARIANT_NAMES[row['variant']]} "
                         f"| {row['median'] / 1000:.0f} | {difference_text(row)} |")
    lines += parts_lines(path.with_name("parts.json"))
    path.write_text("\n".join(lines) + "\n")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    folder = Path(sys.argv[1])
    data, rounds = load(folder)
    rows = build_rows(data)
    write_csv(rows, folder / "summary.csv")
    write_markdown(rows, folder / "summary.md")
    print(f"{rounds} rounds -> {folder / 'summary.md'}")
    try:
        import charts
    except ImportError as missing:
        print(f"charts skipped ({missing})")
        return
    charts.draw(rows, rounds, folder)


if __name__ == "__main__":
    main()
