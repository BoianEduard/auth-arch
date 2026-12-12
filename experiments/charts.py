"""Charts for the benchmark summary. Used by summarize.py; needs matplotlib."""
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

from summarize import OPERATION_NAMES, OPERATIONS, VARIANT_NAMES, VARIANTS

INK, MUTED, GRID = "#132033", "#5B6675", "#DDE3E8"
# the god class is the baseline, so it stays gray; the hues were checked for color blindness
COLORS = {"GOD_CLASS": "#8A94A3", "LAYERED": "#0E9F83", "HEXAGONAL": "#2563EB", "EVENT_DRIVEN": "#C2590B"}

plt.rcParams.update({
    "font.family": ["Arial", "DejaVu Sans"], "font.size": 11, "text.color": INK,
    "axes.labelcolor": MUTED, "axes.edgecolor": GRID, "xtick.color": MUTED, "ytick.color": MUTED,
    "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False,
    "axes.axisbelow": True, "figure.facecolor": "white", "savefig.dpi": 200,
})


def heading(figure, title, subtitle):
    figure.text(0.02, 0.965, title, fontsize=14, fontweight="bold", va="top")
    figure.text(0.02, 0.905, subtitle, fontsize=10, color=MUTED, va="top")


def draw_differences(rows, rounds, path):
    """One line per variant: difference from the god class with its confidence interval."""
    rows = [row for row in rows if row["mode"] == "avgt" and "diff_percent" in row]
    figure, axis = plt.subplots(figsize=(8.6, 5.4))
    figure.subplots_adjust(left=0.36, right=0.97, top=0.82, bottom=0.12)
    y, ticks, labels = 0, [], []
    for operation in OPERATIONS:
        group = [row for row in rows if row["operation"] == operation]
        axis.text(-0.53, y - 0.5 + len(group) / 2, OPERATION_NAMES[operation], fontweight="bold",
                  va="center", transform=axis.get_yaxis_transform())
        for row in group:
            color = COLORS[row["variant"]]
            axis.plot([row["diff_low"], row["diff_high"]], [y, y], color=color, linewidth=2, solid_capstyle="round")
            axis.plot(row["diff_percent"], y, "o", color=color, markersize=8, markeredgecolor="white",
                      markeredgewidth=1.5)
            ticks.append(y)
            labels.append(VARIANT_NAMES[row["variant"]])
            y += 1
        y += 0.6
    axis.axvline(0, color=MUTED, linewidth=1.5, linestyle=(0, (6, 4)), zorder=1)
    axis.text(0, -0.85, "god class", color=MUTED, ha="center", va="bottom", fontsize=10)
    limit = max(5, 1.1 * max(abs(value) for row in rows for value in (row["diff_low"], row["diff_high"])))
    axis.set_xlim(-limit, limit)
    axis.set_ylim(y - 0.9, -0.8)
    axis.set_yticks(ticks, labels, color=INK)
    axis.tick_params(length=0)
    axis.xaxis.set_major_formatter(lambda value, _: f"{value:+g}%" if value else "0%")
    axis.grid(axis="x", color=GRID, linewidth=1)
    axis.set_xlabel("slower than the god class →", loc="right")
    heading(figure, "Mean latency compared with the god class",
            f"One client. Dot: median difference over {rounds} rounds; line: 95% confidence interval.")
    figure.savefig(path)
    plt.close(figure)


def draw_bars(rows, mode, scale, title, subtitle, unit, path):
    """Absolute values: one group per operation, one bar per variant, with the confidence interval."""
    rows = [row for row in rows if row["mode"] == mode]
    figure, axis = plt.subplots(figsize=(8.6, 4.6))
    figure.subplots_adjust(left=0.09, right=0.97, top=0.74, bottom=0.1)
    width = 0.15
    for group, operation in enumerate(OPERATIONS):
        members = [row for row in rows if row["operation"] == operation]
        for index, row in enumerate(members):
            x = group + (index - (len(members) - 1) / 2) * (width + 0.02)
            axis.bar(x, row["median"] / scale, width, color=COLORS[row["variant"]])
            axis.plot([x, x], [row["ci95_low"] / scale, row["ci95_high"] / scale], color=INK, linewidth=1)
    axis.set_xticks(range(len(OPERATIONS)), [OPERATION_NAMES[operation] for operation in OPERATIONS], color=INK)
    axis.tick_params(length=0)
    axis.set_ylim(bottom=0)
    axis.yaxis.set_major_locator(MaxNLocator(6, integer=True))
    axis.yaxis.set_major_formatter(lambda value, _: f"{value:,.0f}")
    axis.grid(axis="y", color=GRID, linewidth=1)
    axis.set_title(unit, loc="left", fontsize=10, color=MUTED)
    figure.legend(handles=[Patch(color=COLORS[v], label=VARIANT_NAMES[v]) for v in VARIANTS]
                  + [Line2D([], [], color=INK, linewidth=1, label="95% CI")],
                  loc="upper left", bbox_to_anchor=(0.012, 0.865), ncols=5, frameon=False, handlelength=1,
                  columnspacing=1.4, fontsize=10)
    heading(figure, title, subtitle)
    figure.savefig(path)
    plt.close(figure)


def draw(rows, rounds, folder):
    missing = [VARIANT_NAMES[variant] for variant in VARIANTS
               if not any(row["operation"] == "login" and row["variant"] == variant for row in rows)]
    note = f"Login without {' and '.join(missing)}: not the same MFA support." if missing else ""
    draw_differences(rows, rounds, folder / "latency-vs-god-class.png")
    draw_bars(rows, "avgt", 1000, "Mean latency per operation", f"One client, {rounds} rounds. {note}",
              "microseconds", folder / "latency.png")
    draw_bars(rows, "thrpt", 1000, "Throughput per operation", f"Four clients, {rounds} rounds. {note}",
              "thousand operations per second", folder / "throughput.png")
    print("charts -> latency-vs-god-class.png, latency.png, throughput.png")
