"""Refresh the published benchmark from a trusted local training run."""
from html import escape
import json
from pathlib import Path

import joblib
from jinja2 import Environment, FileSystemLoader, StrictUndefined
import matplotlib
import numpy as np
import seaborn as sns

from ml.train import extract_feature_importance

matplotlib.use("Agg")
from matplotlib import pyplot as plt

ROOT = Path(__file__).resolve().parent
DOCS = ROOT / "docs"
FIGURES = DOCS / "figures"
MODELS = ROOT / "models"


def load_run():
    metrics = json.loads((MODELS / "metrics.json").read_text(encoding="utf-8"))
    baseline = json.loads((MODELS / "baseline_metrics.json").read_text(encoding="utf-8"))
    bundle = joblib.load(MODELS / "sentineliq_bundle.joblib")
    classes = metrics["classes"]
    tuning = metrics["threshold_tuning"]
    weights = [tuning["multipliers"][c] if tuning["applied"] else 1 for c in classes]
    importance = extract_feature_importance(bundle["pipeline"])
    if (bundle["selected_model_id"] != metrics["selected_model_id"]
            or list(bundle["label_encoder"].classes_) != classes
            or not np.allclose(weights, bundle["class_multipliers"])
            or bundle["anomaly_threshold"] != metrics["isolation_forest"]["anomaly_threshold"]
            or importance != metrics["feature_importance"]):
        raise ValueError("Model and metrics mismatch. Run python train_model.py.")
    return metrics, baseline, bundle, importance


def tables(m, baseline):
    test = m["selected_test_metrics"]

    def scores(name, result):
        recall = result["per_class"]
        return [name, f"{result['accuracy']:.2%}", f"{result['macro_f1']:.4f}",
                f"{1 - recall['Normal']['recall']:.2%}", f"{recall['R2L']['recall']:.2%}",
                f"{recall['U2R']['recall']:.2%}"]

    return {
        "summary": [["Model", "Accuracy", "Macro F1", "Normal FPR", "R2L recall", "U2R recall"],
                    scores("Historical Random Forest", baseline),
                    scores(m["selected_model_name"], test)],
        "classes": [["Class", "Precision", "Recall", "F1", "Support"]] + [
            [c, f"{r['precision']:.2%}", f"{r['recall']:.2%}", f"{r['f1']:.4f}", f"{r['support']:,}"]
            for c, r in test["per_class"].items()],
        "selection": [["Candidate before tuning", "Validation macro F1"]] + [
            [e["name"], f"{e['validation']['macro_f1']:.4f}"] for e in m["experiments"]],
    }


def figures(m, importance):
    FIGURES.mkdir(exist_ok=True, parents=True)
    sns.set_theme(style="whitegrid", palette=["#1857a4", "#008377", "#bd5717"])
    names = m["classes"]
    test = m["selected_test_metrics"]

    def save(name, title):
        plt.title(title, loc="left", pad=18, weight="bold")
        plt.tight_layout()
        plt.savefig(FIGURES / f"{name}.png", dpi=160, bbox_inches="tight")
        plt.close()

    def grouped(series):
        _, ax = plt.subplots(figsize=(9, 4.5))
        width = 0.8 / len(series)
        for i, (label, values) in enumerate(series.items()):
            ax.bar(np.arange(len(names)) - .4 + (i + .5) * width, values, width, label=label)
        ax.set_xticks(range(len(names)), names)
        ax.legend(loc="upper left", bbox_to_anchor=(1, 1))
        return ax

    ax = grouped({"KDDTrain+": [m["train_counts"][c] for c in names],
                  "KDDTest+": [m["test_counts"][c] for c in names]})
    ax.set_yscale("log")
    ax.set_ylabel("Records (log scale)")
    save("class_distribution", "Class support by dataset")

    grouped({key.title(): [test["per_class"][c][key] for c in names]
             for key in ("precision", "recall", "f1")}).set_ylim(0, 1)
    save("performance_metrics", "KDDTest+ performance by class")

    plt.figure(figsize=(7, 5))
    sns.heatmap(np.asarray(test["confusion_matrix"]), annot=True, fmt="d", cmap="Blues",
                xticklabels=names, yticklabels=names, cbar=False)
    plt.xlabel("Predicted class")
    plt.ylabel("Actual class")
    save("confusion_matrix", "KDDTest+ record counts")

    top = importance[:12][::-1]
    plt.figure(figsize=(8, 5))
    plt.barh([f["feature"] for f in top], [f["importance"] for f in top])
    save("feature_importance", "Global importance of encoded features")

    _, ax = plt.subplots(figsize=(10, 3.5))
    ax.axis("off")
    for x, label in zip((.15, .5, .85), ("CSV or manual input\nSchema validation",
                                        "Model pipeline\nClass and anomaly",
                                        "Risk and alerts\nSQLite history")):
        ax.text(x, .72, label, ha="center", va="center", color="white",
                bbox=dict(boxstyle="round,pad=.8", fc="#17466c", ec="none"))
    for x in (.15, .5):
        ax.annotate("", (x + .216, .72), (x + .135, .72), arrowprops=dict(arrowstyle="->", color="#17466c", lw=2))
    ax.annotate("", (.85, .31), (.85, .54), arrowprops=dict(arrowstyle="->", color="#17466c", lw=2))
    ax.text(.5, .18, "Flask and Jinja     /     Overview     /     Alert review and notes     /     CSV export",
            ha="center", va="center", bbox=dict(boxstyle="round,pad=1", fc="#d3eee8", ec="none"))
    save("system_architecture", "SentinelIQ processing flow")


def latex(text):
    return "".join("\\" + c if c in "%_&#$" else c for c in text)


def table_block(rows, fmt):
    if fmt == "md":
        lines = [rows[0], ["---"] * len(rows[0]), *rows[1:]]
        return "\n".join("| " + " | ".join(row) + " |" for row in lines)
    if fmt == "tex":
        body = "\n".join(" & ".join(map(latex, row)) + r" \\" for row in rows)
        return (r"\begin{center}\resizebox{\linewidth}{!}{\begin{tabular}{l"
                + "r" * (len(rows[0]) - 1) + "}\n" + body + "\n"
                + r"\end{tabular}}\end{center}")
    lines = []
    for i, row in enumerate(rows):
        tag = "td" if i else "th"
        lines.append("<tr>" + "".join(f"<{tag}>{escape(c)}</{tag}>" for c in row) + "</tr>")
    return '<div><table>' + "".join(lines) + "</table></div>"


HTML = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{margin:auto;padding:4vw;max-width:52rem;font:17px/1.6 system-ui;color:#142d41}
h1,h2{line-height:1.2;color:#124778}h2{margin-top:2em}
img{width:100%}div{overflow:auto}table{width:100%;border-collapse:collapse;font-size:.92em}
th,td{text-align:right;padding:.6em;border-bottom:1px solid #ccd8e1}
th:first-child,td:first-child{text-align:left}th{background:#e8f2fa}
</style>"""


def render(source, data, fmt):
    # Templates contain a title then blank-line-separated paragraphs, sections,
    # named tables (@name) and illustrations (!filename caption).
    title, *blocks = source.strip().split("\n\n")
    if fmt == "html":
        out = [HTML, f"<title>{escape(title)}</title><body><h1>{escape(title)}</h1>"]
    elif fmt == "tex":
        out = [r"\documentclass[conference]{IEEEtran}", r"\usepackage{graphicx}",
               r"\title{" + latex(title) + "}", r"\begin{document}\maketitle",
               r"\begin{abstract}" + latex(blocks.pop(0)) + r"\end{abstract}"]
    else:
        out = ["# " + title]
    for block in blocks:
        if block.startswith("@"):
            out.append(table_block(data[block[1:]], fmt))
        elif block.startswith("!"):
            name, caption = block[1:].split(" ", 1)
            path = f"figures/{name}.png"
            out.append({
                "md": f"![{caption}]({path})",
                "html": f'<img src="{path}" alt="{escape(caption)}">',
                "tex": (r"\begin{figure}[ht]\includegraphics[width=\linewidth]{" + path
                        + r"}\caption{" + latex(caption) + r"}\end{figure}"),
            }[fmt])
        else:
            heading = block.startswith("## ")
            value = block.removeprefix("## ")
            tag = "h2" if heading else "p"
            out.append({"md": block, "html": f"<{tag}>{escape(value)}</{tag}>",
                        "tex": r"\section{" + latex(value) + "}" if heading else latex(value)}[fmt])
    out.append({"html": "</body></html>", "tex": r"\end{document}", "md": ""}[fmt])
    return "\n\n".join(out).rstrip() + "\n"


def main():
    m, baseline, bundle, importance = load_run()
    data = tables(m, baseline)
    env = Environment(loader=FileSystemLoader(DOCS / "templates"), undefined=StrictUndefined)
    env.filters.update(pct="{:.2%}".format, score="{:.4f}".format, count="{:,}".format)
    test = m["selected_test_metrics"]
    matrix = test["confusion_matrix"]
    index = m["classes"].index
    selected = next(e for e in m["experiments"] if e["id"] == m["selected_model_id"])
    context = dict(m=m, test=test, base=baseline, selected=selected,
                   inputs=len(bundle["feature_columns"]),
                   encoded=len(bundle["pipeline"].named_steps["preprocessor"].get_feature_names_out()),
                   cell=lambda actual, predicted: matrix[index(actual)][index(predicted)])
    figures(m, importance)
    for template, filename in [("report", "Project_Report"), ("paper", "IEEE_Research_Paper")]:
        source = env.get_template(template + ".j2").render(context)
        for fmt in (["md", "html", "tex"] if template == "paper" else ["md", "html"]):
            (DOCS / f"{filename}.{fmt}").write_text(render(source, data, fmt), encoding="utf-8")
    path = ROOT / "README.md"
    start, end = "<!-- results:start -->", "<!-- results:end -->"
    before, rest = path.read_text(encoding="utf-8").split(start)
    _, after = rest.split(end)
    results = table_block(data["summary"], "md")
    path.write_text(f"{before}{start}\n\n{results}\n\n{end}{after}", encoding="utf-8")
    print("Updated README, figures, report and paper for", m["selected_model_name"])


if __name__ == "__main__":
    main()
