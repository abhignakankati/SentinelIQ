"""Check the publishing pipeline in a scratch directory, without training."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def test_report_assets_from_current_bundle(tmp_path):
    # Only the current training artifacts exist here. Legacy processed arrays are absent.
    models = tmp_path / "models"
    models.mkdir()
    for filename in ("metrics.json", "baseline_metrics.json", "sentineliq_bundle.joblib"):
        shutil.copy(ROOT / "models" / filename, models)
    shutil.copy(ROOT / "generate_report_assets.py", tmp_path)
    shutil.copytree(ROOT / "ml", tmp_path / "ml")
    if (ROOT / "docs/templates").exists():
        shutil.copytree(ROOT / "docs/templates", tmp_path / "docs/templates")
    if (ROOT / "README.md").exists():
        shutil.copy(ROOT / "README.md", tmp_path)
    cmd = [sys.executable, "generate_report_assets.py"]
    subprocess.run(cmd, cwd=tmp_path, check=True)
    docs = tmp_path / "docs"
    current = json.loads((models / "metrics.json").read_text())
    baseline = json.loads((models / "baseline_metrics.json").read_text())
    for name in ("class_distribution", "performance_metrics", "confusion_matrix",
                 "feature_importance", "system_architecture"):
        assert (docs / "figures" / f"{name}.png").read_bytes().startswith(b"\x89PNG")
    for name in ("Project_Report.md", "Project_Report.html", "IEEE_Research_Paper.md",
                 "IEEE_Research_Paper.html", "IEEE_Research_Paper.tex", "../README.md"):
        text = (docs / name).read_text(encoding="utf-8").replace(r"\%", "%")
        for result in (baseline, current["selected_test_metrics"]):
            assert f"{result['accuracy']:.2%}" in text
            assert f"{result['macro_f1']:.4f}" in text
            assert f"{result['per_class']['R2L']['recall']:.2%}" in text
    current["selected_model_id"] = "unrelated"
    (models / "metrics.json").write_text(json.dumps(current))
    failed = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True)
    assert failed.returncode and "mismatch" in failed.stderr.lower()
