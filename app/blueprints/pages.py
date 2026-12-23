"""HTML page routes for SentinelIQ."""

from pathlib import Path

from flask import Blueprint, abort, render_template, send_file
from flask_login import login_required

from app.extensions import db
from app.models import Alert
from app.services.ml_service import ml_service
from app.services.labeled_csv import MAX_LABELED_ROWS
from app.services.validation import MAX_FILE_BYTES, MAX_UPLOAD_ROWS
from ml.domain import CLASS_DESCRIPTIONS, FEATURE_DESCRIPTIONS, PRESET_EXAMPLES, RECOMMENDED_ACTIONS, RISK_RULE_TEXT
from ml.preprocess import CATEGORICAL_COLUMNS, FEATURE_COLUMNS

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
@login_required
def overview():
    return render_template(
        "overview.html",
        active_page="overview",
        risk_rule=RISK_RULE_TEXT,
    )


@pages_bp.route("/analyze")
@login_required
def analyze():
    return render_template(
        "analyze.html",
        active_page="analyze",
        feature_columns=FEATURE_COLUMNS,
        upload_limit=MAX_UPLOAD_ROWS,
        labeled_limit=MAX_LABELED_ROWS,
        upload_mb=MAX_FILE_BYTES // (1024 * 1024),
        categorical_columns=CATEGORICAL_COLUMNS,
        feature_descriptions=FEATURE_DESCRIPTIONS,
        presets=PRESET_EXAMPLES,
        risk_rule=RISK_RULE_TEXT,
    )


@pages_bp.get("/analyze/sample.csv")
@login_required
def sample_csv():
    sample = Path(__file__).resolve().parents[2] / "sample_data" / "demo_mixed.csv"
    return send_file(sample, as_attachment=True, download_name="sentineliq-sample.csv")


@pages_bp.route("/monitor")
@login_required
def monitor():
    return render_template(
        "monitor.html",
        active_page="monitor",
        risk_rule=RISK_RULE_TEXT,
    )


@pages_bp.route("/alerts")
@login_required
def alerts():
    return render_template(
        "alerts.html",
        active_page="alerts",
        risk_rule=RISK_RULE_TEXT,
    )


@pages_bp.route("/alerts/<int:alert_id>")
@login_required
def alert_detail(alert_id: int):
    alert = db.session.get(Alert, alert_id)
    if alert is None:
        abort(404)
    return render_template(
        "alert_detail.html",
        active_page="alerts",
        alert_id=alert_id,
        class_descriptions=CLASS_DESCRIPTIONS,
        recommended_actions=RECOMMENDED_ACTIONS,
        risk_rule=RISK_RULE_TEXT,
    )


@pages_bp.route("/analytics")
@login_required
def analytics():
    return render_template("analytics.html", active_page="analytics")


@pages_bp.route("/performance")
@login_required
def performance():
    metrics = ml_service.get_metrics()
    return render_template("performance.html", active_page="performance", metrics=metrics)


@pages_bp.route("/about")
@login_required
def about():
    metrics = ml_service.get_metrics()
    return render_template(
        "about.html",
        active_page="about",
        metrics=metrics,
        risk_rule=RISK_RULE_TEXT,
        class_descriptions=CLASS_DESCRIPTIONS,
    )
