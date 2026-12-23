"""JSON API & export blueprint for SentinelIQ."""

from __future__ import annotations

import json
import random
from datetime import datetime, timezone
from typing import List, Optional

from flask import Blueprint, Response, jsonify, request
from flask_login import current_user, login_required
from sqlalchemy import case, desc, func
from sqlalchemy.orm import contains_eager
from werkzeug.exceptions import BadRequest

from app.extensions import db
from app.models import Alert, AlertHistory, Prediction, Upload, VALID_ALERT_STATUSES
from app.services.workspaces import visible_alert, visible_alerts, visible_uploads
from app.services.export_service import export_alerts_csv, export_alerts_pdf
from app.services.ml_service import ml_service
from app.services.validation import ValidationError, validate_csv_upload, validate_manual_record
from ml.domain import CLASS_DESCRIPTIONS, PRESET_EXAMPLES, RECOMMENDED_ACTIONS, RISK_RULE_TEXT

api_bp = Blueprint("api", __name__, url_prefix="/api")

RISK_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}


def _persist_prediction_and_alert(
    upload: Upload,
    result: dict,
    ground_truth: Optional[str] = None,
    shap_items: Optional[List[dict]] = None,
) -> tuple[Prediction, Optional[Alert]]:
    """Save one Prediction and create an Alert if it is a threat or anomaly."""
    feats = result["features"]
    pred = Prediction(
        upload_id=upload.id,
        record_index=int(result["record_index"]),
        protocol_type=str(feats.get("protocol_type", "")),
        service=str(feats.get("service", "")),
        flag=str(feats.get("flag", "")),
        duration=float(feats.get("duration", 0.0)),
        src_bytes=float(feats.get("src_bytes", 0.0)),
        dst_bytes=float(feats.get("dst_bytes", 0.0)),
        predicted_class=result["predicted_class"],
        confidence=float(result["confidence"]),
        probabilities_json=json.dumps(result["probabilities"]),
        is_anomaly=bool(result["is_anomaly"]),
        anomaly_score=float(result["anomaly_score"]),
        risk_level=result["risk_level"],
        ground_truth=ground_truth,
        features_json=json.dumps(feats),
        shap_json=json.dumps(shap_items) if shap_items is not None else None,
    )
    db.session.add(pred)
    db.session.flush()

    alert = None
    if result["predicted_class"] != "Normal" or result["is_anomaly"]:
        alert = Alert(
            prediction_id=pred.id,
            predicted_class=result["predicted_class"],
            confidence=float(result["confidence"]),
            risk_level=result["risk_level"],
            is_anomaly=bool(result["is_anomaly"]),
            status="New",
            notes="",
        )
        db.session.add(alert)
        db.session.flush()
        db.session.add(AlertHistory(
            alert_id=alert.id,
            changed_by=current_user.id if current_user.is_authenticated else None,
            old_status=None,
            new_status="New",
            note="Alert created automatically from classification result.",
        ))

    return pred, alert


def _serialize_alert_row(alert: Alert, include_ground_truth: bool = False) -> dict:
    pred = alert.prediction
    row = {
        "id": alert.id,
        "prediction_id": alert.prediction_id,
        "source_type": pred.upload.source_type if pred and pred.upload else "unknown",
        "predicted_class": alert.predicted_class,
        "confidence": alert.confidence,
        "risk_level": alert.risk_level,
        "is_anomaly": alert.is_anomaly,
        "status": alert.status,
        "notes": alert.notes,
        "protocol_type": pred.protocol_type if pred else None,
        "service": pred.service if pred else None,
        "flag": pred.flag if pred else None,
        "src_bytes": pred.src_bytes if pred else 0,
        "dst_bytes": pred.dst_bytes if pred else 0,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
        "updated_at": alert.updated_at.isoformat() if alert.updated_at else None,
    }
    if include_ground_truth and pred:
        row["ground_truth"] = pred.ground_truth
    return row


@api_bp.errorhandler(BadRequest)
def invalid_request(error):
    return jsonify(error=error.description), 400


def _json_object():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise BadRequest(description="Send a JSON object with named fields.")
    return payload


def _include_simulation():
    return request.args.get("include_simulation", "").lower() in ("1", "true", "yes", "on")


def _predictions():
    query = visible_uploads(Prediction.query.join(Upload))
    return query if _include_simulation() else query.filter(Upload.source_type != "simulation")


def _alerts():
    query = visible_alerts()
    return query if _include_simulation() else query.filter(Upload.source_type != "simulation")


def _build_filtered_alerts_query(params):
    """Apply search, filters, and sorting to the Alert query."""
    query = _alerts().options(contains_eager(Alert.prediction).contains_eager(Prediction.upload))

    search = (params.get("search") or "").strip()
    if search:
        like_term = f"%{search}%"
        if search.isdigit():
            query = query.filter(
                (Alert.id == int(search))
                | (Prediction.service.ilike(like_term))
                | (Prediction.protocol_type.ilike(like_term))
                | (Alert.predicted_class.ilike(like_term))
                | (Alert.notes.ilike(like_term))
            )
        else:
            query = query.filter(
                (Prediction.service.ilike(like_term))
                | (Prediction.protocol_type.ilike(like_term))
                | (Prediction.flag.ilike(like_term))
                | (Alert.predicted_class.ilike(like_term))
                | (Alert.notes.ilike(like_term))
            )

    risk = (params.get("risk") or "").strip()
    if risk:
        query = query.filter(Alert.risk_level == risk)

    status = (params.get("status") or "").strip()
    if status:
        query = query.filter(Alert.status == status)

    predicted_class = (params.get("class") or params.get("predicted_class") or "").strip()
    if predicted_class:
        query = query.filter(Alert.predicted_class == predicted_class)

    anomaly = (params.get("anomaly") or "").strip().lower()
    if anomaly == "true":
        query = query.filter(Alert.is_anomaly.is_(True))
    elif anomaly == "false":
        query = query.filter(Alert.is_anomaly.is_(False))

    sort = (params.get("sort") or "newest").strip()
    if sort == "oldest":
        query = query.order_by(Alert.created_at.asc(), Alert.id.asc())
    elif sort == "risk":
        risk_order = case(
            (Alert.risk_level == "Critical", 4),
            (Alert.risk_level == "High", 3),
            (Alert.risk_level == "Medium", 2),
            else_=1,
        )
        query = query.order_by(desc(risk_order), desc(Alert.confidence), desc(Alert.id))
    elif sort == "confidence":
        query = query.order_by(desc(Alert.confidence), desc(Alert.id))
    else:
        query = query.order_by(desc(Alert.created_at), desc(Alert.id))

    summary_parts = ["Including simulation" if _include_simulation() else "Excluding simulation"]
    if risk:
        summary_parts.append(f"risk={risk}")
    if status:
        summary_parts.append(f"status={status}")
    if predicted_class:
        summary_parts.append(f"class={predicted_class}")
    if anomaly in ("true", "false"):
        summary_parts.append(f"anomaly={anomaly}")
    if search:
        summary_parts.append(f"search='{search}'")
    filter_summary = ", ".join(summary_parts)
    return query, filter_summary


@api_bp.route("/metrics", methods=["GET"])
@login_required
def get_metrics():
    metrics = ml_service.get_metrics()
    if not metrics:
        return jsonify({"error": "Model metrics are unavailable. Run python train_model.py first."}), 404
    return jsonify(metrics)


@api_bp.route("/presets", methods=["GET"])
@login_required
def get_presets():
    return jsonify(PRESET_EXAMPLES)


def _risk_distribution():
    risk_rows = (
        _alerts().with_entities(Alert.risk_level, func.count(Alert.id))
        .group_by(Alert.risk_level)
        .all()
    )
    risk_map = {lvl: int(cnt) for lvl, cnt in risk_rows}
    return [
        {"label": lvl, "count": risk_map.get(lvl, 0)}
        for lvl in ("Critical", "High", "Medium", "Low")
    ]


@api_bp.route("/overview", methods=["GET"])
@login_required
def get_overview():
    predictions = _predictions()
    alerts = _alerts()
    attacks = predictions.filter(Prediction.predicted_class != "Normal")
    total_records = predictions.count()
    threats = attacks.count()
    anomalies = predictions.filter(Prediction.is_anomaly.is_(True)).count()
    critical_alerts = alerts.filter(Alert.risk_level == "Critical").count()
    false_positives = alerts.filter(Alert.status == "False positive").count()
    open_alerts = alerts.filter(Alert.status.in_(["New", "Investigating"])).count()

    class_rows = (
        predictions.with_entities(Prediction.predicted_class, func.count(Prediction.id))
        .group_by(Prediction.predicted_class)
        .order_by(desc(func.count(Prediction.id)))
        .all()
    )
    class_distribution = [{"label": c, "count": n} for c, n in class_rows]

    # Group before limiting. Keep the year in the SQL key for chronological order.
    hour = func.strftime("%Y-%m-%d %H:00", Prediction.created_at)
    recent = (
        attacks.with_entities(hour, func.count(Prediction.id))
        .group_by(hour).order_by(hour.desc()).limit(12).all()
    )
    trend = [{"bucket": bucket[5:], "threats": n} for bucket, n in reversed(recent)]

    latest_alerts_rows = (
        alerts.options(contains_eager(Alert.prediction).contains_eager(Prediction.upload))
        .order_by(desc(Alert.created_at), desc(Alert.id)).limit(8).all()
    )
    latest_alerts = [_serialize_alert_row(a, include_ground_truth=False) for a in latest_alerts_rows]

    return jsonify({
        "kpis": {
            "total_records": int(total_records),
            "threats": int(threats),
            "critical_alerts": int(critical_alerts),
            "false_positives": int(false_positives),
            "open_alerts": int(open_alerts),
            "anomalies": int(anomalies),
        },
        "class_distribution": class_distribution,
        "attack_trend": trend,
        "risk_distribution": _risk_distribution(),
        "latest_alerts": latest_alerts,
    })


@api_bp.route("/analyze/csv", methods=["POST"])
@login_required
def analyze_csv():
    file_storage = request.files.get("file")
    try:
        clean_df, filename = validate_csv_upload(file_storage)
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    if isinstance(clean_df, dict):
        return jsonify(clean_df), 200, {"Cache-Control": "no-store"}

    results = ml_service.predict_dataframe(clean_df)

    threat_count = sum(1 for r in results if r["predicted_class"] != "Normal" or r["is_anomaly"])
    upload = Upload(
        filename=filename,
        source_type="csv",
        row_count=len(results),
        threat_count=threat_count,
        uploaded_by=current_user.id,
    )
    db.session.add(upload)
    db.session.flush()

    response_rows = []
    for r in results:
        pred, alert = _persist_prediction_and_alert(upload, r, ground_truth=None)
        if len(response_rows) < 200:
            response_rows.append({
                "prediction_id": pred.id,
                "alert_id": alert.id if alert else None,
                "record_index": r["record_index"] + 1,
                "protocol_type": r["features"]["protocol_type"],
                "service": r["features"]["service"],
                "flag": r["features"]["flag"],
                "src_bytes": r["features"]["src_bytes"],
                "dst_bytes": r["features"]["dst_bytes"],
                "predicted_class": r["predicted_class"],
                "confidence": r["confidence"],
                "risk_level": r["risk_level"],
                "is_anomaly": r["is_anomaly"],
            })

    db.session.commit()
    return jsonify({
        "upload_id": upload.id,
        "filename": filename,
        "total_records": len(results),
        "alerts_created": threat_count,
        "normal_records": len(results) - threat_count,
        "truncated_preview": len(results) > 200,
        "results": response_rows,
    })


@api_bp.route("/analyze/manual", methods=["POST"])
@login_required
def analyze_manual():
    payload = _json_object()

    try:
        clean_df = validate_manual_record(payload)
        result = ml_service.predict_dataframe(clean_df)[0]
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400

    shap_items = ml_service.explain_record(result["features"], result["predicted_class"], top_k=5)
    upload = Upload(
        filename="Manual single record",
        source_type="manual",
        row_count=1,
        threat_count=1 if (result["predicted_class"] != "Normal" or result["is_anomaly"]) else 0,
        uploaded_by=current_user.id,
    )
    db.session.add(upload)
    db.session.flush()
    pred, alert = _persist_prediction_and_alert(upload, result, ground_truth=None, shap_items=shap_items)
    db.session.commit()

    return jsonify({
        "prediction_id": pred.id,
        "alert_id": alert.id if alert else None,
        "predicted_class": result["predicted_class"],
        "confidence": result["confidence"],
        "probabilities": result["probabilities"],
        "risk_level": result["risk_level"],
        "is_anomaly": result["is_anomaly"],
        "anomaly_score": result["anomaly_score"],
        "description": CLASS_DESCRIPTIONS.get(result["predicted_class"], ""),
        "recommended_actions": RECOMMENDED_ACTIONS.get(result["predicted_class"], []),
        "shap_explanation": shap_items,
        "risk_rule": RISK_RULE_TEXT,
    })


@api_bp.route("/simulation/next", methods=["POST"])
@login_required
def simulation_next():
    """Replay one KDDTest+ record (clearly labeled Simulation mode).

    Ground truth is returned and stored ONLY in Simulation mode.
    """
    payload = _json_object()
    X_sim, y_sim = ml_service.get_simulation_dataset()
    idx = payload.get("sample_index")
    if not isinstance(idx, int) or idx < 0 or idx >= len(X_sim):
        idx = random.randint(0, len(X_sim) - 1)

    sample_df = X_sim.iloc[[idx]]
    ground_truth = str(y_sim.iloc[idx])
    result = ml_service.predict_dataframe(sample_df)[0]

    upload = Upload(
        filename=f"Simulation replay (#{idx})",
        source_type="simulation",
        row_count=1,
        threat_count=1 if (result["predicted_class"] != "Normal" or result["is_anomaly"]) else 0,
        uploaded_by=current_user.id,
    )
    db.session.add(upload)
    db.session.flush()
    pred, alert = _persist_prediction_and_alert(upload, result, ground_truth=ground_truth)
    db.session.commit()

    return jsonify({
        "mode": "simulation",
        "sample_id": int(idx),
        "prediction_id": pred.id,
        "alert_id": alert.id if alert else None,
        "predicted_class": result["predicted_class"],
        "ground_truth": ground_truth,
        "correct": result["predicted_class"] == ground_truth,
        "confidence": result["confidence"],
        "risk_level": result["risk_level"],
        "is_anomaly": result["is_anomaly"],
        "protocol_type": result["features"]["protocol_type"],
        "service": result["features"]["service"],
        "flag": result["features"]["flag"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })


@api_bp.route("/alerts", methods=["GET"])
@login_required
def list_alerts():
    page = max(1, request.args.get("page", default=1, type=int))
    per_page = min(100, max(5, request.args.get("per_page", default=15, type=int)))
    query, filter_summary = _build_filtered_alerts_query(request.args)
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    items = [_serialize_alert_row(a, include_ground_truth=False) for a in pagination.items]
    return jsonify({
        "items": items,
        "page": pagination.page,
        "per_page": pagination.per_page,
        "total": pagination.total,
        "pages": pagination.pages,
        "filter_summary": filter_summary,
    })


@api_bp.route("/alerts/<int:alert_id>", methods=["GET"])
@login_required
def get_alert_detail(alert_id: int):
    alert = visible_alert(alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404

    pred = alert.prediction
    features = json.loads(pred.features_json) if pred and pred.features_json else {}
    probabilities = json.loads(pred.probabilities_json) if pred and pred.probabilities_json else {}

    # Compute & cache SHAP explanation on first view
    shap_items = json.loads(pred.shap_json) if pred and pred.shap_json else None
    if shap_items is None and pred and features:
        shap_items = ml_service.explain_record(features, alert.predicted_class, top_k=5)
        pred.shap_json = json.dumps(shap_items)
        db.session.commit()

    history_rows = [
        {
            "id": h.id,
            "old_status": h.old_status,
            "new_status": h.new_status,
            "note": h.note,
            "changed_by": h.user.username if h.user else "System",
            "created_at": h.created_at.isoformat() if h.created_at else None,
        }
        for h in alert.history.all()
    ]

    return jsonify({
        "alert": _serialize_alert_row(alert, include_ground_truth=False),
        "probabilities": probabilities,
        "features": features,
        "anomaly_score": pred.anomaly_score if pred else None,
        "source_type": pred.upload.source_type if pred and pred.upload else "unknown",
        "shap_explanation": shap_items or [],
        "description": CLASS_DESCRIPTIONS.get(alert.predicted_class, ""),
        "recommended_actions": RECOMMENDED_ACTIONS.get(alert.predicted_class, []),
        "risk_rule": RISK_RULE_TEXT,
        "history": history_rows,
        "can_delete": current_user.is_admin,
    })


@api_bp.route("/alerts/<int:alert_id>", methods=["PATCH"])
@login_required
def update_alert(alert_id: int):
    payload = _json_object()
    alert = visible_alert(alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404

    new_status = payload.get("status")
    note = payload.get("notes")

    old_status = alert.status
    history_note = ""

    if new_status is not None:
        if new_status not in VALID_ALERT_STATUSES:
            return jsonify({"error": f"Invalid status. Choose one of: {', '.join(VALID_ALERT_STATUSES)}."}), 400
        alert.status = new_status
        history_note = f"Status changed to {new_status}."

    if note is not None:
        cleaned_note = str(note).strip()
        alert.notes = cleaned_note
        if cleaned_note:
            history_note = (history_note + " " if history_note else "") + f"Note updated: {cleaned_note[:160]}"

    if new_status is not None or note is not None:
        db.session.add(AlertHistory(
            alert_id=alert.id,
            changed_by=current_user.id,
            old_status=old_status,
            new_status=alert.status,
            note=history_note or "Updated alert details.",
        ))
        db.session.commit()

    return jsonify({"message": "Alert updated.", "alert": _serialize_alert_row(alert)})


@api_bp.route("/alerts/bulk", methods=["POST"])
@login_required
def bulk_update_alerts():
    payload = _json_object()
    alert_ids = payload.get("alert_ids") or []
    new_status = payload.get("status")

    if (not isinstance(alert_ids, list) or not alert_ids
            or any(type(i) is not int or not 0 < i < 2**63 for i in alert_ids)):
        return jsonify({"error": "Select alerts using a list of positive integer IDs."}), 400
    alert_ids = set(alert_ids)
    if new_status not in VALID_ALERT_STATUSES:
        return jsonify({"error": f"Invalid status. Choose one of: {', '.join(VALID_ALERT_STATUSES)}."}), 400

    alerts = visible_alerts().filter(Alert.id.in_(alert_ids)).all()
    if len(alerts) != len(alert_ids):
        return jsonify({"error": "Some alerts no longer exist. Refresh the queue and try again."}), 400
    for alert in alerts:
        old_status = alert.status
        alert.status = new_status
        db.session.add(AlertHistory(
            alert_id=alert.id,
            changed_by=current_user.id,
            old_status=old_status,
            new_status=new_status,
            note=f"Bulk status update to {new_status}.",
        ))
    db.session.commit()
    return jsonify({"updated": len(alerts), "status": new_status})


@api_bp.route("/alerts/<int:alert_id>", methods=["DELETE"])
@login_required
def delete_alert(alert_id: int):
    if not current_user.is_admin:
        return jsonify({"error": "Admin role is required to delete alerts."}), 403
    alert = visible_alert(alert_id)
    if alert is None:
        return jsonify({"error": "Alert not found."}), 404
    db.session.delete(alert)
    db.session.commit()
    return jsonify({"deleted": alert_id})


@api_bp.route("/alerts/export/csv", methods=["GET"])
@login_required
def export_csv():
    query, _ = _build_filtered_alerts_query(request.args)
    alerts = query.all()
    data = export_alerts_csv(alerts)
    return Response(
        data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentineliq_alerts.csv"},
    )


@api_bp.route("/alerts/export/pdf", methods=["GET"])
@login_required
def export_pdf():
    query, filter_summary = _build_filtered_alerts_query(request.args)
    alerts = query.all()
    data = export_alerts_pdf(alerts, filters_summary=filter_summary)
    return Response(
        data,
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=sentineliq_alert_report.pdf"},
    )


@api_bp.route("/analytics", methods=["GET"])
@login_required
def get_analytics():
    def grouped_counts(column, attacks_only=True, limit=10):
        q = _predictions().with_entities(column, func.count(Prediction.id))
        if attacks_only:
            q = q.filter(Prediction.predicted_class != "Normal")
        rows = q.group_by(column).order_by(desc(func.count(Prediction.id))).limit(limit).all()
        return [{"label": str(lbl), "count": int(cnt)} for lbl, cnt in rows]

    status_rows = (
        _alerts().with_entities(Alert.status, func.count(Alert.id))
        .group_by(Alert.status)
        .all()
    )
    status_distribution = [{"label": str(s), "count": int(c)} for s, c in status_rows]

    return jsonify({
        "by_protocol": grouped_counts(Prediction.protocol_type, attacks_only=True, limit=10),
        "by_service": grouped_counts(Prediction.service, attacks_only=True, limit=10),
        "by_flag": grouped_counts(Prediction.flag, attacks_only=True, limit=10),
        "risk_distribution": _risk_distribution(),
        "status_distribution": status_distribution,
    })
