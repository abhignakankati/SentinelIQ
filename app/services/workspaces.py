"""Apply workspace membership before status, search and simulation filters."""
from flask_login import current_user

from app.extensions import db
from app.models import Alert, Prediction, PrivateWorkspace, Upload


def visible_uploads(query):
    """Scope a query already joined to Upload. Unowned legacy rows stay shared."""
    if current_user.private_workspace is not None:
        return query.filter(Upload.uploaded_by == current_user.id)
    private_ids = db.select(PrivateWorkspace.user_id)
    return query.filter(db.or_(Upload.uploaded_by.is_(None), Upload.uploaded_by.not_in(private_ids)))


def visible_alerts():
    return visible_uploads(Alert.query.join(Prediction).join(Upload))


def visible_alert(alert_id):
    return visible_alerts().filter(Alert.id == alert_id).first()
