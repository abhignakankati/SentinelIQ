"""SQLAlchemy database models for SentinelIQ.

Tables:
- users: login accounts with Admin or Analyst role.
- uploads: metadata for each CSV upload, manual test, or simulation batch.
- predictions: every classified connection record with confidence and risk.
- alerts: actionable triage queue rows created for threats or anomalies.
- alert_history: audit trail of status transitions and analyst notes.
"""

from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db

VALID_ROLES = ("Admin", "Analyst")
VALID_ALERT_STATUSES = ("New", "Investigating", "Resolved", "False positive")


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class FirebaseIdentity(db.Model):
    """Separate table so existing SQLite user records and foreign keys stay intact."""
    __tablename__ = "firebase_identities"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)
    uid = db.Column(db.String(128), unique=True, nullable=False)
    email = db.Column(db.String(254), unique=True, nullable=False)


class PrivateWorkspace(db.Model):
    """Only private accounts have a row. Existing accounts remain shared."""
    __tablename__ = "private_workspaces"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False, default="Security User")
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="Analyst")
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    private_workspace = db.relationship("PrivateWorkspace", uselist=False, cascade="all, delete-orphan")
    firebase = db.relationship("FirebaseIdentity", uselist=False, cascade="all, delete-orphan")

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    @property
    def is_admin(self) -> bool:
        return self.role == "Admin"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "username": self.username,
            "full_name": self.full_name,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Upload(db.Model):
    __tablename__ = "uploads"

    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(255), nullable=False)
    source_type = db.Column(db.String(20), nullable=False, default="csv")  # csv | manual | simulation
    row_count = db.Column(db.Integer, nullable=False, default=0)
    threat_count = db.Column(db.Integer, nullable=False, default=0)
    uploaded_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    user = db.relationship("User", backref="uploads")
    predictions = db.relationship("Prediction", backref="upload", lazy="dynamic", cascade="all, delete-orphan")


class Prediction(db.Model):
    __tablename__ = "predictions"

    id = db.Column(db.Integer, primary_key=True)
    upload_id = db.Column(db.Integer, db.ForeignKey("uploads.id"), nullable=False, index=True)
    record_index = db.Column(db.Integer, nullable=False, default=0)
    protocol_type = db.Column(db.String(32), nullable=False, index=True)
    service = db.Column(db.String(64), nullable=False, index=True)
    flag = db.Column(db.String(32), nullable=False, index=True)
    duration = db.Column(db.Float, nullable=False, default=0.0)
    src_bytes = db.Column(db.Float, nullable=False, default=0.0)
    dst_bytes = db.Column(db.Float, nullable=False, default=0.0)
    predicted_class = db.Column(db.String(32), nullable=False, index=True)
    confidence = db.Column(db.Float, nullable=False)
    probabilities_json = db.Column(db.Text, nullable=False, default="{}")
    is_anomaly = db.Column(db.Boolean, nullable=False, default=False)
    anomaly_score = db.Column(db.Float, nullable=True)
    risk_level = db.Column(db.String(20), nullable=False, index=True)
    # Populated ONLY in Live Monitor Simulation mode; hidden outside Simulation
    ground_truth = db.Column(db.String(32), nullable=True)
    features_json = db.Column(db.Text, nullable=False, default="{}")
    shap_json = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    prediction_id = db.Column(db.Integer, db.ForeignKey("predictions.id"), unique=True, nullable=False)
    predicted_class = db.Column(db.String(32), nullable=False, index=True)
    confidence = db.Column(db.Float, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False, index=True)
    is_anomaly = db.Column(db.Boolean, nullable=False, default=False)
    status = db.Column(db.String(30), nullable=False, default="New", index=True)
    notes = db.Column(db.Text, nullable=False, default="")
    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    prediction = db.relationship("Prediction", backref=db.backref("alert", uselist=False, cascade="all, delete-orphan"))
    assignee = db.relationship("User", foreign_keys=[assigned_to])
    history = db.relationship(
        "AlertHistory",
        backref="alert",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="AlertHistory.created_at.desc()",
    )


class AlertHistory(db.Model):
    __tablename__ = "alert_history"

    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("alerts.id"), nullable=False, index=True)
    changed_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    old_status = db.Column(db.String(30), nullable=True)
    new_status = db.Column(db.String(30), nullable=False)
    note = db.Column(db.Text, nullable=False, default="")
    created_at = db.Column(db.DateTime(timezone=True), default=utcnow, nullable=False)

    user = db.relationship("User", foreign_keys=[changed_by])
