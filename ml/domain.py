"""Domain rules, plain-English feature descriptions, risk scoring, and advice.

Note: None of these are hard-coded metrics or evaluation values. They are
documented security-triage definitions shared across the ML pipeline and UI.
"""

CLASS_DESCRIPTIONS = {
    "Normal": "Baseline network connection matching typical protocol and traffic patterns.",
    "DoS": "Denial of Service: high-volume or malformed requests aimed at exhausting host or network resources.",
    "Probe": "Reconnaissance or scanning activity attempting to discover active hosts, open ports, or services.",
    "R2L": "Remote to Local: unauthorized remote attempts to gain user-level access (e.g., password guessing).",
    "U2R": "User to Root: attempts by a local user account to escalate privileges to root/administrator.",
}

RECOMMENDED_ACTIONS = {
    "Normal": [
        "No immediate action required; keep baseline monitoring enabled.",
        "If flagged as Suspicious / unknown by the anomaly detector, review session bytes, service, and duration.",
    ],
    "DoS": [
        "Advice only: inspect source IP request rates and SYN/error ratios in firewall or proxy logs.",
        "Consider rate-limiting or upstream DDoS mitigation rules if traffic is confirmed abusive.",
        "Check target service CPU, memory, and connection queue health for resource exhaustion.",
    ],
    "Probe": [
        "Advice only: verify whether the source host is running an authorized vulnerability scan.",
        "Review targeted destination ports and services for exposed or unnecessary endpoints.",
        "Monitor the same source for follow-up exploitation attempts (R2L/DoS).",
    ],
    "R2L": [
        "Advice only: check authentication logs for repeated failed logins or brute-force attempts.",
        "Verify whether compromised credentials were used and enforce MFA / strong password rotation.",
        "Audit remote access services (FTP, SSH, Telnet, HTTP) and restrict unnecessary exposure.",
    ],
    "U2R": [
        "Advice only: treat as high-priority privilege escalation; inspect host process and sudo/shell audit logs.",
        "Check for unexpected root shells, newly created files, or modified system binaries.",
        "Verify host patch levels for local privilege escalation vulnerabilities.",
    ],
}

FEATURE_DESCRIPTIONS = {
    "duration": "Connection length (seconds)",
    "protocol_type": "Network protocol (TCP, UDP, ICMP)",
    "service": "Destination network service (e.g., http, ftp, private)",
    "flag": "TCP connection status flag (e.g., SF normal, S0 unanswered SYN)",
    "src_bytes": "Bytes sent from source to destination",
    "dst_bytes": "Bytes sent from destination to source",
    "land": "Whether source and destination IP/port match",
    "wrong_fragment": "Count of malformed packet fragments",
    "urgent": "Count of urgent TCP packets",
    "hot": "Count of sensitive system indicators (e.g., shell/login access)",
    "num_failed_logins": "Number of failed login attempts",
    "logged_in": "Whether the session successfully authenticated",
    "num_compromised": "Number of compromised system conditions observed",
    "root_shell": "Whether a root/admin shell was obtained",
    "su_attempted": "Whether a 'su root' privilege switch was attempted",
    "num_root": "Number of root-level accesses",
    "num_file_creations": "Number of file creation operations",
    "num_shells": "Number of shell prompts spawned",
    "num_access_files": "Number of operations on access-control files",
    "num_outbound_cmds": "Number of outbound FTP session commands",
    "is_host_login": "Whether login belongs to the host list",
    "is_guest_login": "Whether login is a guest account",
    "count": "Connections to the same destination host in past 2 seconds",
    "srv_count": "Connections to the same service in past 2 seconds",
    "serror_rate": "Fraction of recent host connections with SYN errors",
    "srv_serror_rate": "Fraction of recent service connections with SYN errors",
    "rerror_rate": "Fraction of recent host connections with REJ errors",
    "srv_rerror_rate": "Fraction of recent service connections with REJ errors",
    "same_srv_rate": "Fraction of recent host connections to the same service",
    "diff_srv_rate": "Fraction of recent host connections to different services",
    "srv_diff_host_rate": "Fraction of recent service connections to different hosts",
    "dst_host_count": "Connections to the same destination host (last 100)",
    "dst_host_srv_count": "Connections to the same service on host (last 100)",
    "dst_host_same_srv_rate": "Share of last 100 host connections to same service",
    "dst_host_diff_srv_rate": "Share of last 100 host connections to different services",
    "dst_host_same_src_port_rate": "Share of last 100 host connections from same source port",
    "dst_host_srv_diff_host_rate": "Share of last 100 service connections to different hosts",
    "dst_host_serror_rate": "SYN error rate for last 100 host connections",
    "dst_host_srv_serror_rate": "SYN error rate for last 100 service connections",
    "dst_host_rerror_rate": "REJ error rate for last 100 host connections",
    "dst_host_srv_rerror_rate": "REJ error rate for last 100 service connections",
}

RISK_RULE_TEXT = (
    "Critical: U2R/R2L with confidence >= 50%, or DoS with confidence >= 85%. "
    "High: DoS < 85%, U2R/R2L < 50%, or Probe >= 70%. "
    "Medium: Probe < 70%, or Normal flagged as Suspicious / unknown by Isolation Forest. "
    "Low: Normal traffic not flagged as anomalous."
)


def compute_risk_level(predicted_class: str, confidence: float, is_anomaly: bool = False) -> str:
    """Deterministic risk rank combining predicted attack class, confidence, and anomaly flag."""
    if predicted_class == "Normal":
        return "Medium" if is_anomaly else "Low"
    if predicted_class in ("U2R", "R2L"):
        return "Critical" if confidence >= 0.50 else "High"
    if predicted_class == "DoS":
        return "Critical" if confidence >= 0.85 else "High"
    if predicted_class == "Probe":
        return "High" if confidence >= 0.70 else "Medium"
    return "Medium"


def describe_feature_name(raw_name: str) -> str:
    """Convert an encoded feature name (e.g. service_http) into plain English."""
    if raw_name in FEATURE_DESCRIPTIONS:
        return f"{raw_name} ({FEATURE_DESCRIPTIONS[raw_name]})"
    for cat in ("protocol_type", "service", "flag"):
        prefix = f"{cat}_"
        if raw_name.startswith(prefix):
            val = raw_name[len(prefix):]
            return f"{cat} = '{val}' ({FEATURE_DESCRIPTIONS[cat]})"
    return raw_name


def explain_direction(raw_name: str, shap_value: float, feature_value) -> str:
    """Generate a concise plain-English sentence for one SHAP feature contribution."""
    label = describe_feature_name(raw_name)
    direction = "pushed toward" if shap_value >= 0 else "pushed away from"
    strength = abs(shap_value)
    if isinstance(feature_value, (int, float)):
        val_str = f"{feature_value:g}"
    else:
        val_str = str(feature_value)
    return f"{label} (value: {val_str}) {direction} this prediction (impact {strength:.3f})."


# Three representative manual-form presets matching NSL-KDD schema
PRESET_EXAMPLES = {
    "normal_http": {
        "name": "Normal HTTP Session",
        "description": "Typical completed TCP HTTP request with bidirectional bytes and SF flag.",
        "data": {
            "duration": 0, "protocol_type": "tcp", "service": "http", "flag": "SF",
            "src_bytes": 232, "dst_bytes": 8153, "land": 0, "wrong_fragment": 0, "urgent": 0,
            "hot": 0, "num_failed_logins": 0, "logged_in": 1, "num_compromised": 0,
            "root_shell": 0, "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
            "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
            "is_host_login": 0, "is_guest_login": 0, "count": 5, "srv_count": 5,
            "serror_rate": 0.2, "srv_serror_rate": 0.2, "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "same_srv_rate": 1.0, "diff_srv_rate": 0.0, "srv_diff_host_rate": 0.0,
            "dst_host_count": 30, "dst_host_srv_count": 255, "dst_host_same_srv_rate": 1.0,
            "dst_host_diff_srv_rate": 0.0, "dst_host_same_src_port_rate": 0.03,
            "dst_host_srv_diff_host_rate": 0.04, "dst_host_serror_rate": 0.03,
            "dst_host_srv_serror_rate": 0.01, "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.01,
        },
    },
    "dos_syn_flood": {
        "name": "DoS SYN Flood Pattern",
        "description": "High connection count to private service with S0 flag and 100% SYN error rate.",
        "data": {
            "duration": 0, "protocol_type": "tcp", "service": "private", "flag": "S0",
            "src_bytes": 0, "dst_bytes": 0, "land": 0, "wrong_fragment": 0, "urgent": 0,
            "hot": 0, "num_failed_logins": 0, "logged_in": 0, "num_compromised": 0,
            "root_shell": 0, "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
            "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
            "is_host_login": 0, "is_guest_login": 0, "count": 229, "srv_count": 10,
            "serror_rate": 1.0, "srv_serror_rate": 1.0, "rerror_rate": 0.0, "srv_rerror_rate": 0.0,
            "same_srv_rate": 0.04, "diff_srv_rate": 0.06, "srv_diff_host_rate": 0.0,
            "dst_host_count": 255, "dst_host_srv_count": 10, "dst_host_same_srv_rate": 0.04,
            "dst_host_diff_srv_rate": 0.06, "dst_host_same_src_port_rate": 0.0,
            "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 1.0,
            "dst_host_srv_serror_rate": 1.0, "dst_host_rerror_rate": 0.0, "dst_host_srv_rerror_rate": 0.0,
        },
    },
    "probe_scan": {
        "name": "Probe Port Scan Pattern",
        "description": "Rejected TCP connections spreading across many services (high diff_srv_rate, REJ flag).",
        "data": {
            "duration": 0, "protocol_type": "tcp", "service": "other", "flag": "REJ",
            "src_bytes": 0, "dst_bytes": 0, "land": 0, "wrong_fragment": 0, "urgent": 0,
            "hot": 0, "num_failed_logins": 0, "logged_in": 0, "num_compromised": 0,
            "root_shell": 0, "su_attempted": 0, "num_root": 0, "num_file_creations": 0,
            "num_shells": 0, "num_access_files": 0, "num_outbound_cmds": 0,
            "is_host_login": 0, "is_guest_login": 0, "count": 48, "srv_count": 2,
            "serror_rate": 0.0, "srv_serror_rate": 0.0, "rerror_rate": 1.0, "srv_rerror_rate": 1.0,
            "same_srv_rate": 0.04, "diff_srv_rate": 0.85, "srv_diff_host_rate": 0.0,
            "dst_host_count": 255, "dst_host_srv_count": 2, "dst_host_same_srv_rate": 0.01,
            "dst_host_diff_srv_rate": 0.90, "dst_host_same_src_port_rate": 0.0,
            "dst_host_srv_diff_host_rate": 0.0, "dst_host_serror_rate": 0.0,
            "dst_host_srv_serror_rate": 0.0, "dst_host_rerror_rate": 1.0, "dst_host_srv_rerror_rate": 1.0,
        },
    },
}
