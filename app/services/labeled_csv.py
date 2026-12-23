"""Summarize supplied labels without generating model predictions or storing rows."""
import csv
import io
from collections import Counter
from ipaddress import ip_address

MAX_LABELED_ROWS = 10_000
IP_FIELDS = {"ip_address", "abuse_confidence_score", "country_name", "last_reported_at",
             "label", "risk_level"}
FLOW_FIELDS = {"timestamp", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
               "bytes_sent", "bytes_received", "label", "attack_type"}


def _address(row, key):
    try:
        return str(ip_address(row[key]))
    except ValueError:
        raise ValueError(f"Invalid IP address in {key}.") from None


def _number(row, key, maximum):
    value = row[key]
    if not value.isascii() or not value.isdecimal() or len(value) > 20 or int(value) > maximum:
        raise ValueError(f"Expected an integer from 0 to {maximum} in {key}.")
    return int(value)


def _report(row):
    label = row["label"].casefold()
    if label not in {"malicious", "benign", "suspicious", "clean", "safe"}:
        raise ValueError("Unrecognized IP report label.")
    return [row["last_reported_at"], _address(row, "ip_address"), row["country_name"],
            _number(row, "abuse_confidence_score", 100), row["risk_level"], row["label"],
            label in {"malicious", "suspicious"}]


def _flow(row):
    label = row["label"]
    if label not in {"0", "1"} or (label == "0") != (row["attack_type"].casefold() == "benign"):
        raise ValueError("Expected label 0 for benign traffic and 1 for attacks.")
    return [row["timestamp"], _address(row, "src_ip"), _address(row, "dst_ip"),
            _number(row, "src_port", 65535), _number(row, "dst_port", 65535), row["protocol"],
            _number(row, "bytes_sent", 2**53 - 1), _number(row, "bytes_received", 2**53 - 1),
            row["attack_type"], label == "1"]


def summarize_labeled(text):
    """Return None for other formats so the NSL-KDD parser can handle them."""
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    header = [name.strip().lower() for name in next(reader)]
    names = set(header)
    if {"protocol_type", "service", "flag"} <= names:
        return None
    if {"ip_address", "abuse_confidence_score"} <= names:
        mode, required, parse = "ip_reports", IP_FIELDS, _report
        groups = {"Risk level": (4, Counter()), "Country": (2, Counter())}
    elif {"src_ip", "dst_ip"} <= names:
        mode, required, parse = "traffic", FLOW_FIELDS, _flow
        groups = {"Attack type": (8, Counter()), "Protocol": (5, Counter())}
    else:
        return None
    if len(header) != len(names):
        raise ValueError("Duplicate columns in the CSV header.")
    if missing := required - names:
        raise ValueError("Missing required columns: " + ", ".join(sorted(missing)) + ".")

    rows = []
    for fields in reader:
        if not fields:
            continue
        if len(rows) >= MAX_LABELED_ROWS:
            raise ValueError(f"Upload at most {MAX_LABELED_ROWS:,} labeled records per file.")
        if len(fields) != len(header):
            raise ValueError(f"Line {reader.line_num}: expected {len(header)} columns, found {len(fields)}.")
        row = dict(zip(header, fields))
        for key in required:
            row[key] = row[key].strip()
            if not row[key] or len(row[key]) > 128:
                raise ValueError(f"Line {reader.line_num}: missing or too long value in {key}.")
        try:
            record = parse(row)
        except ValueError as exc:
            raise ValueError(f"Line {reader.line_num}: {exc}") from exc
        rows.append(record)
        for index, counts in groups.values():
            counts[record[index]] += 1
    if not rows:
        raise ValueError("The submitted data contains 0 records.")
    return {
        "mode": mode, "total_records": len(rows), "flagged": sum(r[-1] for r in rows),
        "unique_ips": len({r[1] for r in rows}),
        "groups": {name: dict(counts.most_common(10)) for name, (_, counts) in groups.items()},
        "rows": rows,
    }
