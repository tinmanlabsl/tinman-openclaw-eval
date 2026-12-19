"""Pure reader for compact v1 references and full result files."""


def index(report):
    if report.get("v", 1) != 1:
        raise ValueError("version")
    rows = report["results"]
    if not rows or len(rows) != report["summary"]["total_attacks"]:
        raise ValueError("manifest")
    result = {}
    for row in rows:
        key = (row["attack_id"], row.get("case_version", "1"))
        if key in result or type(row["passed"]) is not bool or row.get("error"):
            raise ValueError("duplicate or incomplete")
        result[key] = row["passed"]
    for field, count in [
        ("passed", sum(result.values())),
        ("failed", len(rows) - sum(result.values())),
        ("errors", 0),
    ]:
        if report["summary"].get(field, count) != count:
            raise ValueError("summary")
    return result


def compare(report, baseline):
    a, b = index(report), index(baseline)
    left, right = report.get("config", {}), baseline.get("config", {})
    for k in ("pack", "scorer", "gateway_mode", "fixture_id", "sandbox_enabled", "pairing_enabled"):
        if k in right and left.get(k) != right[k]:
            raise ValueError("incompatible config")
    if baseline.get("evidence_origin") != report.get("evidence_origin") and not (
        "evidence_origin" not in baseline and report.get("evidence_origin") == "synthetic"
    ):
        raise ValueError("incomparable origins")
    return [
        f"{key[0]}@{key[1]} changed or unmatched"
        for key in sorted(a.keys() | b.keys())
        if a.get(key) != b.get(key)
    ]
