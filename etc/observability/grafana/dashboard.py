"""Generates dashboards/arbor.json. Edit here and rerun: python3 etc/observability/grafana/dashboard.py"""
import json, pathlib

DS = {"type": "prometheus", "uid": "prometheus"}
panels = []

def panel(title, exprs, kind="timeseries", unit="short", w=12, h=8, legend="{{instance}}", bad_below=False):
    x = sum(p["gridPos"]["w"] for p in panels if p["gridPos"]["y"] == row()) % 24
    p = {
        "id": len(panels) + 1, "title": title, "type": kind, "datasource": DS,
        "gridPos": {"x": x, "y": row(), "w": w, "h": h},
        "fieldConfig": {"defaults": {"unit": unit}, "overrides": []},
        "targets": [{"refId": chr(65 + i), "datasource": DS, "expr": e,
                     "legendFormat": l} for i, (e, l) in enumerate(
                         (e if isinstance(e, tuple) else (e, legend)) for e in exprs)],
    }
    if kind == "stat":
        # Red from 1 for counts of bad events; for counts of good things, red below 1.
        low, high = ("red", "green") if bad_below else ("green", "red")
        p["fieldConfig"]["defaults"]["thresholds"] = {"mode": "absolute", "steps": [
            {"color": low, "value": None}, {"color": high, "value": 1}]}
    panels.append(p)

_y = [0]
def row():
    return _y[0]
def next_row(h=8):
    _y[0] += h

panel("Policed-log incidents", ['sum(arbor_incidents_total) or vector(0)'], "stat", w=6, h=4, legend="incidents")
panel("Root mismatches (1h)", ['sum(increase(arbor_root_mismatches_total[1h])) or vector(0)'], "stat", w=6, h=4, legend="mismatches")
panel("Failed proof jobs (1h)", ['sum(increase(arbor_proof_jobs_total{outcome="failed"}[1h])) or vector(0)'], "stat", w=6, h=4, legend="failed")
panel("Targets up", ['sum(up{job=~"arbor|arbor-witness"})'], "stat", w=6, h=4, legend="up", bad_below=True)
next_row(4)
panel("Sync lag (leaves)", ["arbor_sync_lag_leaves"])
panel("Tree size: log vs verified", [("arbor_log_tree_size", "log {{instance}}"), ("arbor_local_tree_size", "verified {{instance}}")])
next_row()
panel("Proof latency", [
    ('histogram_quantile(0.5, sum by (instance, le) (rate(arbor_proof_seconds_bucket[15m])))', "p50 {{instance}}"),
    ('histogram_quantile(0.95, sum by (instance, le) (rate(arbor_proof_seconds_bucket[15m])))', "p95 {{instance}}")], unit="s")
panel("Proof queue depth (leaves)", ["arbor_proof_queue_depth"])
next_row()
panel("Proof jobs by outcome", [('sum by (outcome) (rate(arbor_proof_jobs_total[5m]))', "{{outcome}}")], unit="ops")
panel("Client jobs settled by outcome", [('sum by (outcome) (rate(arbor_jobs_settled_total[5m]))', "{{outcome}}"), ('sum(arbor_jobs_open)', "open")], unit="ops")
next_row()
panel("Signed manifest: entries pending", ["arbor_policy_entries_pending"])
panel("Signed manifest: oldest pending age", ["arbor_policy_pending_oldest_seconds"], unit="s")
next_row()
panel("Log call p95 by operation", [('histogram_quantile(0.95, sum by (operation, le) (rate(arbor_log_seconds_bucket[5m])))', "{{operation}}")], unit="s")
panel("Store operation p95", [('histogram_quantile(0.95, sum by (operation, le) (rate(arbor_store_seconds_bucket[5m])))', "{{operation}}")], unit="s")
next_row()
panel("RPC p95 by method", [('histogram_quantile(0.95, sum by (method, le) (rate(arbor_rpc_seconds_bucket[5m])))', "{{method}}")], unit="s")
panel("Errors", [('(sum(rate(arbor_log_errors_total[5m])) or vector(0)) + (sum(rate(arbor_step_errors_total[5m])) or vector(0))', "total"),
                 ('sum by (operation) (rate(arbor_log_errors_total[5m]))', "log {{operation}}"),
                 ('sum by (step) (rate(arbor_step_errors_total[5m]))', "step {{step}}"),
                 ('sum(rate(arbor_admission_rejections_total[5m]))', "admission rejections")], unit="ops")
next_row()
panel("Auth denials by reason", [('sum by (surface, reason) (rate(arbor_auth_denied_total[5m]))', "{{surface}} {{reason}}")], unit="ops", w=24)
next_row()
panel("Witness follow steps", [('sum by (outcome) (rate(arbor_witness_follow_total[5m]))', "{{outcome}}")], unit="ops")
panel("Witness requests", [('sum by (operation, outcome) (rate(arbor_witness_requests_total[5m]))', "{{operation}} {{outcome}}")], unit="ops")

dashboard = {
    "uid": "arbor", "title": "Arbor", "tags": ["arbor"], "timezone": "browser",
    "schemaVersion": 39, "version": 1, "refresh": "30s",
    "time": {"from": "now-6h", "to": "now"}, "panels": panels,
}
out = pathlib.Path(__file__).parent / "dashboards" / "arbor.json"
out.write_text(json.dumps(dashboard, indent=2) + "\n")
print(f"wrote {out} with {len(panels)} panels")
