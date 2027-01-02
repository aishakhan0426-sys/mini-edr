from datetime import datetime
import json
from pathlib import Path
import queue
import threading
import time
from flask import Flask, jsonify, render_template, request, send_file
import psutil

from collectors.file_mon import start_file_watcher
from collectors.net_mon import collect_connections
from engine.detector import analyze_event
from engine.responder import (
    get_response_config,
    handle_alert,
    is_protected_process,
    kill_process,
    read_action_logs,
    resume_process,
    set_response_config,
    suspend_process,
)

app = Flask(__name__)

# Real live alerts populated by the background scanner (no fake PIDs)
ALERTS = []
FLAGGED_PIDS = {}  # pid -> {"rule": ..., "severity": ...}
_next_alert_id = 1
_state_lock = threading.Lock()

prev_io = psutil.disk_io_counters()
prev_time = time.time()

SNAPSHOT_DIR = Path(__file__).resolve().parent / "db" / "snapshots"
SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)

_file_event_queue = queue.Queue()
_monitor_started = False


def record_alert(raw_alert):
    global _next_alert_id
    with _state_lock:
        entry = {
            "id": _next_alert_id,
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "rule": raw_alert.get("rule", "UNKNOWN_RULE"),
            "severity": raw_alert.get("severity", "HIGH"),
            "pid": raw_alert.get("pid"),
            "process_name": raw_alert.get("process_name", "unknown"),
            "message": raw_alert.get("message", ""),
            "status": "OPEN",
        }
        _next_alert_id += 1
        ALERTS.insert(0, entry)
        if len(ALERTS) > 100:
            ALERTS.pop()
        if entry["pid"] is not None:
            FLAGGED_PIDS[entry["pid"]] = {
                "rule": entry["rule"],
                "severity": entry["severity"],
            }
    return entry


def process_detected_event(event):
    """Run detector -> record alert -> trigger Manual/Auto responder."""
    raw_alert = analyze_event(event)
    if not raw_alert:
        return None
    created = record_alert(raw_alert)
    resp = handle_alert(created)
    if resp and resp.get("success") and resp.get("action") in ("suspend", "kill"):
        if not get_response_config()["dry_run"]:
            with _state_lock:
                created["status"] = "SUSPENDED" if resp["action"] == "suspend" else "RESOLVED"
    return created, resp


def _background_monitor_loop():
    """Continuously scans processes, network connections, and sandboxed file events."""
    # Start Safe Mode watchdog on D:\mini-edr\tests\safe_sandbox
    try:
        start_file_watcher(event_queue=_file_event_queue, safe_mode=True)
    except Exception:
        pass

    while True:
        # 1. Drain sandboxed file events
        while not _file_event_queue.empty():
            try:
                ev = _file_event_queue.get_nowait()
                process_detected_event(ev)
            except queue.Empty:
                break

        # 2. Scan live processes (skip System Idle / System)
        for p in psutil.process_iter(["pid", "ppid", "name", "cpu_percent", "exe"]):
            try:
                info = p.info
                pid = info.get("pid")
                if pid is None or pid in (0, 4):
                    continue
                parent_name = ""
                try:
                    if info.get("ppid"):
                        parent_name = psutil.Process(info["ppid"]).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    parent_name = ""

                ev = {
                    "type": "process",
                    "pid": pid,
                    "name": info.get("name") or "unknown",
                    "parent_name": parent_name,
                    "exe": info.get("exe") or "",
                    "cpu": float(info.get("cpu_percent") or 0.0),
                }
                process_detected_event(ev)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # 3. Scan live network connections
        try:
            for conn in collect_connections():
                conn["type"] = "network"
                process_detected_event(conn)
        except Exception:
            pass

        time.sleep(3)


def ensure_monitor_started():
    global _monitor_started
    if not _monitor_started:
        _monitor_started = True
        t = threading.Thread(target=_background_monitor_loop, daemon=True)
        t.start()


@app.route("/")
def index():
    ensure_monitor_started()
    return render_template("index.html")


@app.route("/api/metrics", methods=["GET"])
def get_metrics():
    global prev_io, prev_time
    ensure_monitor_started()

    cpu = psutil.cpu_percent(interval=0.5)
    ram = psutil.virtual_memory().percent

    curr_io = psutil.disk_io_counters()
    curr_time = time.time()
    dt = max(curr_time - prev_time, 0.1)

    read_kb = ((curr_io.read_bytes - prev_io.read_bytes) / 1024) / dt
    write_kb = ((curr_io.write_bytes - prev_io.write_bytes) / 1024) / dt

    prev_io = curr_io
    prev_time = curr_time

    return jsonify(
        {
            "timestamp": datetime.now().strftime("%H:%M:%S"),
            "cpu": round(cpu, 1),
            "ram": round(ram, 1),
            "io_total_kb": round(read_kb + write_kb, 1),
        }
    )


@app.route("/api/processes", methods=["GET"])
def get_processes():
    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status"]):
        try:
            info = p.info
            pid = info["pid"]
            # Filter out Windows System Idle Process (0) and System (4)
            if pid in (0, 4):
                continue
            name = info["name"] or "unknown"
            flag = FLAGGED_PIDS.get(pid)
            procs.append(
                {
                    "pid": pid,
                    "name": name,
                    "cpu": round(info["cpu_percent"] or 0.0, 1),
                    "memory": round(info["memory_percent"] or 0.0, 1),
                    "status": info["status"],
                    "protected": is_protected_process(pid, name),
                    "flagged": bool(flag),
                    "flag_rule": flag["rule"] if flag else None,
                    "flag_severity": flag["severity"] if flag else None,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Show flagged/dangerous processes first, then highest CPU
    procs.sort(key=lambda x: (not x["flagged"], -x["cpu"]))
    return jsonify(procs[:15])


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    with _state_lock:
        return jsonify(list(ALERTS))


@app.route("/api/actions", methods=["GET"])
def get_actions():
    return jsonify(read_action_logs(limit=100))


@app.route("/api/mode", methods=["GET", "POST"])
def response_mode():
    if request.method == "GET":
        return jsonify(get_response_config())

    data = request.get_json(silent=True) or {}
    updated = set_response_config(
        mode=data.get("mode"),
        action_preset=data.get("action_preset"),
        dry_run=data.get("dry_run"),
        allowlist=data.get("allowlist"),
    )
    return jsonify({"success": True, **updated})


@app.route("/api/test-event", methods=["POST"])
def test_event():
    payload = request.get_json(silent=True) or {
        "type": "process",
        "pid": 7777,
        "name": "stress_test.exe",
        "exe": "C:\\Users\\Temp\\stress_test.exe",
        "cpu": 94.0,
    }
    outcome = process_detected_event(payload)
    if outcome:
        created, resp = outcome
        return jsonify({"triggered": True, "alert": created, "response": resp})
    return jsonify({"triggered": False, "message": "Event did not exceed thresholds"})


@app.route("/api/process/<int:pid>/<action>", methods=["POST"])
def control_process(pid, action):
    if action == "suspend":
        result = suspend_process(pid, mode="MANUAL")
    elif action == "resume":
        result = resume_process(pid, mode="MANUAL")
    elif action == "kill":
        result = kill_process(pid, mode="MANUAL")
    else:
        return jsonify({"success": False, "message": "Invalid action"}), 400

    if result.get("success") and not get_response_config()["dry_run"]:
        with _state_lock:
            for alert in ALERTS:
                if alert["pid"] == pid:
                    if action == "kill":
                        alert["status"] = "RESOLVED"
                        FLAGGED_PIDS.pop(pid, None)
                    elif action == "suspend":
                        alert["status"] = "SUSPENDED"
                    elif action == "resume":
                        alert["status"] = "OPEN"

    return jsonify(result)


@app.route("/api/export-snapshot", methods=["POST"])
def export_snapshot():
    """Save and download a JSON incident snapshot (top processes, connections, last 50 action logs)."""
    procs = []
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status", "exe"]):
        try:
            info = p.info
            if info["pid"] in (0, 4):
                continue
            procs.append(
                {
                    "pid": info["pid"],
                    "name": info["name"] or "unknown",
                    "exe": info.get("exe") or "",
                    "cpu": round(info["cpu_percent"] or 0.0, 1),
                    "memory": round(info["memory_percent"] or 0.0, 1),
                    "status": info["status"],
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(key=lambda x: x["cpu"], reverse=True)

    snapshot = {
        "generated_at": datetime.now().isoformat(),
        "response_config": get_response_config(),
        "top_processes": procs[:15],
        "network_connections": collect_connections(),
        "alerts": ALERTS,
        "last_50_action_logs": read_action_logs(limit=50),
    }

    filename = f"incident_snapshot_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    out_path = SNAPSHOT_DIR / filename
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(snapshot, f, indent=2)

    return send_file(out_path, as_attachment=True, download_name=filename, mimetype="application/json")


if __name__ == "__main__":
    psutil.cpu_percent(interval=None)
    ensure_monitor_started()
    app.run(debug=True, use_reloader=False, port=5000)