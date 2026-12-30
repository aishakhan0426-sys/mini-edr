from datetime import datetime
import time
from flask import Flask, jsonify, render_template, request
import psutil

from engine.detector import analyze_event
from engine.responder import (
    get_response_mode,
    kill_process,
    resume_process,
    set_response_mode,
    suspend_process,
)

app = Flask(__name__)

# Starter alerts using Aisha's detector.py keys: rule, severity, pid, process_name, message
ALERTS = [
    {
        "id": 1,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "rule": "RAPID_FILE_EDITS",
        "severity": "CRITICAL",
        "pid": 4820,
        "process_name": "python.exe",
        "message": "Rapid file activity: 8 edits in 10s (last: D:\\test\\file_7.txt)",
        "status": "OPEN",
    },
    {
        "id": 2,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "rule": "UNAUTHORIZED_PORT",
        "severity": "CRITICAL",
        "pid": 3104,
        "process_name": "nc.exe",
        "message": "Connection to suspicious port 4444 (192.168.1.50) by nc.exe",
        "status": "OPEN",
    },
    {
        "id": 3,
        "timestamp": datetime.now().strftime("%H:%M:%S"),
        "rule": "CPU_SPIKE",
        "severity": "HIGH",
        "pid": 1952,
        "process_name": "worker.exe",
        "message": "High CPU usage detected: worker.exe (PID 1952) at 91.4%",
        "status": "RESOLVED",
    },
]

ACTION_LOGS = []
_next_alert_id = 4

prev_io = psutil.disk_io_counters()
prev_time = time.time()


def record_alert(raw_alert):
    global _next_alert_id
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
    return entry


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/metrics", methods=["GET"])
def get_metrics():
    global prev_io, prev_time

    cpu = psutil.cpu_percent(interval=None)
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
            procs.append(
                {
                    "pid": info["pid"],
                    "name": info["name"] or "unknown",
                    "cpu": round(info["cpu_percent"] or 0.0, 1),
                    "memory": round(info["memory_percent"] or 0.0, 1),
                    "status": info["status"],
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    procs.sort(key=lambda x: x["cpu"], reverse=True)
    return jsonify(procs[:15])


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    return jsonify(ALERTS)


@app.route("/api/actions", methods=["GET"])
def get_actions():
    return jsonify(ACTION_LOGS)


@app.route("/api/mode", methods=["GET", "POST"])
def response_mode():
    if request.method == "GET":
        return jsonify(get_response_mode())

    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "manual")
    action = data.get("auto_action", "suspend")
    updated = set_response_mode(mode, action=action)
    return jsonify({"success": True, **updated})


@app.route("/api/test-event", methods=["POST"])
def test_event():
    payload = request.get_json(silent=True) or {
        "type": "process",
        "pid": 7777,
        "name": "stress_test.exe",
        "cpu": 94.0,
    }
    raw_alert = analyze_event(payload)
    if raw_alert:
        created = record_alert(raw_alert)
        return jsonify({"triggered": True, "alert": created})
    return jsonify({"triggered": False, "message": "Event did not exceed thresholds"})


@app.route("/api/process/<int:pid>/<action>", methods=["POST"])
def control_process(pid, action):
    if action == "suspend":
        result = suspend_process(pid)
    elif action == "resume":
        result = resume_process(pid)
    elif action == "kill":
        result = kill_process(pid)
    else:
        return jsonify({"success": False, "message": "Invalid action"}), 400

    if result.get("success"):
        ACTION_LOGS.insert(
            0,
            {
                "timestamp": datetime.now().strftime("%H:%M:%S"),
                "pid": pid,
                "action": action.upper(),
                "mode": "MANUAL",
            },
        )
        for alert in ALERTS:
            if alert["pid"] == pid:
                if action == "kill":
                    alert["status"] = "RESOLVED"
                elif action == "suspend":
                    alert["status"] = "SUSPENDED"
                elif action == "resume":
                    alert["status"] = "OPEN"

    return jsonify(result)


if __name__ == "__main__":
    psutil.cpu_percent(interval=None)
    app.run(debug=True, port=5000)
