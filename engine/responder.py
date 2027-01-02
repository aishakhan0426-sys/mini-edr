from datetime import datetime
import json
from pathlib import Path
import psutil

# --- PERSISTENT ACTION LOG (JSONL) ---
BASE_DIR = Path(__file__).resolve().parent.parent
LOG_PATH = BASE_DIR / "db" / "action_logs.jsonl"
LOG_PATH.parent.mkdir(parents=True, exist_ok=True)

# --- PROTECTED / SYSTEM PROCESSES & ALLOWLIST ---
PROTECTED_PIDS = {0, 4}
PROTECTED_NAMES = {
    "system idle process",
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
    "dwm.exe",
    "systemd",
    "init",
}

ALLOWLIST = {"code.exe", "chrome.exe", "python.exe", "python3.exe", "python3.13.exe"}

# --- RESPONSE CONFIGURATION (DECOUPLED) ---
RESPONSE_MODE = "manual"       # "manual" | "auto"
ACTION_PRESET = "alert_only"   # "alert_only" | "suspend" | "kill"
DRY_RUN = True                 # Default ON for safe simulation


def is_protected_process(pid: int | None, name: str | None) -> bool:
    if pid is None or pid in PROTECTED_PIDS:
        return True
    if name and name.strip().lower() in PROTECTED_NAMES:
        return True
    return False


def is_allowlisted(name: str | None) -> bool:
    return bool(name and name.strip().lower() in ALLOWLIST)


def set_response_config(mode=None, action_preset=None, dry_run=None, allowlist=None):
    global RESPONSE_MODE, ACTION_PRESET, DRY_RUN, ALLOWLIST
    if mode in ("manual", "auto"):
        RESPONSE_MODE = mode
    if action_preset in ("alert_only", "suspend", "kill"):
        ACTION_PRESET = action_preset
    if isinstance(dry_run, bool):
        DRY_RUN = dry_run
    if isinstance(allowlist, (list, set, tuple)):
        ALLOWLIST = {str(x).strip().lower() for x in allowlist if str(x).strip()}
    return get_response_config()


def get_response_config():
    return {
        "mode": RESPONSE_MODE,
        "action_preset": ACTION_PRESET,
        "dry_run": DRY_RUN,
        "allowlist": sorted(ALLOWLIST),
    }


def log_action(pid, name, action, mode, result, reason):
    """Persist every action attempt and outcome to JSONL."""
    entry = {
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "pid": pid,
        "name": name or "unknown",
        "action": action.upper(),
        "mode": mode.upper(),
        "result": result,
        "reason": reason,
    }
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass
    return entry


def read_action_logs(limit=100):
    """Read persisted action logs (newest first)."""
    if not LOG_PATH.exists():
        return []
    entries = []
    try:
        with open(LOG_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except Exception:
        return []
    return list(reversed(entries[-limit:]))


def _get_proc_name(pid):
    try:
        return psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return "unknown"


def _execute_action(pid, action, mode="MANUAL", dry_run=None):
    if dry_run is None:
        dry_run = DRY_RUN

    name = _get_proc_name(pid)

    # 1. Protected OS / system process guard
    if is_protected_process(pid, name):
        reason = "Protected by OS"
        log_action(pid, name, action, mode, "BLOCKED", reason)
        return {"success": False, "action": action, "pid": pid, "name": name, "status": reason, "message": reason}

    # 2. Dry-Run / Simulation mode (never kills/suspends real processes)
    if dry_run:
        reason = f"Dry-Run: simulated {action.upper()} on {name} (PID {pid})"
        log_action(pid, name, action, mode, "SIMULATED", reason)
        return {"success": True, "action": action, "pid": pid, "name": name, "status": "Simulated", "message": reason}

    # 3. Real psutil execution with friendly error mapping
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        if action == "suspend":
            proc.suspend()
            msg = f"Suspended {name} (PID {pid})"
        elif action == "resume":
            proc.resume()
            msg = f"Resumed {name} (PID {pid})"
        elif action == "kill":
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except psutil.TimeoutExpired:
                proc.kill()
            msg = f"Killed {name} (PID {pid})"
        else:
            reason = f"Invalid action: {action}"
            log_action(pid, name, action, mode, "FAILED", reason)
            return {"success": False, "action": action, "pid": pid, "name": name, "status": "Invalid", "message": reason}

        log_action(pid, name, action, mode, "SUCCESS", msg)
        return {"success": True, "action": action, "pid": pid, "name": name, "status": "Success", "message": msg}

    except psutil.NoSuchProcess:
        reason = "Ended before action"
        log_action(pid, name, action, mode, "SKIPPED", reason)
        return {"success": False, "action": action, "pid": pid, "name": name, "status": reason, "message": reason}
    except psutil.AccessDenied:
        reason = "Protected by OS"
        log_action(pid, name, action, mode, "BLOCKED", reason)
        return {"success": False, "action": action, "pid": pid, "name": name, "status": reason, "message": reason}
    except Exception as e:
        reason = f"Error: {e}"
        log_action(pid, name, action, mode, "FAILED", reason)
        return {"success": False, "action": action, "pid": pid, "name": name, "status": "Failed", "message": reason}


def suspend_process(pid, mode="MANUAL", dry_run=None):
    return _execute_action(pid, "suspend", mode=mode, dry_run=dry_run)


def resume_process(pid, mode="MANUAL", dry_run=None):
    return _execute_action(pid, "resume", mode=mode, dry_run=dry_run)


def kill_process(pid, mode="MANUAL", dry_run=None):
    return _execute_action(pid, "kill", mode=mode, dry_run=dry_run)


def handle_alert(alert):
    """
    - In MANUAL mode: never auto-suspends or auto-kills.
    - In AUTO mode: respects ACTION_PRESET ("alert_only" / "suspend" / "kill"),
      ALLOWLIST, and DRY_RUN.
    """
    if not alert:
        return None

    pid = alert.get("pid")
    name = alert.get("process_name") or _get_proc_name(pid)

    if RESPONSE_MODE == "manual":
        reason = "Manual mode: awaiting operator action"
        log_action(pid, name, "alert_only", "MANUAL", "PENDING", reason)
        return {"success": True, "action": "alert_only", "pid": pid, "status": "Pending Manual", "message": reason}

    # Auto mode, but preset is Alert Only
    if ACTION_PRESET == "alert_only":
        reason = "Auto mode (Alert Only preset)"
        log_action(pid, name, "alert_only", "AUTO", "LOGGED", reason)
        return {"success": True, "action": "alert_only", "pid": pid, "status": "Alert Only", "message": reason}

    # Auto mode allowlist check
    if is_allowlisted(name):
        reason = f"Skipped: {name} is allowlisted"
        log_action(pid, name, ACTION_PRESET, "AUTO", "ALLOWLISTED", reason)
        return {"success": True, "action": "skipped", "pid": pid, "status": "Allowlisted", "message": reason}

    if alert.get("severity") == "CRITICAL" and pid:
        return _execute_action(pid, ACTION_PRESET, mode="AUTO", dry_run=DRY_RUN)

    reason = f"No auto action for severity {alert.get('severity')}"
    log_action(pid, name, "alert_only", "AUTO", "LOGGED", reason)
    return {"success": True, "action": "alert_only", "pid": pid, "status": "Logged", "message": reason}