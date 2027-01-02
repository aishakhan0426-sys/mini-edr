from collections import defaultdict, deque
import hashlib
import os
import time

# --- CONFIGURATION THRESHOLDS ---
CPU_THRESHOLD = 80.0           # Rolling-average CPU % threshold
CPU_WINDOW_SIZE = 5            # Number of samples in rolling window per PID
CPU_MIN_SAMPLES = 3            # Minimum samples before firing a CPU alert
CPU_SUSTAINED_DELTA = 15.0     # Must stay above threshold or jump well above baseline

FILE_EDIT_LIMIT = 5            # Max edits allowed in window
FILE_EDIT_WINDOW = 10          # Seconds
SUSPICIOUS_PORTS = {4444, 1337, 6667, 5555, 9001}

ALERT_COOLDOWN_SECONDS = 30.0  # Per-(rule, pid) cooldown

# --- EXECUTION PATH & PARENT-CHILD RULES ---
SUSPICIOUS_PATH_MARKERS = (
    "\\temp\\",
    "/temp/",
    "\\downloads\\",
    "/downloads/",
    "\\appdata\\local\\temp\\",
    "/tmp/",
)

SUSPICIOUS_PARENT_CHILD = {
    "winword.exe": {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"},
    "excel.exe": {"cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe"},
    "outlook.exe": {"cmd.exe", "powershell.exe", "wscript.exe"},
    "chrome.exe": {"cmd.exe", "powershell.exe"},
    "msedge.exe": {"cmd.exe", "powershell.exe"},
    "acrobat.exe": {"cmd.exe", "powershell.exe"},
}

# --- SHA-256 ALLOWLIST & QUARANTINE LIST ---
SHA256_ALLOWLIST = {
    # Add known-good lowercase SHA-256 hex digests here
}
SHA256_QUARANTINE = {
    # Add known-bad lowercase SHA-256 hex digests here
}

# --- INTERNAL STATE ---
cpu_history = defaultdict(lambda: deque(maxlen=CPU_WINDOW_SIZE))
cpu_baseline = {}
file_edit_history = defaultdict(deque)
last_alert_ts = {}
_sha256_cache = {}


def compute_sha256(file_path):
    """Compute and cache the SHA-256 digest of a file on disk."""
    if not file_path or not os.path.isfile(file_path):
        return None
    if file_path in _sha256_cache:
        return _sha256_cache[file_path]
    try:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        digest = h.hexdigest().lower()
        _sha256_cache[file_path] = digest
        return digest
    except (OSError, PermissionError):
        return None


def _is_on_cooldown(rule, pid):
    key = (rule, pid)
    now = time.time()
    prev = last_alert_ts.get(key, 0.0)
    if (now - prev) < ALERT_COOLDOWN_SECONDS:
        return True
    last_alert_ts[key] = now
    return False


def add_sha256_allowlist(digest):
    SHA256_ALLOWLIST.add(digest.strip().lower())


def add_sha256_quarantine(digest):
    SHA256_QUARANTINE.add(digest.strip().lower())


def check_sha256_reputation(event):
    """Immediately flag quarantined hashes and skip allowlisted binaries."""
    exe_path = event.get("exe") or event.get("path") or event.get("src_path")
    digest = event.get("sha256") or compute_sha256(exe_path)
    if not digest:
        return None, False

    digest = digest.lower()
    if digest in SHA256_ALLOWLIST:
        return None, True  # Explicitly trusted

    if digest in SHA256_QUARANTINE:
        pid = event.get("pid")
        if _is_on_cooldown("SHA256_QUARANTINE", pid):
            return None, True
        name = event.get("name") or event.get("process_name") or "unknown"
        return {
            "severity": "CRITICAL",
            "rule": "SHA256_QUARANTINE",
            "pid": pid,
            "process_name": name,
            "sha256": digest,
            "message": f"Quarantined SHA-256 detected on {name} (PID {pid}): {digest[:16]}...",
        }, True

    return None, False


def check_cpu_spike(event):
    """Rolling-window CPU spike detection with baseline comparison."""
    pid = event.get("pid")
    cpu = float(event.get("cpu", 0.0))
    name = event.get("name") or event.get("process_name") or "unknown"
    if pid is None:
        return None

    history = cpu_history[pid]
    history.append(cpu)

    # Maintain an exponential moving baseline from earlier samples
    if pid not in cpu_baseline:
        cpu_baseline[pid] = cpu
    else:
        cpu_baseline[pid] = (0.8 * cpu_baseline[pid]) + (0.2 * cpu)

    if len(history) < CPU_MIN_SAMPLES:
        return None

    avg_cpu = sum(history) / len(history)
    baseline = cpu_baseline[pid]

    if avg_cpu >= CPU_THRESHOLD and (avg_cpu >= baseline - CPU_SUSTAINED_DELTA):
        if _is_on_cooldown("CPU_SPIKE", pid):
            return None
        return {
            "severity": "HIGH",
            "rule": "CPU_SPIKE",
            "pid": pid,
            "process_name": name,
            "message": (
                f"Sustained CPU spike: {name} (PID {pid}) avg {avg_cpu:.1f}% "
                f"over {len(history)} samples (baseline {baseline:.1f}%)"
            ),
        }
    return None


def check_parent_child_anomaly(event):
    """Detect suspicious parent -> child process spawns."""
    parent = (event.get("parent_name") or "").strip().lower()
    child = (event.get("name") or event.get("process_name") or "").strip().lower()
    pid = event.get("pid")

    if parent in SUSPICIOUS_PARENT_CHILD and child in SUSPICIOUS_PARENT_CHILD[parent]:
        if _is_on_cooldown("PARENT_CHILD_ANOMALY", pid):
            return None
        return {
            "severity": "HIGH",
            "rule": "PARENT_CHILD_ANOMALY",
            "pid": pid,
            "process_name": child,
            "message": f"Suspicious spawn: {parent} launched {child} (PID {pid})",
        }
    return None


def check_unusual_path(event):
    """Flag executables running from Temp, Downloads, or similar drop zones."""
    exe_path = (event.get("exe") or "").strip()
    if not exe_path:
        return None
    lower_path = exe_path.lower()
    if any(marker in lower_path for marker in SUSPICIOUS_PATH_MARKERS):
        pid = event.get("pid")
        if _is_on_cooldown("UNUSUAL_EXEC_PATH", pid):
            return None
        name = event.get("name") or event.get("process_name") or "unknown"
        return {
            "severity": "HIGH",
            "rule": "UNUSUAL_EXEC_PATH",
            "pid": pid,
            "process_name": name,
            "message": f"Unusual execution path for {name} (PID {pid}): {exe_path}",
        }
    return None


def check_suspicious_port(event):
    """Detect connections to known suspicious ports."""
    port = event.get("remote_port")
    pid = event.get("pid")
    name = event.get("name") or event.get("process_name") or "unknown"
    if port in SUSPICIOUS_PORTS:
        if _is_on_cooldown("UNAUTHORIZED_PORT", pid):
            return None
        return {
            "severity": "CRITICAL",
            "rule": "UNAUTHORIZED_PORT",
            "pid": pid,
            "process_name": name,
            "message": f"Connection to suspicious port {port} ({event.get('remote_ip')}) by {name}",
        }
    return None


def check_rapid_file_edits(event):
    """Sliding-window detector for rapid file modifications."""
    now = time.time()
    key = "global_fs"
    history = file_edit_history[key]
    history.append(now)

    while history and (now - history[0]) > FILE_EDIT_WINDOW:
        history.popleft()

    path = event.get("path") or event.get("src_path") or "unknown"
    pid = event.get("pid")
    if len(history) > FILE_EDIT_LIMIT:
        if _is_on_cooldown("RAPID_FILE_EDITS", pid):
            return None
        return {
            "severity": "CRITICAL",
            "rule": "RAPID_FILE_EDITS",
            "pid": pid,
            "process_name": event.get("name") or event.get("process_name") or "unknown",
            "message": f"Rapid file activity: {len(history)} edits in {FILE_EDIT_WINDOW}s (last: {path})",
        }
    return None


def analyze_event(event):
    """Main entry point: checks SHA-256 reputation, then behavior rules."""
    if not event:
        return None

    # 1. SHA-256 Allowlist / Quarantine always runs first
    rep_alert, handled = check_sha256_reputation(event)
    if handled:
        return rep_alert

    event_type = event.get("type")

    # 2. Process checks (path -> parent-child -> rolling CPU baseline)
    if event_type == "process" or "cpu" in event or "parent_name" in event or "exe" in event:
        path_alert = check_unusual_path(event)
        if path_alert:
            return path_alert
        pc_alert = check_parent_child_anomaly(event)
        if pc_alert:
            return pc_alert
        if "cpu" in event:
            return check_cpu_spike(event)

    # 3. Network check
    if event_type == "network" or "remote_port" in event:
        return check_suspicious_port(event)

    # 4. File check
    if event_type == "file" or "src_path" in event or "event_type" in event:
        return check_rapid_file_edits(event)

    return None