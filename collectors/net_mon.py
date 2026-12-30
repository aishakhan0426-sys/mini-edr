from typing import Any
import psutil

from db.database import now_iso


def collect_connections() -> list[dict[str, Any]]:
    ts = now_iso()
    pid_names: dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid_names[proc.info["pid"]] = proc.info["name"] or "unknown"
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    results: list[dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return results

    for c in conns:
        if not c.raddr:
            continue
        pid = c.pid
        results.append(
            {
                "timestamp": ts,
                "pid": pid,
                "process_name": pid_names.get(pid, "unknown") if pid is not None else "unknown",
                "local_ip": c.laddr.ip if c.laddr else "",
                "local_port": c.laddr.port if c.laddr else 0,
                "remote_ip": c.raddr.ip,
                "remote_port": c.raddr.port,
                "status": c.status,
            }
        )
    return results
