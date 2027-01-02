from typing import Any
import psutil

from db.database import now_iso


def collect_processes() -> list[dict[str, Any]]:
    ts = now_iso()
    records: list[dict[str, Any]] = []

    attrs = ["pid", "ppid", "name", "cpu_percent", "memory_info", "io_counters"]
    for proc in psutil.process_iter(attrs=attrs, ad_value=None):
        info = proc.info
        pid = info.get("pid")
        # Skip Windows System Idle Process (0) and System (4)
        if pid is None or pid in (0, 4):
            continue

        try:
            mem = info.get("memory_info")
            memory_mb = round(mem.rss / (1024 * 1024), 2) if mem else 0.0

            io = info.get("io_counters")
            io_read = io.read_bytes if io else 0
            io_write = io.write_bytes if io else 0

            cpu = info.get("cpu_percent")
            records.append(
                {
                    "timestamp": ts,
                    "pid": pid,
                    "ppid": info.get("ppid"),
                    "name": info.get("name") or "unknown",
                    "cpu": float(cpu if cpu is not None else 0.0),
                    "memory_mb": memory_mb,
                    "io_read_bytes": int(io_read or 0),
                    "io_write_bytes": int(io_write or 0),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue

    return records