from pathlib import Path
import queue
from typing import Any
from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from db.database import now_iso

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SAFE_SANDBOX = BASE_DIR / "tests" / "safe_sandbox"


class _EDRFileHandler(FileSystemEventHandler):
    def __init__(self, event_queue: queue.Queue[dict[str, Any]]) -> None:
        self.event_queue = event_queue

    def _push(self, event_type: str, event: FileSystemEvent) -> None:
        dest = getattr(event, "dest_path", None)
        self.event_queue.put(
            {
                "type": "file",
                "timestamp": now_iso(),
                "event_type": event_type,
                "src_path": str(event.src_path),
                "dest_path": str(dest) if dest else None,
                "is_directory": bool(event.is_directory),
            }
        )

    def on_created(self, event: FileSystemEvent) -> None:
        self._push("created", event)

    def on_modified(self, event: FileSystemEvent) -> None:
        self._push("modified", event)

    def on_moved(self, event: FileSystemEvent) -> None:
        self._push("moved", event)

    def on_deleted(self, event: FileSystemEvent) -> None:
        self._push("deleted", event)


def start_file_watcher(
    watch_dir: str | Path | None = None,
    event_queue: queue.Queue[dict[str, Any]] | None = None,
    safe_mode: bool = True,
) -> tuple[Observer, Path]:
    """
    In safe_mode=True, strictly watches the isolated tests/safe_sandbox directory
    so OS/user files are never monitored during demos.
    """
    if event_queue is None:
        event_queue = queue.Queue()

    target = Path(DEFAULT_SAFE_SANDBOX) if safe_mode or watch_dir is None else Path(watch_dir)
    target.mkdir(parents=True, exist_ok=True)

    observer = Observer()
    observer.schedule(_EDRFileHandler(event_queue), str(target), recursive=True)
    observer.start()
    return observer, target