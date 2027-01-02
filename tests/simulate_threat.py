import os
import sys
import time
import shutil
import subprocess

# Allow importing from ../engine
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(BASE_DIR, "engine"))

from detector import analyze_event
from responder import set_response_mode, handle_alert, resume_process, kill_process

SANDBOX_DIR = os.path.join(BASE_DIR, "tests", "sandbox_files")


def test_cpu_spike():
    print("\n=== TEST 1: CPU Spike Simulation ===")
    # Spawn a harmless Python process that sleeps so responder can safely act on it
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    pid = proc.pid
    time.sleep(0.5)

    event = {
        "type": "process",
        "pid": pid,
        "name": "fake_miner.exe",
        "cpu": 92.5,
    }
    alert = analyze_event(event)
    print("Alert:", alert)

    set_response_mode("auto", action="suspend")
    result = handle_alert(alert)
    print("Response:", result)

    # Clean up the spawned process
    resume_process(pid)
    kill_process(pid)


def test_unauthorized_port():
    print("\n=== TEST 2: Unauthorized Port Simulation (Port 4444) ===")
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    pid = proc.pid
    time.sleep(0.5)

    event = {
        "type": "network",
        "pid": pid,
        "name": "suspicious_nc.exe",
        "remote_ip": "192.168.1.99",
        "remote_port": 4444,
    }
    alert = analyze_event(event)
    print("Alert:", alert)

    set_response_mode("auto", action="kill")
    result = handle_alert(alert)
    print("Response:", result)


def test_rapid_file_edits():
    print("\n=== TEST 3: Rapid File Edits (Ransomware Behavior) ===")
    os.makedirs(SANDBOX_DIR, exist_ok=True)

    try:
        for i in range(6):
            file_path = os.path.join(SANDBOX_DIR, f"dummy_{i}.txt")
            with open(file_path, "w") as f:
                f.write(f"Simulated encryption pass {i}\n")

            event = {
                "type": "file",
                "path": file_path,
                "action": "modified",
                "pid": None,
                "name": "simulate_threat.py",
            }
            alert = analyze_event(event)
            if alert:
                print(f"[Edit {i+1}] ALERT:", alert)
            else:
                print(f"[Edit {i+1}] OK (below threshold)")
            time.sleep(0.2)
    finally:
        # Clean up temporary sandbox files
        if os.path.exists(SANDBOX_DIR):
            shutil.rmtree(SANDBOX_DIR)
            print("Cleaned up sandbox folder.")


if __name__ == "__main__":
    print("Starting mini-EDR Threat Simulation Suite...")
    test_cpu_spike()
    test_unauthorized_port()
    test_rapid_file_edits()
    print("\nAll simulations complete.")