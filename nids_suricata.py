import subprocess
import time
import json

SURICATA_LOG_PATH = "/var/log/suricata/eve.json"  # Adjust path as necessary

def tail_suricata_alerts(log_path):
    # Start Suricata if not already running (for demo, usually run as service)
    # subprocess.Popen(['sudo', 'suricata', '-i', 'eth0'])

    with subprocess.Popen(['tail', '-F', log_path], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            try:
                event = json.loads(line)
                if event.get("event_type") == "alert":
                    alert = event.get("alert", {})
                    print(f"[ALERT] {alert.get('signature', '')} | SRC: {event.get('src_ip')} DST: {event.get('dest_ip')}")
            except Exception as e:
                # Handle malformed lines or non-JSON log entries
                continue

if __name__ == "__main__":
    print("Starting NIDS alert monitor (Suricata)...")
    try:
        tail_suricata_alerts(SURICATA_LOG_PATH)
    except KeyboardInterrupt:
        print("\nStopped.")