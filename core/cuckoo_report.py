import requests

def extract_behavior(task_id):
    report = requests.get(
        f"http://localhost:8090/tasks/report/{task_id}"
    ).json()

    summary = report.get("behavior", {}).get("summary", {})

    return {
        "network": summary.get("connects_ip", []),
        "dns": summary.get("dns_requests", []),
        "files_written": summary.get("files_written", []),
        "registry_keys": summary.get("keys_set", [])
    }
