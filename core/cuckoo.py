import requests, time

API = "http://localhost:8090"

def cuckoo_scan(file):
    t = requests.post(
        f"{API}/tasks/create/file",
        files={"file": open(file,"rb")}
    ).json()["task_id"]

    while True:
        time.sleep(10)
        r = requests.get(f"{API}/tasks/view/{t}").json()
        if r["task"]["status"] == "reported":
            rep = requests.get(f"{API}/tasks/report/{t}").json()
            return rep.get("behavior", {}).get("summary", {})
