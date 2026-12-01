import sys
from pathlib import Path

# Add parent directory to path for module imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from api.routes import devices, approval, scans, pending, alerts, analysis
from core.monitor import start_monitor
from core.whitelist import unblock_whitelisted_devices

app = FastAPI(title="USB Defense Backend")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://localhost:3001"], 
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(devices.router)
app.include_router(approval.router)
app.include_router(scans.router)
app.include_router(pending.router)
app.include_router(alerts.router)
app.include_router(analysis.router)

@app.on_event("startup")
def startup():
    # Unblock any whitelisted devices that may have been blocked
    unblock_whitelisted_devices()
    start_monitor()
