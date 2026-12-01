from pydantic import BaseModel
from typing import List, Optional, Dict, Any


# ============================================================
# USB DEVICE SCHEMA
# ============================================================

class USBDevice(BaseModel):
    vendor_id: str
    product_id: str
    vendor: Optional[str] = None
    product: Optional[str] = None
    trusted: Optional[bool] = False


# ============================================================
# PENDING DEVICE (Approval Workflow)
# ============================================================

class PendingDevice(BaseModel):
    vendor_id: str
    product_id: str
    vendor: Optional[str]
    product: Optional[str]
    status: str = "pending_approval"


# ============================================================
# STATIC SCAN RESULT (ClamAV + YARA)
# ============================================================

class StaticScanResult(BaseModel):
    file: str
    clamav: Optional[str] = None
    yara: List[str] = []
    verdict: str  # clean / malicious


# ============================================================
# TIMELINE EVENT (Threat Timeline)
# ============================================================

class TimelineEvent(BaseModel):
    time: str
    title: str
    details: str


# ============================================================
# PROCESS TREE STRUCTURE
# ============================================================

class ProcessNode(BaseModel):
    name: str
    children: Optional[List["ProcessNode"]] = []


ProcessNode.model_rebuild()


# ============================================================
# MITRE TECHNIQUE STRUCTURE
# ============================================================

class MitreTechnique(BaseModel):
    id: str
    name: str


# ============================================================
# FULL SCAN REPORT OUTPUT (UI Dashboard)
# ============================================================

class ScanReport(BaseModel):
    timeline: List[TimelineEvent]

    device: Optional[USBDevice] = None

    scanned_at: Optional[str] = None

    static_scan: Optional[List[StaticScanResult]] = None

    process_tree: Optional[ProcessNode] = None

    mitre: Optional[List[MitreTechnique]] = None

    verdict: str = "unknown"  # clean / malicious / unknown

    actions_taken: Optional[List[str]] = []


# ============================================================
# API RESPONSE WRAPPERS
# ============================================================

class ApprovalResponse(BaseModel):
    status: str
    message: str


class DeviceListResponse(BaseModel):
    devices: List[USBDevice]


class ScanResultsResponse(BaseModel):
    report: ScanReport
