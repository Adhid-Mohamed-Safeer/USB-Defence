from fastapi import APIRouter
from pydantic import BaseModel
from typing import Optional
import json
from core.analysis import analyze_pending_device, analyze_device_by_info
from core.path_config import PENDING_DEVICE_FILE
from core.whitelist import load_whitelist

router = APIRouter()


class AnalyseRequest(BaseModel):
    vendor_id: Optional[str] = None
    product_id: Optional[str] = None
    vendor: Optional[str] = None
    product: Optional[str] = None


def _enrich_device_info(device):
    vid = device.get("vendor_id")
    pid = device.get("product_id")

    if device.get("vendor") and device.get("product"):
        return device

    if vid and pid and PENDING_DEVICE_FILE.exists() and PENDING_DEVICE_FILE.stat().st_size > 0:
        try:
            with open(PENDING_DEVICE_FILE) as f:
                pending = json.load(f)
            if (str(pending.get("vendor_id", "")).lower() == str(vid).lower() and
                    str(pending.get("product_id", "")).lower() == str(pid).lower()):
                device["vendor"] = device.get("vendor") or pending.get("vendor")
                device["product"] = device.get("product") or pending.get("product")
                return device
        except Exception:
            pass

    if vid and pid:
        try:
            whitelist = load_whitelist()
            for entry in whitelist:
                if (str(entry.get("vendor_id", "")).lower() == str(vid).lower() and
                        str(entry.get("product_id", "")).lower() == str(pid).lower()):
                    device["vendor"] = device.get("vendor") or entry.get("vendor")
                    device["product"] = device.get("product") or entry.get("product")
                    return device
        except Exception:
            pass

    return device


@router.post("/analyse")
def analyse_device(request: AnalyseRequest):
    if not request.vendor_id or not request.product_id:
        return analyze_pending_device()

    device = _enrich_device_info({
        "vendor_id": request.vendor_id,
        "product_id": request.product_id,
        "vendor": request.vendor,
        "product": request.product
    })

    return analyze_device_by_info(device)
