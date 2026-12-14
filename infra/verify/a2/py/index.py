# A-2 test function (Python). No framework harness exists for Python, so this replicates the
# R-FN-02 comparison (refuse on absent or different tenant ID) on the real context object.
import json


def handler(event, context):
    tid = getattr(context, "tenant_id", None)
    if event.get("probe"):
        return {
            "attrs": sorted(a for a in dir(context) if not a.startswith("_")),
            "tenant_id": tid,
            "tenantId": getattr(context, "tenantId", None),
        }
    if tid is None or not isinstance(tid, str) or tid != event.get("task_id"):
        return {"ok": False, "code": "TENANT_MISMATCH"}
    return {"ok": True, "code": "PROCEEDED"}
