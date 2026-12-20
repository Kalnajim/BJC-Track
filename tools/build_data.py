"""Convert the BJC shipments workbook into encrypted per-customer data for the tracking site.

Usage: python build_data.py "BJC Shipments Tracker.xlsx" [out_dir]
Writes out_dir/shipments.enc.json (and preview.html if index.html is present).
Each customer's shipments are encrypted with a key derived from their code, so the
public data file reveals nothing without the code.
"""
import sys, os, json, hashlib, base64, datetime
from openpyxl import load_workbook
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 150_000

def norm(code):
    return "".join(ch for ch in str(code) if not ch.isspace() and ch not in "-_").upper()

def fmt(v):
    if isinstance(v, (datetime.datetime, datetime.date)):
        return v.strftime("%Y-%m-%d")
    return "" if v is None else str(v).strip()

def rows(ws):
    it = ws.iter_rows(values_only=True)
    head = [fmt(h) for h in next(it)]
    for r in it:
        if any(c not in (None, "") for c in r):
            yield dict(zip(head, r))

def b64(b):
    return base64.b64encode(b).decode()

def encrypt(code, payload):
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(code.encode())
    ct = AESGCM(key).encrypt(iv, json.dumps(payload, ensure_ascii=False).encode(), None)
    return {"s": b64(salt), "i": b64(iv), "c": b64(ct)}

def build(xlsx):
    wb = load_workbook(xlsx, data_only=True)
    events = {}
    for r in rows(wb["المستجدات"]):
        bl = fmt(r.get("رقم البوليصة"))
        if bl:
            events.setdefault(bl, []).append({"date": fmt(r.get("التاريخ")), "place": fmt(r.get("الموقع")), "event": fmt(r.get("الحدث"))})
    customers = {}
    for r in rows(wb["الشحنات"]):
        code = norm(r.get("كود الزبون") or "")
        if not code:
            continue
        c = customers.setdefault(code, {"name": fmt(r.get("اسم الزبون")), "shipments": []})
        bl = fmt(r.get("رقم البوليصة"))
        c["shipments"].append({
            "bl": bl, "containers": fmt(r.get("عدد الحاويات")), "ctype": fmt(r.get("نوع الحاوية")),
            "cnos": [x.strip() for x in fmt(r.get("أرقام الحاويات")).replace("،", ",").split(",") if x.strip()],
            "goods": fmt(r.get("البضاعة")), "vessel": fmt(r.get("الباخرة")),
            "pol": fmt(r.get("ميناء الشحن")), "pod": fmt(r.get("ميناء التفريغ")), "dest": fmt(r.get("الوجهة النهائية")),
            "etd": fmt(r.get("تاريخ الشحن")), "eta": fmt(r.get("تاريخ الوصول المتوقع")),
            "status": fmt(r.get("الحالة")), "note": fmt(r.get("ملاحظة للزبون")),
            "updated": fmt(r.get("تاريخ آخر تحديث")),
            "events": sorted(events.get(bl, []), key=lambda e: e["date"], reverse=True),
        })
    out = {"v": 1, "iter": ITER, "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "records": {}}
    for code, data in customers.items():
        rid = hashlib.sha256(("bjc-id:" + code).encode()).hexdigest()
        out["records"][rid] = encrypt(code, data)
    return out, len(customers)

if __name__ == "__main__":
    xlsx = sys.argv[1]
    out_dir = sys.argv[2] if len(sys.argv) > 2 else "."
    os.makedirs(out_dir, exist_ok=True)
    data, n = build(xlsx)
    blob = json.dumps(data, ensure_ascii=False)
    with open(os.path.join(out_dir, "shipments.enc.json"), "w", encoding="utf-8") as f:
        f.write(blob)
    here = os.path.dirname(os.path.abspath(__file__))
    idx = os.path.join(here, "index.html")
    if os.path.exists(idx):
        html = open(idx, encoding="utf-8").read()
        html = html.replace("/*EMBED*/null", blob)
        open(os.path.join(out_dir, "preview.html"), "w", encoding="utf-8").write(html)
    print(f"customers: {n}")
