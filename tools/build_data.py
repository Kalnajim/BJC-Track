"""Turn the BJC tracking workbook into the encrypted data file the website reads.

Usage: python build_data.py WORKBOOK.xlsx OUT_DIR [auto.json]

auto.json (optional) holds positions and events found automatically, keyed by
bill/booking number: {"BL": {"lat":..,"lon":..,"time":"..","source":"..","eta":"YYYY-MM-DD",
"events":[{"date":"..","place":"..","event":"..","event_en":".."}]}}

Every customer, group and the staff panel gets its own record, encrypted with a key
derived from its access code. The public data file reveals nothing without a code.
"""
import sys, os, json, math, heapq, hashlib, base64, datetime
from openpyxl import load_workbook
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 150_000
STAGE_KEYS = {
    "تم الحجز": "booked", "دخلت ميناء/مطار الشحن": "gate_in", "انطلقت - في الطريق": "departed",
    "وصلت ميناء/مطار التفريغ": "arrived", "ترانزيت - بلد وسيط": "transit", "في المعبر العراقي": "border",
    "قيد إجراءات التخليص": "customs", "خرجت باتجاه مخزن الزبون": "out", "تم التسليم": "delivered",
}
PROC_KEYS = {"لم تبدأ": "none", "تدقيق المستندات": "docs", "إعداد التصريح الجمركي": "declaration",
             "تقديم التصريح": "submitted", "الفحص والمعاينة": "inspection", "دفع الرسوم": "fees", "تم الإفراج": "released"}
MODE_KEYS = {"بحري": "sea", "جوي": "air", "بري": "road"}
COUNTRY_EN = {"الأردن": "Jordan", "تركيا": "Turkey", "الإمارات": "UAE", "السعودية": "Saudi Arabia", "الكويت": "Kuwait", "إيران": "Iran", "سوريا": "Syria", "قطر": "Qatar", "عُمان": "Oman", "عمان": "Oman", "مصر": "Egypt", "الصين": "China", "الهند": "India"}
PACK_EN = {"حاوية": "Containers", "باليت": "Pallets", "طرد": "Packages", "سيارة": "Vehicles", "أخرى": "Units"}

# --- simple sea-lane graph so sea routes follow water, not land ---
SEA = {
    "ECS": (30.0, 123.5), "TWS": (22.0, 118.5), "SCS": (12.0, 112.0), "SGP": (1.2, 104.0), "MAL": (6.3, 97.2),
    "SRI": (5.6, 81.0), "ARS": (14.0, 62.0), "INW": (18.5, 71.0), "GUJ": (21.0, 68.0), "HOR": (26.4, 56.6),
    "GULF": (27.0, 51.5), "NGULF": (29.4, 48.9), "ADEN": (12.3, 46.0), "BAB": (12.6, 43.3), "RSEA": (20.0, 38.5),
    "NRS": (27.5, 34.0), "AQG": (28.3, 34.6), "SUEZ": (29.9, 32.6), "PSD": (31.6, 32.3), "EMED": (33.8, 31.0),
    "CMED": (35.5, 18.0), "SIC": (37.3, 11.5), "GIB": (35.95, -5.6), "BISC": (44.5, -9.5), "ENG": (49.8, -3.0),
    "NSEA": (52.8, 3.5), "AEG": (37.0, 25.5), "DARD": (40.2, 26.4), "CYP": (35.0, 33.8), "OMN": (22.5, 60.5), "LAK": (6.8, 77.0), "BOB": (12.0, 82.5), "ESL": (7.5, 82.6),
}
SEA_EDGES = ["ECS-TWS", "TWS-SCS", "SCS-SGP", "SGP-MAL", "MAL-SRI", "SRI-ARS", "SRI-LAK", "BOB-ESL", "ESL-SRI", "MAL-BOB", "LAK-INW", "INW-ARS", "INW-GUJ", "GUJ-ARS",
             "ARS-OMN", "OMN-HOR", "INW-OMN", "GUJ-OMN", "HOR-GULF", "GULF-NGULF", "ARS-ADEN", "ADEN-BAB", "BAB-RSEA", "RSEA-NRS", "NRS-AQG",
             "NRS-SUEZ", "SUEZ-PSD", "PSD-EMED", "EMED-CYP", "EMED-CMED", "CYP-AEG", "EMED-AEG", "AEG-DARD",
             "AEG-CMED", "CMED-SIC", "SIC-GIB", "GIB-BISC", "BISC-ENG", "ENG-NSEA"]

def hav(a, b):
    la1, lo1, la2, lo2 = map(math.radians, (a[0], a[1], b[0], b[1]))
    h = math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2
    return 6371 * 2 * math.asin(math.sqrt(h))

GRAPH = {k: [] for k in SEA}
for e in SEA_EDGES:
    a, b = e.split("-"); d = hav(SEA[a], SEA[b]); GRAPH[a].append((b, d)); GRAPH[b].append((a, d))

def sea_route(p, q):
    na = min(SEA, key=lambda k: hav(p, SEA[k])); nb = min(SEA, key=lambda k: hav(q, SEA[k]))
    if na == nb or hav(p, q) < hav(p, SEA[na]) + hav(q, SEA[nb]):
        return [p, q]
    dist, prev, pq = {na: 0}, {}, [(0, na)]
    while pq:
        d, u = heapq.heappop(pq)
        if u == nb: break
        if d > dist.get(u, 1e18): continue
        for v, w in GRAPH[u]:
            if d + w < dist.get(v, 1e18):
                dist[v] = d + w; prev[v] = u; heapq.heappush(pq, (d + w, v))
    if nb not in dist: return [p, q]
    path, u = [nb], nb
    while u != na:
        u = prev[u]; path.append(u)
    return [p] + [SEA[k] for k in reversed(path)] + [q]

def great_circle(p, q, n=24):
    la1, lo1, la2, lo2 = map(math.radians, (p[0], p[1], q[0], q[1]))
    d = 2 * math.asin(math.sqrt(math.sin((la2 - la1) / 2) ** 2 + math.cos(la1) * math.cos(la2) * math.sin((lo2 - lo1) / 2) ** 2))
    if d == 0: return [p, q]
    out = []
    for i in range(n + 1):
        f = i / n; A = math.sin((1 - f) * d) / math.sin(d); B = math.sin(f * d) / math.sin(d)
        x = A * math.cos(la1) * math.cos(lo1) + B * math.cos(la2) * math.cos(lo2)
        y = A * math.cos(la1) * math.sin(lo1) + B * math.cos(la2) * math.sin(lo2)
        z = A * math.sin(la1) + B * math.sin(la2)
        out.append((math.degrees(math.atan2(z, math.hypot(x, y))), math.degrees(math.atan2(y, x))))
    return out

# --- helpers ---
def norm(code):
    return "".join(ch for ch in str(code) if not ch.isspace() and ch not in "-_").upper()

def fmt(v):
    if isinstance(v, (datetime.datetime, datetime.date)): return v.strftime("%Y-%m-%d")
    if isinstance(v, float) and v.is_integer(): v = int(v)
    return "" if v is None else str(v).strip()

def num(v):
    try: return float(v)
    except (TypeError, ValueError): return None

def rows(ws):
    it = ws.iter_rows(values_only=True)
    head = [fmt(h) for h in next(it)]
    for r in it:
        if any(c not in (None, "") for c in r):
            yield dict(zip(head, r))

def col(r, prefix):
    for k, v in r.items():
        if k.startswith(prefix): return v
    return None

def b64(b): return base64.b64encode(b).decode()

def encrypt(code, payload):
    salt, iv = os.urandom(16), os.urandom(12)
    key = PBKDF2HMAC(hashes.SHA256(), 32, salt, ITER).derive(code.encode())
    ct = AESGCM(key).encrypt(iv, json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(), None)
    return {"s": b64(salt), "i": b64(iv), "c": b64(ct)}

def rid(code): return hashlib.sha256(("bjc-id:" + code).encode()).hexdigest()

def build(xlsx, auto=None):
    auto = auto or {}
    wb = load_workbook(xlsx, data_only=True)
    places = {}
    for r in rows(wb["المواقع"]):
        k = fmt(col(r, "الاسم ("))
        la, lo = num(col(r, "خط العرض")), num(col(r, "خط الطول"))
        if k and la is not None and lo is not None:
            places[k.lower()] = {"n": k, "ar": fmt(col(r, "الاسم بالعربي")) or k, "lat": la, "lon": lo, "t": fmt(col(r, "النوع"))}
    def place(v):
        v = fmt(v)
        if not v: return None
        return places.get(v.lower(), {"n": v, "ar": v, "lat": None, "lon": None})

    groups = {}
    for r in rows(wb["المجموعات"]):
        c = norm(col(r, "كود المجموعة") or "")
        if c: groups[fmt(col(r, "اسم المجموعة"))] = {"code": c, "name": fmt(col(r, "اسم المجموعة")), "name_en": fmt(col(r, "الاسم بالإنجليزي")), "members": []}
    customers = {}
    for r in rows(wb["الزبائن"]):
        c = norm(col(r, "كود الزبون") or "")
        if not c: continue
        customers[c] = {"name": fmt(col(r, "اسم الزبون")), "name_en": fmt(col(r, "الاسم بالإنجليزي")), "group": fmt(col(r, "المجموعة"))}
        g = groups.get(customers[c]["group"])
        if g: g["members"].append(c)

    events = {}
    for r in rows(wb["المستجدات"]):
        ref = fmt(col(r, "رقم البوليصة"))
        if not ref: continue
        pl = place(col(r, "الموقع")) or {}
        events.setdefault(ref.upper(), []).append({
            "date": fmt(col(r, "التاريخ")), "type": "proc" if fmt(col(r, "نوع التحديث")) == "إجراءات" else "ship",
            "place": pl.get("ar", ""), "place_en": pl.get("n", ""),
            "event": fmt(col(r, "الحدث (عربي")), "event_en": fmt(col(r, "الحدث (إنجليزي")), "src": "team"})

    shipments = []
    for r in rows(wb["الشحنات"]):
        cust = norm(col(r, "كود الزبون") or "")
        if not cust or cust not in customers: continue
        if fmt(col(r, "تظهر على الموقع")) == "لا": continue
        bl, booking = fmt(col(r, "رقم البوليصة")), fmt(col(r, "الرقم المرجعي") or col(r, "رقم الحجز"))
        mode = MODE_KEYS.get(fmt(col(r, "طريقة الشحن")), "sea")
        pol, pod = place(col(r, "ميناء/مطار الشحن")), place(col(r, "ميناء/مطار التفريغ"))
        border, dest, cur = place(col(r, "المعبر العراقي")), place(col(r, "الوجهة النهائية")), place(col(r, "الموقع الحالي"))
        leg = None
        a = pol if pol and pol["lat"] is not None else None
        b = pod if mode != "road" else (border or dest)
        b = b if b and b["lat"] is not None else None
        if a and b:
            pa, pb = (a["lat"], a["lon"]), (b["lat"], b["lon"])
            leg = sea_route(pa, pb) if mode == "sea" else great_circle(pa, pb) if mode == "air" else [pa, pb]
            leg = [[round(x, 3), round(y, 3)] for x, y in leg]
        evs = events.get(bl.upper(), []) + (events.get(booking.upper(), []) if booking and booking != bl else [])
        au = auto.get(bl) or auto.get(booking) or {}
        evs = evs + [dict(e, src="auto") for e in au.get("events", [])]
        evs.sort(key=lambda e: e["date"], reverse=True)
        manual = None
        la, lo = num(col(r, "خط العرض")), num(col(r, "خط الطول"))
        if la is not None and lo is not None: manual = {"lat": la, "lon": lo, "label": cur["ar"] if cur else "", "label_en": cur["n"] if cur else ""}
        elif cur and cur["lat"] is not None: manual = {"lat": cur["lat"], "lon": cur["lon"], "label": cur["ar"], "label_en": cur["n"]}
        pack = fmt(col(r, "نوع التعبئة"))
        shipments.append({
            "cust": cust, "bl": bl, "booking": booking, "mode": mode, "carrier": fmt(col(r, "الناقل")),
            "vessel": fmt(col(r, "الباخرة")), "goods": fmt(col(r, "طبيعة الحمولة")),
            "pack": pack, "pack_en": PACK_EN.get(pack, pack), "qty": fmt(col(r, "العدد")), "ctype": fmt(col(r, "نوع الحاوية")),
            "cnos": [x.strip() for x in fmt(col(r, "أرقام الحاويات")).replace("،", ",").split(",") if x.strip()],
            "weight": fmt(col(r, "الوزن")), "pol": pol, "transit": fmt(col(r, "بلد الترانزيت")), "transit_en": COUNTRY_EN.get(fmt(col(r, "بلد الترانزيت")), fmt(col(r, "بلد الترانزيت"))),
            "goods_en": fmt(col(r, "الحمولة بالإنجليزي")), "note_en": fmt(col(r, "ملاحظة بالإنجليزي")), "pod": pod,
            "border": border, "dest": dest, "etd": fmt(col(r, "تاريخ المغادرة")),
            "eta": au.get("eta") or fmt(col(r, "تاريخ الوصول المتوقع")),
            "stage": STAGE_KEYS.get(fmt(col(r, "مرحلة الشحنة")), "booked"),
            "proc": PROC_KEYS.get(fmt(col(r, "مرحلة الإجراءات")), "none"),
            "note": fmt(col(r, "ملاحظة للزبون")), "updated": fmt(col(r, "تاريخ آخر تحديث")),
            "leg": leg, "manual": manual,
            "auto": {k: au[k] for k in ("lat", "lon", "time", "source") if k in au} or None,
            "events": evs,
        })

    def tagged(s):
        c = customers[s["cust"]]
        t = dict(s, cname=c["name"], cname_en=c["name_en"]); t.pop("cust", None)
        return t

    gen = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%MZ")
    out = {"v": 2, "iter": ITER, "generated": gen, "records": {}}
    for code, c in customers.items():
        sh = [{k: v for k, v in s.items() if k != "cust"} for s in shipments if s["cust"] == code]
        out["records"][rid(code)] = encrypt(code, {"kind": "customer", "name": c["name"], "name_en": c["name_en"], "shipments": sh})
    for g in groups.values():
        sh = [tagged(s) for s in shipments if s["cust"] in g["members"]]
        out["records"][rid(g["code"])] = encrypt(g["code"], {"kind": "group", "name": g["name"], "name_en": g["name_en"], "shipments": sh})
    staff = None
    if "الإعدادات" in wb.sheetnames:
        for r in rows(wb["الإعدادات"]):
            if fmt(col(r, "الإعداد")) == "رمز لوحة الموظفين": staff = norm(col(r, "القيمة") or "")
    if staff:
        sh = [tagged(s) for s in shipments]
        out["records"][rid(staff)] = encrypt(staff, {"kind": "staff", "name": "لوحة الموظفين", "name_en": "Staff dashboard", "shipments": sh})
    return out, {"customers": len(customers), "groups": len(groups), "shipments": len(shipments), "staff": bool(staff)}

if __name__ == "__main__":
    xlsx, out_dir = sys.argv[1], sys.argv[2]
    auto = json.load(open(sys.argv[3], encoding="utf-8")) if len(sys.argv) > 3 and os.path.exists(sys.argv[3]) else {}
    os.makedirs(out_dir, exist_ok=True)
    data, stats = build(xlsx, auto)
    with open(os.path.join(out_dir, "shipments.enc.json"), "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
    print(json.dumps(stats))
