"""CreativeCheck backend: real video inspection with ffprobe + SSRF-safe URL checks."""
import os, re, json, math, time, shutil, asyncio, secrets, tempfile, subprocess, ipaddress, socket, statistics
from urllib.parse import urlparse, parse_qs, urlencode
import httpx
from fastapi import FastAPI, UploadFile, File, Form, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse, JSONResponse

MAX_BYTES = int(os.getenv("MAX_BYTES", "200000000"))            # strict QC limit (200 MB = 200,000,000 bytes)
HARD_UPLOAD = int(os.getenv("HARD_UPLOAD_BYTES", "1000000000"))  # absolute server protection
PROBE_TIMEOUT = int(os.getenv("FFPROBE_TIMEOUT", "90"))
API_KEY = os.getenv("GOOGLE_API_KEY", "")
CID, CSEC = os.getenv("GOOGLE_CLIENT_ID", ""), os.getenv("GOOGLE_CLIENT_SECRET", "")
REDIRECT = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/api/auth/google/callback")
FRONT = os.getenv("FRONTEND_URL", "http://localhost:8080/creative-qc.html")
ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "*").split(",")]
SAMESITE = os.getenv("COOKIE_SAMESITE", "lax")
SEM = asyncio.Semaphore(int(os.getenv("MAX_CONCURRENT", "2")))
SESS: dict = {}  # server-side sessions: sid -> {"token":..., "exp":...}

app = FastAPI(title="CreativeCheck API", docs_url=None, redoc_url=None)
app.add_middleware(CORSMiddleware, allow_origins=ORIGINS, allow_credentials="*" not in ORIGINS, allow_methods=["GET", "POST"], allow_headers=["*"])

class Access(Exception): pass
class Oversize(Exception):
    def __init__(self, size, name): self.size, self.name = size, name

REQ = {"w": 1920, "h": 1080, "fps": 25.0, "bitrate": 50_000_000}

# ---------- Google Drive link handling (strict allow-list) ----------
ID_RE = re.compile(r"^[A-Za-z0-9_-]{15,80}$")
def drive_id(url: str) -> str:
    u = urlparse((url or "").strip())
    if u.scheme != "https" or u.hostname not in ("drive.google.com", "docs.google.com"):
        raise Access("Only https://drive.google.com share links are accepted.")
    m = re.search(r"/file/d/([^/?#]+)", u.path) or re.search(r"/d/([^/?#]+)", u.path)
    fid = m.group(1) if m else (parse_qs(u.query).get("id") or [""])[0]
    if not ID_RE.match(fid or ""): raise Access("Could not find a valid Google Drive file ID in this link.")
    return fid

ALLOWED = {"drive.google.com", "drive.usercontent.google.com", "www.googleapis.com"}
async def gget(client, url, headers=None, params=None, hops=0):
    """Stream GET with manual redirects limited to Google hosts."""
    h = urlparse(url).hostname
    if urlparse(url).scheme != "https" or h not in ALLOWED: raise Access("Blocked a request to a non-Google host.")
    req = client.build_request("GET", url, headers=headers, params=params)
    r = await client.send(req, stream=True)
    if r.status_code in (301, 302, 303, 307, 308) and hops < 4:
        loc = r.headers.get("location", ""); await r.aclose()
        return await gget(client, loc, headers, None, hops + 1)
    return r

async def fetch_drive(fid, token, dest):
    async with httpx.AsyncClient(timeout=httpx.Timeout(20, read=60), follow_redirects=False) as c:
        name, size = None, None
        if token or API_KEY:
            hdr = {"Authorization": f"Bearer {token}"} if token else {}
            prm = {"fields": "name,size,mimeType", "supportsAllDrives": "true"}
            if not token: prm["key"] = API_KEY
            r = await gget(c, f"https://www.googleapis.com/drive/v3/files/{fid}", hdr, prm); body = (await r.aread()); 
            if r.status_code in (401, 403, 404): raise Access("Google Drive access denied. Please check file-sharing permissions.")
            if r.status_code != 200: raise Access(f"Google Drive returned HTTP {r.status_code}.")
            meta = json.loads(body); name = meta.get("name"); size = int(meta["size"]) if meta.get("size") else None
            if not str(meta.get("mimeType", "")).startswith("video/"): raise Access("The linked Drive file is not a video file.")
            if size and size > MAX_BYTES: raise Oversize(size, name)
            media = (f"https://www.googleapis.com/drive/v3/files/{fid}", hdr, {"alt": "media", "supportsAllDrives": "true", **({} if token else {"key": API_KEY})})
        else:
            media = ("https://drive.usercontent.google.com/download", {}, {"id": fid, "export": "download", "confirm": "t"})
        r = await gget(c, media[0], media[1], media[2])
        try:
            if r.status_code in (401, 403, 404): raise Access("Google Drive access denied. Please check file-sharing permissions.")
            if r.status_code == 429: raise Access("Google Drive download quota exceeded. Try again later.")
            if r.status_code != 200: raise Access(f"Google Drive returned HTTP {r.status_code}.")
            ctype = r.headers.get("content-type", "")
            if "text/html" in ctype: raise Access("Google Drive returned a web page instead of the video (private file, sign-in required, or download quota reached).")
            cl = r.headers.get("content-length"); 
            if cl and int(cl) > MAX_BYTES: raise Oversize(int(cl), name or fid)
            cd = r.headers.get("content-disposition", ""); m = re.search(r'filename="?([^";]+)', cd); name = name or (m.group(1) if m else fid)
            n = 0
            with open(dest, "wb") as f:
                async for ch in r.aiter_bytes(1 << 20):
                    n += len(ch)
                    if n > MAX_BYTES: raise Oversize(n, name)
                    f.write(ch)
            return name, n
        finally:
            await r.aclose()

# ---------- Inspection ----------
def run(cmd):
    p = subprocess.run(cmd, capture_output=True, timeout=PROBE_TIMEOUT)
    if p.returncode != 0: raise ValueError((p.stderr or b"").decode("utf8", "ignore")[:200])
    return p.stdout

def fps_val(s):
    try:
        a, b = s.split("/"); return float(a) / float(b) if float(b) else 0.0
    except Exception: return 0.0

def inspect(path, size, name, tol):
    try:
        j = json.loads(run(["ffprobe", "-v", "error", "-show_format", "-show_streams", "-of", "json", path]))
    except Exception:
        raise ValueError("The file could not be read as a media file (corrupted or unsupported).")
    vs = [s for s in j.get("streams", []) if s.get("codec_type") == "video" and not s.get("disposition", {}).get("attached_pic")]
    if not vs: raise ValueError("No video stream was found in this file.")
    v, fmt = vs[0], j.get("format", {})
    dur = float(fmt.get("duration") or v.get("duration") or 0)
    # packets -> measured video bitrate and per-second variation
    pk = json.loads(run(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries", "packet=pts_time,dts_time,size", "-of", "json", path])).get("packets", [])
    tot = sum(int(p["size"]) for p in pk); wins = {}
    for p in pk:
        t = p.get("pts_time") or p.get("dts_time")
        if t is not None: wins[int(float(t))] = wins.get(int(float(t)), 0) + int(p["size"]) * 8
    ws = [wins[k] for k in sorted(wins)]
    if len(ws) >= 4: ws = ws[1:-1]
    cv = (statistics.pstdev(ws) / statistics.mean(ws)) if len(ws) >= 2 and statistics.mean(ws) else None
    overall = tot * 8 / dur if dur else (int(v.get("bit_rate", 0)) or None)
    # steady-state bitrate: mean of whole 1-second windows (first/last partial seconds removed) when the clip is long enough
    measured = statistics.mean(ws) if len(ws) >= 3 and statistics.mean(ws) else overall
    with open(path, "rb") as f: head = f.read(4_000_000)
    rc = re.search(rb"options:[^\x00]*?\brc=(\w+)", head); rc = rc.group(1).decode() if rc else None
    hrd = re.search(rb"nal_hrd=(\w+)", head); hrd = hrd.group(1).decode() if hrd else None
    brand = (fmt.get("tags", {}) or {}).get("major_brand", "").strip()
    fname = fmt.get("format_name", "")
    is_mp4 = "mp4" in fname and brand not in ("qt",)
    fmt_label = ("MP4" + (f" (brand {brand})" if brand else "")) if is_mp4 else ("MOV / QuickTime" if brand == "qt" or "mov" in fname else fname.upper() or "Unknown")
    w, h = int(v.get("width", 0)), int(v.get("height", 0))
    rot = 0
    for sd in v.get("side_data_list", []) or []:
        if "rotation" in sd: rot = int(float(sd["rotation"]))
    if abs(rot) in (90, 270): w, h = h, w
    avg, real = fps_val(v.get("avg_frame_rate", "0/0")), fps_val(v.get("r_frame_rate", "0/0"))
    prim, trc, mat = v.get("color_primaries"), v.get("color_transfer"), v.get("color_space")
    C = []
    def add(p, req, det, st, msg=""): C.append({"parameter": p, "required": req, "detected": det, "status": st, "message": msg})
    add("File Format", "MP4", fmt_label, "PASS" if is_mp4 else "FAIL", "" if is_mp4 else f"Unsupported container. Expected MP4, detected {fmt_label}.")
    ok = (w, h) == (REQ["w"], REQ["h"])
    add("Dimensions", "1920 × 1080", f"{w} × {h}", "PASS" if ok else "FAIL", "" if ok else "Incorrect video dimensions. Expected 1920 × 1080.")
    cn = v.get("codec_name", "unknown"); ok = cn == "h264"
    add("Codec", "H.264 / AVC", f"{cn.upper()}" + (f" ({v.get('profile')})" if v.get("profile") else ""), "PASS" if ok else "FAIL", "" if ok else "Unsupported video codec. Expected H.264.")
    # bitrate / CBR
    lo, hi = REQ["bitrate"] * (1 - tol / 100), REQ["bitrate"] * (1 + tol / 100)
    mode = "CBR (encoder reports constant bitrate)" if (rc == "cbr" or hrd == "cbr") else (f"{rc.upper()} (encoder metadata)" if rc else "mode not signalled")
    det = (f"{measured / 1e6:.2f} Mbit/s" + (f" (steady state; whole-file average {overall / 1e6:.2f})" if overall and abs(overall - measured) > 1 else "") + f", {mode}" + (f", 1-s variation {cv * 100:.1f}%" if cv is not None else "")) if measured else "not measurable"
    if not measured: st, msg = "REVIEW", "Bitrate could not be measured."
    elif not (lo <= measured <= hi): st, msg = "FAIL", f"Video bitrate does not meet the 50 Mbit/s requirement (±{tol:g}%)."
    elif rc in ("crf", "abr", "2pass", "cqp") or (cv is not None and cv > 0.20): st, msg = "FAIL", "Bitrate is in range but the stream is variable bitrate (VBR/ABR), not CBR."
    elif (rc == "cbr" or hrd == "cbr") and cv is not None and cv <= 0.10: st, msg = "PASS", ""
    else: st, msg = "REVIEW", "CBR could not be conclusively verified."
    add("Bitrate", f"50 Mbit/s CBR (±{tol:g}%)", det, st, msg)
    ok = abs(avg - 25.0) < 0.01 and abs(real - 25.0) < 0.01
    add("Frame Rate", "25 fps", f"{avg:.3f} fps (real {real:.3f})", "PASS" if ok else "FAIL", "" if ok else "Frame rate mismatch. Expected 25 fps.")
    for label, val, key in (("Color Primaries", prim, "primaries"), ("Transfer", trc, "transfer characteristics"), ("Color Space", mat, "matrix coefficients")):
        if not val or val == "unknown": add(label, "BT.709", "not signalled", "REVIEW", f"Color {key} are not signalled in the file, so BT.709 cannot be verified.")
        elif val == "bt709": add(label, "BT.709", "BT.709", "PASS")
        else: add(label, "BT.709", val, "FAIL", f"Color {key} do not match BT.709.")
    ok = size <= MAX_BYTES
    add("File Size", "Maximum 200 MB", f"{size / 1e6:.2f} MB", "PASS" if ok else "FAIL", "" if ok else "File size exceeds the maximum allowed limit of 200 MB.")
    return build(name, size, C, fmt_label, dur, len(j.get("streams", [])), {"real_fps": real, "avg_fps": avg, "profile": v.get("profile"), "pix_fmt": v.get("pix_fmt"), "bitrate_cv": cv, "encoder_rc": rc, "nal_hrd": hrd})

def build(name, size, C, container="", dur=0, streams=0, extra=None, inspected=True, note=""):
    st = [c["status"] for c in C]; overall = "FAIL" if "FAIL" in st else ("REVIEW" if "REVIEW" in st else "PASS")
    return {"overall": overall, "inspected": inspected, "file": {"name": name, "size_bytes": size, "size_mb": round(size / 1e6, 2), "container": container, "duration_s": round(dur, 2), "streams": streams},
            "totals": {"checks": len(C), "passed": st.count("PASS"), "failed": st.count("FAIL"), "review": st.count("REVIEW")}, "checks": C, "meta": extra or {}, "note": note, "validated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}

def oversize(name, size):
    C = [{"parameter": "File Size", "required": "Maximum 200 MB", "detected": f"{size / 1e6:.2f} MB" if size else "over 200 MB", "status": "FAIL", "message": "File size exceeds the maximum allowed limit of 200 MB."}]
    r = build(name, size, C, inspected=False, note="Technical inspection was skipped because the file exceeds the size limit.")
    r["checks"] += [{"parameter": p, "required": q, "detected": "not inspected", "status": "REVIEW", "message": "Not inspected because the file exceeds 200 MB."} for p, q in (("File Format", "MP4"), ("Dimensions", "1920 × 1080"), ("Codec", "H.264 / AVC"), ("Bitrate", "50 Mbit/s CBR"), ("Frame Rate", "25 fps"), ("Color Primaries", "BT.709"), ("Transfer", "BT.709"), ("Color Space", "BT.709"))]
    r["overall"] = "FAIL"; r["totals"] = {"checks": len(r["checks"]), "passed": 0, "failed": 1, "review": len(r["checks"]) - 1}; return r

def access_error(msg): return {"overall": "ACCESS ERROR", "inspected": False, "message": msg, "checks": [], "totals": {"checks": 0, "passed": 0, "failed": 0, "review": 0}, "file": {}, "validated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}

def tolerance(v):
    try: return min(25.0, max(0.0, float(v)))
    except Exception: return 5.0

async def inspect_file(path, size, name, tol):
    try: return await asyncio.to_thread(inspect, path, size, name, tol)
    except subprocess.TimeoutExpired: return access_error("Processing timed out while inspecting the video.") | {"overall": "ERROR"}
    except ValueError as e: return {"overall": "ERROR", "inspected": False, "message": str(e), "checks": [], "totals": {"checks": 0, "passed": 0, "failed": 0, "review": 0}, "file": {"name": name, "size_mb": round(size / 1e6, 2)}}

# ---------- Routes ----------
@app.get("/api/health")
def health():
    v = subprocess.run(["ffprobe", "-version"], capture_output=True).stdout.decode().split("\n")[0][:40]
    return {"ok": True, "ffprobe": v, "drive_api_key": bool(API_KEY), "oauth": bool(CID and CSEC), "max_bytes": MAX_BYTES}

@app.post("/api/qc/upload")
async def qc_upload(file: UploadFile = File(...), tolerance_pct: float = Form(5)):
    tol = tolerance(tolerance_pct); name = os.path.basename(file.filename or "upload")[:120]
    async with SEM:
        tmp = tempfile.mkdtemp(prefix="qc_"); path = os.path.join(tmp, secrets.token_hex(8) + ".bin")
        try:
            n = 0; keep = True
            with open(path, "wb") as f:
                while True:
                    ch = await file.read(1 << 20)
                    if not ch: break
                    n += len(ch)
                    if n > HARD_UPLOAD: return JSONResponse(access_error("Upload is far larger than the 200 MB limit.") | {"overall": "FAIL"}, 413)
                    if n > MAX_BYTES: keep = False
                    if keep: f.write(ch)
            if not keep: return oversize(name, n)
            return await inspect_file(path, n, name, tol)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

@app.post("/api/qc/drive")
async def qc_drive(request: Request):
    body = await request.json(); tol = tolerance(body.get("tolerance_pct", 5))
    try: fid = drive_id(body.get("url", ""))
    except Access as e: return access_error(str(e))
    sid = request.cookies.get("cc_sid"); token = (SESS.get(sid) or {}).get("token")
    async with SEM:
        tmp = tempfile.mkdtemp(prefix="qc_"); path = os.path.join(tmp, secrets.token_hex(8) + ".bin")
        try:
            name, n = await fetch_drive(fid, token, path)
            return await inspect_file(path, n, name, tol)
        except Oversize as o: return oversize(o.name or fid, o.size)
        except Access as e: return access_error(str(e))
        except (httpx.HTTPError, OSError):
            return access_error("Could not reach Google Drive from the server. Check the link and try again.")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

# ---------- Google OAuth (private files; read-only Drive scope) ----------
@app.get("/api/auth/status")
def auth_status(request: Request): return {"configured": bool(CID and CSEC), "signed_in": bool((SESS.get(request.cookies.get("cc_sid")) or {}).get("token"))}

@app.get("/api/auth/google/login")
def g_login():
    if not (CID and CSEC): return JSONResponse({"error": "Google OAuth is not configured on this server."}, 501)
    state = secrets.token_urlsafe(16); SESS["state:" + state] = {"exp": time.time() + 600}
    q = urlencode({"client_id": CID, "redirect_uri": REDIRECT, "response_type": "code", "scope": "https://www.googleapis.com/auth/drive.readonly", "state": state, "access_type": "online", "prompt": "consent"})
    return RedirectResponse("https://accounts.google.com/o/oauth2/v2/auth?" + q)

@app.get("/api/auth/google/callback")
async def g_cb(code: str = "", state: str = ""):
    if not SESS.pop("state:" + state, None): return RedirectResponse(FRONT + "?auth=failed")
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post("https://oauth2.googleapis.com/token", data={"code": code, "client_id": CID, "client_secret": CSEC, "redirect_uri": REDIRECT, "grant_type": "authorization_code"})
    if r.status_code != 200: return RedirectResponse(FRONT + "?auth=failed")
    sid = secrets.token_urlsafe(24); SESS[sid] = {"token": r.json()["access_token"], "exp": time.time() + 3000}
    resp = RedirectResponse(FRONT + "?auth=ok"); resp.set_cookie("cc_sid", sid, httponly=True, secure=SAMESITE == "none", samesite=SAMESITE, max_age=3000); return resp

@app.post("/api/auth/logout")
def logout(request: Request): SESS.pop(request.cookies.get("cc_sid"), None); return {"ok": True}

# ---------- SSRF-safe URL checker (used by LaunchGuard) ----------
def safe_host(host):
    try: infos = socket.getaddrinfo(host, None)
    except OSError: return False
    for i in infos:
        ip = ipaddress.ip_address(i[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified: return False
    return True

@app.post("/api/url-check")
async def url_check(request: Request):
    body = await request.json(); url = (body.get("url") or "").strip(); chain = []
    try:
        for hop in range(6):
            u = urlparse(url)
            if u.scheme not in ("http", "https") or not u.hostname: return {"ok": False, "error": "Only http and https URLs can be checked.", "chain": chain}
            if not await asyncio.to_thread(safe_host, u.hostname): return {"ok": False, "error": "This address is not allowed (private, local or unresolvable).", "chain": chain}
            async with httpx.AsyncClient(timeout=6, follow_redirects=False, headers={"User-Agent": "LaunchGuard-URLCheck/1.0"}) as c:
                r = await c.get(url)
            chain.append({"url": url, "status": r.status_code})
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location"):
                url = str(httpx.URL(url).join(r.headers["location"])); continue
            return {"ok": True, "final_url": url, "final_status": r.status_code, "https": url.startswith("https://"), "redirects": len(chain) - 1, "content_type": r.headers.get("content-type", ""), "chain": chain}
        return {"ok": False, "error": "Too many redirects.", "chain": chain}
    except httpx.HTTPError as e:
        return {"ok": False, "error": "The URL did not respond (" + type(e).__name__ + ").", "chain": chain}
