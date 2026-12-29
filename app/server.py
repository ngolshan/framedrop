"""
framedrop - Self-hosted Frame.io Camera-to-Cloud emulator.

Emulates the Frame.io C2C API so cameras with native C2C support can upload
photos and videos directly to your home server without a Frame.io account.
"""

import os
import json
import time
import uuid
import shutil
import random
import logging
import asyncio
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from contextlib import asynccontextmanager

import uvicorn
from fastapi import (
    FastAPI,
    APIRouter,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import JSONResponse, HTMLResponse, FileResponse

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

UPLOAD_DIR = Path(os.getenv("UPLOAD_DIR", "/uploads"))
CERT_DIR = Path(os.getenv("CERT_DIR", "/certs"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "info").upper()
DASHBOARD_PORT = int(os.getenv("DASHBOARD_PORT", "3000"))
STATE_FILE = Path(os.getenv("STATE_FILE", str(CERT_DIR / "state.json")))

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s  %(levelname)-8s  %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("framedrop")

# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------

device_codes: dict = {}
tokens: dict = {}
assets: dict = {}
upload_log: list = []          # every upload on disk, newest first
rx_log: deque = deque()        # (monotonic time, bytes) for the live speed
batch: dict = {}               # current or most recent run of uploads
camera: dict = {"sockets": 0, "address": None, "firmware": None, "last_seen": None}
server_start: datetime = None  # set in lifespan
_assembly_lock = asyncio.Lock()

SPEED_WINDOW = 10      # seconds averaged for the live speed
BATCH_GAP = 600        # idle seconds after which a new batch starts
STALL_AFTER = 120      # idle seconds after which an unfinished file is stalled

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    global server_start
    server_start = datetime.now(timezone.utc)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    _load_state()
    _cleanup_stale_parts()
    _scan_existing_uploads()

    # Start plain HTTP dashboard server
    config = uvicorn.Config(
        dashboard_app, host="0.0.0.0", port=DASHBOARD_PORT,
        log_level=LOG_LEVEL.lower(), access_log=False,
    )
    dashboard_server = uvicorn.Server(config)
    dashboard_task = asyncio.create_task(dashboard_server.serve())

    logger.info("framedrop server started")
    logger.info(f"  Camera API (HTTPS): port 443")
    logger.info(f"  Dashboard (HTTP):   port {DASHBOARD_PORT}")
    logger.info(f"  Uploads directory:  {UPLOAD_DIR}")
    logger.info(f"  Certificates:       {CERT_DIR}")
    yield

    dashboard_server.should_exit = True
    await dashboard_task

app = FastAPI(title="framedrop", docs_url=None, redoc_url=None, lifespan=lifespan)

# Dashboard app — plain HTTP on a separate port, shares state with main app
dashboard_app = FastAPI(title="framedrop dashboard", docs_url=None, redoc_url=None)
dashboard_router = APIRouter()

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

@dashboard_router.get("/", response_class=HTMLResponse)
async def dashboard():
    return HTMLResponse(DASHBOARD_HTML)


@dashboard_router.get("/ca.crt")
async def download_ca_cert():
    ca_path = CERT_DIR / "ca.crt"
    if ca_path.exists():
        return FileResponse(ca_path, filename="ca.crt", media_type="application/x-pem-file")
    return JSONResponse({"error": "CA certificate not generated yet"}, status_code=404)


@dashboard_router.get("/api/status")
async def api_status():
    now = time.monotonic()
    active, stalled = [], []
    for asset in list(assets.values()):
        if asset["complete"]:
            continue
        received = sum(asset["live"].values())
        item = {"name": asset["name"], "size": asset["filesize"], "received": received}
        idle = now - asset["last_activity"]
        (stalled if idle > STALL_AFTER else active).append(item)
    return {
        "status": "running",
        "uptime": _format_uptime(),
        "total_uploads": len(upload_log),
        "total_size_bytes": sum(f["size"] for f in upload_log),
        "paired_devices": len(device_codes),
        "pending_assets": len(active) + len(stalled),
        "speed_bytes_per_sec": _current_speed(now),
        "active": active,
        "stalled": stalled,
        "batch": _batch_summary(),
        "wrong_size": sum(1 for f in upload_log if f.get("ok") is False),
        "camera": {**camera, "connected": camera["sockets"] > 0},
        "disk": await asyncio.to_thread(_disk_usage),
    }


@dashboard_router.get("/api/uploads")
async def api_uploads(limit: int = 100):
    """Newest uploads first. limit=0 returns all of them."""
    return {
        "total": len(upload_log),
        "uploads": upload_log[:limit] if limit > 0 else upload_log,
    }


# Include dashboard routes on both apps:
# - main app (HTTPS 443): camera can also reach the dashboard
# - dashboard_app (HTTP 3000): browser-friendly, no cert warning
app.include_router(dashboard_router)
dashboard_app.include_router(dashboard_router)


# ===================================================================
#  Frame.io C2C API Emulation
# ===================================================================


@app.get("/health")
async def health():
    return {"ok": True}


# ---- Authentication (OAuth 2.0 Device Code Grant) -----------------

@app.post("/v2/auth/device/code")
async def auth_device_code(request: Request):
    """Camera requests a pairing code."""
    form = await request.form()
    client_id = form.get("client_id", "unknown")
    scope = form.get("scope", "")

    user_code = f"{random.randint(100000, 999999)}"
    dc = str(uuid.uuid4())

    device_codes[dc] = {
        "user_code": user_code,
        "client_id": str(client_id),
        "scope": str(scope),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    logger.info(f"Device pairing requested  code={user_code}  client={client_id}")
    logger.info(f"  Auto-approved (self-hosted mode)")

    return JSONResponse({
        "device_code": dc,
        "user_code": user_code,
        "verification_uri": "https://api.frame.io/device",
        "verification_uri_complete": f"https://api.frame.io/device?code={user_code}",
        "expires_in": 900,
        "interval": 5,
    })


@app.post("/v2/auth/token")
async def auth_token(request: Request):
    """Camera exchanges device code for access token, or refreshes a token."""
    form = await request.form()
    grant_type = str(form.get("grant_type", ""))

    access_token = str(uuid.uuid4())
    refresh_token = str(uuid.uuid4())

    if "device_code" in grant_type:
        dc = str(form.get("device_code", ""))
        if dc not in device_codes:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        logger.info(f"Camera paired successfully  code={device_codes[dc]['user_code']}")
    elif "refresh_token" in grant_type:
        logger.info("Token refreshed")
    else:
        logger.warning(f"Unknown grant_type: {grant_type}")

    tokens[access_token] = {"created_at": datetime.now(timezone.utc).isoformat()}
    _prune_auth()
    _save_state()

    return JSONResponse({
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": 31536000,      # 1 year
        "scope": "asset_create offline",
    })


# ---- User / Account stubs ----------------------------------------
# The camera may call these after pairing to verify the connection.


@app.get("/v2/devices/me")
async def device_me():
    return {
        "id": "framedrop-device",
        "status": "online",
        "authorization": {"creator": {"name": "framedrop"}},
        "project": {"name": "framedrop"},
    }


@app.websocket("/devices/websocket")
async def device_websocket(websocket: WebSocket):
    authorization = websocket.query_params.get("Authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or token not in tokens:
        await websocket.close(code=1008)
        return

    await websocket.accept()
    camera["sockets"] += 1
    _saw_camera(websocket)
    try:
        while True:
            frame = await websocket.receive()
            if frame["type"] == "websocket.disconnect":
                return
            try:
                data = frame.get("text")
                if data is None:
                    data = frame["bytes"].decode("utf-8")
                message = json.loads(data)
            except (UnicodeDecodeError, json.JSONDecodeError):
                await websocket.close(code=1007)
                return
            if not isinstance(message, dict):
                await websocket.close(code=1003)
                return
            _saw_camera(websocket)
            topic = message.get("topic")
            event = message.get("event")
            if (topic, event) not in {
                ("devices:framedrop-device", "phx_join"),
                ("phoenix", "heartbeat"),
            }:
                continue
            await websocket.send_json(
                {
                    "topic": topic,
                    "event": "phx_reply",
                    "payload": {"status": "ok", "response": {}},
                    "ref": message.get("ref"),
                }
            )
    except WebSocketDisconnect:
        pass
    finally:
        camera["sockets"] -= 1


@app.get("/v2/me")
async def me():
    return JSONResponse({
        "id": "framedrop-user",
        "name": "framedrop",
        "email": "local@framedrop",
        "account_id": "framedrop-account",
    })


@app.get("/v2/accounts/{account_id}")
async def account(account_id: str):
    return JSONResponse({
        "id": account_id,
        "name": "framedrop",
    })


# ---- Asset Management --------------------------------------------


@app.post("/v2/assets")
@app.post("/v2/devices/assets")
async def create_asset(request: Request):
    """Camera creates an asset and receives upload URLs."""
    body = await request.json()

    asset_id = str(uuid.uuid4())
    name = Path(body.get("name", f"unknown_{asset_id}")).name or f"unknown_{asset_id}"
    filesize = body.get("filesize")
    filetype = body.get("filetype", "application/octet-stream")
    is_realtime = body.get("is_realtime_upload", False)

    # Calculate number of upload parts (cap at 4000 ≈ 100 GB)
    chunk_size = 25 * 1024 * 1024   # 25 MiB per part
    if "parts" in body:
        num_parts = body["parts"]
        if type(num_parts) is not int or not 1 <= num_parts <= 4000:
            return JSONResponse(
                {"error": "parts must be between 1 and 4000"}, status_code=400
            )
    elif filesize and not is_realtime:
        num_parts = min(4000, max(1, (filesize + chunk_size - 1) // chunk_size))
    else:
        num_parts = 1

    # Upload URLs point back to ourselves (camera reaches us via DNS rewrite)
    upload_urls = [
        f"https://api.frame.io/upload/{asset_id}?part={i + 1}"
        for i in range(num_parts)
    ]

    assets[asset_id] = {
        "id": asset_id,
        "name": name,
        "filesize": filesize,
        "filetype": filetype,
        "num_parts": num_parts,
        "parts_received": {},
        "live": {},                # part -> bytes so far, for progress
        "started": time.monotonic(),
        "last_activity": time.monotonic(),
        "is_realtime": is_realtime,
        "complete": False,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    fw = request.headers.get("x-client-version", "unknown")
    _saw_camera(request)
    camera["firmware"] = fw
    _touch_batch()
    logger.info(f"Asset created  name={name}  size={filesize}  parts={num_parts}  firmware={fw}")

    return JSONResponse({
        "id": asset_id,
        "name": name,
        "filesize": filesize,
        "filetype": filetype,
        "upload_urls": upload_urls,
        "is_realtime_upload": is_realtime,
    })


@app.post("/v2/devices/assets/{asset_id}/realtime-upload-parts")
async def create_realtime_parts(asset_id: str, request: Request):
    """For real-time uploads (video): camera requests more upload URLs."""
    if asset_id not in assets:
        return JSONResponse({"error": "asset not found"}, status_code=404)

    asset = assets[asset_id]
    next_part = asset.get("_next_realtime_part", asset["num_parts"] + 1)
    batch = 5

    upload_urls = [
        f"https://api.frame.io/upload/{asset_id}?part={next_part + i}"
        for i in range(batch)
    ]
    asset["_next_realtime_part"] = next_part + batch
    asset["num_parts"] = next_part + batch - 1

    return JSONResponse({"upload_urls": upload_urls})


# ---- File Upload --------------------------------------------------

@app.put("/upload/{asset_id}")
async def upload_part(asset_id: str, request: Request):
    """Receive a file chunk from the camera."""
    try:
        part = int(request.query_params.get("part", 1))
    except (ValueError, TypeError):
        return Response(status_code=400)

    if asset_id not in assets:
        logger.warning(f"Upload for unknown asset {asset_id}")
        return Response(status_code=404)

    asset = assets[asset_id]

    # Stream body to disk to avoid holding 25 MiB in memory
    parts_dir = UPLOAD_DIR / ".parts" / asset_id
    parts_dir.mkdir(parents=True, exist_ok=True)
    part_path = parts_dir / f"{part:06d}"

    size = 0
    with open(part_path, "wb") as f:
        async for chunk in request.stream():
            f.write(chunk)
            size += len(chunk)
            asset["live"][part] = size
            asset["last_activity"] = time.monotonic()
            _count_bytes(len(chunk))

    asset["parts_received"][part] = size
    logger.info(
        f"  Received part {part}/{asset['num_parts']}  "
        f"{_human_size(size)}  {asset['name']}"
    )

    # Assemble when all parts are in (non-realtime only)
    if not asset["is_realtime"] and len(asset["parts_received"]) >= asset["num_parts"]:
        async with _assembly_lock:
            await asyncio.get_event_loop().run_in_executor(
                None, _assemble_file, asset_id
            )

    return Response(status_code=200)


@app.post("/upload/{asset_id}/complete")
async def complete_realtime_upload(asset_id: str, request: Request):
    """Signal that a real-time upload is finished."""
    if asset_id in assets:
        assets[asset_id]["num_parts"] = len(assets[asset_id]["parts_received"])
        async with _assembly_lock:
            await asyncio.get_event_loop().run_in_executor(
                None, _assemble_file, asset_id
            )
    return Response(status_code=200)


# ---- Catch-all for unknown endpoints -----------------------------

@app.api_route("/v2/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def catch_all_v2(path: str, request: Request):
    """Handle unknown Frame.io API calls gracefully."""
    body_preview = b""
    try:
        body_preview = await request.body()
    except Exception:
        pass

    logger.warning(
        f"Unhandled endpoint  {request.method} /v2/{path}  "
        f"body={body_preview[:200]}"
    )
    # Return 200 so the camera doesn't error out
    return JSONResponse({})


# ===================================================================
#  Helpers
# ===================================================================

def _assemble_file(asset_id: str):
    """Reassemble uploaded parts into the final file."""
    asset = assets[asset_id]
    if asset["complete"]:
        return

    parts_dir = UPLOAD_DIR / ".parts" / asset_id
    if not parts_dir.exists():
        return

    # Organize by date
    today = datetime.now().strftime("%Y-%m-%d")
    output_dir = UPLOAD_DIR / today
    output_dir.mkdir(parents=True, exist_ok=True)

    # Handle filename conflicts
    output_path = output_dir / asset["name"]
    if output_path.exists():
        stem = output_path.stem
        suffix = output_path.suffix
        counter = 1
        while output_path.exists():
            output_path = output_dir / f"{stem}_{counter}{suffix}"
            counter += 1

    # Concatenate parts in order
    part_files = sorted(parts_dir.iterdir(), key=lambda p: p.name)
    with open(output_path, "wb") as out:
        for pf in part_files:
            with open(pf, "rb") as inp:
                shutil.copyfileobj(inp, out)

    # Clean up temp parts
    shutil.rmtree(parts_dir, ignore_errors=True)

    asset["complete"] = True
    file_size = output_path.stat().st_size
    seconds = max(asset["last_activity"] - asset["started"], 0.001)
    expected = asset["filesize"]
    ok = None if expected is None or asset["is_realtime"] else file_size == expected
    logger.info(f"Saved  {output_path.name}  {_human_size(file_size)}  -> {output_dir}")
    if ok is False:
        logger.warning(
            f"Wrong size  {output_path.name}  got {file_size}, camera said {expected}"
        )
    if batch:
        batch["files"] += 1

    upload_log.insert(0, {
        "name": output_path.name,
        "size": file_size,
        "directory": today,
        "type": asset.get("filetype", ""),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "speed": file_size / seconds,
        "ok": ok,
    })

    # Free memory from completed assets (keep only last 50 incomplete)
    _prune_state()


def _prune_state():
    """Free memory by removing completed assets and old auth entries."""
    # Remove completed assets (files are on disk, metadata is in upload_log)
    completed = [k for k, v in assets.items() if v.get("complete")]
    for k in completed:
        del assets[k]

    _prune_auth()


def _prune_auth():
    """Cap auth dicts — keep only the most recent 100 entries."""
    if len(device_codes) > 100:
        oldest = sorted(device_codes, key=lambda k: device_codes[k]["created_at"])
        for k in oldest[:-100]:
            del device_codes[k]
    if len(tokens) > 100:
        oldest = sorted(tokens, key=lambda k: tokens[k]["created_at"])
        for k in oldest[:-100]:
            del tokens[k]


def _save_state():
    """Persist pairings so the camera stays paired across restarts."""
    tmp = STATE_FILE.with_suffix(".tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"device_codes": device_codes, "tokens": tokens}, f)
        os.replace(tmp, STATE_FILE)
    except OSError as e:
        logger.warning(f"Could not save pairings to {STATE_FILE}: {e}")


def _load_state():
    """Restore pairings saved by an earlier run."""
    try:
        state = json.loads(STATE_FILE.read_text())
        device_codes.update(state["device_codes"])
        tokens.update(state["tokens"])
    except FileNotFoundError:
        return
    except (OSError, ValueError, KeyError, TypeError) as e:
        logger.warning(f"Could not load pairings from {STATE_FILE}: {e}")
        return
    logger.info(f"Restored {len(tokens)} saved pairing token(s)")


def _cleanup_stale_parts():
    """Remove orphaned .parts directories from interrupted uploads."""
    parts_root = UPLOAD_DIR / ".parts"
    if not parts_root.exists():
        return
    removed = 0
    for d in list(parts_root.iterdir()):
        if d.is_dir() and d.name not in assets:
            shutil.rmtree(d, ignore_errors=True)
            removed += 1
    if removed:
        logger.info(f"Cleaned up {removed} orphaned partial upload(s)")
    # Remove .parts dir itself if empty
    try:
        parts_root.rmdir()
    except OSError:
        pass


def _scan_existing_uploads():
    """Populate upload_log from files already on disk."""
    if not UPLOAD_DIR.exists():
        return
    files = []
    for f in UPLOAD_DIR.rglob("*"):
        if f.is_file() and not f.name.startswith(".") and ".parts" not in f.parts:
            try:
                stat = f.stat()
                files.append({
                    "name": f.name,
                    "size": stat.st_size,
                    "directory": str(f.parent.relative_to(UPLOAD_DIR)),
                    "type": "",
                    "timestamp": datetime.fromtimestamp(
                        stat.st_mtime, tz=timezone.utc
                    ).isoformat(),
                })
            except OSError:
                continue
    files.sort(key=lambda x: x["timestamp"], reverse=True)
    upload_log.extend(files)
    if files:
        logger.info(f"Found {len(files)} existing files in uploads directory")


def _saw_camera(conn):
    camera["address"] = conn.client.host if conn.client else None
    camera["last_seen"] = datetime.now(timezone.utc).isoformat()


def _touch_batch():
    """Start a new batch if the camera has been idle for a while."""
    now = time.monotonic()
    if not batch or now - batch["last"] > BATCH_GAP:
        batch.update(files=0, bytes=0, first=now, last=now,
                     started=datetime.now(timezone.utc).isoformat())
    batch["last"] = now


def _count_bytes(n: int):
    now = time.monotonic()
    rx_log.append((now, n))
    while rx_log and now - rx_log[0][0] > SPEED_WINDOW:
        rx_log.popleft()
    _touch_batch()
    batch["bytes"] += n


def _current_speed(now: float) -> float:
    recent = [(t, n) for t, n in rx_log if now - t <= SPEED_WINDOW]
    if not recent:
        return 0.0
    return sum(n for _, n in recent) / max(now - recent[0][0], 1.0)


def _batch_summary():
    if not batch:
        return None
    seconds = batch["last"] - batch["first"]
    return {
        "started": batch["started"],
        "files": batch["files"],
        "bytes": batch["bytes"],
        "seconds": seconds,
        "speed_bytes_per_sec": batch["bytes"] / max(seconds, 1.0),
        "files_per_minute": batch["files"] * 60 / max(seconds, 1.0),
    }


def _disk_usage():
    try:
        usage = shutil.disk_usage(UPLOAD_DIR)
    except OSError:
        return None
    return {"free": usage.free, "total": usage.total}


def _human_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} B"
        n /= 1024
    return f"{n:.1f} PB"


def _format_uptime() -> str:
    if server_start is None:
        return "—"
    delta = datetime.now(timezone.utc) - server_start
    secs = int(delta.total_seconds())
    if secs < 60:
        return f"{secs}s"
    if secs < 3600:
        return f"{secs // 60}m"
    hours = secs // 3600
    mins = (secs % 3600) // 60
    if hours < 24:
        return f"{hours}h {mins}m"
    days = hours // 24
    hours = hours % 24
    return f"{days}d {hours}h"


# ===================================================================
#  Dashboard page (all data comes from /api/status and /api/uploads)
# ===================================================================

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>framedrop</title>
<style>
  * { margin:0; padding:0; box-sizing:border-box; }
  body { font-family:-apple-system,system-ui,sans-serif; background:#111; color:#e5e5e5; padding:2rem; max-width:1200px; margin:0 auto; font-variant-numeric:tabular-nums; }
  header { display:flex; justify-content:space-between; align-items:baseline; flex-wrap:wrap; gap:.5rem 1.5rem; margin-bottom:1.5rem; }
  h1 { font-size:1.5rem; font-weight:600; }
  h2 { font-size:1.1rem; font-weight:600; }
  a, button { color:#60a5fa; text-decoration:none; background:none; border:0; font:inherit; cursor:pointer; }
  a:hover, button:hover { text-decoration:underline; }
  .muted { color:#999; font-size:.85rem; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:1rem; }
  .card { background:#1a1a1a; border:1px solid #333; border-radius:8px; padding:1rem 1.25rem; }
  .label { font-size:.75rem; text-transform:uppercase; color:#999; margin-bottom:.25rem; }
  .value { font-size:1.25rem; font-weight:600; }
  .dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:8px; vertical-align:middle; background:#888; }
  .dot.on { background:#4ade80; }
  #warn { display:none; margin-top:1rem; padding:.75rem 1.25rem; border:1px solid #b45309; border-radius:8px; background:#2a1a05; }
  #now { margin-top:1rem; }
  .xfer { margin-top:.6rem; }
  .xfer div:first-child { display:flex; justify-content:space-between; font-size:.9rem; margin-bottom:.3rem; }
  .bar { height:6px; background:#333; border-radius:3px; overflow:hidden; }
  .bar i { display:block; height:100%; background:#60a5fa; }
  section { margin-top:2rem; }
  .row { display:flex; justify-content:space-between; align-items:baseline; }
  .scroll { overflow-x:auto; }
  table { width:100%; border-collapse:collapse; margin-top:.75rem; white-space:nowrap; }
  th { text-align:left; font-size:.75rem; text-transform:uppercase; color:#999; padding:.5rem 1rem; border-bottom:1px solid #333; }
  td { padding:.45rem 1rem; border-bottom:1px solid #222; font-size:.9rem; }
  .n { text-align:right; }
  .bad { color:#fbbf24; }
</style>
</head><body>
<header><h1>framedrop</h1><span class="muted"><span id="up"></span> &middot; <a href="/ca.crt">CA certificate</a></span></header>
<div class="cards">
  <div class="card"><div class="label">Camera</div><div class="value"><span class="dot" id="dot"></span><span id="cam"></span></div><div class="muted" id="cam2"></div></div>
  <div class="card"><div class="label">Speed now</div><div class="value" id="speed"></div><div class="muted" id="speed2"></div></div>
  <div class="card"><div class="label" id="blabel">This batch</div><div class="value" id="batch"></div><div class="muted" id="batch2"></div></div>
  <div class="card"><div class="label">All uploads</div><div class="value" id="total"></div><div class="muted" id="total2"></div></div>
</div>
<div id="warn"></div>
<div class="card" id="now"><div class="label">Receiving</div><div id="xfers"></div></div>
<section>
  <div class="row"><h2>Uploads</h2><span class="muted"><span id="shown"></span> <button id="all"></button></span></div>
  <div class="scroll"><table>
    <thead><tr><th>File</th><th class="n">Size</th><th class="n">Speed</th><th>Folder</th><th>Received</th></tr></thead>
    <tbody id="rows"></tbody>
  </table></div>
</section>
<script>
const $ = id => document.getElementById(id);
const size = n => { const u = ["B","KB","MB","GB","TB"]; let i = 0; while (n >= 1000 && i < 4) { n /= 1000; i++; } return n.toFixed(i ? 1 : 0) + " " + u[i]; };
const rate = n => size(n) + "/s";
const dur = s => s < 60 ? Math.round(s) + "s" : s < 3600 ? Math.floor(s/60) + "m " + Math.round(s%60) + "s" : Math.floor(s/3600) + "h " + Math.floor(s%3600/60) + "m";
const when = t => new Date(t).toLocaleString([], {month:"short", day:"numeric", hour:"numeric", minute:"2-digit", second:"2-digit"});
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
let showAll = false, last = "";

function status(s) {
  const c = s.camera, b = s.batch;
  $("dot").className = c.connected ? "dot on" : "dot";
  $("cam").textContent = c.connected ? "Connected" : "Not connected";
  $("cam2").textContent = [c.firmware && "firmware " + c.firmware, c.address, !c.connected && c.last_seen && "last seen " + when(c.last_seen)].filter(Boolean).join(", ");
  $("speed").textContent = s.speed_bytes_per_sec ? rate(s.speed_bytes_per_sec) : "Idle";
  $("speed2").textContent = b ? "batch average " + rate(b.speed_bytes_per_sec) : "";
  $("blabel").textContent = s.active.length || !b ? "This batch" : "Last batch";
  $("batch").textContent = b ? b.files + (b.files === 1 ? " file, " : " files, ") + size(b.bytes) : "None yet";
  $("batch2").textContent = b ? "in " + dur(b.seconds) + ", " + b.files_per_minute.toFixed(1) + " files/min, from " + when(b.started) : "since framedrop started";
  $("total").textContent = s.total_uploads.toLocaleString() + (s.total_uploads === 1 ? " file" : " files");
  $("total2").textContent = size(s.total_size_bytes) + (s.disk ? ", " + size(s.disk.free) + " free" : "");
  $("up").textContent = "up " + s.uptime;
  const w = [];
  if (s.stalled.length) w.push("Unfinished: " + s.stalled.map(x => x.name).join(", "));
  if (s.wrong_size) w.push(s.wrong_size + " saved with a different size than the camera reported");
  $("warn").textContent = w.join(". "); $("warn").style.display = w.length ? "block" : "none";
  $("xfers").replaceChildren(...(s.active.length ? s.active.map(x => {
    const pct = x.size ? Math.min(100, 100 * x.received / x.size) : 0;
    const d = el("div", "xfer"), h = el("div"), bar = el("div", "bar"), i = el("i");
    h.append(el("span", "", x.name), el("span", "muted", size(x.received) + (x.size ? " of " + size(x.size) + ", " + Math.round(pct) + "%" : "")));
    i.style.width = pct + "%"; bar.append(i); d.append(h, bar); return d;
  }) : [el("div", "muted", "Nothing right now")]));
}

function rows(r) {
  $("shown").textContent = r.total ? "showing " + r.uploads.length.toLocaleString() + " of " + r.total.toLocaleString() : "";
  $("all").textContent = r.total > 100 ? (showAll ? "Show newest 100" : "Show all") : "";
  $("rows").replaceChildren(...r.uploads.map(f => {
    const tr = el("tr");
    tr.append(el("td", f.ok === false ? "bad" : "", f.name + (f.ok === false ? " (wrong size)" : "")), el("td", "n", size(f.size)),
      el("td", "n", f.speed ? rate(f.speed) : ""), el("td", "", f.directory), el("td", "", when(f.timestamp)));
    return tr;
  }));
}

async function tick() {
  try {
    const s = await (await fetch("/api/status")).json();
    status(s);
    const key = s.total_uploads + "/" + showAll;
    if (key !== last) { rows(await (await fetch("/api/uploads?limit=" + (showAll ? 0 : 100))).json()); last = key; }
  } catch (e) { $("dot").className = "dot"; $("cam").textContent = "framedrop not responding"; }
}
async function loop() { await tick(); setTimeout(loop, 2000); }
$("all").onclick = () => { showAll = !showAll; tick(); };
loop();
</script>
</body></html>"""
