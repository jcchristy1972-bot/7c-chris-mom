"""
Zero-knowledge backend for the 7 Cousins Chris Mom & Chris Child Portal.

Flow:
  1. Cousins draw their Chris Child on physical paper slips together.
  2. Each cousin joins the website and sets a private PIN (deriving an auth key
     plus a separate AES-GCM wrapping key that never leaves their browser).
  3. Inside their PIN-protected portal, each cousin selects their Chris Child.
     That choice is encrypted client-side with ONLY their own RSA-OAEP public key,
     so neither the host nor the database can see who picked whom.
  4. Cousins send tasks to their Chris Child through a BLIND anonymous task box:
     - Each task is hybrid-encrypted with the recipient's RSA-OAEP public key.
     - Tasks carry NO senderId and NO recipientId on the server.
     - Tasks are inserted at random positions to reduce timing correlation.
     - When a child marks a task done, they prove possession of a secret token
       embedded inside the encrypted task and attach an encrypted reply note
       that only their Chris Mom can decrypt.

Pure Python 3 standard library — zero external dependencies.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants & limits
# ---------------------------------------------------------------------------

ROOM_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{6,32}$")
MEMBER_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{4,24}$")
TASK_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{6,48}$")
HEX64_RE = re.compile(r"^[a-fA-F0-9]{64}$")

MIN_MEMBERS = 3
MAX_MEMBERS = 20
MAX_NAME_LEN = 40
MAX_TITLE_LEN = 80
MAX_NOTE_LEN = 120
MAX_LABEL_LEN = 24
MAX_TASKS_PER_ROOM = 300
MAX_WALL_ITEMS = 200
MAX_WALL_TEXT_LEN = 320
WALL_REACTIONS = ("cheer", "laugh", "fire")
MAX_BODY_BYTES = 256 * 1024  # 256 KB max JSON payload
MAX_AVATAR_LEN = 65_536  # ~48 KB base64 JPEG data URL (160x160 square)
AVATAR_DATA_URL_RE = re.compile(r"^data:image/(?:jpeg|png|webp);base64,[A-Za-z0-9+/=]+$")

SERVER_PBKDF2_ITERS = 100_000
RATE_LIMIT_WINDOW_SEC = 300  # 5 minutes
RATE_LIMIT_MAX_FAILS = 8
MAX_CREATE_PER_WINDOW = 20

_FILE_LOCK = threading.Lock()
_MEMORY_RATE_LIMITS: dict[str, list[float]] = {}
_RATE_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _new_token(n_bytes: int = 9) -> str:
    return secrets.token_urlsafe(n_bytes)


def _hash_secret(secret_str: str, salt_bytes: bytes | None = None) -> tuple[str, str]:
    if salt_bytes is None:
        salt_bytes = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        secret_str.encode("utf-8"),
        salt_bytes,
        SERVER_PBKDF2_ITERS,
    )
    return (
        base64.b64encode(salt_bytes).decode("ascii"),
        base64.b64encode(dk).decode("ascii"),
    )


def _verify_secret(secret_str: str, salt_b64: str, expected_hash_b64: str) -> bool:
    try:
        salt_bytes = base64.b64decode(salt_b64)
        _, candidate = _hash_secret(secret_str, salt_bytes)
        return hmac.compare_digest(candidate, expected_hash_b64)
    except Exception:
        return False


def _is_valid_base64(value: Any, min_len: int = 8, max_len: int = 65536) -> bool:
    if not isinstance(value, str):
        return False
    if not (min_len <= len(value) <= max_len):
        return False
    try:
        base64.b64decode(value, validate=True)
        return True
    except Exception:
        return False


def _sanitize_text(value: Any, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = " ".join(value.strip().split())
    return cleaned[:max_len]


def _validate_avatar(value: Any) -> tuple[bool, str | None]:
    """Validate optional client-resized base64 image data URL (jpeg/png/webp)."""
    if value is None or value == "":
        return True, None
    if not isinstance(value, str):
        return False, None
    if len(value) > MAX_AVATAR_LEN:
        return False, None
    if not AVATAR_DATA_URL_RE.match(value):
        return False, None
    try:
        _, b64_part = value.split(",", 1)
        base64.b64decode(b64_part, validate=True)
        return True, value
    except Exception:
        return False, None


# ---------------------------------------------------------------------------
# Storage Adapter (REDIS_URL TCP/TLS, Upstash REST, or local JSON file)
# ---------------------------------------------------------------------------


def _redis_url() -> str | None:
    url = os.environ.get("REDIS_URL") or os.environ.get("KV_URL")
    if url and url.startswith(("redis://", "rediss://")):
        return url.strip()
    return None


def _kv_config() -> tuple[str, str] | None:
    url = os.environ.get("KV_REST_API_URL") or os.environ.get("UPSTASH_REDIS_REST_URL")
    token = os.environ.get("KV_REST_API_TOKEN") or os.environ.get("UPSTASH_REDIS_REST_TOKEN")
    if url and token:
        return url.rstrip("/"), token
    return None


def _has_redis() -> bool:
    return bool(_redis_url() or _kv_config())


def storage_backend_name() -> str:
    if _redis_url():
        return "redis"
    if _kv_config():
        return "upstash"
    return "file"


def _resp_encode(*args: str) -> bytes:
    parts = [f"*{len(args)}\r\n".encode("ascii")]
    for arg in args:
        raw = str(arg).encode("utf-8")
        parts.append(f"${len(raw)}\r\n".encode("ascii"))
        parts.append(raw + b"\r\n")
    return b"".join(parts)


def _resp_read_exact(rfile: Any, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = rfile.read(remaining)
        if not chunk:
            raise RuntimeError("Redis connection closed unexpectedly")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _resp_read(rfile: Any) -> Any:
    line = rfile.readline()
    if not line:
        raise RuntimeError("Redis connection closed unexpectedly")
    prefix = line[:1]
    body = line[1:].rstrip(b"\r\n")
    if prefix == b"+":
        return body.decode("utf-8", errors="replace")
    if prefix == b"-":
        raise RuntimeError(f"Redis error: {body.decode('utf-8', errors='replace')}")
    if prefix == b":":
        return int(body)
    if prefix == b"$":
        length = int(body)
        if length < 0:
            return None
        data = _resp_read_exact(rfile, length)
        _resp_read_exact(rfile, 2)  # Consume trailing CRLF
        return data.decode("utf-8", errors="replace")
    if prefix == b"*":
        count = int(body)
        if count < 0:
            return None
        return [_resp_read(rfile) for _ in range(count)]
    raise RuntimeError(f"Unexpected Redis reply prefix: {prefix!r}")


def _redis_tcp_command(*args: str) -> Any:
    raw_url = _redis_url()
    if not raw_url:
        raise RuntimeError("REDIS_URL is not configured")
    parsed = urllib.parse.urlparse(raw_url)
    host = parsed.hostname
    if not host:
        raise RuntimeError("REDIS_URL missing hostname")
    use_tls = parsed.scheme == "rediss"
    port = parsed.port or (6380 if use_tls else 6379)
    username = urllib.parse.unquote(parsed.username) if parsed.username else None
    password = urllib.parse.unquote(parsed.password) if parsed.password else None
    db_str = parsed.path.lstrip("/") if parsed.path else ""
    db_index = int(db_str) if db_str.isdigit() else 0

    sock = socket.create_connection((host, port), timeout=6)
    try:
        sock.settimeout(6)
        if use_tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        rfile = sock.makefile("rb")
        try:
            if password:
                auth_cmd = ("AUTH", username, password) if username else ("AUTH", password)
                sock.sendall(_resp_encode(*auth_cmd))
                _resp_read(rfile)
            if db_index > 0:
                sock.sendall(_resp_encode("SELECT", str(db_index)))
                _resp_read(rfile)
            sock.sendall(_resp_encode(*args))
            return _resp_read(rfile)
        finally:
            rfile.close()
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _kv_command(*args: str) -> Any:
    if _redis_url():
        return _redis_tcp_command(*args)
    cfg = _kv_config()
    if cfg is None:
        raise RuntimeError("Redis/KV is not configured")
    url, token = cfg
    req = urllib.request.Request(
        url,
        data=json.dumps(list(args)).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="ignore")
        raise RuntimeError(f"KV HTTP {exc.code}: {body[:200]}") from exc
    if "error" in payload and payload["error"]:
        raise RuntimeError(f"KV error: {payload['error']}")
    return payload.get("result")


def _data_file_path() -> Path:
    configured = os.environ.get("DATA_FILE")
    if configured:
        return Path(configured)
    if os.environ.get("VERCEL"):
        return Path("/tmp/chrismom_rooms.json")
    return Path(__file__).resolve().parent / "data" / "rooms.json"


def _read_all_file_rooms() -> dict[str, Any]:
    path = _data_file_path()
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_all_file_rooms(rooms: dict[str, Any]) -> None:
    path = _data_file_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(rooms, fh, indent=2, ensure_ascii=False)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def _room_key(room_id: str) -> str:
    return f"chrismom:room:{room_id}"


def _load_room(room_id: str) -> dict[str, Any] | None:
    if _has_redis():
        raw = _kv_command("GET", _room_key(room_id))
        if not raw:
            return None
        return json.loads(raw) if isinstance(raw, str) else raw
    with _FILE_LOCK:
        rooms = _read_all_file_rooms()
        room = rooms.get(room_id)
        return json.loads(json.dumps(room)) if room is not None else None


def _save_room(room_id: str, room: dict[str, Any]) -> None:
    if _has_redis():
        _kv_command("SET", _room_key(room_id), json.dumps(room, ensure_ascii=False), "EX", str(180 * 86400))
        return
    with _FILE_LOCK:
        rooms = _read_all_file_rooms()
        rooms[room_id] = room
        _write_all_file_rooms(rooms)


def _acquire_room_lock(room_id: str, token: str) -> bool:
    if not _has_redis():
        return True
    res = _kv_command("SET", f"chrismom:lock:{room_id}", token, "NX", "EX", "5")
    return res == "OK"


def _release_room_lock(room_id: str, token: str) -> None:
    if not _has_redis():
        return
    lock_key = f"chrismom:lock:{room_id}"
    try:
        if _kv_command("GET", lock_key) == token:
            _kv_command("DEL", lock_key)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------


def _check_rate_limit(bucket: str, limit: int, window_sec: int = RATE_LIMIT_WINDOW_SEC) -> bool:
    if _has_redis():
        try:
            count = _kv_command("GET", f"chrismom:rl:{bucket}")
            return count is None or int(count) < limit
        except Exception:
            return True
    now = time.time()
    with _RATE_LOCK:
        hits = [t for t in _MEMORY_RATE_LIMITS.get(bucket, []) if now - t < window_sec]
        _MEMORY_RATE_LIMITS[bucket] = hits
        return len(hits) < limit


def _record_rate_hit(bucket: str, window_sec: int = RATE_LIMIT_WINDOW_SEC) -> None:
    if _has_redis():
        try:
            key = f"chrismom:rl:{bucket}"
            val = _kv_command("INCR", key)
            if val == 1:
                _kv_command("EXPIRE", key, str(window_sec))
        except Exception:
            pass
        return
    now = time.time()
    with _RATE_LOCK:
        hits = [t for t in _MEMORY_RATE_LIMITS.get(bucket, []) if now - t < window_sec]
        hits.append(now)
        _MEMORY_RATE_LIMITS[bucket] = hits


def _clear_rate_bucket(bucket: str) -> None:
    if _has_redis():
        try:
            _kv_command("DEL", f"chrismom:rl:{bucket}")
        except Exception:
            pass
        return
    with _RATE_LOCK:
        _MEMORY_RATE_LIMITS.pop(bucket, None)


# ---------------------------------------------------------------------------
# Public projections (never leak PINs, verifiers, wrapped keys, or child maps)
# ---------------------------------------------------------------------------


def _compute_commitment(sealed_assignments: dict[str, str]) -> str:
    canonical = json.dumps(
        sorted(sealed_assignments.items(), key=lambda kv: kv[0]),
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _public_room(room: dict[str, Any]) -> dict[str, Any]:
    members_out = []
    registered_count = 0
    for m in room["members"]:
        is_reg = bool(m.get("registered"))
        if is_reg:
            registered_count += 1
        entry: dict[str, Any] = {
            "id": m["id"],
            "name": m["name"],
            "registered": is_reg,
            "registeredAt": m.get("registeredAt"),
            "avatar": m.get("avatar"),
        }
        if is_reg:
            # Public salt and RSA-OAEP public key are required so other cousins
            # can anonymously encrypt tasks for them and so they can log in.
            entry["salt"] = m.get("salt")
            entry["publicKey"] = m.get("publicKey")
        members_out.append(entry)

    task_box = room.get("taskBox") or []
    completed_count = sum(1 for t in task_box if t.get("done"))
    wall_items = _public_santa_wall(room)

    return {
        "id": room["id"],
        "title": room["title"],
        "note": room.get("note", ""),
        "createdAt": room["createdAt"],
        "drawRound": int(room.get("drawRound") or 0),
        "shuffledAt": room.get("shuffledAt"),
        "commitmentHash": room.get("commitmentHash"),
        "registeredCount": registered_count,
        "totalCount": len(members_out),
        "taskCount": len(task_box),
        "completedTaskCount": completed_count,
        "wallCount": len(wall_items),
        "santaWall": wall_items,
        "members": members_out,
        "storage": storage_backend_name(),
    }


def _public_santa_wall(room: dict[str, Any]) -> list[dict[str, Any]]:
    """Public Santa Wall — shows optional child targetName while keeping Chris Mom secret."""
    out: list[dict[str, Any]] = []
    for item in room.get("santaWall") or []:
        rx = item.get("reactions") or {}
        out.append(
            {
                "id": item["id"],
                "text": item.get("text", ""),
                "dayLabel": item.get("dayLabel", ""),
                "targetName": item.get("targetName", ""),
                "isTask": bool(item.get("isTask", True)),
                "done": bool(item.get("done", False)),
                "edited": bool(item.get("edited", False)),
                "replyNote": item.get("replyNote", ""),
                "reactions": {
                    "cheer": int(rx.get("cheer", 0)),
                    "laugh": int(rx.get("laugh", 0)),
                    "fire": int(rx.get("fire", 0)),
                },
            }
        )
    return out


def _public_task_box(room: dict[str, Any]) -> list[dict[str, Any]]:
    """Strip completeTokenHash before returning anonymous encrypted task box."""
    return [
        {
            "id": t["id"],
            "envelope": t["envelope"],
            "done": bool(t.get("done")),
            "edited": bool(t.get("edited", False)),
            "replyCiphertext": t.get("replyCiphertext"),
        }
        for t in (room.get("taskBox") or [])
    ]


def _find_member(room: dict[str, Any], member_id: str) -> dict[str, Any] | None:
    for m in room["members"]:
        if m["id"] == member_id:
            return m
    return None


def _verify_host(room: dict[str, Any], host_code: Any) -> bool:
    if not isinstance(host_code, str):
        return False
    candidate = host_code.strip()
    if len(candidate) < 4:
        return False
    # Optional private Vercel env var (never hardcoded in source control)
    env_host_pin = (os.environ.get("HOST_PIN") or "").strip()
    if env_host_pin and hmac.compare_digest(candidate, env_host_pin):
        return True
    return _verify_secret(candidate, room["hostSalt"], room["hostVerifier"])


def _verify_member_auth(member: dict[str, Any], auth_key: Any) -> bool:
    if not isinstance(auth_key, str) or not _is_valid_base64(auth_key, 16, 256):
        return False
    return _verify_secret(auth_key, member["serverSalt"], member["authVerifier"])


def _check_auth_with_limit(
    room_id: str,
    member: dict[str, Any],
    auth_key: Any,
    client_ip: str,
) -> tuple[bool, tuple[int, dict[str, Any]] | None]:
    member_bucket = f"auth:{room_id}:{member['id']}"
    ip_bucket = f"authip:{room_id}:{client_ip}"
    if not _check_rate_limit(member_bucket, RATE_LIMIT_MAX_FAILS) or not _check_rate_limit(
        ip_bucket, RATE_LIMIT_MAX_FAILS * 3
    ):
        return False, _resp(429, {"error": "Too many wrong PIN attempts. Wait 5 minutes and try again."})

    if not _verify_member_auth(member, auth_key):
        _record_rate_hit(member_bucket)
        _record_rate_hit(ip_bucket)
        return False, _resp(401, {"error": "Wrong PIN or secret code. Please try again."})

    _clear_rate_bucket(member_bucket)
    return True, None


def _resp(status: int, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    return status, payload


# ---------------------------------------------------------------------------
# Request Router
# ---------------------------------------------------------------------------


def handle_api_request(
    method: str,
    path: str,
    body_bytes: bytes = b"",
    client_ip: str = "unknown",
) -> tuple[int, dict[str, Any]]:
    method = method.upper()
    clean_path = urllib.parse.urlsplit(path).path.rstrip("/") or "/"

    body: dict[str, Any] = {}
    if method in ("POST", "PUT", "PATCH"):
        if len(body_bytes) > MAX_BODY_BYTES:
            return _resp(413, {"error": "Request payload too large."})
        if body_bytes:
            try:
                parsed = json.loads(body_bytes.decode("utf-8"))
                if not isinstance(parsed, dict):
                    return _resp(400, {"error": "Expected JSON object body."})
                body = parsed
            except Exception:
                return _resp(400, {"error": "Invalid JSON body."})

    if method == "GET" and clean_path == "/api/health":
        return _resp(200, {"ok": True, "storage": storage_backend_name()})

    if method == "POST" and clean_path == "/api/rooms":
        rl_bucket = f"create:{client_ip}"
        if not _check_rate_limit(rl_bucket, MAX_CREATE_PER_WINDOW):
            return _resp(429, {"error": "Too many circles created recently. Please wait a bit."})
        _record_rate_hit(rl_bucket)
        return _create_room(body)

    parts = [p for p in clean_path.split("/") if p]
    if len(parts) >= 3 and parts[0] == "api" and parts[1] == "rooms":
        room_id = parts[2]
        if not ROOM_ID_RE.match(room_id):
            return _resp(400, {"error": "Invalid circle ID."})

        # /api/rooms/{roomId}
        if len(parts) == 3 and method == "GET":
            room = _load_room(room_id)
            if not room:
                return _resp(404, {"error": "Circle not found. Check the invite link."})
            return _resp(200, {"room": _public_room(room)})

        # /api/rooms/{roomId}/{action}
        if len(parts) == 4 and method == "POST":
            action = parts[3]
            if action == "register":
                return _register_member(room_id, body)
            if action == "portal":
                return _open_portal(room_id, body, client_ip)
            if action == "avatar":
                return _update_avatar(room_id, body, client_ip)
            if action == "child":
                return _save_child(room_id, body, client_ip)
            if action == "shuffle":
                return _shuffle_children(room_id, body, client_ip)
            if action == "tasks":
                return _send_task(room_id, body, client_ip)
            if action == "wall":
                return _post_wall_item(room_id, body, client_ip)
            if action == "unlock-member":
                return _unlock_member(room_id, body, client_ip)
            if action == "reset":
                return _reset_room(room_id, body, client_ip)

        # /api/rooms/{roomId}/tasks/{taskId}/complete
        if len(parts) == 6 and method == "POST" and parts[3] == "tasks" and parts[5] == "complete":
            return _complete_task(room_id, parts[4], body, client_ip)

        # /api/rooms/{roomId}/tasks/{taskId}/edit
        if len(parts) == 6 and method == "POST" and parts[3] == "tasks" and parts[5] == "edit":
            return _edit_task(room_id, parts[4], body, client_ip)

        # /api/rooms/{roomId}/wall/{wallId}/react
        if len(parts) == 6 and method == "POST" and parts[3] == "wall" and parts[5] == "react":
            return _react_wall_item(room_id, parts[4], body, client_ip)

    return _resp(404, {"error": "Endpoint not found."})


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def _create_room(body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    raw_names = body.get("names")
    if not isinstance(raw_names, list):
        return _resp(400, {"error": "Please provide a list of cousin names."})

    cleaned_names: list[str] = []
    seen_lower: set[str] = set()
    for item in raw_names:
        name = _sanitize_text(item, MAX_NAME_LEN)
        if not name:
            return _resp(400, {"error": "Every cousin slot must have a name."})
        key = name.lower()
        if key in seen_lower:
            return _resp(400, {"error": f'Duplicate name "{name}". Please make every name unique.'})
        seen_lower.add(key)
        cleaned_names.append(name)

    if len(cleaned_names) < MIN_MEMBERS:
        return _resp(400, {"error": f"Add at least {MIN_MEMBERS} cousins for a circle."})
    if len(cleaned_names) > MAX_MEMBERS:
        return _resp(400, {"error": f"Maximum {MAX_MEMBERS} cousins per circle."})

    title = _sanitize_text(body.get("title"), MAX_TITLE_LEN) or "7 Cousins Christmas"
    note = _sanitize_text(body.get("note"), MAX_NOTE_LEN)

    room_id = _new_token(9)
    while _load_room(room_id) is not None:
        room_id = _new_token(9)

    host_code = _new_token(9)
    host_salt, host_verifier = _hash_secret(host_code)

    members = [
        {
            "id": f"c{idx + 1}_{secrets.token_hex(3)}",
            "name": name,
            "registered": False,
            "registeredAt": None,
            "avatar": None,
            "salt": None,
            "publicKey": None,
            "serverSalt": None,
            "authVerifier": None,
            "wrappedPrivateKey": None,
            "sealedChild": None,
            "sealedSentTasks": None,
        }
        for idx, name in enumerate(cleaned_names)
    ]

    room = {
        "id": room_id,
        "title": title,
        "note": note,
        "createdAt": _now_iso(),
        "drawRound": 0,
        "shuffledAt": None,
        "commitmentHash": None,
        "hostSalt": host_salt,
        "hostVerifier": host_verifier,
        "members": members,
        "taskBox": [],
        "santaWall": [],
    }
    _save_room(room_id, room)
    return _resp(201, {"room": _public_room(room), "hostCode": host_code})


def _register_member(room_id: str, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    public_key = body.get("publicKey")
    salt = body.get("salt")
    wrapped_private_key = body.get("wrappedPrivateKey")
    auth_key = body.get("authKey")

    if not _is_valid_base64(public_key, 100, 2048):
        return _resp(400, {"error": "Invalid public key."})
    if not _is_valid_base64(salt, 16, 128):
        return _resp(400, {"error": "Invalid salt."})
    if not _is_valid_base64(wrapped_private_key, 100, 8192):
        return _resp(400, {"error": "Invalid encrypted key."})
    if not _is_valid_base64(auth_key, 16, 256):
        return _resp(400, {"error": "Invalid auth verifier."})

    avatar_ok, avatar_val = _validate_avatar(body.get("avatar"))
    if not avatar_ok:
        return _resp(400, {"error": "Profile photo is invalid or too large. Please pick a smaller image."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Someone else updated this circle just now. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})

        member = _find_member(room, member_id)
        if not member:
            return _resp(404, {"error": "Name not found in this circle."})
        if member.get("registered"):
            return _resp(409, {"error": f'{member["name"]} already has a portal PIN set.'})

        server_salt, auth_verifier = _hash_secret(auth_key)
        member["registered"] = True
        member["registeredAt"] = _now_iso()
        member["avatar"] = avatar_val
        member["salt"] = salt
        member["publicKey"] = public_key
        member["serverSalt"] = server_salt
        member["authVerifier"] = auth_verifier
        member["wrappedPrivateKey"] = wrapped_private_key
        member["sealedChild"] = None
        member["sealedSentTasks"] = None

        _save_room(room_id, room)
        return _resp(200, {"room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)


def _open_portal(room_id: str, body: dict[str, Any], client_ip: str) -> tuple[int, dict[str, Any]]:
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    room = _load_room(room_id)
    if not room:
        return _resp(404, {"error": "Circle not found."})
    member = _find_member(room, member_id)
    if not member or not member.get("registered"):
        return _resp(404, {"error": "This cousin hasn't set up their portal yet."})

    ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
    if not ok:
        return err  # type: ignore[return-value]

    return _resp(
        200,
        {
            "room": _public_room(room),
            "portal": {
                "memberId": member["id"],
                "name": member["name"],
                "wrappedPrivateKey": member["wrappedPrivateKey"],
                "sealedChild": member.get("sealedChild"),
                "sealedSentTasks": member.get("sealedSentTasks"),
                "taskBox": _public_task_box(room),
            },
        },
    )


def _save_child(room_id: str, body: dict[str, Any], client_ip: str) -> tuple[int, dict[str, Any]]:
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    sealed_child = body.get("sealedChild")
    if not _is_valid_base64(sealed_child, 100, 8192):
        return _resp(400, {"error": "Invalid encrypted child selection."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        member = _find_member(room, member_id)
        if not member or not member.get("registered"):
            return _resp(404, {"error": "Portal not set up yet."})

        ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
        if not ok:
            return err  # type: ignore[return-value]

        member["sealedChild"] = sealed_child
        # If explicitly changing child (e.g. corrected a mis-tap), caller can also refresh sealedSentTasks
        if "sealedSentTasks" in body:
            sent_blob = body.get("sealedSentTasks")
            if sent_blob is None:
                member["sealedSentTasks"] = None
            elif _is_valid_base64(sent_blob, 100, 65536):
                member["sealedSentTasks"] = sent_blob

        _save_room(room_id, room)
        return _resp(200, {"ok": True, "sealedChild": member["sealedChild"]})
    finally:
        _release_room_lock(room_id, lock_token)


def _shuffle_children(
    room_id: str, body: dict[str, Any], client_ip: str
) -> tuple[int, dict[str, Any]]:
    """
    Zero-knowledge reshuffle: replaces every cousin's encrypted `sealedChild`
    with a fresh ciphertext encrypted client-side under ONLY that cousin's
    RSA-OAEP public key, clears old tasks/sent-tasks, and keeps all PINs,
    profile photos, and biometric setups intact.
    """
    sealed_assignments = body.get("sealedAssignments")
    commitment_hash = body.get("commitmentHash")
    if not isinstance(sealed_assignments, dict) or not isinstance(commitment_hash, str):
        return _resp(400, {"error": "Missing encrypted assignments or seal fingerprint."})

    host_bucket = f"host:{room_id}:{client_ip}"
    if not _check_rate_limit(host_bucket, RATE_LIMIT_MAX_FAILS):
        return _resp(429, {"error": "Too many invalid host code attempts. Wait 5 minutes."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        if not _verify_host(room, body.get("hostCode")):
            _record_rate_hit(host_bucket)
            return _resp(403, {"error": "Invalid Host Control Code."})

        members = room["members"]
        missing = [m["name"] for m in members if not m.get("registered") or not m.get("publicKey")]
        if missing:
            return _resp(
                409,
                {
                    "error": f"Waiting for {', '.join(missing)} to set a 4-digit PIN before shuffling."
                },
            )

        expected_ids = {m["id"] for m in members}
        if set(sealed_assignments.keys()) != expected_ids:
            return _resp(
                400,
                {"error": "Encrypted assignments must match every cousin exactly once."},
            )

        for _, env_b64 in sealed_assignments.items():
            if not _is_valid_base64(env_b64, 128, 8192):
                return _resp(400, {"error": "One of the encrypted assignments is invalid."})

        computed = _compute_commitment(sealed_assignments)
        if not hmac.compare_digest(computed, commitment_hash.strip().lower()):
            return _resp(400, {"error": "Shuffle seal fingerprint mismatch. Please try again."})

        for m in members:
            m["sealedChild"] = sealed_assignments[m["id"]]
            m["sealedSentTasks"] = None

        room["taskBox"] = []
        room["santaWall"] = []
        room["drawRound"] = int(room.get("drawRound") or 0) + 1
        room["shuffledAt"] = _now_iso()
        room["commitmentHash"] = computed
        _save_room(room_id, room)
        return _resp(200, {"ok": True, "room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)


def _send_task(room_id: str, body: dict[str, Any], client_ip: str) -> tuple[int, dict[str, Any]]:
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    task_id = body.get("taskId")
    envelope = body.get("envelope")
    complete_token_hash = body.get("completeTokenHash")
    sealed_sent_tasks = body.get("sealedSentTasks")

    if not isinstance(task_id, str) or not TASK_ID_RE.match(task_id):
        return _resp(400, {"error": "Invalid task ID."})
    if not _is_valid_base64(envelope, 128, 16384):
        return _resp(400, {"error": "Invalid encrypted task payload."})
    if not isinstance(complete_token_hash, str) or not HEX64_RE.match(complete_token_hash):
        return _resp(400, {"error": "Invalid task completion hash."})
    if not _is_valid_base64(sealed_sent_tasks, 100, 65536):
        return _resp(400, {"error": "Invalid encrypted sent-tasks list."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        member = _find_member(room, member_id)
        if not member or not member.get("registered"):
            return _resp(404, {"error": "Portal not set up yet."})

        ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
        if not ok:
            return err  # type: ignore[return-value]

        task_box = room.setdefault("taskBox", [])
        if len(task_box) >= MAX_TASKS_PER_ROOM:
            return _resp(400, {"error": "Task box is full for this circle."})
        if any(t["id"] == task_id for t in task_box):
            return _resp(409, {"error": "Duplicate task ID. Please try again."})

        # Insert anonymously at a random index — NO senderId, NO recipientId, NO timestamp
        edit_token_hash = body.get("editTokenHash")
        new_task: dict[str, Any] = {
            "id": task_id,
            "envelope": envelope,
            "completeTokenHash": complete_token_hash.lower(),
            "done": False,
            "edited": False,
            "replyCiphertext": None,
        }
        if isinstance(edit_token_hash, str) and HEX64_RE.match(edit_token_hash):
            new_task["editTokenHash"] = edit_token_hash.lower()
        insert_idx = secrets.randbelow(len(task_box) + 1)
        task_box.insert(insert_idx, new_task)

        # Save mom's private encrypted copy of tasks she sent
        member["sealedSentTasks"] = sealed_sent_tasks

        # Optionally mirror task onto the shared Santa Wall (sender stays secret)
        if body.get("shareToWall"):
            wall_text = _sanitize_text(body.get("wallText"), MAX_WALL_TEXT_LEN)
            wall_day = _sanitize_text(body.get("wallDayLabel"), MAX_LABEL_LEN)
            wall_target = _sanitize_text(body.get("wallTargetName"), MAX_NAME_LEN)
            if wall_text:
                wall = room.setdefault("santaWall", [])
                if len(wall) < MAX_WALL_ITEMS and not any(w["id"] == task_id for w in wall):
                    wall_item = {
                        "id": task_id,
                        "text": wall_text,
                        "dayLabel": wall_day,
                        "targetName": wall_target,
                        "isTask": True,
                        "done": False,
                        "replyNote": "",
                        "reactions": {"cheer": 0, "laugh": 0, "fire": 0},
                    }
                    # Random insert index — no senderId or timestamp
                    wall.insert(secrets.randbelow(len(wall) + 1), wall_item)

        _save_room(room_id, room)
        return _resp(
            201,
            {
                "ok": True,
                "room": _public_room(room),
                "taskBox": _public_task_box(room),
                "sealedSentTasks": member["sealedSentTasks"],
            },
        )
    finally:
        _release_room_lock(room_id, lock_token)


def _edit_task(
    room_id: str,
    task_id: str,
    body: dict[str, Any],
    client_ip: str,
) -> tuple[int, dict[str, Any]]:
    """
    Edit a pending secret task. New tasks verify possession of `editToken`
    against `editTokenHash` so only the Chris Mom who created the task can
    change it — without storing `senderId` on the task.
    """
    if not TASK_ID_RE.match(task_id):
        return _resp(400, {"error": "Invalid task ID."})

    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    envelope = body.get("envelope")
    sealed_sent_tasks = body.get("sealedSentTasks")
    if not _is_valid_base64(envelope, 128, 16384):
        return _resp(400, {"error": "Invalid encrypted task payload."})
    if not _is_valid_base64(sealed_sent_tasks, 100, 65536):
        return _resp(400, {"error": "Invalid encrypted sent-tasks list."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        member = _find_member(room, member_id)
        if not member or not member.get("registered"):
            return _resp(404, {"error": "Portal not set up yet."})

        ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
        if not ok:
            return err  # type: ignore[return-value]

        target = next((t for t in (room.get("taskBox") or []) if t["id"] == task_id), None)
        if not target:
            return _resp(404, {"error": "Task not found."})
        if target.get("done"):
            return _resp(409, {"error": "This task is already completed and cannot be edited."})

        expected_edit_hash = target.get("editTokenHash")
        if expected_edit_hash:
            edit_token = body.get("editToken")
            if not isinstance(edit_token, str) or not (12 <= len(edit_token) <= 128):
                return _resp(403, {"error": "Only the sender can edit this task."})
            cand_hash = hashlib.sha256(edit_token.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(cand_hash, expected_edit_hash):
                return _resp(403, {"error": "Only the sender can edit this task."})
        else:
            new_edit_hash = body.get("editTokenHash")
            if isinstance(new_edit_hash, str) and HEX64_RE.match(new_edit_hash):
                target["editTokenHash"] = new_edit_hash.lower()

        new_complete_hash = body.get("completeTokenHash")
        if isinstance(new_complete_hash, str) and HEX64_RE.match(new_complete_hash):
            target["completeTokenHash"] = new_complete_hash.lower()

        target["envelope"] = envelope
        target["edited"] = True
        member["sealedSentTasks"] = sealed_sent_tasks

        # Sync matching Santa Wall card if present
        wall_text = _sanitize_text(body.get("wallText"), MAX_WALL_TEXT_LEN)
        wall_day = _sanitize_text(body.get("wallDayLabel"), MAX_LABEL_LEN)
        for w in room.get("santaWall") or []:
            if w["id"] == task_id:
                if wall_text:
                    w["text"] = wall_text
                if "wallDayLabel" in body:
                    w["dayLabel"] = wall_day
                w["edited"] = True
                break

        _save_room(room_id, room)
        return _resp(
            200,
            {
                "ok": True,
                "room": _public_room(room),
                "taskBox": _public_task_box(room),
                "sealedSentTasks": member["sealedSentTasks"],
            },
        )
    finally:
        _release_room_lock(room_id, lock_token)


def _complete_task(
    room_id: str,
    task_id: str,
    body: dict[str, Any],
    client_ip: str,
) -> tuple[int, dict[str, Any]]:
    if not TASK_ID_RE.match(task_id):
        return _resp(400, {"error": "Invalid task ID."})

    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    complete_token = body.get("completeToken")
    reply_ciphertext = body.get("replyCiphertext")

    if not isinstance(complete_token, str) or not (12 <= len(complete_token) <= 128):
        return _resp(400, {"error": "Missing task verification token."})
    if not _is_valid_base64(reply_ciphertext, 20, 8192):
        return _resp(400, {"error": "Invalid encrypted reply note."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        member = _find_member(room, member_id)
        if not member or not member.get("registered"):
            return _resp(404, {"error": "Portal not set up yet."})

        ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
        if not ok:
            return err  # type: ignore[return-value]

        target = None
        for t in room.get("taskBox") or []:
            if t["id"] == task_id:
                target = t
                break
        if not target:
            return _resp(404, {"error": "Task not found."})

        candidate_hash = hashlib.sha256(complete_token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(candidate_hash, target["completeTokenHash"]):
            return _resp(403, {"error": "You cannot update this task."})

        # Never attach member_id to target — stays completely anonymous
        target["done"] = True
        target["replyCiphertext"] = reply_ciphertext

        # Sync Done status on the anonymous Santa Wall if this task is posted there
        for w in room.get("santaWall") or []:
            if w["id"] == task_id:
                w["done"] = True
                if body.get("shareReplyToWall"):
                    pub_note = _sanitize_text(body.get("publicReplyNote"), 160)
                    if pub_note:
                        w["replyNote"] = pub_note
                break

        _save_room(room_id, room)
        return _resp(
            200,
            {
                "ok": True,
                "room": _public_room(room),
                "taskBox": _public_task_box(room),
            },
        )
    finally:
        _release_room_lock(room_id, lock_token)


def _post_wall_item(
    room_id: str, body: dict[str, Any], client_ip: str
) -> tuple[int, dict[str, Any]]:
    """
    Post an anonymous task or holiday message onto the shared Santa Wall.
    Requires portal authentication so only cousins can post, but NEVER stores
    senderId, recipientId, or timestamp on the wall item.
    """
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    text = _sanitize_text(body.get("text"), MAX_WALL_TEXT_LEN)
    if not text:
        return _resp(400, {"error": "Write something to post on the Santa Wall."})

    day_label = _sanitize_text(body.get("dayLabel"), MAX_LABEL_LEN)
    target_name = _sanitize_text(body.get("targetName"), MAX_NAME_LEN)
    raw_task_id = body.get("taskId")
    if raw_task_id is not None and raw_task_id != "":
        if not isinstance(raw_task_id, str) or not TASK_ID_RE.match(raw_task_id):
            return _resp(400, {"error": "Invalid task ID."})
        item_id = raw_task_id
        is_task = True
    else:
        item_id = f"w_{secrets.token_hex(6)}"
        is_task = bool(body.get("isTask", False))

    done = bool(body.get("done", False))
    reply_note = _sanitize_text(body.get("replyNote"), 160) if done else ""

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        member = _find_member(room, member_id)
        if not member or not member.get("registered"):
            return _resp(404, {"error": "Portal not set up yet."})

        ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
        if not ok:
            return err  # type: ignore[return-value]

        wall = room.setdefault("santaWall", [])
        if any(w["id"] == item_id for w in wall):
            return _resp(409, {"error": "This task is already on the Santa Wall!"})
        if len(wall) >= MAX_WALL_ITEMS:
            return _resp(400, {"error": "The Santa Wall is full for this circle."})

        wall_item = {
            "id": item_id,
            "text": text,
            "dayLabel": day_label,
            "targetName": target_name,
            "isTask": is_task,
            "done": done,
            "replyNote": reply_note,
            "reactions": {"cheer": 0, "laugh": 0, "fire": 0},
        }
        # Insert at a random index — Chris Mom (senderId) & timestamp never stored
        wall.insert(secrets.randbelow(len(wall) + 1), wall_item)
        _save_room(room_id, room)
        return _resp(201, {"ok": True, "room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)


def _react_wall_item(
    room_id: str, wall_id: str, body: dict[str, Any], client_ip: str
) -> tuple[int, dict[str, Any]]:
    if not TASK_ID_RE.match(wall_id):
        return _resp(400, {"error": "Invalid wall post ID."})
    reaction = body.get("reaction")
    if reaction not in WALL_REACTIONS:
        return _resp(400, {"error": "Invalid reaction."})

    rl_bucket = f"wreact:{room_id}:{client_ip}"
    if not _check_rate_limit(rl_bucket, 80, 60):
        return _resp(429, {"error": "Too many taps at once. Slow down a bit!"})
    _record_rate_hit(rl_bucket, 60)

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Busy, try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        target = next((w for w in (room.get("santaWall") or []) if w["id"] == wall_id), None)
        if not target:
            return _resp(404, {"error": "Wall post not found."})
        rx = target.setdefault("reactions", {"cheer": 0, "laugh": 0, "fire": 0})
        rx[reaction] = min(int(rx.get(reaction, 0)) + 1, 9999)
        _save_room(room_id, room)
        return _resp(200, {"ok": True, "room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)


def _unlock_member(
    room_id: str, body: dict[str, Any], client_ip: str
) -> tuple[int, dict[str, Any]]:
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    host_bucket = f"host:{room_id}:{client_ip}"
    if not _check_rate_limit(host_bucket, RATE_LIMIT_MAX_FAILS):
        return _resp(429, {"error": "Too many invalid host code attempts. Wait 5 minutes."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        if not _verify_host(room, body.get("hostCode")):
            _record_rate_hit(host_bucket)
            return _resp(403, {"error": "Invalid Host Control Code."})

        member = _find_member(room, member_id)
        if not member:
            return _resp(404, {"error": "Member not found."})

        member["registered"] = False
        member["registeredAt"] = None
        member["avatar"] = None
        member["salt"] = None
        member["publicKey"] = None
        member["serverSalt"] = None
        member["authVerifier"] = None
        member["wrappedPrivateKey"] = None
        member["sealedChild"] = None
        member["sealedSentTasks"] = None
        _save_room(room_id, room)
        return _resp(200, {"room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)


def _update_avatar(room_id: str, body: dict[str, Any], client_ip: str) -> tuple[int, dict[str, Any]]:
    member_id = body.get("memberId")
    if not isinstance(member_id, str) or not MEMBER_ID_RE.match(member_id):
        return _resp(400, {"error": "Invalid member selection."})

    avatar_ok, avatar_val = _validate_avatar(body.get("avatar"))
    if not avatar_ok:
        return _resp(400, {"error": "Profile photo is invalid or too large. Please pick another image."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        member = _find_member(room, member_id)
        if not member or not member.get("registered"):
            return _resp(404, {"error": "Portal not set up yet."})

        ok, err = _check_auth_with_limit(room_id, member, body.get("authKey"), client_ip)
        if not ok:
            return err  # type: ignore[return-value]

        member["avatar"] = avatar_val
        _save_room(room_id, room)
        return _resp(200, {"ok": True, "room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)


def _reset_room(
    room_id: str, body: dict[str, Any], client_ip: str
) -> tuple[int, dict[str, Any]]:
    host_bucket = f"host:{room_id}:{client_ip}"
    if not _check_rate_limit(host_bucket, RATE_LIMIT_MAX_FAILS):
        return _resp(429, {"error": "Too many invalid host code attempts. Wait 5 minutes."})

    lock_token = secrets.token_hex(8)
    if not _acquire_room_lock(room_id, lock_token):
        return _resp(409, {"error": "Circle busy. Please try again."})
    try:
        room = _load_room(room_id)
        if not room:
            return _resp(404, {"error": "Circle not found."})
        if not _verify_host(room, body.get("hostCode")):
            _record_rate_hit(host_bucket)
            return _resp(403, {"error": "Invalid Host Control Code."})

        for m in room["members"]:
            m["registered"] = False
            m["registeredAt"] = None
            m["avatar"] = None
            m["salt"] = None
            m["publicKey"] = None
            m["serverSalt"] = None
            m["authVerifier"] = None
            m["wrappedPrivateKey"] = None
            m["sealedChild"] = None
            m["sealedSentTasks"] = None

        room["taskBox"] = []
        room["santaWall"] = []
        room["drawRound"] = 0
        room["shuffledAt"] = None
        room["commitmentHash"] = None
        _save_room(room_id, room)
        return _resp(200, {"room": _public_room(room)})
    finally:
        _release_room_lock(room_id, lock_token)
