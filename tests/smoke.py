"""Smoke test for wa-gateway, run inside the gateway image with a throwaway DB:
    docker compose run --rm -v "$PWD/tests:/tests" gateway python /tests/smoke.py
"""
import asyncio, hashlib, hmac, json, os, threading, time
os.environ.update(DB_PATH="/tmp/t.db", MEDIA_FILE="/tmp/media.json", MEDIA_DIR="/tmp/media", CLIENTS_FILE="/tmp/clients.json", CF_TEAM_DOMAIN="test.cloudflareaccess.com",
                  CF_AUD="aud1", PUBLIC_HOST="wa.test", WEBHOOK_HMAC_KEY="k", NOTIFY_BACKENDS="", ADMIN_TOKEN="a" * 40)
json.dump({"pid.access": {"name": "personal", "chats": "*"},
           "oid.access": {"name": "org", "chats": ["g1@g.us"]},
           "mid.access": {"name": "monitor", "chats": []}}, open("/tmp/clients.json", "w"))
json.dump({"skip_chats": {"noisy@g.us": "*", "g2@g.us": ["image"]}, "delay_seconds": [0, 0]},
          open("/tmp/media.json", "w"))
import sys; sys.path.insert(0, "/app")
import jwt, httpx2, uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
import app

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
class FakeJWKS:
    def get_signing_key_from_jwt(self, t): return type("K", (), {"key": key.public_key()})
app.jwks = FakeJWKS()
def tok(cid, aud="aud1"):
    return jwt.encode({"common_name": cid, "aud": aud, "iss": "https://test.cloudflareaccess.com",
                       "exp": int(time.time()) + 300}, key, algorithm="RS256")

async def noop(*a, **k): return None
app.resolve_chat_name = noop
app.kv_set("state", {"status": "ok", "detail": "", "since": time.time()})

srv = uvicorn.Server(uvicorn.Config(app.mcp.streamable_http_app(stateless_http=True, json_response=True,
      transport_security=app.TransportSecuritySettings(allowed_hosts=["wa.test"])), port=8099, log_level="error"))
threading.Thread(target=srv.run, daemon=True).start(); time.sleep(2)
H = httpx2.Client(base_url="http://127.0.0.1:8099", headers={"Host": "wa.test"})

def hook(ev, payload, sig=None):
    b = json.dumps({"event": ev, "session": "default", "payload": payload}).encode()
    s = sig or hmac.new(b"k", b, hashlib.sha512).hexdigest()
    return H.post("/webhook", content=b, headers={"x-webhook-hmac": s, "content-type": "application/json"}).status_code

def call(cid, tool, auth=None, **args):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
         "MCP-Protocol-Version": "2025-06-18"}
    if cid and cid.startswith("Bearer "): h["Authorization"] = cid   # a client the keeper set up
    elif cid: h["Cf-Access-Jwt-Assertion"] = tok(cid) if cid != "badaud" else tok("pid.access", aud="other")
    if auth: h["Authorization"] = auth
    r = H.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                        "params": {"name": tool, "arguments": args}})
    res = r.json().get("result", r.json())
    if res.get("isError"): return "ERROR: " + res["content"][0]["text"][:90]
    return res.get("structuredContent") or json.loads(res["content"][0]["text"])

ok = lambda c, m: print(("PASS " if c else "FAIL ") + m)
m = lambda i, frm, to, body, me=False, part=None: {"id": i, "from": frm, "to": to, "fromMe": me, "participant": part,
    "timestamp": int(time.time()), "body": body, "hasMedia": False, "_data": {"notifyName": "Dana", "type": "chat"}}

ok(hook("message.any", m("a", "x@c.us", "me@c.us", "hello"), sig="bad") == 401, "bad HMAC rejected")
ok(hook("message.any", m("1", "x@c.us", "me@c.us", "lunch tomorrow?")) == 200, "webhook accepted")
hook("message.any", m("2", "g1@g.us", "me@c.us", "work: deploy at five", part="y@c.us"))
hook("message.any", m("true_g2@g.us_3EB0AA11", "me@c.us", "g2@g.us", "family dinner", me=True))
hook("message.any", m("1", "x@c.us", "me@c.us", "lunch tomorrow?"))  # duplicate delivery
hook("message.any", m("s", "status@broadcast", "me@c.us", "story"))
ok(app.db.execute("select count(*) from messages").fetchone()[0] == 3, "dedupe + status@broadcast skipped")
hook("message.edited", {"id": "e", "body": "work: deploy at six", "editedMessageId": "2"})
hook("message.revoked", {"revokedMessageId": "3EB0AA11"})  # WEBJS: the bare key, often no "before"

ok(call(None, "list_chats").startswith("ERROR"), "no token -> refused")
ok(call("badaud", "list_chats").startswith("ERROR"), "wrong audience -> refused")
ok(call("zzz.access", "list_chats").startswith("ERROR"), "unknown client -> refused")
p = call("pid.access", "list_chats"); ok(len(p["chats"]) == 3, f"personal sees 3 chats")
o = call("oid.access", "list_chats"); ok([c["chat_id"] for c in o["chats"]] == ["g1@g.us"], "org sees only allowlisted chat")
ok(call("oid.access", "get_messages", chat_id="x@c.us")["messages"] == [], "org cannot read other chat by id")
ok(call("oid.access", "search_messages", query="lunch")["messages"] == [], "org search scoped")
ok(call("mid.access", "list_chats")["chats"] == [], "monitor sees no chats")
ok(call("mid.access", "get_status")["status"] == "ok", "monitor can read status")
s = call("pid.access", "search_messages", query="deploy six")["messages"]
ok(len(s) == 1 and s[0]["edited"] == 1, "edit updates body and FTS")
r = call("pid.access", "get_messages", chat_id="g2@g.us")["messages"][0]
ok(r["revoked"] == 1 and r["body"] is None and r["deleted"], "deleted message: text withheld by default")
r = call("pid.access", "get_messages", chat_id="g2@g.us", with_deleted=True)["messages"][0]
ok(r["body"] == "family dinner" and "deleted" not in r, "with_deleted shows the text")
ok(call("pid.access", "search_messages", query="dinner")["messages"] == [], "search skips deleted by default")
ok(len(call("pid.access", "search_messages", query="dinner", with_deleted=True)["messages"]) == 1,
   "search finds deleted with with_deleted")
ok(call("pid.access", "search_messages", query='lunch" OR "x')["messages"] == [], "FTS syntax is escaped")

n1 = call("pid.access", "get_new_messages"); n2 = call("pid.access", "get_new_messages")
ok(len(n1["messages"]) == 3 and n2["messages"] == [], "cursor: personal gets 3 then nothing")
hook("message.any", m("4", "g1@g.us", "me@c.us", "standup moved", part="y@c.us"))
o1 = call("oid.access", "get_new_messages")
ok([x["body"] for x in o1["messages"]] == ["work: deploy at six", "standup moved"], "cursor: org gets only its chat")
ok([x["id"] for x in call("pid.access", "get_new_messages")["messages"]] == ["4"], "cursor: personal resumes after restart point")

app.kv_set("state", {"status": "needs_human", "detail": "logged out", "since": time.time()})
ok("warning" in call("pid.access", "list_chats"), "status banner shown when unhealthy")

try: asyncio.run(app.waha("POST", "/api/sendText", json={})); ok(False, "guard")
except PermissionError: ok(True, "guard blocks sendText")
for path in ["/api/default/presence", "/api/sendSeen", "/api/default/chats/x/messages/read"]:
    try: app.guard("POST", path); ok(False, f"guard {path}")
    except PermissionError: pass
ok(app.kv_get("guard_blocks") == 4, "guard counts blocks")
r = H.post("/mcp", headers={"Host": "evil.example", "Content-Type": "application/json",
           "Accept": "application/json, text/event-stream"}, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
ok(r.status_code in (400, 403, 421), f"foreign Host header rejected ({r.status_code})")

# --- media -------------------------------------------------------------------
import base64
from cryptography.hazmat.primitives import hashes as _hashes, padding as _sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher as _Cipher, algorithms as _algorithms, modes as _modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")

def encrypt_wa(plain: bytes, kind: str, mk: bytes = b"\x11" * 32):
    expanded = _HKDF(algorithm=_hashes.SHA256(), length=112, salt=b"\x00" * 32,
                     info=app.media_key_info(kind)).derive(mk)
    iv, ck, mac_key = expanded[:16], expanded[16:48], expanded[48:80]
    padder = _sym_padding.PKCS7(128).padder()
    padded = padder.update(plain) + padder.finalize()
    enc_fn = _Cipher(_algorithms.AES(ck), _modes.CBC(iv)).encryptor()
    ct = enc_fn.update(padded) + enc_fn.finalize()
    mac = hmac.new(mac_key, iv + ct, hashlib.sha256).digest()[:10]
    blob = ct + mac
    return blob, {
        "mediaKey": base64.b64encode(mk).decode(),
        "encFilehash": base64.b64encode(hashlib.sha256(blob).digest()).decode(),
        "filehash": base64.b64encode(hashlib.sha256(plain).digest()).decode(),
    }

PNG_ENC, PNG_META = encrypt_wa(PNG, "image", b"\x11" * 32)
PTT_ENC, PTT_META = encrypt_wa(b"OggS voice", "ptt", b"\x22" * 32)
cdn_blobs = {"/v/t62/p.enc": PNG_ENC, "/v/t62/v.enc": PTT_ENC}
seen = []
seen_params = []
async def fake_waha(method, path, raw=False, **kw):
    app.guard(method, path); seen.append(path); seen_params.append(kw.get("params"))
    mid = path.rsplit("/", 1)[1]
    spec = {
        "img1": ("/v/t62/p.enc", "image", "image/png", PNG_META),
        "img2": ("/v/t62/p.enc", "image", "image/png", PNG_META),
        "ptt1": ("/v/t62/v.enc", "ptt", "audio/ogg; codecs=opus", PTT_META),
        "old1": ("/v/t62/p.enc", "image", "image/png", PNG_META),
        "img4": ("/v/t62/p.enc", "image", "image/png", PNG_META),
        "cdn404": ("/v/t62/missing.enc", "image", "image/png", PNG_META),
        "cdnslow": ("/v/t62/slow.enc", "ptt", "audio/ogg; codecs=opus", PTT_META),
    }.get(mid)
    if not spec: return {"media": {"url": None, "error": "media expired"}, "_data": {}}
    dp, kind, mime, meta = spec
    return {"media": {"url": None, "mimetype": mime},
            "_data": {"type": kind, "mimetype": mime, "directPath": dp, **meta}}
async def fake_cdn(direct_path):
    if direct_path == "/v/t62/missing.enc":
        raise LookupError("media expired on WhatsApp CDN (HTTP 404)")
    if direct_path == "/v/t62/slow.enc":
        raise httpx2.ReadTimeout("cdn timed out")
    return cdn_blobs[direct_path]
app.waha = fake_waha
real_cdn_get = app.cdn_get
app.cdn_get = fake_cdn
app.kv_set("state", {"status": "ok", "detail": "", "since": time.time()})
def mm(i, chat, kind, mime, **d):
    x = m(i, chat, "me@c.us", "caption " + i); x["hasMedia"] = True
    x["_data"] = {"notifyName": "Dana", "type": kind, "mimetype": mime, **d}; return x
hook("message.any", mm("img1", "x@c.us", "image", "image/png", size=70, width=1, height=1))
hook("message.any", mm("img2", "g1@g.us", "image", "image/png", isForwarded=True, forwardingScore=5))
hook("message.any", mm("ptt1", "x@c.us", "ptt", "audio/ogg; codecs=opus", duration="7"))
hook("message.any", mm("vid1", "x@c.us", "video", "video/mp4"))
hook("message.any", mm("big1", "x@c.us", "image", "image/png", size=30 * 2**20))
hook("message.any", mm("skip1", "noisy@g.us", "ptt", "audio/ogg"))
hook("message.any", mm("img3", "g2@g.us", "image", "image/png"))
hook("message.any", mm("ptt2", "g2@g.us", "ptt", "audio/ogg"))
hook("message.any", mm("vo1", "x@c.us", "image", "image/jpeg", isViewOnce=True))
hook("message.any", mm("gone1", "x@c.us", "document", "application/pdf"))
hook("message.any", {**mm("mine1", "me@c.us", "image", "image/png"), "to": "g1@g.us", "fromMe": True})
st = dict(app.db.execute("select msg_id, status from media").fetchall())
ok(st == {"img1": "waiting", "img2": "waiting", "ptt1": "waiting", "vid1": "on_demand", "big1": "on_demand",
          "skip1": "on_demand", "img3": "on_demand", "ptt2": "waiting", "vo1": "skipped", "gone1": "waiting",
          "mine1": "waiting"},
   f"auto rules: types, size, skip_chats (all and per type), view-once, own media ({st})")
for i in ("img1", "img2", "ptt1", "gone1"): asyncio.run(app.save_media(i))
r = app.db.execute("select * from media where msg_id='img1'").fetchone()
ok(r["status"] == "saved" and os.path.exists(f"/tmp/media/{r['path']}"), "image saved under its checksum")
ok(app.db.execute("select count(distinct path) from media where msg_id in ('img1','img2')").fetchone()[0] == 1,
   "forwarded copy stored once")
ok(app.db.execute("select duration from media where msg_id='ptt1'").fetchone()[0] == 7.0, "voice note duration kept")
ok(app.db.execute("select status from media where msg_id='gone1'").fetchone()[0] == "expired", "expired media marked")
ok(all((p or {}).get("downloadMedia") == "false" for p in seen_params), "save_media never asks WAHA/Chrome to downloadMedia=true")
# --- direct CDN decrypt security & edge checks ---
try: app.decrypt_media(PNG_ENC[:-1] + bytes([PNG_ENC[-1] ^ 1]), PNG_META["mediaKey"], "image"); ok(False, "tampered MAC")
except ValueError as e: ok("MAC" in str(e), "decrypt_media rejects tampered MAC")
try: app.decrypt_media(PNG_ENC, PNG_META["mediaKey"], "image", enc_filehash="bad=="); ok(False, "bad enc hash")
except ValueError as e: ok("encrypted" in str(e), "decrypt_media rejects encFilehash mismatch")
try: app.decrypt_media(PNG_ENC, PNG_META["mediaKey"], "image", filehash="bad=="); ok(False, "bad plain hash")
except ValueError as e: ok("decrypted" in str(e), "decrypt_media rejects filehash mismatch")
bad_ok = True
for bad_dp in ["//evil.example/x", "https://evil.example/x", "/v/t62/a b", "/v/t62/\n", "@evil.example/x", ""]:
    try:
        asyncio.run(real_cdn_get(bad_dp))
        bad_ok = False
    except ValueError:
        pass
ok(bad_ok, "cdn_get rejects invalid or SSRF directPath values")
hook("message.any", mm("cdn404", "x@c.us", "image", "image/png"))
asyncio.run(app.save_media("cdn404"))
ok(app.db.execute("select status from media where msg_id='cdn404'").fetchone()[0] == "expired"
   and app.auto_paused() is None, "CDN 404 marks expired without pausing auto-downloads")
hook("message.any", mm("cdnslow", "x@c.us", "ptt", "audio/ogg; codecs=opus"))
async def run_cdnslow(): await app.save_media("cdnslow")
asyncio.run(run_cdnslow())
r_cs = app.db.execute("select status, attempts from media where msg_id='cdnslow'").fetchone()
ok(r_cs["status"] == "waiting" and r_cs["attempts"] == 1 and app.auto_paused() is None,
   "CDN timeout retries without pausing WAHA")
def raw(cid, tool, **args):
    h = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
         "MCP-Protocol-Version": "2025-06-18", "Cf-Access-Jwt-Assertion": tok(cid)}
    return H.post("/mcp", headers=h, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                  "params": {"name": tool, "arguments": args}}).json()["result"]
g = raw("pid.access", "get_media", message_id="img1")["content"]
ok([c["type"] for c in g] == ["text", "image"] and json.loads(g[0]["text"])["forwarded"] == 0, "get_media returns details + image")
ok("error" in raw("oid.access", "get_media", message_id="img1")["content"][0]["text"], "get_media scoped to client's chats")
n = len(seen); v = raw("pid.access", "request_media", message_id="vid1")["content"]
ok(json.loads(v[0]["text"])["status"] == "expired" and len(seen) == n + 1, "request_media tries an on-demand file")
hook("message.any", {**m("old1", "x@c.us", "me@c.us", ""), "hasMedia": True, "_data": {"type": "image"}})
app.db.execute("delete from media where msg_id='old1'")  # as if it arrived before media saving existed
o = raw("pid.access", "request_media", message_id="old1")["content"]
ok([c["type"] for c in o] == ["text", "image"], "request_media fetches media that predates the feature")
l = call("pid.access", "list_media", type="image", status="saved")["media"]
ok({x["msg_id"] for x in l} == {"img1", "img2", "old1"} and "path" not in l[0], "list_media filters, hides paths")
gm = call("pid.access", "get_messages", chat_id="x@c.us")["messages"]
ok(any(x["id"] == "ptt1" and x["media"] == "saved" and x["duration"] == 7.0 for x in gm), "messages show media status")
for path in ["/api/default/chats/x@c.us/messages/abc", "/api/files/default/f.oga"]: app.guard("GET", path)
for meth, path in [("POST", "/api/default/chats/x@c.us/messages/abc"), ("GET", "/api/default/chats/x/messages"),
                   ("DELETE", "/api/default/chats/x@c.us/messages/abc")]:
    try: app.guard(meth, path); ok(False, f"guard {meth} {path}")
    except PermissionError: pass
ok(True, "guard: only GET of one message and its file are new")
ok(app.db.execute("select delete_after from media where msg_id='img2'").fetchone()[0] is None,
   "saved files are kept forever by default")
app.db.execute("update media set delete_after=0 where msg_id='img1'"); app.cleanup_media()
p = app.db.execute("select path from media where msg_id='img2'").fetchone()[0]
ok(os.path.exists(f"/tmp/media/{p}"), "cleanup keeps a file another message still uses")

# --- transcripts (katzran) ----------------------------------------------------
kz = {"posted": 0, "polls": 0}
async def fake_katzran(method, path, **kw):
    if method == "POST":
        kz["posted"] += 1; return {"id": "j1", "status": "queued"}
    if method == "DELETE": return None
    kz["polls"] += 1
    if kz["polls"] < 2: return {"id": "j1", "status": "working"}
    return {"id": "j1", "status": "done", "seconds": 4.2, "segments": [
        {"start": 0.0, "end": 9.5, "lang": "he", "model": "he", "text": "נפגשים מחר בשמונה"},
        {"start": 61.0, "end": 70.0, "lang": "ru", "model": "general", "text": "встреча завтра",
         "alt": {"lang": "he", "model": "he", "text": "בסטרצ'ה"}}]}
async def no_sleep(s): pass
app.katzran = fake_katzran
app.KATZRAN["base_url"] = "http://katzran:9000"
sha = app.db.execute("select sha256 from media where msg_id='ptt1'").fetchone()[0]
app.want_transcript("ptt", sha, 7.0)
ok(app.db.execute("select status from transcripts where sha256=?", (sha,)).fetchone()[0] == "waiting",
   "saved voice note queued for a transcript")
app.want_transcript("ptt", "longsha", 3600)
ok(app.db.execute("select status from transcripts where sha256='longsha'").fetchone()[0] == "on_demand",
   "voice note over transcribe_max_minutes waits for a request")
real_sleep = asyncio.sleep; app.asyncio.sleep = no_sleep
asyncio.run(app.transcribe(sha)); app.asyncio.sleep = real_sleep
t = app.db.execute("select * from transcripts where sha256=?", (sha,)).fetchone()
ok(t["status"] == "done" and t["languages"] == "he,ru" and "[ru 1:01] встреча завтра" in t["text"]
   and "(or, read as he: בסטרצ'ה)" in t["text"], "transcript stored with language lines and the alt reading")
gm = call("pid.access", "get_messages", chat_id="x@c.us")["messages"]
ok(any(x["id"] == "ptt1" and "נפגשים מחר" in (x["transcript"] or "") for x in gm), "messages show the transcript")
s = call("pid.access", "search_messages", query="встреча")["messages"]
ok([x["id"] for x in s] == ["ptt1"], "search finds words inside transcripts")
ok(call("oid.access", "search_messages", query="встреча")["messages"] == [], "transcript search stays scoped")
g = raw("pid.access", "get_media", message_id="ptt1")["content"]
ok(len(g) == 2 and "[he 0:00]" in g[1]["text"], "get_media returns the voice note's transcript")
async def down(method, path, **kw): raise app.httpx2.ConnectError("katzran unreachable")
app.katzran = down; app.transcripts_q = asyncio.Queue()
app.db.execute("update transcripts set status='waiting' where sha256='longsha'")
app.db.execute("update media set sha256='longsha', status='saved', path=(select path from media where msg_id='ptt1') where msg_id='ptt2'")
async def once(): await app.transcribe("longsha")
asyncio.run(once())
t = app.db.execute("select status, attempts from transcripts where sha256='longsha'").fetchone()
ok(t["status"] == "waiting" and t["attempts"] == 1, "katzran down: transcript retried later, not lost")
asyncio.run(once())
t = app.db.execute("select status, attempts from transcripts where sha256='longsha'").fetchone()
ok(t["status"] == "failed" and t["attempts"] == 2, "katzran down twice: transcript failed, no more tries")

# --- files as they are (get_file) ------------------------------------------------
import base64
gf = raw("pid.access", "get_file", message_id="img2")["content"]
res = gf[1]["resource"] if len(gf) == 2 and gf[1]["type"] == "resource" else {}
ok(base64.b64decode(res.get("blob", "")) == PNG and res.get("mimeType") == "image/png"
   and json.loads(gf[0]["text"])["filename"].startswith("Dana ") and res["uri"].endswith(".png"),
   "get_file: the original file as an embedded resource, with a readable name")
ok("error" in raw("pid.access", "get_file", message_id="vid1")["content"][0]["text"], "get_file: not saved, says to request_media")
ok("error" in raw("oid.access", "get_file", message_id="ptt1")["content"][0]["text"], "get_file: scoped to client's chats")

# --- a recording sent as a document is transcribed on request ---------------------------
app.katzran = fake_katzran; app.transcripts_q = asyncio.Queue()
hook("message.any", mm("doc1", "x@c.us", "document", "audio/mp4", filename="meeting.m4a"))
app.db.execute("update media set status='saved', sha256='docsha', path=(select path from media where msg_id='ptt1') where msg_id='doc1'")
raw("pid.access", "request_media", message_id="doc1")
ok(app.db.execute("select status from transcripts where sha256='docsha'").fetchone()[0] == "waiting",
   "request_media transcribes audio sent as a document")
hook("message.any", mm("doc2", "x@c.us", "document", "application/zip"))
app.db.execute("update media set status='saved', sha256='zipsha', path=(select path from media where msg_id='img2') where msg_id='doc2'")
raw("pid.access", "request_media", message_id="doc2")
ok(app.db.execute("select count(*) from transcripts where sha256='zipsha'").fetchone()[0] == 0,
   "other documents get no transcript")

# --- a download that times out is parked, not retried (it can hang WhatsApp Web) ----------
async def slow_waha(method, path, raw=False, **kw):
    raise httpx2.ReadTimeout("timed out")
app.waha = slow_waha
hook("message.any", mm("slow1", "x@c.us", "ptt", "audio/ogg; codecs=opus"))
asyncio.run(app.save_media("slow1"))
r = app.db.execute("select status, reason from media where msg_id='slow1'").fetchone()
ok(r["status"] == "on_demand" and "timed out" in r["reason"], "timed-out download parked for request_media, no retry")
ok(app.auto_paused() is not None, "a timed-out automatic download pauses automatic saving")
app.waha = fake_waha
hook("message.any", mm("img4", "x@c.us", "image", "image/png"))
r = app.db.execute("select status, reason from media where msg_id='img4'").fetchone()
ok(r["status"] == "on_demand" and "paused" in r["reason"], "while paused, new media waits for request_media")
app.db.execute("update media set status='waiting' where msg_id='img4'"); asyncio.run(app.save_media("img4"))
ok(app.db.execute("select status from media where msg_id='img4'").fetchone()[0] == "on_demand",
   "while paused, an already queued download is not tried")
note = call("pid.access", "list_chats").get("media_saving", "")
ok("paused" in note and "paused" in call("pid.access", "get_status")["media_saving"],
   "every response tells the bots downloads are paused")
refused = call("pid.access", "request_media", message_id="img4")
ok("unavailable" in refused.get("error", ""), "request_media refuses while downloads are paused")
app.kv_set("media_pause", {"until": time.time() - 1, "since": time.time() - 7200, "reason": "test"})
ok(app.auto_paused() is None, "the pause ends by itself after pause_hours")
o = raw("pid.access", "request_media", message_id="img4")
ok(app.auto_paused() is None and "media_saving" not in call("pid.access", "list_chats")
   and call("pid.access", "get_status")["media_saving"] == "automatic", "a saved file works after pause ends")
hook("message.any", mm("img5", "x@c.us", "image", "image/png"))
ok(app.db.execute("select status from media where msg_id='img5'").fetchone()[0] == "waiting", "after resuming, media is saved again")
app.waha = slow_waha
hook("message.any", mm("slow2", "x@c.us", "video", "video/mp4"))
call("pid.access", "request_media", message_id="slow2")
ok(app.auto_paused() is not None, "a timed-out request_media also pauses downloads")
app.waha = fake_waha
app.kv_set("media_pause", None)

check_session_real = app.check_session
# --- WAHA restart loop: many session.status events in a short time ask for a waha restart ---
checks = []
async def no_check(): checks.append(1)
app.check_session = no_check
app.kv_set("state", {"status": "ok", "detail": "", "since": time.time()})
for _ in range(app.LOOP_EVENTS - 1): hook("session.status", {"status": "STARTING"})
time.sleep(0.5)
ok(app.state()["status"] == "ok" and len(checks) == app.LOOP_EVENTS - 1, "a few session changes: normal checks")
hook("session.status", {"status": "FAILED"}); time.sleep(0.5)
ok(app.state()["status"] == "needs_human" and "restart the waha container" in app.state()["detail"],
   "WAHA restart loop detected: asks for a waha restart")
hook("session.status", {"status": "WORKING"}); time.sleep(0.5)
ok(not app.status_events and len(checks) == app.LOOP_EVENTS, "WORKING clears the loop count and checks again")

# --- admin, for a keeper (tachles v2): token clients, chat list, pairing ---
A, T = {"Authorization": "Bearer " + "a" * 40}, "t" * 40
ok(H.get("/admin/status").status_code == 404, "admin without the admin token -> 404")
ok(H.get("/admin/status", headers={"Authorization": "Bearer wrong"}).status_code == 404, "admin with a wrong token -> 404")
ok("status" in H.get("/admin/status", headers=A).json(), "admin status")
ok({c["id"] for c in H.get("/admin/chats", headers=A).json()} >= {"x@c.us", "g1@g.us", "g2@g.us"}, "admin lists every chat")
ok(H.put("/admin/clients/finance", headers=A, json={"token": T, "chats": ["g1@g.us"]}).status_code == 200, "client set")
ok(H.put("/admin/clients/bad", headers=A, json={"token": "short", "chats": []}).status_code == 400, "short token refused")
ok(H.put("/admin/clients/bad", headers=A, json={"token": T, "chats": "g1@g.us"}).status_code == 400, "chats must be a list or *")
f = call("Bearer " + T, "list_chats")
ok([c["chat_id"] for c in f["chats"]] == ["g1@g.us"], "token client sees only its chats")
ok(call("Bearer " + "u" * 40, "list_chats").startswith("ERROR"), "unknown token refused")
ok(call("Bearer " + "a" * 40, "list_chats").startswith("ERROR"), "the admin token is not a client")
H.delete("/admin/clients/finance", headers=A)
ok(call("Bearer " + T, "list_chats").startswith("ERROR"), "stop sharing revokes at once")
ok(not str(call("pid.access", "list_chats", auth="Basic xyz")).startswith("ERROR"), "a Cloudflare client still works with another Authorization header")
H.put("/admin/clients/personal", headers=A, json={"token": T, "chats": "*"})
before = app.db.execute("SELECT seq FROM cursors WHERE client='personal'").fetchone()
ok(not str(call("Bearer " + T, "get_new_messages")).startswith("ERROR"), "a token client reads new messages")
ok(app.db.execute("SELECT seq FROM cursors WHERE client='personal'").fetchone() == before and
   app.db.execute("SELECT 1 FROM cursors WHERE client='token:personal'").fetchone(),
   "a token client named like a Cloudflare client keeps its own cursor")
ok(H.put("/admin/clients/x", headers=A, json={"token": "a" * 40, "chats": []}).status_code == 400, "the admin token can't be a client token")
ok(H.put("/admin/clients/dup", headers=A, json={"token": T, "chats": []}).status_code == 400, "one token, one client")
H.delete("/admin/clients/personal", headers=A)
ok(call("badaud", "list_chats", auth="Bearer " + T).startswith("ERROR"), "a bad Cloudflare token never falls back to the bearer token")
async def unlinked(method, path, raw=False, **kw): return {"status": "STOPPED"}
app.waha = unlinked
app.request_code = lambda phone: (app.kv_set("pairing_until", time.time() + 600), app.kv_set("state", {"status": "pairing", "detail": "", "since": time.time()}), "ABCD1234")[2]   # like the real one
app.kv_set("state", {"status": "ok", "detail": "", "since": time.time()})
ok(H.post("/admin/pair", headers=A, json={"phone": "15551234567"}).status_code == 409, "no pairing over a live link")
app.kv_set("state", {"status": "needs_human", "detail": "logged out", "since": time.time()})
r = H.post("/admin/pair", headers=A, json={"phone": "+1 555 123 4567"})
ok(r.json()["code"] == "ABCD1234" and app.expected_phone() == "15551234567", "pair returns the code and keeps the phone")
ok(H.post("/admin/pair", headers=A, json={"phone": "12"}).status_code == 400, "bad phone refused")
app.request_code = lambda phone: "ZZZZ0000"
ok(H.post("/admin/pair", headers=A, json={"phone": "15551234567"}).json()["code"] == "ABCD1234", "a retry gets the same code")
app.kv_set("state", {"status": "needs_human", "detail": "logged out", "since": time.time()})
ok(H.post("/admin/pair", headers=A, json={"phone": "15551234567"}).json()["code"] == "ZZZZ0000", "logged out again within the minute: a new code")
app.kv_set("pair_code", {**app.kv_get("pair_code"), "at": time.time() - 61})
ok(H.post("/admin/pair", headers=A, json={"phone": "15551234567"}).json()["code"] == "ZZZZ0000", "a minute later: a new code")
app.kv_set("pair_code", {})   # past the retry window
async def linked(method, path, raw=False, **kw): return {"status": "WORKING"}
app.waha = linked
ok(H.post("/admin/pair", headers=A, json={"phone": "15551234567"}).status_code == 409, "no pairing while WAHA is still linked")
def fails(phone): raise RuntimeError("guard")
app.waha, app.request_code = unlinked, fails
ok(H.post("/admin/pair", headers=A, json={"phone": "15551234567"}).status_code == 502 and "pairing failed" in app.state()["detail"],
   "a failed pairing is a 502 and shows the real state")

# the owner's actions (keeper features): the assistant's token from the start, Status, Link with phone, Choose chats
ok([f["name"] for f in H.get("/admin/features", headers=A).json()["features"]] == ["status", "link"], "no assistant token: Status and Link only")
app.ASSISTANT, S = "s" * 40, "Bearer " + "s" * 40
app.set_assistant(app.assistant_chats())
ok([f["name"] for f in H.get("/admin/features", headers=A).json()["features"]] == ["status", "link", "chats"], "three actions")
ok({c["chat_id"] for c in call(S, "list_chats")["chats"]} >= {"x@c.us", "g1@g.us"}, "the assistant reads all chats at first")
app.kv_set("state", {"status": "needs_human", "detail": "logged out", "since": time.time()})
r = H.get("/admin/state", headers=A).json()["next"]
ok(r["text"] == "Not linked yet (logged out)." and r["action"]["name"] == "link", "Status, not linked: why, and on to linking")
app.kv_set("state", {"status": "needs_human", "detail": "no WhatsApp session yet: run `python app.py pair`", "since": time.time()})
ok(H.get("/admin/state", headers=A).json()["next"]["text"] == "Not linked yet (no WhatsApp session yet).", "Status: no shell command shown to the owner")
app.kv_set("pair_code", {}); app.request_code = lambda phone: "LINK0001"
r = H.post("/admin/link", headers=A, json={"phone": "+15551234567"}).json()["next"]
ok("Enter: LINK0001" in r["text"] and r["action"]["name"] == "status", "Link with phone gives the code, then Status")
app.kv_set("state", {"status": "pairing", "detail": "pairing in progress", "since": time.time()}); app.kv_set("pairing_until", time.time() + 600)  # as request_code leaves it
r = H.get("/admin/state", headers=A).json()["next"]
ok("enter the code" in r["text"] and "action" not in r, "Status while a code is out: no new code asked for")
app.kv_set("pairing_until", 0)
ok("the code lapsed" in H.get("/admin/state", headers=A).json()["next"]["text"], "Status after the code lapsed: on to linking")
app.EXPECTED_PHONE = "15551234567"
ok("action" not in H.get("/admin/state", headers=A).json()["next"], "EXPECTED_PHONE set: no Link offered (it would be refused)")
app.EXPECTED_PHONE = ""
for body in ({}, {"phone": "12"}, {"phone": 15551234567}):
    r = H.post("/admin/link", headers=A, json=body).json()["next"]
    ok("didn't work" in r["text"] and r["action"]["name"] == "link", f"asked again: {body}")
app.kv_set("pair_code", {}); app.request_code = fails
r = H.post("/admin/link", headers=A, json={"phone": "15551234567"})
ok(r.status_code == 502 and "didn't answer" in r.json()["error"], "WhatsApp not answering: said in words")
app.kv_set("state", {"status": "ok", "detail": "", "since": time.time()})
app.kv_set("pair_code", {})  # past the quick-retry window
ok(H.post("/admin/link", headers=A, json={"phone": "15551234567"}).status_code == 409, "no linking over a live link")
ok("reads all chats" in H.get("/admin/state", headers=A).json()["next"]["text"], "Status, linked: what the assistant reads")
ok(all(c["on"] for c in H.get("/admin/chat-options", headers=A).json()), "all ticked at first")
ok(H.put("/admin/scope", headers=A, json={"chats": "g1@g.us"}).status_code == 400, "chats must be a list or *")
ok(H.put("/admin/scope", headers=A, json={"chats": ["g1@g.us", "gone@g.us"]}).json()["next"]["text"] == "Your assistant may read 2 chats.", "Choose chats")
ok([c["chat_id"] for c in call(S, "list_chats")["chats"]] == ["g1@g.us"], "the assistant reads only the chosen chats")
o = {c["id"]: c["on"] for c in H.get("/admin/chat-options", headers=A).json()}
ok(o["g1@g.us"] and o["gone@g.us"] and not o["x@c.us"], "the tick list: chosen ones ticked, a chosen one not seen yet kept")
app.set_assistant(app.assistant_chats())  # a restart keeps the owner's pick
ok([c["chat_id"] for c in call(S, "list_chats")["chats"]] == ["g1@g.us"], "a restart keeps the chosen chats")

# the watchdog stops a link to another number than the one /admin/pair was given
stops = []
async def linked_other(method, path, raw=False, **kw):
    if path.endswith("/stop"): stops.append(path)
    return {"status": "WORKING", "me": {"id": "19998887777@c.us"}}
app.waha = linked_other
app.check_session = check_session_real
asyncio.run(app.check_session())
ok(app.state()["status"] == "needs_human" and stops, "a link to another number than the paired one is stopped")
async def linked_ok(method, path, raw=False, **kw): return {"status": "WORKING", "me": {"id": app.expected_phone() + "@c.us"}}
app.waha = linked_ok
app.kv_set("state", {"status": "degraded", "detail": "", "since": time.time()})
ok(H.get("/admin/status", headers=A).json()["status"] == "ok", "admin status checks WAHA now, not the last minute's state")

# without ADMIN_TOKEN (existing deployments): no /admin, and token clients are ignored
H.put("/admin/clients/fin", headers=A, json={"token": T, "chats": "*"})
app.ADMIN_TOKEN = ""
ok(H.get("/admin/status", headers=A).status_code == 404, "no ADMIN_TOKEN: /admin is off")
ok(call("Bearer " + T, "list_chats").startswith("ERROR"), "no ADMIN_TOKEN: token clients are refused")
