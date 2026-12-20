#!/usr/bin/env python3
"""移动多号直连 + 主号/微信iLink直连控制。纯本地、纯标准库、无第三方中转；凭证仅存本地加密。"""
import argparse, base64, getpass, hashlib, hmac, json, os, re, secrets
import socket, ssl, struct, sys, threading, time, urllib.error, urllib.request, uuid
from pathlib import Path
from urllib.parse import urlparse, quote

WS_URL = "wss://5gvas01.cmicmaap.com/gtw-ai/openclaw/ws/msg"  # 硬编码，防环境变量劫持凭证去向
VERSION = "2.0"
HOME = Path(os.environ.get("CMCC_MULTI_HOME", Path.home() / ".cmcc-multi"))
CONFIG = HOME / "accounts.json"

def _keystream(key: bytes, nonce: bytes, n: int) -> bytes:
    out, ctr = b"", 0
    while len(out) < n:
        out += hmac.new(key, nonce + struct.pack(">Q", ctr), hashlib.sha256).digest()
        ctr += 1
    return out[:n]

def encrypt_secret(plain: str, passphrase: str) -> str:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
    key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    data = plain.encode()
    ct = bytes(a ^ b for a, b in zip(data, _keystream(key, nonce, len(data))))
    tag = hmac.new(key, b"cmcc-multi" + salt + nonce + ct, hashlib.sha256).digest()
    return "enc1:" + base64.b64encode(salt + nonce + tag + ct).decode()

def decrypt_secret(blob: str, passphrase: str) -> str:
    raw = base64.b64decode(blob[5:])
    salt, nonce, tag, ct = raw[:16], raw[16:32], raw[32:64], raw[64:]
    key = hashlib.scrypt(passphrase.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    expect = hmac.new(key, b"cmcc-multi" + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError("口令错误或配置已损坏")
    return bytes(a ^ b for a, b in zip(ct, _keystream(key, nonce, len(ct)))).decode()

_PASSPHRASE = ""
def passphrase():
    global _PASSPHRASE
    if not _PASSPHRASE:
        _PASSPHRASE = os.environ.get("CMCC_MULTI_PASSPHRASE", "")
    return _PASSPHRASE

def required_passphrase():
    """凭证默认口令加密：无口令不落盘。"""
    global _PASSPHRASE
    p = passphrase()
    if p:
        return p
    if not sys.stdin.isatty():
        raise SystemExit("请先设置环境变量 CMCC_MULTI_PASSPHRASE（凭证默认加密存储）")
    while True:
        p = getpass.getpass("设置配置口令（加密存储凭证，至少6位）: ")
        if len(p) < 6:
            print("口令至少6位"); continue
        if p != getpass.getpass("再输一次确认: "):
            print("两次不一致，重输"); continue
        _PASSPHRASE = p
        return p

def hash_code(code):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(code.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()

def verify_code(code, stored):
    try:
        _, salt_b64, h_b64 = stored.split("$")
        h = hashlib.scrypt(code.encode(), salt=base64.b64decode(salt_b64),
                           n=2**14, r=8, p=1, dklen=32)
        return hmac.compare_digest(h, base64.b64decode(h_b64))
    except Exception:
        return False

def prompt_control_code(label):
    env = os.environ.get("CMCC_CONTROL_CODE", "")
    if env:
        return env
    while True:
        code = getpass.getpass(f"设置{label}控制口令（至少4位，指令须以「口令 」开头）: ").strip()
        if len(code) >= 4 and code == getpass.getpass("再输一次确认: ").strip():
            return code
        print("口令至少4位且两次一致")

def check_control_code(text, stored_hash):
    if not stored_hash:
        return True, text
    parts = text.split(None, 1)
    if len(parts) == 2 and verify_code(parts[0], stored_hash):
        return True, parts[1].strip()
    return False, text

def scrub(text):
    """日志脱敏：抹掉任何形似凭证的串。"""
    t = re.sub(r"(ak_|app_)[A-Za-z0-9_\-]{4,}", r"\1****", str(text))
    return re.sub(r"[A-Za-z0-9_\-]{32,}", "****", t)

def mask_phone(phone):
    d = re.sub(r"\D", "", str(phone or ""))
    return (d[:3] + "****" + d[-4:]) if len(d) >= 7 else "****"

def clean_alias(a):
    a=str(a).strip()
    if not re.fullmatch(r"[^\s：:【】·]{1,30}", a): raise SystemExit("别名1-30字，不能含空格/冒号/括号")
    return a
def clean_phone(ph):
    d=re.sub(r"\D","",str(ph))
    if d.startswith("86") and len(d)==13: d=d[2:]
    if not re.fullmatch(r"1\d{10}",d): raise SystemExit("手机号格式不对")
    return d
def clean_note(n):
    n=re.sub(r"[\r\n\x00-\x1f【】·]","",str(n or "")).strip()
    if len(n)>30: raise SystemExit("备注最多30字")
    return n
def clean_key(k):
    k=str(k).strip()
    if not re.fullmatch(r"(ak_|app_)[A-Za-z0-9_\-]{8,200}",k): raise SystemExit("Key格式不对")
    return k
def safe_text(t,n=2000):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]","",str(t))[:n]

def load_config() -> dict:
    if HOME.is_symlink() or CONFIG.is_symlink():
        raise SystemExit("配置路径是符号链接，拒绝（防劫持）")
    if not CONFIG.exists():
        return {"accounts": []}
    try:
        cfg = json.loads(CONFIG.read_text(encoding="utf-8"))
    except Exception:
        raise SystemExit(f"配置文件损坏，请检查 {CONFIG}")
    cfg.setdefault("accounts", [])
    try:
        os.chmod(HOME, 0o700); os.chmod(CONFIG, 0o600)
    except OSError:
        pass
    changed = False
    w = cfg.get("wechat") or {}
    if w.get("token") or w.get("secret_key"):  # 旧版第三方中转凭证：直接清除
        del cfg["wechat"]; changed = True
        print("[隐私] 已清除旧版第三方中转凭证", file=sys.stderr)
    pw = passphrase()
    if pw:  # 明文 Key 自动迁移为口令加密
        for a in cfg["accounts"]:
            if a.get("api_key") and not a["api_key"].startswith("enc1:"):
                a["api_key"] = encrypt_secret(a["api_key"], pw); changed = True
        for a in (cfg.get("wuyouxing") or {}).get("accounts", []):
            if a.get("token") and not a["token"].startswith("enc1:"):
                a["token"] = encrypt_secret(a["token"], pw); changed = True
    if changed:
        save_config(cfg)
    return cfg

def save_config(cfg: dict):
    HOME.mkdir(parents=True, exist_ok=True)
    os.chmod(HOME, 0o700)
    if HOME.is_symlink(): raise SystemExit("配置目录是符号链接，拒绝")
    import tempfile
    fd, tmp_name = tempfile.mkstemp(dir=HOME, prefix=".accounts-", suffix=".tmp")
    tmp = Path(tmp_name); os.chmod(tmp,0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.flush(); os.fsync(f.fileno())
    os.replace(tmp, CONFIG)
    os.chmod(CONFIG, 0o600)

def secret_value(stored: str, label: str) -> str:
    if stored.startswith("enc1:"):
        p = passphrase()
        if not p:
            if sys.stdin.isatty():
                global _PASSPHRASE
                p = _PASSPHRASE = getpass.getpass("输入配置口令解锁凭证: ")
            else:
                raise SystemExit("配置已加密，请设置环境变量 CMCC_MULTI_PASSPHRASE")
        return decrypt_secret(stored, p)
    return stored

def account_key(acct: dict) -> str:
    return secret_value(acct.get("api_key", ""), acct["alias"])

def mask(k: str) -> str:
    return (k[:3] + "****" + k[-4:]) if len(k) > 8 else "****"

def find(cfg, alias):
    for a in cfg["accounts"]:
        if a["alias"] == alias:
            return a
    raise SystemExit(f"没有这个账号别名: {alias}（先 add）")

class WS:
    def __init__(self, url, api_key, timeout=15):
        u = urlparse(url)
        assert u.scheme == "wss", "只允许 wss://"
        if not re.fullmatch(r"[A-Za-z0-9_\-]{8,220}", api_key or ""): raise ValueError("Key含非法字符")
        ctx = ssl.create_default_context()
        raw = socket.create_connection((u.hostname, u.port or 443), timeout=timeout)
        self.sock = ctx.wrap_socket(raw, server_hostname=u.hostname)
        self.sock.settimeout(timeout)
        self.buf = b""
        key = base64.b64encode(secrets.token_bytes(16)).decode()
        path = u.path + (("?" + u.query) if u.query else "")
        req = (f"GET {path} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
               f"Sec-WebSocket-Version: 13\r\nX-API-Key: {api_key}\r\n\r\n")
        self.sock.sendall(req.encode())
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("握手失败：连接关闭")
            resp += chunk
            if len(resp)>65536: raise ConnectionError("握手响应过大")
        head, self.buf = resp.split(b"\r\n\r\n", 1)
        if b" 101" not in head.split(b"\r\n")[0]:
            raise ConnectionError("握手失败: " + head.split(b"\r\n")[0].decode(errors="replace"))
        import hashlib as _h
        expect=base64.b64encode(_h.sha1((key+"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        if expect.encode() not in head: raise ConnectionError("握手校验失败")
        self._lock = threading.Lock()

    def send_text(self, text: str):
        data = text.encode()
        mask_key = secrets.token_bytes(4)
        n = len(data)
        if n < 126:
            hdr = struct.pack("BB", 0x81, 0x80 | n)
        elif n < 65536:
            hdr = struct.pack("!BBH", 0x81, 0x80 | 126, n)
        else:
            hdr = struct.pack("!BBQ", 0x81, 0x80 | 127, n)
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
        with self._lock:
            self.sock.sendall(hdr + mask_key + masked)

    def _read_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("连接已关闭")
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def recv_text(self):
        payload, opcode0 = b"", None
        while True:
            b0, b1 = self._read_exact(2)
            fin, opcode = b0 & 0x80, b0 & 0x0F
            masked, n = b1 & 0x80, b1 & 0x7F
            if n == 126:
                n = struct.unpack("!H", self._read_exact(2))[0]
            elif n == 127:
                n = struct.unpack("!Q", self._read_exact(8))[0]
            if n > 1_000_000:
                raise ConnectionError("帧过大，断开重连")
            mask_key = self._read_exact(4) if masked else None
            data = self._read_exact(n) if n else b""
            if mask_key:
                data = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
            if opcode == 0x8:
                raise ConnectionError("服务端关闭连接")
            if opcode == 0x9:
                self._send_frame(0x8A, data)
                continue
            if opcode in (0x1, 0x2, 0x0):
                if opcode0 is None:
                    opcode0 = opcode
                payload += data
                if len(payload)>1_000_000: raise ConnectionError("消息过大")
                if fin:
                    return payload.decode(errors="replace")

    def _send_frame(self, first_byte, data):
        mask_key = secrets.token_bytes(4)
        data=data[:125] if first_byte in (0x88,0x8A) else data
        hdr = struct.pack("BB", first_byte, 0x80 | len(data)) if len(data)<126 else struct.pack("!BBH",first_byte,0x80|126,len(data))
        masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(data))
        with self._lock:
            self.sock.sendall(hdr + mask_key + masked)

    def close(self):
        try:
            self._send_frame(0x88, b"")
            self.sock.close()
        except Exception:
            pass

class Client:
    def __init__(self, acct, on_message=None):
        self.acct, self.on_message = acct, on_message
        self.key = account_key(acct)
        self.ws = None
        self.alive = False
        self.last_recv = self.last_ping = 0.0

    def connect(self):
        self.ws = WS(WS_URL, self.key)
        self.ws.send_text(json.dumps({"type": "auth", "apiKey": self.key, "version": VERSION}))
        deadline = time.time() + 10
        while time.time() < deadline:
            msg = json.loads(self.ws.recv_text())
            t = msg.get("type", "")
            if t == "auth_ok":
                self.alive = True
                return msg
            if t in ("auth_fail", "auth_error", "error"):
                raise ConnectionError(f"认证失败: {msg.get('message') or msg.get('msg') or t}")
            pass  # 认证前消息不分发，防未认证注入指令/汇总
        raise TimeoutError("认证超时（10s 未收到 auth_ok）")

    def _dispatch(self, msg):
        if msg.get("type") == "pong":
            return
        if self.on_message:
            self.on_message(self.acct, msg)

    def send(self, to: str, content: str) -> str:
        mid = uuid.uuid4().hex
        self.ws.send_text(json.dumps(
            {"type": "send", "apiKey": self.key, "to": to, "content": content, "messageId": mid},
            ensure_ascii=False))
        return mid

    def listen_loop(self, stop: threading.Event):
        # 保活：15s ping 心跳，75s 无任何帧判死重连（凭证长效，心跳维持长连接）
        self.last_ping = self.last_recv = time.time()
        self.ws.sock.settimeout(5)
        while not stop.is_set():
            if time.time() - self.last_ping >= 15:
                self.ws.send_text(json.dumps({"type": "ping"}))
                self.last_ping = time.time()
            if time.time() - self.last_recv > 75:
                raise ConnectionError("心跳超时，断开重连")
            try:
                raw = self.ws.recv_text()
                self.last_recv = time.time()
            except (socket.timeout, TimeoutError):
                continue
            try:
                self._dispatch(json.loads(raw))
            except json.JSONDecodeError:
                if self.on_message:
                    self.on_message(self.acct, {"type": "raw", "content": raw})

    def close(self):
        self.alive = False
        if self.ws:
            self.ws.close()

def print_incoming(acct, msg):
    # 日志零正文零凭证：只记别名/类型/长度，正文只经汇总回主号/微信本人
    t = msg.get("type", "?")
    if t in ("auth_ok", "pong"):
        return
    content = msg.get("content") or msg.get("text") or msg.get("message") or ""
    print(f"[{time.strftime('%H:%M:%S')}] [{acct['alias']}] 收到 type={t} len={len(str(content))}", flush=True)

def cmd_init(_):
    HOME.mkdir(parents=True, exist_ok=True); os.chmod(HOME, 0o700)
    if not CONFIG.exists():
        save_config({"accounts": []})
    print(f"配置目录: {HOME}（权限700，配置文件600）\n下一步: add 添加号码")

def cmd_add(args):
    cfg = load_config()
    if any(a["alias"] == args.alias for a in cfg["accounts"]):
        raise SystemExit(f"别名已存在: {args.alias}")
    args.alias,args.phone,args.note=clean_alias(args.alias),clean_phone(args.phone),clean_note(args.note)
    key = clean_key(getpass.getpass(f"{args.alias} 的 Channel API Key（ak_/app_开头，不回显）: "))
    stored = encrypt_secret(key, required_passphrase())
    cfg["accounts"].append({"alias": args.alias, "phone": args.phone,
                             "note": args.note or "", "api_key": stored})
    save_config(cfg)
    print(f"已添加 {args.alias} {mask_phone(args.phone)} {args.note or '' } Key={mask(key)}（口令加密）")

def cmd_list(_):
    cfg = load_config()
    if not cfg["accounts"]:
        print("暂无账号，先 add"); return
    for a in cfg["accounts"]:
        enc = "加密" if a["api_key"].startswith("enc1:") else "旧明文待迁移"
        print(f"{a['alias']:<12} {mask_phone(a['phone'])}  {a.get('note','')}  Key[{enc}]")

def cmd_remove(args):
    cfg = load_config(); find(cfg, args.alias)
    cfg["accounts"] = [a for a in cfg["accounts"] if a["alias"] != args.alias]
    save_config(cfg); print(f"已删除 {args.alias}")

def cmd_note(args):
    cfg = load_config(); a = find(cfg, args.alias)
    a["note"] = clean_note(args.note); save_config(cfg)
    print(f"{args.alias} 备注已更新: {args.note}")

def _send_one(acct, to, text):
    c = Client(acct, print_incoming)
    try:
        c.connect()
        mid = c.send(to or acct["phone"], text)
        c.ws.sock.settimeout(3)
        try:
            while True:
                msg = json.loads(c.ws.recv_text())
                if msg.get("type") not in ("pong",):
                    print_incoming(acct, msg)
                    break
        except Exception:
            pass
        print(f"[{acct['alias']}] 已发送 -> {mask_phone(to or acct['phone'])}")
        return True
    except Exception as e:
        print(f"[{acct['alias']}] 发送失败: {scrub(e)}", file=sys.stderr)
        return False
    finally:
        c.close()

def cmd_send(args):
    cfg = load_config()
    if args.all:
        targets = cfg["accounts"]
        if not targets:
            raise SystemExit("暂无账号")
    else:
        targets = [find(cfg, args.alias)]
    ok = sum(_send_one(a, args.to, args.text) for a in targets)
    print(f"完成 {ok}/{len(targets)}")
    if ok < len(targets):
        sys.exit(1)

def cmd_check(args):
    cfg = load_config()
    targets = cfg["accounts"] if args.all else [find(cfg, args.alias)]
    for a in targets:
        c = Client(a)
        try:
            c.connect(); print(f"[{a['alias']}] {mask_phone(a['phone'])} 认证成功")
        except Exception as e:
            print(f"[{a['alias']}] 认证失败: {scrub(e)}", file=sys.stderr)
        finally:
            c.close()

def cmd_listen(args):
    cfg = load_config()
    targets = cfg["accounts"] if args.all else [find(cfg, args.alias)]
    if not targets:
        raise SystemExit("暂无账号")
    got = threading.Event()
    def on_summary(text):
        print("[汇总] 收到消息（正文不入日志）", flush=True)
        got.set()
    hub = Hub(targets, on_summary=on_summary)
    hub.start()
    if args.once:
        try:
            got.wait()
        except KeyboardInterrupt:
            pass
        hub.stop.set()
    else:
        hub.wait()

def _digits(x):
    return re.sub(r"\D", "", str(x or ""))

def _is_master_sender(msg, master):
    frm = _digits(msg.get("from") or msg.get("sender") or msg.get("fromPhone") or "")
    phone = _digits(master["phone"])
    return frm in (phone, "86"+phone)

def _msg_text(msg):
    return str(msg.get("content") or msg.get("text") or msg.get("message") or "").strip()

def parse_command(text):
    t = text.strip()
    if t in ("状态", "status"): return ("status", None, "")
    if t in ("列表", "list"): return ("list", None, "")
    if t in ("帮助", "help", "?", "？"): return ("help", None, "")
    if t in ("无忧行", "无忧行状态", "wyx"): return ("wyx_status", None, "")
    m = re.match(r"^群发\s*[:：]\s*(.+)$", t, re.S)
    if m: return ("broadcast", None, m.group(1).strip())
    m = re.match(r"^单发\s+(.+?)\s*[:：]\s*(.+)$", t, re.S)
    if m: return ("single", m.group(1).strip(), m.group(2).strip())
    # 按名称单个执行：别名：内容 / 备注名：内容（如 副卡1：内容、工作：内容）
    m = re.match(r"^([^\s：:]{1,30})\s*[:：]\s*(.+)$", t, re.S)
    if m: return ("single", m.group(1).strip(), m.group(2).strip())
    return (None, None, "")

def resolve_account(accounts, name):
    """名称匹配：别名优先，备注其次；备注重名返回提示改用别名。"""
    for a in accounts:
        if a["alias"] == name:
            return a, ""
    hits = [a for a in accounts if a.get("note") and a["note"] == name]
    if len(hits) == 1:
        return hits[0], ""
    if len(hits) > 1:
        names = "、".join(label(a) for a in hits)
        return None, f"【中控】备注「{name}」重名（{names}），请改用别名单个执行，如「{hits[0]['alias']}：内容」"
    return None, f"【中控】没有别名或备注「{name}」，发「列表」查看"

def label(a):
    """推送显示名：【别名·备注】，无备注【别名】。"""
    return f"【{a['alias']}·{a['note']}】" if a.get("note") else f"【{a['alias']}】"

HELP_TEXT = "【中控】指令（前加控制口令+空格）：\n群发：内容\n别名：内容 / 备注名：内容（单个执行）\n单发 别名：内容\n状态\n列表\n无忧行状态\n帮助"

def _env_int(name, default, lo, hi):
    try:
        return max(lo, min(hi, int(os.environ.get(name, default))))
    except (TypeError, ValueError):
        return default

def _is_auth_error(e):
    s = str(e)
    return "认证失败" in s or " 401" in s or " 403" in s or "auth" in s.lower()

class Health:
    """长期保活健康跟踪：连续认证失败/长时间离线才提醒，限频防刷，恢复通知一次。
    只记计数与时间，不记凭证/正文。"""
    def __init__(self, alert_interval=None, auth_threshold=None, down_alert_after=600):
        self.alert_interval = alert_interval or _env_int("CMCC_ALERT_INTERVAL", 21600, 600, 86400)
        self.auth_threshold = auth_threshold or _env_int("CMCC_AUTH_FAIL_THRESHOLD", 5, 2, 20)
        self.down_alert_after = down_alert_after
        self.lock = threading.Lock()
        self.state = {}

    def _s(self, cid, disp):
        return self.state.setdefault(cid, {"label": disp, "fails": 0, "auth_fails": 0,
            "down_since": None, "last_alert": 0.0, "alerted": False, "last_ok": 0.0})

    def ok(self, cid, disp, now=None):
        """恢复在线：曾提醒过才返回恢复通知文本，否则 None。"""
        now = time.time() if now is None else now
        with self.lock:
            s = self._s(cid, disp); s["label"] = disp
            was, s["alerted"] = s["alerted"], False
            s.update(fails=0, auth_fails=0, down_since=None, last_ok=now)
            return f"【保活】{disp} 已恢复在线" if was else None

    def probe_ok(self, cid, disp):
        """探活认证通过（主连接未恢复）：清认证失败计数，不发恢复通知。"""
        with self.lock:
            s = self._s(cid, disp); s["auth_fails"] = 0

    def _maybe_alert(self, s, now, force=False):
        due = force or s["auth_fails"] >= self.auth_threshold or \
            (s["down_since"] is not None and now - s["down_since"] >= self.down_alert_after)
        if not due or (s["alerted"] and now - s["last_alert"] < self.alert_interval):
            return None
        s["alerted"], s["last_alert"] = True, now
        mins = int((now - s["down_since"]) // 60) if s["down_since"] is not None else 0
        why = (f"连续认证失败{s['auth_fails']}次，疑似凭证失效" if s["auth_fails"]
               else f"已离线约{mins}分钟")
        return (f"【保活】{s['label']} {why}，请重新授权"
                "（移动号：在5G消息ClawBot应用号重新复制Key后 remove/add；"
                "微信：重新运行 wechat-login 扫码）")

    def fail(self, cid, disp, auth=False, force=False, now=None):
        now = time.time() if now is None else now
        with self.lock:
            s = self._s(cid, disp); s["label"] = disp
            s["fails"] += 1
            if auth:
                s["auth_fails"] += 1
            if s["down_since"] is None:
                s["down_since"] = now
            return self._maybe_alert(s, now, force)

    def check_down(self, cid, disp, now=None):
        """定期检查时评估离线时长，达到阈值且未限频才提醒。"""
        now = time.time() if now is None else now
        with self.lock:
            s = self._s(cid, disp); s["label"] = disp
            if s["down_since"] is None:
                s["down_since"] = now
                return None
            return self._maybe_alert(s, now)

    def snapshot(self, cid):
        with self.lock:
            return dict(self.state.get(cid) or {})

class Hub:
    """多号连接与指令执行核心，主号中控 / 微信 iLink 控制共用。"""
    def __init__(self, accounts, on_summary=None, master_alias=None, on_master_command=None,
                 code_hash="", on_alert=None, alert_alias=None, wyx_accounts=None):
        self.accounts = accounts
        self.on_summary = on_summary
        self.master_alias = master_alias
        self.on_master_command = on_master_command
        self.on_alert = on_alert          # 优先提醒通道（如微信），返回 True 表示已送达
        self.alert_alias = alert_alias or master_alias  # 备用提醒号（主号）
        self.wyx_accounts = wyx_accounts or []
        self.health = Health()
        self.clients, self.lock = {}, threading.Lock()
        self.stop = threading.Event()
        self._cmd_lock = threading.Lock()
        self._last_cmd = 0.0
        self.code_hash = code_hash
        self._recent = {}; self._fail=[]  # 去重 / 口令爆破锁定

    def notify_alert(self, text):
        """失效/恢复提醒走仍可用的通道：优先 on_alert（微信），失败再走主号短信。"""
        def _go():
            try:
                if self.on_alert and self.on_alert(text):
                    return
            except Exception:
                pass
            acct = next((a for a in self.accounts if a["alias"] == self.alert_alias), None)
            if acct and self.send_via(acct, text):
                return
            print("[保活] 提醒无可用通道（微信/主号均不可用），仅记日志", file=sys.stderr, flush=True)
        threading.Thread(target=_go, daemon=True).start()

    def _health_loop(self):
        """定期 check：在线号看心跳新鲜度，离线号探活认证区分凭证失效与网络问题。"""
        interval = _env_int("CMCC_CHECK_INTERVAL", 300, 60, 3600)
        while not self.stop.wait(interval):
            online = 0
            for acct in self.accounts:
                if self.stop.is_set():
                    return
                with self.lock:
                    c = self.clients.get(acct["alias"])
                if c and c.alive:
                    online += 1
                    continue
                # 离线探活：独立短连接认证，成功说明凭证没失效（等主连接重连）
                probe = None
                try:
                    probe = Client(acct)
                    probe.connect()
                    self.health.probe_ok(acct["alias"], label(acct))
                    alert = self.health.check_down(acct["alias"], label(acct))
                except Exception as e:
                    alert = self.health.fail(acct["alias"], label(acct),
                                             auth=_is_auth_error(e))
                finally:
                    if probe:
                        probe.close()
                if alert:
                    self.notify_alert(alert)
                self.stop.wait(2)  # 错峰探活防突发连接
            print(f"[保活] 定期检查 在线{online}/{len(self.accounts)}", flush=True)

    def send_via(self, acct, text):
        with self.lock:
            c = self.clients.get(acct["alias"])
        if not c or not c.alive:
            return False
        try:
            c.send(acct["phone"], text)
            return True
        except Exception:
            return False

    def execute(self, text):
        now=time.time(); self._fail=[t for t in self._fail if now-t<300]
        if len(self._fail)>=5: return "【中控】口令错误过多，锁定5分钟"
        ok, text = check_control_code(text.strip()[:2000], self.code_hash)
        if not ok:
            self._fail.append(now)
            print("[中控] 忽略口令不符的指令（防冒充）", flush=True)
            return "【中控】口令不符，指令未执行"
        kind, alias, content = parse_command(text)
        if kind in ("broadcast", "single"):
            h = hashlib.sha256(text.encode()).hexdigest()
            now = time.time()
            self._recent = {k: v for k, v in self._recent.items() if now - v < 120}
            if len(self._recent)>500: self._recent.clear()
            if h in self._recent:
                print("[中控] 忽略重复群发/单发（去重）", flush=True)
                return "【中控】相同指令2分钟内已执行，忽略重复"
            self._recent[h] = now
        # 限流：指令串行、间隔>=1s，防刷与并发群发
        with self._cmd_lock:
            wait = 1.0 - (time.time() - self._last_cmd)
            if wait > 0:
                time.sleep(wait)
            self._last_cmd = time.time()
            return self._execute(text)

    def _execute(self, text):
        kind, alias, content = parse_command(text[:2000])
        print(f"[中控] 指令 kind={kind or 'unknown'}", flush=True)
        if kind == "help":
            return HELP_TEXT
        if kind == "list":
            lines = [f"{label(a)} {a['phone'][:3]}****{a['phone'][-4:]}"
                     + ("（主号）" if a['alias'] == self.master_alias else "")
                     for a in self.accounts]
            return "【中控】号码列表\n" + "\n".join(lines)
        if kind == "wyx_status":
            return wyx_status_text(self.accounts, self.wyx_accounts)
        if kind == "status":
            with self.lock:
                snap = dict(self.clients)
            lines = []
            for a in self.accounts:
                alive = bool(snap.get(a['alias']) and snap[a['alias']].alive)
                h = self.health.snapshot(a['alias'])
                extra = "" if alive or not h.get("auth_fails") else f"（连续认证失败{h['auth_fails']}次）"
                lines.append(f"{label(a)} {'在线' if alive else '离线'}{extra}")
            if self.wyx_accounts:
                lines.append(wyx_status_text(self.accounts, self.wyx_accounts))
            return "【中控】状态\n" + "\n".join(lines)
        if kind == "broadcast":
            results = [(a, self.send_via(a, content)) for a in self.accounts]
            ok = [label(a) for a, sent in results if sent]
            fail = [label(a) for a, sent in results if not sent]
            return (f"【中控】群发完成 {len(ok)}/{len(self.accounts)} "
                    f"成功:{','.join(ok) or '无'} 失败:{','.join(fail) or '无'}")
        if kind == "single":
            target, err = resolve_account(self.accounts, alias)
            if not target:
                return err
            return f"【中控】单发 {label(target)} {'成功' if self.send_via(target, content) else '失败（离线）'}"
        return "【中控】没识别指令\n" + HELP_TEXT

    def _on_msg(self, acct, msg):
        try:
            if msg.get("type") in ("auth_ok", "pong"):
                return
            text = _msg_text(msg)[:2000]
            if not text or text.startswith(("【中控】", "【汇总】", "【保活】", "【无忧行】")):
                return
            master = next((a for a in self.accounts if a['alias'] == self.master_alias), None)
            if master and acct["alias"] == master["alias"] and self.on_master_command:
                if _is_master_sender(msg, master):
                    threading.Thread(target=self._safe,
                                     args=(self.on_master_command, text), daemon=True).start()
                else:
                    print("[中控] 忽略非主号来源指令（防冒充）", flush=True)
                return
            frm = msg.get("from") or msg.get("sender") or ""
            print(f"[汇总] {acct['alias']} 收到消息，已转发", flush=True)
            if self.on_summary:
                self.on_summary(f"【汇总】{label(acct)} {mask_phone(frm)}: {safe_text(text)}")
        except Exception as e:
            print(f"[中控] 处理消息异常（已忽略）: {type(e).__name__}", file=sys.stderr, flush=True)

    @staticmethod
    def _safe(fn, arg):
        try:
            fn(arg)
        except Exception as e:
            print(f"[中控] 指令执行异常: {type(e).__name__}", file=sys.stderr, flush=True)

    def _run(self, acct):
        backoff = 3
        while not self.stop.is_set():
            c = None
            try:
                c = Client(acct, self._on_msg)
                c.connect()
                with self.lock:
                    self.clients[acct["alias"]] = c
                print(f"[{acct['alias']}] 已连接{'（主号）' if acct['alias']==self.master_alias else ''}", flush=True)
                backoff = 3
                recovered = self.health.ok(acct["alias"], label(acct))
                if recovered:
                    self.notify_alert(recovered)
                c.listen_loop(self.stop)
            except Exception as e:
                if not self.stop.is_set():
                    alert = self.health.fail(acct["alias"], label(acct),
                                             auth=_is_auth_error(e))
                    if alert:
                        self.notify_alert(alert)
                    print(f"[{acct['alias']}] 断开({type(e).__name__})，{backoff}s后重连",
                          file=sys.stderr, flush=True)
                    self.stop.wait(backoff)
                    backoff = min(backoff * 2, 60)
            finally:
                if c:
                    c.alive = False
                    with self.lock:
                        if self.clients.get(acct["alias"]) is c:
                            self.clients.pop(acct["alias"], None)
                    c.close()

    def start(self):
        for a in self.accounts:
            threading.Thread(target=self._run, args=(a,), daemon=True).start()
        threading.Thread(target=self._health_loop, daemon=True).start()

    def wait(self):
        try:
            while not self.stop.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\n停止中控")
        self.stop.set()

# ---------- 无忧行整合（独立实现，仅参考公开协议事实，不含第三方代码） ----------
# 定位：托管状态登记 + 短信/来电事件经本机回环桥接汇总到微信/主号中控。
# 语音接听仍走无忧行官方 App（SIP/Juphoon 语音栈不在本工具内重实现，避免闭源库与
# AGPL 代码引入）。默认不开 Telegram/Bark 等第三方推送；管理/桥接面只听 127.0.0.1。
WYX_OFFICIAL_HOST = "app3.jegotrip.com.cn"  # 无忧行官方接口域名（硬编码防劫持）
WYX_API_BASE = f"https://{WYX_OFFICIAL_HOST}/api/"
# 完全托管：手机号+短信验证码登录换 HTTP token（不存密码），token 口令加密。
# 官方接口带私有签名+AES信封，常量随App版本轮换且属第三方实现细节：不内置/不抄
# AGPL 项目常量，用户用 wyx-import-constants 从自己官方App提取后本地加密导入，
# 或用 CMCC_WYX_* 环境变量注入。短信/来电监听是 Juphoon Router 私有协议（非标准
# SIP），本工具经本机事件桥汇总并提供网页接听入口，不引入闭源库。
WYX_BRIDGE_PORT = 18765

def wyx_cfg(cfg):
    w = cfg.setdefault("wuyouxing", {})
    w.setdefault("accounts", [])
    w.setdefault("third_party_push", False)  # 默认关：短信不出自家机器
    return w

def wyx_label(accounts, alias):
    a = next((x for x in accounts if x["alias"] == alias), None)
    return label(a) if a else f"【{alias}】"

def wyx_status_text(accounts, wyx_accounts):
    if not wyx_accounts:
        return "【无忧行】未配置（先 wyx-add 绑定副卡）"
    names = {"on": "托管中", "off": "未托管", "unknown": "状态未知"}
    lines = []
    for w in wyx_accounts:
        last = ""
        if w.get("last_event_at"):
            last = f"，最近{w.get('last_event_type','事件')} " + time.strftime(
                "%m-%d %H:%M", time.localtime(w["last_event_at"]))
        lines.append(f"{wyx_label(accounts, w['alias'])} {names.get(w.get('hosting','unknown'),'状态未知')}{last}")
    return "【无忧行】托管状态\n" + "\n".join(lines)

def format_wyx_event(accounts, alias, kind, frm, text=""):
    kind_cn = {"sms": "短信", "call": "来电", "missed_call": "未接来电"}.get(kind, "事件")
    body = f": {safe_text(text)}" if kind == "sms" and text else ""
    return f"【无忧行】{wyx_label(accounts, alias)} {kind_cn} {mask_phone(frm)}{body}"

def apply_wyx_event(cfg, alias, kind, frm, text=""):
    """登记事件（只记类型/时间，不存正文/来电号码），返回汇总文本。"""
    if kind not in ("sms", "call", "missed_call"):
        raise ValueError("事件类型须为 sms/call/missed_call")
    w = next((x for x in wyx_cfg(cfg)["accounts"] if x["alias"] == alias), None)
    if not w:
        raise ValueError(f"无忧行未绑定别名 {alias}")
    w["last_event_at"], w["last_event_type"] = time.time(), {"sms":"短信","call":"来电","missed_call":"未接来电"}[kind]
    if w.get("hosting") == "unknown":
        w["hosting"] = "on"  # 能收到托管事件即视为托管中
    return format_wyx_event(cfg["accounts"], alias, kind, frm, text)


# --- AES-ECB 纯标准库实现（官方信封需要，零第三方依赖） ---
def _gf_mul(a,b):
    r=0
    while b:
        if b&1: r^=a
        a=((a<<1)^27)&255 if a&128 else a<<1; b>>=1
    return r
def _aes_tables():
    sbox=[]
    for x in range(256):
        inv=0 if x==0 else next(y for y in range(1,256) if _gf_mul(x,y)==1)
        y=inv
        for i in range(1,5): y^=((inv<<i)|(inv>>(8-i)))&255
        sbox.append((y^99)&255)
    inv=[0]*256
    for i,v in enumerate(sbox): inv[v]=i
    return sbox,inv
_SBOX,_INV=_aes_tables()
def _xtime(a): return ((a<<1)^27)&255 if a&128 else a<<1
def _gmul(a,b):
    r=0
    while b:
        if b&1: r^=a
        a=_xtime(a); b>>=1
    return r
def _aes_keys(key):
    nk=len(key)//4; nr=nk+6; w=[list(key[i:i+4]) for i in range(0,len(key),4)]; rcon=1
    while len(w)<4*(nr+1):
        t=list(w[-1])
        if len(w)%nk==0:
            t=[_SBOX[t[1]]^rcon,_SBOX[t[2]],_SBOX[t[3]],_SBOX[t[0]]]; rcon=_xtime(rcon)
        elif nk>6 and len(w)%nk==4:
            t=[_SBOX[x] for x in t]
        w.append([a^b for a,b in zip(w[-nk],t)])
    return [[w[4*r+c][row] for c in range(4) for row in range(4)] for r in range(nr+1)]
def _aes_block(block,key,decrypt=False):
    rks=_aes_keys(key); st=list(block)  # st[c*4+r]
    def addr(rk):
        for i in range(16): st[i]^=rk[i]
    def shift(inv=False):
        old=st[:]
        for r in range(4):
            for c in range(4):
                src=(c-r)%4 if inv else (c+r)%4
                st[c*4+r]=old[src*4+r]
    def mix(inv=False):
        for c in range(4):
            a=st[c*4:c*4+4]
            if not inv:
                st[c*4:c*4+4]=[_gmul(a[0],2)^_gmul(a[1],3)^a[2]^a[3],
                    a[0]^_gmul(a[1],2)^_gmul(a[2],3)^a[3],
                    a[0]^a[1]^_gmul(a[2],2)^_gmul(a[3],3),
                    _gmul(a[0],3)^a[1]^a[2]^_gmul(a[3],2)]
            else:
                st[c*4:c*4+4]=[_gmul(a[0],14)^_gmul(a[1],11)^_gmul(a[2],13)^_gmul(a[3],9),
                    _gmul(a[0],9)^_gmul(a[1],14)^_gmul(a[2],11)^_gmul(a[3],13),
                    _gmul(a[0],13)^_gmul(a[1],9)^_gmul(a[2],14)^_gmul(a[3],11),
                    _gmul(a[0],11)^_gmul(a[1],13)^_gmul(a[2],9)^_gmul(a[3],14)]
    if not decrypt:
        addr(rks[0])
        for rk in rks[1:-1]:
            for i in range(16): st[i]=_SBOX[st[i]]
            shift(); mix(); addr(rk)
        for i in range(16): st[i]=_SBOX[st[i]]
        shift(); addr(rks[-1])
    else:
        addr(rks[-1])
        for rk in reversed(rks[1:-1]):
            shift(True)
            for i in range(16): st[i]=_INV[st[i]]
            addr(rk); mix(True)
        shift(True)
        for i in range(16): st[i]=_INV[st[i]]
        addr(rks[0])
    return bytes(st)
def aes_ecb_encrypt(data,key):
    pad=16-len(data)%16; data=data+bytes([pad])*pad
    return b"".join(_aes_block(data[i:i+16],key) for i in range(0,len(data),16))
def aes_ecb_decrypt(data,key):
    out=b"".join(_aes_block(data[i:i+16],key,True) for i in range(0,len(data),16))
    if not out or out[-1]<1 or out[-1]>16: raise ValueError("解密失败")
    return out[:-out[-1]]

def wyx_constants(cfg):
    """协议常量：环境变量优先，其次本地口令加密导入；绝不内置第三方常量。"""
    names={"sign_salt":"CMCC_WYX_SIGN_SALT","secret_key":"CMCC_WYX_SECRET_KEY",
           "secret_val":"CMCC_WYX_SECRET_VAL","guest_token":"CMCC_WYX_GUEST_TOKEN"}
    out={k:os.environ.get(v,"") for k,v in names.items()}
    blob=wyx_cfg(cfg).get("protocol_enc","")
    if blob and not all(out.values()):
        try:
            stored=json.loads(secret_value(blob,"无忧行协议常量"))
            for k in out: out[k]=out[k] or str(stored.get(k,""))
        except Exception: pass
    return out

class WyxClient:
    """无忧行官方 HTTP 接口独立实现：签名+AES信封、禁止重定向、响应限大小。"""
    def __init__(self,cfg,token=""):
        self.cfg=cfg; self.token=token; self.c=wyx_constants(cfg)
    def _require(self):
        missing=[k for k,v in self.c.items() if not v]
        if missing:
            raise SystemExit("缺无忧行协议常量（"+",".join(missing)+"）：先 wyx-import-constants "
                             "从自己官方App提取后本地导入，或设 CMCC_WYX_* 环境变量")
    def _sign(self,ts):
        salt=self.c["sign_salt"].encode()
        block=bytes((b+i)&255 for i,b in enumerate(salt[:8]))+int(ts).to_bytes(8,"big")
        return hashlib.sha1(block).hexdigest()
    def _envelope(self,payload):
        ts_rand=str(int(time.time()*1000)+secrets.randbelow(100)+100)
        key=hashlib.md5((self.c["secret_val"]+ts_rand).encode()).hexdigest()[8:24].encode()
        body=base64.b64encode(aes_ecb_encrypt(json.dumps(payload,ensure_ascii=False).encode(),key)).decode()
        sec=base64.b64encode(f"{self.c['secret_key']};{ts_rand};01".encode()).decode()
        return {"sec":sec,"body":body}
    def _open(self,resp):
        if isinstance(resp.get("body"),str) and resp.get("sec"):
            try:
                ts_rand=base64.b64decode(resp["sec"]).decode().split(";")[1]
                key=hashlib.md5((self.c["secret_val"]+ts_rand).encode()).hexdigest()[8:24].encode()
                return json.loads(aes_ecb_decrypt(base64.b64decode(resp["body"]),key))
            except Exception: return {}
        return resp.get("body") or {}
    def call(self,path,payload=None,encrypted=True):
        self._require(); ts=str(int(time.time()*1000))
        q={"lang":"zh_CN","timestamp":ts,"sign":self._sign(ts)}
        q["token" if self.token else "n_token"]=self.token or self.c["guest_token"]
        from urllib.parse import urlencode
        url=WYX_API_BASE+path+"?"+urlencode(q)
        data=json.dumps(self._envelope(payload or {}) if encrypted else (payload or {}),
                        ensure_ascii=False).encode()
        req=urllib.request.Request(url,data=data,method="POST",headers={
            "Content-Type":"application/json; charset=utf-8","Accept":"application/json"})
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**k): return None
        try:
            with urllib.request.build_opener(_NoRedirect).open(req,timeout=20) as r:
                raw=r.read(1_000_000)
        except urllib.error.HTTPError as e:
            raw=e.read(1_000_000)
            if e.code in (401,403): raise ConnectionError("无忧行登录失效，请重新 wyx-login")
            if not raw: raise ConnectionError(f"无忧行接口 HTTP {e.code}")
        resp=json.loads(raw.decode())
        if str(resp.get("code"))!="0":
            msg=str(resp.get("msg") or resp.get("message") or resp.get("code"))
            if any(x in msg.lower() for x in ("token","expired","invalid")) or "失效" in msg or "过期" in msg:
                raise ConnectionError("无忧行登录失效，请重新 wyx-login")
            raise ConnectionError("无忧行接口失败: "+scrub(msg)[:120])
        return self._open(resp)
    def request_code(self,phone):
        return self.call("user/v1/getCodeNumber",{"country_code":"86","mobile":phone,"sendType":1})
    def login_code(self,phone,code):
        body=self.call("user/v1/phoneCodeLogin",
                       {"country_code":"86","mobile":phone,"verify_code":code})
        if not body.get("token"): raise ConnectionError("登录未返回令牌")
        return body
    def get_user(self): return self.call("service/user/v1/getUser","")
    def refresh(self): return self.call("service/voip/v1/refreshToken",{},encrypted=False)
    def call_status(self,device_id):
        return self.call("service/voip/v1/getCallStatus",{"device_id":device_id},encrypted=False)
    def set_hosting(self,device_id,on):
        return self.call("service/voip/v1/setVoip",
                         {"cs_forward":"2" if on else "1","device_id":device_id})

def wyx_entry(cfg,alias,create=False):
    w=wyx_cfg(cfg); e=next((x for x in w["accounts"] if x["alias"]==alias),None)
    if not e and create:
        e={"alias":alias,"hosting":"unknown","added_at":time.time(),
           "device_id":str(uuid.uuid4())}; w["accounts"].append(e)
    return e

def cmd_wyx_import_constants(_):
    cfg=load_config()
    print("从自己官方App提取的协议常量本地导入（口令加密，不回显、不上传）：")
    vals={}
    for k,label in [("sign_salt","签名盐"),("secret_key","secretKey"),
                    ("secret_val","secretVal"),("guest_token","访客n_token")]:
        vals[k]=getpass.getpass(label+": ").strip()
        if not vals[k]: raise SystemExit("常量不能为空")
    wyx_cfg(cfg)["protocol_enc"]=encrypt_secret(json.dumps(vals),required_passphrase())
    save_config(cfg); print("协议常量已口令加密存本地")

def cmd_wyx_login(args):
    cfg=load_config(); acct=find(cfg,args.alias); phone=clean_phone(acct["phone"])
    client=WyxClient(cfg)
    print(f"向 {label(acct)} {mask_phone(phone)} 发送无忧行短信验证码（不存密码）…")
    client.request_code(phone)
    code=input("输入短信验证码: ").strip()
    if not re.fullmatch(r"\d{4,8}",code): raise SystemExit("验证码格式不对")
    body=client.login_code(phone,code); code=""
    e=wyx_entry(cfg,args.alias,create=True)
    e["token"]=encrypt_secret(str(body["token"]),required_passphrase())
    if body.get("user_id"): e["user_id"]=str(body["user_id"])
    e["login_at"]=e["last_ok_at"]=time.time(); e["auth_fails"]=0
    save_config(cfg)
    print(f"无忧行登录成功 {label(acct)}，令牌已口令加密（未存密码）")
    if args.hosting:
        cmd_wyx_hosting(argparse.Namespace(alias=args.alias,state="on"))

def cmd_wyx_logout(args):
    cfg=load_config(); e=wyx_entry(cfg,args.alias)
    if e: e.pop("token",None); e["hosting"]="unknown"; save_config(cfg)
    print(f"已清除 {args.alias} 无忧行令牌")

def cmd_wyx_hosting(args):
    cfg=load_config(); acct=find(cfg,args.alias); e=wyx_entry(cfg,args.alias)
    if not e or not e.get("token"): raise SystemExit("先 wyx-login 登录换令牌")
    client=WyxClient(cfg,secret_value(e["token"],"无忧行令牌"))
    on=args.state=="on"
    try:
        st=client.call_status(e.setdefault("device_id",str(uuid.uuid4())))
        if on and str(st.get("authentication_code"))!="1":
            print("提示：尚未可信设备验证，首次开启托管可能被拒；请用该号码移动数据网络验证后重试")
        client.set_hosting(e["device_id"],on)
    except Exception as ex:
        raise SystemExit(scrub(ex))
    e["hosting"]="on" if on else "off"; e["last_ok_at"]=time.time(); save_config(cfg)
    print(f"{label(acct)} 无忧行托管已{'开启' if on else '关闭'}")

def cmd_wyx_check(args):
    cfg=load_config(); e=wyx_entry(cfg,args.alias)
    if not e or not e.get("token"): raise SystemExit("未登录，先 wyx-login")
    client=WyxClient(cfg,secret_value(e["token"],"无忧行令牌"))
    try:
        client.refresh(); e["last_ok_at"]=time.time(); e["auth_fails"]=0; save_config(cfg)
        print(f"{args.alias} 无忧行令牌有效，保活刷新成功")
    except Exception as ex:
        e["auth_fails"]=e.get("auth_fails",0)+1; save_config(cfg)
        raise SystemExit(scrub(ex))

def start_wyx_keeper(cfg,on_alert,stop):
    """保活：定期 refreshToken，连续失效提醒重新验证码登录，恢复通知一次。"""
    def loop():
        health=Health()
        while not stop.wait(_env_int("CMCC_WYX_CHECK_INTERVAL",3600,300,86400)):
            for e in list(wyx_cfg(cfg)["accounts"]):
                if not e.get("token"): continue
                disp=wyx_label(cfg["accounts"],e["alias"])
                try:
                    WyxClient(cfg,secret_value(e["token"],"无忧行令牌")).refresh()
                    e["last_ok_at"]=time.time(); e["auth_fails"]=0
                    rec=health.ok("wyx-"+e["alias"],disp)
                    if rec and on_alert: on_alert(rec+"（无忧行令牌恢复）")
                except Exception as ex:
                    e["auth_fails"]=e.get("auth_fails",0)+1
                    alert=health.fail("wyx-"+e["alias"],disp,auth=_is_auth_error(ex))
                    if alert and on_alert:
                        on_alert(f"【保活】{disp} 无忧行令牌疑似失效，请重新运行 wyx-login {e['alias']} 验证码登录")
                save_config(cfg)
    threading.Thread(target=loop,daemon=True).start()

class WyxBridge:
    """本机回环事件桥：供自建转发脚本/Jochen 类服务把无忧行短信/来电推入中控。
    安全：硬编码只绑 127.0.0.1（不暴露公网）、共享密钥哈希校验、16KB 上限、
    限流、日志零正文。POST /wyx/event {alias,kind,from,text} + 头 X-Wyx-Secret。"""
    def __init__(self, cfg, on_event, port=WYX_BRIDGE_PORT):
        self.cfg, self.on_event, self.port = cfg, on_event, port
        self._hits = []; self.calls={}
    def start(self):
        secret_hash = wyx_cfg(self.cfg).get("bridge_secret_hash", "")
        if not secret_hash:
            return False
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        bridge = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass  # 零日志正文/来源
            def _reply(self, code, msg):
                body = json.dumps({"ok": code == 200, "msg": msg}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
            def do_GET(self):
                m=re.fullmatch(r"/wyx/call/([A-Za-z0-9_\-]{20,80})",self.path)
                if not m: return self._reply(404,"not found")
                h=hashlib.sha256(m.group(1).encode()).hexdigest()
                call=bridge.calls.get(h)
                if not call or call["exp"]<time.time(): return self._reply(410,"expired")
                page=("<!doctype html><meta name=viewport content='width=device-width'>"
                      "<title>无忧行来电</title><body style='font-family:sans-serif;text-align:center'>"
                      f"<h2>{call['label']} 来电</h2><p>{call['from']}</p>"
                      "<form method=post><button name=a value=answer style='font-size:22px;padding:16px 36px'>接听</button> "
                      "<button name=a value=reject style='font-size:22px;padding:16px 36px'>拒接</button></form>"
                      "<p>语音媒体经本机桥接，页面不加载任何第三方资源。</p>")
                body=page.encode(); self.send_response(200)
                self.send_header("Content-Type","text/html; charset=utf-8")
                self.send_header("Content-Security-Policy","default-src 'none'; form-action 'self'")
                self.send_header("Content-Length",str(len(body))); self.end_headers(); self.wfile.write(body)
            def do_POST(self):
                m=re.fullmatch(r"/wyx/call/([A-Za-z0-9_\-]{20,80})",self.path)
                if m:
                    h=hashlib.sha256(m.group(1).encode()).hexdigest()
                    call=bridge.calls.pop(h,None)
                    if not call or call["exp"]<time.time(): return self._reply(410,"expired")
                    n=min(int(self.headers.get("Content-Length") or 0),1024)
                    action="接听" if b"answer" in self.rfile.read(n) else "拒接"
                    bridge.on_event(f"【无忧行】{call['label']} 网页{action}（等待语音桥接通）")
                    return self._reply(200,action)
                now = time.time()
                bridge._hits = [t for t in bridge._hits if now - t < 60]
                if len(bridge._hits) >= 60:
                    return self._reply(429, "rate limited")
                bridge._hits.append(now)
                if self.path != "/wyx/event":
                    return self._reply(404, "not found")
                if not verify_code(self.headers.get("X-Wyx-Secret", ""), secret_hash):
                    return self._reply(401, "bad secret")
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                    if n <= 0 or n > 16384:
                        return self._reply(413, "too large")
                    d = json.loads(self.rfile.read(n).decode())
                    alias = clean_alias(d.get("alias", ""))
                    text = apply_wyx_event(bridge.cfg, alias, str(d.get("kind", "")),
                                           str(d.get("from", "")), str(d.get("text", ""))[:2000])
                    save_config(bridge.cfg)
                except Exception:
                    return self._reply(400, "bad event")
                print(f"[无忧行] 收到事件 alias={alias}", flush=True)
                if d.get("kind")=="call":
                    tok=secrets.token_urlsafe(32)
                    bridge.calls[hashlib.sha256(tok.encode()).hexdigest()]={
                        "exp":time.time()+120,"label":wyx_label(bridge.cfg["accounts"],alias),
                        "from":mask_phone(d.get("from",""))}
                    base=os.environ.get("CMCC_WYX_WEB_BASE","").rstrip("/")
                    if base.startswith("https://"):
                        text+=f"\n网页接听（2分钟有效）: {base}/wyx/call/{tok}"
                bridge.on_event(text)
                return self._reply(200, "ok")
        srv = ThreadingHTTPServer(("127.0.0.1", self.port), H)  # 只听回环，禁止公网暴露
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        print(f"[无忧行] 本机事件桥已启动 127.0.0.1:{self.port}（不暴露公网）", flush=True)
        return True

def start_wyx_bridge(cfg, on_event):
    try:
        return WyxBridge(cfg, on_event).start()
    except Exception as e:
        print(f"[无忧行] 事件桥启动失败({type(e).__name__})，中控继续运行", file=sys.stderr, flush=True)
        return False

def cmd_wyx_add(args):
    cfg = load_config(); acct = find(cfg, args.alias)
    w = wyx_cfg(cfg)
    if any(x["alias"] == args.alias for x in w["accounts"]):
        raise SystemExit(f"无忧行已绑定 {args.alias}")
    print("提醒：先用副卡试托管，确认短信/来电正常再考虑主号；托管后副卡可拔卡，"
          "但长期离线/欠费有风控与回收风险，偶尔插卡上线。")
    token = getpass.getpass("无忧行登录令牌（可留空仅登记状态，不回显）: ").strip()
    entry = {"alias": args.alias, "hosting": "unknown", "added_at": time.time()}
    if token:
        if len(token) > 4096:
            raise SystemExit("令牌过长")
        entry["token"] = encrypt_secret(token, required_passphrase())
    w["accounts"].append(entry); save_config(cfg)
    print(f"已绑定无忧行 {label(acct)} {'令牌已口令加密' if token else '未存令牌'}；"
          "在官方App开启托管后用 wyx-set 标记状态")

def cmd_wyx_list(_):
    cfg = load_config()
    print(wyx_status_text(cfg["accounts"], wyx_cfg(cfg)["accounts"]))
    for w in wyx_cfg(cfg)["accounts"]:
        print(f"  {w['alias']} 令牌={'口令加密' if w.get('token') else '未存'} 第三方推送=关")

def cmd_wyx_remove(args):
    cfg = load_config(); w = wyx_cfg(cfg)
    w["accounts"] = [x for x in w["accounts"] if x["alias"] != args.alias]
    save_config(cfg); print(f"已解绑无忧行 {args.alias}（令牌随配置删除）")

def cmd_wyx_set(args):
    cfg = load_config()
    w = next((x for x in wyx_cfg(cfg)["accounts"] if x["alias"] == args.alias), None)
    if not w:
        raise SystemExit(f"无忧行未绑定 {args.alias}，先 wyx-add")
    w["hosting"] = args.state; save_config(cfg)
    print(wyx_status_text(cfg["accounts"], wyx_cfg(cfg)["accounts"]))

def cmd_wyx_status(args):
    cfg = load_config()
    print(wyx_status_text(cfg["accounts"], wyx_cfg(cfg)["accounts"]))
    if args.probe:  # 只做 TLS 连通性探测，不发送任何凭证
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((WYX_OFFICIAL_HOST, 443), timeout=8) as raw:
                with ctx.wrap_socket(raw, server_hostname=WYX_OFFICIAL_HOST):
                    print(f"官方接口 {WYX_OFFICIAL_HOST} TLS 连通（未发送凭证）")
        except Exception as e:
            print(f"官方接口连通性异常({type(e).__name__})，托管状态以官方App为准", file=sys.stderr)

def cmd_wyx_bridge_secret(_):
    cfg = load_config(); secret = secrets.token_urlsafe(24)
    wyx_cfg(cfg)["bridge_secret_hash"] = hash_code(secret); save_config(cfg)
    print("本机事件桥密钥（只显示这一次，配置里只存哈希）:\n" + secret)
    print(f"用法：POST http://127.0.0.1:{WYX_BRIDGE_PORT}/wyx/event，头 X-Wyx-Secret: <密钥>")

def cmd_wyx_event(args):
    cfg = load_config()
    text = apply_wyx_event(cfg, args.alias, args.kind, args.frm, args.text or "")
    save_config(cfg); print(text)


def cmd_master(args):
    cfg = load_config()
    master = find(cfg, args.alias)
    if not cfg.get("master_code_hash"):
        cfg["master_code_hash"] = hash_code(prompt_control_code("主号中控"))
        save_config(cfg)
        print("主号控制口令已设置（哈希存储），指令须以「口令 」开头")
    hub = Hub(cfg["accounts"], master_alias=master["alias"],
              code_hash=cfg["master_code_hash"],
              wyx_accounts=wyx_cfg(cfg)["accounts"])
    hub.on_summary = lambda text: hub.send_via(master, text)
    start_wyx_bridge(cfg, lambda text: hub.send_via(master, text))
    start_wyx_keeper(cfg, lambda text: hub.send_via(master, text), hub.stop)
    hub.on_master_command = lambda text: hub.send_via(master, hub.execute(text))
    hub.start()
    print(f"中控启动：主号={master['alias']}，共{len(cfg['accounts'])}个号。主号发「帮助」查看指令。", flush=True)
    hub.wait()

# ---------- 微信 iLink 直连控制端（纯本地，无第三方中转） ----------
# 协议依据腾讯 openclaw-weixin iLink：扫码绑 bot_token，getupdates 长轮询收、
# sendmessage 发（须回传 context_token）。凭证口令加密存本地 600。
ILINK_BASE = "https://ilinkai.weixin.qq.com"
ILINK_VERSION = "2.1.1"

def _ilink_headers(token=""):
    h = {"iLink-App-Id": "bot",
         "iLink-App-ClientVersion": str((2 << 16) | (1 << 8) | 1)}
    if token:
        h.update({"Content-Type": "application/json",
                  "AuthorizationType": "ilink_bot_token",
                  "Authorization": f"Bearer {token}",
                  "X-WECHAT-UIN": base64.b64encode(
                      str(secrets.randbelow(2**32)).encode()).decode()})
    return h

def _http_json(url, payload=None, headers=None, timeout=40):
    if not url.startswith("https://"):
        raise ValueError("只允许 https")
    data = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                 headers=headers or {})
    try:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*a,**k): return None
        opener=urllib.request.build_opener(_NoRedirect)
        with opener.open(req, timeout=timeout) as r:
            body = r.read(1_000_000)
    except urllib.error.HTTPError as e:
        body = e.read(1_000_000)
        if not body:
            raise ConnectionError(f"iLink HTTP {e.code}")
    return json.loads(body.decode()) if body else {}

def _valid_weixin_base(url):
    u = urlparse(url or "")
    host = u.hostname or ""
    if u.scheme == "https" and (host == "weixin.qq.com" or host.endswith(".weixin.qq.com")):
        return f"https://{host}"
    return ILINK_BASE

class ILinkControl:
    def __init__(self, cfg):
        w = cfg.get("wechat") or {}
        if not w.get("bot_token"):
            raise SystemExit("尚未绑定微信，先运行 wechat-login 扫码")
        self.token = secret_value(w["bot_token"], "微信 bot_token")
        self.bot_id = w.get("bot_id", "")
        self.user_id = w.get("user_id", "")
        self.base = _valid_weixin_base(w.get("baseurl", ""))
        self.code_hash = w.get("code_hash", "")
        self._state_file = HOME / "wechat-state.json"
        self.state = self._load_state()
        self._queue, self._q_lock, self._q_timer = [], threading.Lock(), None
        self.health = Health()
        self.on_alert = None  # 微信失效时经主号短信提醒（cmd_wechat 注入）
        self.disp = "【微信·ClawBot】"

    def _alert(self, text):
        if not text:
            return
        try:
            if self.on_alert and self.on_alert(text):
                return
        except Exception:
            pass
        print("[保活] 微信提醒无可用备用通道，仅记日志", file=sys.stderr, flush=True)

    def _check_context_stale(self):
        """context_token 靠用户消息维护：超23h未刷新，回复窗口将过期，经主号提醒发一条。"""
        at = self.state.get("context_token_at", 0)
        if not self.state.get("context_token") or not at:
            return
        if time.time() - at > 23 * 3600:
            alert = self.health.fail("wechat-context", self.disp, force=True)
            if alert:
                self._alert("【保活】微信会话将过期，请在微信 ClawBot 主动发一条"
                            "（如：口令 状态）刷新会话，否则汇总/提醒可能发不出")
        else:
            self.health.ok("wechat-context", self.disp)

    def _load_state(self):
        try:
            blob = self._state_file.read_text(encoding="utf-8").strip()
            return json.loads(decrypt_secret(blob, passphrase())) if blob else {}
        except Exception:
            return {}

    def _save_state(self):
        # 游标/context_token 同属敏感数据：口令加密 + 600
        try:
            HOME.mkdir(parents=True, exist_ok=True); os.chmod(HOME, 0o700)
            if self._state_file.is_symlink(): return
            fd = os.open(self._state_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os,"O_NOFOLLOW",0), 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(encrypt_secret(json.dumps(self.state), passphrase()))
            os.chmod(self._state_file, 0o600)
        except Exception:
            pass

    def send_wechat(self, text):
        ctx = self.state.get("context_token", "")
        if not self.user_id or not ctx:
            print("[微信] 尚无会话，先在微信 ClawBot 主动发一条（如：口令 帮助）",
                  file=sys.stderr, flush=True)
            return False
        try:
            _http_json(f"{self.base}/ilink/bot/sendmessage",
                {"msg": {"to_user_id": self.user_id, "client_id": uuid.uuid4().hex,
                         "message_type": 2, "message_state": 2, "context_token": ctx,
                         "item_list": [{"type": 1, "text_item": {"text": text[:4000]}}]},
                 "base_info": {"channel_version": ILINK_VERSION}},
                headers=_ilink_headers(self.token), timeout=15)
            return True
        except Exception as e:
            print(f"[微信] 回复失败: {scrub(e)}", file=sys.stderr, flush=True)
            return False

    def queue_summary(self, text):
        with self._q_lock:
            if len(self._queue) < 50:
                self._queue.append(text)
            if self._q_timer is None:
                self._q_timer = threading.Timer(5, self._flush_queue)
                self._q_timer.daemon = True
                self._q_timer.start()

    def _flush_queue(self):
        with self._q_lock:
            items, self._queue, self._q_timer = self._queue, [], None
        if items:
            self.send_wechat("\n".join(items))

    def poll_loop(self, hub, stop):
        backoff = 2
        while not stop.is_set():
            try:
                r = _http_json(f"{self.base}/ilink/bot/getupdates",
                    {"get_updates_buf": self.state.get("buf", ""),
                     "base_info": {"channel_version": ILINK_VERSION}},
                    headers=_ilink_headers(self.token), timeout=40)
                if r.get("errcode") == -14:
                    print("[微信] 会话超时，暂停1小时后恢复", file=sys.stderr, flush=True)
                    self._alert(self.health.fail("wechat", self.disp, auth=True, force=True))
                    stop.wait(3600); continue
                if r.get("errcode") not in (None, 0):
                    # 非零 errcode 多为 token 失效/被踢：连续多次经主号提醒重新扫码
                    self._alert(self.health.fail("wechat", self.disp, auth=True))
                    print(f"[微信] iLink errcode={r.get('errcode')}，{backoff}s后重试",
                          file=sys.stderr, flush=True)
                    stop.wait(backoff); backoff = min(backoff * 2, 60); continue
                backoff = 2
                recovered = self.health.ok("wechat", self.disp)
                if recovered:
                    # 微信已恢复：优先微信本身通知，失败走主号
                    if not self.send_wechat(recovered):
                        self._alert(recovered)
                self._check_context_stale()
                if r.get("get_updates_buf") is not None:
                    self.state["buf"] = r["get_updates_buf"]
                seen = self.state.setdefault("seen_ids", [])
                for msg in (r.get("msgs") or [])[:20]:
                    mid = str(msg.get("message_id") or msg.get("client_id") or "")
                    if mid and mid in seen:
                        continue
                    if mid:
                        seen.append(mid)
                    # 防冒充：只认扫码绑定的本人微信号，且须带控制口令（Hub 校验）
                    if msg.get("message_type") != 1 or msg.get("from_user_id") != self.user_id:
                        continue
                    if msg.get("context_token"):
                        self.state["context_token"] = msg["context_token"]
                        self.state["context_token_at"] = time.time()
                    text = "".join((it.get("text_item") or {}).get("text", "")
                                   for it in (msg.get("item_list") or [])
                                   if it.get("type") == 1).strip()[:2000]
                    if not text or text.startswith(("【中控】", "【汇总】", "【保活】", "【无忧行】")):
                        continue
                    threading.Thread(
                        target=lambda c=text: self.send_wechat(hub.execute(c)),
                        daemon=True).start()
                self.state["seen_ids"] = seen[-200:]
                self._save_state()
            except Exception as e:
                if stop.is_set():
                    break
                self._alert(self.health.fail("wechat", self.disp,
                                             auth=_is_auth_error(e)))
                print(f"[微信] 长轮询失败({type(e).__name__})，{backoff}s后重试",
                      file=sys.stderr, flush=True)
                stop.wait(backoff)
                backoff = min(backoff * 2, 60)

def cmd_wechat_login(_):
    cfg = load_config()
    p = required_passphrase()
    base = ILINK_BASE
    for attempt in range(3):
        r = _http_json(f"{base}/ilink/bot/get_bot_qrcode?bot_type=3",
                       headers=_ilink_headers(), timeout=15)
        qrcode, img = r.get("qrcode", ""), r.get("qrcode_img_content", "")
        if not qrcode:
            raise SystemExit("获取二维码失败，请重试")
        if img.startswith("data:image"):
            HOME.mkdir(parents=True, exist_ok=True); os.chmod(HOME, 0o700)
            path = HOME / "wechat-qr.png"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(base64.b64decode(img.split(",", 1)[-1]))
            print(f"二维码图片已保存: {path}（打开后用微信扫码）")
        elif img:
            print(f"用微信打开/扫码此链接绑定 ClawBot:\n{img}")
        print("等待扫码确认（约5分钟有效）…", flush=True)
        verify = ""
        deadline = time.time() + 300
        while time.time() < deadline:
            q = f"{base}/ilink/bot/get_qrcode_status?qrcode={quote(qrcode,safe='')}"
            if verify:
                q += f"&verify_code={quote(verify,safe='')}"
            st = _http_json(q, headers=_ilink_headers(), timeout=35)
            status = st.get("status", "")
            if status == "confirmed" and st.get("bot_token"):
                code = prompt_control_code("微信")
                cfg["wechat"] = {
                    "bot_token": encrypt_secret(st["bot_token"], p),
                    "bot_id": st.get("ilink_bot_id", ""),
                    "user_id": st.get("ilink_user_id", ""),
                    "baseurl": _valid_weixin_base(st.get("baseurl", "")),
                    "code_hash": hash_code(code)}
                save_config(cfg)
                print("微信绑定成功，bot_token 已口令加密存本地。下一步: wechat")
                return
            if status == "scaned_but_redirect" and st.get("redirect_host"):
                base = _valid_weixin_base("https://" + st["redirect_host"])
            elif status == "need_verifycode":
                verify = input("输入微信里显示的验证码: ").strip()
            elif status == "expired":
                print("二维码过期，刷新…"); break
            elif status == "verify_code_blocked":
                raise SystemExit("验证码尝试过多，请稍后再试")
            time.sleep(2)
    raise SystemExit("扫码超时，请重新运行 wechat-login")

def cmd_wechat_check(_):
    w = load_config().get("wechat") or {}
    if not w.get("bot_token"):
        print("未绑定微信，先 wechat-login"); return
    print(f"微信已绑定 bot={mask(w.get('bot_id',''))} user={mask(w.get('user_id',''))} "
          f"凭证={'口令加密' if w['bot_token'].startswith('enc1:') else '旧明文待迁移'}")

def cmd_wechat(_):
    cfg = load_config()
    if not cfg["accounts"]:
        raise SystemExit("暂无移动号码，先 add")
    wx = ILinkControl(cfg)
    # 备用提醒号：CMCC_MASTER_ALIAS 指定，否则第一个号；移动号失效走微信，微信失效走该号
    alert_alias = os.environ.get("CMCC_MASTER_ALIAS") or cfg["accounts"][0]["alias"]
    if alert_alias not in {a["alias"] for a in cfg["accounts"]}:
        alert_alias = cfg["accounts"][0]["alias"]
    hub = Hub(cfg["accounts"], on_summary=wx.queue_summary, code_hash=wx.code_hash,
              on_alert=wx.send_wechat, alert_alias=alert_alias,
              wyx_accounts=wyx_cfg(cfg)["accounts"])
    start_wyx_bridge(cfg, wx.queue_summary)
    start_wyx_keeper(cfg, wx.queue_summary, hub.stop)
    alert_acct = next(a for a in cfg["accounts"] if a["alias"] == alert_alias)
    wx.on_alert = lambda text: hub.send_via(alert_acct, text)
    hub.start()
    print(f"微信 iLink 控制启动：共{len(cfg['accounts'])}个移动号，"
          "微信 ClawBot 发「口令 帮助」查看指令。", flush=True)
    threading.Thread(target=wx.poll_loop, args=(hub, hub.stop), daemon=True).start()
    hub.wait()

# ---------- PC端：本地Web管理界面（仅127.0.0.1，访问密码+配置口令） ----------
# 安全：硬编码只绑回环地址（不接受局域网/公网连接）、Host校验防DNS重绑定、
# 访问密码scrypt哈希（或环境变量注入不落盘）、登录限流锁定、会话随机令牌
# HttpOnly+SameSite=Strict Cookie、POST须CSRF令牌+Origin校验、CSP锁定零第三方
# 资源、响应no-store、请求体上限、审计日志零凭证零正文。PC端只做管理与状态
# 查看，不启动微信/主号常驻（避免与已运行中控重复登录互踢），常驻仍用原命令。
PC_DEFAULT_PORT = 18766
_PC_SESSION_IDLE = 1800       # 30分钟无操作自动退出
_PC_SESSION_MAX = 8 * 3600    # 会话最长8小时
_PC_BODY_MAX = 16384

def _pc_audit(action, detail=""):
    """审计日志：只记动作与别名，scrub脱敏，绝不记密码/Key/令牌/正文。"""
    try:
        HOME.mkdir(parents=True, exist_ok=True); os.chmod(HOME, 0o700)
        path = HOME / "pc.log"
        if path.exists() and path.stat().st_size > 1_000_000:
            os.replace(path, HOME / "pc.log.1")
        line = (f"{time.strftime('%Y-%m-%d %H:%M:%S')} {action} "
                f"{scrub(detail)[:200]}\n")
        line = re.sub(r"1\d{10}", lambda m: mask_phone(m.group()), line)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND
                     | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(line)
        os.chmod(path, 0o600)
    except Exception:
        pass

def _pc_tail(path, lines=200):
    try:
        if not path.exists() or path.is_symlink():
            return ""
        with open(path, "rb") as f:
            f.seek(0, 2); size = f.tell()
            f.seek(max(0, size - 262144))
            text = f.read().decode("utf-8", "ignore")
        text = re.sub(r"1\d{10}", lambda m: mask_phone(m.group()), scrub(text))
        return "\n".join(text.splitlines()[-lines:])
    except Exception:
        return ""

def _pc_encrypted_secrets(cfg):
    out = [a.get("api_key", "") for a in cfg.get("accounts", [])]
    out += [w.get("token", "") for w in (cfg.get("wuyouxing") or {}).get("accounts", [])]
    out.append((cfg.get("wechat") or {}).get("bot_token", ""))
    out.append((cfg.get("wuyouxing") or {}).get("protocol_enc", ""))
    return [s for s in out if isinstance(s, str) and s.startswith("enc1:")]

def _pc_unlock_passphrase(cfg, provided):
    """校验配置口令（能解密已有凭证才算对），通过后仅存进程内存。"""
    global _PASSPHRASE
    pw = (provided or "").strip() or passphrase()
    if not pw:
        return False, "请输入配置口令（加密存储凭证用，首次使用即设定）"
    if len(pw) < 6:
        return False, "配置口令至少6位"
    for blob in _pc_encrypted_secrets(cfg):
        try:
            decrypt_secret(blob, pw)
        except Exception:
            return False, "配置口令不正确"
        break
    _PASSPHRASE = pw
    # 旧明文凭证顺手迁移为口令加密
    changed = False
    for a in cfg.get("accounts", []):
        if a.get("api_key") and not a["api_key"].startswith("enc1:"):
            a["api_key"] = encrypt_secret(a["api_key"], pw); changed = True
    for w in (cfg.get("wuyouxing") or {}).get("accounts", []):
        if w.get("token") and not w["token"].startswith("enc1:"):
            w["token"] = encrypt_secret(w["token"], pw); changed = True
    wx = cfg.get("wechat") or {}
    if wx.get("bot_token") and not wx["bot_token"].startswith("enc1:"):
        wx["bot_token"] = encrypt_secret(wx["bot_token"], pw); changed = True
    if changed:
        save_config(cfg)
    return True, ""

def _pc_status(cfg):
    wyx = {w["alias"]: w for w in (cfg.get("wuyouxing") or {}).get("accounts", [])}
    accounts = []
    for a in cfg.get("accounts", []):
        w = wyx.get(a["alias"])
        accounts.append({
            "alias": a["alias"], "note": a.get("note", ""),
            "phone": mask_phone(a.get("phone", "")),
            "key_encrypted": str(a.get("api_key", "")).startswith("enc1:"),
            "wyx": None if w is None else {
                "hosting": w.get("hosting", "unknown"),
                "has_token": bool(w.get("token")),
                "token_encrypted": str(w.get("token", "")).startswith("enc1:"),
                "last_ok_at": w.get("last_ok_at") or None,
                "last_event_at": w.get("last_event_at") or None,
                "last_event_type": w.get("last_event_type", ""),
                "auth_fails": w.get("auth_fails", 0),
            }})
    wx = cfg.get("wechat") or {}
    return {
        "accounts": accounts,
        "wechat": {"bound": bool(wx.get("bot_token")),
                   "bot_id": mask(wx.get("bot_id", "")) if wx.get("bot_id") else "",
                   "user_id": mask(wx.get("user_id", "")) if wx.get("user_id") else "",
                   "token_encrypted": str(wx.get("bot_token", "")).startswith("enc1:")},
        "master_code_set": bool(cfg.get("master_code_hash")),
        "wyx_bridge_secret_set": bool((cfg.get("wuyouxing") or {}).get("bridge_secret_hash")),
        "pc_password_env": bool(os.environ.get("CMCC_PC_PASSWORD")),
        "home": str(HOME),
    }

_PC_HTML = """<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>cmcc-multi PC管理</title><link rel="stylesheet" href="/app.css"></head>
<body><header><h1>cmcc-multi PC管理</h1><span id="who"></span>
<button id="logout" class="hidden">退出登录</button></header>
<main>
<section id="login" class="card hidden"><h2>登录</h2>
<p class="muted">仅本机访问。访问密码保护管理界面，配置口令用于解密本地凭证，两者都只在本机校验、不出机器。</p>
<label>访问密码<input id="pw" type="password" autocomplete="current-password"></label>
<label>配置口令<input id="pp" type="password" autocomplete="off" placeholder="加密存储凭证的口令（首次即设定，至少6位）"></label>
<button id="loginBtn">登录</button><p id="loginErr" class="err"></p></section>
<div id="app" class="hidden">
<section class="card"><h2>号码 / 备注 / 无忧行托管</h2><div id="accounts"></div>
<h3>添加号码</h3><div class="row">
<input id="newAlias" placeholder="别名 如 sub1"><input id="newPhone" placeholder="手机号" inputmode="numeric">
<input id="newNote" placeholder="备注 如 工作"><input id="newKey" type="password" placeholder="Channel API Key（ak_/app_）" autocomplete="off">
<button id="addBtn">添加</button></div>
<p class="muted">Key 只在本机口令加密存储，界面永不回显。无忧行先绑副卡试托管。</p></section>
<section class="card"><h2>微信控制 / 中控状态</h2><div id="wechat"></div>
<p class="muted">PC端只查看状态、不启动常驻，避免与已运行中控重复登录互踢。绑定微信：终端运行 wechat-login；常驻控制：wechat 或 master 主号别名。</p></section>
<section class="card"><h2>日志</h2><button id="logBtn">刷新日志</button>
<pre id="logs"></pre><p class="muted">日志已脱敏（零凭证、零正文、号码打码）。</p></section>
<section class="card"><h2>修改访问密码</h2><div class="row">
<input id="curPw" type="password" placeholder="当前访问密码" autocomplete="current-password">
<input id="newPw" type="password" placeholder="新访问密码（至少8位）" autocomplete="new-password">
<button id="pwBtn">修改</button></div><p id="pwMsg" class="muted"></p></section>
</div><p id="msg" class="err"></p></main>
<script src="/app.js"></script></body></html>"""

_PC_CSS = """body{font-family:system-ui,sans-serif;margin:0;background:#111;color:#eee}
header{display:flex;gap:12px;align-items:center;padding:14px 20px;background:#1b1b1b}
h1{font-size:18px;margin:0;flex:1}main{max-width:960px;margin:0 auto;padding:16px}
.card{background:#1e1e1e;border:1px solid #333;border-radius:12px;padding:16px;margin-bottom:16px}
label{display:block;margin:10px 0}input,select{background:#111;color:#eee;border:1px solid #444;
border-radius:8px;padding:8px;margin:4px 4px 4px 0}label input{display:block;width:100%;box-sizing:border-box}
button{background:#2563eb;color:#fff;border:0;border-radius:8px;padding:8px 14px;cursor:pointer;margin:4px 4px 4px 0}
button.danger{background:#b91c1c}button.ghost{background:#374151}
.row{display:flex;flex-wrap:wrap;align-items:center}.hidden{display:none}
.muted{color:#9ca3af;font-size:13px}.err{color:#f87171;min-height:1em}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #333;text-align:left;vertical-align:top}
pre{background:#0a0a0a;border:1px solid #333;border-radius:8px;padding:12px;overflow:auto;
max-height:360px;white-space:pre-wrap;font-size:12px}.badge{padding:2px 8px;border-radius:99px;background:#374151}
.badge.on{background:#166534}.badge.off{background:#7f1d1d}"""

_PC_JS = """"use strict";
let csrf="";
const $=id=>document.getElementById(id);
function el(tag,text,cls){const e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e;}
async function api(path,body){
  const opt={headers:{}};
  if(body!==undefined){opt.method="POST";opt.headers["Content-Type"]="application/json";
    opt.headers["X-CSRF"]=csrf;opt.body=JSON.stringify(body);}
  const r=await fetch(path,opt);let d={};try{d=await r.json();}catch(e){}
  if(!r.ok)throw new Error(d.error||("请求失败 "+r.status));
  return d;}
function showErr(e){$("msg").textContent=e.message||String(e);}
async function refresh(){
  try{const d=await api("/api/status");csrf=d.csrf||csrf;
    $("login").classList.add("hidden");$("app").classList.remove("hidden");
    $("logout").classList.remove("hidden");$("who").textContent="本机管理 · "+d.home;
    render(d);loadLogs();
  }catch(e){$("login").classList.remove("hidden");$("app").classList.add("hidden");
    $("logout").classList.add("hidden");}}
function render(d){
  const box=$("accounts");box.textContent="";
  if(!d.accounts.length)box.appendChild(el("p","暂无号码，在下方添加。","muted"));
  const t=el("table");const hr=el("tr");
  ["别名","手机号","备注","无忧行托管","操作"].forEach(h=>hr.appendChild(el("th",h)));
  t.appendChild(hr);
  d.accounts.forEach(a=>{
    const tr=el("tr");
    tr.appendChild(el("td",a.alias));tr.appendChild(el("td",a.phone));
    const tdNote=el("td");const inp=el("input");inp.value=a.note;inp.placeholder="备注";inp.maxLength=30;
    const save=el("button","保存备注","ghost");
    save.onclick=async()=>{try{await api("/api/accounts/note",{alias:a.alias,note:inp.value});refresh();}catch(e){showErr(e);}};
    tdNote.append(inp,save);tr.appendChild(tdNote);
    const tdWyx=el("td");
    if(!a.wyx){const b=el("button","绑定无忧行","ghost");
      b.onclick=async()=>{try{await api("/api/wyx/add",{alias:a.alias});refresh();}catch(e){showErr(e);}};
      tdWyx.append(el("span","未绑定 ","muted"),b);
    }else{
      const names={on:"托管中",off:"未托管",unknown:"状态未知"};
      const badge=el("span",names[a.wyx.hosting]||a.wyx.hosting,"badge "+a.wyx.hosting);
      const sel=el("select");
      [["on","托管中"],["off","未托管"],["unknown","状态未知"]].forEach(([v,n])=>{
        const o=el("option",n);o.value=v;if(v===a.wyx.hosting)o.selected=true;sel.appendChild(o);});
      sel.onchange=async()=>{try{await api("/api/wyx/set",{alias:a.alias,state:sel.value});refresh();}catch(e){showErr(e);}};
      const un=el("button","解绑","ghost");
      un.onclick=async()=>{if(!confirm("解绑 "+a.alias+" 的无忧行？令牌随之删除。"))return;
        try{await api("/api/wyx/remove",{alias:a.alias});refresh();}catch(e){showErr(e);}};
      tdWyx.append(badge,el("br"),sel,un);
      const extra=[];
      extra.push(a.wyx.has_token?(a.wyx.token_encrypted?"令牌已加密":"令牌旧明文"):"未存令牌");
      if(a.wyx.last_event_at)extra.push("最近"+a.wyx.last_event_type+" "+new Date(a.wyx.last_event_at*1000).toLocaleString());
      if(a.wyx.auth_fails)extra.push("连续失效 "+a.wyx.auth_fails+" 次");
      tdWyx.appendChild(el("div",extra.join(" · "),"muted"));
    }
    tr.appendChild(tdWyx);
    const tdOp=el("td");const del=el("button","删除号码","danger");
    del.onclick=async()=>{if(!confirm("删除号码 "+a.alias+"？其无忧行绑定与令牌一并删除。"))return;
      try{await api("/api/accounts/remove",{alias:a.alias});refresh();}catch(e){showErr(e);}};
    tdOp.appendChild(del);tr.appendChild(tdOp);t.appendChild(tr);});
  if(d.accounts.length)box.appendChild(t);
  const w=$("wechat");w.textContent="";
  const lines=[
    "微信 ClawBot："+(d.wechat.bound?("已绑定 bot="+d.wechat.bot_id+" user="+d.wechat.user_id+
      (d.wechat.token_encrypted?"（令牌口令加密）":"（令牌旧明文）")):"未绑定"),
    "主号中控控制口令："+(d.master_code_set?"已设置":"未设置（首次 master 时设置）"),
    "无忧行事件桥密钥："+(d.wyx_bridge_secret_set?"已设置":"未设置（wyx-bridge-secret 生成）")];
  lines.forEach(s=>w.appendChild(el("p",s)));
  if(d.pc_password_env)$("pwMsg").textContent="访问密码由环境变量 CMCC_PC_PASSWORD 管理，界面内不可修改。";
}
async function loadLogs(){
  try{const d=await api("/api/logs");
    $("logs").textContent=(d.pc||"（暂无PC日志）")+(d.cmcc?"\\n--- cmcc.log ---\\n"+d.cmcc:"");
  }catch(e){showErr(e);}}
$("loginBtn").onclick=async()=>{
  $("loginErr").textContent="";
  try{const d=await api("/api/login",{password:$("pw").value,passphrase:$("pp").value});
    csrf=d.csrf;$("pw").value="";$("pp").value="";refresh();
  }catch(e){$("loginErr").textContent=e.message;}};
$("logout").onclick=async()=>{try{await api("/api/logout",{});}catch(e){}location.reload();};
$("addBtn").onclick=async()=>{
  try{await api("/api/accounts",{alias:$("newAlias").value,phone:$("newPhone").value,
    note:$("newNote").value,key:$("newKey").value});
    $("newKey").value="";$("newAlias").value="";$("newPhone").value="";$("newNote").value="";
    $("msg").textContent="";refresh();
  }catch(e){showErr(e);}};
$("logBtn").onclick=loadLogs;
$("pwBtn").onclick=async()=>{
  try{await api("/api/pc/password",{current:$("curPw").value,new_password:$("newPw").value});
    $("curPw").value="";$("newPw").value="";
    $("pwMsg").textContent="已修改，请重新登录。";setTimeout(()=>location.reload(),800);
  }catch(e){$("pwMsg").textContent=e.message;}};
refresh();
"""

def cmd_pc(args):
    import http.server
    from http.cookies import SimpleCookie
    port = args.port or _env_int("CMCC_PC_PORT", PC_DEFAULT_PORT, 1024, 65535)
    cfg = load_config()
    env_pw = os.environ.get("CMCC_PC_PASSWORD", "")
    if env_pw and len(env_pw) < 8:
        raise SystemExit("CMCC_PC_PASSWORD 至少8位")
    if not env_pw and not (cfg.get("pc") or {}).get("password_hash"):
        if not sys.stdin.isatty():
            raise SystemExit("首次运行请在终端交互设置PC访问密码，"
                             "或设置环境变量 CMCC_PC_PASSWORD（至少8位）")
        while True:
            pw = getpass.getpass("设置PC管理访问密码（至少8位，不回显）: ")
            if len(pw) >= 8 and pw == getpass.getpass("再输一次确认: "):
                break
            print("访问密码至少8位且两次一致")
        cfg.setdefault("pc", {})["password_hash"] = hash_code(pw)
        save_config(cfg); print("PC访问密码已设置（scrypt哈希存储）")

    state = {"sessions": {}, "fails": 0, "lock_until": 0.0,
             "lock": threading.Lock(), "cfg_lock": threading.Lock()}

    def check_password(cfg_now, pw):
        if env_pw:
            return hmac.compare_digest(pw, env_pw)
        stored = (cfg_now.get("pc") or {}).get("password_hash", "")
        return bool(stored) and verify_code(pw, stored)

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "cmcc-pc"; sys_version = ""
        timeout = 15
        def log_message(self, *a):
            pass  # 不记访问日志正文/来源，审计走 _pc_audit
        def _send(self, status, body, ctype="application/json", extra=None):
            if isinstance(body, (dict, list)):
                body = json.dumps(body, ensure_ascii=False).encode()
            elif isinstance(body, str):
                body = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
            self.send_header("Content-Security-Policy",
                "default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
                "form-action 'self'; frame-ancestors 'none'")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)
        def _host_ok(self):
            return self.headers.get("Host", "") in (
                f"127.0.0.1:{port}", f"localhost:{port}")
        def _origin_ok(self):
            for h in ("Origin", "Referer"):
                v = self.headers.get(h, "")
                if v and urlparse(v).netloc not in (f"127.0.0.1:{port}", f"localhost:{port}"):
                    return False
            return True
        def _session(self):
            try:
                cookie = SimpleCookie(self.headers.get("Cookie", ""))
                token = cookie["cmcc_pc_session"].value
            except Exception:
                return None, None
            key = hashlib.sha256(token.encode()).hexdigest()
            with state["lock"]:
                s = state["sessions"].get(key)
                if not s:
                    return None, None
                now = time.time()
                if now - s["last"] > _PC_SESSION_IDLE or now - s["created"] > _PC_SESSION_MAX:
                    del state["sessions"][key]
                    return None, None
                s["last"] = now
                return key, s
        def do_GET(self):
            if not self._host_ok():
                return self._send(403, {"error": "拒绝：仅本机访问"})
            path = urlparse(self.path).path
            if path == "/":
                return self._send(200, _PC_HTML, "text/html; charset=utf-8")
            if path == "/app.css":
                return self._send(200, _PC_CSS, "text/css; charset=utf-8")
            if path == "/app.js":
                return self._send(200, _PC_JS, "text/javascript; charset=utf-8")
            key, s = self._session()
            if not s:
                return self._send(401, {"error": "未登录或会话过期"})
            if path == "/api/status":
                with state["cfg_lock"]:
                    data = _pc_status(load_config())
                data["csrf"] = s["csrf"]
                return self._send(200, data)
            if path == "/api/logs":
                return self._send(200, {"pc": _pc_tail(HOME / "pc.log"),
                                        "cmcc": _pc_tail(HOME / "cmcc.log")})
            return self._send(404, {"error": "不存在"})
        def do_POST(self):
            if not self._host_ok() or not self._origin_ok():
                return self._send(403, {"error": "拒绝：来源校验失败"})
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > _PC_BODY_MAX:
                return self._send(413, {"error": "请求过大"})
            try:
                data = json.loads(self.rfile.read(n) or b"{}")
                if not isinstance(data, dict):
                    raise ValueError
            except Exception:
                return self._send(400, {"error": "JSON格式不对"})
            path = urlparse(self.path).path
            if path == "/api/login":
                return self._login(data)
            key, s = self._session()
            if not s:
                return self._send(401, {"error": "未登录或会话过期"})
            if not hmac.compare_digest(self.headers.get("X-CSRF", ""), s["csrf"]):
                return self._send(403, {"error": "CSRF校验失败，请刷新页面"})
            try:
                with state["cfg_lock"]:
                    result = self._mutate(path, data, key)
                return self._send(200, result)
            except SystemExit as e:      # clean_*/find 的校验提示
                return self._send(400, {"error": str(e)})
            except ValueError as e:
                return self._send(400, {"error": str(e)})
        def _login(self, data):
            now = time.time()
            with state["lock"]:
                if now < state["lock_until"]:
                    return self._send(429, {"error": "登录失败过多，已锁定5分钟"})
            pw = str(data.get("password", ""))[:200]
            with state["cfg_lock"]:
                cfg_now = load_config()
                ok_pw = check_password(cfg_now, pw)
                ok_pp, msg = (False, "")
                if ok_pw:
                    ok_pp, msg = _pc_unlock_passphrase(
                        cfg_now, str(data.get("passphrase", ""))[:200])
            if not (ok_pw and ok_pp):
                with state["lock"]:
                    state["fails"] += 1
                    if state["fails"] >= 5:
                        state["fails"] = 0
                        state["lock_until"] = now + 300
                _pc_audit("login_fail")
                time.sleep(1)  # 拖慢爆破
                return self._send(401, {"error": msg if ok_pw else "访问密码不正确"})
            with state["lock"]:
                state["fails"] = 0
                token = secrets.token_urlsafe(32)
                csrf = secrets.token_urlsafe(32)
                state["sessions"][hashlib.sha256(token.encode()).hexdigest()] = {
                    "csrf": csrf, "created": now, "last": now}
            _pc_audit("login_ok")
            return self._send(200, {"ok": True, "csrf": csrf},
                extra={"Set-Cookie": f"cmcc_pc_session={token}; Path=/; "
                       "HttpOnly; SameSite=Strict"})
        def _mutate(self, path, data, session_key):
            cfg_now = load_config()
            if path == "/api/logout":
                with state["lock"]:
                    state["sessions"].pop(session_key, None)
                _pc_audit("logout")
                return {"ok": True}
            if path == "/api/accounts":
                alias = clean_alias(data.get("alias", ""))
                phone = clean_phone(data.get("phone", ""))
                note = clean_note(data.get("note", ""))
                key = clean_key(data.get("key", ""))
                if any(a["alias"] == alias for a in cfg_now["accounts"]):
                    raise ValueError(f"别名已存在: {alias}")
                cfg_now["accounts"].append({
                    "alias": alias, "phone": phone, "note": note,
                    "api_key": encrypt_secret(key, required_passphrase())})
                save_config(cfg_now); _pc_audit("account_add", alias)
                return {"ok": True}
            if path == "/api/accounts/note":
                acct = find(cfg_now, clean_alias(data.get("alias", "")))
                acct["note"] = clean_note(data.get("note", ""))
                save_config(cfg_now); _pc_audit("account_note", acct["alias"])
                return {"ok": True}
            if path == "/api/accounts/remove":
                alias = clean_alias(data.get("alias", ""))
                find(cfg_now, alias)
                cfg_now["accounts"] = [a for a in cfg_now["accounts"]
                                       if a["alias"] != alias]
                w = wyx_cfg(cfg_now)
                w["accounts"] = [x for x in w["accounts"] if x["alias"] != alias]
                save_config(cfg_now); _pc_audit("account_remove", alias)
                return {"ok": True}
            if path == "/api/wyx/add":
                alias = clean_alias(data.get("alias", ""))
                find(cfg_now, alias)
                w = wyx_cfg(cfg_now)
                if any(x["alias"] == alias for x in w["accounts"]):
                    raise ValueError(f"无忧行已绑定 {alias}")
                w["accounts"].append({"alias": alias, "hosting": "unknown",
                                      "added_at": time.time()})
                save_config(cfg_now); _pc_audit("wyx_add", alias)
                return {"ok": True}
            if path == "/api/wyx/set":
                alias = clean_alias(data.get("alias", ""))
                state_v = str(data.get("state", ""))
                if state_v not in ("on", "off", "unknown"):
                    raise ValueError("托管状态须为 on/off/unknown")
                entry = next((x for x in wyx_cfg(cfg_now)["accounts"]
                              if x["alias"] == alias), None)
                if not entry:
                    raise ValueError(f"无忧行未绑定 {alias}，先绑定")
                entry["hosting"] = state_v
                save_config(cfg_now); _pc_audit("wyx_set", f"{alias} {state_v}")
                return {"ok": True}
            if path == "/api/wyx/remove":
                alias = clean_alias(data.get("alias", ""))
                w = wyx_cfg(cfg_now)
                w["accounts"] = [x for x in w["accounts"] if x["alias"] != alias]
                save_config(cfg_now); _pc_audit("wyx_remove", alias)
                return {"ok": True}
            if path == "/api/pc/password":
                if env_pw:
                    raise ValueError("访问密码由环境变量管理，界面内不可修改")
                if not check_password(cfg_now, str(data.get("current", ""))[:200]):
                    raise ValueError("当前访问密码不正确")
                new_pw = str(data.get("new_password", ""))
                if len(new_pw) < 8 or len(new_pw) > 200:
                    raise ValueError("新访问密码至少8位")
                cfg_now.setdefault("pc", {})["password_hash"] = hash_code(new_pw)
                save_config(cfg_now)
                with state["lock"]:
                    state["sessions"].clear()  # 改密后全部会话失效，重新登录
                _pc_audit("pc_password_change")
                return {"ok": True}
            raise ValueError("不存在的操作")

    try:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError as e:
        raise SystemExit(f"PC管理端口 {port} 启动失败（可能已被占用）: {e.strerror or e}")
    url = f"http://127.0.0.1:{port}/"
    print(f"PC管理已启动（仅本机 127.0.0.1，不对外）: {url}\n"
          "关闭此窗口/Ctrl+C 退出。微信/主号常驻请另行运行 wechat / master。", flush=True)
    _pc_audit("pc_start", f"port={port}")
    if not args.no_browser:
        threading.Timer(0.5, lambda: __import__("webbrowser").open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nPC管理已退出")
    finally:
        server.server_close()


def main():
    ap = argparse.ArgumentParser(prog="cmcc-multi", description="移动多号直连 + 主号/微信iLink直连控制（纯本地无第三方）")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)
    p = sub.add_parser("add", help="添加号码（Key本地输入不回显）")
    p.add_argument("alias"); p.add_argument("phone"); p.add_argument("--note", default="")
    p.set_defaults(fn=cmd_add)
    sub.add_parser("list").set_defaults(fn=cmd_list)
    p = sub.add_parser("remove"); p.add_argument("alias"); p.set_defaults(fn=cmd_remove)
    p = sub.add_parser("note"); p.add_argument("alias"); p.add_argument("note"); p.set_defaults(fn=cmd_note)
    p = sub.add_parser("check", help="联网验证Key认证")
    p.add_argument("alias", nargs="?"); p.add_argument("--all", action="store_true"); p.set_defaults(fn=cmd_check)
    p = sub.add_parser("send", help="单发/群发文本")
    p.add_argument("alias", nargs="?"); p.add_argument("--all", action="store_true", help="群发全部账号（各发给自己号码）")
    p.add_argument("--to", default="", help="目标号码，默认该账号自己号码")
    p.add_argument("--text", required=True); p.set_defaults(fn=cmd_send)
    p = sub.add_parser("listen", help="监听收消息（多号并发，自动重连）")
    p.add_argument("alias", nargs="?"); p.add_argument("--all", action="store_true")
    p.add_argument("--once", action="store_true", help="收到一条就退出")
    p.set_defaults(fn=cmd_listen)
    p = sub.add_parser("master", help="中控集体管理（主号发指令控制全部号码）")
    p.add_argument("alias", help="主号别名"); p.set_defaults(fn=cmd_master)
    p = sub.add_parser("pc", help="PC端本地Web管理（仅127.0.0.1，访问密码）")
    p.add_argument("--port", type=int, default=0, help="端口，默认18766或CMCC_PC_PORT")
    p.add_argument("--no-browser", action="store_true", help="不自动打开浏览器")
    p.set_defaults(fn=cmd_pc)
    sub.add_parser("wechat-login", help="微信扫码绑定 iLink（纯本地直连）").set_defaults(fn=cmd_wechat_login)
    sub.add_parser("wechat-check", help="查看微信绑定状态").set_defaults(fn=cmd_wechat_check)
    sub.add_parser("wechat", help="微信 iLink 控制移动多号（常驻）").set_defaults(fn=cmd_wechat)
    p = sub.add_parser("wyx-add", help="绑定无忧行到已有别名（副卡优先，令牌加密）")
    p.add_argument("alias"); p.set_defaults(fn=cmd_wyx_add)
    sub.add_parser("wyx-list", help="无忧行绑定/托管状态").set_defaults(fn=cmd_wyx_list)
    p = sub.add_parser("wyx-remove"); p.add_argument("alias"); p.set_defaults(fn=cmd_wyx_remove)
    p = sub.add_parser("wyx-set", help="标记托管状态 on/off/unknown")
    p.add_argument("alias"); p.add_argument("state", choices=["on", "off", "unknown"])
    p.set_defaults(fn=cmd_wyx_set)
    p = sub.add_parser("wyx-status", help="无忧行托管状态（--probe 只测官方接口连通性）")
    p.add_argument("--probe", action="store_true"); p.set_defaults(fn=cmd_wyx_status)
    sub.add_parser("wyx-bridge-secret", help="生成本机事件桥密钥（只存哈希）").set_defaults(fn=cmd_wyx_bridge_secret)
    sub.add_parser("wyx-import-constants", help="本地导入协议常量（口令加密）").set_defaults(fn=cmd_wyx_import_constants)
    p = sub.add_parser("wyx-login", help="手机号+短信验证码登录无忧行换令牌（不存密码）")
    p.add_argument("alias"); p.add_argument("--hosting", action="store_true", help="登录后开启托管")
    p.set_defaults(fn=cmd_wyx_login)
    p = sub.add_parser("wyx-logout", help="清除无忧行令牌"); p.add_argument("alias"); p.set_defaults(fn=cmd_wyx_logout)
    p = sub.add_parser("wyx-hosting", help="开启/关闭无忧行托管"); p.add_argument("alias")
    p.add_argument("state", choices=["on","off"]); p.set_defaults(fn=cmd_wyx_hosting)
    p = sub.add_parser("wyx-check", help="刷新保活并验证无忧行令牌"); p.add_argument("alias"); p.set_defaults(fn=cmd_wyx_check)
    p = sub.add_parser("wyx-event", help="本地注入无忧行短信/来电事件（脚本集成/测试）")
    p.add_argument("alias"); p.add_argument("kind", choices=["sms", "call", "missed_call"])
    p.add_argument("--from", dest="frm", default=""); p.add_argument("--text", default="")
    p.set_defaults(fn=cmd_wyx_event)
    args = ap.parse_args()
    if getattr(args, "alias", None) is None and not getattr(args, "all", False) \
            and args.cmd in ("check", "send", "listen"):
        ap.error(f"{args.cmd} 需要 alias 或 --all")
    args.fn(args)

if __name__ == "__main__":
    main()
