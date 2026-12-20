#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
青龙面板 / Docker 常驻入口（纯本地，无第三方中转）

青龙用法：
  1. 把本仓库拉到青龙 scripts 目录（订阅或手动上传 cmcc_multi.py 与本文件，
     保持 qinglong/cmcc_multi_ql.py 相对结构，或把本文件与 cmcc_multi.py 放同一目录）。
  2. 环境变量里添加（青龙「环境变量」页）：
       CMCC_MULTI_PASSPHRASE  配置口令（凭证加密，必填）
       CMCC_CONTROL_CODE      控制口令（必填，指令前加「口令 」）
       CMCC_MODE              wechat（默认）/ master / listen / list
       CMCC_MASTER_ALIAS      master 模式主号别名，默认 main
       CMCC_ADD_ACCOUNTS      首次导入：别名:手机号:Key;别名2:手机号:Key
                              导入成功后请删除该变量，避免 Key 常驻面板
       CMCC_MULTI_HOME        数据目录，默认 /ql/data/cmcc-multi（青龙）
                              Docker 里由 compose 设为 /data
  3. 首次绑定微信：在青龙终端或容器里交互运行
       python3 cmcc_multi.py wechat-login   # 扫码，凭证加密存数据目录
     移动号码也可用终端 add，或用上面的 CMCC_ADD_ACCOUNTS 一次导入。
  4. 定时任务：新建任务运行本脚本，定时规则填 @reboot 或面板的「常驻/手动」
     方式；本脚本是长连接常驻进程，不要用分钟级 cron 反复拉起（会多开）。
     青龙里建议：任务只手动运行一次并保持，或用 pm2/守护方式常驻；
     若面板按 cron 拉起，脚本自带单例锁，重复拉起会直接退出。

隐私：Key/bot_token 只存数据目录加密文件（600），日志零正文零凭证；
环境变量里的 Key 导入后务必删除。
"""
import os, sys
from pathlib import Path

# 数据目录：青龙默认 /ql/data，Docker 由环境变量指定
os.environ.setdefault(
    "CMCC_MULTI_HOME",
    "/ql/data/cmcc-multi" if Path("/ql/data").exists() else str(Path.home() / ".cmcc-multi"))

ROOT = Path(__file__).resolve().parent.parent
if not (ROOT / "cmcc_multi.py").exists():
    ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import cmcc_multi as cm  # noqa: E402

def ensure_accounts():
    """首次部署用环境变量导入号码，加密落盘；已存在别名跳过。"""
    raw = os.environ.get("CMCC_ADD_ACCOUNTS", "").strip()
    if not raw:
        return
    cfg = cm.load_config()
    have = {a["alias"] for a in cfg["accounts"]}
    added = 0
    for part in raw.split(";"):
        bits = part.strip().split(":", 2)
        if len(bits) != 3 or bits[0] in have:
            continue
        alias, phone, key = (b.strip() for b in bits)
        try: alias,phone,key=cm.clean_alias(alias),cm.clean_phone(phone),cm.clean_key(key)
        except SystemExit: print("[导入] 格式不对，跳过",file=sys.stderr); continue
        if alias in have: continue
        if False:
            print(f"[导入] {alias} Key 格式不对，跳过", file=sys.stderr); continue
        cfg["accounts"].append({"alias": alias, "phone": phone, "note": "",
                                 "api_key": cm.encrypt_secret(key, cm.required_passphrase())})
        added += 1
    if added:
        cm.save_config(cfg)
        print(f"[导入] 已加密导入 {added} 个号码，请删除环境变量 CMCC_ADD_ACCOUNTS")

def single_instance():
    """单例锁：防青龙 cron 反复拉起多开。"""
    cm.HOME.mkdir(parents=True, exist_ok=True)
    lock = cm.HOME / "run.lock"
    fd = os.open(lock, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except Exception:
        print("已有实例在运行，退出"); sys.exit(0)
    return fd  # 保持打开，进程退出自动释放

def main():
    mode = os.environ.get("CMCC_MODE", "wechat").strip() or "wechat"
    ensure_accounts()
    if mode == "list":
        cm.cmd_list(None); return
    _lock = single_instance()
    cfg = cm.load_config()
    if not cfg["accounts"]:
        raise SystemExit("暂无号码：先设 CMCC_ADD_ACCOUNTS 导入，或终端 add")
    if mode == "master":
        alias = os.environ.get("CMCC_MASTER_ALIAS", "main")
        master = cm.find(cfg, alias)
        if not cfg.get("master_code_hash"):
            code = os.environ.get("CMCC_CONTROL_CODE", "")
            if not code:
                raise SystemExit("请设置环境变量 CMCC_CONTROL_CODE")
            cfg["master_code_hash"] = cm.hash_code(code)
            cm.save_config(cfg)
        hub = cm.Hub(cfg["accounts"], master_alias=master["alias"],
                     code_hash=cfg["master_code_hash"],
                     wyx_accounts=cm.wyx_cfg(cfg)["accounts"])
        hub.on_summary = lambda text: hub.send_via(master, text)
        cm.start_wyx_bridge(cfg, lambda text: hub.send_via(master, text))
        cm.start_wyx_keeper(cfg, lambda text: hub.send_via(master, text), hub.stop)
        hub.on_master_command = lambda text: hub.send_via(master, hub.execute(text))
        hub.start(); hub.wait()
    elif mode == "listen":
        hub = cm.Hub(cfg["accounts"], on_summary=lambda t: print("[汇总] 已收到（正文不入日志）", flush=True))
        hub.start(); hub.wait()
    else:  # wechat
        cm.cmd_wechat(None)

if __name__ == "__main__":
    main()
