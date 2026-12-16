# -*- coding: utf-8 -*-
"""
AI模型出错诊断（支持 OpenCode / DeepSeek Harness；检测 GPT 与 Gemini）

自动判断当前故障属于「网络问题」还是「授权问题」，并给出各自的处理手段。
数据源自动识别：本机有 OpenCode 数据就用 OpenCode，没有则用 DeepSeek Harness（~/.dsh）。

判定逻辑:
  OpenAI 网络: 系统代理 / TUN / DNS / chatgpt.com / auth.openai.com 可达性
  OpenAI 授权: 凭据 method / 过期时间 / 历史 403 / Codex models 端点探测
  Gemini 网络: DNS generativelanguage.googleapis.com / 三处 Google 端点可达性
              + 出口地区判定（Gemini 对出口国家/地区敏感，不支持地区直接标红）
              + TUN 网卡模式判定
              + 模型实测（agy.exe，Google 返回 400 User location is not supported 直接判网络问题）
  Gemini 授权: 凭据 method / 过期 / tokeninfo 探测 / 日志里的 Gemini 报错

  任一网络层不通            -> 网络问题
  网络通 + 任一 token 失败  -> 授权问题
  全通                      -> 正常

用法:
  双击运行       -> 打开窗口, 自动检测
  带 --check     -> 命令行输出判定结果(不开窗)
"""
import os
import re
import sys
import json
import time
import shutil
import socket
import sqlite3
import webbrowser
import threading
import subprocess
import urllib.request
import urllib.parse
import urllib.error
from datetime import datetime, timezone, timedelta

HOME = os.path.expanduser("~")
DB = os.path.join(HOME, ".local", "share", "opencode", "opencode.db")
LOG = os.path.join(HOME, ".local", "share", "opencode", "log", "opencode.log")
BACKUP_DIR = os.path.join(HOME, ".config", "ai-model-diagnosis")

# DeepSeek Harness（dsh）
DSH_HOME = os.environ.get("DSH_HOME") or os.path.join(HOME, ".dsh")
DSH_CRED = os.path.join(DSH_HOME, ".credentials.yaml")
DSH_AGY_CRED = os.path.join(DSH_HOME, "agy-accounts", ".primary-credential.json")
DSH_AGY_LOGS = os.path.join(DSH_HOME, "agy-link", "logs")

DSH_GEMINI_KEYS = (
    "RESOURCE_EXHAUSTED",
    "Individual quota reached",
    "Google is limiting requests",
    "location is not supported",
    "not supported in your country",
    "PERMISSION_DENIED",
    "429",
)
SOURCE_LABELS = {"opencode": "OpenCode / OpenChamber", "dsh": "DeepSeek Harness", "none": "未检测到"}

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]")
AUTH_URL_RE = re.compile(r"https://auth\.openai\.com/oauth/authorize\?[^\s|]+")
GOOGLE_AUTH_URL_RE = re.compile(r"https://accounts\.google\.com/o/oauth2/v2/auth\?[^\s|]+")
CREATE_NO_WINDOW = 0x08000000

CODE_MODELS_URL = "https://chatgpt.com/backend-api/codex/models?client_version=26.1111.21308"
TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo?access_token="
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"

# Gemini 不支持的出口地区（黑名单口径：明确不支持才判失败，其余按支持处理）
GEMINI_UNSUPPORTED_REGIONS = {
    "CN": "中国大陆", "HK": "中国香港", "MO": "中国澳门",
    "RU": "俄罗斯", "BY": "白俄罗斯", "IR": "伊朗",
    "KP": "朝鲜", "SY": "叙利亚", "CU": "古巴",
}
REGION_NAMES = {
    "JP": "日本", "SG": "新加坡", "US": "美国", "TW": "中国台湾", "KR": "韩国",
    "HK": "中国香港", "MO": "中国澳门", "CN": "中国大陆", "GB": "英国", "UK": "英国",
    "DE": "德国", "FR": "法国", "NL": "荷兰", "AU": "澳大利亚", "CA": "加拿大",
    "RU": "俄罗斯", "BY": "白俄罗斯", "IR": "伊朗", "KP": "朝鲜", "SY": "叙利亚",
    "CU": "古巴", "VN": "越南", "TH": "泰国", "MY": "马来西亚", "PH": "菲律宾",
    "IN": "印度", "ID": "印度尼西亚", "TR": "土耳其", "BR": "巴西", "MX": "墨西哥",
    "AE": "阿联酋", "SA": "沙特阿拉伯", "CH": "瑞士", "SE": "瑞典", "FI": "芬兰",
    "NO": "挪威", "DK": "丹麦", "IT": "意大利", "ES": "西班牙", "PL": "波兰",
    "UA": "乌克兰", "IL": "以色列", "NZ": "新西兰", "IE": "爱尔兰", "AT": "奥地利",
    "BE": "比利时", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙", "RO": "罗马尼亚",
    "HU": "匈牙利", "CL": "智利", "AR": "阿根廷", "ZA": "南非", "EG": "埃及",
    "NG": "尼日利亚", "KE": "肯尼亚", "PK": "巴基斯坦", "BD": "孟加拉国",
    "KH": "柬埔寨", "MM": "缅甸", "LA": "老挝", "MN": "蒙古", "KZ": "哈萨克斯坦",
}

GEMINI_LOG_KEYS = (
    "Google is limiting requests",
    "Individual quota reached",
    "Verification Required",
    "Antigravity CLI 重试后仍未取得模型列表",
    "Antigravity ACP 未能从 Google 取得模型列表",
)


def now_ms():
    return time.time() * 1000


# ---------------------------------------------------------------- 通用探测
def http_probe(url, method="GET", headers=None, data=None, timeout=8):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"reachable": True, "status": r.status, "body": r.read(300), "time": time.time() - t0}
    except urllib.error.HTTPError as e:
        return {"reachable": True, "status": e.code, "body": e.read(300), "time": time.time() - t0}
    except Exception as e:
        return {"reachable": False, "status": None, "error": "%s: %s" % (type(e).__name__, e),
                "time": time.time() - t0}


def sys_proxy_info():
    import winreg
    enabled, server = 0, ""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            try:
                enabled = int(winreg.QueryValueEx(k, "ProxyEnable")[0])
            except FileNotFoundError:
                enabled = 0
            try:
                server = winreg.QueryValueEx(k, "ProxyServer")[0]
            except FileNotFoundError:
                server = ""
    except Exception:
        pass

    host, port, listening = None, None, None
    if server:
        first = server.split(";")[0].strip()
        m = re.match(r"(?:https?=)?([^:]+):(\d+)", first)
        if m:
            host, port = m.group(1), int(m.group(2))
            try:
                s = socket.create_connection((host, port), timeout=2)
                s.close()
                listening = True
            except Exception:
                listening = False
    return {"enabled": bool(enabled), "server": server, "host": host, "port": port, "listening": listening}


def tun_adapters():
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { $_.InterfaceDescription }"],
            capture_output=True, text=True, timeout=15, creationflags=CREATE_NO_WINDOW
        ).stdout
        return [l.strip() for l in out.splitlines()
                if re.search(r"Wintun|TUN|TAP|Clash|Mihomo|Sing-?box|RelyVPN|WireGuard"
                             r"|V2Ray|Xray|Neko|Karing|Hiddify|FlClash|Shadowrocket"
                             r"|Tailscale|ZeroTier", l, re.I)]
    except Exception:
        return []


def dns_resolve(host):
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET)
        return sorted({i[4][0] for i in infos})[:3], None
    except Exception as e:
        return [], "%s: %s" % (type(e).__name__, e)


def parse_trace(body):
    text = body.decode("utf-8", "ignore")
    loc = re.search(r"^loc=(.+)$", text, re.M)
    ip = re.search(r"^ip=(.+)$", text, re.M)
    return (loc.group(1).strip() if loc else None, ip.group(1).strip() if ip else None)


def _localize_utc(ts):
    if not ts:
        return "—"
    try:
        dt = datetime.strptime(ts[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ts


# ---------------------------------------------------------------- 网络检测
def check_network():
    r = {"checks": [], "ok": False}
    c = r["checks"]

    sp = sys_proxy_info()
    r["proxy"] = sp
    if sp["enabled"]:
        if sp["listening"]:
            c.append(("ok", "系统代理", "已启用 %s:%s（端口在监听）" % (sp["host"], sp["port"])))
        else:
            c.append(("bad", "系统代理", "已启用 %s:%s，但该端口无人监听 —— 代理软件没在运行" % (sp["host"], sp["port"])))
    else:
        c.append(("warn", "系统代理", "未启用（可能依赖 TUN 模式）"))

    tun = tun_adapters()
    r["tun"] = tun
    if tun:
        c.append(("ok", "TUN 网卡", "；".join(tun[:2])))
    else:
        c.append(("warn", "TUN 网卡", "未发现（如无代理则只能直连）"))

    ips, err = dns_resolve("auth.openai.com")
    if ips:
        c.append(("ok", "DNS auth.openai.com", ", ".join(ips)))
    else:
        c.append(("bad", "DNS auth.openai.com", "解析失败: %s" % err))

    tr = http_probe("https://chatgpt.com/cdn-cgi/trace", timeout=8)
    if tr["reachable"] and tr["status"] == 200:
        loc, ip = parse_trace(tr["body"])
        r["exit_loc"], r["exit_ip"] = loc, ip
        c.append(("ok", "chatgpt.com", "200  %.1fs  出口=%s %s" % (tr["time"], loc, ip)))
    else:
        c.append(("bad", "chatgpt.com", "不可达  %s" % (tr.get("error") or tr.get("status"))))

    au = http_probe("https://auth.openai.com/api/accounts/oauth/token", method="POST",
                    headers={"Content-Type": "application/json"}, data=b"{}", timeout=8)
    if au["reachable"]:
        c.append(("ok", "auth.openai.com", "%s  %.1fs" % (au["status"], au["time"])))
    else:
        c.append(("bad", "auth.openai.com", "不可达  %s" % au.get("error")))

    r["ok"] = (tr["reachable"] and tr["status"] == 200 and au["reachable"])
    return r


# ---------------------------------------------------------------- Gemini 实测（agy）
def find_agy():
    p = os.path.join(os.environ.get("LOCALAPPDATA", ""), "agy", "bin", "agy.exe")
    return p if p and os.path.exists(p) else None


def _clean_proxy_env():
    env = {k: v for k, v in os.environ.items()
           if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}
    env["NO_COLOR"] = "1"
    return env


def pick_agy_model(agy):
    """从 agy models 里挑一个低档 Gemini 模型做最小实测，拿不到就回退默认名"""
    try:
        out = subprocess.run(
            [agy, "models"], capture_output=True, text=True, encoding="utf-8",
            errors="ignore", timeout=30, creationflags=CREATE_NO_WINDOW,
            env=_clean_proxy_env()).stdout or ""
        for line in out.splitlines():
            m = re.match(r"^\s*([\w.-]+)\s{2,}(.+)$", line)
            if m and "gemini" in m.group(1).lower() and m.group(1).lower().endswith("-low"):
                return m.group(1)
    except Exception:
        pass
    return "gemini-4-neon-low"


def smoke_gemini_via_agy(agy, model, timeout=45):
    """按 antigravity-cli 插件的方式发一条最小请求，拿真实返回判断 Google 是否拒绝当前地区/授权"""
    payload = json.dumps({"event": "user", "message": {"content": "Reply with exactly: ok"}})
    settings = json.dumps({"toolPermission": "strict", "allowNonWorkspaceAccess": False,
                           "modelProvider": "", "useG1Credits": False})
    args = [agy, "--model", model, "--mode", "plan", "--disable-slash-commands",
            "--settings", settings, "--input-format", "stream-json", "--output-format", "stream-json"]
    work = os.path.join(os.environ.get("LOCALAPPDATA", ""), "ChatModelTools", "provider-work")
    t0 = time.time()
    try:
        r = subprocess.run(args, input=payload + "\n", capture_output=True, text=True,
                           encoding="utf-8", errors="ignore", timeout=timeout,
                           creationflags=CREATE_NO_WINDOW, env=_clean_proxy_env(),
                           cwd=work if os.path.isdir(work) else None)
    except Exception as e:
        return {"ok": False, "error": "%s: %s" % (type(e).__name__, e), "time": time.time() - t0, "model": model}
    out = (r.stdout or "") + "\n" + (r.stderr or "")
    result = None
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("{") and "result" in s and "event" in s:
            try:
                o = json.loads(s)
                if o.get("event") == "result":
                    result = o.get("result") or {}
            except Exception:
                pass
    if result is not None:
        err = result.get("error") or ""
        status = str(result.get("status") or "").upper()
        ok = (status != "ERROR") and not err and bool(str(result.get("response") or "").strip())
        return {"ok": ok, "error": err, "status": status, "time": time.time() - t0, "model": model}
    m = re.search(r"error:\s*(.+)", out)
    return {"ok": False, "error": (m.group(1).strip() if m else out.strip()[-200:]), "time": time.time() - t0, "model": model}


def check_gemini_network():
    r = {"checks": [], "ok": False, "region": None, "region_ok": None, "region_blocked": False}
    c = r["checks"]

    # 出口地区（Cloudflare trace 仅作参考；Google 自己的地区判定以「Gemini 模型实测」为准）
    tr = http_probe(TRACE_URL, timeout=8)
    if tr["reachable"] and tr["status"] == 200:
        loc, ip = parse_trace(tr["body"])
        r["region"], r["region_ip"] = loc, ip
        if loc:
            name = REGION_NAMES.get(loc, loc)
            if loc in GEMINI_UNSUPPORTED_REGIONS:
                r["region_ok"] = False
                r["region_blocked"] = True
                c.append(("bad", "Gemini 出口地区",
                          "出口 %s %s（IP %s）—— Gemini 不支持该地区，请换节点到 JP / SG / US / TW 等" % (loc, name, ip)))
            else:
                r["region_ok"] = True
                c.append(("ok", "Gemini 出口地区",
                          "出口 %s %s（IP %s）—— 支持地区 ✅" % (loc, name, ip)))
        else:
            c.append(("warn", "Gemini 出口地区", "trace 未返回地区字段"))
    else:
        c.append(("bad", "Gemini 出口地区", "无法获取出口地区: %s" % (tr.get("error") or tr.get("status"))))

    # TUN 网卡模式判定（Gemini 走 TUN 时整机流量都被接管；仅系统代理则只认代理的应用生效）
    tun = tun_adapters()
    sp = sys_proxy_info()
    r["tun"], r["proxy"] = tun, sp
    mode_bad = False
    if tun:
        c.append(("ok", "TUN 网卡模式", "TUN 已接管 · %s" % "；".join(tun[:2])))
    elif sp["enabled"] and sp["listening"]:
        c.append(("ok", "TUN 网卡模式", "非 TUN · 走系统代理 %s:%s（监听中）" % (sp["host"], sp["port"])))
    elif sp["enabled"] and not sp["listening"]:
        mode_bad = True
        c.append(("bad", "TUN 网卡模式", "非 TUN · 系统代理 %s:%s 未监听（代理软件没运行）" % (sp["host"], sp["port"])))
    else:
        c.append(("warn", "TUN 网卡模式", "非 TUN · 系统代理未启用（直连模式）"))

    ips, err = dns_resolve("generativelanguage.googleapis.com")
    if ips:
        c.append(("ok", "DNS generativelanguage", ", ".join(ips)))
    else:
        c.append(("bad", "DNS generativelanguage", "解析失败: %s" % err))

    gl = http_probe("https://generativelanguage.googleapis.com/v1beta/models", timeout=8)
    if gl["reachable"]:
        c.append(("ok", "generativelanguage", "%s  %.1fs" % (gl["status"], gl["time"])))
    else:
        c.append(("bad", "generativelanguage", "不可达  %s" % gl.get("error")))

    tk = http_probe("https://oauth2.googleapis.com/tokeninfo", timeout=8)
    if tk["reachable"]:
        c.append(("ok", "oauth2.googleapis.com", "%s  %.1fs" % (tk["status"], tk["time"])))
    else:
        c.append(("bad", "oauth2.googleapis.com", "不可达  %s" % tk.get("error")))

    gg = http_probe("https://accounts.google.com/.well-known/openid-configuration", timeout=8)
    if gg["reachable"] and gg["status"] == 200:
        c.append(("ok", "accounts.google.com", "200  %.1fs" % gg["time"]))
    else:
        c.append(("bad", "accounts.google.com", "不可达  %s" % (gg.get("error") or gg.get("status"))))

    reachable = (gl["reachable"] and tk["reachable"] and gg["reachable"] and gg["status"] == 200)
    r["reachable"] = reachable

    # 真实调用实测（走 OpenCode antigravity-cli 的 agy.exe 路径）：Google 自己的地区判定以它为准。
    # Cloudflare trace 显示 JP 也不代表 Google API 认可该出口（会返回 400 User location is not supported）。
    agy = find_agy()
    r["agy"] = agy
    if agy:
        model = pick_agy_model(agy)
        sm = smoke_gemini_via_agy(agy, model)
        r["smoke"] = sm
        r["smoke_model"] = model
        if sm["ok"]:
            c.append(("ok", "Gemini 地区实测", "%s 正常返回  %.1fs —— Google 接受当前出口 ✅" % (model, sm["time"])))
        else:
            emsg = (sm.get("error") or "未知错误").strip()
            low = emsg.lower()
            if "location is not supported" in low or "failed_precondition" in low:
                r["region_blocked"] = True
                r["region_blocked_by_google"] = True
                r["smoke_blocked"] = True
                c.append(("bad", "Gemini 地区实测",
                          "%s 被 Google 拒：User location is not supported（400）—— 当前出口被 Google 判为不支持地区，换节点/线路" % model))
            elif any(k in low for k in ("401", "403", "unauthenticated", "permission_denied", "scope", "login")):
                r["model_auth_fail"] = True
                r["model_error"] = emsg[:160]
                r["smoke_blocked"] = True
                c.append(("bad", "Gemini 地区实测", "%s 授权被拒: %s" % (model, emsg[:150])))
            else:
                r["smoke_blocked"] = True
                c.append(("bad", "Gemini 地区实测", "%s 失败: %s" % (model, emsg[:150])))
    else:
        c.append(("warn", "Gemini 地区实测", "未找到 agy.exe，跳过真实调用实测"))

    r["ok"] = (reachable and not r["region_blocked"] and not mode_bad
               and not r.get("smoke_blocked") and not r.get("model_auth_fail"))
    return r


# ---------------------------------------------------------------- 授权检测
def read_creds(integration=None):
    if not os.path.exists(DB):
        return []
    con = sqlite3.connect("file:%s?mode=ro" % DB, uri=True, timeout=5)
    try:
        q = "SELECT id, integration_id, label, active, value, time_updated FROM credential"
        args = ()
        if integration:
            q += " WHERE integration_id = ?"
            args = (integration,)
        rows = con.execute(q, args).fetchall()
    finally:
        con.close()
    out = []
    for cid, iid, label, active, val, upd in rows:
        try:
            v = json.loads(val)
        except Exception:
            v = {}
        exp = v.get("expires")
        out.append({
            "id": cid, "integration": iid, "label": label, "active": bool(active),
            "method": v.get("methodID"), "access": v.get("access"),
            "expires": exp,
            "expires_at": datetime.fromtimestamp(exp / 1000) if exp else None,
            "updated_at": datetime.fromtimestamp(upd / 1000) if upd else None,
            "metadata": v.get("metadata") or {},
        })
    return out


def detect_source():
    """自动识别本机 AI Harness 数据源：OpenCode 优先，其次 DeepSeek Harness"""
    if os.path.exists(DB):
        return "opencode"
    if os.path.exists(DSH_CRED) or os.path.exists(DSH_AGY_CRED):
        return "dsh"
    return "none"


def dsh_openai_cred():
    """DeepSeek Harness 的 OpenAI（codex-subscription）OAuth 凭据，来自 ~/.dsh/.credentials.yaml"""
    if not os.path.exists(DSH_CRED):
        return None
    try:
        with open(DSH_CRED, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "OPENAI_CODEX_SUBSCRIPTION_OAUTH" not in line:
                    continue
                raw = line.split(":", 1)[1].strip()
                if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
                    raw = raw[1:-1]
                o = json.loads(raw)
                exp = o.get("expires")
                return {
                    "id": "dsh-openai", "integration": "openai",
                    "label": "DeepSeek Harness · " + (o.get("email") or "codex-subscription"),
                    "active": True, "method": "oauth",
                    "access": o.get("access"), "expires": exp,
                    "expires_at": datetime.fromtimestamp(exp / 1000) if isinstance(exp, (int, float)) else None,
                    "updated_at": None,
                    "metadata": {"email": o.get("email"), "accountID": o.get("accountId")},
                }
    except Exception:
        return None
    return None


def dsh_gemini_cred():
    """DeepSeek Harness 的 Gemini 凭据（Antigravity 账号池主凭据）"""
    if not os.path.exists(DSH_AGY_CRED):
        return None
    try:
        o = json.load(open(DSH_AGY_CRED, "r", encoding="utf-8"))
        raw = o.get("raw")
        if isinstance(raw, str):
            raw = json.loads(raw)
        tok = raw.get("token", {}) if isinstance(raw, dict) else {}
        at = tok.get("access_token")
        exp = None
        expiry = tok.get("expiry")
        if expiry:
            try:
                exp = int(datetime.fromisoformat(str(expiry).replace("Z", "+00:00")).timestamp() * 1000)
            except Exception:
                exp = None
        email = o.get("email") or raw.get("id_token_email") or "antigravity"
        return {
            "id": "dsh-gemini", "integration": "google",
            "label": "DeepSeek Harness · " + str(email),
            "active": True, "method": "antigravity-oauth",
            "access": at, "expires": exp,
            "expires_at": datetime.fromtimestamp(exp / 1000) if exp else None,
            "updated_at": None,
            "metadata": {"email": email},
        }
    except Exception:
        return None


def dsh_gemini_account_count():
    try:
        p = os.path.join(os.path.dirname(DSH_AGY_CRED), "pool.json")
        if not os.path.exists(p):
            return 0
        d = json.load(open(p, "r", encoding="utf-8"))
        return len(d.get("accounts") or [])
    except Exception:
        return 0


def scan_dsh_gemini_log():
    """扫描 DeepSeek Harness 的 agy 日志，返回 (总数, 最后时间, 最后一条, 近24h条数)"""
    if not os.path.isdir(DSH_AGY_LOGS):
        return 0, None, None, 0
    cnt, last, last_msg, recent = 0, None, None, 0
    cutoff = time.time() - 86400
    try:
        files = sorted(
            [os.path.join(DSH_AGY_LOGS, x) for x in os.listdir(DSH_AGY_LOGS) if x.endswith(".log")],
            key=lambda x: os.path.getmtime(x), reverse=True)[:5]
    except Exception:
        return 0, None, None, 0
    for fp in files:
        try:
            with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    if any(k in line for k in DSH_GEMINI_KEYS):
                        cnt += 1
                        last_msg = line.strip()[:160]
                        try:
                            if os.path.getmtime(fp) >= cutoff:
                                recent += 1
                        except Exception:
                            pass
        except Exception:
            continue
    return cnt, last, last_msg, recent


def scan_403():
    if not os.path.exists(LOG):
        return 0, None
    cnt, last = 0, None
    with open(LOG, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if "Integration.Authorization" in line and "403" in line:
                cnt += 1
                m = re.search(r"timestamp=(\S+)", line)
                if m:
                    last = m.group(1)
    return cnt, last


def scan_gemini_log():
    """扫描日志中的 Google/Gemini 报错，返回 (总数, 最后时间, 最后一条, 近24小时条数)"""
    if not os.path.exists(LOG):
        return 0, None, None, 0
    cnt, last, last_msg, recent = 0, None, None, 0
    cutoff = time.time() - 86400
    try:
        with open(LOG, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if any(k in line for k in GEMINI_LOG_KEYS):
                    if "credential created" in line or "credential updated" in line:
                        continue
                    cnt += 1
                    m = re.search(r"timestamp=(\S+)", line)
                    if m:
                        last = m.group(1)
                        try:
                            dt = datetime.strptime(last[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                            if dt.timestamp() >= cutoff:
                                recent += 1
                        except Exception:
                            pass
                    last_msg = line.strip()[:160]
    except Exception:
        pass
    return cnt, last, last_msg, recent


def probe_token(cred):
    try:
        h = {
            "Authorization": "Bearer " + cred["access"],
            "originator": "codex_cli_rs",
            "User-Agent": "codex_cli_rs/0.1",
        }
        acc = cred["metadata"].get("accountID") or cred["metadata"].get("chatgpt_account_id")
        if acc:
            h["chatgpt-account-id"] = acc
        return http_probe(CODE_MODELS_URL, headers=h, timeout=15)
    except Exception as e:
        return {"reachable": False, "status": None, "error": str(e)}


def check_auth(net_ok):
    r = {"checks": [], "ok": False}
    c = r["checks"]
    src = detect_source()
    r["source"] = src
    c.append(("ok", "数据源", SOURCE_LABELS.get(src, src)))
    if src == "none":
        c.append(("warn", "凭据", "未检测到 OpenCode / DeepSeek Harness 数据，授权层跳过"))
        r["ok"] = True
        return r
    if src == "dsh":
        cred = dsh_openai_cred()
    else:
        creds = read_creds("openai")
        act = [x for x in creds if x["active"]]
        cred = act[0] if act else (creds[-1] if creds else None)
    r["cred"] = cred

    if cred is None:
        c.append(("bad", "凭据", "未找到 OpenAI 凭据"))
        return r

    exp_txt = cred["expires_at"].strftime("%Y-%m-%d %H:%M") if cred["expires_at"] else "—"
    c.append(("ok", "凭据", "%s | method=%s | 到期 %s" % (cred["label"], cred["method"], exp_txt)))

    expired = bool(cred["expires"] and cred["expires"] < now_ms())
    if expired:
        c.append(("bad", "有效期", "token 已过期"))

    if src == "opencode":
        cnt, last = scan_403()
        if cnt:
            c.append(("warn", "历史 403", "%d 次，最后一次 %s" % (cnt, _localize_utc(last))))
        else:
            c.append(("ok", "历史 403", "无"))
    else:
        c.append(("ok", "历史 403", "不适用（DeepSeek Harness 模式）"))

    if net_ok and cred["access"]:
        probe = probe_token(cred)
        if probe["reachable"] and probe["status"] == 200:
            c.append(("ok", "token 探测", "codex/models 200  %.1fs" % probe["time"]))
            r["token_ok"] = True
        elif probe["reachable"] and probe["status"] in (401, 403):
            c.append(("bad", "token 探测", "HTTP %s —— token 被拒" % probe["status"]))
            r["token_ok"] = False
        else:
            c.append(("bad", "token 探测", "失败: %s" % (probe.get("error") or probe.get("status"))))
            r["token_ok"] = None
    else:
        r["token_ok"] = None
        if not net_ok:
            c.append(("warn", "token 探测", "网络不通，跳过"))

    r["method_risky"] = (cred["method"] == "chatgpt-token-sharing")
    if r["method_risky"]:
        c.append(("warn", "认证方式", "chatgpt-token-sharing 会持续 403，建议切换 legacy"))

    r["ok"] = (r.get("token_ok") is True and not r["method_risky"] and not expired)
    return r


def check_gemini_auth(net_ok):
    r = {"checks": [], "ok": False}
    c = r["checks"]
    src = detect_source()
    r["source"] = src
    if src == "none":
        c.append(("warn", "凭据", "未检测到 OpenCode / DeepSeek Harness 数据，授权层跳过"))
        r["ok"] = True
        return r
    if src == "dsh":
        cred = dsh_gemini_cred()
    else:
        creds = read_creds("google-ai-plan")
        act = [x for x in creds if x["active"]]
        cred = act[0] if act else (creds[-1] if creds else None)
    r["cred"] = cred

    if cred is None:
        c.append(("bad", "凭据", "未找到 Gemini 凭据"))
        return r

    email = cred["metadata"].get("email") or "?"
    exp_txt = cred["expires_at"].strftime("%Y-%m-%d %H:%M") if cred["expires_at"] else "—"
    extra = ""
    if src == "dsh":
        extra = " | 账号池 %d 个" % dsh_gemini_account_count()
    c.append(("ok", "凭据", "%s | method=%s | 到期 %s%s" % (email, cred["method"], exp_txt, extra)))

    expired = bool(cred["expires"] and cred["expires"] < now_ms())
    if expired:
        c.append(("warn", "有效期", "token 已过期（调用时会自动刷新）"))

    tokenok = None
    if net_ok and cred["access"]:
        res = http_probe(TOKENINFO_URL + urllib.parse.quote(cred["access"]), timeout=10)
        if res["reachable"] and res["status"] == 200:
            c.append(("ok", "tokeninfo 探测", "200 有效  %.1fs" % res["time"]))
            tokenok = True
        elif res["reachable"] and res["status"] in (400, 401):
            tag = "warn" if expired else "bad"
            c.append((tag, "tokeninfo 探测", "%s —— token 无效或已过期" % res["status"]))
            tokenok = False
        else:
            c.append(("bad", "tokeninfo 探测", "失败: %s" % (res.get("error") or res.get("status"))))
            tokenok = None
    elif not net_ok:
        c.append(("warn", "tokeninfo 探测", "网络不通，跳过"))

    if src == "dsh":
        gcnt, glast, gmsg, grecent = scan_dsh_gemini_log()
    else:
        gcnt, glast, gmsg, grecent = scan_gemini_log()
    r["gcnt"], r["glast"], r["grecent"] = gcnt, glast, grecent
    if gcnt:
        c.append(("warn", "历史 Gemini 报错",
                  "%d 次（近24h %d 次），最后一次 %s" % (gcnt, grecent, _localize_utc(glast))))
        if gmsg:
            c.append(("warn", "最近一条", gmsg[:140]))
    else:
        c.append(("ok", "历史 Gemini 报错", "无"))

    # 过期 ≠ 故障：调用时会自动刷新 token。只有下面情况才判授权异常：
    #   - 凭据未激活
    #   - token 未过期但 tokeninfo 判定无效（被吊销）
    #   - token 已过期且近 24h 有真实报错（刷新失败）
    hard_fail = False
    if cred.get("active") is False:
        hard_fail = True
    if tokenok is False and not expired:
        hard_fail = True
    if expired and grecent > 0:
        hard_fail = True
    r["ok"] = bool(net_ok and not hard_fail)
    return r


# ---------------------------------------------------------------- 汇总裁决
def diagnose_all():
    net = check_network()
    auth = check_auth(net["ok"])
    gnet = check_gemini_network()
    gauth = check_gemini_auth(gnet.get("reachable", gnet["ok"]))

    if gnet.get("model_auth_fail"):
        verdict, tag = "授权问题（Gemini 模型实测被拒：%s）" % gnet.get("model_error", "")[:80], "bad"
    elif not net["ok"] or not gnet["ok"]:
        parts = []
        if not net["ok"]:
            parts.append("OpenAI 链路不通")
        if not gnet["ok"]:
            if gnet.get("region_blocked_by_google"):
                parts.append("Gemini 模型实测被 Google 拒：User location is not supported（地区判定不通过，请换节点/线路）")
            elif gnet.get("region_blocked"):
                parts.append("Gemini 出口地区 %s 不支持，请换节点" % gnet.get("region"))
            elif gnet.get("smoke_blocked"):
                parts.append("Gemini 模型实测调用失败")
            else:
                parts.append("Gemini 链路不通")
        verdict, tag = "网络问题（%s）" % "；".join(parts), "bad"
    elif not auth["ok"] or not gauth["ok"]:
        who = []
        if not auth["ok"]:
            who.append("OpenAI")
        if not gauth["ok"]:
            who.append("Gemini")
        verdict, tag = "授权问题（%s）" % "、".join(who), "bad"
    else:
        verdict, tag = "正常", "ok"

    return {"net": net, "auth": auth, "gnet": gnet, "gauth": gauth,
            "verdict": verdict, "vtag": tag}


# ---------------------------------------------------------------- 命令行模式
def cli_check():
    d = diagnose_all()
    lines = ["判定: " + d["verdict"],
             "数据源: " + SOURCE_LABELS.get(d["auth"].get("source"), "?")]
    for title, sec in (("OpenAI 网络", d["net"]), ("OpenAI 授权", d["auth"]),
                       ("Gemini 网络", d["gnet"]), ("Gemini 授权", d["gauth"])):
        lines.append("\n[%s]  ok=%s" % (title, sec["ok"]))
        for t, name, msg in sec["checks"]:
            lines.append("  [%s] %-24s %s" % (t, name, msg))
    text = "\n".join(lines)
    wrote = False
    if sys.stdout is not None:
        try:
            sys.stdout.write(text + "\n")
            sys.stdout.flush()
            wrote = True
        except Exception:
            wrote = False
    if not wrote:
        # 打包成窗口程序（无控制台）或控制台编码不支持时，把结果落盘方便排查
        base = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
        try:
            with open(os.path.join(base, "诊断结果.txt"), "w", encoding="utf-8") as f:
                f.write(text)
        except Exception:
            pass
    return 0


# ---------------------------------------------------------------- 修复动作
def find_cli():
    appdata = os.environ.get("APPDATA", "")
    local = os.environ.get("LOCALAPPDATA", "")
    cands = [
        os.path.join(appdata, "npm", "node_modules", "@opencode", "cli", "bin", "opencode.exe"),
        os.path.join(appdata, "npm", "opencode.cmd"),
        os.path.join(local, "Programs", "@openchamberelectron", "OpenCode.exe"),
        os.path.join(local, "Programs", "OpenCode", "opencode.exe"),
        os.path.join(local, "Programs", "opencode", "opencode.exe"),
    ]
    for c in cands:
        if c and os.path.exists(c):
            return c
    for name in ("opencode", "opencode.cmd", "opencode.exe"):
        p = shutil.which(name)
        if p:
            return p
    return None


def backup_cred():
    if not os.path.isdir(BACKUP_DIR):
        os.makedirs(BACKUP_DIR)
    path = os.path.join(BACKUP_DIR, "openai-credential-backup-%s.json" %
                        datetime.now().strftime("%Y%m%d-%H%M%S"))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(read_creds("openai"), f, ensure_ascii=False, default=str)
    return path


# ---------------------------------------------------------------- GUI
def run_gui():
    import tkinter as tk
    from tkinter import scrolledtext

    BG = "#f7f7f3"
    FG = "#111111"
    ACCENT = "#b7df32"
    MUTED = "#6b6b66"

    root = tk.Tk()
    root.title("AI模型出错诊断")
    root.geometry("720x700")
    root.configure(bg=BG)
    root.minsize(660, 600)

    state = {"busy": False, "proc": None, "last": None}

    tk.Label(root, text="AI模型出错诊断", bg=BG, fg=FG,
             font=("Microsoft YaHei UI", 16, "bold"), anchor="w").pack(fill="x", padx=22, pady=(16, 0))
    tk.Label(root, text="自动判断：网络问题 / 授权问题（GPT 与 Gemini），数据源自动识别 OpenCode / DeepSeek Harness",
             bg=BG, fg=MUTED, font=("Microsoft YaHei UI", 10), anchor="w").pack(fill="x", padx=22, pady=(0, 10))

    banner = tk.Label(root, text="检测中 ...", bg="#e8e8e2", fg=FG,
                      font=("Microsoft YaHei UI", 18, "bold"), pady=12)
    banner.pack(fill="x", padx=22)

    detail = scrolledtext.ScrolledText(root, bg="#ffffff", fg=FG, relief="flat",
                                       font=("Consolas", 9), height=18, wrap="word")
    detail.pack(fill="both", expand=True, padx=22, pady=(10, 6))
    detail.configure(state="disabled")
    detail.tag_configure("ok", foreground="#2e7d32")
    detail.tag_configure("bad", foreground="#c0392b")
    detail.tag_configure("warn", foreground="#b8860b")
    detail.tag_configure("head", font=("Consolas", 9, "bold"))

    ctl = tk.Frame(root, bg=BG)
    ctl.pack(fill="x", padx=22, pady=(2, 2))
    btn_recheck = tk.Button(ctl, text="重新检测", bg=ACCENT, fg=FG, relief="flat", bd=0,
                            font=("Microsoft YaHei UI", 10, "bold"), padx=14, pady=7)
    btn_recheck.pack(side="left")

    ctlnet = tk.Frame(root, bg=BG)
    ctlnet.pack(fill="x", padx=22, pady=(2, 2))
    tk.Label(ctlnet, text="网络处理：", bg=BG, fg=MUTED,
             font=("Microsoft YaHei UI", 9)).pack(side="left")
    btn_proxy = tk.Button(ctlnet, text="打开代理设置", bg="#e8e8e2", fg=FG, relief="flat", bd=0,
                          font=("Microsoft YaHei UI", 9), padx=10, pady=7)
    btn_proxy.pack(side="left", padx=(4, 0))

    ctlauth = tk.Frame(root, bg=BG)
    ctlauth.pack(fill="x", padx=22, pady=(2, 6))
    tk.Label(ctlauth, text="授权处理：", bg=BG, fg=MUTED,
             font=("Microsoft YaHei UI", 9)).pack(side="left")
    btn_fix = tk.Button(ctlauth, text="修复 OpenAI 授权（legacy 登录）", bg="#f2c94c", fg=FG, relief="flat", bd=0,
                        font=("Microsoft YaHei UI", 9, "bold"), padx=10, pady=7, state="disabled")
    btn_fix.pack(side="left", padx=(4, 4))
    btn_glogin = tk.Button(ctlauth, text="重新登录 Google（Gemini）", bg="#f2c94c", fg=FG, relief="flat", bd=0,
                           font=("Microsoft YaHei UI", 9, "bold"), padx=10, pady=7, state="disabled")
    btn_glogin.pack(side="left")

    log_box = scrolledtext.ScrolledText(root, bg="#ffffff", fg=FG, relief="flat",
                                        font=("Consolas", 9), height=5, wrap="word")
    log_box.pack(fill="x", padx=22, pady=(0, 10))
    log_box.configure(state="disabled")

    def log(msg):
        stamp = time.strftime("%H:%M:%S")

        def _do():
            log_box.configure(state="normal")
            log_box.insert("end", "[%s] %s\n" % (stamp, msg))
            log_box.see("end")
            log_box.configure(state="disabled")
        root.after(0, _do)

    def set_detail(lines):
        def _do():
            detail.configure(state="normal")
            detail.delete("1.0", "end")
            for tag, text in lines:
                detail.insert("end", text + "\n", tag)
            detail.configure(state="disabled")
        root.after(0, _do)

    def render(d):
        lines = []
        for title, sec in (("网络 · OpenAI", d["net"]), ("授权 · OpenAI", d["auth"]),
                           ("网络 · Gemini", d["gnet"]), ("授权 · Gemini", d["gauth"])):
            lines.append(("head", "[%s]  %s" % (title, "通过" if sec["ok"] else "异常")))
            for tag, name, msg in sec["checks"]:
                lines.append((tag, "  [%s] %-24s %s" % ({"ok": "OK", "bad": "!!", "warn": "--"}[tag], name, msg)))
            lines.append(("normal", ""))
        set_detail(lines)

        color = "#d9f2c8" if d["vtag"] == "ok" else "#f6c6c0"
        banner.configure(text="判定结果：" + d["verdict"], bg=color)

        if not d["net"]["ok"] or not d["gnet"]["ok"]:
            btn_proxy.configure(bg=ACCENT)
        else:
            btn_proxy.configure(bg="#e8e8e2")
        btn_fix.configure(state="normal" if not d["auth"]["ok"] else "disabled")
        btn_glogin.configure(state="normal" if not d["gauth"]["ok"] else "disabled")

    def do_diag():
        if state["busy"]:
            return
        state["busy"] = True
        banner.configure(text="检测中 ...", bg="#e8e8e2")
        btn_recheck.configure(state="disabled")

        def worker():
            try:
                d = diagnose_all()
                state["last"] = d
                root.after(0, lambda: render(d))
            except Exception as e:
                log("检测异常: %r" % e)
            finally:
                state["busy"] = False
                root.after(0, lambda: btn_recheck.configure(state="normal"))
        threading.Thread(target=worker, daemon=True).start()

    def do_proxy_settings():
        try:
            os.startfile("ms-settings:network-proxy")
            log("已打开 Windows 代理设置")
        except Exception as e:
            log("打开失败: %r" % e)

    def run_login(args, url_re, label, backup=False):
        if state["busy"]:
            return
        state["busy"] = True

        def worker():
            try:
                cli = find_cli()
                if not cli:
                    log("未找到 opencode CLI；DeepSeek Harness 请在 dsh 内用 /auth 重新登录")
                    return
                if backup:
                    log("备份当前凭据 ...")
                    try:
                        log("  已备份: " + backup_cred())
                    except Exception as e:
                        log("  备份失败: %r" % e)

                log("启动 %s ..." % label)
                proc = subprocess.Popen(
                    [cli] + args,
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                    text=True, encoding="utf-8", errors="ignore", creationflags=CREATE_NO_WINDOW)
                state["proc"] = proc

                buf = ""
                opened = False
                watchdog = threading.Timer(900, lambda: proc.kill() if proc.poll() is None else None)
                watchdog.daemon = True
                watchdog.start()

                for line in proc.stdout:
                    clean = ANSI_RE.sub("", line).strip()
                    if not clean:
                        continue
                    buf = (buf + " " + clean)[-4000:]
                    if not opened:
                        m = url_re.search(buf)
                        if m:
                            opened = True
                            url = m.group(0).rstrip(".,;|")
                            log("已打开浏览器完成授权:")
                            log("  " + url)
                            try:
                                webbrowser.open(url)
                            except Exception:
                                pass
                    if len(clean) <= 110:
                        log("  " + clean)

                rc = proc.wait()
                watchdog.cancel()
                log("授权进程结束, 返回码=%s" % rc)
                time.sleep(1.5)
                d = diagnose_all()
                state["last"] = d
                root.after(0, lambda: render(d))
            except Exception as e:
                log("异常: %r" % e)
            finally:
                state["proc"] = None
                state["busy"] = False
                root.after(0, lambda: btn_recheck.configure(state="normal"))
        threading.Thread(target=worker, daemon=True).start()

    def do_fix_auth():
        run_login(["auth", "login", "openai", "--method", "chatgpt-browser"],
                  AUTH_URL_RE, "OpenAI legacy 授权 (chatgpt-browser)", backup=True)

    def do_google_login():
        run_login(["auth", "login", "google-ai-plan"],
                  GOOGLE_AUTH_URL_RE, "Google 授权 (google-ai-plan)", backup=False)

    btn_recheck.configure(command=do_diag)
    btn_proxy.configure(command=do_proxy_settings)
    btn_fix.configure(command=do_fix_auth)
    btn_glogin.configure(command=do_google_login)

    def on_close():
        p = state.get("proc")
        if p and p.poll() is None:
            try:
                p.kill()
            except Exception:
                pass
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)
    root.after(200, do_diag)
    root.mainloop()


if __name__ == "__main__":
    if "--check" in sys.argv:
        sys.exit(cli_check())
    run_gui()
