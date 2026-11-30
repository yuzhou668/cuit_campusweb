# -*- coding: utf-8 -*-
"""
成都信息工程大学校园网自动登录脚本
流程：探测重定向 -> CAS登录(账号密码) -> 选择运营商(电信) -> 联网成功
依赖：requests, pycryptodome
"""
import os
import re
import sys
import json
import time
import base64
import argparse
from urllib.parse import urlparse, parse_qs, urlencode

try:
    import requests
except ImportError:
    print("[错误] 缺少 requests 库，请先运行: pip install requests pycryptodome")
    sys.exit(1)

# ===================== 配置区 =====================
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(SCRIPT_DIR, "config.json")

PORTAL_HOST = "http://10.254.241.66"
CUSTOM_PAGE_ID = "a35fa25313ed4013a4eae78484c5a0a5"
# 探测用的公网地址（未登录时会被网关劫持重定向到认证页）
# 注意：不要用 1.1.1.1，它自身会 301 跳 https，在校验状态下会误超时
PROBE_URLS = ["http://example.com/", "http://www.baidu.com/",
              "http://www.qq.com/", "http://www.bing.com/",
              "http://httpbin.org/get", "http://captive.apple.com/hotspot-detect.html",
              "http://detectportal.firefox.com/success.txt",
              "http://www.msftconnecttest.com/redirect"]
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0")

# 运营商代码（从 serviceSelection 接口返回：电信->ctcc 移动->cmcc 联通->unicom）
SERVICE_MAP = {"电信": "ctcc", "移动": "cmcc", "联通": "unicom"}
# =================================================


DEBUG_LOG = os.path.join(SCRIPT_DIR, "campus_debug.log")


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def dlog(msg):
    """详细调试日志：写入 campus_debug.log（每次运行在 main 开头覆盖后追加）。
    用于记录断网瞬间每个探测 URL 的真实返回，便于定位网关劫持/白名单行为。"""
    try:
        with open(DEBUG_LOG, "a", encoding="utf-8") as f:
            f.write(f"[{time.strftime('%H:%M:%S')}] {msg}\n")
    except Exception:
        pass


def load_config():
    if not os.path.exists(CONFIG_PATH):
        # 生成模板
        template = {
            "username": "你的学号",
            "password": "你的密码",
            "service": "电信",
            "debug": False
        }
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(template, f, ensure_ascii=False, indent=2)
        log(f"已生成配置文件模板: {CONFIG_PATH}")
        log("请编辑该文件填入你的学号、密码、运营商后重新运行。")
        sys.exit(0)
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def wait_for_network(timeout=90):
    """开机时等待网络就绪：能访问到网关才算就绪"""
    log("等待网络就绪...")
    start = time.time()
    while time.time() - start < timeout:
        try:
            r = requests.get(PORTAL_HOST + "/pc/center", timeout=3, allow_redirects=False)
            if r.status_code in (200, 302, 301):
                log("网关已可达，网络就绪。")
                return True
        except Exception:
            pass
        time.sleep(2)
    log("等待网络超时，请检查是否已连接校园网。")
    return False


def find_portal_params(text):
    """从文本/URL 中提取 portal 会话参数。
    匹配 location.href / 绝对 URL / 相对路径（/portal/...、/cas-sso/...、/eportal/...）。
    会话令牌兼容两种参数名：flowSessionId（cas-sso 直跳）或 sessionId（portal-main SPA 入口）。
    只有命中含令牌的地址才返回字典，否则 None。
    _url 仅当命中的本身就是 cas-sso 登录页时才可直接当 login_url 用；
    若是 portal-main SPA 等入口，_url 留空，由 main 用 build_cas_login_url 重建。"""
    if not text:
        return None
    patterns = [
        r"""location\.href\s*=\s*['"]([^'"]+)['"]""",
        r"""window\.location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""",
        r"""location\.replace\s*\(\s*['"]([^'"]+)['"]""",
        r"""(https?://10\.254\.241\.66/[^\s"'<>]+)""",
        r"""(/portal/[^\s"'<>]+)""",
        r"""(/cas-sso/[^\s"'<>]+)""",
        r"""(/eportal/[^\s"'<>]+)""",
    ]
    for pat in patterns:
        for m in re.finditer(pat, text, re.IGNORECASE):
            url = m.group(1)
            qs = parse_qs(urlparse(url).query)
            token = qs.get("flowSessionId", [""])[0] or qs.get("sessionId", [""])[0]
            if not token:
                continue
            usable = "cas-sso" in url
            return {
                "flowSessionId": token,
                "customPageId": qs.get("customPageId", [CUSTOM_PAGE_ID])[0],
                "nasIp": qs.get("nasIp", [""])[0],
                "userIp": qs.get("userIp", [""])[0] or qs.get("wlanuserip", [""])[0],
                "userMac": qs.get("userMac", [""])[0],
                "_url": url if usable else "",
                "_source": "cas-sso" if usable else "portal-main",
                "_source_url": url,
            }
    return None


def _absolutize(target, base):
    """把相对/协议相对 URL 补成绝对地址（基于门户 host 或 base）。"""
    if target.startswith("http://") or target.startswith("https://"):
        return target
    if target.startswith("//"):
        return "http:" + target
    if target.startswith("/"):
        return PORTAL_HOST + target
    from urllib.parse import urljoin
    return urljoin(base, target)


def extract_redirect_target(text, current_url=""):
    """从响应体里找 JS/meta 重定向目标（location.href / window.location /
    location.replace / <meta refresh>）。只返回指向门户 IP 或相对路径的目标。"""
    if not text:
        return None
    patterns = [
        r"""location\.href\s*=\s*['"]([^'"]+)['"]""",
        r"""window\.location(?:\.href)?\s*=\s*['"]([^'"]+)['"]""",
        r"""location\.replace\s*\(\s*['"]([^'"]+)['"]""",
        r"""<meta[^>]+http-equiv\s*=\s*["']refresh["'][^>]*?content\s*=\s*["'][^"']*?url\s*=\s*([^"'\s>]+)""",
    ]
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            target = m.group(1).strip().rstrip("\"'")
            if "10.254.241.66" in target or target.startswith(("/", "//")):
                return _absolutize(target, current_url)
    return None


def _enrich_params(params, texts):
    """若 params 缺 nasIp/userIp/userMac，从跳转链各文本里扫描补齐（兼容 wlanuserip/usermac 写法）。"""
    for txt in texts:
        if not txt:
            continue
        for m in re.finditer(
                r'[?&](flowSessionId|nasIp|userIp|userMac|wlanuserip|usermac|wlanacip)=([^&"\'\s<>]+)',
                txt):
            k, v = m.group(1), m.group(2).rstrip("\"'")
            if k in ("userIp", "wlanuserip") and not params.get("userIp"):
                params["userIp"] = v
            elif k in ("userMac", "usermac") and not params.get("userMac"):
                params["userMac"] = v
            elif k in ("nasIp", "wlanacip") and not params.get("nasIp"):
                params["nasIp"] = v


def save_captive_pages(probe_url, target, seen):
    """把 captive 跳转链上每个响应完整存盘，便于离线诊断门户变体。"""
    try:
        with open(os.path.join(SCRIPT_DIR, "debug_captive_chain.txt"), "w", encoding="utf-8") as f:
            f.write(f"probe: {probe_url}\nfirst target: {target}\n\n")
            for i, (u, st, body) in enumerate(seen):
                f.write(f"===== hop {i}: {st} {u} =====\n")
                f.write(body)
                f.write("\n\n")
        for i, (u, st, body) in enumerate(seen):
            with open(os.path.join(SCRIPT_DIR, f"debug_captive_{i}.html"), "w", encoding="utf-8") as f:
                f.write(body)
        dlog(f"saved captive chain ({len(seen)} hops) -> debug_captive_chain.txt + debug_captive_*.html")
    except Exception as e:
        dlog(f"save_captive_pages EXCEPTION {str(e)[:120]}")


def walk_portal(session, start_url, max_hops=6):
    """跟随门户的 HTTP 302 + JS/meta 跳转，逐跳检查 flowSessionId。
    返回 (params|None, seen)，seen=[(url, status, body), ...]。"""
    seen = []
    url = start_url
    for hop in range(max_hops):
        try:
            referer = seen[-1][0] if seen else PORTAL_HOST + "/"
            r = session.get(url, timeout=12, allow_redirects=False,
                            headers={"User-Agent": UA, "Referer": referer})
        except Exception as e:
            dlog(f"walk hop{hop} {url} EXCEPTION {str(e)[:160]}")
            break
        body = r.text or ""
        seen.append((url, r.status_code, body))
        loc = r.headers.get("Location", "")
        dlog(f"walk hop{hop}: {r.status_code} {url}")
        dlog(f"  Location={loc!r}")
        dlog(f"  body[:500]={body[:500]!r}")
        # 本跳的 URL / Location / body 里是否已含 flowSessionId
        for txt in (r.url, loc, body):
            p = find_portal_params(txt)
            if p and p["flowSessionId"]:
                # 仅当 _url 非空（命中 cas-sso 登录页）时才补全；空串表示
                # portal-main 入口，需由 main 用 build_cas_login_url 重建。
                if p["_url"] and not p["_url"].startswith("http"):
                    p["_url"] = _absolutize(p["_url"], r.url)
                _enrich_params(p, [s[2] for s in seen] + [loc, r.url])
                return p, seen
        # 下一跳：优先 Location，其次 body 里的 JS/meta
        nxt = _absolutize(loc, r.url) if loc else extract_redirect_target(body, r.url)
        if nxt and nxt != url:
            url = nxt
            continue
        break
    return None, seen


def probe_redirect(session):
    """访问公网地址，被网关劫持后跟进门户跳转链，提取 flowSessionId 等参数。
    返回：
      - 含 flowSessionId 的参数字典（成功，含 _url=实际 CAS 登录地址）
      - {"_captive": True} （确认被劫持但没解析出 flowSessionId，中间页已落盘）
      - None （未被劫持，可能已在线）"""
    for url in PROBE_URLS:
        try:
            r = session.get(url, timeout=6, allow_redirects=False, headers={"User-Agent": UA})
        except Exception as e:
            dlog(f"probe {url} EXCEPTION {str(e)[:150]}")
            continue
        loc = r.headers.get("Location", "")
        body = r.text or ""
        dlog(f"probe {url} -> {r.status_code} Location={loc!r} resp_url={r.url}")
        # 1) 直接命中 flowSessionId？
        for txt in (loc, r.url, body):
            p = find_portal_params(txt)
            if p and p["flowSessionId"]:
                if p["_url"] and not p["_url"].startswith("http"):
                    p["_url"] = _absolutize(p["_url"], r.url)
                log(f"捕获到 flowSessionId={p['flowSessionId']} (探测: {url})")
                return p
        # 2) 检测是否被劫持（Location 或 body 里的 JS 跳转指向门户）
        if loc and ("10.254.241.66" in loc or loc.startswith("/")):
            target = _absolutize(loc, r.url)
        else:
            target = extract_redirect_target(body, r.url)
        if target:
            log(f"检测到强制门户劫持，跟进跳转链: {target}")
            p, seen = walk_portal(session, target)
            if p and p["flowSessionId"]:
                log(f"从跳转链捕获 flowSessionId={p['flowSessionId']}")
                return p
            save_captive_pages(url, target, seen)
            return {"_captive": True}
    return None


def build_cas_login_url(params):
    # 与浏览器 HAR 第 62 条完全一致：不含 userMac / accept-language
    # （accept-language 仅在 POST 时追加，见 cas_login）。
    qs = urlencode({
        "flowSessionId": params["flowSessionId"],
        "customPageId": params["customPageId"],
        "preview": "false",
        "appType": "normal",
        "language": "zh-CN",
        "timer": str(int(time.time() * 1000)),
        "nasIp": params["nasIp"],
        "userIp": params["userIp"],
    })
    return f"{PORTAL_HOST}/cas-sso/login?{qs}"


def parse_form_inputs(html):
    """从登录页 HTML 解析所有 input 的 name->value（含隐藏字段 execution/croypto 等）"""
    form = {}
    # 匹配 <input ... name="x" ... value="y" ...> （两种属性顺序）
    for m in re.finditer(r'<input\b([^>]*)/?>', html, re.IGNORECASE):
        attrs = m.group(1)
        nm = re.search(r'name\s*=\s*["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        vl = re.search(r'value\s*=\s*["\']([^"\']*)["\']', attrs, re.IGNORECASE)
        if nm:
            form[nm.group(1)] = vl.group(1) if vl else ""
    # 兼容大连海事/这套 CAS 的 span 写法：<span id="login-page-flowkey">xxx</span>
    for key, pat in [("execution", r'id=["\']login-page-flowkey["\'][^>]*>([^<]+)<'),
                     ("croypto", r'id=["\']login-croypto["\'][^>]*>([^<]+)<')]:
        if key not in form:
            mm = re.search(pat, html, re.IGNORECASE)
            if mm:
                form[key] = mm.group(1).strip()
    return form


def get_login_form(session, login_url, debug=False, max_hops=5):
    """GET 登录页并解析隐藏字段，返回 (form_dict, response)。

    手动跟随重定向（不依赖 requests 的 allow_redirects），逐跳把 status /
    Location / Set-Cookie / body 写入调试日志——便于定位 cas-sso 把我们弹回
    portal-main 等问题。任一跳的响应体含 execution+croypto 即采用该页。"""
    url = login_url
    last = None
    for hop in range(max_hops):
        try:
            r = session.get(url, timeout=15, allow_redirects=False,
                            headers={"User-Agent": UA,
                                     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                                     "Accept-Language": "zh-CN,zh;q=0.9",
                                     "Referer": PORTAL_HOST + "/portal/entry/pc/authenticate;flowParams=undefined;from="})
        except Exception as e:
            dlog(f"login_form hop{hop} {url} EXCEPTION {str(e)[:150]}")
            break
        body = r.text or ""
        dlog(f"login_form hop{hop}: {r.status_code} {r.url}")
        dlog(f"  Location={r.headers.get('Location', '')!r}")
        dlog(f"  Set-Cookie={r.headers.get('Set-Cookie', '')!r}")
        dlog(f"  body[:400]={body[:400]!r}")
        last = r
        form = parse_form_inputs(body)
        if form.get("execution") and form.get("croypto"):
            if debug:
                with open(os.path.join(SCRIPT_DIR, "debug_login_page.html"), "w", encoding="utf-8") as f:
                    f.write(body)
                log(f"调试模式：在第 {hop} 跳抓到登录表单，已保存到 debug_login_page.html")
            return form, r
        loc = r.headers.get("Location", "")
        if not loc or r.status_code not in (301, 302, 303, 307, 308):
            break
        url = _absolutize(loc, r.url)
    # 没找到表单：保存最后一跳响应供诊断
    if debug and last is not None:
        with open(os.path.join(SCRIPT_DIR, "debug_login_page.html"), "w", encoding="utf-8") as f:
            f.write(last.text or "")
        log("调试模式：未抓到 execution/croypto，最后一跳响应已保存到 debug_login_page.html")
    return (parse_form_inputs(last.text) if last is not None else {}), last


def try_encrypt(plain_pwd, croypto_b64):
    """
    尝试多种对称加密算法，返回 {算法名: base64密文}。
    croypto 为 16 字节时优先 3DES，8 字节时 DES。
    """
    results = {}
    try:
        key = base64.b64decode(croypto_b64)
    except Exception:
        return results
    data = plain_pwd.encode("utf-8")
    # 3DES (ECB, PKCS7)
    try:
        from Crypto.Cipher import DES3
        from Crypto.Util.Padding import pad
        if len(key) in (16, 24):
            cipher = DES3.new(key, DES3.MODE_ECB)
            results["3DES-ECB"] = base64.b64encode(cipher.encrypt(pad(data, 8))).decode()
    except Exception:
        pass
    # DES (ECB, PKCS7) 取密钥前 8 字节
    try:
        from Crypto.Cipher import DES
        from Crypto.Util.Padding import pad
        cipher = DES.new(key[:8], DES.MODE_ECB)
        results["DES-ECB"] = base64.b64encode(cipher.encrypt(pad(data, 8))).decode()
    except Exception:
        pass
    # AES (ECB, PKCS7) 仅当密钥长度合法
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad
        if len(key) in (16, 24, 32):
            cipher = AES.new(key, AES.MODE_ECB)
            results["AES-ECB"] = base64.b64encode(cipher.encrypt(pad(data, 16))).decode()
    except Exception:
        pass
    return results


def cas_login(session, login_url, form, username, plain_pwd, debug=False):
    """
    提交 CAS 登录。自动尝试多种加密算法直到成功。
    注意：execution 令牌一次性，每次失败后需从响应刷新令牌再试下一算法。
    成功返回 True。
    """
    croypto = form.get("croypto", "")
    # 候选算法列表（由初始密钥长度决定）。已用真实 HAR 验证本门户用 AES-ECB
    # （croypto 解码为 16 字节），故优先尝试，减少 execution 令牌的无效消耗。
    cands = list(try_encrypt(plain_pwd, croypto).keys())
    if "AES-ECB" in cands:
        cands.remove("AES-ECB"); cands.insert(0, "AES-ECB")
    candidates = cands
    if not candidates:
        log("[错误] 无法加密密码（缺少 pycryptodome？请 pip install pycryptodome）")
        return False
    log(f"密钥 croypto 长度={len(base64.b64decode(croypto)) if croypto else 0} 字节，"
        f"尝试算法顺序: {candidates}")

    # 登录前校验验证码计数（镜像 HAR 第 71/78 条），确认本次无需验证码
    # URL 形如 ?<裸时间戳>&userName=xxx（HAR 中时间戳参数无名字），故手工拼 URL。
    try:
        _ts = int(time.time() * 1000)
        _q = login_url.split("?", 1)[1] if "?" in login_url else ""
        _ref = f"{PORTAL_HOST}/pc/center" + (("?" + _q) if _q else "")
        rv = session.get(f"{PORTAL_HOST}/cas-sso/api/protected/user/captchaCount/validate"
                         f"?{_ts}&userName={username}",
                         headers={"User-Agent": UA, "Referer": _ref,
                                  "Accept": "application/json, text/plain, */*",
                                  "Accept-Language": "zh-CN"}, timeout=10)
        dlog(f"captchaCount/validate: {rv.status_code} body[:300]={(rv.text or '')[:300]!r}")
    except Exception as e:
        dlog(f"captchaCount/validate EXCEPTION {str(e)[:120]}")

    cur_form = form
    for alg in candidates:
        # 确保当前令牌有效
        if not (cur_form.get("execution") and cur_form.get("croypto")):
            log("  重新获取登录页以刷新令牌...")
            cur_form, _ = get_login_form(session, login_url, debug)
        cur_croypto = cur_form.get("croypto", "")
        enc_pwd = try_encrypt(plain_pwd, cur_croypto).get(alg)
        if not enc_pwd:
            continue  # 该算法对当前密钥长度不可用，跳过

        # 与浏览器前端 JS 一致：除密码外还要回传 croypto 和 captcha_payload
        # （captcha_payload = aesEncrypt(key, JSON.stringify({})) = aesEncrypt(key, "{}")）
        enc_payload = try_encrypt("{}", cur_croypto).get(alg, "")
        payload = {
            "username": username,
            "type": "UsernamePassword",
            "_eventId": "submit",
            "execution": cur_form.get("execution", ""),
            "croypto": cur_croypto,
            "password": enc_pwd,
            "captcha_payload": enc_payload,
        }
        post_url = login_url + ("&" if "?" in login_url else "?") + "accept-language=zh-CN"
        # 与浏览器 HAR 第 79 条一致：Referer 指向 /pc/center，并带 Origin
        _q = login_url.split("?", 1)[1] if "?" in login_url else ""
        post_referer = f"{PORTAL_HOST}/pc/center" + (("?" + _q) if _q else "")

        try:
            r = session.post(post_url, data=payload, allow_redirects=False, timeout=15,
                             headers={"User-Agent": UA, "Referer": post_referer,
                                      "Origin": PORTAL_HOST,
                                      "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                                      "Upgrade-Insecure-Requests": "1",
                                      "Content-Type": "application/x-www-form-urlencoded"})
        except Exception as e:
            log(f"  [{alg}] 登录请求异常: {e}")
            continue

        # 调试：保存 POST 响应（含 401 错误原因 / 302 ticket）
        if debug:
            try:
                with open(os.path.join(SCRIPT_DIR, "debug_login_post.html"), "w", encoding="utf-8") as f:
                    f.write(f"<!-- status={r.status_code} url={r.url} alg={alg} -->\n")
                    f.write(f"<!-- Location={r.headers.get('Location','')} -->\n")
                    f.write(r.text or "")
                log(f"调试模式：POST 响应已保存到 debug_login_post.html (status={r.status_code})")
            except Exception:
                pass
        dlog(f"cas_login POST[{alg}] status={r.status_code} Location={r.headers.get('Location','')!r} body[:400]={(r.text or '')[:400]!r}")

        # 判定成功：重定向链中出现 auth-success 或 ticket=ST-
        ok = False
        for resp in [r] + list(r.history):
            loc = resp.headers.get("Location", "")
            if "auth-success" in loc or ("ticket" in loc and "ST-" in loc):
                ok = True
                break
        if not ok and ("auth-success" in r.url or "ticket" in r.url):
            ok = True

        if ok:
            # 跟随 302 到 auth-success.html，完成 CAS -> 门户会话绑定（浏览器同流程）
            _loc = r.headers.get("Location", "")
            if _loc:
                try:
                    r2 = session.get(_absolutize(_loc, login_url), timeout=15,
                                     headers={"User-Agent": UA, "Referer": post_referer})
                    dlog(f"  auth-success: {r2.status_code} {r2.url[:160]}")
                except Exception as e:
                    dlog(f"  auth-success EXCEPTION {str(e)[:120]}")
            log(f"  [{alg}] CAS 登录成功")
            return True

        snippet = re.sub(r'\s+', ' ', r.text[:200]) if r.text else ""
        log(f"  [{alg}] 登录失败（状态{r.status_code}），响应片段: {snippet[:120]}")
        # 解析 401 登录页里的错误码/提示，直接告诉用户失败原因
        if r.text:
            errs = {}
            for pid in ("login-error-code", "loginFailMessage", "login-error-message",
                        "login-error-msg", "error-message", "loginErrorCode"):
                mm = re.search(r'<p[^>]*id=["\']%s["\'][^>]*>([^<]*)</p>' % re.escape(pid),
                               r.text, re.IGNORECASE)
                if mm and mm.group(1).strip():
                    errs[pid] = mm.group(1).strip()
            if errs:
                log(f"  服务器错误提示: {errs}")
        # 刷新令牌：优先从失败响应解析，解析不到则重新 GET 登录页
        new_form = parse_form_inputs(r.text)
        if new_form.get("execution") and new_form.get("croypto"):
            cur_form = new_form
        else:
            log("  重新获取登录页以刷新令牌...")
            cur_form, _ = get_login_form(session, login_url, debug)
    return False


def eportal_post(session, path, body, session_id):
    url = f"{PORTAL_HOST}{path}"
    headers = {
        "User-Agent": UA,
        "Content-Type": "application/json;charset=UTF-8",
        "Accept": "application/json, text/plain, */*",
        "Origin": PORTAL_HOST,
        "Referer": f"{PORTAL_HOST}/portal/",
    }
    # sessionId 放 body 里
    payload = dict(body)
    payload["sessionId"] = session_id
    r = session.post(url, data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                     headers=headers, timeout=15)
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"_raw": r.text[:300]}


def select_service(session, session_id, service_code):
    """选运营商并联网"""
    log("查询当前认证节点...")
    sc, data = eportal_post(session, "/eportal/workFlow/getCurrentNode",
                            {"flowKey": "portal_auth"}, session_id)
    log(f"  getCurrentNode -> {sc} {data}")

    log("获取可选运营商...")
    sc, data = eportal_post(session, "/eportal/network/serviceSelection", {}, session_id)
    log(f"  serviceSelection -> {sc} {data}")

    log(f"选择运营商: {service_code} ...")
    sc, data = eportal_post(session, "/eportal/network/serviceLogin",
                            {"service": service_code}, session_id)
    log(f"  serviceLogin -> {sc} {data}")
    auth_result = (data or {}).get("data", {}).get("authResult") if isinstance(data, dict) else None
    return auth_result == "success"


def is_online_connectivity(session):
    """判断是否真正能上公网（数据面在线）。

    关键点：本校网关在未登录时会【白名单放行】msftconnecttest 等 HTTP 连通性
    检测域名——断网时它们仍返回真实内容，导致纯 HTTP 检测误报在线。
    因此改用 HTTPS 检测：未登录时网关阻断 443，HTTPS 请求会失败/被重置；
    只有真正在线才会返回预期内容。同时校验跳转链未经过门户 IP、
    响应体不是门户 HTML，避免被中间人门户页欺骗。
    """
    checks = [
        ("https://www.gstatic.com/generate_204", None),          # 预期 204 空
        ("https://example.com/", "Example Domain"),
        ("https://connectivitycheck.gstatic.com/generate_204", None),
    ]
    for url, marker in checks:
        try:
            r = session.get(url, timeout=7, allow_redirects=True,
                            headers={"User-Agent": UA})
            intercepted = any(
                "10.254.241.66" in (resp.url or "") or
                "10.254.241.66" in resp.headers.get("Location", "")
                for resp in list(r.history) + [r])
            body = r.text or ""
            portal_like = any(m in body for m in
                              ("flowSessionId", "cas-sso", "customPageId", "auth-success"))
            if marker is None:
                ok = (r.status_code == 204 and not body.strip())
            else:
                ok = (r.status_code == 200 and marker in body)
            dlog(f"online-check {url}: status={r.status_code} intercepted={intercepted} "
                 f"portal_like={portal_like} ok={ok} body[:120]={body[:120]!r}")
            if ok and not intercepted and not portal_like:
                return True
        except Exception as e:
            dlog(f"online-check {url} EXCEPTION: {str(e)[:160]}")
            continue
    return False


def check_online(session, session_id=""):
    """返回 (是否在线, 用户名, 运营商)。
    以真实连通性为准（最可靠）；有 sessionId 时再用 eportal 补充账号/运营商。
    注意：getOnlineUserInfo 不带 sessionId 时网关总报 offline，不能作为在线判据。"""
    online = is_online_connectivity(session)
    name, svc = None, None
    if online and session_id:
        try:
            r = session.get(f"{PORTAL_HOST}/eportal/adaptor/getOnlineUserInfo",
                            params={"sessionId": session_id, "_": str(int(time.time() * 1000))},
                            timeout=8, headers={"User-Agent": UA, "Referer": f"{PORTAL_HOST}/portal/"})
            d = r.json()
            if isinstance(d, dict) and d.get("code") == 200:
                info = d.get("data") or {}
                # 兼容两种结构：data.portalOnlineUserInfo 或 data 直接含字段
                if isinstance(info.get("portalOnlineUserInfo"), dict):
                    info = info["portalOnlineUserInfo"]
                if info.get("result") == "success" or info.get("userName"):
                    name = info.get("userName")
                    svc = info.get("service") or info.get("realServiceName")
        except Exception:
            pass
    return online, name, svc


def prime_session(session, session_id, referer):
    """cas-sso 登录前必须先激活 session（镜像 HAR 第 46/47 条请求）：
    浏览器先调 getOnlineUserInfo + getCurrentNode(flowKey=portal_auth)，
    否则 cas-sso/login 会被 302 弹回门户并换发一个新的 sessionId。"""
    # 1) getOnlineUserInfo（只读；URL 与 HAR 第 46 条一致，含裸时间戳 + version）
    try:
        _ts = int(time.time() * 1000)
        _u = (f"{PORTAL_HOST}/eportal/adaptor/getOnlineUserInfo"
              f"?sessionId={session_id}&{_ts}&version=this%20is%20a%20git-commit")
        r = session.get(_u,
                        headers={"User-Agent": UA, "Referer": referer,
                                 "Accept": "application/json, text/plain, */*",
                                 "Accept-Language": "zh-CN"}, timeout=12)
        dlog(f"prime getOnlineUserInfo: {r.status_code} body[:200]={(r.text or '')[:200]!r}")
    except Exception as e:
        dlog(f"prime getOnlineUserInfo EXCEPTION {str(e)[:120]}")
    # 2) getCurrentNode flowKey=portal_auth（触发认证流迁移到 authenticate 节点）
    try:
        r = session.post(PORTAL_HOST + "/eportal/workFlow/getCurrentNode",
                         data=json.dumps({"sessionId": session_id, "flowKey": "portal_auth"}).encode(),
                         headers={"User-Agent": UA, "Referer": referer,
                                  "Content-Type": "application/json",
                                  "Accept": "application/json, text/plain, */*",
                                  "Accept-Language": "zh-CN", "Origin": PORTAL_HOST}, timeout=12)
        dlog(f"prime getCurrentNode: {r.status_code} body[:200]={(r.text or '')[:200]!r}")
        return r
    except Exception as e:
        dlog(f"prime getCurrentNode EXCEPTION {str(e)[:120]}")
    return None


def main():
    parser = argparse.ArgumentParser(description="CUIT 校园网自动登录")
    parser.add_argument("--status", action="store_true", help="仅查询当前在线状态")
    parser.add_argument("--logout", action="store_true", help="注销当前 IP 的在线会话")
    parser.add_argument("--debug", action="store_true", help="调试模式：保存中间页面")
    args = parser.parse_args()

    cfg = load_config()
    username = cfg.get("username", "")
    password = cfg.get("password", "")
    service_name = cfg.get("service", "电信")
    service_code = SERVICE_MAP.get(service_name, service_name)
    debug = args.debug or cfg.get("debug", False)

    if not username or username == "你的学号":
        log("[错误] 请先在 config.json 中填入学号和密码。")
        sys.exit(1)

    session = requests.Session()
    session.headers.update({"User-Agent": UA})

    # 每次运行重置调试日志（dlog 随后追加）
    try:
        with open(DEBUG_LOG, "w", encoding="utf-8") as f:
            f.write(f"==== campus_login run {time.strftime('%Y-%m-%d %H:%M:%S')} ====\n")
    except Exception:
        pass

    # ---- 仅查状态 ----
    if args.status:
        online, name, svc = check_online(session)
        if online:
            log(f"当前已在线 | 用户: {name} | 运营商: {svc}")
        else:
            log("当前未在线。")
        sys.exit(0 if online else 1)

    # ---- 注销 ----
    if args.logout:
        headers = {"User-Agent": UA, "Content-Type": "application/json;charset=UTF-8",
                   "Origin": PORTAL_HOST, "Referer": f"{PORTAL_HOST}/portal/"}
        r = session.post(f"{PORTAL_HOST}/eportal/network/offline",
                         data=json.dumps({"sessionId": ""}), headers=headers, timeout=10)
        log(f"注销请求: {r.status_code} {r.text[:200]}")
        sys.exit(0)

    # ---- 主流程：登录 ----
    if not wait_for_network():
        sys.exit(1)

    # 1) 探测网关重定向：能抓到 flowSessionId = 处于未登录(captive)状态，直接走登录。
    #    刚连网/刚下线时网关可能需几秒才开始劫持，故重试若干次（最多约30秒）。
    #    注意：在线判定用 HTTPS（见 is_online_connectivity 注释），且需连续 2 次确认，
    #    避免下线过渡期 / 网关白名单放行 HTTP 检测域名 造成的误判。
    params = None
    online_streak = 0
    captive_hits = 0
    for attempt in range(6):
        params = probe_redirect(session)
        if params:
            if params.get("_captive"):
                # 确认被劫持但没解析出 flowSessionId：再重试一次（可能门户页刚加载不全），
                # 仍不行就退出——中间页已落盘，可离线诊断。
                captive_hits += 1
                dlog(f"captive detected but no flowSessionId (hit {captive_hits})")
                if captive_hits >= 2:
                    break
                params = None
                if attempt < 5:
                    time.sleep(4)
                continue
            break
        online = is_online_connectivity(session)
        dlog(f"main attempt {attempt + 1}/6: no flowSessionId; https_online={online}; streak={online_streak}")
        if online:
            online_streak += 1
            if online_streak >= 2:
                _, name, svc = check_online(session)
                log(f"已经在线了（用户: {name}, 运营商: {svc}），无需重复登录。")
                sys.exit(0)
        else:
            online_streak = 0
            log(f"  未捕获到门户重定向且 HTTPS 检测不在线，5 秒后重试 ({attempt + 1}/6)...")
        if attempt < 5:
            time.sleep(5)
    if params and params.get("_captive"):
        log("[错误] 检测到校园网处于未登录(强制门户)状态，但未能从门户跳转链解析出 flowSessionId。")
        log("       已把门户中间页保存为 debug_captive_*.html 和 debug_captive_chain.txt，")
        log("       详细跳转过程在 campus_debug.log。请把这些文件发给开发者排查。")
        sys.exit(1)
    if not params:
        online = is_online_connectivity(session)
        if online:
            log("已经在线了，无需重复登录。")
            sys.exit(0)
        log("[错误] 未能捕获到网关重定向，且确认当前未在线。请检查是否已连接校园网。")
        if debug:
            log("调试信息已写入 campus_debug.log，请把该文件发给开发者。")
        sys.exit(1)
    session_id = params["flowSessionId"]
    log(f"检测到未登录状态，开始登录流程... (flowSessionId={session_id}, 来源={params.get('_source')})")

    # 2) 若是 portal-main SPA 入口，先加载一次以建立门户会话/cookie（浏览器也是先加载 SPA），
    #    否则直接请求 cas-sso 会被服务器弹回 portal-main。
    if params.get("_source") == "portal-main":
        src_url = params.get("_source_url") or ""
        if src_url and not src_url.startswith("http"):
            src_url = _absolutize(src_url, PORTAL_HOST + "/")
        if src_url:
            log(f"先加载门户入口以激活会话: {src_url}")
            try:
                r0 = session.get(src_url, timeout=15,
                                 headers={"User-Agent": UA, "Referer": PORTAL_HOST + "/"})
                dlog(f"activate portal-main: {r0.status_code} {r0.url} cookies={dict(session.cookies)}")
            except Exception as e:
                dlog(f"activate portal-main EXCEPTION {str(e)[:150]}")

    # 2.5) 激活认证流：浏览器在请求 cas-sso/login 前会先调 getOnlineUserInfo +
    #      getCurrentNode(portal_auth)，把 session 迁移到 authenticate 节点。
    #      跳过这步会导致 cas-sso/login 被 302 弹回门户并换发一个新的 sessionId。
    _ref = params.get("_source_url") or ""
    if _ref and not _ref.startswith("http"):
        _ref = _absolutize(_ref, PORTAL_HOST + "/")
    if not _ref:
        _ref = PORTAL_HOST + "/"
    log("激活认证会话 (getOnlineUserInfo / getCurrentNode)...")
    prime_session(session, session_id, _ref)

    # 3) GET 登录页，解析隐藏字段
    # 优先用跳转链里实际命中的 CAS 登录地址（自带当前连接的 nasIp/userIp/userMac），
    # 避免用历史参数重建导致 IP/AC 不匹配。
    _u = params.get("_url") or ""
    # 只有确实是 cas-sso 登录地址才直接用；否则（portal-main/eportal 入口）用参数重建。
    login_url = _u if (_u.startswith("http") and "cas-sso" in _u) else build_cas_login_url(params)
    log(f"获取登录页: {login_url}")
    form, last = get_login_form(session, login_url, debug)

    # 兜底：若 cas-sso 仍被 302 弹回 portal-main，门户会换发新 sessionId。
    # 用新 sessionId 重新激活一次再试（最多 1 次）。
    if not (form.get("execution") and form.get("croypto")):
        new_sid = ""
        if last is not None:
            for txt in (last.headers.get("Location", ""), last.url, (last.text or "")[:2000]):
                m = re.search(r"[?&]sessionId=([0-9a-fA-F]{8,})", txt or "")
                if m:
                    new_sid = m.group(1)
                    break
        if new_sid and new_sid != session_id:
            log(f"cas-sso 被弹回门户，改用新 sessionId={new_sid} 重新激活后重试...")
            session_id = new_sid
            params["flowSessionId"] = new_sid
            prime_session(session, session_id, _ref)
            login_url = build_cas_login_url(params)
            form, last = get_login_form(session, login_url, debug)

    log(f"解析到表单字段: {list(form.keys())}")
    if not form.get("execution") or not form.get("croypto"):
        log("[错误] 未能从登录页解析到 execution / croypto。")
        log("       逐跳响应已写入 campus_debug.log，最后一跳保存在 debug_login_page.html。")
        log("       请把这两个文件发给开发者。")
        sys.exit(1)

    # 3) CAS 登录
    if not cas_login(session, login_url, form, username, password, debug):
        log("[错误] CAS 登录失败，请检查 config.json 中的账号密码是否正确。")
        sys.exit(1)

    # 4) 选运营商联网
    ok = select_service(session, session_id, service_code)
    if ok:
        log("=" * 50)
        log("联网成功！已连接运营商: " + service_name)
        log("=" * 50)
        # 最终确认
        time.sleep(1)
        online, name, svc = check_online(session, session_id)
        if online:
            log(f"状态确认：已在线 | 用户: {name} | 运营商: {svc}")
        else:
            log("状态确认：getOnlineUserInfo 未返回信息（但联网已返回 success）。")
        sys.exit(0)
    else:
        log("[错误] 运营商选择/联网失败，请查看上方日志。")
        sys.exit(1)


if __name__ == "__main__":
    main()
