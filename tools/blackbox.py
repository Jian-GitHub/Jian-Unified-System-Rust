#!/usr/bin/env python3
"""黑盒对比：同一个账户，同一组只读请求，分别打 Go 版与 Rust 版，比较规范化之后的响应。

只用标准库，在能同时访问两套服务的机器上运行（例如 JP 宿主机）：

  python3 tools/blackbox.py \\
      --go-apollo http://127.0.0.1:30500 --go-hephaestus http://127.0.0.1:31500 --go-token "$GO_TOKEN" \\
      --rust http://127.0.0.1:18080 --rust-token "$RUST_TOKEN"

令牌只从参数或环境变量读，不打印。Rust 的令牌用 `jus-server token <账户 id>` 签发；
Go 的令牌用 Go 版的 Auth 密钥签发（两边必须是同一个账户）。

两边的 Hephaestus 会话都通过真实的 SSO 流程取得（start → authorize → callback），
所以这一步本身也在对比两边的 SSO 协议。只发 GET 与只读的 POST，不改任何数据。

已知且有意的差异在 EXPECTED 里写明，报告里单独列出，不算失败。
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

# 有意的差异：路径 → 说明。路径用 / 分隔，* 匹配数组的任意下标。
EXPECTED = {
    "GetTenSubsystemTokens:data/tokens/*/value": "Rust 不保存令牌本身，列表里没有值",
    "GetUserInfo:data/last_login_time": "两边各自记录最近一次登录",
    "GetTenSubsystemTokens:data/tokens": "子系统令牌由 Go 的密钥签发，按设计不迁移，用户重新生成",
    "GetTenSubsystemTokens:data/tokens/*/id": "同上",
    "GetTenSubsystemTokens:data/tokens/*/name": "同上",
    "GetTenSubsystemTokens:data/tokens/*/date/*": "同上",
    "GetUserSecurityInfo:data/accountSecurityTokenNum": "有效子系统令牌的计数，令牌不迁移，同上",
    "ThirdPartyGetInfo:data/accounts/*/id": "Go 是雪花 id（超出 JS 安全整数），Rust 用自增 id；只在解绑时回传，内部一致",
    "imports:items/*/mapping/id": "Go 把请求路径里的 id 混进了映射；前端不读",
}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(NoRedirect)


def request(method, url, body=None, headers=None):
    data = None
    headers = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode()
        headers["content-type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        res = opener.open(req, timeout=30)
    except urllib.error.HTTPError as e:
        res = e
    raw = res.read()
    cookies = {}
    for value in res.headers.get_all("set-cookie") or []:
        name, _, rest = value.partition("=")
        cookies[name.strip()] = rest.split(";", 1)[0]
    return res.status, dict(res.headers), raw, cookies


def parse(raw):
    try:
        return json.loads(raw)
    except ValueError:
        return raw.decode(errors="replace")


def hephaestus_session(apollo, hephaestus, token):
    """跑一遍真实的 SSO：返回 Hephaestus 的会话 Cookie。"""
    status, headers, _, cookies = request("GET", f"{hephaestus}/api/v1/auth/start?return_to=/dashboard")
    location = headers.get("Location") or headers.get("location")
    if status not in (302, 303) or not location:
        raise RuntimeError(f"auth/start returned {status}")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(location).query))
    status, _, raw, _ = request(
        "POST",
        f"{apollo}/v1/sso/authorize",
        {"client_id": q["client_id"], "redirect_uri": q["redirect_uri"], "code_challenge": q["code_challenge"]},
        {"authorization": f"Bearer {token}"},
    )
    body = parse(raw)
    # 与 Go 版一致：这个接口不套信封，直接是 {"code": "…"}（线上前端读 response.data.code）。
    code = body.get("code") if isinstance(body, dict) else None
    if not isinstance(code, str):
        code = None
    if status != 200 or not code:
        raise RuntimeError(f"sso/authorize returned {status}: {body}")
    cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
    query = urllib.parse.urlencode({"code": code, "state": q["state"]})
    status, _, _, cookies = request("GET", f"{hephaestus}/api/v1/auth/callback?{query}", headers={"cookie": cookie})
    session = {k: v for k, v in cookies.items() if v and not k.endswith("_sso")}
    if status not in (302, 303) or not session:
        raise RuntimeError(f"auth/callback returned {status} without a session cookie")
    return "; ".join(f"{k}={v}" for k, v in session.items())


APOLLO_CALLS = [
    ("VerifyToken", "/v1/account/VerifyToken", {}),
    ("GetUserInfo", "/v1/account/GetUserInfo", {}),
    ("GetUserSecurityInfo", "/v1/account/GetUserSecurityInfo", {}),
    ("GetTenPasskeys", "/v1/account/security/GetTenPasskeys", {"page": 1}),
    ("GetTenSubsystemTokens", "/v1/account/security/GetTenSubsystemTokens", {"page": 1}),
    ("ThirdPartyGetInfo", "/v1/thirdParty/GetInfo", {}),
]

HEPHAESTUS_CALLS = [
    ("sources", "/api/v1/sources"),
    ("work-records", "/api/v1/work-records?limit=200"),
    ("work-records-archived", "/api/v1/work-records?limit=200&archived=all"),
    ("imports", "/api/v1/imports"),
    ("income-summary", "/api/v1/income-summary"),
    ("income-calendar", "/api/v1/income-calendar?group_by=month"),
    ("income-series", "/api/v1/income-series?group_by=week"),
    ("income-export.csv", "/api/v1/income-export.csv"),
]


def flatten(value, prefix=""):
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            out.update(flatten(v, f"{prefix}/{k}" if prefix else k))
        return out
    if isinstance(value, list):
        out = {}
        for i, v in enumerate(value):
            out.update(flatten(v, f"{prefix}/{i}"))
        if not value:
            out[prefix] = []
        return out
    return {prefix: value}


def expected(name, path):
    for pattern, why in EXPECTED.items():
        p_name, _, p_path = pattern.partition(":")
        if p_name != name:
            continue
        a, b = p_path.split("/"), path.split("/")
        if len(a) == len(b) and all(x == "*" or x == y for x, y in zip(a, b)):
            return why
    return None


def compare(name, go, rust, report):
    gs, gb = go
    rs, rb = rust
    entry = {"name": name, "status": [gs, rs], "diffs": [], "expected": []}
    if gs != rs:
        entry["diffs"].append(f"HTTP {gs} vs {rs}")
    if isinstance(gb, str) or isinstance(rb, str):
        if gb != rb:
            entry["diffs"].append("body differs (non-JSON)")
    else:
        fg, fr = flatten(gb), flatten(rb)
        for key in sorted(set(fg) | set(fr)):
            a, b = fg.get(key, "<missing>"), fr.get(key, "<missing>")
            if a == b:
                continue
            why = expected(name, key)
            line = f"{key}: go={json.dumps(a, ensure_ascii=False)[:80]} rust={json.dumps(b, ensure_ascii=False)[:80]}"
            (entry["expected"] if why else entry["diffs"]).append(line + (f"  ({why})" if why else ""))
    report.append(entry)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--go-apollo", required=True)
    ap.add_argument("--go-hephaestus", required=True)
    ap.add_argument("--rust", required=True, help="jus-server：Apollo 与 Hephaestus 在同一个端口")
    ap.add_argument("--go-token", default=os.environ.get("GO_TOKEN"))
    ap.add_argument("--rust-token", default=os.environ.get("RUST_TOKEN"))
    args = ap.parse_args()
    if not args.go_token or not args.rust_token:
        sys.exit("need --go-token/--rust-token (or GO_TOKEN/RUST_TOKEN)")

    report = []
    for name, path, body in APOLLO_CALLS:
        go = request("POST", args.go_apollo + path, body, {"authorization": f"Bearer {args.go_token}"})
        rust = request("POST", args.rust + path, body, {"authorization": f"Bearer {args.rust_token}"})
        compare(name, (go[0], parse(go[2])), (rust[0], parse(rust[2])), report)

    go_cookie = hephaestus_session(args.go_apollo, args.go_hephaestus, args.go_token)
    rust_cookie = hephaestus_session(args.rust, args.rust, args.rust_token)
    report.append({"name": "sso-flow", "status": ["ok", "ok"], "diffs": [], "expected": []})

    calls = list(HEPHAESTUS_CALLS)
    _, _, raw, _ = request("GET", args.rust + "/api/v1/work-records?limit=5", headers={"cookie": rust_cookie})
    for item in (parse(raw).get("items") or [])[:5] if isinstance(parse(raw), dict) else []:
        calls.append((f"work-record {item['id']}", f"/api/v1/work-records/{item['id']}"))
        calls.append((f"revisions {item['id']}", f"/api/v1/work-records/{item['id']}/revisions"))
    for name, path in calls:
        go = request("GET", args.go_hephaestus + path, headers={"cookie": go_cookie})
        rust = request("GET", args.rust + path, headers={"cookie": rust_cookie})
        compare(name, (go[0], parse(go[2])), (rust[0], parse(rust[2])), report)

    # 会话本身最后比：两边的显示名、CSRF 不同是正常的，只看状态。
    failed = [e for e in report if e["diffs"]]
    for e in report:
        mark = "DIFF" if e["diffs"] else "same"
        print(f"[{mark}] {e['name']}  (go {e['status'][0]}, rust {e['status'][1]})")
        for d in e["diffs"][:30]:
            print(f"    ! {d}")
        for d in e["expected"][:5]:
            print(f"    ~ {d}")
    print(f"\n{len(report) - len(failed)}/{len(report)} identical (after expected differences)")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
