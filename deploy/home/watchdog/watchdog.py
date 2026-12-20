#!/usr/bin/env python3
"""JUS 外部看门狗：在家里的机器上每分钟探测线上站点，连续失败时用本机 Postfix 发邮件。

和 JP 完全独立：JP 整机宕机、网络断开、告警组件本身挂掉时也能发现。
状态存在 state.json，只在「故障」与「恢复」两个时刻各发一封信，不会每分钟刷屏。
收件人不写进代码或配置：放在 ~/.config/jus-watchdog/mail_to（一行一个地址）。
"""
import json, os, smtplib, socket, ssl, sys, time, urllib.error, urllib.request
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = json.load(open(os.path.join(HERE, "config.json")))
STATE_PATH = os.path.join(HERE, "state.json")
MAIL_TO_PATH = os.path.expanduser("~/.config/jus-watchdog/mail_to")
FAILS_BEFORE_ALERT = CONFIG.get("fails_before_alert", 3)


def probe(url):
    req = urllib.request.Request(url, headers={"User-Agent": "jus-watchdog/1"})
    try:
        with urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context()) as r:
            return (200 <= r.status < 400), f"HTTP {r.status}"
    except urllib.error.HTTPError as e:
        return False, f"HTTP {e.code}"
    except Exception as e:  # 连接失败、超时、证书错误都算故障
        return False, f"{type(e).__name__}: {e}"[:200]


def recipients():
    try:
        return [l.strip() for l in open(MAIL_TO_PATH) if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        return []


def send(subject, body):
    to = recipients()
    if not to:
        print(f"未配置收件人（{MAIL_TO_PATH}），这封告警没有发出：{subject}", file=sys.stderr)
        return False
    msg = EmailMessage()
    msg["From"] = CONFIG["mail_from"]
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain=CONFIG["mail_from"].split("@")[1])
    msg.set_content(body)
    with smtplib.SMTP(CONFIG.get("smtp_host", "127.0.0.1"), CONFIG.get("smtp_port", 2525), timeout=30) as s:
        s.send_message(msg)
    return True


def main():
    try:
        state = json.load(open(STATE_PATH))
    except (FileNotFoundError, json.JSONDecodeError):
        state = {}
    now = time.strftime("%Y-%m-%d %H:%M:%S %Z")
    for check in CONFIG["checks"]:
        name, url = check["name"], check["url"]
        ok, detail = probe(url)
        s = state.setdefault(name, {"fails": 0, "alerted": False})
        if ok:
            if s["alerted"]:
                send(f"[恢复] {name}", f"{now}\n{url}\n{detail}\n已恢复。")
            s.update(fails=0, alerted=False, last=detail)
        else:
            s["fails"] += 1
            s["last"] = detail
            if s["fails"] >= FAILS_BEFORE_ALERT and not s["alerted"]:
                text = f"{now}\n{url}\n{detail}\n\n由家里机器（{socket.gethostname()}）上的看门狗发出。"
                s["alerted"] = send(f"[故障] {name} 连续 {s['fails']} 分钟不可用", text)
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STATE_PATH)


if __name__ == "__main__":
    if "--test-mail" in sys.argv:
        print("已发出" if send("[测试] JUS 看门狗", "看门狗的邮件通道正常。") else "未发出")
    else:
        main()
