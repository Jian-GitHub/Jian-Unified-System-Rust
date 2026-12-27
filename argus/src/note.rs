//! 通知的文字：一件事用四种语言怎么说。Webhook 与邮件按配置里的语言，推送按那台设备的语言。

use argus_core::watch::{Change, Metric};

use crate::alerts::{Event, What};

/// 支持的语言；第一个是认不出时的选择。
pub(crate) const LANGS: [&str; 4] = ["en", "zh", "ja", "ko"];

/// 一条通知。
#[derive(Clone, Debug)]
pub(crate) struct Note {
    pub title: String,
    pub detail: String,
    pub time: String,
}

/// 没写模板时的正文。
const DEFAULT_BODY: &str = r#"{"title":"{title}","detail":"{detail}","time":"{time}"}"#;

/// 按 [`LANGS`] 的次序挑一句。
fn pick(lang: &str, words: [&'static str; 4]) -> &'static str {
    words[LANGS.iter().position(|l| *l == lang).unwrap_or(0)]
}

impl Note {
    pub(crate) fn of(e: &Event, lang: &str, time: String) -> Self {
        let say = |words| pick(lang, words);
        let opened = e.change == Change::Opened;
        let value = e.value.unwrap_or_default();
        let whole = format!("{value:.0}");
        let (title, detail) = match e.what {
            What::Rule(_, Metric::Offline, _) if opened => (
                say(["is offline", "失去联系", "と通信できません", "연결 끊김"]).to_owned(),
                say([
                    "No report for {} seconds.",
                    "已有 {} 秒没有上报。",
                    "{} 秒間報告がありません。",
                    "{}초 동안 보고가 없습니다.",
                ])
                .replace("{}", &whole),
            ),
            What::Rule(_, Metric::Offline, _) => (
                say(["is back online", "恢复联系", "と再び通信できました", "다시 연결됨"]).to_owned(),
                String::new(),
            ),
            What::Rule(_, m, above) => {
                let (name, unit) = metric_label(m, lang);
                let title = match opened {
                    true => say(["{} is high", "{}过高", "の{}が高くなっています", "{} 높음"]),
                    false => say([
                        "{} is back to normal",
                        "{}恢复正常",
                        "の{}が正常に戻りました",
                        "{} 정상으로 돌아옴",
                    ]),
                };
                let detail = say([
                    "Now {v}{u}, threshold {a}{u}.",
                    "当前 {v}{u}，阈值 {a}{u}。",
                    "現在 {v}{u}、しきい値 {a}{u}。",
                    "현재 {v}{u}, 기준 {a}{u}.",
                ]);
                let detail = detail.replace("{v}", &trim(value)).replace("{a}", &trim(above));
                (title.replace("{}", name), detail.replace("{u}", unit))
            }
            What::Service if opened => (
                say(["is down", "服务不可用", "が利用できません", "사용할 수 없음"]).to_owned(),
                e.detail.clone(),
            ),
            What::Service => (
                say(["is up again", "服务恢复", "が復旧しました", "복구됨"]).to_owned(),
                String::new(),
            ),
            What::Cert if opened => (
                say([
                    "certificate is expiring",
                    "证书即将到期",
                    "の証明書がまもなく期限切れです",
                    "인증서 만료 임박",
                ])
                .to_owned(),
                say(["{} days left.", "还剩 {} 天。", "残り {} 日。", "{}일 남음."]).replace("{}", &whole),
            ),
            What::Cert => (
                say([
                    "certificate was renewed",
                    "证书已续期",
                    "の証明書が更新されました",
                    "인증서 갱신됨",
                ])
                .to_owned(),
                String::new(),
            ),
        };
        let title = format!("{} {title}", e.subject);
        Self { title, detail, time }
    }

    /// 按“测试”时发的那一条。
    pub(crate) fn test(lang: &str, time: String) -> Self {
        Self {
            title: pick(lang, ["Test notification", "测试通知", "テスト通知", "테스트 알림"]).into(),
            detail: pick(
                lang,
                [
                    "If you can read this, alerts will reach you.",
                    "收到这条，说明告警能送到你这里。",
                    "これが届いていれば、アラートも届きます。",
                    "이 알림이 보이면 경보도 받을 수 있습니다.",
                ],
            )
            .into(),
            time,
        }
    }

    /// 填模板。值按 JSON 字符串转义，名字里有引号也坏不了请求体；一次扫过，值里的花括号不会再被当成占位符。
    pub(crate) fn fill(&self, template: &str) -> String {
        let mut rest = if template.trim().is_empty() {
            DEFAULT_BODY
        } else {
            template
        };
        let mut out = String::new();
        while let Some(i) = rest.find('{') {
            out.push_str(&rest[..i]);
            rest = &rest[i..];
            let hit = [
                ("{title}", &self.title),
                ("{detail}", &self.detail),
                ("{time}", &self.time),
            ]
            .into_iter()
            .find(|(k, _)| rest.starts_with(k));
            match hit {
                Some((k, v)) => {
                    let quoted = serde_json::to_string(v).expect("a string");
                    out.push_str(&quoted[1..quoted.len() - 1]);
                    rest = &rest[k.len()..];
                }
                None => {
                    out.push('{');
                    rest = &rest[1..];
                }
            }
        }
        out + rest
    }
}

fn metric_label(m: Metric, lang: &str) -> (&'static str, &'static str) {
    let (words, unit) = match m {
        Metric::Offline => (["Offline", "失联", "通信断", "연결 끊김"], "s"),
        Metric::Cpu => (["CPU usage", "CPU 占用", "CPU 使用率", "CPU 사용률"], "%"),
        Metric::Memory => (["Memory usage", "内存占用", "メモリ使用率", "메모리 사용률"], "%"),
        Metric::Disk => (["Disk usage", "磁盘占用", "ディスク使用率", "디스크 사용률"], "%"),
        Metric::Load => (["Load per core", "每核负载", "コアあたりの負荷", "코어당 부하"], ""),
        Metric::NetIn => (["Inbound traffic", "下载速度", "受信速度", "수신 속도"], " MB/s"),
        Metric::NetOut => (["Outbound traffic", "上传速度", "送信速度", "송신 속도"], " MB/s"),
        Metric::Connections => (["Connection count", "连接数", "接続数", "연결 수"], ""),
        Metric::Temperature => (["Temperature", "温度", "温度", "온도"], "°C"),
    };
    (pick(lang, words), unit)
}

/// 至多一位小数，不留多余的 `.0`。
fn trim(v: f64) -> String {
    let s = format!("{v:.1}");
    s.strip_suffix(".0").map(str::to_owned).unwrap_or(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_stay_valid_json() {
        let note = Note {
            title: "a \"b\"\n{detail}".into(),
            detail: "d".into(),
            time: "t".into(),
        };
        for template in ["", r#"{"chat_id":1,"text":"{title}: {detail}","x":{"y":"{time}"}}"#] {
            let v: serde_json::Value = serde_json::from_str(&note.fill(template)).unwrap();
            let text = v["title"].as_str().or(v["text"].as_str()).unwrap();
            assert!(text.starts_with("a \"b\"\n{detail}"), "值里的占位符不再展开：{text}");
        }
    }

    #[test]
    fn every_language_says_every_thing() {
        let memory = What::Rule(1, Metric::Memory, 90.0);
        let mut e = Event {
            owner: 1,
            what: memory,
            change: Change::Opened,
            subject_id: 3,
            subject: "tokyo".into(),
            value: Some(93.26),
            detail: "refused".into(),
            at: 0,
            notify: true,
        };
        let say = |e: &Event, lang: &str| {
            let n = Note::of(e, lang, String::new());
            format!("{} | {}", n.title, n.detail)
        };
        assert_eq!(say(&e, "zh"), "tokyo 内存占用过高 | 当前 93.3%，阈值 90%。");
        assert_eq!(say(&e, "xx"), "tokyo Memory usage is high | Now 93.3%, threshold 90%.");
        let offline = What::Rule(1, Metric::Offline, 0.0);
        for what in [memory, offline, What::Service, What::Cert] {
            for change in [Change::Opened, Change::Closed] {
                (e.what, e.change) = (what, change);
                let said: std::collections::HashSet<_> = LANGS.iter().map(|l| say(&e, l)).collect();
                assert_eq!(said.len(), LANGS.len());
                assert!(said.iter().all(|s| !s.contains(['{', '}'])), "{said:?}");
            }
        }
    }
}
