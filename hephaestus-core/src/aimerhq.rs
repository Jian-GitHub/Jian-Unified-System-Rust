//! AimerHQ 规则档（`aimerhq-v1`）：所有者在 AimerHQ 做的上门与安装工作的工资规则。
//!
//! 公司给出的工资永远不拆分、不重算；只有工资缺失时才按规则估算。
//! 参与人员与团队规模的例外（哪些客户总是两人去、哪几天的哪单工作是谁去的）是数据而不是逻辑，
//! 含真实的客户与同事名字，所以不写进公开的代码：由外壳从服务配置 `[hephaestus.aimerhq]` 读出 [`Rules`] 传进来。

use std::collections::HashMap;

use serde::Deserialize;

use crate::record::{Data, parse_decimal};
use crate::{Error, Result};

/// 参与人员与团队规模的例外清单。客户与工作类型按 [`fold`] 比较，所以大小写与多余空白不影响匹配。
/// 未配置时为空：每单都是所有者一人，参与者未知（`None`）。
#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    /// 所有者自己在参与者名单里的名字；空串表示不写进名单。
    pub owner: String,
    /// 去 `paired_customers` 时与所有者同去的人，排在所有者前面。
    pub partners: Vec<String>,
    /// 总是由 `partners` 与所有者一起去的客户：团队规模是 `partners` 的人数加一。
    pub paired_customers: Vec<String>,
    /// 个别工作的完整参与者名单，优先于 `paired_customers`。
    pub special_jobs: Vec<SpecialJob>,
}

/// 某天某个客户的某类工作 → 参与者（完整名单，含所有者）。
#[derive(Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SpecialJob {
    /// `YYYY-MM-DD`。
    pub date: String,
    pub customer: String,
    pub job_type: String,
    pub people: Vec<String>,
}

/// 小写并把连续空白折叠成一个空格。
pub fn fold(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// 参与者名单；空名单记为未知。
fn people<'a>(names: impl IntoIterator<Item = &'a String>) -> Option<Vec<String>> {
    let v: Vec<String> = names.into_iter().filter(|n| !n.is_empty()).cloned().collect();
    (!v.is_empty()).then_some(v)
}

/// 导入时套用规则档：先定参与者与团队规模，再估算工资。
pub fn apply(mut d: Data, rules: &Rules) -> Result<Data> {
    let customer = fold(&d.customer);
    let job = fold(&d.job_type);
    let owner = std::slice::from_ref(&rules.owner);
    d.team_size = 1;
    d.participants = people(owner);
    if rules.paired_customers.iter().any(|c| fold(c) == customer) {
        d.team_size = rules.partners.len() as i64 + 1;
        d.participants = people(rules.partners.iter().chain(owner));
    }
    for s in &rules.special_jobs {
        if d.service_date == s.date && customer == fold(&s.customer) && job == fold(&s.job_type) {
            d.team_size = s.people.len() as i64;
            d.participants = people(&s.people);
        }
    }
    calculate(d)
}

/// 估算工资：安装 160 元起，超过 5 小时每分钟 0.5 元；其余上门工作按 60 到 120 分钟、每分钟 0.5 元。
/// 项目金额在团队里平分（四舍五入）。安装的油费单独报销，所以纯油费的支出记为 0。
pub fn calculate(mut d: Data) -> Result<Data> {
    d.validate()?;
    let job = fold(&d.job_type);
    let installation = job == "pos installation" || job == "kiosk installation";
    if d.gross.is_some() {
        d.wage_basis = "company".into();
    } else {
        if d.duration_minutes <= 0 {
            return Err(Error::invalid(
                "AimerHQ: confirm missing or zero job duration before estimating wages",
            ));
        }
        let project = if installation {
            16_000 + (d.duration_minutes - 300).max(0) * 50
        } else {
            // 其余都是上门工作（所有者于 2026-09-14 确认）。
            if job.is_empty() {
                return Err(Error::invalid("AimerHQ: job type is required before estimating wages"));
            }
            d.duration_minutes.clamp(60, 120) * 50
        };
        d.gross = Some((project + d.team_size / 2) / d.team_size);
        d.wage_basis = "rule_estimate".into();
    }
    if installation && d.expense.is_some_and(|e| e > 0) {
        let note = d.note.to_lowercase();
        let (fuel, rest) = strip_fuel_words(&note);
        if fuel {
            if !rest.chars().all(|c| " ,;+&./\t\n".contains(c)) {
                return Err(Error::invalid(
                    "AimerHQ: confirm the fuel and other expense amounts separately",
                ));
            }
            d.expense = Some(0);
        }
    }
    d.validate()?;
    Ok(d)
}

/// 去掉独立成词的 gas / fuel（与正则 `\b(gas|fuel)\b` 相同的 ASCII 词边界），返回是否找到与剩余文本。
fn strip_fuel_words(note: &str) -> (bool, String) {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
    let mut found = false;
    let mut rest = String::new();
    let mut i = 0;
    while i < note.len() {
        let tail = &note[i..];
        let before = note[..i].chars().next_back();
        let hit = ["fuel", "gas"]
            .into_iter()
            .find(|w| tail.starts_with(w) && !word(before) && !word(tail[w.len()..].chars().next()));
        if let Some(w) = hit {
            found = true;
            i += w.len();
        } else {
            let c = tail.chars().next().expect("non-empty tail");
            rest.push(c);
            i += c.len_utf8();
        }
    }
    (found, rest)
}

/// 金额：允许 NZD / NZ$ / $ 前缀与规范的千分位。
pub fn amount(raw: &str) -> Result<Option<i64>> {
    let mut s = raw.trim();
    for prefix in ["NZD", "NZ$", "$"] {
        s = s.strip_prefix(prefix).unwrap_or(s).trim();
    }
    if s.is_empty() {
        return Ok(None);
    }
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    let groups: Vec<&str> = whole.split(',').collect();
    let whole_ok = if groups.len() == 1 {
        digits(whole)
    } else {
        digits(groups[0]) && groups[0].len() <= 3 && groups[1..].iter().all(|g| g.len() == 3 && digits(g))
    };
    let frac_ok = !s.contains('.') || (digits(frac) && frac.len() <= 2);
    if !whole_ok || !frac_ok {
        return Err(Error::invalid("AimerHQ: confirm ambiguous amount"));
    }
    // 去掉千分位与多余的前导零，交给通用解析。
    let plain = whole.replace(',', "");
    let plain = plain.trim_start_matches('0');
    let plain = if plain.is_empty() { "0" } else { plain };
    let joined = if frac.is_empty() {
        plain.to_owned()
    } else {
        format!("{plain}.{frac}")
    };
    parse_decimal(&joined)
}

/// 表格里的说明行、示例行与合计行：没有日期、客户与工作描述。
/// 填了一半的工作行留在预览里报错，而不是悄悄消失。
pub fn non_work_row(values: &HashMap<&str, String>) -> bool {
    let get = |k: &str| values.get(k).map_or("", String::as_str);
    if !get("service_date").is_empty() || !get("customer").is_empty() {
        return false;
    }
    if get("note").eq_ignore_ascii_case("example") {
        return true;
    }
    get("job_type").is_empty() && get("detail").is_empty() && get("duration").is_empty()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::record::tests::data;

    /// 虚构的规则，结构与生产配置相同。
    pub fn rules() -> Rules {
        let names = |v: &[&str]| v.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        Rules {
            owner: "Owner".into(),
            partners: names(&["Alex"]),
            paired_customers: names(&["Example Noodle Bar 示例面馆", "sample  cafe"]),
            special_jobs: vec![SpecialJob {
                date: "2026-08-06".into(),
                customer: "demo kiosk shop".into(),
                job_type: "pos installation".into(),
                people: names(&["Sam", "Alex", "Owner"]),
            }],
        }
    }

    #[test]
    fn estimates_split_across_the_team() {
        let mut d = data("2026-08-06");
        d.customer = "Demo  Kiosk Shop".into();
        d.job_type = "POS  Installation".into();
        d.gross = None;
        d.duration_minutes = 360;
        let d = apply(d, &rules()).unwrap();
        assert_eq!(d.team_size, 3);
        assert_eq!(d.participants, Some(vec!["Sam".into(), "Alex".into(), "Owner".into()]));
        // (16000 + 60 × 50) / 3 = 6333.33 → 6333
        assert_eq!((d.gross, d.wage_basis.as_str()), (Some(6333), "rule_estimate"));
    }

    #[test]
    fn special_jobs_match_date_customer_and_job() {
        let mut d = data("2026-08-07");
        d.customer = "demo kiosk shop".into();
        d.job_type = "POS installation".into();
        let other_day = apply(d.clone(), &rules()).unwrap();
        assert_eq!(
            (other_day.team_size, other_day.participants),
            (1, Some(vec!["Owner".into()]))
        );
        d.service_date = "2026-08-06".into();
        d.job_type = "POS collection".into();
        assert_eq!(apply(d, &rules()).unwrap().team_size, 1);
    }

    #[test]
    fn company_wage_is_never_recalculated() {
        for customer in ["EXAMPLE noodle bar 示例面馆", "Sample Cafe"] {
            let mut d = data("2026-08-01");
            d.customer = customer.into();
            let d = apply(d, &rules()).unwrap();
            assert_eq!(
                (d.team_size, d.gross, d.wage_basis.as_str()),
                (2, Some(10_000), "company")
            );
            assert_eq!(d.participants, Some(vec!["Alex".into(), "Owner".into()]));
        }
    }

    #[test]
    fn without_rules_every_job_is_solo_with_unknown_participants() {
        let mut d = data("2026-08-06");
        d.customer = "Example Noodle Bar 示例面馆".into();
        d.gross = None;
        let d = apply(d, &Rules::default()).unwrap();
        assert_eq!((d.team_size, d.participants, d.gross), (1, None, Some(3000)));
    }

    #[test]
    fn installation_fuel_is_reimbursed_separately() {
        let mut d = data("2026-08-01");
        d.job_type = "Kiosk installation".into();
        d.expense = Some(2500);
        d.note = "Gas, fuel".into();
        assert_eq!(calculate(d.clone()).unwrap().expense, Some(0));
        d.note = "gas and parking".into();
        assert!(calculate(d.clone()).is_err());
        d.note = "gasket".into();
        assert_eq!(calculate(d).unwrap().expense, Some(2500));
    }

    #[test]
    fn amounts() {
        assert_eq!(amount("NZ$ 1,234.5").unwrap(), Some(123_450));
        assert_eq!(amount("$80").unwrap(), Some(8000));
        assert_eq!(amount(" ").unwrap(), None);
        for bad in ["1,23", "12,3456", "abc", "1.234"] {
            assert!(amount(bad).is_err(), "{bad}");
        }
    }
}
