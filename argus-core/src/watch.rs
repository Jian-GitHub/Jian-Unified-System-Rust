//! 判定：什么算出事，什么算好了。
//!
//! 一个读数越线不是事故，越线**持续**了才是；同样，回落片刻也不是恢复。[`Watch`] 是这条原则的唯一实现，
//! 规则、服务、证书都用它，所以不会有一处抖动刷屏、另一处迟迟不报。

use serde::{Deserialize, Serialize};

use crate::{Host, OFFLINE_AFTER_S, State};

/// 一件事从开始到结束的状态机：条件连续成立 `hold` 秒才翻转。
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Watch {
    pub open: bool,
    since: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Opened,
    Closed,
}

impl Watch {
    /// 面板重启后从账本里恢复：已经报过的事不再报一遍。
    pub fn restored(open: bool) -> Self {
        Self { open, since: None }
    }

    pub fn step(&mut self, now: i64, bad: bool, hold_s: i64) -> Option<Change> {
        if bad == self.open {
            self.since = None;
            return None;
        }
        let since = *self.since.get_or_insert(now);
        if now - since < hold_s {
            return None;
        }
        *self = Self::restored(bad);
        Some(if bad { Change::Opened } else { Change::Closed })
    }
}

/// 规则能看的读数。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    /// 失联。没有阈值，只有持续时间。
    Offline,
    /// 以下三项是占用百分比。
    Cpu,
    Memory,
    Disk,
    /// 1 分钟负载除以核心数：1 = 正好忙满，不同机器可以用同一条规则。
    Load,
    /// 每秒兆字节（10^6）。
    NetIn,
    NetOut,
    /// TCP 与 UDP 连接数之和。
    Connections,
    Temperature,
}

impl Metric {
    pub const ALL: [Self; 9] = [
        Self::Offline,
        Self::Cpu,
        Self::Memory,
        Self::Disk,
        Self::Load,
        Self::NetIn,
        Self::NetOut,
        Self::Connections,
        Self::Temperature,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Disk => "disk",
            Self::Load => "load",
            Self::NetIn => "net_in",
            Self::NetOut => "net_out",
            Self::Connections => "connections",
            Self::Temperature => "temperature",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == s)
    }

    /// 从一台在线机器的指标里读出；没有这项读数（没有传感器、不知道容量）时是 None，规则对它不作判断。
    pub fn read(self, host: &Host, s: &State) -> Option<f64> {
        let share = |used: u64, total: u64| (total > 0).then_some(used as f64 / total as f64 * 100.0);
        match self {
            Self::Offline => None,
            Self::Cpu => Some(s.cpu),
            Self::Memory => share(s.mem, host.mem_total),
            Self::Disk => share(s.disk, host.disk_total),
            Self::Load => (host.cores > 0).then(|| s.load[0] / f64::from(host.cores)),
            Self::NetIn => Some(s.net_in_speed as f64 / 1e6),
            Self::NetOut => Some(s.net_out_speed as f64 / 1e6),
            Self::Connections => Some(f64::from(s.tcp) + f64::from(s.udp)),
            Self::Temperature => s.temp,
        }
    }
}

/// 一条告警规则。
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub metric: Metric,
    /// 高于它算越线；`Offline` 不用。
    pub above: f64,
    /// 持续多少秒才报。
    pub for_s: i64,
}

/// 一台机器在规则眼里的样子。
pub struct Sight<'a> {
    pub last_seen: i64,
    pub host: &'a Host,
    pub state: &'a State,
}

pub fn online(now: i64, last_seen: i64) -> bool {
    now - last_seen <= OFFLINE_AFTER_S
}

impl Rule {
    /// 判断一步。返回翻转与当时的读数（失联时是失联的秒数）。
    ///
    /// 离线的机器没有读数，除失联以外的规则保持原状：断网不等于 CPU 降下来了。
    pub fn step(&self, watch: &mut Watch, now: i64, sight: &Sight) -> Option<(Change, f64)> {
        let up = online(now, sight.last_seen);
        let (bad, value) = if self.metric == Metric::Offline {
            (!up, (now - sight.last_seen) as f64)
        } else {
            let value = up.then(|| self.metric.read(sight.host, sight.state)).flatten()?;
            (value > self.above, value)
        };
        // 恢复不必等得比一分钟更久。
        let hold = if bad { self.for_s } else { self.for_s.min(60) };
        watch.step(now, bad, hold).map(|c| (c, value))
    }
}

/// 一个探测点眼里的一项服务。
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Eye {
    /// 连续失败了几次。
    pub fails: u32,
    pub at: i64,
    pub latency_ms: f64,
    pub detail: String,
}

impl Eye {
    pub fn see(&mut self, at: i64, up: bool, latency_ms: f64, detail: &str) {
        self.fails = if up { 0 } else { self.fails.saturating_add(1) };
        self.at = at;
        if up {
            self.latency_ms = latency_ms;
            self.detail.clear();
        } else {
            self.detail = detail.to_owned();
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    /// 还没有（新鲜的）结果。
    Waiting,
    Up,
    /// 有的探测点看得到，有的看不到：多半是路上的事，不是服务的事。
    Partial,
    Down,
}

/// 综合各探测点。连续失败到 `tolerance` 次才算看不到；太久没有结果的探测点（它自己可能离线了）不参与判断。
pub fn health<'a>(eyes: impl Iterator<Item = &'a Eye>, now: i64, every_s: i64, tolerance: u32) -> Health {
    let fresh = every_s * 3 + 30;
    let (mut seen, mut blind) = (0, 0);
    for e in eyes.filter(|e| now - e.at <= fresh) {
        if e.fails >= tolerance.max(1) {
            blind += 1;
        } else {
            seen += 1;
        }
    }
    match (seen, blind) {
        (0, 0) => Health::Waiting,
        (_, 0) => Health::Up,
        (0, _) => Health::Down,
        _ => Health::Partial,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blip_is_not_an_incident() {
        let mut w = Watch::default();
        assert_eq!(w.step(0, true, 60), None);
        assert_eq!(w.step(30, false, 60), None);
        assert_eq!(w.step(40, true, 60), None, "重新计时");
        assert_eq!(w.step(99, true, 60), None);
        assert_eq!(w.step(100, true, 60), Some(Change::Opened));
        assert_eq!(w.step(200, true, 60), None, "只报一次");
        assert_eq!(w.step(210, false, 60), None);
        assert_eq!(w.step(270, false, 60), Some(Change::Closed));
        assert_eq!(Watch::restored(true).step(0, true, 0), None, "重启后不重报");
    }

    #[test]
    fn silence_is_offline_and_freezes_other_rules() {
        let (host, state) = (
            Host::default(),
            State {
                cpu: 99.0,
                ..State::default()
            },
        );
        let at = |last_seen| Sight {
            last_seen,
            host: &host,
            state: &state,
        };
        let offline = Rule {
            metric: Metric::Offline,
            above: 0.0,
            for_s: 60,
        };
        let mut w = Watch::default();
        assert_eq!(offline.step(&mut w, 10, &at(0)), None);
        assert_eq!(offline.step(&mut w, 20, &at(0)), None);
        assert_eq!(offline.step(&mut w, 80, &at(0)), Some((Change::Opened, 80.0)));

        let cpu = Rule {
            metric: Metric::Cpu,
            above: 90.0,
            for_s: 0,
        };
        let mut w = Watch::default();
        assert_eq!(cpu.step(&mut w, 1, &at(0)), Some((Change::Opened, 99.0)));
        assert_eq!(cpu.step(&mut w, 500, &at(0)), None, "失联时保持原状");
        assert!(w.open);
        // 不知道内存总量：不作判断
        let memory = Rule {
            metric: Metric::Memory,
            ..cpu
        };
        assert_eq!(memory.step(&mut Watch::default(), 1, &at(0)), None);
    }

    #[test]
    fn health_needs_every_eye_blind() {
        let eye = |fails, at| Eye {
            fails,
            at,
            ..Eye::default()
        };
        let h = |eyes: &[Eye]| health(eyes.iter(), 1000, 60, 2);
        assert_eq!(h(&[]), Health::Waiting);
        assert_eq!(h(&[eye(1, 990)]), Health::Up, "容忍一次失败");
        assert_eq!(h(&[eye(2, 990)]), Health::Down);
        assert_eq!(h(&[eye(2, 990), eye(0, 990)]), Health::Partial);
        assert_eq!(h(&[eye(2, 990), eye(0, 500)]), Health::Down, "陈旧的结果不算");
        assert_eq!(h(&[eye(9, 500)]), Health::Waiting);
    }

    #[test]
    fn metric_names_round_trip() {
        for m in Metric::ALL {
            assert_eq!(Metric::parse(m.name()), Some(m));
        }
        assert_eq!(Metric::parse("x"), None);
    }
}
