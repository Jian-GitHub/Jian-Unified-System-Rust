//! Argus 纯内核：百眼巨人看什么、怎么判断。规格见 `spec/argus.md`。
//!
//! 本文件：探针 → 面板的线上契约（一次上报、一次回应）与运行指标的滚动平均。
//! `watch`：告警规则、服务状态，以及“持续多久才算数”的判定。时间一律是调用方传入的 Unix 秒。
//! `mesh`：把 Istio 的指标拼成流量图。
//! `nginx`：从 nginx 的配置与日志里读出站点、去向与次数。

pub mod mesh;
pub mod nginx;
pub mod watch;

use serde::{Deserialize, Serialize};

/// 探针每隔这么多秒上报一次。
pub const REPORT_EVERY_S: u64 = 3;
/// 超过这么久没有上报就算离线（容得下连续四次丢包）。
pub const OFFLINE_AFTER_S: i64 = 15;
/// 上报的路由；身份在 `Authorization: Bearer <密钥>` 里。
pub const REPORT_ROUTE: &str = "/agent/v1/report";

/// 一台机器不常变的事实。探针启动时、面板要求时（[`Reply::want_host`]）才带上。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    /// 主机名；和 k8s 的节点名对得上，就知道这台机器在集群里。
    pub name: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub cpu: String,
    /// 线程数，也就是系统看到几个 CPU。
    pub cores: u32,
    /// 物理核心数；旧探针不报，或虚拟机不说，就是 0。
    pub physical: u32,
    pub mem_total: u64,
    pub swap_total: u64,
    pub disk_total: u64,
    /// 开机时刻，Unix 秒。
    pub boot: i64,
    /// 探针版本。
    pub agent: String,
}

/// 一台机器此刻的运行指标。容量类是字节，速率是字节每秒，`net_in`、`net_out` 是开机以来的累计。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// 0–100。
    pub cpu: f64,
    pub mem: u64,
    pub swap: u64,
    pub disk: u64,
    pub load: [f64; 3],
    pub net_in: u64,
    pub net_out: u64,
    pub net_in_speed: u64,
    pub net_out_speed: u64,
    pub tcp: u32,
    pub udp: u32,
    pub procs: u32,
    /// 最热的传感器，摄氏度；虚拟机通常没有。
    pub temp: Option<f64>,
}

/// 探测的方式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// GET 一个网址：状态码 2xx/3xx（或等于期望的状态码、正文含期望的文字）。HTTPS 顺带记下证书剩余天数。
    Http,
    /// 连上 `主机:端口`。
    Tcp,
    /// ICMP 回显。
    Ping,
    /// 查 Prometheus：表达式有结果且不为 0。给没有端口可探的进程用（例如只连总线的服务），只由面板自己执行。
    Metric,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "http" => Self::Http,
            "tcp" => Self::Tcp,
            "ping" => Self::Ping,
            "metric" => Self::Metric,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Ping => "ping",
            Self::Metric => "metric",
        }
    }

    /// 目标写得对不对。只看形状，不解析域名。
    pub fn accepts(self, target: &str) -> bool {
        let t = target.trim();
        let clean = !t.is_empty() && t.len() <= 500 && !t.contains(|c: char| c.is_control());
        let host = |h: &str| !h.is_empty() && !h.contains(|c: char| c.is_whitespace() || "/?#@".contains(c));
        clean
            && match self {
                Self::Http => ["http://", "https://"]
                    .iter()
                    .filter_map(|p| t.strip_prefix(p))
                    .any(|rest| host(rest.split(['/', '?', '#']).next().unwrap_or(""))),
                Self::Tcp => t
                    .rsplit_once(':')
                    .is_some_and(|(h, p)| host(h) && p.parse::<u16>().is_ok_and(|p| p > 0)),
                Self::Ping => host(t),
                Self::Metric => true,
            }
    }
}

/// 面板派给探针的一项探测。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Task {
    pub service: i64,
    pub kind: Kind,
    pub target: String,
    /// HTTP：三位数字是期望的状态码，其余是正文里要有的文字；空 = 2xx/3xx 即可。
    #[serde(default)]
    pub expect: String,
    pub every_s: u32,
    pub timeout_s: u32,
}

/// 一次探测的结果。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Probe {
    pub service: i64,
    pub up: bool,
    /// 毫秒；失败时没有意义，记 0。
    pub latency_ms: f64,
    /// 失败的原因（给人看，简短）。
    #[serde(default)]
    pub detail: String,
    /// HTTPS 证书还有几天到期。
    #[serde(default)]
    pub cert_days: Option<i32>,
    /// 多少秒之前测的：断网期间攒下的结果补报时用。
    #[serde(default)]
    pub ago_s: u32,
}

/// 探针的一次上报。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub host: Option<Host>,
    pub state: State,
    pub probes: Vec<Probe>,
    /// 上次上报以来 nginx 接待了谁；没有开启就一直是空的。
    pub web: Vec<nginx::Hits>,
    /// 同一段时间里，他们从哪些网段来。
    pub callers: Vec<nginx::Callers>,
    /// 手里这份任务表的版本；面板据此决定要不要重发。
    pub tasks_rev: u64,
}

/// 面板的回应。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Reply {
    pub want_host: bool,
    pub tasks_rev: u64,
    /// 只在版本不同时给出：整份任务表，替换手里的。
    pub tasks: Option<Vec<Task>>,
}

/// 一段时间内的平均运行指标，历史曲线的一个点。容量取平均，累计流量不进历史。
#[derive(Clone, Debug, Default)]
pub struct Mean {
    n: u32,
    sum: [f64; 10],
}

/// 历史曲线的一个点。
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize)]
pub struct Point {
    pub at: i64,
    pub cpu: f64,
    pub mem: f64,
    pub swap: f64,
    pub disk: f64,
    pub load: f64,
    pub net_in: f64,
    pub net_out: f64,
    pub tcp: f64,
    pub udp: f64,
    pub procs: f64,
}

impl State {
    fn figures(&self) -> [f64; 10] {
        [
            self.cpu,
            self.mem as f64,
            self.swap as f64,
            self.disk as f64,
            self.load[0],
            self.net_in_speed as f64,
            self.net_out_speed as f64,
            f64::from(self.tcp),
            f64::from(self.udp),
            f64::from(self.procs),
        ]
    }

    pub fn point(&self, at: i64) -> Point {
        Point::from_figures(at, self.figures())
    }

    /// 探针报来的数不可全信：非数、负数与越界的百分比会毁掉整条曲线与规则判断。
    pub fn sane(mut self) -> Self {
        let clean = |v: f64| if v.is_finite() { v.max(0.0) } else { 0.0 };
        self.cpu = clean(self.cpu).min(100.0);
        self.load = self.load.map(clean);
        self.temp = self.temp.filter(|t| t.is_finite());
        // 数据库里是 bigint
        for v in [
            &mut self.mem,
            &mut self.swap,
            &mut self.disk,
            &mut self.net_in,
            &mut self.net_out,
            &mut self.net_in_speed,
            &mut self.net_out_speed,
        ] {
            *v = (*v).min(i64::MAX as u64);
        }
        self
    }
}

impl Point {
    fn from_figures(at: i64, f: [f64; 10]) -> Self {
        let [cpu, mem, swap, disk, load, net_in, net_out, tcp, udp, procs] = f;
        Self {
            at,
            cpu,
            mem,
            swap,
            disk,
            load,
            net_in,
            net_out,
            tcp,
            udp,
            procs,
        }
    }
}

impl Mean {
    pub fn add(&mut self, s: &State) {
        self.n += 1;
        for (total, v) in self.sum.iter_mut().zip(s.figures()) {
            *total += v;
        }
    }

    /// 取出这一段的平均并清空；一次上报都没有时是 None，曲线在那里断开，而不是画成 0。
    pub fn take(&mut self, at: i64) -> Option<Point> {
        let Self { n, sum } = std::mem::take(self);
        (n > 0).then(|| Point::from_figures(at, sum.map(|v| v / f64::from(n))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_checked_by_shape() {
        use Kind::*;
        for (kind, ok, bad) in [
            (Http, "https://a.test/healthz", "a.test"),
            (Http, "http://a.test:8080", "https:///x"),
            (Tcp, "a.test:22", "a.test"),
            (Tcp, "[::1]:22", "a.test:0"),
            (Ping, "1.1.1.1", "https://a.test"),
            (Metric, "up{app=\"x\"} == 1", " "),
        ] {
            assert!(kind.accepts(ok), "{ok}");
            assert!(!kind.accepts(bad), "{bad}");
            assert_eq!(Kind::parse(kind.name()), Some(kind));
        }
    }

    #[test]
    fn mean_is_empty_without_reports() {
        let mut m = Mean::default();
        assert_eq!(m.take(60), None);
        for cpu in [10.0, 30.0] {
            m.add(&State {
                cpu,
                mem: 100,
                ..State::default()
            });
        }
        let p = m.take(60).unwrap();
        assert_eq!((p.at, p.cpu, p.mem), (60, 20.0, 100.0));
        assert_eq!(m.take(120), None, "取出后清空");
    }

    #[test]
    fn insane_states_are_tamed() {
        let s = State {
            cpu: f64::NAN,
            load: [-1.0, f64::INFINITY, 2.0],
            mem: u64::MAX,
            temp: Some(f64::NAN),
            ..State::default()
        }
        .sane();
        assert_eq!((s.cpu, s.load, s.temp), (0.0, [0.0, 0.0, 2.0], None));
        assert_eq!(s.mem, i64::MAX as u64);
    }
}
