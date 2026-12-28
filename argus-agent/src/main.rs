//! argus-agent：装在每台机器上的探针。
//!
//!   argus-agent             常驻：每 3 秒采集一次并上报
//!   argus-agent --once      采集一次，打印成 JSON 就退出（看看它会上报什么）
//!   argus-agent --version
//!
//! 两项必填、一项可选，用环境变量给（命令行参数会出现在进程列表里）：
//!   ARGUS_URL  面板 API 的地址，例如 https://argus.example.com
//!   ARGUS_KEY  这台机器的密钥，登记时由面板给出，只出现一次
//!   ARGUS_NGINX  可选：nginx.conf 的路径。给了就汇总各站点的访问日志（只报次数、字节与来客的网段，不报完整地址与路径）
//!
//! 只往外连，不监听端口；面板派来的只有“探测这个地址”，没有执行命令的能力，密钥泄漏也换不来一个 shell。

mod nginx;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use argus_agent::Prober;
use argus_core::{Host, Probe, REPORT_EVERY_S, REPORT_ROUTE, Reply, Report, State, Task};
use sysinfo::{Components, Disks, Networks, ProcessesToUpdate, System};
use tokio::sync::mpsc;

/// 连不上面板时最多攒这么多探测结果，旧的先丢。
const BACKLOG: usize = 2000;

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => {}
        ["--version"] => {
            println!("argus-agent {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        ["--once"] => {
            let mut m = Machine::new();
            tokio::time::sleep(Duration::from_secs(1)).await;
            let report = serde_json::json!({ "host": m.host(), "state": m.state() });
            println!("{}", serde_json::to_string_pretty(&report)?);
            return Ok(());
        }
        _ => bail!("usage: ARGUS_URL=… ARGUS_KEY=… argus-agent [--once | --version]"),
    }
    let var = |name: &str| std::env::var(name).with_context(|| format!("{name} is not set"));
    let url = format!("{}{REPORT_ROUTE}", var("ARGUS_URL")?.trim().trim_end_matches('/'));
    let key = var("ARGUS_KEY")?.trim().to_owned();
    if !url.starts_with("https://") && !url.starts_with("http://") {
        bail!("ARGUS_URL must start with https:// (or http:// on a trusted network)");
    }
    argus_agent::tls_provider();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        // 密钥只发给配置的这一个地址。
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("argus-agent/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let mut machine = Machine::new();
    let mut desk = Desk::new()?;
    let mut web = match std::env::var("ARGUS_NGINX").ok().filter(|p| !p.trim().is_empty()) {
        // 读不了 nginx 不该连累这台机器的监控
        Some(path) => nginx::Nginx::new(path.trim())
            .inspect_err(|e| eprintln!("nginx is not watched: {e:#}"))
            .ok(),
        None => None,
    };
    let (mut want_host, mut failures) = (true, 0u32);
    let mut tick = tokio::time::interval(Duration::from_secs(REPORT_EVERY_S));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut quit = std::pin::pin!(shutdown());
    loop {
        tokio::select! {
            _ = tick.tick() => {}
            _ = &mut quit => return Ok(()),
        }
        desk.work();
        let (hits, callers) = web.as_mut().map(nginx::Nginx::collect).unwrap_or_default();
        let report = Report {
            host: want_host.then(|| machine.host()),
            state: machine.state(),
            probes: desk.outgoing(),
            web: hits,
            callers,
            tasks_rev: desk.rev,
        };
        match send(&http, &url, &key, &report).await {
            Ok(reply) => {
                if failures > 0 {
                    eprintln!("reporting again after {failures} failed attempts");
                }
                failures = 0;
                want_host = reply.want_host;
                desk.sent(report.probes.len());
                if let Some(w) = &mut web {
                    w.sent();
                }
                desk.assign(reply);
            }
            Err(e) => {
                // 第一次说原因，之后每 100 次说一次：断网一夜不该写满日志。
                if failures.is_multiple_of(100) {
                    eprintln!("cannot report: {e:#}");
                }
                failures += 1;
                want_host = true;
                // 退避到至多 30 秒：面板回来时不会被一起涌上来的上报压住。
                let wait = u64::from(failures.min(9)) * REPORT_EVERY_S;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
                    _ = &mut quit => return Ok(()),
                }
            }
        }
    }
}

async fn send(http: &reqwest::Client, url: &str, key: &str, report: &Report) -> anyhow::Result<Reply> {
    let res = http
        .post(url)
        .bearer_auth(key)
        .json(report)
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    match res.status().as_u16() {
        200 => Ok(res.json().await.context("the panel sent an unexpected reply")?),
        401 => bail!("the panel does not know this key; copy the command again from the panel"),
        s => bail!("the panel answered HTTP {s}"),
    }
}

async fn shutdown() {
    #[cfg(unix)]
    if let Ok(mut s) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        tokio::select! {
            _ = s.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// 面板派来的探测：到点就测，结果攒着等下一次上报。
struct Desk {
    prober: Arc<Prober>,
    rev: u64,
    tasks: Vec<Task>,
    due: HashMap<i64, Instant>,
    tx: mpsc::UnboundedSender<Probe>,
    rx: mpsc::UnboundedReceiver<Probe>,
    done: Vec<(Instant, Probe)>,
}

impl Desk {
    fn new() -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::unbounded_channel();
        Ok(Self {
            prober: Arc::new(Prober::new()?),
            rev: 0,
            tasks: Vec::new(),
            due: HashMap::new(),
            tx,
            rx,
            done: Vec::new(),
        })
    }

    fn assign(&mut self, reply: Reply) {
        if let Some(tasks) = reply.tasks {
            self.rev = reply.tasks_rev;
            self.due.retain(|id, _| tasks.iter().any(|t| t.service == *id));
            self.tasks = tasks;
        }
    }

    fn work(&mut self) {
        let now = Instant::now();
        for t in &self.tasks {
            if self.due.get(&t.service).is_some_and(|due| *due > now) {
                continue;
            }
            self.due
                .insert(t.service, now + Duration::from_secs(u64::from(t.every_s.max(5))));
            let (prober, task, tx) = (self.prober.clone(), t.clone(), self.tx.clone());
            tokio::spawn(async move {
                let _ = tx.send(prober.run(&task).await);
            });
        }
        while let Ok(p) = self.rx.try_recv() {
            self.done.push((now, p));
        }
        let extra = self.done.len().saturating_sub(BACKLOG);
        self.done.drain(..extra);
    }

    fn outgoing(&self) -> Vec<Probe> {
        self.done
            .iter()
            .map(|(at, p)| Probe {
                ago_s: at.elapsed().as_secs() as u32,
                ..p.clone()
            })
            .collect()
    }

    fn sent(&mut self, n: usize) {
        self.done.drain(..n);
    }
}

/// 本机的读数。网速由相邻两次累计值相减得出。
struct Machine {
    sys: System,
    disks: Disks,
    nets: Networks,
    parts: Components,
    last: Option<(Instant, u64, u64)>,
}

/// 几个物理核心。Linux 看每个线程与谁同在一核（ARM 的 cpuinfo 里没有这一项）；别的系统问 sysinfo。说不出就是 0。
fn physical_cores() -> u32 {
    let cores: std::collections::HashSet<String> = std::fs::read_dir("/sys/devices/system/cpu")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| std::fs::read_to_string(e.path().join("topology/thread_siblings_list")).ok())
        .collect();
    match cores.len() {
        0 => System::physical_core_count().unwrap_or(0) as u32,
        n => n as u32,
    }
}

impl Machine {
    fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_all();
        sys.refresh_memory();
        Self {
            sys,
            disks: Disks::new_with_refreshed_list(),
            nets: Networks::new_with_refreshed_list(),
            parts: Components::new_with_refreshed_list(),
            last: None,
        }
    }

    fn host(&mut self) -> Host {
        self.sys.refresh_memory();
        self.disks.refresh(true);
        let cpu = self.sys.cpus().first().map(|c| c.brand().trim().to_owned());
        let (_, disk_total) = self.disk();
        Host {
            name: System::host_name().unwrap_or_default(),
            os: System::long_os_version().unwrap_or_default(),
            kernel: System::kernel_version().unwrap_or_default(),
            arch: System::cpu_arch(),
            cpu: cpu.unwrap_or_default(),
            cores: self.sys.cpus().len() as u32,
            physical: physical_cores(),
            mem_total: self.sys.total_memory(),
            swap_total: self.sys.total_swap(),
            disk_total,
            boot: System::boot_time() as i64,
            agent: env!("CARGO_PKG_VERSION").into(),
        }
    }

    /// 真实磁盘的 (已用, 总量)：同一块设备挂了几处只算一次；内存盘、容器的叠加层、别的机器上的盘不算。
    fn disk(&self) -> (u64, u64) {
        let mut seen = Vec::new();
        let (mut used, mut total) = (0, 0);
        for d in self.disks.list() {
            let fs = d.file_system().to_string_lossy().to_lowercase();
            let skip = ["tmpfs", "overlay", "squashfs", "devtmpfs", "ramfs", "iso9660"].contains(&fs.as_str())
                || ["nfs", "cifs", "smb", "fuse", "9p", "ceph"]
                    .iter()
                    .any(|n| fs.starts_with(n))
                || d.mount_point().starts_with("/System/Volumes");
            if skip || d.total_space() == 0 || seen.contains(&d.name()) {
                continue;
            }
            seen.push(d.name());
            total += d.total_space();
            used += d.total_space().saturating_sub(d.available_space());
        }
        (used, total)
    }

    fn state(&mut self) -> State {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        self.disks.refresh(true);
        self.nets.refresh(true);
        self.parts.refresh(true);
        let (net_in, net_out) = self
            .nets
            .iter()
            .filter(|(name, _)| physical(name))
            .fold((0u64, 0u64), |(i, o), (_, d)| {
                (i + d.total_received(), o + d.total_transmitted())
            });
        let now = Instant::now();
        let speed = |now_total: u64, before: u64, secs: f64| (now_total.saturating_sub(before) as f64 / secs) as u64;
        let (net_in_speed, net_out_speed) = match self.last {
            Some((at, i, o)) => {
                let secs = (now - at).as_secs_f64().max(0.1);
                (speed(net_in, i, secs), speed(net_out, o, secs))
            }
            None => (0, 0),
        };
        self.last = Some((now, net_in, net_out));
        let load = System::load_average();
        let (tcp, udp) = sockets();
        let temp = self
            .parts
            .iter()
            .filter_map(|c| c.temperature())
            .filter(|t| t.is_finite() && *t > 0.0)
            .fold(None, |hot: Option<f32>, t| Some(hot.map_or(t, |h| h.max(t))));
        State {
            cpu: f64::from(self.sys.global_cpu_usage()),
            mem: self.sys.used_memory(),
            swap: self.sys.used_swap(),
            disk: self.disk().0,
            load: [load.one, load.five, load.fifteen],
            net_in,
            net_out,
            net_in_speed,
            net_out_speed,
            tcp,
            udp,
            procs: self
                .sys
                .processes()
                .values()
                .filter(|p| p.thread_kind().is_none())
                .count() as u32,
            temp: temp.map(f64::from),
        }
    }
}

/// 出口网卡。回环、容器与虚拟网桥上的流量会把同一份字节数两遍。
fn physical(name: &str) -> bool {
    ![
        "lo", "docker", "br-", "veth", "cni", "flannel", "cali", "kube", "virbr", "vnet", "tap", "tun", "utun", "awdl",
        "llw", "bridge", "anpi", "ap", "gif", "stf",
    ]
    .iter()
    .any(|p| name.starts_with(p))
}

/// (TCP, UDP) 连接数；只有 Linux 有便宜的读法，别处是 0。
fn sockets() -> (u32, u32) {
    let count = |text: &str, proto: &str| -> u32 {
        text.lines()
            .find_map(|l| {
                l.strip_prefix(proto)?
                    .strip_prefix(": inuse ")?
                    .split(' ')
                    .next()?
                    .parse()
                    .ok()
            })
            .unwrap_or(0)
    };
    let read = |p: &str| std::fs::read_to_string(p).unwrap_or_default();
    let (v4, v6) = (read("/proc/net/sockstat"), read("/proc/net/sockstat6"));
    (
        count(&v4, "TCP") + count(&v6, "TCP6"),
        count(&v4, "UDP") + count(&v6, "UDP6"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_physical_interfaces_count() {
        for yes in ["eth0", "ens3", "enp0s6", "en0", "wlan0"] {
            assert!(physical(yes), "{yes}");
        }
        for no in ["lo", "docker0", "vethab12", "br-1f", "cni0", "flannel.1", "utun3"] {
            assert!(!physical(no), "{no}");
        }
    }

    #[test]
    fn this_machine_can_be_read() {
        let mut m = Machine::new();
        let (h, s) = (m.host(), m.state());
        assert!((1..=h.cores).contains(&h.physical), "{h:?}");
        assert!(h.cores > 0 && h.mem_total > 0 && h.boot > 0, "{h:?}");
        assert!(s.mem > 0 && s.procs > 0 && s.mem <= h.mem_total, "{s:?}");
    }

    #[tokio::test]
    async fn results_wait_until_they_are_delivered() {
        let mut d = Desk::new().unwrap();
        d.assign(Reply {
            tasks_rev: 7,
            tasks: Some(vec![Task {
                service: 1,
                kind: argus_core::Kind::Tcp,
                target: "127.0.0.1:1".into(),
                expect: String::new(),
                every_s: 60,
                timeout_s: 1,
            }]),
            ..Reply::default()
        });
        d.work();
        tokio::time::sleep(Duration::from_millis(300)).await;
        d.work();
        assert_eq!((d.rev, d.outgoing().len()), (7, 1), "到点只测一次");
        assert_eq!(d.outgoing().len(), 1, "没送到就留着");
        d.sent(1);
        assert!(d.outgoing().is_empty());
    }
}
