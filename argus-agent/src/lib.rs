//! 执行一次探测。探针（二进制 `argus-agent`）与面板自己共用这一份，两边量出来的是同一件事。
//!
//! `Metric` 不在这里：它要查集群里的 Prometheus，只有面板做得到。

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use argus_core::{Kind, Probe, Task};

/// 找期望的文字时最多读这么多正文。
const MAX_BODY: usize = 256 * 1024;

/// 选定进程级的 TLS 实现；幂等。
pub fn tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

// ───────────────────────────── 只去公网 ─────────────────────────────
//
// 面板跑在集群里，替集群主人以外的账户探测、发 Webhook 时，不能成为别人伸进内网的手。
// 判断放在解析之后、连接之前：域名指向内网、解析结果中途变化、跳转到内网，都绕不过去。

pub const NOT_PUBLIC: &str = "not a public address";

/// 公网上谁都到得了的地址。拿不准的都不算。
fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public(v4.into()),
            // 只认 2000::/3，再去掉文档用的，以及内嵌 IPv4 的 6to4、Teredo
            None => {
                let s = v6.segments();
                s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] == 0 || s[1] == 0xdb8))
            }
        },
    }
}

/// 解析；`public` 时只留公网地址，一个不剩就是 [`NOT_PUBLIC`]。
pub async fn lookup(target: impl tokio::net::ToSocketAddrs, public: bool) -> Result<Vec<SocketAddr>, String> {
    let found = tokio::net::lookup_host(target).await.map_err(|e| e.to_string())?;
    let found: Vec<_> = found.filter(|a| !public || is_public(a.ip())).collect();
    match found.is_empty() {
        true if public => Err(NOT_PUBLIC.into()),
        true => Err("no address".into()),
        false => Ok(found),
    }
}

struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let found = lookup((name.as_str(), 0), true).await?;
            Ok(Box::new(found.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// 让这个客户端只连得到公网。网址里直接写 IP 的不经过解析，要另用 [`may_visit`] 先看一眼。
pub fn public_only(b: reqwest::ClientBuilder) -> reqwest::ClientBuilder {
    b.dns_resolver(std::sync::Arc::new(PublicOnly)).no_proxy()
}

/// 网址里写的若是 IP，它得是公网的。
pub fn may_visit(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| literal_is_public(&u))
}

fn literal_is_public(url: &reqwest::Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    let ip = host.trim_start_matches('[').trim_end_matches(']').parse();
    ip.map_or(true, is_public)
}

// ───────────────────────────── 探测 ─────────────────────────────

pub struct Prober {
    http: reqwest::Client,
    /// 只去公网。
    public: bool,
}

impl Prober {
    pub fn new() -> anyhow::Result<Self> {
        Self::build(false)
    }

    /// 只到得了公网的那一种。
    pub fn outside() -> anyhow::Result<Self> {
        Self::build(true)
    }

    fn build(public: bool) -> anyhow::Result<Self> {
        tls_provider();
        let follow = reqwest::redirect::Policy::custom(move |hop| {
            if public && !literal_is_public(hop.url()) {
                hop.error(NOT_PUBLIC)
            } else if hop.previous().len() > 5 {
                hop.error("too many redirects")
            } else {
                hop.follow()
            }
        });
        let http = reqwest::Client::builder()
            // 每次都是新连接：量到的延迟含握手，证书也是此刻线上的那一张。
            .pool_max_idle_per_host(0)
            .tls_info(true)
            .redirect(follow)
            .user_agent("Argus");
        let http = if public { public_only(http) } else { http }.build()?;
        Ok(Self { http, public })
    }

    pub async fn run(&self, task: &Task) -> Probe {
        let limit = Duration::from_secs(u64::from(task.timeout_s.clamp(1, 60)));
        let started = Instant::now();
        let mut cert_days = None;
        let done = tokio::time::timeout(limit, async {
            match task.kind {
                Kind::Http => self.http(task, &mut cert_days).await,
                Kind::Tcp => tcp(&task.target, self.public).await,
                Kind::Ping => ping(&task.target, limit, self.public).await,
                Kind::Metric => Err("only the panel can query metrics".into()),
            }
        })
        .await
        .unwrap_or_else(|_| Err(format!("timed out after {}s", limit.as_secs())));
        let (up, latency_ms, detail) = match done {
            Ok(ms) => (true, ms.unwrap_or_else(|| millis(started)), String::new()),
            Err(e) => (false, 0.0, e.chars().take(200).collect()),
        };
        Probe {
            service: task.service,
            up,
            latency_ms,
            detail,
            cert_days,
            ago_s: 0,
        }
    }

    async fn http(&self, task: &Task, cert_days: &mut Option<i32>) -> Result<Option<f64>, String> {
        if self.public && !may_visit(&task.target) {
            return Err(NOT_PUBLIC.into());
        }
        let started = Instant::now();
        let mut res = self.http.get(&task.target).send().await.map_err(reason)?;
        let ms = millis(started);
        *cert_days = res
            .extensions()
            .get::<reqwest::tls::TlsInfo>()
            .and_then(|t| t.peer_certificate())
            .and_then(days_left);
        let status = res.status();
        let expect = task.expect.trim();
        let wanted = (expect.len() == 3).then(|| expect.parse::<u16>().ok()).flatten();
        let ok = match wanted {
            Some(code) => status.as_u16() == code,
            None => status.is_success() || status.is_redirection(),
        };
        if !ok {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        if wanted.is_none() && !expect.is_empty() {
            let mut body = Vec::new();
            while body.len() < MAX_BODY {
                match res.chunk().await.map_err(reason)? {
                    Some(chunk) => body.extend_from_slice(&chunk),
                    None => break,
                }
            }
            if !String::from_utf8_lossy(&body).contains(expect) {
                return Err("expected text not found".into());
            }
        }
        Ok(Some(ms))
    }
}

fn millis(since: Instant) -> f64 {
    since.elapsed().as_secs_f64() * 1000.0
}

/// reqwest 的错误只说“发送失败”，真正的原因在最里层；网址里可能有令牌，不带出去。
fn reason(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut inner: &dyn std::error::Error = &e;
    while let Some(source) = inner.source() {
        inner = source;
    }
    inner.to_string()
}

fn days_left(der: &[u8]) -> Option<i32> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    i32::try_from((cert.validity().not_after.timestamp() - now).div_euclid(86_400)).ok()
}

async fn tcp(target: &str, public: bool) -> Result<Option<f64>, String> {
    // 先解析再计时：量的是到对端的往返，不是域名服务器的快慢。
    let addrs = lookup(target, public).await?;
    let started = Instant::now();
    tokio::net::TcpStream::connect(&addrs[..])
        .await
        .map_err(|e| e.to_string())?;
    Ok(Some(millis(started)))
}

async fn ping(host: &str, limit: Duration, public: bool) -> Result<Option<f64>, String> {
    let ip = lookup((host, 0), public).await?[0].ip();
    let config = surge_ping::Config::builder()
        .kind(if ip.is_ipv4() {
            surge_ping::ICMP::V4
        } else {
            surge_ping::ICMP::V6
        })
        .build();
    let client = surge_ping::Client::new(&config).map_err(|e| format!("ICMP is not permitted: {e}"))?;
    let mut pinger = client
        .pinger(ip, surge_ping::PingIdentifier(std::process::id() as u16))
        .await;
    pinger.timeout(limit);
    let (_, rtt) = pinger
        .ping(surge_ping::PingSequence(0), &[0; 32])
        .await
        .map_err(|e| e.to_string())?;
    Ok(Some(rtt.as_secs_f64() * 1000.0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn task(kind: Kind, target: String, expect: &str) -> Task {
        Task {
            service: 1,
            kind,
            target,
            expect: expect.into(),
            every_s: 30,
            timeout_s: 2,
        }
    }

    /// 一个只会说同一句话的 HTTP 服务器。
    async fn server(status: &'static str) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = [0; 1024];
                let _ = s.read(&mut buf).await;
                let reply = format!("HTTP/1.1 {status}\r\ncontent-length: 5\r\nconnection: close\r\n\r\nready");
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn http_judges_status_and_text() {
        let p = Prober::new().unwrap();
        let (ok, sick) = (server("200 OK").await, server("503 Service Unavailable").await);
        let run = async |addr: &str, expect: &str| p.run(&task(Kind::Http, format!("http://{addr}/"), expect)).await;
        let good = run(&ok, "").await;
        assert!(good.up && good.latency_ms > 0.0, "{good:?}");
        assert!(run(&ok, "ready").await.up);
        assert_eq!(run(&ok, "gone").await.detail, "expected text not found");
        assert_eq!(run(&sick, "").await.detail, "HTTP 503");
        assert!(run(&sick, "503").await.up, "期望的就是它");
    }

    #[test]
    fn only_the_open_internet_counts_as_public() {
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700::1111", "172.15.0.1", "100.128.0.1"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.96.0.1",
            "172.16.0.1",
            "192.168.2.7",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "198.18.0.1",
            "192.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:0:1::",
            "2001:db8::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        // 各种写法的 IPv4，网址解析后都是同一个
        for url in [
            "http://127.1/",
            "http://0x7f000001/",
            "http://[::1]:80/",
            "http://2130706433/",
            "nonsense",
        ] {
            assert!(!may_visit(url), "{url}");
        }
        assert!(may_visit("https://example.com/a") && may_visit("http://1.1.1.1/"));
    }

    #[tokio::test]
    async fn the_outside_prober_never_reaches_in() {
        let (p, addr) = (Prober::outside().unwrap(), server("200 OK").await);
        let port = addr.rsplit_once(':').unwrap().1;
        for (kind, target) in [
            (Kind::Http, format!("http://{addr}/")),
            (Kind::Http, format!("http://localhost:{port}/")),
            (Kind::Tcp, addr.clone()),
            (Kind::Tcp, format!("localhost:{port}")),
            (Kind::Ping, "localhost".into()),
        ] {
            let seen = p.run(&task(kind, target.clone(), "")).await;
            assert_eq!((seen.up, &seen.detail[..]), (false, NOT_PUBLIC), "{target}");
        }
    }

    #[tokio::test]
    async fn tcp_connects_or_explains() {
        let p = Prober::new().unwrap();
        let addr = server("200 OK").await;
        assert!(p.run(&task(Kind::Tcp, addr, "")).await.up);
        let closed = p.run(&task(Kind::Tcp, "127.0.0.1:1".into(), "")).await;
        assert!(!closed.up && !closed.detail.is_empty(), "{closed:?}");
    }
}
