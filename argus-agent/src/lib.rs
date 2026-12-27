//! 执行一次探测。探针（二进制 `argus-agent`）与面板自己共用这一份，两边量出来的是同一件事。
//!
//! `Metric` 不在这里：它要查集群里的 Prometheus，只有面板做得到。

use std::net::IpAddr;
use std::time::{Duration, Instant};

use argus_core::{Kind, Probe, Task};

/// 找期望的文字时最多读这么多正文。
const MAX_BODY: usize = 256 * 1024;

/// 选定进程级的 TLS 实现；幂等。
pub fn tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

pub struct Prober {
    http: reqwest::Client,
}

impl Prober {
    pub fn new() -> anyhow::Result<Self> {
        tls_provider();
        let http = reqwest::Client::builder()
            // 每次都是新连接：量到的延迟含握手，证书也是此刻线上的那一张。
            .pool_max_idle_per_host(0)
            .tls_info(true)
            .redirect(reqwest::redirect::Policy::limited(5))
            .user_agent("Argus")
            .build()?;
        Ok(Self { http })
    }

    pub async fn run(&self, task: &Task) -> Probe {
        let limit = Duration::from_secs(u64::from(task.timeout_s.clamp(1, 60)));
        let started = Instant::now();
        let mut cert_days = None;
        let done = tokio::time::timeout(limit, async {
            match task.kind {
                Kind::Http => self.http(task, &mut cert_days).await,
                Kind::Tcp => tcp(&task.target).await,
                Kind::Ping => ping(&task.target, limit).await,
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

async fn tcp(target: &str) -> Result<Option<f64>, String> {
    // 先解析再计时：量的是到对端的往返，不是域名服务器的快慢。
    let addrs: Vec<_> = tokio::net::lookup_host(target)
        .await
        .map_err(|e| e.to_string())?
        .collect();
    let started = Instant::now();
    tokio::net::TcpStream::connect(&addrs[..])
        .await
        .map_err(|e| e.to_string())?;
    Ok(Some(millis(started)))
}

async fn ping(host: &str, limit: Duration) -> Result<Option<f64>, String> {
    let ip: IpAddr = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| e.to_string())?
        .next()
        .ok_or("no address")?
        .ip();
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

    #[tokio::test]
    async fn tcp_connects_or_explains() {
        let p = Prober::new().unwrap();
        let addr = server("200 OK").await;
        assert!(p.run(&task(Kind::Tcp, addr, "")).await.up);
        let closed = p.run(&task(Kind::Tcp, "127.0.0.1:1".into(), "")).await;
        assert!(!closed.up && !closed.detail.is_empty(), "{closed:?}");
    }
}
