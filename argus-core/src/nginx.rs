//! 从 nginx 的配置与访问日志里读出流量：配置说每个站点叫什么、日志写在哪、哪段路径转给谁；日志说来了多少、答了什么。
//!
//! 探针在本机做完这些，只上报汇总：[`Hits`] 是站点、去向、状态码、次数、字节；[`Callers`] 是来客所在的网段与次数，
//! 面板拿它查出国家与城市后就丢掉。完整的地址、路径、来源、Cookie 都不离开那台机器。

// core::net 只有地址的类型，没有套接字：这里照旧不碰网络。
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// 一段时间里，某站点把请求交给某去向、答了某状态码，一共多少。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Hits {
    pub site: String,
    /// `主机:端口`；空 = nginx 自己答的（静态文件、跳转、拒绝）。
    #[serde(default)]
    pub target: String,
    pub code: u16,
    pub n: u64,
    pub bytes: u64,
}

/// 一段时间里，某站点从某个网段来了多少次，其中多少次答的是 4xx、5xx。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Callers {
    pub site: String,
    /// 见 [`block`]：抹掉了最后几位，认得出城市，认不出是谁。
    pub block: IpAddr,
    pub n: u64,
    pub bad: u64,
}

/// 一个有自己日志文件的站点。
#[derive(Clone, Debug, PartialEq)]
pub struct Site {
    pub name: String,
    pub log: String,
    /// (是否精确匹配, 路径, 去向)
    routes: Vec<(bool, String, String)>,
}

impl Site {
    /// 这个路径交给谁：先看精确匹配，再取最长的前缀。正则的 location 不参与，那些路径按前缀算。
    pub fn target(&self, path: &str) -> &str {
        let hit = |r: &&(bool, String, String)| if r.0 { path == r.1 } else { path.starts_with(&r.1) };
        let best = self.routes.iter().filter(hit).max_by_key(|r| (r.0, r.1.len()));
        best.map_or("", |r| &r.2)
    }
}

// ───────────────────────────── 配置 ─────────────────────────────

struct Directive {
    words: Vec<String>,
    block: Vec<Directive>,
}

impl Directive {
    fn is(&self, name: &str) -> bool {
        self.words[0] == name
    }
    fn arg(&self, i: usize) -> &str {
        self.words.get(i).map_or("", String::as_str)
    }
}

/// 切词：引号里的算一个词，`#` 到行尾是注释，`{ } ;` 各自成词（用 Err 区别于同样内容的普通词）。
fn words(text: &str) -> Vec<Result<String, char>> {
    let (mut out, mut word, mut quote) = (Vec::new(), String::new(), None);
    let mut chars = text.chars().peekable();
    // 引号可以括着一个空词
    let mut open = false;
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek().is_some() {
            word.extend([c, chars.next().expect("peeked")]);
            continue;
        }
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None => match c {
                '"' | '\'' if word.is_empty() => (quote, open) = (Some(c), true),
                // ${name} 里的花括号不是块
                '{' if word.ends_with('$') => {
                    word.push(c);
                    word.extend(chars.by_ref().take_while(|c| *c != '}'));
                    word.push('}');
                }
                '#' if word.is_empty() => while chars.next().is_some_and(|c| c != '\n') {},
                _ if c.is_whitespace() || "{};".contains(c) => {
                    if !word.is_empty() || open {
                        out.push(Ok(std::mem::take(&mut word)));
                    }
                    open = false;
                    if !c.is_whitespace() {
                        out.push(Err(c));
                    }
                }
                _ => word.push(c),
            },
        }
    }
    out
}

/// `include` 就地展开；`read` 给出匹配那个模式的每个文件的内容。
fn parse(text: &str, read: &dyn Fn(&str) -> Vec<String>, depth: u8) -> Vec<Directive> {
    let mut stack: Vec<Vec<Directive>> = vec![vec![]];
    let mut line = Vec::new();
    for w in words(text) {
        match w {
            Ok(w) => line.push(w),
            Err('{') => {
                if line.is_empty() {
                    line.push(String::new());
                }
                stack.last_mut().expect("never empty").push(Directive {
                    words: std::mem::take(&mut line),
                    block: vec![],
                });
                stack.push(vec![]);
            }
            Err('}') => {
                line.clear();
                if stack.len() > 1 {
                    let block = stack.pop().expect("checked");
                    let owner = stack.last_mut().and_then(|s| s.last_mut()).expect("opened by one");
                    owner.block = block;
                }
            }
            Err(_) if line.is_empty() => {}
            Err(_) => {
                let words = std::mem::take(&mut line);
                let here = stack.last_mut().expect("never empty");
                if words[0] == "include" && depth < 8 {
                    for text in words.get(1).map(|p| read(p)).unwrap_or_default() {
                        here.extend(parse(&text, read, depth + 1));
                    }
                } else {
                    here.push(Directive { words, block: vec![] });
                }
            }
        }
    }
    // 花括号没配对的文件：能读多少算多少
    while stack.len() > 1 {
        let block = stack.pop().expect("checked");
        stack
            .last_mut()
            .and_then(|s| s.last_mut())
            .expect("opened by one")
            .block = block;
    }
    stack.pop().expect("never empty")
}

/// `proxy_pass` 的去向，写成 `主机:端口`。带变量的在配置里看不出是谁，算没有。
fn upstream(url: &str, named: &BTreeMap<String, String>) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let host = rest.split('/').next().filter(|h| !h.is_empty() && !h.contains('$'))?;
    if let Some(first) = named.get(host) {
        return Some(first.clone());
    }
    let ported = host.rsplit_once(':').is_some_and(|(_, p)| p.parse::<u16>().is_ok());
    let port = if scheme == "https" { 443 } else { 80 };
    Some(if ported { host.into() } else { format!("{host}:{port}") }.to_lowercase())
}

fn routes(block: &[Directive], named: &BTreeMap<String, String>, out: &mut Vec<(bool, String, String)>) {
    for d in block.iter().filter(|d| d.is("location")) {
        let (exact, path) = match d.arg(1) {
            "=" => (true, d.arg(2)),
            "^~" => (false, d.arg(2)),
            "~" | "~*" => continue,
            p => (false, p),
        };
        // 自己没有 proxy_pass 的也记下：它比外层更长，那些路径就不归外层
        let pass = d.block.iter().find(|x| x.is("proxy_pass"));
        let to = pass.and_then(|x| upstream(x.arg(1), named)).unwrap_or_default();
        out.push((exact, path.to_owned(), to));
        routes(&d.block, named, out);
    }
}

/// 日志写到文件、且一行是 combined 格式的那一条。
fn log_of(block: &[Directive]) -> Option<&str> {
    let mut logs = block.iter().filter(|d| d.is("access_log"));
    logs.find(|d| d.arg(1).starts_with('/') && matches!(d.arg(2), "" | "combined" | "main") || d.arg(1) == "off")
        .map(|d| d.arg(1))
}

/// 配置里每个有日志可读的站点。几个站点写同一个文件时，行里分不出是谁，合成一个，用文件名称呼。
pub fn sites(config: &str, read: &dyn Fn(&str) -> Vec<String>) -> Vec<Site> {
    let root = parse(config, read, 0);
    let http: Vec<&Directive> = root.iter().filter(|d| d.is("http")).flat_map(|d| &d.block).collect();
    let named = http.iter().filter(|d| d.is("upstream")).filter_map(|d| {
        let server = d.block.iter().find(|s| s.is("server"))?;
        let at = upstream(&format!("http://{}", server.arg(1)), &BTreeMap::new())?;
        Some((d.arg(1).to_owned(), at))
    });
    let named: BTreeMap<String, String> = named.collect();
    let shared = root.iter().find(|d| d.is("http")).and_then(|d| log_of(&d.block));
    let mut out: Vec<(Site, String)> = Vec::new();
    for s in http.iter().filter(|d| d.is("server")) {
        let Some(log) = log_of(&s.block).or(shared).filter(|l| *l != "off") else {
            continue;
        };
        let first = |name: &str| s.block.iter().find(|d| d.is(name)).map_or("", |d| d.arg(1));
        let port = first("listen").rsplit(':').next().unwrap_or("").to_owned();
        let name = Some(first("server_name")).filter(|n| !matches!(*n, "" | "_"));
        let mut site = Site {
            name: name.map_or(format!(":{port}"), str::to_lowercase),
            log: log.to_owned(),
            routes: vec![],
        };
        routes(&s.block, &named, &mut site.routes);
        match out.iter_mut().find(|(o, _)| o.log == site.log) {
            // 同一个站点的 http 与 https 两段
            Some((o, _)) if o.name == site.name => o.routes.extend(site.routes),
            Some((o, _)) => {
                let file = log.rsplit('/').next().unwrap_or(log);
                o.name = file.trim_end_matches(".log").to_owned();
                o.routes.clear();
            }
            None => out.push((site, port)),
        }
    }
    // 同名不同端口的，各带上端口
    let names: Vec<String> = out.iter().map(|(s, _)| s.name.clone()).collect();
    out.into_iter()
        .map(|(mut s, port)| {
            if names.iter().filter(|n| **n == s.name).count() > 1 {
                s.name = format!("{}:{port}", s.name);
            }
            s
        })
        .collect()
}

// ───────────────────────────── 日志 ─────────────────────────────

/// 一行 combined 日志里用得到的三样：路径（不带查询串）、状态码、字节。
pub fn line(text: &str) -> Option<(&str, u16, u64)> {
    // 地址 - 用户 [时间] "方法 路径 协议" 状态 字节 "来源" "浏览器"
    let (_, rest) = text.split_once("] \"")?;
    // 请求里的引号会被 nginx 写成 \x22，所以第一个引号就是结尾
    let (request, rest) = rest.split_once('"')?;
    let mut numbers = rest.split_whitespace();
    let code = numbers.next()?.parse().ok().filter(|c| (100..1000).contains(c))?;
    let bytes = numbers.next()?.parse().ok()?;
    let path = request.split(' ').nth(1).unwrap_or("").split('?').next().unwrap_or("");
    Some((path, code, bytes))
}

// ───────────────────────────── 来客 ─────────────────────────────

/// 这一行是谁来的。经反向代理来的，行首写的是代理；日志末尾若多记了一段 `X-Forwarded-For`（nginx 自带的 `main` 就是），取那里的第一个。
/// 只有对面确实是代理时才信它，谁都能自己写这个头。Argus 自己的探测与上报不算来客。
pub fn caller(text: &str) -> Option<IpAddr> {
    if text.contains("\"Argus\"") || text.contains("\"argus-agent/") {
        return None;
    }
    let peer: IpAddr = text.split(' ').next()?.parse().ok()?;
    let told = || {
        text.trim_end()
            .strip_suffix('"')?
            .rsplit('"')
            .next()?
            .split(',')
            .next()?
            .trim()
            .parse()
            .ok()
    };
    Some(if inside(peer) || cloudflare(peer) {
        told().unwrap_or(peer)
    } else {
        peer
    })
}

/// 抹掉尾巴：IPv4 留 24 位，IPv6 留 48 位。
pub fn block(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v) => Ipv4Addr::from_bits(v.to_bits() & (!0 << 8)).into(),
        IpAddr::V6(v) => Ipv6Addr::from_bits(v.to_bits() & (!0 << 80)).into(),
    }
}

/// 自己人：内网、本机、运营商的共享地址，不在地图上的任何地方。
pub fn inside(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => {
            let shared = v.octets()[0] == 100 && v.octets()[1] & 0xc0 == 64;
            v.is_private() || v.is_loopback() || v.is_link_local() || v.is_unspecified() || shared
        }
        IpAddr::V6(v) => v.is_loopback() || v.is_unspecified() || v.is_unique_local() || v.is_unicast_link_local(),
    }
}

/// Cloudflare 的边缘节点（<https://www.cloudflare.com/ips/>，几年才动一次）。来自这里的请求，看得见的是离访客最近的机房，不是访客。
pub fn cloudflare(ip: IpAddr) -> bool {
    const V4: [([u8; 4], u32); 15] = [
        ([173, 245, 48, 0], 20),
        ([103, 21, 244, 0], 22),
        ([103, 22, 200, 0], 22),
        ([103, 31, 4, 0], 22),
        ([141, 101, 64, 0], 18),
        ([108, 162, 192, 0], 18),
        ([190, 93, 240, 0], 20),
        ([188, 114, 96, 0], 20),
        ([197, 234, 240, 0], 22),
        ([198, 41, 128, 0], 17),
        ([162, 158, 0, 0], 15),
        ([104, 16, 0, 0], 13),
        ([104, 24, 0, 0], 14),
        ([172, 64, 0, 0], 13),
        ([131, 0, 72, 0], 22),
    ];
    const V6: [(u16, u16, u32); 7] = [
        (0x2400, 0xcb00, 32),
        (0x2606, 0x4700, 32),
        (0x2803, 0xf800, 32),
        (0x2405, 0xb500, 32),
        (0x2405, 0x8100, 32),
        (0x2a06, 0x98c0, 29),
        (0x2c0f, 0xf248, 32),
    ];
    match ip.to_canonical() {
        IpAddr::V4(v) => V4
            .iter()
            .any(|(net, bits)| (v.to_bits() ^ Ipv4Addr::from(*net).to_bits()) >> (32 - bits) == 0),
        IpAddr::V6(v) => V6.iter().any(|(a, b, bits)| {
            let net = Ipv6Addr::new(*a, *b, 0, 0, 0, 0, 0, 0);
            (v.to_bits() ^ net.to_bits()) >> (128 - bits) == 0
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN: &str = r#"
        user www; # 注释里的 { 不算
        http {
            log_format site_total '{"ip":"$remote_addr"}';
            access_log /logs/access.log;
            upstream pool { server 10.0.0.9:9000 weight=2; server 10.0.0.8:9000; }
            include vhost/*.conf;
            server { listen 888; server_name phpmyadmin; }
            server { listen 889; server_name other; }
            server { listen 890; access_log off; }
        }"#;
    const SHOP: &str = r#"
        server {
            listen 80; listen 443 ssl; server_name Shop.test www.shop.test;
            if ($uri ~ "^/\.well-known/.*\.(php)$") { return 403; }
            location /api { proxy_pass http://localhost:3000/v1; }
            location = /api/ping { return 204; }
            location ^~ /pool/ { proxy_pass http://pool; }
            location ~ .*\.(js|css)$ { access_log off; }
            location /any { proxy_pass http://$backend; }
            location /safe/ { proxy_pass https://pay.test/x; }
            access_log syslog:server=unix:/tmp/a.sock site_total;
            access_log /logs/shop.log;
        }"#;
    const TWINS: &str = "server { listen 30100; server_name 10.1.1.1; access_log /logs/a.log; }
                         server { listen 0.0.0.0:30200; server_name 10.1.1.1; access_log /logs/b.log; }";

    #[test]
    fn sites_come_from_the_config() {
        let read = |p: &str| match p {
            "vhost/*.conf" => vec![SHOP.into(), TWINS.into()],
            _ => vec![],
        };
        let all = sites(MAIN, &read);
        let told: Vec<_> = all.iter().map(|s| (&s.name[..], &s.log[..])).collect();
        assert_eq!(
            told,
            [
                ("shop.test", "/logs/shop.log"),
                ("10.1.1.1:30100", "/logs/a.log"),
                ("10.1.1.1:30200", "/logs/b.log"),
                ("access", "/logs/access.log"),
            ]
        );
        for (path, to) in [
            ("/api/orders", "localhost:3000"),
            ("/api/ping", ""),
            ("/pool/x", "10.0.0.9:9000"),
            ("/any/x", ""),
            ("/safe/pay", "pay.test:443"),
            ("/", ""),
        ] {
            assert_eq!(all[0].target(path), to, "{path}");
        }
    }

    #[test]
    fn broken_configs_do_not_panic() {
        for text in [
            "",
            "}",
            "{",
            "http { server {",
            "http { server { location / { proxy_pass",
            "\\",
            "a \"b",
            "${",
        ] {
            sites(text, &|_| vec!["include x;".into()]);
            sites(&format!("include x; {text}"), &|_| vec!["include x;".into()]);
        }
    }

    #[test]
    fn lines_give_up_only_path_code_and_size() {
        let l =
            r#"203.0.113.9 - - [27/Dec/2026:07:05:41 +0000] "GET /a/b?token=x HTTP/1.1" 404 555 "https://x" "curl""#;
        assert_eq!(line(l), Some(("/a/b", 404, 555)));
        // 不是 HTTP 的来客：请求是空的，或一串乱码
        let l = r#"203.0.113.9 - - [27/Dec/2026:07:05:41 +0000] "\x16\x03" 400 150 "-" "-""#;
        assert_eq!(line(l), Some(("", 400, 150)));
        for bad in ["", "{\"status\":200}", "a [b] \"GET / HTTP/1.1\" x 1", "a [b] \"GET /"] {
            assert_eq!(line(bad), None, "{bad}");
        }
    }

    #[test]
    fn callers_are_blurred_and_relays_are_seen_through() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let row = |peer: &str, tail: &str| format!("{peer} - - [x] \"GET / HTTP/1.1\" 200 10 \"-\" \"Mozilla\"{tail}");
        assert_eq!(caller(&row("81.2.69.142", "")), Some(ip("81.2.69.142")));
        assert_eq!(
            caller(&row("81.2.69.142", " \"9.9.9.9\"")),
            Some(ip("81.2.69.142")),
            "直接来的，不信它自称是谁"
        );
        assert_eq!(
            caller(&row("172.68.1.2", " \"81.2.69.142, 172.68.1.2\"")),
            Some(ip("81.2.69.142"))
        );
        assert_eq!(
            caller(&row("172.68.1.2", "")),
            Some(ip("172.68.1.2")),
            "没记下来，就只知道是代理"
        );
        assert_eq!(caller("garbage"), None);
        assert_eq!(caller(&row("81.2.69.142", "").replace("Mozilla", "Argus")), None);
        assert_eq!(
            caller(&row("81.2.69.142", "").replace("Mozilla", "argus-agent/0.1.0")),
            None
        );
        assert_eq!(block(ip("81.2.69.142")), ip("81.2.69.0"));
        assert_eq!(block(ip("::ffff:81.2.69.142")), ip("81.2.69.0"));
        assert_eq!(block(ip("2001:db8:1:2::9")), ip("2001:db8:1::"));
        for far in ["104.16.0.1", "172.71.255.255", "2606:4700::1", "2a06:98c7::1"] {
            assert!(cloudflare(ip(far)) && !inside(ip(far)), "{far}");
        }
        assert!(!cloudflare(ip("104.32.0.1")) && !cloudflare(ip("2001:db8::1")));
        for near in [
            "10.0.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "::1",
            "fd00::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(inside(ip(near)), "{near}");
        }
    }
}
