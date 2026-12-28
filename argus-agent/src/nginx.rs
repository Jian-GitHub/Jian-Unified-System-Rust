//! 只读本机 nginx 的访问日志，把新增的行汇总成次数。配置、日志的格式在 `argus_core::nginx`。
//!
//! 从启动那一刻的末尾读起，不补历史；换了新文件（切割）或被清空就从头读。

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::Context;
use argus_core::nginx::{Callers, Hits, Site, block, caller, line, sites};

/// 站点增减不多，配置隔一阵重读一次。
const RELOAD: Duration = Duration::from_secs(60);
/// 一次最多读这么多：日志暴涨时慢慢追，不占满内存与上报。
const GULP: u64 = 4 << 20;
/// 攒着没送出去的组合最多这么多。
const KEPT: usize = 2000;

pub struct Nginx {
    config: PathBuf,
    sites: Vec<Site>,
    tails: HashMap<String, Tail>,
    due: Instant,
    sums: Sums,
}

/// 还没送出去的汇总。
#[derive(Default)]
struct Sums {
    /// (站点, 去向, 状态码) → (次数, 字节)
    hits: BTreeMap<(String, String, u16), (u64, u64)>,
    /// (站点, 网段) → (次数, 其中没答好的)
    from: BTreeMap<(String, IpAddr), (u64, u64)>,
}

/// 读到了哪个文件（inode）的哪里。
#[derive(Clone, Copy)]
struct Tail {
    inode: u64,
    at: u64,
}

impl Nginx {
    pub fn new(config: &str) -> anyhow::Result<Self> {
        let mut n = Self {
            config: config.into(),
            sites: vec![],
            tails: HashMap::new(),
            due: Instant::now(),
            sums: Sums::default(),
        };
        n.reload().with_context(|| format!("cannot read {config}"))?;
        for s in &n.sites {
            match n.tails.contains_key(&s.log) {
                true => eprintln!("nginx: {} from {}", s.name, s.log),
                false => eprintln!("nginx: cannot read {} yet", s.log),
            }
        }
        Ok(n)
    }

    fn reload(&mut self) -> std::io::Result<()> {
        self.due = Instant::now() + RELOAD;
        let text = fs::read(&self.config)?;
        let base = self.config.parent().unwrap_or(Path::new("/")).to_owned();
        self.sites = sites(&String::from_utf8_lossy(&text), &|pattern| {
            let files = glob(&base.join(pattern)).into_iter();
            files
                .filter_map(|p| Some(String::from_utf8_lossy(&fs::read(p).ok()?).into_owned()))
                .collect()
        });
        self.tails.retain(|log, _| self.sites.iter().any(|s| s.log == *log));
        for s in &self.sites {
            // 头一回见到的日志从末尾开始：以前的事不补报
            if !self.tails.contains_key(&s.log)
                && let Ok(m) = File::open(&s.log).and_then(|f| f.metadata())
            {
                let tail = Tail {
                    inode: m.ino(),
                    at: m.len(),
                };
                self.tails.insert(s.log.clone(), tail);
            }
        }
        Ok(())
    }

    /// 读一遍新增的行，返回到目前为止还没送出去的汇总。
    pub fn collect(&mut self) -> (Vec<Hits>, Vec<Callers>) {
        if Instant::now() >= self.due {
            let _ = self.reload();
        }
        for s in &self.sites {
            if let Some(t) = self.tails.get_mut(&s.log) {
                // 切割的瞬间文件可能不在，下一次再看
                let _ = read(s, t, &mut self.sums);
            }
        }
        let one = |((site, target, code), (n, bytes)): (&(String, String, u16), &(u64, u64))| Hits {
            site: site.clone(),
            target: target.clone(),
            code: *code,
            n: *n,
            bytes: *bytes,
        };
        let from = |((site, block), (n, bad)): (&(String, IpAddr), &(u64, u64))| Callers {
            site: site.clone(),
            block: *block,
            n: *n,
            bad: *bad,
        };
        (
            self.sums.hits.iter().map(one).collect(),
            self.sums.from.iter().map(from).collect(),
        )
    }

    /// 面板收到了。
    pub fn sent(&mut self) {
        self.sums = Sums::default();
    }
}

fn read(s: &Site, t: &mut Tail, sums: &mut Sums) -> std::io::Result<()> {
    let mut f = File::open(&s.log)?;
    let m = f.metadata()?;
    if m.ino() != t.inode || m.len() < t.at {
        *t = Tail { inode: m.ino(), at: 0 };
    }
    let end = m.len().min(t.at + GULP);
    if end == t.at {
        return Ok(());
    }
    f.seek(SeekFrom::Start(t.at))?;
    let mut lines = BufReader::new(f);
    let mut row = Vec::new();
    while t.at < end {
        row.clear();
        let n = lines.read_until(b'\n', &mut row)? as u64;
        // 写到一半的行留到下一次
        if row.last() != Some(&b'\n') {
            break;
        }
        t.at += n;
        let text = String::from_utf8_lossy(&row);
        if let Some((path, code, bytes)) = line(&text) {
            let key = (s.name.clone(), s.target(path).to_owned(), code);
            if sums.hits.len() < KEPT || sums.hits.contains_key(&key) {
                let slot = sums.hits.entry(key).or_default();
                *slot = (slot.0 + 1, slot.1.saturating_add(bytes));
            }
            let from = caller(&text).map(|ip| (s.name.clone(), block(ip)));
            if let Some(key) = from.filter(|k| sums.from.len() < KEPT || sums.from.contains_key(k)) {
                let slot = sums.from.entry(key).or_default();
                *slot = (slot.0 + 1, slot.1 + u64::from(code >= 400));
            }
        }
    }
    Ok(())
}

/// `include` 用的通配：每一段里的 `*` 匹配任意字符。结果按名字排，和 nginx 一样。
fn glob(pattern: &Path) -> Vec<PathBuf> {
    let mut found = vec![PathBuf::new()];
    for part in pattern.components() {
        let part = part.as_os_str().to_string_lossy();
        if !part.contains('*') {
            found.iter_mut().for_each(|p| p.push(&*part));
            continue;
        }
        let mut next: Vec<PathBuf> = found
            .iter()
            .filter_map(|d| fs::read_dir(d).ok())
            .flatten()
            .flatten()
            .filter(|e| fits(&part, &e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect();
        next.sort();
        found = next;
    }
    found
}

fn fits(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = name.strip_prefix(parts.next().unwrap_or("")) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let last = parts.pop().unwrap_or("");
    for p in parts {
        let Some(i) = rest.find(p) else { return false };
        rest = &rest[i + p.len()..];
    }
    rest.ends_with(last) && !(name.starts_with('.') && !pattern.starts_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn new_lines_are_counted_once() {
        let dir = std::env::temp_dir().join(format!("argus-nginx-{}", std::process::id()));
        fs::create_dir_all(dir.join("vhost")).unwrap();
        let log = dir.join("shop.log");
        let hit = |path: &str, code: u16| format!("1.2.3.4 - - [x] \"GET {path} HTTP/1.1\" {code} 10 \"-\" \"-\"\n");
        let append = |s: &str| {
            let mut f = File::options().append(true).create(true).open(&log).unwrap();
            f.write_all(s.as_bytes()).unwrap();
        };
        append(&hit("/old", 200));
        fs::write(dir.join("nginx.conf"), "http { include vhost/*.conf; }").unwrap();
        let site = format!(
            "server {{ server_name shop.test; access_log {}; location /api {{ proxy_pass http://localhost:3000; }} }}",
            log.display()
        );
        fs::write(dir.join("vhost/shop.conf"), site).unwrap();
        fs::write(
            dir.join("vhost/shop.conf.bak"),
            "server { server_name no.test; access_log /no.log; }",
        )
        .unwrap();

        let mut n = Nginx::new(dir.join("nginx.conf").to_str().unwrap()).unwrap();
        assert!(n.collect().0.is_empty(), "启动之前的不算");
        append(&(hit("/api/a?k=v", 200) + &hit("/api/b", 200) + &hit("/", 404) + "1.2.3.4 - - [x] \"GET /half"));
        let (got, from) = n.collect();
        assert_eq!(
            (from.len(), from[0].block.to_string(), from[0].n, from[0].bad),
            (1, "1.2.3.0".into(), 3, 1)
        );
        let told: Vec<_> = got.iter().map(|h| (&h.target[..], h.code, h.n, h.bytes)).collect();
        assert_eq!(told, [("", 404, 1, 10), ("localhost:3000", 200, 2, 20)]);
        assert_eq!(n.collect().0, got, "没送到就留着，也不重复数");
        n.sent();
        append(" HTTP/1.1\" 200 10 \"-\" \"-\"\n");
        assert_eq!(n.collect().0.len(), 1, "写到一半的那行补全后才算");
        n.sent();
        fs::remove_file(&log).unwrap();
        append(&hit("/new", 200));
        assert_eq!(n.collect().0[0].n, 1, "日志切割后从新文件的开头读");
        fs::remove_dir_all(dir).unwrap();
    }
}
