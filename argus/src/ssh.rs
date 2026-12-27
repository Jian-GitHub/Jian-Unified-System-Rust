//! 经 SSH 代装探针：人当场给出地址与凭据，面板连上去把安装脚本跑一遍。
//!
//! 凭据只在这一次请求的内存里，不落库、不进日志，用完抹掉。主机指纹先给人看（[`look`]），他认了才登录（[`install`]）。
//! 这是面板唯一一处能在别人机器上跑命令的地方，所以跑的只有编进来的那个脚本，没有别的入口。

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use hermes::http::{AppError, AppResult, Body, Data, activity};
use russh::client::{self, Handle, KeyboardInteractiveAuthResponse as Prompted};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key};
use russh::{ChannelMsg, MethodKind};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::Argus;
use crate::enroll::{script, tidy};
use crate::session::Me;

const CONNECT_WITHIN: Duration = Duration::from_secs(10);
/// 面板前面的代理最多等 100 秒。
const INSTALL_WITHIN: Duration = Duration::from_secs(85);
/// 每个账户 10 分钟内最多连这么多次：面板不替人撞密码、扫端口。
const TRIES: usize = 20;
const TRIES_IN: Duration = Duration::from_secs(600);

pub fn routes() -> Router<Arc<Argus>> {
    Router::new()
        .route("/api/v1/ssh/look", activity("argus.ssh.look", post(look)))
        .route("/api/v1/ssh/install", activity("argus.ssh.install", post(install)))
}

/// 谁最近连过几次。
#[derive(Default)]
pub(crate) struct Tries(Mutex<Vec<(i64, Instant)>>);

impl Tries {
    fn allow(&self, owner: i64) -> bool {
        let mut all = self.0.lock().expect("not poisoned");
        all.retain(|(_, at)| at.elapsed() < TRIES_IN);
        let ok = all.iter().filter(|(o, _)| *o == owner).count() < TRIES;
        if ok {
            all.push((owner, Instant::now()));
        }
        ok
    }
}

/// 没装成的原因。人自己能改的事，所以用 200 带着说清楚，不当成服务出错。
#[derive(Debug)]
enum Failed {
    /// 太频繁。
    Often,
    /// 只能去公网（集群主人以外的账户）。
    Private,
    /// 连不上，或那头不是 SSH。
    Unreachable,
    /// 指纹与他认过的不一样。
    Changed,
    /// 私钥读不懂，或密码短语不对。
    Key,
    /// 用户名、密码或私钥不对，或服务器不许这样登录。
    Login,
    /// 用不了 sudo。
    Sudo,
    /// 连着连着断了，或太久没做完。
    Dropped,
    /// 脚本自己说不行；带上它最后说的话。
    Script(String),
}

impl Failed {
    fn json(self) -> Value {
        let (why, output) = match self {
            Self::Often => ("often", String::new()),
            Self::Private => ("private", String::new()),
            Self::Unreachable => ("unreachable", String::new()),
            Self::Changed => ("changed", String::new()),
            Self::Key => ("key", String::new()),
            Self::Login => ("login", String::new()),
            Self::Sudo => ("sudo", String::new()),
            Self::Dropped => ("dropped", String::new()),
            Self::Script(out) => ("script", out),
        };
        json!({ "failed": why, "output": output })
    }
}

/// 连接断开之类的中途失败。
impl From<russh::Error> for Failed {
    fn from(_: russh::Error) -> Self {
        Self::Dropped
    }
}

#[derive(Deserialize)]
struct Address {
    host: String,
    port: u16,
}

#[derive(Deserialize)]
struct Visit {
    #[serde(flatten)]
    at: Address,
    user: String,
    /// 他在上一步认过的指纹。
    fingerprint: String,
    #[serde(default)]
    password: Zeroizing<String>,
    /// 私钥全文；给了就用它登录，`passphrase` 是它的密码短语。
    #[serde(default)]
    key: Zeroizing<String>,
    #[serde(default)]
    passphrase: Zeroizing<String>,
    /// sudo 的密码；空的就用登录密码。
    #[serde(default)]
    sudo: Zeroizing<String>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    nginx: bool,
}

/// 只认一把主机钥匙。没有指定时谁都不认，只记下看见的。
struct Doorman {
    expect: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Doorman {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let shown = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let ok = self.expect.as_ref() == Some(&shown);
        *self.seen.lock().expect("not poisoned") = Some(shown);
        Ok(ok)
    }
}

/// 连上并核对指纹。返回会话（指纹对得上时）与那头亮出的指纹。
async fn knock(
    at: &Address,
    public: bool,
    expect: Option<String>,
) -> Result<(Option<Handle<Doorman>>, String), Failed> {
    let host = at.host.trim().trim_start_matches('[').trim_end_matches(']');
    let seen = Arc::new(Mutex::new(None));
    let doorman = Doorman {
        expect,
        seen: seen.clone(),
    };
    let mut config = client::Config::default();
    config.inactivity_timeout = Some(INSTALL_WITHIN);
    let config = Arc::new(config);
    let dial = async {
        let found = argus_agent::lookup((host, at.port), public)
            .await
            .map_err(|e| match e {
                e if e == argus_agent::NOT_PUBLIC => Failed::Private,
                _ => Failed::Unreachable,
            })?;
        // 解析与检查过的那几个地址，不让库自己再解析一次
        let stream = tokio::net::TcpStream::connect(&found[..])
            .await
            .map_err(|_| Failed::Unreachable)?;
        Ok::<_, Failed>(client::connect_stream(config, stream, doorman).await.ok())
    };
    let session = tokio::time::timeout(CONNECT_WITHIN, dial)
        .await
        .map_err(|_| Failed::Unreachable)??;
    let shown = seen.lock().expect("not poisoned").take();
    shown.map(|s| (session, s)).ok_or(Failed::Unreachable)
}

async fn login(s: &mut Handle<Doorman>, v: &Visit) -> Result<(), Failed> {
    let user = v.user.trim();
    if !v.key.trim().is_empty() {
        let phrase = (!v.passphrase.is_empty()).then_some(v.passphrase.as_str());
        let key = decode_secret_key(&v.key, phrase).map_err(|_| Failed::Key)?;
        let hash = s.best_supported_rsa_hash().await?.flatten();
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
        let ok = s.authenticate_publickey(user, key).await?.success();
        return ok.then_some(()).ok_or(Failed::Login);
    }
    let answer = s.authenticate_password(user, v.password.as_str()).await?;
    let client::AuthResult::Failure { remaining_methods, .. } = answer else {
        return Ok(());
    };
    if !remaining_methods.contains(&MethodKind::KeyboardInteractive) {
        return Err(Failed::Login);
    }
    // 有的服务器关了 password、只留问答式，问的还是同一个密码；问到别的（一次性验证码）就不猜了
    let mut step = s.authenticate_keyboard_interactive_start(user, None).await?;
    for _ in 0..4 {
        step = match step {
            Prompted::Success => return Ok(()),
            Prompted::Failure { .. } => break,
            Prompted::InfoRequest { prompts, .. } => {
                if prompts.len() > 1 || prompts.iter().any(|p| p.echo) {
                    break;
                }
                let answers = prompts.iter().map(|_| v.password.to_string()).collect();
                s.authenticate_keyboard_interactive_respond(answers).await?
            }
        };
    }
    Err(Failed::Login)
}

/// 跑一条命令，`input` 从标准输入喂进去。返回退出码与它说的话（只留最后 8 KiB）。
async fn run(s: &Handle<Doorman>, command: &str, input: &[u8]) -> Result<(u32, String), Failed> {
    let mut ch = s.channel_open_session().await?;
    ch.exec(true, command).await?;
    // 那头没读完就退出时，写会失败；以退出码为准
    let _ = ch.data(input).await;
    let _ = ch.eof().await;
    let (mut out, mut code) = (Vec::new(), None);
    while let Some(m) = ch.wait().await {
        match m {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                out.extend_from_slice(&data);
                let extra = out.len().saturating_sub(8192);
                out.drain(..extra);
            }
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            _ => {}
        }
    }
    let code = code.ok_or(Failed::Dropped)?;
    Ok((code, String::from_utf8_lossy(&out).trim().to_owned()))
}

/// 已登录：弄清怎么当 root，把脚本放上去跑完。`false` = 那台机器早就登记过，只是升级了。
async fn carry(s: &Handle<Doorman>, v: &Visit, script: &str) -> Result<bool, Failed> {
    let secret = if v.sudo.is_empty() { &v.password } else { &v.sudo };
    let secret = Zeroizing::new(format!("{}\n", secret.as_str()));
    let ask = "sh -c 'if [ \"$(id -u)\" = 0 ]; then echo root; elif sudo -n true 2>/dev/null; then echo free; else echo ask; fi'";
    let (_, how) = run(s, ask, b"").await?;
    // 有的机器登录时会先说几句话
    let (root, input): (_, &[u8]) = match how.lines().last().unwrap_or_default().trim() {
        "root" => ("", b""),
        "free" => ("sudo -n ", b""),
        _ => ("sudo -k -S -p '' ", secret.as_bytes()),
    };
    if !input.is_empty() && run(s, &format!("{root}true"), input).await?.0 != 0 {
        return Err(Failed::Sudo);
    }
    // 密钥写在这个只有他自己可读的文件里，不进命令行（进程列表谁都看得到）；脚本一开跑就把它删掉
    let put = "sh -c 'umask 077; f=$(mktemp) && cat > \"$f\" && echo \"$f\"'";
    let (code, out) = run(s, put, script.as_bytes()).await?;
    let file = out.lines().last().unwrap_or_default().trim().to_owned();
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-".contains(&b);
    if code != 0 || !file.starts_with('/') || !file.bytes().all(plain) {
        return Err(Failed::Script(out));
    }
    let (code, out) = run(s, &format!("{root}sh {file}"), input).await?;
    let _ = run(s, &format!("rm -f {file}"), b"").await;
    if code != 0 {
        return Err(Failed::Script(out));
    }
    Ok(!out.contains("argus-agent: already on the panel"))
}

impl Argus {
    async fn visit(&self, owner: i64, v: &Visit) -> AppResult<Result<Value, Failed>> {
        let public = !self.owns_cluster(owner);
        let mut s = match knock(&v.at, public, Some(v.fingerprint.clone())).await {
            Ok((Some(s), _)) => s,
            Ok((None, shown)) if shown != v.fingerprint => return Ok(Err(Failed::Changed)),
            Ok((None, _)) => return Ok(Err(Failed::Unreachable)),
            Err(e) => return Ok(Err(e)),
        };
        if let Err(e) = login(&mut s, v).await {
            return Ok(Err(e));
        }
        let name = match v.name.trim() {
            "" => match run(&s, "uname -n", b"").await {
                Ok((_, out)) => tidy(out.lines().last().unwrap_or_default()),
                Err(e) => return Ok(Err(e)),
            },
            given => tidy(given),
        };
        let (id, key) = self.admit(owner, &name).await?;
        let nginx = if v.nginx { "export ARGUS_NGINX=yes\n" } else { "" };
        let text = Zeroizing::new(format!(
            "rm -f \"$0\"\nexport ARGUS_NEW_KEY={key}\n{nginx}{}",
            script(&self.config.agent_url)
        ));
        let done = tokio::time::timeout(INSTALL_WITHIN, carry(&s, v, &text)).await;
        let _ = s.disconnect(russh::Disconnect::ByApplication, "", "").await;
        let done = done.unwrap_or(Err(Failed::Dropped));
        if !matches!(done, Ok(true)) {
            self.dismiss(id).await?;
        }
        Ok(done.map(|new| match new {
            true => json!({ "id": id, "name": name }),
            false => json!({ "id": null, "name": name }),
        }))
    }
}

/// 第一步：只握手，把主机指纹给人看。
async fn look(State(a): State<Arc<Argus>>, me: Me, Body(at): Body<Address>) -> AppResult<Data<Value>> {
    if at.host.trim().is_empty() || at.port == 0 {
        return Err(AppError::Invalid);
    }
    if !a.tries.allow(me.owner) {
        return Ok(Data(Failed::Often.json()));
    }
    Ok(Data(match knock(&at, !a.owns_cluster(me.owner), None).await {
        Ok((_, fingerprint)) => json!({ "fingerprint": fingerprint }),
        Err(e) => e.json(),
    }))
}

/// 第二步：指纹他认了，登录并安装。人关掉网页也做完，不留半截。
async fn install(State(a): State<Arc<Argus>>, me: Me, Body(v): Body<Visit>) -> AppResult<Data<Value>> {
    if v.at.host.trim().is_empty() || v.at.port == 0 || v.user.trim().is_empty() || v.fingerprint.is_empty() {
        return Err(AppError::Invalid);
    }
    if !a.tries.allow(me.owner) {
        return Ok(Data(Failed::Often.json()));
    }
    let owner = me.owner;
    let work = tokio::spawn(async move { a.visit(owner, &v).await });
    let done = work.await.map_err(AppError::unavailable)??;
    Ok(Data(done.unwrap_or_else(Failed::json)))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn nobody_borrows_the_panel_to_guess_passwords() {
        let t = Tries::default();
        assert!((0..TRIES).all(|_| t.allow(1)));
        assert!(!t.allow(1) && t.allow(2));
    }

    // ── 一台假机器：密码是 "door"，sudo 的密码是 "root"，不真的跑任何命令 ──

    use russh::server::{self, Auth, Msg, Session};
    use russh::{Channel, ChannelId, MethodSet};

    #[derive(Clone)]
    struct Box1 {
        /// 只留问答式登录。
        asks: bool,
        /// 脚本跑出来的结果。
        ends: (u32, &'static str),
        /// 收到的脚本。
        got: Arc<Mutex<String>>,
        command: String,
        input: Vec<u8>,
    }

    impl server::Handler for Box1 {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if !self.asks && (user, password) == ("jian", "door") {
                return Ok(Auth::Accept);
            }
            let left = match self.asks {
                true => MethodKind::KeyboardInteractive,
                false => MethodKind::PublicKey,
            };
            Ok(Auth::Reject {
                proceed_with_methods: Some(MethodSet::from(&[left][..])),
                partial_success: false,
            })
        }

        async fn auth_keyboard_interactive<'a>(
            &'a mut self,
            _: &str,
            _: &str,
            response: Option<server::Response<'a>>,
        ) -> Result<Auth, Self::Error> {
            Ok(match response {
                Some(mut r) => match r.next().as_deref() {
                    Some(b"door") => Auth::Accept,
                    _ => Auth::reject(),
                },
                None => Auth::Partial {
                    name: "".into(),
                    instructions: "".into(),
                    prompts: vec![("Password: ".into(), false)].into(),
                },
            })
        }

        async fn channel_open_session(
            &mut self,
            _: Channel<Msg>,
            reply: server::ChannelOpenHandle,
            _: &mut Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(&mut self, ch: ChannelId, data: &[u8], s: &mut Session) -> Result<(), Self::Error> {
            self.command = String::from_utf8_lossy(data).into_owned();
            self.input.clear();
            s.channel_success(ch)
        }

        async fn data(&mut self, _: ChannelId, data: &[u8], _: &mut Session) -> Result<(), Self::Error> {
            self.input.extend_from_slice(data);
            Ok(())
        }

        async fn channel_eof(&mut self, ch: ChannelId, s: &mut Session) -> Result<(), Self::Error> {
            let sudo = self.input == b"root\n";
            let (code, out) = match self.command.as_str() {
                "uname -n" => (0, "Welcome!\nweb-1\n"),
                c if c.contains("id -u") => (0, "ask\n"),
                c if c.contains("mktemp") => {
                    *self.got.lock().unwrap() = String::from_utf8(self.input.clone()).unwrap();
                    (0, "/tmp/tmp.abc\n")
                }
                "sudo -k -S -p '' true" => (u32::from(!sudo), ""),
                "sudo -k -S -p '' sh /tmp/tmp.abc" if sudo => self.ends,
                "rm -f /tmp/tmp.abc" => (0, ""),
                c => panic!("unexpected command: {c}"),
            };
            s.data(ch, out.as_bytes().to_vec())?;
            s.exit_status_request(ch, code)?;
            s.close(ch)
        }
    }

    /// 起一台，返回端口与它收到的脚本。
    async fn machine(asks: bool, ends: (u32, &'static str)) -> (u16, Arc<Mutex<String>>) {
        let mut seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
        let pair = russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&seed);
        let mut config = server::Config::default();
        config.keys = vec![russh::keys::PrivateKey::from(pair)];
        config.auth_rejection_time = Duration::ZERO;
        let (config, got) = (Arc::new(config), Arc::new(Mutex::new(String::new())));
        let one = Box1 {
            asks,
            ends,
            got: got.clone(),
            command: String::new(),
            input: vec![],
        };
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                let (config, one) = (config.clone(), one.clone());
                tokio::spawn(async move {
                    if let Ok(s) = server::run_stream(config, stream, one).await {
                        let _ = s.await;
                    }
                });
            }
        });
        (port, got)
    }

    fn servers(a: &Argus) -> usize {
        a.world().servers.len()
    }

    /// 由 `flow.rs` 的整条流程调用（它们共用一个库）。`mine` 是集群的主人，`other` 不是。
    pub(crate) async fn by_ssh(a: &Argus, mine: i64, other: i64) {
        let visit = |port: u16, print: &str, more: Value| {
            let mut v = json!({ "host": "127.0.0.1", "port": port, "user": "jian", "fingerprint": print,
                                "password": "door", "sudo": "root" });
            v.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            serde_json::from_value::<Visit>(v).unwrap()
        };
        let before = servers(a);
        let (port, got) = machine(false, (0, "argus-agent is running\n")).await;
        let at = Address {
            host: "127.0.0.1".into(),
            port,
        };
        let (session, print) = knock(&at, false, None).await.unwrap();
        assert!(
            session.is_none() && print.starts_with("SHA256:"),
            "没认过的指纹不往下走"
        );
        let gone = Address {
            host: "127.0.0.1".into(),
            port: 1,
        };
        assert!(matches!(knock(&gone, false, None).await, Err(Failed::Unreachable)));

        for (more, why) in [
            (json!({ "fingerprint": "SHA256:other" }), "changed"),
            (json!({ "password": "guess" }), "login"),
            (json!({ "key": "not a key" }), "key"),
            (json!({ "sudo": "" }), "sudo"),
        ] {
            let e = a.visit(mine, &visit(port, &print, more)).await.unwrap().unwrap_err();
            assert_eq!(e.json()["failed"], why);
        }
        let e = a
            .visit(other, &visit(port, &print, json!({})))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e.json()["failed"], "private", "别的账户不能借面板进内网");
        assert_eq!(servers(a), before, "没装成的不占名额");

        let v = visit(port, &print, json!({ "nginx": true }));
        let made = a.visit(mine, &v).await.unwrap().unwrap();
        assert_eq!(made["name"], "web-1");
        let sent = got.lock().unwrap().clone();
        assert!(sent.starts_with("rm -f \"$0\"\nexport ARGUS_NEW_KEY=") && sent.contains("ARGUS_NGINX=yes"));
        assert!(!sent.contains("door") && sent.contains("\nPANEL='https://api.a.test'\n"));
        assert_eq!(servers(a), before + 1);

        // 只留问答式的服务器；早就登记过的机器只升级，不多出一台
        let (port, _) = machine(
            true,
            (
                0,
                "argus-agent: already on the panel, upgrading\nargus-agent is running\n",
            ),
        )
        .await;
        let at = Address { port, ..at };
        let print = knock(&at, false, None).await.unwrap().1;
        let made = a.visit(mine, &visit(port, &print, json!({}))).await.unwrap().unwrap();
        assert_eq!((&made["id"], servers(a)), (&Value::Null, before + 1));

        let (port, _) = machine(false, (1, "argus-agent: systemd is required\n")).await;
        let print = knock(&Address { port, ..at }, false, None).await.unwrap().1;
        let e = a
            .visit(mine, &visit(port, &print, json!({})))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(e.json()["output"], "argus-agent: systemd is required");
        assert_eq!(servers(a), before + 1);
    }
}
