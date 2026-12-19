//! CredentialSet：一个账户“怎样证明自己是自己”的全部事实。
//!
//! 这是 Apollo 唯一事件溯源的聚合。内核只给出两个纯函数：
//! [`decide`] 看当前状态与命令，产生一个事件或拒绝；[`evolve`] 把事件折叠进状态。
//! 外壳负责加载事件、调用 decide、在同一事务中追加事件并更新投影。
//!
//! 守护的不变量：INV-01（至少一种登录方式）、INV-02（签名计数前进）、
//! INV-04（每个提供方至多一个身份）、INV-06（认证版本使旧会话失效）。

use std::collections::BTreeMap;

use thiserror::Error;

use crate::values::{
    AuthVersion, CounterRegression, CredentialId, ExternalSubject, Label, PasskeyMaterial, PasswordHash, Provider,
    SignCount,
};

/// “旧密码已经验证通过”的凭据。零大小，只说明一件事已经发生。
///
/// 内核不调用哈希函数，却能在类型上要求这一步：没有它，就构造不出需要它的命令。
/// 只应由外壳的密码哈希适配器在验证成功后创建。
#[derive(Debug)]
pub struct PasswordVerified(());

impl PasswordVerified {
    pub fn by_hasher() -> Self {
        Self(())
    }
}

/// 用户输入了“DELETE”的证明。删除账户不可逆，所以确认必须是一个值，而不是一个 bool。
#[derive(Debug)]
pub struct DeletionConfirmed(());

impl DeletionConfirmed {
    pub fn parse(typed: &str) -> Option<Self> {
        (typed == "DELETE").then_some(Self(()))
    }
}

/// WebAuthn 适配器验证成功后交给内核的 Passkey。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedPasskey {
    pub id: CredentialId,
    pub material: PasskeyMaterial,
    pub sign_count: SignCount,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyState {
    pub name: Label,
    pub material: PasskeyMaterial,
    pub sign_count: SignCount,
}

/// 开户时使用的第一种登录方式。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignInMethod {
    Password(PasswordHash),
    Passkey {
        passkey: VerifiedPasskey,
        name: Label,
    },
    Identity {
        provider: Provider,
        subject: ExternalSubject,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Status {
    /// 流中还没有任何事件。
    #[default]
    Unopened,
    Open,
    /// 账户已删除。终态：之后的一切命令都被拒绝。
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct CredentialSet {
    status: Status,
    auth_version: AuthVersion,
    password: Option<PasswordHash>,
    passkeys: BTreeMap<CredentialId, PasskeyState>,
    identities: BTreeMap<Provider, ExternalSubject>,
}

impl CredentialSet {
    /// 从头折叠一串事件。ETL 生成的“创世事件”也走这条路。
    pub fn replay<'a>(events: impl IntoIterator<Item = &'a CredentialEvent>) -> Self {
        events.into_iter().fold(Self::default(), evolve)
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn auth_version(&self) -> AuthVersion {
        self.auth_version
    }

    pub fn password(&self) -> Option<&PasswordHash> {
        self.password.as_ref()
    }

    pub fn passkeys(&self) -> &BTreeMap<CredentialId, PasskeyState> {
        &self.passkeys
    }

    pub fn identities(&self) -> &BTreeMap<Provider, ExternalSubject> {
        &self.identities
    }

    /// 当前可用的登录方式数量。INV-01 说的就是它：账户开着时，它永远不为零。
    pub fn method_count(&self) -> usize {
        usize::from(self.password.is_some()) + self.passkeys.len() + self.identities.len()
    }

    /// 一个在 `issued_under` 版本下签发的会话或令牌，现在是否仍然有效（INV-06）。
    pub fn accepts(&self, issued_under: AuthVersion) -> bool {
        self.status == Status::Open && issued_under == self.auth_version
    }

    /// 修改密码或删除账户前，若已设密码，必须先验证旧密码。
    fn check_old_password(&self, proof: Option<&PasswordVerified>) -> Result<(), CredentialError> {
        match (&self.password, proof) {
            (Some(_), None) => Err(CredentialError::PasswordNotVerified),
            _ => Ok(()),
        }
    }

    /// INV-01 的唯一判断点：移除一种方式之后，还剩不剩。
    fn ensure_not_last(&self) -> Result<(), CredentialError> {
        if self.method_count() > 1 {
            Ok(())
        } else {
            Err(CredentialError::LastCredential)
        }
    }
}

#[derive(Debug)]
pub enum CredentialCommand {
    Open(SignInMethod),
    /// 设置或修改密码。若账户已有密码，`old` 必须存在。
    ChangePassword {
        old: Option<PasswordVerified>,
        new: PasswordHash,
        sign_out_everywhere: bool,
    },
    /// 旧 bcrypt 哈希在登录成功后透明升级为 Argon2id，不影响任何会话。
    RehashPassword {
        new: PasswordHash,
    },
    RegisterPasskey {
        passkey: VerifiedPasskey,
        name: Label,
    },
    RecordAssertion {
        id: CredentialId,
        sign_count: u32,
    },
    /// 删除或解绑时，用户可以选择是否同时让其他设备退出（INV-06）。
    RemovePasskey {
        id: CredentialId,
        sign_out_everywhere: bool,
    },
    LinkIdentity {
        provider: Provider,
        subject: ExternalSubject,
    },
    UnlinkIdentity {
        provider: Provider,
        sign_out_everywhere: bool,
    },
    RevokeAllSessions,
    Close {
        old: Option<PasswordVerified>,
        confirmed: DeletionConfirmed,
    },
}

/// 已经发生的事实。事件一旦写入就永不改写；结构变化靠 schema_version 与 upcaster。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CredentialEvent {
    Opened(SignInMethod),
    PasswordChanged {
        hash: PasswordHash,
        sign_out_everywhere: bool,
    },
    PasswordRehashed {
        hash: PasswordHash,
    },
    PasskeyRegistered {
        id: CredentialId,
        name: Label,
        material: PasskeyMaterial,
        sign_count: SignCount,
    },
    PasskeyAsserted {
        id: CredentialId,
        sign_count: SignCount,
    },
    PasskeyRemoved {
        id: CredentialId,
        sign_out_everywhere: bool,
    },
    IdentityLinked {
        provider: Provider,
        subject: ExternalSubject,
    },
    IdentityUnlinked {
        provider: Provider,
        sign_out_everywhere: bool,
    },
    SessionsRevoked,
    Closed,
}

impl CredentialEvent {
    /// 这个事件是否让此前签发的全部会话与令牌失效（INV-06）。
    /// 改密、删除 Passkey、解绑身份由用户选择是否“让其他设备退出”；全局登出与删除账户总是失效。
    /// 版本前进后，外壳为发起操作的当前设备重新签发令牌，所以“其他设备”退出，当前设备不掉线。
    pub fn bumps_auth_version(&self) -> bool {
        match self {
            Self::PasswordChanged {
                sign_out_everywhere, ..
            }
            | Self::PasskeyRemoved {
                sign_out_everywhere, ..
            }
            | Self::IdentityUnlinked {
                sign_out_everywhere, ..
            } => *sign_out_everywhere,
            Self::SessionsRevoked | Self::Closed => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CredentialError {
    #[error("account is not open")]
    NotOpen,
    #[error("account is already open")]
    AlreadyOpen,
    #[error("the current password must be verified first")]
    PasswordNotVerified,
    #[error("new passwords must be hashed with Argon2id")]
    LegacyHash,
    #[error("only a legacy bcrypt hash can be rehashed")]
    NothingToRehash,
    #[error("cannot remove the last sign-in method")]
    LastCredential,
    #[error("passkey is already registered")]
    PasskeyExists,
    #[error("passkey not found")]
    PasskeyNotFound,
    #[error(transparent)]
    CounterRegression(#[from] CounterRegression),
    #[error("a {} identity is already linked", .0.as_str())]
    ProviderLinked(Provider),
    #[error("no {} identity is linked", .0.as_str())]
    ProviderNotLinked(Provider),
}

/// 根据当前状态判断一条命令：接受则给出它产生的事件，否则说明为什么拒绝。纯函数。
pub fn decide(state: &CredentialSet, cmd: CredentialCommand) -> Result<CredentialEvent, CredentialError> {
    use CredentialCommand as C;
    use CredentialError as E;
    use CredentialEvent as Ev;

    match (state.status, cmd) {
        (Status::Unopened, C::Open(method)) => {
            if let SignInMethod::Password(hash) = &method {
                reject_legacy(hash)?;
            }
            Ok(Ev::Opened(method))
        }
        (Status::Unopened | Status::Closed, _) => Err(E::NotOpen),
        (Status::Open, cmd) => decide_open(state, cmd),
    }
}

fn decide_open(state: &CredentialSet, cmd: CredentialCommand) -> Result<CredentialEvent, CredentialError> {
    use CredentialCommand as C;
    use CredentialError as E;
    use CredentialEvent as Ev;

    match cmd {
        C::Open(_) => Err(E::AlreadyOpen),
        C::ChangePassword {
            old,
            new,
            sign_out_everywhere,
        } => {
            state.check_old_password(old.as_ref())?;
            reject_legacy(&new)?;
            Ok(Ev::PasswordChanged {
                hash: new,
                sign_out_everywhere,
            })
        }
        C::RehashPassword { new } => match state.password {
            Some(PasswordHash::LegacyBcrypt(_)) => {
                reject_legacy(&new)?;
                Ok(Ev::PasswordRehashed { hash: new })
            }
            _ => Err(E::NothingToRehash),
        },
        C::RegisterPasskey { passkey, name } => {
            if state.passkeys.contains_key(&passkey.id) {
                return Err(E::PasskeyExists);
            }
            let VerifiedPasskey {
                id,
                material,
                sign_count,
            } = passkey;
            Ok(Ev::PasskeyRegistered {
                id,
                name,
                material,
                sign_count,
            })
        }
        C::RecordAssertion { id, sign_count } => {
            let current = state.passkeys.get(&id).ok_or(E::PasskeyNotFound)?;
            let sign_count = current.sign_count.advance(sign_count)?;
            Ok(Ev::PasskeyAsserted { id, sign_count })
        }
        C::RemovePasskey {
            id,
            sign_out_everywhere,
        } => {
            if !state.passkeys.contains_key(&id) {
                return Err(E::PasskeyNotFound);
            }
            state.ensure_not_last()?;
            Ok(Ev::PasskeyRemoved {
                id,
                sign_out_everywhere,
            })
        }
        C::LinkIdentity { provider, subject } => {
            if state.identities.contains_key(&provider) {
                return Err(E::ProviderLinked(provider));
            }
            Ok(Ev::IdentityLinked { provider, subject })
        }
        C::UnlinkIdentity {
            provider,
            sign_out_everywhere,
        } => {
            if !state.identities.contains_key(&provider) {
                return Err(E::ProviderNotLinked(provider));
            }
            state.ensure_not_last()?;
            Ok(Ev::IdentityUnlinked {
                provider,
                sign_out_everywhere,
            })
        }
        C::RevokeAllSessions => Ok(Ev::SessionsRevoked),
        C::Close { old, confirmed: _ } => {
            state.check_old_password(old.as_ref())?;
            Ok(Ev::Closed)
        }
    }
}

fn reject_legacy(hash: &PasswordHash) -> Result<(), CredentialError> {
    if hash.is_legacy() {
        Err(CredentialError::LegacyHash)
    } else {
        Ok(())
    }
}

/// 把一个事件折叠进状态。事件是已经发生的事实，所以 evolve 是全函数：它从不失败。
pub fn evolve(mut state: CredentialSet, event: &CredentialEvent) -> CredentialSet {
    use CredentialEvent as Ev;

    if event.bumps_auth_version() {
        state.auth_version = state.auth_version.next();
    }
    match event {
        Ev::Opened(method) => {
            state.status = Status::Open;
            match method.clone() {
                SignInMethod::Password(hash) => state.password = Some(hash),
                SignInMethod::Passkey { passkey, name } => {
                    let VerifiedPasskey {
                        id,
                        material,
                        sign_count,
                    } = passkey;
                    state.passkeys.insert(
                        id,
                        PasskeyState {
                            name,
                            material,
                            sign_count,
                        },
                    );
                }
                SignInMethod::Identity { provider, subject } => {
                    state.identities.insert(provider, subject);
                }
            }
        }
        Ev::PasswordChanged { hash, .. } | Ev::PasswordRehashed { hash } => state.password = Some(hash.clone()),
        Ev::PasskeyRegistered {
            id,
            name,
            material,
            sign_count,
        } => {
            let passkey = PasskeyState {
                name: name.clone(),
                material: material.clone(),
                sign_count: *sign_count,
            };
            state.passkeys.insert(id.clone(), passkey);
        }
        Ev::PasskeyAsserted { id, sign_count } => {
            if let Some(passkey) = state.passkeys.get_mut(id) {
                passkey.sign_count = *sign_count;
            }
        }
        Ev::PasskeyRemoved { id, .. } => {
            state.passkeys.remove(id);
        }
        Ev::IdentityLinked { provider, subject } => {
            state.identities.insert(*provider, subject.clone());
        }
        Ev::IdentityUnlinked { provider, .. } => {
            state.identities.remove(provider);
        }
        Ev::SessionsRevoked => {}
        Ev::Closed => state.status = Status::Closed,
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn argon(tag: u8) -> PasswordHash {
        PasswordHash::parse(&format!("$argon2id$v=19${tag}")).unwrap()
    }

    fn bcrypt() -> PasswordHash {
        PasswordHash::parse("$2a$10$legacy").unwrap()
    }

    fn passkey(id: u8, count: u32) -> VerifiedPasskey {
        VerifiedPasskey {
            id: CredentialId::new(vec![id]).unwrap(),
            material: PasskeyMaterial(vec![id; 4]),
            sign_count: SignCount::new(count),
        }
    }

    fn label() -> Label {
        Label::parse("MacBook").unwrap()
    }

    fn subject(s: &str) -> ExternalSubject {
        ExternalSubject::parse(s).unwrap()
    }

    /// 给定历史事件，当执行命令，则得到什么。
    fn given(history: &[CredentialEvent], cmd: CredentialCommand) -> Result<CredentialEvent, CredentialError> {
        decide(&CredentialSet::replay(history), cmd)
    }

    #[test]
    fn last_method_cannot_be_removed() {
        let opened = CredentialEvent::Opened(SignInMethod::Passkey {
            passkey: passkey(1, 0),
            name: label(),
        });
        let cmd = CredentialCommand::RemovePasskey {
            id: CredentialId::new(vec![1]).unwrap(),
            sign_out_everywhere: false,
        };
        assert_eq!(given(&[opened], cmd), Err(CredentialError::LastCredential));
    }

    #[test]
    fn second_method_makes_the_first_removable() {
        let history = [
            CredentialEvent::Opened(SignInMethod::Identity {
                provider: Provider::GitHub,
                subject: subject("42"),
            }),
            CredentialEvent::IdentityLinked {
                provider: Provider::Google,
                subject: subject("g-1"),
            },
        ];
        let cmd = CredentialCommand::UnlinkIdentity {
            provider: Provider::GitHub,
            sign_out_everywhere: true,
        };
        let event = given(&history, cmd).unwrap();
        assert_eq!(
            event,
            CredentialEvent::IdentityUnlinked {
                provider: Provider::GitHub,
                sign_out_everywhere: true,
            }
        );
        let before = CredentialSet::replay(&history);
        let after = evolve(before.clone(), &event);
        assert!(
            !after.accepts(before.auth_version()),
            "选择了登出其他设备，旧会话必须失效"
        );
    }

    #[test]
    fn changing_an_existing_password_requires_proof() {
        let history = [CredentialEvent::Opened(SignInMethod::Password(argon(1)))];
        let without = CredentialCommand::ChangePassword {
            old: None,
            new: argon(2),
            sign_out_everywhere: false,
        };
        assert_eq!(given(&history, without), Err(CredentialError::PasswordNotVerified));

        let with = CredentialCommand::ChangePassword {
            old: Some(PasswordVerified::by_hasher()),
            new: argon(2),
            sign_out_everywhere: true,
        };
        assert!(given(&history, with).is_ok());
    }

    #[test]
    fn first_password_needs_no_proof() {
        let history = [CredentialEvent::Opened(SignInMethod::Identity {
            provider: Provider::Google,
            subject: subject("g"),
        })];
        let cmd = CredentialCommand::ChangePassword {
            old: None,
            new: argon(1),
            sign_out_everywhere: false,
        };
        assert!(given(&history, cmd).is_ok());
    }

    #[test]
    fn legacy_bcrypt_is_upgraded_once() {
        let history = [CredentialEvent::Opened(SignInMethod::Password(bcrypt()))];
        let upgrade = given(&history, CredentialCommand::RehashPassword { new: argon(1) }).unwrap();
        assert_eq!(upgrade, CredentialEvent::PasswordRehashed { hash: argon(1) });
        assert!(!upgrade.bumps_auth_version(), "升级哈希不应让用户掉线");

        let after = [history[0].clone(), upgrade];
        let again = given(&after, CredentialCommand::RehashPassword { new: argon(2) });
        assert_eq!(again, Err(CredentialError::NothingToRehash));
    }

    #[test]
    fn new_passwords_are_never_bcrypt() {
        let cmd = CredentialCommand::Open(SignInMethod::Password(bcrypt()));
        assert_eq!(given(&[], cmd), Err(CredentialError::LegacyHash));
    }

    #[test]
    fn deletion_needs_the_literal_word() {
        assert!(DeletionConfirmed::parse("DELETE").is_some());
        assert!(DeletionConfirmed::parse("delete").is_none());
    }

    // ───────── 性质测试：在任意命令序列下，不变量始终成立 ─────────

    /// 命令的“种子”。范围刻意很小（两个 Passkey、两个提供方），好让冲突频繁发生。
    #[derive(Clone, Debug)]
    enum Seed {
        Open(u8),
        ChangePassword { proof: bool, sign_out: bool },
        Rehash,
        Register(u8, u32),
        Assert(u8, u32),
        Remove(u8, bool),
        Link(bool, u8),
        Unlink(bool, bool),
        Revoke,
        Close(bool),
    }

    fn seed() -> impl Strategy<Value = Seed> {
        prop_oneof![
            (0u8..4).prop_map(Seed::Open),
            (any::<bool>(), any::<bool>()).prop_map(|(proof, sign_out)| Seed::ChangePassword { proof, sign_out }),
            Just(Seed::Rehash),
            (0u8..2, 0u32..5).prop_map(|(i, c)| Seed::Register(i, c)),
            (0u8..2, 0u32..5).prop_map(|(i, c)| Seed::Assert(i, c)),
            (0u8..2, any::<bool>()).prop_map(|(i, s)| Seed::Remove(i, s)),
            (any::<bool>(), 0u8..3).prop_map(|(g, s)| Seed::Link(g, s)),
            (any::<bool>(), any::<bool>()).prop_map(|(g, s)| Seed::Unlink(g, s)),
            Just(Seed::Revoke),
            any::<bool>().prop_map(Seed::Close),
        ]
    }

    fn provider(google: bool) -> Provider {
        if google { Provider::Google } else { Provider::GitHub }
    }

    fn command(seed: Seed) -> CredentialCommand {
        use CredentialCommand as C;
        let proof = |p: bool| p.then(PasswordVerified::by_hasher);
        match seed {
            Seed::Open(0) => C::Open(SignInMethod::Password(argon(0))),
            Seed::Open(1) => C::Open(SignInMethod::Password(bcrypt())),
            Seed::Open(2) => C::Open(SignInMethod::Passkey {
                passkey: passkey(0, 0),
                name: label(),
            }),
            Seed::Open(_) => C::Open(SignInMethod::Identity {
                provider: Provider::GitHub,
                subject: subject("s0"),
            }),
            Seed::ChangePassword { proof: p, sign_out } => C::ChangePassword {
                old: proof(p),
                new: argon(9),
                sign_out_everywhere: sign_out,
            },
            Seed::Rehash => C::RehashPassword { new: argon(7) },
            Seed::Register(i, c) => C::RegisterPasskey {
                passkey: passkey(i, c),
                name: label(),
            },
            Seed::Assert(i, c) => C::RecordAssertion {
                id: CredentialId::new(vec![i]).unwrap(),
                sign_count: c,
            },
            Seed::Remove(i, sign_out) => C::RemovePasskey {
                id: CredentialId::new(vec![i]).unwrap(),
                sign_out_everywhere: sign_out,
            },
            Seed::Link(g, s) => C::LinkIdentity {
                provider: provider(g),
                subject: subject(&format!("s{s}")),
            },
            Seed::Unlink(g, sign_out) => C::UnlinkIdentity {
                provider: provider(g),
                sign_out_everywhere: sign_out,
            },
            Seed::Revoke => C::RevokeAllSessions,
            Seed::Close(p) => C::Close {
                old: proof(p),
                confirmed: DeletionConfirmed::parse("DELETE").unwrap(),
            },
        }
    }

    /// 依次执行命令，被拒绝的跳过；返回每一步的 (之前的状态, 被接受的事件)。
    fn run(seeds: Vec<Seed>) -> (Vec<(CredentialSet, CredentialEvent)>, CredentialSet) {
        let mut state = CredentialSet::default();
        let mut steps = Vec::new();
        for s in seeds {
            if let Ok(event) = decide(&state, command(s)) {
                let next = evolve(state.clone(), &event);
                steps.push((state, event));
                state = next;
            }
        }
        (steps, state)
    }

    fn seeds() -> impl Strategy<Value = Vec<Seed>> {
        prop::collection::vec(seed(), 0..60)
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// INV-01：账户开着的每一刻，至少有一种登录方式。
        #[test]
        fn inv01_open_account_always_has_a_method(seeds in seeds()) {
            let (steps, last) = run(seeds);
            for state in steps.iter().map(|(s, _)| s).chain([&last]) {
                if state.status() == Status::Open {
                    prop_assert!(state.method_count() >= 1);
                }
            }
        }

        /// INV-01 的边界：开户只发生一次，删除之后一切命令都被拒绝。
        #[test]
        fn inv01_lifecycle_is_one_way(seeds in seeds(), after in seeds()) {
            let (steps, state) = run(seeds);
            let opened = steps.iter().filter(|(_, e)| matches!(e, CredentialEvent::Opened(_))).count();
            prop_assert!(opened <= 1);
            if state.status() == Status::Closed {
                for s in after {
                    prop_assert_eq!(decide(&state, command(s)), Err(CredentialError::NotOpen));
                }
            }
        }

        /// INV-02：任何一个 Passkey 的签名计数在事件流中只前进（双零除外严格递增）。
        #[test]
        fn inv02_passkey_counts_never_regress(seeds in seeds()) {
            let (steps, _) = run(seeds);
            for (before, event) in &steps {
                if let CredentialEvent::PasskeyAsserted { id, sign_count } = event {
                    let previous = before.passkeys()[id].sign_count;
                    prop_assert!(*sign_count > previous || (previous.get() == 0 && sign_count.get() == 0));
                }
            }
        }

        /// INV-04：同一提供方在两次 Linked 之间必有一次 Unlinked；状态中每个提供方至多一个身份。
        #[test]
        fn inv04_one_identity_per_provider(seeds in seeds()) {
            let (steps, _) = run(seeds);
            for (before, event) in &steps {
                if let CredentialEvent::IdentityLinked { provider, .. } = event {
                    prop_assert!(!before.identities().contains_key(provider));
                }
            }
        }

        /// INV-06：认证版本从不后退；它前进，当且仅当事件要求旧会话失效；之后旧版本不再被接受。
        #[test]
        fn inv06_auth_version_invalidates_old_sessions(seeds in seeds()) {
            let (steps, last) = run(seeds);
            let states: Vec<&CredentialSet> = steps.iter().map(|(s, _)| s).skip(1).chain([&last]).collect();
            for ((before, event), after) in steps.iter().zip(states) {
                prop_assert!(after.auth_version() >= before.auth_version());
                let bumped = after.auth_version() > before.auth_version();
                prop_assert_eq!(bumped, event.bumps_auth_version());
                if bumped {
                    prop_assert!(!after.accepts(before.auth_version()));
                }
            }
        }

        /// 决定性：同一串事件无论重放多少次，都得到同一个状态（事件溯源的根基）。
        #[test]
        fn replay_is_deterministic(seeds in seeds()) {
            let (steps, last) = run(seeds);
            let events: Vec<CredentialEvent> = steps.into_iter().map(|(_, e)| e).collect();
            prop_assert_eq!(CredentialSet::replay(&events), last.clone());
            prop_assert_eq!(CredentialSet::replay(&events), CredentialSet::replay(&events));
        }
    }
}
