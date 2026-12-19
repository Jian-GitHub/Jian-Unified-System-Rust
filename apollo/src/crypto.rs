//! Apollo 的全部密码学：邮箱信封与盲索引、密码哈希、令牌签名。
//!
//! 这里只翻译、不决策：什么时候哈希、哪个令牌该签发，由用例决定。

use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use apollo_core::values::{AuthVersion, Email, Password, PasswordHash, Scope};
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, SaltString};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use hmac::{Hmac, Mac};
use jus_kernel::{AccountId, Timestamp};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

type DecapsulationKey = <MlKem768 as KemCore>::DecapsulationKey;
type EncapsulationKey = <MlKem768 as KemCore>::EncapsulationKey;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct KeyError(&'static str);

/// 32 字节随机数的 URL 安全 Base64（43 个字符），用作挑战标识、一次性码与会话令牌。
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// URL 安全 Base64 转标准 Base64（keygen 用）。
pub fn reencode_standard(url_safe: &str) -> String {
    STANDARD.encode(URL_SAFE_NO_PAD.decode(url_safe).unwrap_or_default())
}

pub fn sha256_hex(raw: &str) -> String {
    Sha256::digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// PKCE S256：BASE64URL(SHA256(verifier))。
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// 恒定时间比较，用于客户端密钥、CSRF 与 PKCE。
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn decode_key(raw: &str, what: &'static str) -> Result<Vec<u8>, KeyError> {
    STANDARD.decode(raw.trim()).map_err(|_| KeyError(what))
}

// ───────────────────────────── 邮箱信封与盲索引（INV-07） ─────────────────────────────

/// 敏感字符串的保险箱。
///
/// 信封格式与 Go 版逐字节一致：`Base64(nonce[12] ‖ ML-KEM-768 密文[1088] ‖ AES-256-GCM 密文)`，
/// AES 密钥为 `SHA-256(共享密钥)`。因此 ETL 可以原样搬运旧密文，无需重新加密。
pub struct Vault {
    public: EncapsulationKey,
    private: DecapsulationKey,
    index_key: Vec<u8>,
}

impl Vault {
    pub fn new(public: &str, private: &str, index_key: &str) -> Result<Self, KeyError> {
        let public_raw = decode_key(public, "email public key")?;
        let private_raw = decode_key(private, "email private key")?;
        let public = EncapsulationKey::from_bytes(
            public_raw
                .as_slice()
                .try_into()
                .map_err(|_| KeyError("email public key"))?,
        );
        let private = DecapsulationKey::from_bytes(
            private_raw
                .as_slice()
                .try_into()
                .map_err(|_| KeyError("email private key"))?,
        );
        if private.encapsulation_key() != &public {
            return Err(KeyError("email key pair mismatch"));
        }
        let index_key = decode_key(index_key, "email index key")?;
        if index_key.len() < 32 {
            return Err(KeyError("email index key must be at least 32 bytes"));
        }
        Ok(Self {
            public,
            private,
            index_key,
        })
    }

    /// 生成一对新的 ML-KEM-768 密钥（Base64），供初始化配置使用。
    pub fn generate() -> (String, String) {
        let (private, public) = MlKem768::generate(&mut OsRng);
        (STANDARD.encode(public.as_bytes()), STANDARD.encode(private.as_bytes()))
    }

    pub fn seal(&self, plain: &str) -> String {
        let (ciphertext, shared) = self
            .public
            .encapsulate(&mut OsRng)
            .expect("ML-KEM encapsulation is infallible");
        let key = Sha256::digest(shared.as_slice());
        let cipher = Aes256Gcm::new_from_slice(&key).expect("32-byte key");
        let mut nonce = [0u8; 12];
        OsRng.fill_bytes(&mut nonce);
        let sealed = cipher
            .encrypt(Nonce::from_slice(&nonce), plain.as_bytes())
            .expect("AES-GCM encryption");
        let mut out = Vec::with_capacity(12 + ciphertext.len() + sealed.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        out.extend_from_slice(&sealed);
        STANDARD.encode(out)
    }

    pub fn open(&self, envelope: &str) -> Option<String> {
        const NONCE: usize = 12;
        const KEM: usize = 1088;
        let raw = STANDARD
            .decode(envelope)
            .ok()
            .filter(|r| envelope.len() <= 8192 && r.len() >= NONCE + KEM + 16)?;
        let ciphertext = raw[NONCE..NONCE + KEM].try_into().ok()?;
        let shared = self.private.decapsulate(ciphertext).ok()?;
        let key = Sha256::digest(shared.as_slice());
        let cipher = Aes256Gcm::new_from_slice(&key).ok()?;
        let plain = cipher
            .decrypt(Nonce::from_slice(&raw[..NONCE]), &raw[NONCE + KEM..])
            .ok()?;
        String::from_utf8(plain).ok()
    }

    pub fn seal_email(&self, email: &Email) -> String {
        self.seal(email.expose())
    }

    pub fn open_email(&self, envelope: &str) -> Option<Email> {
        self.open(envelope).and_then(|s| Email::parse(&s).ok())
    }

    /// 带服务端密钥的盲索引：拿到数据库而没有密钥的人无法枚举邮箱。
    pub fn index(&self, plain: &str) -> Vec<u8> {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&self.index_key).expect("HMAC accepts any key length");
        mac.update(plain.as_bytes());
        mac.finalize().into_bytes().to_vec()
    }
}

// ───────────────────────────── 密码（INV-08） ─────────────────────────────

pub struct Passwords {
    /// 账户不存在时也做一次同样代价的验证，让“不存在”和“密码错误”耗时一致（FR-02）。
    decoy: PasswordHash,
}

impl Passwords {
    pub fn new() -> Self {
        let decoy = Password::parse("Decoy-password-1".into()).expect("decoy satisfies policy");
        let mut passwords = Self {
            decoy: PasswordHash::parse("$argon2id$").expect("prefix"),
        };
        passwords.decoy = passwords.hash(&decoy);
        passwords
    }

    pub fn hash(&self, password: &Password) -> PasswordHash {
        let salt = SaltString::generate(&mut OsRng);
        let phc = Argon2::default()
            .hash_password(password.expose().as_bytes(), &salt)
            .expect("argon2 hashing");
        PasswordHash::parse(&phc.to_string()).expect("argon2id PHC string")
    }

    /// 验证明文是否匹配。明文不经过策略校验：旧密码可能是在旧策略下设置的。
    pub fn verify(&self, plain: &str, hash: Option<&PasswordHash>) -> bool {
        let Some(hash) = hash else {
            let _ = self.verify(plain, Some(&self.decoy.clone()));
            return false;
        };
        if plain.is_empty() || plain.len() > 1024 {
            return false;
        }
        match hash {
            PasswordHash::Argon2id(phc) => argon2::PasswordHash::new(phc)
                .map(|parsed| Argon2::default().verify_password(plain.as_bytes(), &parsed).is_ok())
                .unwrap_or(false),
            PasswordHash::LegacyBcrypt(phc) => plain.len() <= 72 && bcrypt::verify(plain, phc).unwrap_or(false),
        }
    }
}

impl Default for Passwords {
    fn default() -> Self {
        Self::new()
    }
}

// ───────────────────────────── 令牌（EdDSA JWT） ─────────────────────────────

/// 账户令牌的声明。`id` 与 `authVersion` 的名字与 Go 版一致，前端无需改动。
#[derive(Serialize, Deserialize)]
pub struct AccountClaims {
    pub id: u64,
    #[serde(rename = "authVersion")]
    pub auth_version: u64,
    pub iat: i64,
    pub exp: i64,
    pub typ: String,
}

/// 子系统令牌的声明。`tokenId` 指向 apollo.grant_token，用于在线吊销检查。
#[derive(Serialize, Deserialize)]
pub struct GrantClaims {
    pub id: u64,
    #[serde(rename = "tokenId")]
    pub token_id: u64,
    pub scope: u8,
    pub iat: i64,
    pub exp: i64,
    pub typ: String,
}

pub struct Tokens {
    current: SigningKey,
    /// 轮换宽限期内的上一把公钥：只验不签。
    previous: Option<VerifyingKey>,
    account_ttl: Duration,
}

impl Tokens {
    /// `seed` 与 `previous` 都是 Base64 编码的 32 字节 Ed25519 种子。
    pub fn new(seed: &str, previous: Option<&str>, account_ttl: Duration) -> Result<Self, KeyError> {
        let key = |raw: &str| -> Result<SigningKey, KeyError> {
            let bytes: [u8; 32] = decode_key(raw, "signing key")?
                .try_into()
                .map_err(|_| KeyError("signing key must be 32 bytes"))?;
            Ok(SigningKey::from_bytes(&bytes))
        };
        let previous = previous.map(|p| key(p).map(|k| k.verifying_key())).transpose()?;
        Ok(Self {
            current: key(seed)?,
            previous,
            account_ttl,
        })
    }

    pub fn generate_seed() -> String {
        STANDARD.encode(SigningKey::generate(&mut OsRng).to_bytes())
    }

    fn kid(key: &VerifyingKey) -> String {
        URL_SAFE_NO_PAD.encode(&Sha256::digest(key.as_bytes())[..8])
    }

    fn sign<T: Serialize>(&self, claims: &T) -> String {
        let header = json!({ "alg": "EdDSA", "typ": "JWT", "kid": Self::kid(&self.current.verifying_key()) });
        let head = URL_SAFE_NO_PAD.encode(header.to_string());
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"));
        let input = format!("{head}.{body}");
        let signature = URL_SAFE_NO_PAD.encode(self.current.sign(input.as_bytes()).to_bytes());
        format!("{input}.{signature}")
    }

    fn verify<T: for<'de> Deserialize<'de>>(&self, token: &str) -> Option<T> {
        let mut parts = token.split('.');
        let (head, body, signature) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() || token.len() > 4096 {
            return None;
        }
        let header: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(head).ok()?).ok()?;
        if header["alg"] != "EdDSA" {
            return None;
        }
        let signature = ed25519_dalek::Signature::from_slice(&URL_SAFE_NO_PAD.decode(signature).ok()?).ok()?;
        let input = format!("{head}.{body}");
        let current = self.current.verifying_key();
        let accepted = [Some(current), self.previous]
            .into_iter()
            .flatten()
            .any(|key| key.verify(input.as_bytes(), &signature).is_ok());
        if !accepted {
            return None;
        }
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body).ok()?).ok()
    }

    pub fn issue_account(&self, account: AccountId, version: AuthVersion, now: Timestamp) -> String {
        let iat = now.unix_millis() / 1000;
        self.sign(&AccountClaims {
            id: account.get(),
            auth_version: version.get(),
            iat,
            exp: iat + self.account_ttl.as_secs() as i64,
            typ: "account".into(),
        })
    }

    /// 验签并检查到期；认证版本由调用者对照数据库核对。
    pub fn verify_account(&self, token: &str, now: Timestamp) -> Option<(AccountId, AuthVersion)> {
        let claims: AccountClaims = self.verify(token)?;
        let fresh = claims.typ == "account" && claims.exp > now.unix_millis() / 1000;
        fresh.then_some(())?;
        Some((AccountId::new(claims.id)?, AuthVersion::new(claims.auth_version)))
    }

    pub fn issue_grant(
        &self,
        account: AccountId,
        grant_id: u64,
        scope: Scope,
        issued: Timestamp,
        expires: Timestamp,
    ) -> String {
        self.sign(&GrantClaims {
            id: account.get(),
            token_id: grant_id,
            scope: scope.bits(),
            iat: issued.unix_millis() / 1000,
            exp: expires.unix_millis() / 1000,
            typ: "grant".into(),
        })
    }

    pub fn verify_grant(&self, token: &str) -> Option<GrantClaims> {
        self.verify::<GrantClaims>(token).filter(|c| c.typ == "grant")
    }

    /// RFC 8037 OKP 公钥集，子系统用它离线验签。
    pub fn jwks(&self) -> serde_json::Value {
        let keys: Vec<_> = [Some(self.current.verifying_key()), self.previous]
            .into_iter()
            .flatten()
            .map(|k| json!({ "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA", "kid": Self::kid(&k), "x": URL_SAFE_NO_PAD.encode(k.as_bytes()) }))
            .collect();
        json!({ "keys": keys })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn vault() -> Vault {
        let (public, private) = Vault::generate();
        Vault::new(&public, &private, &STANDARD.encode([7u8; 32])).unwrap()
    }

    #[test]
    fn envelope_round_trips_and_differs_each_time() {
        let v = vault();
        let a = v.seal("jian@example.com");
        let b = v.seal("jian@example.com");
        assert_ne!(a, b, "每次封装使用新的 KEM 密文与 nonce");
        assert_eq!(v.open(&a).as_deref(), Some("jian@example.com"));
        assert_eq!(v.index("jian@example.com"), v.index("jian@example.com"));
        assert_ne!(v.index("jian@example.com"), v.index("Jian@example.com"));
    }

    #[test]
    fn tampered_envelope_is_rejected() {
        let v = vault();
        let mut raw = STANDARD.decode(v.seal("a@b.co")).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        assert_eq!(v.open(&STANDARD.encode(raw)), None);
    }

    #[test]
    fn passwords_verify_both_algorithms() {
        let p = Passwords::new();
        let password = Password::parse("Correct-horse-1".into()).unwrap();
        let hash = p.hash(&password);
        assert!(p.verify("Correct-horse-1", Some(&hash)));
        assert!(!p.verify("Correct-horse-2", Some(&hash)));
        let legacy = PasswordHash::parse(&bcrypt::hash("Old-pass-1", 4).unwrap()).unwrap();
        assert!(p.verify("Old-pass-1", Some(&legacy)));
        assert!(!p.verify("anything", None));
    }

    #[test]
    fn tokens_verify_and_rotate() {
        let old_seed = Tokens::generate_seed();
        let old = Tokens::new(&old_seed, None, Duration::from_secs(3600)).unwrap();
        let now = Timestamp::from_unix_millis(1_700_000_000_000);
        let id = AccountId::new(9_007_199_254_740_993).unwrap();
        let token = old.issue_account(id, AuthVersion::new(3), now);
        assert_eq!(old.verify_account(&token, now), Some((id, AuthVersion::new(3))));

        let rotated = Tokens::new(&Tokens::generate_seed(), Some(&old_seed), Duration::from_secs(3600)).unwrap();
        assert!(
            rotated.verify_account(&token, now).is_some(),
            "旧密钥在宽限期内只验不签"
        );
        assert_eq!(rotated.jwks()["keys"].as_array().unwrap().len(), 2);

        let later = Timestamp::from_unix_millis(now.unix_millis() + 3_601_000);
        assert!(old.verify_account(&token, later).is_none(), "过期令牌被拒绝");
        assert!(old.verify_grant(&token).is_none(), "账户令牌不能冒充子系统令牌");
        let forged = format!("{}x", &token[..token.len() - 1]);
        assert!(old.verify_account(&forged, now).is_none());
    }
}
