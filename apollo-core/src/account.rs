//! Account：账户资料与联系方式。
//!
//! 资料修改没有审计价值，所以它是普通的状态存储聚合：外壳加载、调用方法、保存。
//! 登录方式不在这里，它们属于 CredentialSet；登录邮箱也不在这里，它是账户的查找键，
//! 由外壳以“密文 + 盲索引”保存（INV-07）。

use std::num::NonZeroU64;

use jus_kernel::AccountId;
use thiserror::Error;

use crate::values::{Birthday, Email, Invalid, Language, PersonName, Region};

/// 头像地址：通常来自 GitHub / Google。只限制长度，内容由前端作为 URL 使用。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Avatar(String);

impl Avatar {
    pub fn parse(raw: &str) -> Result<Self, Invalid> {
        let ok = !raw.is_empty() && raw.len() <= 2048 && raw == raw.trim();
        if ok {
            Ok(Self(raw.to_owned()))
        } else {
            Err(Invalid("avatar"))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// 电话号码与其地区。规则沿用 Go 版：可选的 “+”，随后是数字、空格、括号与连字符，共 3 到 32 个字符。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phone {
    number: String,
    region: String,
}

impl Phone {
    pub fn parse(number: &str, region: &str) -> Result<Self, Invalid> {
        let digits = number.strip_prefix('+').unwrap_or(number);
        let number_ok = digits.starts_with(|c: char| c.is_ascii_digit())
            && (3..=32).contains(&digits.len())
            && digits.chars().all(|c| c.is_ascii_digit() || " ()-".contains(c));
        if !number_ok {
            return Err(Invalid("phone"));
        }
        let region_ok = !region.is_empty() && region.len() <= 16 && region == region.trim();
        if !region_ok {
            return Err(Invalid("phone region"));
        }
        Ok(Self {
            number: number.to_owned(),
            region: region.to_owned(),
        })
    }

    pub fn number(&self) -> &str {
        &self.number
    }

    pub fn region(&self) -> &str {
        &self.region
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactValue {
    Email(Email),
    Phone(Phone),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ContactId(NonZeroU64);

impl ContactId {
    pub fn new(raw: u64) -> Option<Self> {
        NonZeroU64::new(raw).map(Self)
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub id: ContactId,
    pub value: ContactValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum AccountError {
    #[error("contact already exists")]
    DuplicateContact,
    #[error("too many contacts")]
    TooManyContacts,
    #[error("contact not found")]
    ContactNotFound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    id: AccountId,
    name: Option<PersonName>,
    avatar: Option<Avatar>,
    birthday: Birthday,
    region: Region,
    language: Language,
    notification_email: Option<Email>,
    contacts: Vec<Contact>,
}

impl Account {
    /// 联系方式的上限。Go 版没有上限；无界列表是滥用的入口，新设计补上。
    pub const MAX_CONTACTS: usize = 20;

    /// 新账户只知道三件事：它是谁、从哪里来、说什么语言。其余资料由用户之后补全。
    pub fn open(id: AccountId, region: Region, language: Language) -> Self {
        Self {
            id,
            name: None,
            avatar: None,
            birthday: Birthday::Unknown,
            region,
            language,
            notification_email: None,
            contacts: Vec::new(),
        }
    }

    /// 从存储重建。字段各自已是合法的值对象；联系方式的去重与上限在这里再核对一次。
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        id: AccountId,
        name: Option<PersonName>,
        avatar: Option<Avatar>,
        birthday: Birthday,
        region: Region,
        language: Language,
        notification_email: Option<Email>,
        contacts: Vec<Contact>,
    ) -> Result<Self, AccountError> {
        let mut account = Self::open(id, region, language);
        account.name = name;
        account.avatar = avatar;
        account.birthday = birthday;
        account.notification_email = notification_email;
        for contact in contacts {
            account.add_contact(contact)?;
        }
        Ok(account)
    }

    pub fn rename(&mut self, name: PersonName) {
        self.name = Some(name);
    }

    pub fn set_avatar(&mut self, avatar: Option<Avatar>) {
        self.avatar = avatar;
    }

    pub fn set_birthday(&mut self, birthday: Birthday) {
        self.birthday = birthday;
    }

    /// 只改界面语言；国家与地区在注册时确定，当前界面不允许修改。
    pub fn set_language(&mut self, language: Language) {
        self.language = language;
    }

    pub fn set_notification_email(&mut self, email: Option<Email>) {
        self.notification_email = email;
    }

    /// 同一个值（同类型、同内容）只能出现一次，与 Go 版的唯一索引一致。
    pub fn add_contact(&mut self, contact: Contact) -> Result<(), AccountError> {
        if self
            .contacts
            .iter()
            .any(|c| c.value == contact.value || c.id == contact.id)
        {
            return Err(AccountError::DuplicateContact);
        }
        if self.contacts.len() >= Self::MAX_CONTACTS {
            return Err(AccountError::TooManyContacts);
        }
        self.contacts.push(contact);
        Ok(())
    }

    pub fn remove_contact(&mut self, id: ContactId) -> Result<Contact, AccountError> {
        let index = self
            .contacts
            .iter()
            .position(|c| c.id == id)
            .ok_or(AccountError::ContactNotFound)?;
        Ok(self.contacts.remove(index))
    }

    pub fn id(&self) -> AccountId {
        self.id
    }
    pub fn name(&self) -> Option<&PersonName> {
        self.name.as_ref()
    }
    pub fn avatar(&self) -> Option<&Avatar> {
        self.avatar.as_ref()
    }
    pub fn birthday(&self) -> Birthday {
        self.birthday
    }
    pub fn region(&self) -> Region {
        self.region
    }
    pub fn language(&self) -> &Language {
        &self.language
    }
    pub fn notification_email(&self) -> Option<&Email> {
        self.notification_email.as_ref()
    }
    pub fn contacts(&self) -> &[Contact] {
        &self.contacts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn account() -> Account {
        Account::open(
            AccountId::new(1).unwrap(),
            Region::Unknown,
            Language::parse("zh-CN").unwrap(),
        )
    }

    fn contact(id: u64, n: u8) -> Contact {
        let value = if n.is_multiple_of(2) {
            ContactValue::Email(Email::parse(&format!("c{n}@example.com")).unwrap())
        } else {
            ContactValue::Phone(Phone::parse(&format!("+64 21 000 {n:03}"), "NZ").unwrap())
        };
        Contact {
            id: ContactId::new(id).unwrap(),
            value,
        }
    }

    #[test]
    fn phone_rules_follow_go() {
        assert!(Phone::parse("+64 (21) 123-4567", "NZ").is_ok());
        assert!(Phone::parse("12", "NZ").is_err());
        assert!(Phone::parse("+abc", "NZ").is_err());
        assert!(Phone::parse("021 123", "").is_err());
    }

    #[test]
    fn removing_returns_the_contact() {
        let mut a = account();
        a.add_contact(contact(1, 2)).unwrap();
        assert_eq!(a.remove_contact(ContactId::new(1).unwrap()), Ok(contact(1, 2)));
        assert_eq!(
            a.remove_contact(ContactId::new(1).unwrap()),
            Err(AccountError::ContactNotFound)
        );
    }

    proptest! {
        /// 任意增删序列之后：联系方式没有重复的值或 id，数量不超过上限。
        #[test]
        fn contacts_stay_unique_and_bounded(ops in prop::collection::vec((any::<bool>(), 1u64..40, 0u8..30), 0..120)) {
            let mut a = account();
            for (add, id, n) in ops {
                if add {
                    let _ = a.add_contact(contact(id, n));
                } else {
                    let _ = a.remove_contact(ContactId::new(id).unwrap());
                }
                let cs = a.contacts();
                prop_assert!(cs.len() <= Account::MAX_CONTACTS);
                for (i, x) in cs.iter().enumerate() {
                    for y in &cs[i + 1..] {
                        prop_assert!(x.id != y.id && x.value != y.value);
                    }
                }
            }
        }
    }
}
