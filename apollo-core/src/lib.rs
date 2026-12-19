//! Apollo 的领域内核。
//!
//! 这里只有规则，没有世界：不读时钟、不取随机数、不碰网络与磁盘、没有 async。
//! 时间与随机数由外壳作为参数传入，所以每个函数都是确定的。
//! 这份纯粹是刻意的：它让内核可以被性质测试穷举地拷问，将来也可以被可证明的语言重写或验证。
//!
//! 阅读顺序：`values`（词汇）→ `credential`（最重要的聚合）→ `ceremony` → `grant` → `account`。
//! 每条不变量（INV-xx）的自然语言规格在仓库根目录的 spec/apollo.md。

#![forbid(unsafe_code)]

pub mod account;
pub mod ceremony;
pub mod credential;
pub mod grant;
pub mod values;
