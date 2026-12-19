//! Apollo 的外壳：用例编排、HTTP（axum）与 gRPC（tonic）入口、Postgres 与密码学适配。
//!
//! M0 只有内核；外壳从 M1 开始按功能逐个文件落地（account、passkey、oauth、grant、sso、
//! store、crypto、ports、error），每个功能的用例与两种入口写在同一个文件里。

pub use apollo_core as core;
