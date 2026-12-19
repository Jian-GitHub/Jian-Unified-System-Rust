//! JUS 的组合根：读配置、装配所有上下文、在同一进程里启动 HTTP 与 gRPC。
//!
//! M0 阶段还没有可装配的外壳，这里只确认整个 workspace 能链接成一个二进制。

fn main() {
    println!("jus-server {} (M0: apollo-core only)", env!("CARGO_PKG_VERSION"));
    let _ = apollo::core::values::Scope::JQUANTUM;
}
