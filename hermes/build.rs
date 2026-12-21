// sqlx::migrate! 把 migrations/ 编进二进制；新加一个迁移文件不会让 cargo 自己重编，这里告诉它盯着目录。
fn main() {
    println!("cargo:rerun-if-changed=../migrations");
}
