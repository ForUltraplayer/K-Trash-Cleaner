//! @file build.rs
//! @brief Windows 실행 파일 아이콘 리소스 임베드 빌드 스크립트

fn main() {
    println!("cargo:rerun-if-changed=assets/ktc.rc");
    println!("cargo:rerun-if-changed=assets/ktc.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resource::compile_for("assets/ktc.rc", ["ktc"], embed_resource::NONE)
            .manifest_required()
            .unwrap();
    }
}
