fn main() {
    println!("cargo:rerun-if-changed=jfr/WfcRead.java");
    println!("cargo:rerun-if-changed=../ui");
    println!("cargo:rerun-if-changed=icons/icon.ico");
    let out = std::env::var_os("OUT_DIR").unwrap();
    let status = std::process::Command::new("javac")
        .args(["--release", "21", "-encoding", "UTF-8", "-d"])
        .arg(out)
        .arg("jfr/WfcRead.java")
        .status()
        .expect("JDK 21 required for the JFR reader");
    assert!(status.success());
    tauri_build::build()
}
