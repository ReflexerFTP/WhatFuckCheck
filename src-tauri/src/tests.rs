use super::*;
use engine::{scan, Report};
use std::io::{Cursor, Write};
use tempfile::{tempdir, TempDir};
fn fixture() -> TempDir {
    let d = tempdir().unwrap();
    for name in ["logs/older", "crash-reports", "mods", "config/sub"] {
        fs::create_dir_all(d.path().join(name)).unwrap()
    }
    d
}
fn run(d: &TempDir) -> Report {
    scan(
        d.path(),
        d.path(),
        false,
        &AtomicBool::new(false),
        |_, _, _| {},
    )
}
fn zip(entries: Vec<(&str, &[u8])>) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(vec![]));
    for (name, data) in entries {
        w.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        w.write_all(data).unwrap()
    }
    w.finish().unwrap().into_inner()
}
#[test]
fn archive_and_crash() {
    let d = fixture();
    let p = d.path();
    assert!(discovery::looks_like(p));
    let mut gz = flate2::write::GzEncoder::new(vec![], flate2::Compression::fast());
    gz.write_all(b"[20:00:00] INFO\n[18:01:00] logs cleared\n")
        .unwrap();
    fs::write(p.join("logs/older/test.log.gz"), gz.finish().unwrap()).unwrap();
    fs::write(
        p.join("logs/backup.zip"),
        zip(vec![("older.log", b"line\n[removed]\n")]),
    )
    .unwrap();
    fs::write(p.join("config/sub/game.json"), "{\"killAura\":false}").unwrap();
    fs::write(
        p.join("crash-reports/crash.txt"),
        "Description: Crash\nCaused by: java.lang.OutOfMemoryError: Java heap space",
    )
    .unwrap();
    fs::write(p.join("logs/latest.log"), "[23:59:51] ok\n[00:00:02] ok\n").unwrap();
    let r = run(&d);
    assert_eq!(r.items.len(), 5);
    let get = |name: &str| r.items.iter().find(|f| f.path.ends_with(name)).unwrap();
    assert_eq!(get("latest.log").level, 0);
    assert_eq!(get("test.log.gz").hits.len(), 2);
    assert_eq!(get("test.log.gz").hits[0].line, Some(2));
    assert_eq!(get("backup.zip").level, 2);
    assert_eq!(get("game.json").level, 1);
    assert_eq!(get("crash.txt").description, "java.lang.OutOfMemoryError");
    assert!(get("crash.txt")
        .hits
        .iter()
        .any(|h| h.message.contains("память")));
}
#[test]
fn snapshot_change() {
    let d = fixture();
    let p = d.path();
    for name in ["a", "b", "c", "d"] {
        fs::write(p.join("logs").join(name), "aa\nbb\ncc\n").unwrap()
    }
    let r = run(&d);
    fs::write(
        engine::snapshot_path(p, &r.root),
        serde_json::to_vec(&r.snapshot).unwrap(),
    )
    .unwrap();
    fs::write(p.join("logs/a"), "aa\ncc\n").unwrap();
    fs::write(p.join("logs/b"), "aa\nbb\ncc\ndd\n").unwrap();
    fs::write(p.join("logs/c"), "aa\nbx\ncc\n").unwrap();
    fs::remove_file(p.join("logs/d")).unwrap();
    let r = run(&d);
    let get = |name: &str| {
        &r.items
            .iter()
            .find(|f| f.path.ends_with(name))
            .unwrap()
            .hits[0]
    };
    assert!(get("/a").message.contains("блок из 1"));
    assert_eq!(get("/a").line, Some(2));
    assert!(get("/b").message.contains("добавлено"));
    assert_eq!(get("/c").line, Some(2));
    assert!(get("/d").message.contains("не найден"));
}
#[test]
fn nested_jar() {
    let d = fixture();
    let lib = zip(vec![
        ("a.class", b"\xca\xfe\xba\xbeKillAura TriggerBot"),
        ("b.dll", b"test"),
    ]);
    let jar = zip(vec![
        ("fabric.mod.json", br#"{"id":"test","version":"1"}"#),
        ("libs/nested.jar", &lib),
    ]);
    fs::write(d.path().join("mods/example.jar"), jar).unwrap();
    let r = run(&d);
    let i = &r.items[0];
    assert_eq!(i.classes, 1);
    assert_eq!(i.level, 3);
    assert_eq!(i.description, "test 1");
    assert!(i
        .hits
        .iter()
        .any(|h| h.message.contains("nested.jar") && h.message.contains("a.class")));
    assert!(i.hits.iter().any(|h| h.message.contains("b.dll")));
}
#[test]
fn damaged_and_hidden() {
    let d = fixture();
    let p = d.path();
    fs::write(p.join("mods/broken.jar"), b"xx").unwrap();
    fs::write(p.join("logs/a.log.gz"), b"xx").unwrap();
    fs::write(p.join("logs/utf.log"), "abc\u{202e}def\n\0\n").unwrap();
    let r = run(&d);
    assert_eq!(r.items.iter().filter(|i| i.partial).count(), 2);
    assert!(r.items.iter().all(|i| i.level == 2));
}
#[test]
fn stop_requested() {
    let d = fixture();
    assert!(
        scan(
            d.path(),
            d.path(),
            false,
            &AtomicBool::new(true),
            |_, _, _| {}
        )
        .stopped
    )
}
#[test]
#[ignore = "requires JDK 17+"]
fn compiled_class() {
    let d = fixture();
    let p = d.path();
    let methods = (0..100)
        .map(|i| {
            format!(
                "int {}{}(){{return {i};}}",
                (b'a' + (i / 10) as u8) as char,
                i % 10
            )
        })
        .collect::<String>();
    fs::write(p.join("Demo.java"),format!("public class Demo {{ {methods} public String title(int i) {{return \"sample \" + i;}} }}")).unwrap();
    let status = std::process::Command::new("javac")
        .current_dir(p)
        .arg("Demo.java")
        .status()
        .unwrap();
    assert!(status.success());
    let class = fs::read(p.join("Demo.class")).unwrap();
    let data = zip(vec![
        ("Demo.class", &class),
        ("fabric.mod.json", br#"{"id":"demo","version":"1"}"#),
    ]);
    fs::write(p.join("mods/sample.jar"), data).unwrap();
    let r = run(&d);
    assert!(!r.items[0].partial);
    assert!(r.items[0]
        .hits
        .iter()
        .any(|h| h.message.contains("обфускация имён")));
}
#[test]
fn config_and_full_text() {
    let d = fixture();
    let p = d.path();
    fs::write(p.join("config/sub/game.json"), "{\"killAura\":true,}").unwrap();
    let mut text = "[01:00:00] standard log\n".repeat(20000);
    text.push_str("[01:00:01] logs cleared\n");
    fs::write(p.join("logs/old.log"), text).unwrap();
    let r = run(&d);
    let c = r.items.iter().find(|f| f.kind == "config").unwrap();
    assert!(c.hits.iter().any(|h| h.message.contains("значение true")));
    assert!(c.hits.iter().any(|h| h.message.contains("JSON")));
    let l = r.items.iter().find(|f| f.kind == "logs").unwrap();
    assert_eq!(l.hits[0].line, Some(20001));
}
#[test]
#[ignore = "uses Modrinth with public reference data only"]
fn modrinth() {
    let c = reqwest::blocking::Client::builder()
        .user_agent("WhatFuckCheck/1.0 (github.com/ReflexerFTP/WhatFuckCheck)")
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .unwrap();
    let data: serde_json::Value = c
        .get("https://api.modrinth.com/v2/project/sodium/version?featured=true")
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .unwrap();
    let hash = data[0]["files"][0]["hashes"]["sha512"].as_str().unwrap();
    let mut r = Report::default();
    for h in [hash.into(), "0".repeat(128)] {
        r.items.push(engine::Item {
            hash: h,
            origin: "Не запрашивалось".into(),
            ..Default::default()
        })
    }
    archive::lookup(&mut r, &AtomicBool::new(false));
    assert!(
        r.items[0].origin.starts_with("Modrinth •"),
        "{:?}",
        r.warnings
    );
    assert!(r.items[1].origin.starts_with("Нет точного"));
}
