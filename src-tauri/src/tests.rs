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
    fs::create_dir(p.join("resourcepacks")).unwrap();
    fs::create_dir(p.join("saves")).unwrap();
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
fn first_check_without_jar_or_history() {
    let d = fixture();
    let lines = ["f", "n", "l", "g"]
        .iter()
        .map(|c| format!("Event: 24.801 Thread 0x12 Unloading class 0x001 'net/java/{c}'\n"))
        .collect::<String>();
    fs::write(d.path().join("hs_err_pid100.log"), lines).unwrap();
    let report = run(&d);
    assert!(report
        .items
        .iter()
        .any(|i| i.kind == "crash" && i.hits.iter().any(|h| h.category == "past_classes")));
    assert!(report.history.is_empty());
}
#[test]
#[ignore = "read existing local Windows event channels without a JAR"]
fn windows_without_file() {
    let mut r = Report::default();
    let stop = AtomicBool::new(false);
    crate::traces::inspect(&mut r, &stop);
    println!("Available channels: {:?}", r.trace_status);
    assert!(r.trace_status.iter().any(|s| s.starts_with("4688")));
    assert!(r.trace_status.iter().any(|s| s.starts_with("Sysmon")));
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
#[test]
fn server_filter() {
    let t = fixture();
    let p = t.path();
    assert!(!discovery::looks_like(p));
    fs::write(p.join("options.txt"), "").unwrap();
    assert!(discovery::looks_like(p));
    for name in [
        "server.properties",
        "eula.txt",
        "paper.yml",
        "bukkit.yml",
        "server.jar",
    ] {
        fs::write(p.join(name), "").unwrap();
        assert!(!discovery::looks_like(p));
        fs::remove_file(p.join(name)).unwrap();
    }
    let empty = p.join(".minecraft");
    fs::create_dir_all(empty.join("javaDownloads")).unwrap();
    assert!(!discovery::looks_like(&empty));
}
#[test]
fn distinguish_chat_agent_and_runtime() {
    let t = fixture();
    let p = t.path();
    fs::write(p.join("logs/chat.log"),"[System] [CHAT] Doomsday loaded, X-ray, Xray\n[CHAT] Nursultan injected successfully\n\"Attach Listener\" daemon prio=5\n").unwrap();
    fs::write(p.join("launcher_log.txt"),"WARNING: A Java agent has been loaded dynamically\n[main/INFO]: Dooms\u{200b}day initialized\n[main/INFO]: - meteor-client 0.6.1\n[main/INFO]: TriggerBot enabled\n").unwrap();
    fs::write(p.join("logs/error.log"), "Failed to load Doomsday\n").unwrap();
    let r = run(&t);
    let get = |name: &str| r.items.iter().find(|f| f.path.ends_with(name)).unwrap();
    assert_eq!(get("chat.log").level, 1);
    assert_eq!(
        get("chat.log")
            .hits
            .iter()
            .filter(|h| h.category == "chat")
            .count(),
        3
    );
    assert_eq!(get("error.log").level, 1);
    let item = get("launcher_log.txt");
    assert_eq!(item.level, 3);
    assert_eq!(
        item.hits.iter().filter(|h| h.category == "runtime").count(),
        2
    );
    assert!(item
        .hits
        .iter()
        .any(|h| h.category == "agent" && h.line == Some(1)));
    assert!(item
        .hits
        .iter()
        .any(|h| h.category == "feature" && h.line == Some(4)));
}
#[test]
fn history_retains_events_not_chat() {
    let t = fixture();
    let p = t.path();
    let path = p.join("logs/old.log");
    fs::write(&path, "[CHAT] TriggerBot enabled\nDoomsday unloaded\n").unwrap();
    let mut r = run(&t);
    engine::enrich(
        &mut r,
        p,
        false,
        true,
        false,
        &AtomicBool::new(false),
        |_, _, _| {},
    );
    assert!(r.history.is_empty());
    fs::remove_file(&path).unwrap();
    let mut next = run(&t);
    engine::enrich(
        &mut next,
        p,
        false,
        true,
        false,
        &AtomicBool::new(false),
        |_, _, _| {},
    );
    assert_eq!(next.history.len(), 1);
    assert!(next.items.is_empty());
}
#[test]
fn staff_strings_and_aliases() {
    let t = fixture();
    let data = zip(vec![
        ("assets/en.json", b"X-ray Xray"),
        ("fabric.mod.json", br#"{"id":"rxgui","version":"1"}"#),
    ]);
    fs::write(t.path().join("mods/example.jar"), data).unwrap();
    let r = run(&t);
    assert_eq!(r.items[0].level, 1);
    assert_eq!(
        r.items[0]
            .hits
            .iter()
            .filter(|h| h.category == "mention")
            .count(),
        1
    );
}
#[test]
#[ignore = "optional local samples from environment variables"]
fn local_samples() {
    if std::env::var_os("WFC_SAMPLE").is_none() {
        eprintln!("Local samples not configured");
        return;
    }
    let stop = AtomicBool::new(false);
    let dd = PathBuf::from(std::env::var("WFC_SAMPLE").unwrap());
    let rx = PathBuf::from(std::env::var("WFC_STAFF").unwrap());
    let a = engine::inspect_external(&dd, &stop);
    for h in &a.hits {
        println!("DD {}: {}", h.level, h.message)
    }
    assert_eq!(a.level, 3);

    assert!(a
        .hits
        .iter()
        .any(|h| h.category == "file" && h.message.contains("SHA-512")));
    let b = engine::inspect_external(&rx, &stop);
    for h in &b.hits {
        println!("RxStaff level {}: {}", h.level, h.message)
    }
    assert_eq!(b.hash, detection::RX_STAFF);
    assert!(b.level <= 1);
    let t = fixture();
    let mut copy = fs::read(&dd).unwrap();
    copy.extend(b"extra");
    fs::write(t.path().join("mods/other.jar"), copy).unwrap();
    let rep = run(&t);

    if let Ok(game) = std::env::var("WFC_GAME") {
        let mut r = scan(
            std::path::Path::new(&game),
            t.path(),
            false,
            &stop,
            |_, _, _| {},
        );
        engine::enrich(&mut r, t.path(), true, false, true, &stop, |_, _, _| {});
        println!("Trace status {:?}", r.trace_status);
        for i in &r.items {
            if i.level >= 2 && (i.kind == "mods" || i.kind == "logs" || i.kind == "config") {
                println!(
                    "{} : {:?}",
                    i.path,
                    i.hits
                        .iter()
                        .filter(|h| h.level >= 2)
                        .map(|h| &h.message)
                        .take(4)
                        .collect::<Vec<_>>()
                )
            }
        }
        assert!(r
            .items
            .iter()
            .any(|i| i.kind == "external" && i.hits.iter().any(|h| h.category == "file")));
        for kind in ["mods", "logs", "config", "crash", "external"] {
            let s: Vec<_> = r.items.iter().filter(|i| i.kind == kind).collect();
            println!(
                "{kind} n={} review={} partial={} cases={:?}",
                s.len(),
                s.iter().filter(|i| i.level >= 2).count(),
                s.iter().filter(|i| i.partial).count(),
                ["chat", "agent", "runtime", "feature", "file"].map(|cat| s
                    .iter()
                    .filter(|i| i.hits.iter().any(|h| h.category == cat))
                    .count())
            )
        }
    }
    assert!(!a.partial);
    assert!(a.classes >= 12);
    assert!(rep.items[0]
        .hits
        .iter()
        .any(|h| h.category == "file" && h.message.contains("SHA-256")));
}
#[test]
fn config_comments_and_binary_cache() {
    let d = fixture();
    let p = d.path();
    fs::write(
        p.join("config/voice.properties"),
        "# freecam enabled\nfreecam_mode=CAMERA\n# killaura=true\n",
    )
    .unwrap();
    fs::write(p.join("mods/cache.bin"), [0, 0, 1, 2, 3, 0, 0]).unwrap();
    fs::write(p.join("logs/repeated.log"),"[12:00:00] repeat\n[11:00:00] repeat\n[11:00:01] Doomsday initialized\n[11:00:02] Doomsday initialized\n").unwrap();
    let r = run(&d);
    assert!(r
        .items
        .iter()
        .filter(|i| i.kind != "logs")
        .all(|i| i.level <= 1));
    let l = r.items.iter().find(|i| i.kind == "logs").unwrap();
    assert!(l.hits.iter().any(|h| h.line == Some(2)));
    assert!(l.hits.iter().any(|h| h.positions == [3, 4]));
}
#[test]
fn unload_after_injection() {
    let d = fixture();
    let p = d.path();
    fs::write(
        p.join("logs/previous.log"),
        "Doomsday successfully injected\nDoomsday detached\n[CHAT] Doomsday attached\n",
    )
    .unwrap();
    let mut r = run(&d);
    assert!(r.items[0]
        .hits
        .iter()
        .any(|h| h.category == "attach" && h.line == Some(1)));
    assert!(r.items[0]
        .hits
        .iter()
        .any(|h| h.category == "detach" && h.line == Some(2)));
    assert!(r.items[0]
        .hits
        .iter()
        .any(|h| h.category == "chat" && h.line == Some(3)));
    engine::enrich(
        &mut r,
        p,
        false,
        true,
        false,
        &AtomicBool::new(false),
        |_, _, _| {},
    );
    fs::remove_file(p.join("logs/previous.log")).unwrap();
    let mut after = run(&d);
    engine::enrich(
        &mut after,
        p,
        false,
        true,
        false,
        &AtomicBool::new(false),
        |_, _, _| {},
    );
    assert_eq!(after.history.len(), 2);
}
