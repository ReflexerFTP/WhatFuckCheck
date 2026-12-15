//! Passive checks only. No JVM attach, agent, process memory access or audit policy changes.
mod retained;
use crate::engine::Item;
use crate::engine::{cancelled, Report};
use regex::Regex;
use std::{
    fs,
    io::Read,
    path::Path,
    sync::{atomic::AtomicBool, LazyLock},
};

struct Target {
    index: usize,
    path: String,
}
fn canonical(s: &str) -> String {
    s.trim().trim_matches('"').replace('/', "\\").to_lowercase()
}
fn targets(r: &Report) -> Vec<Target> {
    let mut out = vec![];
    for (index, i) in r.items.iter().enumerate() {
        if !i.hits.iter().any(|h| h.category == "file" && h.level == 3) {
            continue;
        }
        let path = if r.standalone {
            std::path::PathBuf::from(&i.path)
        } else if i.kind == "external" {
            let Some(user) = std::env::var_os("USERPROFILE") else {
                continue;
            };
            Path::new(&user).join(&i.path)
        } else {
            Path::new(&r.root).join(&i.path)
        };
        out.push(Target {
            index,
            path: canonical(&path.to_string_lossy()),
        })
    }
    out
}

#[cfg(windows)]
#[link(name = "ntdll")]
extern "system" {
    fn RtlGetCompressionWorkSpaceSize(format: u16, buffer: *mut u32, fragment: *mut u32) -> i32;
    fn RtlDecompressBufferEx(
        format: u16,
        out: *mut u8,
        len: u32,
        input: *const u8,
        input_len: u32,
        actual: *mut u32,
        workspace: *mut u8,
    ) -> i32;
}
fn dword(data: &[u8], i: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(i..i + 4)?.try_into().ok()?) as usize)
}
fn decode(data: Vec<u8>) -> Option<Vec<u8>> {
    if data.get(4..8) == Some(b"SCCA") {
        return Some(data);
    }
    #[cfg(windows)]
    {
        if !data.starts_with(b"MAM\x04") {
            return None;
        }
        let n = dword(&data, 4)?;
        if !(120..=16 * 1024 * 1024).contains(&n) {
            return None;
        }
        let input = data.get(8..)?;
        let mut result = vec![0u8; n];
        let (mut actual, mut a, mut b) = (0u32, 0u32, 0u32);
        // The OS routine requires a workspace and writes at most the supplied output length.
        if unsafe { RtlGetCompressionWorkSpaceSize(4, &mut a, &mut b) } < 0
            || a.max(b) > 32 * 1024 * 1024
        {
            return None;
        }
        let mut tmp = vec![0u8; a.max(b).max(4096) as usize];
        if unsafe {
            RtlDecompressBufferEx(
                4,
                result.as_mut_ptr(),
                n as u32,
                input.as_ptr(),
                input.len() as u32,
                &mut actual,
                tmp.as_mut_ptr(),
            )
        } < 0
            || actual as usize != n
        {
            return None;
        }
        return Some(result);
    }
    #[cfg(not(windows))]
    {
        None
    }
}
fn pf_strings(data: &[u8]) -> Option<Vec<String>> {
    if data.get(4..8)? != b"SCCA" || !matches!(dword(data, 0)?, 23 | 26 | 30 | 31) {
        return None;
    }
    let begin = dword(data, 100)?;
    let size = dword(data, 104)?;
    let raw = data.get(begin..begin.checked_add(size)?)?;
    if size % 2 != 0 || size == 0 {
        return None;
    }
    let words: Vec<_> = raw
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect();
    Some(
        words
            .split(|c| *c == 0)
            .filter(|s| s.len() > 4)
            .map(String::from_utf16_lossy)
            .filter(|s| s.to_ascii_lowercase().ends_with(".jar"))
            .map(|s| canonical(&s))
            .collect(),
    )
}
fn pf_ref(reference: &str, target: &str) -> bool {
    if reference == target {
        return true;
    }
    if !reference.starts_with("\\volume{") {
        return false;
    }
    let Some((_, rel)) = reference.split_once('}') else {
        return false;
    };
    target
        .get(2..)
        .is_some_and(|s| s.starts_with('\\') && s == rel)
}
fn prefetch(root: &Path, r: &mut Report, known: &[Target], stop: &AtomicBool) -> String {
    let Ok(dir) = fs::read_dir(root) else {
        return "Prefetch недоступен".into();
    };
    let mut read = 0;
    let mut skipped = 0;
    for entry in dir.flatten() {
        if cancelled(stop) {
            break;
        }
        let name = entry.file_name().to_string_lossy().to_ascii_uppercase();
        if !(name.starts_with("JAVA.EXE-") || name.starts_with("JAVAW.EXE-"))
            || !name.ends_with(".PF")
        {
            continue;
        }
        let mut data = vec![];
        if crate::discovery::linked(&entry.path())
            || fs::File::open(entry.path())
                .and_then(|f| f.take(16 * 1024 * 1024).read_to_end(&mut data))
                .is_err()
        {
            skipped += 1;
            continue;
        }
        let Some(strings) = decode(data).and_then(|b| pf_strings(&b)) else {
            skipped += 1;
            continue;
        };
        read += 1;
        for t in known {
            if strings.iter().any(|s| pf_ref(s, &t.path)) {
                r.items[t.index].signal("access",2,format!("Java обращалась к этому пути · {name}. Версия файла в момент обращения неизвестна."),None)
            }
        }
    }
    if skipped > 0 {
        format!("Prefetch · {read}, пропущено {skipped}")
    } else {
        format!("Prefetch · {read}")
    }
}

static JAR_ARG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|\s)-jar\s+(?:"([^"]+\.jar)"|([^\s"]+\.jar)(?:\s|$))"#).unwrap()
});
fn command_match(cmd: &str, path: &str) -> bool {
    let Some(c) = JAR_ARG.captures(cmd) else {
        return false;
    };
    c.get(1)
        .or_else(|| c.get(2))
        .is_some_and(|m| canonical(m.as_str()) == path)
}
fn field<'a>(xml: &'a str, key: &str) -> Option<&'a str> {
    let (_, after) = xml.split_once(key)?;
    Some(after.split_once("</Data>")?.0)
}
fn launch(xml: &str, sysmon: bool, r: &mut Report, known: &[Target]) -> bool {
    let image = field(
        xml,
        if sysmon {
            "Name='Image'>"
        } else {
            "Name='NewProcessName'>"
        },
    )
    .unwrap_or_default();
    let exe = image.rsplit('\\').next().unwrap_or("");
    if !exe.eq_ignore_ascii_case("java.exe") && !exe.eq_ignore_ascii_case("javaw.exe") {
        return false;
    }
    let cmd = field(xml, "Name='CommandLine'>").unwrap_or_default();
    if cmd.is_empty() || cmd == "-" {
        return false;
    }
    let command = cmd.replace("&quot;", "\"").replace("&amp;", "&");
    let stamp = xml
        .split_once("SystemTime='")
        .and_then(|(_, tail)| tail.get(..19))
        .filter(|s| s.chars().all(|c| c.is_ascii_digit() || "T-:".contains(c)))
        .unwrap_or("");
    for t in known {
        if command_match(&command, &t.path) {
            let source = if sysmon { "Sysmon 1" } else { "Windows 4688" };
            r.items[t.index].signal("launch",3,format!("Запуск java -jar по этому пути · {stamp} UTC · {source}. Подключение к игре не установлено."),None);
        }
    }
    true
}
#[cfg(windows)]
mod events {
    use super::*;
    #[link(name = "wevtapi")]
    extern "system" {
        fn EvtQuery(session: isize, path: *const u16, query: *const u16, flags: u32) -> isize;
        fn EvtNext(
            handle: isize,
            n: u32,
            events: *mut isize,
            timeout: u32,
            flags: u32,
            count: *mut u32,
        ) -> i32;
        fn EvtRender(
            ctx: isize,
            event: isize,
            flags: u32,
            size: u32,
            buf: *mut std::ffi::c_void,
            used: *mut u32,
            count: *mut u32,
        ) -> i32;
        fn EvtClose(handle: isize) -> i32;
    }
    struct Owned(isize);
    impl Drop for Owned {
        fn drop(&mut self) {
            unsafe {
                EvtClose(self.0);
            }
        }
    }
    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }
    pub(super) fn read(
        sysmon: bool,
        query_text: &str,
        stop: &AtomicBool,
        mut consume: impl FnMut(&str),
    ) -> Option<(usize, usize)> {
        let channel = wide(if sysmon {
            "Microsoft-Windows-Sysmon/Operational"
        } else {
            "Security"
        });
        let q = wide(query_text);
        // Existing records, newest first. No subscriptions or changes to audit policy.
        let query = unsafe { EvtQuery(0, channel.as_ptr(), q.as_ptr(), 1 | 512) };
        if query == 0 {
            return None;
        }
        let query = Owned(query);
        let mut count = 0;
        let mut skipped = 0;
        let mut buf = vec![0u16; 65536];
        while count < 5000 && !cancelled(stop) {
            let mut events = [0isize; 10];
            let mut got = 0u32;
            if unsafe { EvtNext(query.0, 10, events.as_mut_ptr(), 500, 0, &mut got) } == 0 {
                if std::io::Error::last_os_error().raw_os_error() != Some(259) {
                    skipped += 1;
                }
                break;
            }
            if got == 0 {
                break;
            }
            for h in events.into_iter().take(got as usize) {
                let event = Owned(h);
                count += 1;
                let (mut used, mut props) = (0u32, 0u32);
                if unsafe {
                    EvtRender(
                        0,
                        event.0,
                        1,
                        (buf.len() * 2) as u32,
                        buf.as_mut_ptr().cast(),
                        &mut used,
                        &mut props,
                    )
                } != 0
                    && used as usize <= buf.len() * 2
                {
                    let xml = String::from_utf16_lossy(&buf[..used as usize / 2]);
                    consume(&xml);
                } else {
                    skipped += 1;
                }
            }
        }
        Some((count, skipped))
    }
}
pub fn inspect(r: &mut Report, stop: &AtomicBool) {
    let known = targets(r);
    if !known.is_empty() {
        if let Some(dir) = std::env::var_os("SystemRoot") {
            let info = prefetch(&Path::new(&dir).join("Prefetch"), r, &known, stop);
            r.trace_status.push(info)
        }
    } else if r.standalone {
        return;
    }
    #[cfg(windows)]
    {
        let mut past = retained::Evidence::default();
        let scoped = !r.standalone;
        let mut deleted = false;
        if scoped {
            match events::read(true, "*[System[(EventID=23 or EventID=26)]]", stop, |xml| {
                past.deletion(xml)
            }) {
                Some((n, missed)) => {
                    deleted = past.has_deletions();
                    r.trace_status.push(format!("Sysmon · удалений {n}"));
                    if missed > 0 || n >= 5000 {
                        r.warnings.push("Журнал удалений прочитан частично".into())
                    }
                }
                None => r
                    .trace_status
                    .push("Sysmon · журнал удалений недоступен".into()),
            }
        }
        for sysmon in [false, true] {
            if cancelled(stop) {
                return;
            }
            let label = if sysmon { "Sysmon" } else { "4688" };
            let query = if !sysmon {
                "*[System[EventID=4688]]"
            } else if deleted {
                "*[System[(EventID=1 or EventID=8)]]"
            } else {
                "*[System[EventID=1]]"
            };
            let mut java = 0;
            let info = match events::read(sysmon, query, stop, |xml| {
                if scoped {
                    past.process(xml, sysmon, &r.root)
                }
                if launch(xml, sysmon, r, &known) {
                    java += 1;
                }
            }) {
                Some((n, missed)) => {
                    if missed > 0 || n >= 5000 {
                        r.warnings
                            .push(format!("{label} · проверены не все события"))
                    }
                    format!("{label} · {n} событий, Java с аргументами · {java}")
                }
                None => format!("{label} недоступен"),
            };
            r.trace_status.push(info);
        }
        past.append(r);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn java_launch_requires_full_path() {
        let p = r"c:\users\test\downloads\demo.jar";
        assert!(command_match(
            r#""C:\jdk\javaw.exe" -jar "C:\Users\Test\Downloads\demo.jar""#,
            p
        ));
        assert!(!command_match(r#"java -jar C:\other\demo.jar"#, p));
        assert!(!command_match(
            r#"java -cp C:\Users\Test\Downloads\demo.jar Sample"#,
            p
        ));
        assert!(pf_ref(r"\volume{abc}\users\test\downloads\demo.jar", p));
        assert!(!pf_ref(r"\volume{abc}\users\other\downloads\demo.jar", p));
    }
    #[test]
    fn event_does_not_store_arguments() {
        let mut r = Report::default();
        r.items.push(Item::default());
        let k = [Target {
            index: 0,
            path: r"c:\demo.jar".into(),
        }];
        let xml = r#"<TimeCreated SystemTime='2026-01-02T03:04:05.000Z'/><Data Name='NewProcessName'>C:\jdk\javaw.exe</Data><Data Name='CommandLine'>javaw -jar "C:\demo.jar" private_arg</Data>"#;
        assert!(launch(xml, false, &mut r, &k));
        assert_eq!(r.items[0].hits[0].category, "launch");
        assert!(!serde_json::to_string(&r).unwrap().contains("private_arg"));
    }
}
