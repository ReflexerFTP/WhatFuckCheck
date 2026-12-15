//! Correlate existing Windows records. Never retain full command lines or unrelated paths.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const SHA256: &str = "b7face8f799b9b8c97a5a3367447fa8ecc9d6e36fdfb917826846d44bbc78b31";
static GAME_DIR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|\s)--gameDir(?:=|\s+)(?:"([^"]+)"|([^\s"]+))"#).unwrap()
});
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^doomsday(?:[-_. ]?client)?(?:[-_. ]v?[0-9][0-9.]*)?\.jar$").unwrap()
});
fn dated(xml: &str) -> Option<&str> {
    let s = xml.split_once("SystemTime='")?.1.get(..19)?;
    (s.bytes().enumerate().all(|(i, c)| match i {
        4 | 7 => c == b'-',
        10 => c == b'T',
        13 | 16 => c == b':',
        _ => c.is_ascii_digit(),
    }))
    .then_some(s)
}
fn data<'a>(xml: &'a str, name: &str) -> &'a str {
    field(xml, &format!("Name='{name}'>")).unwrap_or_default()
}
fn id(xml: &str, name: &str) -> Option<String> {
    let guid = data(xml, name).trim_matches(['{', '}']);
    (guid.len() == 36
        && guid.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
        && guid.contains(|c| c != '0' && c != '-'))
    .then(|| guid.to_ascii_lowercase())
}
fn java(image: &str) -> bool {
    matches!(
        image
            .rsplit('\\')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "java.exe" | "javaw.exe" | "pulsejvm.exe"
    )
}
fn unescape(raw: &str) -> String {
    raw.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}
fn filename(path: &str) -> &str {
    path.rsplit('\\').next().unwrap_or("")
}
fn absolute(path: &str) -> bool {
    path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.get(1..3) == Some(":\\")
        && path.ends_with(".jar")
}
#[derive(Default)]
pub(super) struct Evidence {
    deleted: BTreeMap<String, String>,
    launches: BTreeMap<String, (String, String)>,
    clients: BTreeMap<String, String>,
    links: Vec<(String, String, String)>,
    items: BTreeMap<String, Item>,
    names: BTreeSet<String>,
}
impl Evidence {
    pub(super) fn has_deletions(&self) -> bool {
        !self.deleted.is_empty()
    }
    fn item(&mut self, path: &str) -> &mut Item {
        self.items.entry(path.into()).or_insert_with(|| Item {
            kind: "windows".into(),
            path: filename(path).chars().take(140).collect(),
            description: "Журналы Windows".into(),
            ..Default::default()
        })
    }
    pub(super) fn deletion(&mut self, xml: &str) {
        let Some(stamp) = dated(xml) else { return };
        if !data(xml, "Hashes")
            .split(',')
            .filter_map(|s| s.trim().split_once('='))
            .any(|(k, v)| k.eq_ignore_ascii_case("SHA256") && v.eq_ignore_ascii_case(SHA256))
        {
            return;
        }
        let path = canonical(&unescape(data(xml, "TargetFilename")));
        if !absolute(&path) {
            return;
        }
        self.deleted
            .entry(path.clone())
            .or_insert_with(|| stamp.into());
        self.item(&path).signal("deleted_sample",2,format!("Sysmon · удалён JAR с SHA-256 образца Doomsday · {stamp} UTC. Само удаление не подтверждает запуск."),None)
    }
    pub(super) fn process(&mut self, xml: &str, sysmon: bool, root: &str) {
        let Some(stamp) = dated(xml) else { return };
        if sysmon && xml.contains("Name='TargetProcessGuid'>") {
            if java(data(xml, "TargetImage")) && java(data(xml, "SourceImage")) {
                if let (Some(a), Some(b)) =
                    (id(xml, "SourceProcessGuid"), id(xml, "TargetProcessGuid"))
                {
                    if a != b {
                        self.links.push((a, b, stamp.to_owned()))
                    }
                }
            }
            return;
        }
        if !java(data(xml, if sysmon { "Image" } else { "NewProcessName" })) {
            return;
        }
        let cmd = unescape(data(xml, "CommandLine"));
        let guid = if sysmon { id(xml, "ProcessGuid") } else { None };
        if let Some(ref guid) = guid {
            if !root.is_empty()
                && cmd.split_whitespace().any(|s| {
                    matches!(
                        s,
                        "net.minecraft.client.main.Main"
                            | "net.fabricmc.loader.impl.launch.knot.KnotClient"
                            | "net.fabricmc.loader.launch.knot.KnotClient"
                    )
                })
                && GAME_DIR
                    .captures(&cmd)
                    .and_then(|c| c.get(1).or_else(|| c.get(2)))
                    .is_some_and(|p| {
                        canonical(p.as_str()).trim_end_matches('\\')
                            == canonical(root).trim_end_matches('\\')
                    })
            {
                self.clients.insert(guid.clone(), stamp.into());
            }
        }
        let Some(arg) = JAR_ARG
            .captures(&cmd)
            .and_then(|c| c.get(1).or_else(|| c.get(2)))
        else {
            return;
        };
        let path = canonical(arg.as_str());
        if !absolute(&path) {
            return;
        }
        let src = if sysmon { "Sysmon 1" } else { "4688" };
        if self.deleted.get(&path).is_some_and(|d| stamp < d.as_str()) {
            self.item(&path).signal("prior_launch",2,format!("{src} · java -jar по этому пути до удаления · {stamp} UTC. Содержимое при запуске неизвестно."),None);
            if let Some(g) = guid {
                self.launches.insert(g, (path, stamp.into()));
            }
        } else if NAMED.is_match(filename(&path)) && self.names.insert(path.clone()) {
            self.item(&path).signal("name_only",1,format!("{src} · запуск JAR с похожим именем · {stamp} UTC. Хеш и связь с игрой неизвестны."),None);
        }
    }
    pub(super) fn append(mut self, r: &mut Report) {
        for (src, dst, time) in std::mem::take(&mut self.links) {
            let Some((path, start)) = self.launches.get(&src).cloned() else {
                continue;
            };
            if start > time
                || !self.clients.get(&dst).is_some_and(|t| t <= &time)
                || self.deleted[&path] < time
            {
                continue;
            }
            self.item(&path).signal("process_link",3,format!("Sysmon 8 · процесс запуска JAR создал поток в Minecraft выбранной сборки · {time} UTC. Позже по этому пути удалён образец Doomsday. Хеш на момент запуска неизвестен."),None);
        }
        for (_, mut item) in self.items {
            item.hits.sort_by_key(|h| std::cmp::Reverse(h.level));
            r.items.push(item);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "{11111111-2222-3333-4444-555555555555}";
    const B: &str = "{99999999-2222-3333-4444-555555555555}";
    fn record(min: u8, values: &[(&str, &str)]) -> String {
        let mut xml = format!("<TimeCreated SystemTime='2026-01-02T03:{min:02}:05.000Z'/>");
        for (k, v) in values {
            xml.push_str(&format!("<Data Name='{k}'>{v}</Data>"))
        }
        xml
    }
    fn simulate(hash: &str, root: &str, link_time: u8, source: &str) -> Report {
        let mut e = Evidence::default();
        e.deletion(&record(
            9,
            &[
                ("Hashes", &format!("SHA1=0000,SHA256={hash}")),
                ("TargetFilename", r"D:\test name\random.jar"),
            ],
        ));
        e.process(
            &record(
                link_time,
                &[
                    ("SourceImage", r"C:\java.exe"),
                    ("TargetImage", r"C:\javaw.exe"),
                    ("SourceProcessGuid", source),
                    ("TargetProcessGuid", B),
                ],
            ),
            true,
            root,
        );
        e.process(
            &record(
                4,
                &[
                    ("ProcessGuid", A),
                    ("Image", r"C:\java.exe"),
                    (
                        "CommandLine",
                        r#"java -jar "D:\test name\random.jar" private_arg"#,
                    ),
                ],
            ),
            true,
            root,
        );
        e.process(&record(1,&[("ProcessGuid",B),("Image",r"C:\javaw.exe"),("CommandLine",r#"javaw net.fabricmc.loader.impl.launch.knot.KnotClient --gameDir "C:\Game" --test private_arg"#)]),true,root);
        let mut r = Report::default();
        e.append(&mut r);
        r
    }
    #[test]
    fn deleted_rename_guid_and_game_directory() {
        let r = simulate(SHA256, r"C:\Game", 6, A);
        assert_eq!(r.items.len(), 1);
        assert_eq!(r.items[0].hits[0].category, "process_link");
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains("private_arg") && !text.contains("test name"));
        for r in [
            simulate(SHA256, r"C:\Else", 6, A),
            simulate(SHA256, r"C:\Game", 3, A),
            simulate(SHA256, r"C:\Game", 6, B),
        ] {
            assert!(r.items[0].hits.iter().all(|h| h.level <= 2));
        }
        assert!(simulate("000", r"C:\Game", 6, A).items.is_empty());
    }
    #[test]
    fn name_is_not_evidence() {
        let mut e = Evidence::default();
        e.process(
            &record(
                4,
                &[
                    ("NewProcessName", r"C:\java.exe"),
                    ("CommandLine", r"java -jar C:\fake\doomsday.jar"),
                ],
            ),
            false,
            "",
        );
        let mut r = Report::default();
        e.append(&mut r);
        assert_eq!(r.items[0].level, 1)
    }
}
