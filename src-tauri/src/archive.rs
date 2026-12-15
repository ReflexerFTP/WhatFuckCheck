use crate::{
    engine::{cancelled, Item, Report},
    logs::{MATCH, SIGS},
};
use aho_corasick::AhoCorasick;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{Cursor, Read, Seek},
    sync::{atomic::AtomicBool, LazyLock},
    time::Duration,
};

const CALLS: &[&str] = &[
    "java/lang/ProcessBuilder",
    "java/lang/Runtime",
    "exec",
    "java/net/Socket",
    "java/net/URL",
    "java/net/http/HttpClient",
    "javax/crypto/Cipher",
    "java/lang/reflect/Method",
    "defineClass",
    "loadLibrary",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
    "Login Data",
    "Local State",
    "launcher_accounts.json",
    "java/lang/instrument",
    "org/spongepowered/asm/mixin",
    "sun/misc/Unsafe",
    "com/zelix",
    "allatori",
    "stringer.runtime",
    "skidfuscator",
    "yguard",
];
static API: LazyLock<AhoCorasick> = LazyLock::new(|| {
    aho_corasick::AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(CALLS)
        .unwrap()
});
struct Review {
    remaining: u64,
    entries: usize,
    short: u64,
    odd: u64,
    meta: bool,
    api: BTreeSet<usize>,
    signals: BTreeMap<String, String>,
    short_members: u64,
    members: u64,
    malformed: u64,
    runtime_exec: bool,
    nested: u64,
    top_odd: u64,
    top_classes: u64,
    target_esp: bool,
    combat_fx: bool,
    jump_fx: bool,
}
fn collect(b: &[u8], s: &mut Review, source: &str) {
    for m in MATCH.find_iter(b) {
        s.signals
            .entry(crate::detection::canonical(SIGS[m.pattern().as_usize()]).to_owned())
            .or_insert_with(|| source.chars().take(240).collect());
    }
    for m in API.find_iter(b) {
        s.api.insert(m.pattern().as_usize());
    }
}
// Read the Java constant pool without loading or linking a class.
fn class_info(data: &[u8]) -> Option<(u64, u64, bool)> {
    fn take<'a>(src: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
        let (part, tail) = src.split_at_checked(n)?;
        *src = tail;
        Some(part)
    }
    fn u16be(src: &mut &[u8]) -> Option<usize> {
        Some(u16::from_be_bytes(take(src, 2)?.try_into().ok()?) as usize)
    }
    if !data.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
        return None;
    }
    let mut src = data.get(8..)?;
    let count = u16be(&mut src)?;
    if count == 0 || count > src.len() / 3 + 1 {
        return None;
    }
    let mut pool = vec![&[][..]; count];
    let mut names = vec![];
    let mut at = 1;
    let (mut runtime, mut exec) = (false, false);
    while at < count {
        match take(&mut src, 1)?[0] {
            1 => {
                let len = u16be(&mut src)?;
                let v = take(&mut src, len)?;
                runtime |= v == b"java/lang/Runtime";
                exec |= v == b"exec";
                pool[at] = v;
            }
            3 | 4 | 9 | 10 | 11 | 17 | 18 => {
                take(&mut src, 4)?;
            }
            5 | 6 => {
                take(&mut src, 8)?;
                at += 1;
            }
            7 | 8 | 16 | 19 | 20 => {
                take(&mut src, 2)?;
            }
            12 => {
                names.push(u16be(&mut src)?);
                take(&mut src, 2)?;
            }
            15 => {
                take(&mut src, 3)?;
            }
            _ => return None,
        }
        at += 1;
    }
    take(&mut src, 6)?;
    let interfaces = u16be(&mut src)?;
    take(&mut src, interfaces * 2)?;
    for _ in 0..2 {
        for _ in 0..u16be(&mut src)? {
            take(&mut src, 2)?;
            names.push(u16be(&mut src)?);
            take(&mut src, 2)?;
            for _ in 0..u16be(&mut src)? {
                take(&mut src, 2)?;
                let len = u32::from_be_bytes(take(&mut src, 4)?.try_into().ok()?) as usize;
                take(&mut src, len)?;
            }
        }
    }
    let mut short = 0;
    let mut total = 0;
    for idx in names {
        let v = pool.get(idx)?;
        if v.is_empty() || v.starts_with(b"<") {
            continue;
        }
        total += 1;
        if v.len() <= 2 {
            short += 1
        }
    }
    Some((short, total, runtime && exec))
}
fn metadata(name: &str, b: &[u8]) -> String {
    let clean = |v: &str| {
        v.chars()
            .filter(|c| !c.is_control())
            .take(100)
            .collect::<String>()
    };
    if name.ends_with("toml") {
        let text = String::from_utf8_lossy(b);
        let field = |key: &str| {
            text.lines()
                .filter_map(|l| l.split_once('='))
                .find(|(k, _)| k.trim() == key)
                .map(|(_, v)| clean(v.trim().trim_matches('"')))
                .unwrap_or_default()
        };
        return format!("{} {}", field("modId"), field("version"))
            .trim()
            .to_owned();
    }
    if let Ok(data) = serde_json::from_slice::<serde_json::Value>(b) {
        let m = data
            .get("quilt_loader")
            .or_else(|| data.get(0))
            .unwrap_or(&data);
        let id = m["id"]
            .as_str()
            .or(m["modid"].as_str())
            .or(m["name"].as_str())
            .unwrap_or_default();
        return format!(
            "{} {}",
            clean(id),
            clean(m["version"].as_str().unwrap_or_default())
        )
        .trim()
        .to_owned();
    }
    String::new()
}
// Some Java ZIP writers copy local timestamp flags without the optional values
// into the central directory. Ignore only this extra field in a bounded copy.
fn compatible_zip<R: Read + Seek>(f: &mut R) -> Option<Vec<u8>> {
    f.rewind().ok()?;
    let mut data = Vec::new();
    f.take(64 * 1024 * 1024 + 1).read_to_end(&mut data).ok()?;
    if data.len() > 64 * 1024 * 1024 {
        return None;
    }
    let end = data.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let word =
        |d: &[u8], i: usize| Some(u16::from_le_bytes(d.get(i..i + 2)?.try_into().ok()?) as usize);
    let count = word(&data, end + 10)?;
    let mut at = u32::from_le_bytes(data.get(end + 16..end + 20)?.try_into().ok()?) as usize;
    let mut fixed = false;
    for _ in 0..count {
        if data.get(at..at + 4)? != b"PK\x01\x02" {
            return None;
        }
        let mut pos = at + 46 + word(&data, at + 28)?;
        let end_extra = pos + word(&data, at + 30)?;
        if end_extra > end {
            return None;
        }
        at = end_extra + word(&data, at + 32)?;
        while pos + 4 <= end_extra {
            let size = word(&data, pos + 2)?;
            if pos + 4 + size > end_extra {
                return None;
            }
            if word(&data, pos)? == 0x5455 && size == 1 && data[pos + 4] != 0 {
                data[pos + 4] = 0;
                fixed = true;
            }
            pos += size + 4;
        }
    }
    fixed.then_some(data)
}

fn walk<R: Read + Seek>(
    mut f: R,
    r: &mut Item,
    s: &mut Review,
    depth: u8,
    stop: &AtomicBool,
    prefix: &str,
) {
    if depth > 3 {
        r.fail("Вложенность JAR больше трёх уровней");
        return;
    }
    let mut z = match zip::ZipArchive::new(&mut f) {
        Ok(z) => z,
        Err(e) => {
            {
                // zip may report only the generic EOCD error after rejecting the directory.
                if let Some(data) = compatible_zip(&mut f) {
                    r.add(
                        1,
                        "Нестандартные временные метки ZIP · прочитано в памяти",
                        None,
                    );
                    walk(Cursor::new(data), r, s, depth, stop, prefix);
                    return;
                }
            }
            r.fail(format!("Не удалось открыть JAR/ZIP: {e}"));
            return;
        }
    };
    let mut fingerprint = crate::detection::Jar::default();
    for i in 0..z.len() {
        if cancelled(stop) {
            return;
        }
        if s.entries >= 50000 || s.remaining == 0 {
            r.fail("Достигнут лимит архива • 50 000 объектов или 512 МиБ");
            break;
        }
        s.entries += 1;
        let file = match z.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                r.fail(format!("Запись JAR недоступна: {e}"));
                continue;
            }
        };
        if file.is_dir() {
            continue;
        }
        if file.enclosed_name().is_none() {
            r.add(2, "В архиве есть путь за пределы папки", None)
        }
        let name = file.name().to_ascii_lowercase();
        let source = format!(
            "{prefix}{}",
            file.name().chars().take(210).collect::<String>()
        );
        if depth == 0 {
            s.target_esp |= name.contains("/targetesp/");
            s.combat_fx |= name.contains("/sounds/attack/");
            s.jump_fx |= name.contains("/jumpcircle/");
        }
        collect(name.as_bytes(), s, &source);
        let cap = s.remaining.min(64 * 1024 * 1024);
        if file.size() > cap {
            r.fail("Объект JAR превышает лимит записи 64 МиБ или остаток бюджета");
            continue;
        }
        let mut b = Vec::new();
        let read = file.take(cap + 1).read_to_end(&mut b);
        s.remaining = s.remaining.saturating_sub(b.len() as u64);
        if let Err(e) = read {
            r.fail(format!("Ошибка распаковки или CRC: {e}"));
            continue;
        }
        if b.len() as u64 > cap {
            r.fail("Превышен размер записи JAR");
            continue;
        }
        fingerprint.feed(&name, &b);
        if name.ends_with(".jar") || name.ends_with(".zip") || b.starts_with(b"PK\x03\x04") {
            s.nested += 1;
            walk(
                Cursor::new(b),
                r,
                s,
                depth + 1,
                stop,
                &format!("{source} → "),
            );
            continue;
        }
        collect(&b, s, &source);
        if name.ends_with(".class") {
            r.classes += 1;
            if depth == 0 {
                s.top_classes += 1;
                let id = name
                    .rsplit('/')
                    .next()
                    .unwrap_or("")
                    .trim_end_matches(".class");
                if id.len() >= 4
                    && id
                        .chars()
                        .all(|c| matches!(c, 'i' | 'l' | '1' | 'o' | '0' | '_' | '$'))
                {
                    s.top_odd += 1
                }
            }
            if let Some((short, all, exec)) = class_info(&b) {
                s.short_members += short;
                s.members += all;
                s.runtime_exec |= exec;
            } else {
                s.malformed += 1
            }
            if !b.starts_with(&[0xca, 0xfe, 0xba, 0xbe]) {
                r.add(2, "Неверный заголовок Java-класса", None)
            }
            let base = name
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .trim_end_matches(".class")
                .split('$')
                .next()
                .unwrap_or_default();
            if base.len() <= 2 {
                s.short += 1
            }
            if base.len() >= 7
                && base
                    .chars()
                    .all(|c| matches!(c, 'i' | 'l' | '1' | 'o' | '0' | '_'))
                || base.chars().any(|c| matches!(c, '\u{200b}' | '\u{202e}'))
            {
                s.odd += 1
            }
        }
        if depth == 0
            && matches!(
                name.as_str(),
                "fabric.mod.json"
                    | "quilt.mod.json"
                    | "meta-inf/mods.toml"
                    | "meta-inf/neoforge.mods.toml"
                    | "mcmod.info"
            )
        {
            s.meta = true;
            if b.len() < 1024 * 1024 {
                r.description = metadata(&name, &b);
            }
            if r.description.is_empty() {
                r.add(1, "Не удалось определить ID по метаданным мода", None)
            }
        }
        if [".dll", ".so", ".dylib", ".exe", ".bat", ".ps1", ".cmd"]
            .iter()
            .any(|x| name.ends_with(x))
            || b.starts_with(b"MZ") && b.len() > 512
            || b.starts_with(b"\x7fELF")
        {
            r.add(
                1,
                format!(
                    "Нативный код или скрипт • {}",
                    name.chars().take(150).collect::<String>()
                ),
                None,
            )
        }
    }
    fingerprint.finish(r, prefix);
}
pub fn inspect<R: Read + Seek>(f: R, r: &mut Item, stop: &AtomicBool) {
    let mut s = Review {
        remaining: 512 * 1024 * 1024,
        entries: 0,
        short: 0,
        odd: 0,
        meta: false,
        api: BTreeSet::new(),
        signals: BTreeMap::new(),
        short_members: 0,
        members: 0,
        malformed: 0,
        runtime_exec: false,
        nested: 0,
        top_odd: 0,
        top_classes: 0,
        target_esp: false,
        combat_fx: false,
        jump_fx: false,
    };
    for m in MATCH.find_iter(r.path.clone().as_bytes()) {
        r.add(
            1,
            format!("Имя файла содержит «{}»", SIGS[m.pattern().as_usize()]),
            None,
        )
    }
    if r.hash == crate::detection::DOOMSDAY {
        r.signal("file", 3, "Doomsday · точный SHA-512 образца", None);
    }
    walk(f, r, &mut s, 0, stop, "");
    if r.hash == crate::detection::DOOMSDAY {
        r.description = "Doomsday".into()
    }
    if s.target_esp {
        if (s.combat_fx || s.jump_fx) && s.top_odd >= 10 && s.top_odd * 2 >= s.top_classes {
            r.signal(
                "feature",
                3,
                format!(
                    "TargetESP · эффекты боя и обфускация в {} из {} классов основного мода",
                    s.top_odd, s.top_classes
                ),
                None,
            );
        } else {
            r.signal("mention", 1, "Ресурсы TargetESP", None)
        }
    }
    if s.malformed > 0 {
        r.fail(format!(
            "Не разобрана структура классов: {}. Байт-поиск выполнен.",
            s.malformed
        ))
    }
    if s.members >= 80 && s.short_members * 100 >= s.members * 60 {
        r.add(
            1,
            format!(
                "Возможна обфускация имён методов и полей • {} из {} имён короче трёх символов",
                s.short_members, s.members
            ),
            None,
        )
    }
    if r.hash == crate::detection::RX_STAFF {
        r.add(
            1,
            "RxStaff 2.14.0 · известный SHA-512. Xray в StaffPreview относится к интерфейсу.",
            None,
        );
    } else {
        let mut strong = BTreeSet::new();
        for (sig, source) in &s.signals {
            let p = source.to_ascii_lowercase();
            let executable = p.ends_with(".class")
                && ![
                    "staffpreview",
                    "/lang/",
                    "anticheat",
                    "/translation",
                    "wordmatcher",
                    "/moderation",
                    "/commands/ban",
                ]
                .iter()
                .any(|k| p.contains(k));
            if executable
                && (crate::detection::brand(sig)
                    || p.contains(sig)
                    || matches!(
                        sig.as_str(),
                        "killaura"
                            | "triggerbot"
                            | "aimbot"
                            | "crystalaura"
                            | "antiknockback"
                            | "scaffoldhack"
                            | "speedhack"
                    ))
            {
                strong.insert(sig);
            }
        }
        for (sig, source) in &s.signals {
            if strong.contains(sig)
                && (strong.len() >= 2
                    || crate::detection::brand(sig) && source.to_ascii_lowercase().contains(sig))
            {
                r.signal(
                    "feature",
                    if strong.len() >= 2 { 3 } else { 2 },
                    format!("Код мода · {sig} · {source}"),
                    None,
                );
            } else {
                r.signal("mention", 1, format!("Строка «{sig}» · {source}"), None)
            }
        }
    }
    if s.nested > 0 {
        r.add(1, format!("Вложенных архивов: {}", s.nested), None)
    }
    if !s.meta {
        r.add(
            1,
            "Нет стандартного описания Fabric, Quilt, Forge или NeoForge",
            None,
        )
    }
    if r.classes == 0 {
        r.add(1, "Классы Java не найдены", None)
    }
    if (r.classes >= 20 && s.short * 100 >= r.classes * 55) || s.odd >= 5 {
        r.add(1,format!("Возможна обфускация • коротких имён {}, однотипных {}, классов {}. Так делают и библиотеки.",s.short,s.odd,r.classes),None)
    }
    let has = |i: usize| s.api.contains(&i);
    for i in 18..CALLS.len() {
        if has(i) {
            r.add(
                2,
                format!("Маркер инструмента обфускации • {}", CALLS[i]),
                None,
            )
        }
    }
    let process = has(0) || s.runtime_exec;
    let network = has(3) || has(4) || has(5);
    if process {
        r.add(1, "Есть ссылки на запуск внешних процессов", None)
    }
    if has(8) && has(6) {
        r.add(
            2,
            "Динамическое определение классов и криптография • возможна упаковка",
            None,
        )
    }
    if has(15) {
        r.add(1, "Использует API инструментирования Java", None)
    }
    if has(9) {
        r.add(1, "Есть ссылка на загрузку нативной библиотеки", None)
    }
    if has(10) || has(11) {
        r.add(2, "Найдена ссылка на Discord Webhook", None)
    }
    if has(12) || has(13) || has(14) {
        r.add(
            if network || has(10) || has(11) { 3 } else { 2 },
            "Упоминаются файлы профиля браузера или аккаунтов. Проверьте происхождение мода.",
            None,
        )
    }
    if network && process && has(8) {
        r.add(
            3,
            "Сочетание сетевых API, запуска процессов и динамической загрузки классов",
            None,
        )
    }
    r.origin = "Не запрашивалось".into();
}

#[derive(Deserialize)]
struct Version {
    project_id: String,
    version_number: String,
    files: Vec<RemoteFile>,
}
#[derive(Deserialize)]
struct RemoteFile {
    hashes: HashMap<String, String>,
}
fn query(
    client: &reqwest::blocking::Client,
    hashes: &[String],
) -> Result<HashMap<String, Version>, String> {
    let response = client
        .post("https://api.modrinth.com/v2/version_files")
        .json(&serde_json::json!({"algorithm":"sha512","hashes":hashes}))
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?;
    serde_json::from_reader(response.take(16 * 1024 * 1024)).map_err(|e| e.to_string())
}
pub fn lookup(rep: &mut Report, stop: &AtomicBool) {
    let hashes = rep
        .items
        .iter()
        .filter(|i| !i.origin.is_empty() && !i.hash.is_empty())
        .map(|i| i.hash.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if hashes.is_empty() {
        return;
    }
    let client = reqwest::blocking::Client::builder()
        .user_agent("WhatFuckCheck/1.1 (github.com/ReflexerFTP/WhatFuckCheck)")
        .timeout(Duration::from_secs(14))
        .redirect(reqwest::redirect::Policy::none())
        .build();
    let Ok(client) = client else {
        rep.warnings
            .push("Не удалось запустить клиент Modrinth".into());
        return;
    };
    for chunk in hashes.chunks(40) {
        if cancelled(stop) {
            break;
        }
        let data = match query(&client, chunk) {
            Ok(v) => v,
            Err(e) => {
                rep.warnings
                    .push(format!("Сверка с Modrinth прервана: {e}"));
                for i in &mut rep.items {
                    if i.origin == "Не запрашивалось" {
                        i.origin = "Нет ответа Modrinth".into()
                    }
                }
                break;
            }
        };
        for i in &mut rep.items {
            if i.origin.is_empty() || !chunk.contains(&i.hash) {
                continue;
            }
            i.origin = match data.get(&i.hash) {
                Some(v)
                    if v.files
                        .iter()
                        .any(|f| f.hashes.get("sha512") == Some(&i.hash)) =>
                {
                    format!("Modrinth • {} • {}", v.project_id, v.version_number)
                }
                Some(_) => "Ответ без подтверждения SHA-512".into(),
                None => "Нет точного совпадения на Modrinth".into(),
            }
        }
    }
}
