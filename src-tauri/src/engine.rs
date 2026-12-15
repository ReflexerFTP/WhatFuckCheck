use crate::{archive, discovery::linked, logs};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::{self, BufReader, Read},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};
use walkdir::WalkDir;

#[derive(Serialize, Clone)]
pub struct Hit {
    pub level: u8,
    pub category: String,
    pub positions: Vec<u64>,
    pub message: String,
    pub line: Option<u64>,
    count: u64,
}
#[derive(Default, Serialize, Clone)]
pub struct Item {
    pub path: String,
    pub kind: String,
    pub size: u64,
    pub hash: String,
    pub lines: u64,
    pub hits: Vec<Hit>,
    pub level: u8,
    pub description: String,
    pub origin: String,
    pub classes: u64,
    pub partial: bool,
    #[serde(skip)]
    pub marks: Vec<u64>,
    #[serde(skip)]
    pub hit_count: u64,
}
impl Item {
    pub fn add(&mut self, level: u8, text: impl Into<String>, line: Option<u64>) {
        self.signal("other", level, text, line)
    }
    pub fn signal(
        &mut self,
        category: &str,
        level: u8,
        text: impl Into<String>,
        line: Option<u64>,
    ) {
        self.hit_count += 1;
        let message = text.into();
        self.level = self.level.max(level);
        if let Some(h) = self.hits.iter_mut().find(|h| h.message == message) {
            h.count += 1;
            if h.positions.len() < 50 {
                if let Some(n) = line {
                    h.positions.push(n)
                }
            }
            return;
        }
        if self.hits.len() < 100
            || level >= 2 && self.hits.len() < 125
            || matches!(
                category,
                "runtime"
                    | "file"
                    | "agent"
                    | "feature"
                    | "attach"
                    | "detach"
                    | "access"
                    | "launch"
            ) && self.hits.len() < 240
        {
            self.hits.push(Hit {
                level,
                category: category.into(),
                positions: line.into_iter().collect(),
                message,
                line,
                count: 1,
            })
        } else if !self
            .hits
            .iter()
            .any(|h| h.message == "Список находок ограничен")
        {
            self.hits.push(Hit {
                level: 1,
                category: "other".into(),
                positions: vec![],
                message: "Список находок ограничен".into(),
                line: None,
                count: 1,
            })
        }
    }
    pub fn fail(&mut self, why: impl Into<String>) {
        self.partial = true;
        self.add(2, why, None)
    }
}
#[derive(Default, Serialize, Deserialize)]
pub struct Stamp {
    hash: String,
    lines: u64,
    marks: Vec<u64>,
    kind: String,
}
#[derive(Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub date: u64,
    files: BTreeMap<String, Stamp>,
}
#[derive(Default, Serialize)]
pub struct Report {
    pub history: Vec<Past>,
    pub external_count: u64,
    pub trace_status: Vec<String>,
    pub standalone: bool,
    pub root: String,
    pub date: u64,
    pub items: Vec<Item>,
    pub previous: Option<u64>,
    pub warnings: Vec<String>,
    pub stopped: bool,
    pub online: bool,
    #[serde(skip)]
    pub snapshot: Snapshot,
}
pub fn snapshot_path(storage: &Path, root: &str) -> PathBuf {
    storage.join(format!(
        "{:x}.json",
        Sha512::digest(root.to_lowercase().as_bytes())
    ))
}
fn compare(item: &mut Item, old: &Stamp) {
    if item.hash == old.hash {
        return;
    }
    let pos = old
        .marks
        .iter()
        .zip(&item.marks)
        .take_while(|(a, b)| a == b)
        .count();
    let first = if pos < old.marks.len().min(item.marks.len())
        || (item.lines != old.lines && pos as u64 == item.lines.min(old.lines))
    {
        Some(pos as u64 + 1)
    } else {
        None
    };
    if old.lines > 0 && old.lines == pos as u64 && item.lines > old.lines {
        item.add(
            1,
            format!(
                "В конец добавлено строк: {}. Исходные строки совпали со снимком.",
                item.lines - old.lines
            ),
            first,
        );
    } else {
        let mut note = "SHA-512 отличается от снимка".to_owned();
        if old.lines > 0 {
            note.push_str(&format!(
                " • строк было {}, стало {}",
                old.lines, item.lines
            ));
            if old.lines > item.lines {
                let diff = (old.lines - item.lines) as usize;
                if diff + pos <= old.marks.len()
                    && old.marks.len() as u64 == old.lines
                    && item.marks.len() as u64 == item.lines
                    && old.marks[pos + diff..] == item.marks[pos..]
                {
                    note.push_str(&format!(
                        " • отсутствует блок из {diff} строк с позиции {}",
                        pos + 1
                    ));
                }
            }
        }
        item.add(2, note, first)
    }
}
pub fn cancelled(stop: &AtomicBool) -> bool {
    stop.load(Ordering::Relaxed)
}
fn checksum(f: File, stop: &AtomicBool) -> io::Result<String> {
    let mut h = Sha512::new();
    let mut b = [0; 65536];
    let mut r = f;
    loop {
        if cancelled(stop) {
            return Err(io::Error::other("Остановлено"));
        }
        let n = r.read(&mut b)?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}
pub fn inspect(p: &Path, r: &mut Item, stop: &AtomicBool, budget: &mut usize) -> io::Result<()> {
    let before = p.metadata()?;
    r.size = before.len();
    r.hash = checksum(File::open(p)?, stop)?;
    let low = r.path.to_ascii_lowercase();
    let mut f = BufReader::new(File::open(p)?);
    let magic = std::io::BufRead::fill_buf(&mut f)?;
    let zip = magic.starts_with(b"PK\x03\x04") || magic.starts_with(b"PK\x05\x06");
    let gz = magic.starts_with(&[31, 139]);
    if r.kind == "mods" {
        if low.ends_with(".disabled") {
            r.add(1, "Отключённый мод • файл всё равно проверен", None)
        }
        if zip || low.ends_with(".jar") || low.ends_with(".zip") {
            if !low.ends_with(".jar") && !low.ends_with(".jar.disabled") && !low.ends_with(".zip") {
                r.add(2, "ZIP/JAR с нестандартным расширением", None)
            }
            archive::inspect(f, r, stop);
        } else {
            let executable = magic.starts_with(b"MZ") || magic.starts_with(b"\x7fELF");
            let binary = executable
                || magic.contains(&0)
                || std::str::from_utf8(magic).is_err()
                || low.contains("/mcef-cache/")
                || low.contains("/mcef-libraries/")
                || [
                    ".pak", ".mca", ".dat", ".bin", ".png", ".jpg", ".dll", ".so", ".ogg", ".ttf",
                ]
                .iter()
                .any(|e| low.ends_with(e));
            if executable {
                r.add(
                    if low.contains("/mcef-libraries/") || low.ends_with(".dll") {
                        1
                    } else {
                        2
                    },
                    "Нативный файл среди модов",
                    None,
                )
            }
            if binary {
                r.description = "Двоичные данные · SHA-512".into();
                if executable || low.ends_with(".class") {
                    let mut keys = std::collections::BTreeSet::new();
                    for sig in logs::MATCH.stream_find_iter(f) {
                        if cancelled(stop) {
                            break;
                        }
                        let sig =
                            crate::detection::canonical(logs::SIGS[sig?.pattern().as_usize()]);
                        keys.insert(sig);
                    }
                    for key in &keys {
                        if crate::detection::brand(key) || keys.len() >= 3 {
                            r.signal(
                                "feature",
                                2,
                                format!("Строка в двоичном файле · {key}"),
                                None,
                            )
                        }
                    }
                }
            } else {
                r.description = "Файл вне JAR".into();
                logs::scan(f, r, stop, budget, "")?
            }
        }
    } else if zip || low.ends_with(".zip") {
        let mut z = zip::ZipArchive::new(f).map_err(io::Error::other)?;
        let mut left = 512 * 1024 * 1024u64;
        if z.len() > 10_000 {
            r.fail("В ZIP больше 10 000 объектов")
        }
        for i in 0..z.len().min(10_000) {
            if cancelled(stop) {
                break;
            }
            let entry = match z.by_index(i) {
                Ok(e) => e,
                Err(e) => {
                    r.fail(format!("Элемент ZIP: {e}"));
                    continue;
                }
            };
            if entry.is_dir() {
                continue;
            }
            if entry.size() > left {
                r.fail("Превышен лимит распаковки ZIP • 512 МиБ");
                break;
            }
            let expected = entry.size();
            let name = entry.name().chars().take(180).collect::<String>();
            let mut bounded = entry.take(left + 1);
            if let Err(e) = logs::scan(&mut bounded, r, stop, budget, &name) {
                r.fail(format!("Ошибка ZIP: {e}"))
            }
            let used = left + 1 - bounded.limit();
            if used != expected || used > left {
                r.fail("Некорректный распакованный размер ZIP");
                break;
            }
            left -= used;
        }
    } else if gz || low.ends_with(".gz") {
        logs::scan(flate2::read::MultiGzDecoder::new(f), r, stop, budget, "")?
    } else {
        if r.kind == "config" && low.ends_with(".json") && r.size <= 4 * 1024 * 1024 {
            if let Err(e) =
                serde_json::from_reader::<_, serde::de::IgnoredAny>(BufReader::new(File::open(p)?))
            {
                r.add(
                    1,
                    format!(
                        "Нестандартный или повреждённый JSON • столбец {}",
                        e.column()
                    ),
                    Some(e.line() as u64),
                );
            }
        }
        logs::scan(f, r, stop, budget, "")?
    }
    let after = p.metadata()?;
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        r.fail("Файл изменялся во время чтения. Закройте игру и повторите проверку.")
    }
    Ok(())
}
pub fn scan(
    root: &Path,
    storage: &Path,
    online: bool,
    stop: &AtomicBool,
    mut progress: impl FnMut(usize, usize, &str),
) -> Report {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut rep = Report {
        root: root.to_string_lossy().into(),
        online,
        date: now,
        ..Report::default()
    };
    rep.snapshot.date = now;
    let mut previous = match File::open(snapshot_path(storage, &rep.root)) {
        Ok(f) => match serde_json::from_reader::<_, Snapshot>(BufReader::new(f)) {
            Ok(s) => {
                rep.previous = Some(s.date);
                s.files
            }
            Err(_) => {
                rep.warnings
                    .push("Снимок повреждён • сравнение недоступно".into());
                BTreeMap::new()
            }
        },
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                rep.warnings.push(format!("Снимок недоступен: {e}"))
            }
            BTreeMap::new()
        }
    };
    let mut files = vec![];
    let mut errors = 0;
    progress(0, 0, "Список файлов");
    for (dir, kind) in [
        ("logs", "logs"),
        ("crash-reports", "crash"),
        ("config", "config"),
        ("configs", "config"),
        ("defaultconfigs", "config"),
        ("mods", "mods"),
    ] {
        let path = root.join(dir);
        if !path.try_exists().unwrap_or(true) {
            continue;
        }
        if linked(&path) {
            errors += 1;
            continue;
        }
        let mut it = WalkDir::new(path).follow_root_links(false).into_iter();
        while let Some(e) = it.next() {
            if cancelled(stop) {
                rep.stopped = true;
                return rep;
            }
            match e {
                Ok(e) if crate::discovery::entry_linked(&e) => {
                    errors += 1;
                    if e.file_type().is_dir() {
                        it.skip_current_dir()
                    }
                }
                Ok(e) if e.file_type().is_file() => files.push((e.into_path(), kind)),
                Err(_) => errors += 1,
                _ => (),
            }
        }
    }
    if let Ok(entries) = fs::read_dir(root) {
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if !e.path().is_file() || linked(&e.path()) {
                continue;
            }
            if n.starts_with("hs_err_pid") && n.ends_with(".log")
                || n.starts_with("crash-") && n.ends_with(".txt")
            {
                files.push((e.path(), "crash"))
            } else if n.ends_with(".log")
                || n.ends_with(".log.gz")
                || n.starts_with("launcher_log") && n.ends_with(".txt")
            {
                files.push((e.path(), "logs"))
            } else if (n.ends_with(".jar") || n.ends_with(".jar.disabled"))
                && !matches!(n.as_str(), "server.jar" | "minecraft_server.jar")
            {
                files.push((e.path(), "mods"))
            } else if n.starts_with("options") && n.ends_with(".txt") {
                files.push((e.path(), "config"))
            }
        }
    } else {
        errors += 1
    }
    if errors > 0 {
        rep.warnings.push(format!(
            "Не прочитано путей или пропущено ссылок: {errors}. Проверьте права доступа."
        ))
    }
    files.sort();
    let total = files.len();
    let mut budget = 1_000_000;
    let mut unique = HashMap::new();
    for (i, (p, kind)) in files.into_iter().enumerate() {
        if cancelled(stop) {
            rep.stopped = true;
            return rep;
        }
        let path = p
            .strip_prefix(root)
            .unwrap_or(&p)
            .to_string_lossy()
            .replace('\\', "/");
        progress(i, total, &path);
        let mut item = Item {
            path: path.clone(),
            kind: kind.into(),
            ..Item::default()
        };
        if let Err(e) = inspect(&p, &mut item, stop, &mut budget) {
            item.fail(format!("Чтение не завершено: {e}"))
        }
        if cancelled(stop) {
            rep.stopped = true;
            return rep;
        }
        let old = previous.remove(&path);
        if !item.hash.is_empty() {
            if let Some(old) = old {
                compare(&mut item, &old)
            } else if rep.previous.is_some() {
                item.add(1, "Новый файл после снимка", None)
            }
            if kind == "mods" {
                if let Some(other) = unique.insert(item.hash.clone(), path.clone()) {
                    item.add(1, format!("Точная копия файла {other}"), None)
                }
            }
            rep.snapshot.files.insert(
                path,
                Stamp {
                    kind: kind.into(),
                    hash: item.hash.clone(),
                    lines: item.lines,
                    marks: std::mem::take(&mut item.marks),
                },
            );
        }
        rep.items.push(item);
    }
    for (path, old) in previous {
        let mut item = Item {
            path,
            kind: old.kind,
            ..Item::default()
        };
        item.add(
            2,
            "Файл из снимка больше не найден. Возможны ротация, перенос или удаление.",
            None,
        );
        rep.items.push(item)
    }
    if budget == 0 {
        rep.warnings.push("Для снимка сохранены отпечатки первого миллиона строк. Остальные строки проверены, для сравнения доступен SHA-512 файлов.".into())
    }
    if online {
        progress(total, total, "Сверка с Modrinth");
        archive::lookup(&mut rep, stop)
    }
    rep.stopped = cancelled(stop);
    rep.items.sort_by_key(|r| std::cmp::Reverse(r.level));
    rep
}
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Past {
    date: u64,
    path: String,
    message: String,
    line: Option<u64>,
    category: String,
}

pub fn enrich(
    r: &mut Report,
    storage: &Path,
    external: bool,
    history: bool,
    traces: bool,
    stop: &AtomicBool,
    mut progress: impl FnMut(usize, usize, &str),
) {
    if r.stopped {
        return;
    }
    if external {
        if let Some(home) = std::env::var_os("USERPROFILE") {
            let dir = PathBuf::from(home).join("Downloads");
            if dir.is_dir() && !linked(&dir) {
                if let Ok(files) = fs::read_dir(&dir) {
                    let list = files
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| {
                            p.extension().is_some_and(|x| x.eq_ignore_ascii_case("jar"))
                                && !linked(p)
                                && p.is_file()
                        })
                        .collect::<Vec<_>>();
                    for (i, p) in list.iter().enumerate() {
                        if cancelled(stop) {
                            r.stopped = true;
                            return;
                        }
                        progress(i, list.len(), "JAR в Загрузках");
                        let mut item = inspect_external(p, stop);
                        item.path = format!(
                            "Downloads/{}",
                            p.file_name().unwrap_or_default().to_string_lossy()
                        );
                        r.external_count += 1;
                        if item.hits.iter().any(|h| {
                            h.category == "file"
                                || h.category == "feature" && h.level >= 2
                                || h.category == "agent" && h.level >= 2
                        }) || item.partial
                        {
                            r.items.push(item)
                        }
                    }
                } else {
                    r.warnings.push("Загрузки недоступны".into())
                }
            } else {
                r.warnings
                    .push("Стандартная папка Downloads недоступна".into())
            }
        }
    }
    if cancelled(stop) {
        r.stopped = true;
        return;
    }
    if traces {
        progress(0, 0, "Сверка с журналами Windows");
        crate::traces::inspect(r, stop);
        if cancelled(stop) {
            r.stopped = true;
            return;
        }
    }
    r.items.sort_by_key(|i| {
        std::cmp::Reverse((
            i.hits
                .iter()
                .any(|h| matches!(h.category.as_str(), "file" | "runtime")),
            i.level,
        ))
    });
    if history {
        if let Err(e) = remember(r, storage, &r.root.clone(), false) {
            r.warnings.push(format!("История сборки: {e}"))
        }
        if external {
            if let Err(e) = remember(r, storage, "::external", true) {
                r.warnings.push(format!("История загрузок: {e}"))
            }
        }
    }
}
pub fn inspect_external(p: &Path, stop: &AtomicBool) -> Item {
    let mut item = Item {
        path: p.to_string_lossy().to_string(),
        kind: "mods".into(),
        ..Default::default()
    };
    if let Err(e) = inspect(p, &mut item, stop, &mut 0) {
        item.fail(format!("Не прочитано: {e}"))
    }
    item.kind = "external".into();
    item.origin.clear();
    item
}
fn remember(report: &mut Report, storage: &Path, key: &str, ext: bool) -> io::Result<()> {
    let path = snapshot_path(storage, key).with_extension("history");
    let mut old: Vec<Past> = match File::open(&path) {
        Ok(f) => serde_json::from_reader(f.take(4 * 1024 * 1024))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
        Err(e) => return Err(e),
    };
    let mut fresh = vec![];
    for i in &report.items {
        if (i.kind == "external") != ext {
            continue;
        }
        for h in &i.hits {
            if matches!(
                h.category.as_str(),
                "file" | "runtime" | "launch" | "access" | "detach" | "attach"
            ) || h.category == "feature" && h.level == 3
            {
                fresh.push(Past {
                    date: report.date,
                    path: i.path.clone(),
                    category: h.category.clone(),
                    line: h.line,
                    message: h.message.clone(),
                });
            }
        }
    }
    old.retain(|p| {
        !fresh
            .iter()
            .any(|x| x.path == p.path && x.message == p.message)
    });
    report.history.extend(old.iter().cloned());
    if fresh.is_empty() {
        return Ok(());
    }
    fresh.extend(old);
    fresh.truncate(250);
    fs::create_dir_all(storage)?;
    let tmp = path.with_extension("history.tmp");
    fs::write(&tmp, serde_json::to_vec(&fresh)?)?;
    fs::rename(tmp, path)
}
