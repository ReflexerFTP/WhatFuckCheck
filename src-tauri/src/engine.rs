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
    level: u8,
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
}
impl Item {
    pub fn add(&mut self, level: u8, text: impl Into<String>, line: Option<u64>) {
        let message = text.into();
        self.level = self.level.max(level);
        if let Some(h) = self.hits.iter_mut().find(|h| h.message == message) {
            h.count += 1;
            return;
        }
        if self.hits.len() < 100 || level >= 2 && self.hits.len() < 125 {
            self.hits.push(Hit {
                level,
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
fn inspect(p: &Path, r: &mut Item, stop: &AtomicBool, budget: &mut usize) -> io::Result<()> {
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
            if magic.starts_with(b"MZ") || magic.starts_with(b"\x7fELF") {
                r.add(2, "Исполняемый файл среди модов", None)
            }
            r.description = "Отдельный файл вне JAR".into();
            if r.size <= 8 * 1024 * 1024 {
                logs::scan(f, r, stop, budget, "")?
            } else {
                r.fail("Файл вне JAR больше 8 МиБ • вычислен только SHA-512")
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
