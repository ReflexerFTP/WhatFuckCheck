//! Evidence from the selected local JVM and saved Flight Recorder sessions.
//! No agent is installed. jcmd starts only the built-in recorder requested by the user.
pub(crate) mod past;
use crate::{
    detection::DOOMSDAY,
    engine::{Item, Report},
    State,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tauri::Manager;
type Answer<T> = Result<T, String>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
fn storage(app: &tauri::AppHandle) -> Answer<PathBuf> {
    let root = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("sessions");
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    if crate::discovery::linked(&root) {
        return Err("Каталог записей является ссылкой".into());
    }
    Ok(root)
}
fn jdk() -> Answer<PathBuf> {
    let root = PathBuf::from(std::env::var_os("ProgramFiles").ok_or("Недоступен Program Files")?);
    for vendor in [
        "Microsoft",
        "Java",
        "Eclipse Adoptium",
        "Amazon Corretto",
        "BellSoft",
        "Zulu",
    ] {
        let Ok(dirs) = fs::read_dir(root.join(vendor)) else {
            continue;
        };
        let mut candidates = vec![];
        for d in dirs.flatten() {
            let p = d.path();
            let Ok(text) = fs::read_to_string(p.join("release")) else {
                continue;
            };
            let v = text
                .lines()
                .find_map(|s| s.strip_prefix("JAVA_VERSION=\""))
                .and_then(|s| s.split('.').next())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or_default();
            let bin = p.join("bin");
            if v >= 21 && bin.join("jcmd.exe").is_file() && bin.join("java.exe").is_file() {
                candidates.push((v, bin))
            }
        }
        if let Some((_, dir)) = candidates.into_iter().max() {
            return Ok(dir);
        }
    }
    Err("Для проверки JVM нужен JDK 21 или новее в Program Files".into())
}
fn command(path: &Path) -> Command {
    let mut c = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x08000000);
    }
    for k in [
        "JAVA_TOOL_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "_JAVA_OPTIONS",
        "CLASSPATH",
        "JDK_JAVAC_OPTIONS",
    ] {
        c.env_remove(k);
    }
    if let Some(p) = path.parent() {
        c.current_dir(p);
    }
    c.stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    c
}
fn execute(c: &mut Command, timeout: u64) -> Answer<String> {
    let mut child = c
        .spawn()
        .map_err(|e| format!("Ошибка запуска диагностики: {e}"))?;
    let mut out = child.stdout.take().ok_or("Нет вывода JDK")?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut out)
            .take(16 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes);
        bytes
    });
    let wait = Instant::now();
    let ok = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s.success(),
            Ok(None) if wait.elapsed() < Duration::from_secs(timeout) => {
                std::thread::sleep(Duration::from_millis(60))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    let raw = reader
        .join()
        .map_err(|_| "Не удалось прочитать вывод JDK")?;
    if !ok || raw.len() > 16 * 1024 * 1024 {
        return Err("JDK не завершил проверку. Проверьте доступ к JVM и формат записи.".into());
    }
    Ok(String::from_utf8_lossy(&raw).into_owned())
}
fn processes() -> Vec<(u32, String)> {
    let Some(system) = std::env::var_os("SystemRoot") else {
        return vec![];
    };
    let mut c = command(&PathBuf::from(system).join("System32/tasklist.exe"));
    c.args(["/FO", "CSV", "/NH"]);
    execute(&mut c, 12)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| {
            let mut v = line.trim().trim_matches('"').split("\",\"");
            let name = v.next()?;
            if !matches!(
                name.to_ascii_lowercase().as_str(),
                "java.exe" | "javaw.exe" | "pulsejvm.exe"
            ) {
                return None;
            }
            let pid = v.next()?.parse::<u32>().ok()?;
            (pid > 0).then(|| (pid, name.to_string()))
        })
        .collect()
}
fn diag(bin: &Path, pid: u32, args: &[&str]) -> Answer<String> {
    if pid == 0 {
        return Err("Не выбран клиент".into());
    }
    let mut c = command(&bin.join("jcmd.exe"));
    c.arg(pid.to_string()).args(args);
    let text = execute(&mut c, 24)?;
    if text.contains("Exception:")
        || text.contains("Could not")
        || text.contains("Could not find")
        || text.contains("Unknown diagnostic")
        || text.contains("not available")
    {
        return Err("Эта JVM не поддерживает запрошенную диагностику или завершена".into());
    }
    Ok(text)
}
fn key(s: &str) -> String {
    s.trim().replace('/', "\\").to_lowercase()
}
fn marker(c: &str) -> bool {
    matches!(
        c,
        "net.java.f"
            | "net.java.g"
            | "net.java.h"
            | "net.java.i"
            | "net.java.k"
            | "net.java.l"
            | "net.java.n"
            | "net.java.r"
            | "net.java.s"
            | "net.java.t"
            | "net.java.y"
            | "mod_d"
    )
}
fn game(c: &str) -> bool {
    matches!(
        c,
        "net.minecraft.client.main.Main"
            | "net.minecraft.client.Minecraft"
            | "net.minecraft.client.MinecraftClient"
            | "net.minecraft.class_310"
            | "net.minecraft.client.MinecraftGame"
    )
}
fn family(s: &BTreeSet<String>) -> bool {
    s.contains("net.java.f")
        && s.contains("net.java.n")
        && s.intersection(
            &[
                "net.java.g",
                "net.java.l",
                "net.java.i",
                "net.java.k",
                "net.java.y",
                "mod_d",
            ]
            .map(String::from)
            .into_iter()
            .collect(),
        )
        .count()
            >= 2
}
#[derive(Default, Serialize, Deserialize, Clone)]
struct Session {
    pid: u32,
    started: u64,
    classes: BTreeSet<String>,
    #[serde(default)]
    known: BTreeMap<String, u64>,
}
impl Session {
    fn id(&self) -> String {
        format!("WFC_{}_{}", self.pid, self.started)
    }
    fn record(&self, dir: &Path) -> PathBuf {
        dir.join(self.id()).with_extension("jfr")
    }
    fn save(&self, dir: &Path) -> Answer<()> {
        let path = self.record(dir).with_extension("json");
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, serde_json::to_vec(self).map_err(|e| e.to_string())?)
            .and_then(|_| fs::rename(tmp, path))
            .map_err(|e| e.to_string())
    }
}
fn load(p: &Path) -> Option<Session> {
    let f = fs::File::open(p.with_extension("json")).ok()?;
    let s: Session = serde_json::from_reader(f.take(1024 * 1024)).ok()?;
    (p.file_stem()?.to_str()? == s.id()).then_some(s)
}
fn find_client(text: &str) -> Answer<BTreeSet<String>> {
    let mut found = false;
    let mut set = BTreeSet::new();
    for line in text.lines() {
        let class = line
            .trim_start_matches([' ', '|', '-', '+'])
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if game(class) {
            found = true
        }
        if marker(class) {
            set.insert(class.to_owned());
        }
    }
    if !found {
        return Err(
            "В выбранной JVM не найден клиент Minecraft. Дождитесь главного меню игры.".into(),
        );
    }
    Ok(set)
}
fn remember_downloads(s: &mut Session) {
    let Some(user) = std::env::var_os("USERPROFILE") else {
        return;
    };
    let folder = PathBuf::from(user).join("Downloads");
    if crate::discovery::linked(&folder) {
        return;
    }
    let Ok(files) = fs::read_dir(folder) else {
        return;
    };
    for f in files.flatten() {
        let path = f.path();
        if !path
            .extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("jar"))
            || crate::discovery::linked(&path)
        {
            continue;
        }
        // Exact sample only. Do not retain paths to other downloads.
        if !f.metadata().is_ok_and(|m| m.len() == 3_061_232) {
            continue;
        }
        let Ok(mut file) = fs::File::open(&path) else {
            continue;
        };
        let mut h = Sha512::new();
        if std::io::copy(&mut (&mut file).take(3_061_233), &mut h).is_ok()
            && format!("{:x}", h.finalize()) == DOOMSDAY
        {
            s.known
                .entry(key(&path.to_string_lossy()))
                .or_insert_with(now);
        }
    }
}
fn start(bin: &Path, dir: &Path, pid: u32, observe: bool) -> Answer<Session> {
    if !processes().iter().any(|(id, _)| *id == pid) {
        return Err("Выберите запущенный клиент Java".into());
    }
    let classes = find_client(&diag(bin, pid, &["VM.class_hierarchy"])?)?;
    let mut session = Session {
        pid,
        started: now(),
        classes,
        ..Default::default()
    };
    if observe {
        remember_downloads(&mut session)
    }
    let cfg = dir.join("events-v1.jfc");
    if crate::discovery::linked(&cfg) {
        return Err("Недоступен профиль JFR".into());
    }
    fs::write(&cfg, include_bytes!("../jfr/session.jfc")).map_err(|e| e.to_string())?;
    let file = session.record(dir);
    if file.exists() {
        return Err("Имя сеанса занято".into());
    }
    let text = diag(
        bin,
        pid,
        &[
            "JFR.start",
            &format!("name={}", session.id()),
            &format!("settings=\"{}\"", cfg.display()),
            "duration=2h",
            "maxsize=64m",
            "dumponexit=true",
            &format!("filename=\"{}\"", file.display()),
        ],
    )?;
    if !text.contains("Started recording") {
        return Err("Не удалось начать запись JFR в этой JVM".into());
    }
    if let Err(e) = session.save(dir) {
        let _ = diag(bin, pid, &["JFR.stop", &format!("name={}", session.id())]);
        return Err(e);
    }
    Ok(session)
}
fn finish(bin: &Path, root: &Path, s: &Session) -> Answer<PathBuf> {
    let path = s.record(root);
    if !path.metadata().is_ok_and(|m| m.len() > 0) {
        let result = diag(bin, s.pid, &["JFR.stop", &format!("name={}", s.id())]);
        if result.is_err() && !path.is_file() {
            return Err("Нет готовой записи. Возможно, процесс игры завершён аварийно.".into());
        }
    }
    for _ in 0..30 {
        if path.metadata().is_ok_and(|m| m.len() > 0) {
            return Ok(path);
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err("JVM не сохранила файл записи".into())
}
fn decode(bin: &Path, path: &Path) -> Answer<String> {
    if !path.is_file()
        || crate::discovery::linked(path)
        || path.metadata().map_err(|e| e.to_string())?.len() > 256 * 1024 * 1024
    {
        return Err("Нужен обычный файл JFR до 256 МиБ".into());
    }
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    fs::write(
        tmp.path().join("WfcRead.class"),
        include_bytes!(concat!(env!("OUT_DIR"), "/WfcRead.class")),
    )
    .map_err(|e| e.to_string())?;
    let mut c = command(&bin.join("java.exe"));
    c.args(["-Xmx192m", "-cp"])
        .arg(tmp.path())
        .arg("WfcRead")
        .arg(path);
    execute(&mut c, 55)
}

fn analyze(rows: &str, session: Option<&Session>, path: &Path) -> Answer<Report> {
    let mut report = Report {
        standalone: true,
        root: format!(
            "JVM · {}",
            path.file_name().unwrap_or_default().to_string_lossy()
        ),
        date: now() / 1000,
        ..Default::default()
    };
    let mut item = Item {
        path: report.root.clone(),
        kind: "jvm".into(),
        ..Default::default()
    };
    let mut ops = BTreeMap::new();
    let mut changes = BTreeMap::new();
    let mut loaders: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut agents = vec![];
    let mut unloaded = BTreeSet::new();
    let mut complete = false;
    let mut event_count = 0;
    let mut game_seen = session.is_some();
    for row in rows.lines() {
        let p: Vec<_> = row.split('\t').collect();
        match p.as_slice() {
            ["END", count] => {
                complete = true;
                event_count = count.parse::<u64>().unwrap_or_default();
            }
            ["LOSS"] | ["LIMIT"] => item.fail("Запись неполная или превышен лимит событий"),
            ["UNAVAILABLE", kind] => item.fail(format!("В этой записи недоступны события {kind}")),
            ["AGENT", t, kind, id] => {
                agents.push((t.parse::<u64>().unwrap_or_default(), *kind, *id))
            }
            ["IN" | "OUT", _, name, loader] => {
                if game(name) {
                    game_seen = true
                }
                if marker(name) {
                    loaders
                        .entry(loader.to_string())
                        .or_default()
                        .insert(name.to_string());
                    if row.starts_with("OUT") {
                        unloaded.insert(*name);
                    }
                }
            }
            ["OP", when, id, frames] => {
                if id.parse::<u64>().is_ok_and(|v| v > 0) {
                    ops.insert(*id, (*when, *frames));
                }
            }
            ["CHANGE", _, id, target] if target.starts_with("net.minecraft.") => {
                changes.entry(*id).or_insert(*target);
            }
            _ => (),
        }
    }
    if !complete {
        return Err("JFR не прочитан полностью".into());
    }
    report
        .trace_status
        .push(format!("События JFR · {event_count}"));
    if !game_seen {
        report
            .warnings
            .push("Запись импортирована. Процесс Minecraft независимо не установлен.".into())
    }
    if let Some(s) = session {
        if !s.classes.is_empty() {
            loaders.insert("before".to_owned(), s.classes.clone());
        }
    }
    let matched = loaders.values().any(family);
    let mut dynamic = false;
    for (when, kind, id) in agents {
        dynamic = true;
        let name = id
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .chars()
            .take(100)
            .collect::<String>();
        let previous = session.and_then(|s| s.known.get(&key(id))).copied();
        let previously_verified =
            kind == "jdk.JavaAgent" && previous.is_some_and(|checked| checked <= when && when > 0);
        let source = if name.is_empty() {
            "без имени"
        } else {
            &name
        };
        let time = if when > 0 {
            format_time(when)
        } else {
            "время неизвестно".into()
        };
        if previously_verified && game_seen {
            item.signal("dd_link",3,format!("Динамическое подключение в Minecraft · {source} · {time}. До события SHA-512 по этому пути совпал с образцом Doomsday. Подмена по тому же пути не исключена."),None);
        } else {
            item.signal("dynamic",2,format!("JFR · {kind} · динамический агент {source} · {time}. Принадлежность к Doomsday не установлена."),None);
        }
    }
    let mut linked = false;
    for (id, target) in &changes {
        let Some((when, frames)) = ops.get(id) else {
            continue;
        };
        let direct = frames.split(',').any(|c| {
            c.to_ascii_lowercase()
                .split('.')
                .any(|segment| matches!(segment, "doomsday" | "doomsdayclient"))
        });
        let specific = matched && frames.split(',').any(|c| marker(c));
        if direct || specific {
            linked = true;
            let time = when
                .parse::<u64>()
                .ok()
                .map(format_time)
                .unwrap_or_default();
            item.signal("dd_stack",3,format!("Изменён {target} · операция {id} · {time}. В стеке признаки Doomsday: {frames}"),None);
        }
    }
    if matched {
        item.signal("class_set",2,"В JVM обнаружена группа имён классов из образца Doomsday. Совпадение имён не доказывает инжект.",None);
        if !unloaded.is_empty() {
            item.signal(
                "class_set",
                2,
                format!(
                    "JFR зарегистрировал выгрузку классов группы · {}",
                    unloaded.len()
                ),
                None,
            )
        }
    }
    if !changes.is_empty() && !linked {
        item.signal(
            "agent",
            1,
            format!(
                "Операций с классами Minecraft · {}. Связь с Doomsday не установлена.",
                changes.len()
            ),
            None,
        )
    }
    if !dynamic && !linked && !matched && changes.is_empty() {
        item.signal(
            "jvm_info",
            1,
            "Запись не содержит подтверждения инжекта Doomsday",
            None,
        )
    }
    if dynamic && matched && !linked {
        report.warnings.push(
            "Событие подключения и совпавшие имена классов могут относиться к разным компонентам."
                .into(),
        )
    }
    if !dynamic {
        report
            .trace_status
            .push("Динамические агенты не зафиксированы".into())
    }
    if let Some(s) = session {
        report.trace_status.push(format!(
            "PID {} · начало проверки {}",
            s.pid,
            format_time(s.started)
        ))
    }
    item.hits.sort_by_key(|h| std::cmp::Reverse(h.level));
    report.items.push(item);
    Ok(report)
}
fn format_time(ms: u64) -> String {
    // Gregorian date from days since Unix epoch.
    let z = (ms / 86400000) as i64 + 719468;
    let era = z / 146097;
    let d = z - era * 146097;
    let y = (d - d / 1460 + d / 36524 - d / 146096) / 365;
    let day = d - (365 * y + y / 4 - y / 100);
    let mp = (5 * day + 2) / 153;
    let dom = day - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + era * 400 + i64::from(month <= 2);
    format!(
        "{dom:02}.{month:02}.{year} {:02}:{:02}:{:02} UTC",
        (ms / 3600000) % 24,
        (ms / 60000) % 60,
        (ms / 1000) % 60
    )
}
#[derive(Default)]
pub struct Active(pub std::sync::Mutex<Option<String>>);
fn entries(root: &Path) -> Vec<String> {
    let mut files = vec![];
    if let Ok(dir) = fs::read_dir(root) {
        for e in dir.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("WFC_")
                && n.ends_with(".jfr")
                && e.metadata().is_ok_and(|m| m.is_file() && m.len() > 0)
                && !crate::discovery::linked(&e.path())
            {
                files.push(n)
            }
        }
    }
    files.sort_by_key(|s| std::cmp::Reverse(s.rsplit('_').next().unwrap_or("").to_string()));
    files.truncate(100);
    files
}
#[tauri::command]
pub async fn jvm_info(app: tauri::AppHandle) -> Answer<serde_json::Value> {
    tauri::async_runtime::spawn_blocking(move || {
        let root = storage(&app)?;
        let pids = processes();
        let state = app.state::<Active>();
        let mut active = state.0.lock().unwrap();
        if active.as_ref().is_some_and(|name| {
            let path = root.join(name);
            path.metadata().is_ok_and(|m| m.len() > 0)
                || load(&path).is_some_and(|s| !pids.iter().any(|(pid, _)| *pid == s.pid))
        }) {
            *active = None;
        }
        Ok(serde_json::json!({
            "processes": pids, "sessions": entries(&root),
            "active": active.clone(), "jdk": jdk().is_ok()
        }))
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
pub async fn jvm_action(
    app: tauri::AppHandle,
    state: tauri::State<'_, Arc<State>>,
    action: String,
    pid: u32,
    file: String,
    downloads: bool,
) -> Answer<Option<serde_json::Value>> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _g = super::start(&st.scanning, &st.scan_stop)?;
        let root = storage(&app)?;
        let bin = jdk()?;
        if action == "quick" {
            let r = past::inspect(&bin, pid)?;
            let json = serde_json::to_value(&r).map_err(|e| e.to_string())?;
            *st.last.lock().unwrap() = Some(r);
            return Ok(Some(json));
        }
        let (path, session) = match action.as_str() {
            "import" => {
                let Some(p) = rfd::FileDialog::new()
                    .set_title("Запись Java Flight Recorder")
                    .add_filter("JFR", &["jfr"])
                    .pick_file()
                else {
                    return Ok(None);
                };
                (p, None)
            }
            "open" => {
                if !entries(&root).contains(&file) {
                    return Err("Нет такой записи".into());
                }
                let path = root.join(file);
                let meta = load(&path);
                (path, meta)
            }
            "finish" => {
                let name = app
                    .state::<Active>()
                    .0
                    .lock()
                    .unwrap()
                    .clone()
                    .ok_or("Нет активной записи")?;
                let meta_path = root.join(name);
                let s = load(&meta_path).ok_or("Не найдены метаданные сеанса")?;
                let p = finish(&bin, &root, &s)?;
                let s = load(&meta_path).unwrap_or(s);
                *app.state::<Active>().0.lock().unwrap() = None;
                (p, Some(s))
            }
            "start" => {
                if app.state::<Active>().0.lock().unwrap().is_some() {
                    return Err("Завершите текущую запись".into());
                }
                let s = start(&bin, &root, pid, downloads)?;
                let filename = format!("{}.jfr", s.id());
                *app.state::<Active>().0.lock().unwrap() = Some(filename.clone());
                if downloads {
                    watch(app.clone(), root.clone(), s, filename)
                }
                return Ok(None);
            }
            _ => return Err("Неизвестный режим JVM".into()),
        };
        let rows = decode(&bin, &path)?;
        let r = analyze(&rows, session.as_ref(), &path)?;
        let json = serde_json::to_value(&r).map_err(|e| e.to_string())?;
        *st.last.lock().unwrap() = Some(r);
        Ok(Some(json))
    })
    .await
    .map_err(|e| e.to_string())?
}
fn watch(app: tauri::AppHandle, dir: PathBuf, mut session: Session, name: String) {
    std::thread::spawn(move || {
        let deadline = Instant::now();
        while deadline.elapsed() < Duration::from_secs(7200) {
            std::thread::sleep(Duration::from_secs(3));
            if app.state::<Active>().0.lock().unwrap().as_ref() != Some(&name)
                || session.record(&dir).metadata().is_ok_and(|m| m.len() > 0)
            {
                break;
            }
            let old = session.known.len();
            remember_downloads(&mut session);
            if session.known.len() != old {
                let _ = session.save(&dir);
            }
        }
    });
}
#[cfg(test)]
mod tests {
    use super::*;
    fn categories(rows: &str, s: Option<&Session>) -> Vec<String> {
        let r = analyze(&format!("{rows}\nEND\t8\n"), s, Path::new("test.jfr")).unwrap();
        r.items[0].hits.iter().map(|h| h.category.clone()).collect()
    }
    #[test]
    fn deleted_after_dynamic_load() {
        let temp = tempfile::tempdir().unwrap();
        let p = temp.path().join("gone.jar");
        fs::write(&p, b"inert test placeholder").unwrap();
        let mut session = Session {
            pid: 42,
            started: 55,
            ..Default::default()
        };
        session.known.insert(key(&p.to_string_lossy()), 100);
        session.save(temp.path()).unwrap();
        fs::remove_file(&p).unwrap();
        let s = load(&session.record(temp.path())).unwrap();
        let event = format!("AGENT\t500\tjdk.JavaAgent\t{}", p.display());
        assert_eq!(categories(&event, Some(&s)), ["dd_link"]);
        assert_eq!(categories(&event, None), ["dynamic"]);
        assert_eq!(
            categories(&event.replace("500", "50"), Some(&s)),
            ["dynamic"]
        );
        assert_eq!(
            categories("AGENT\t500\tjdk.JavaAgent\tother.jar", Some(&s)),
            ["dynamic"]
        );
        assert_eq!(categories("", Some(&s)), ["jvm_info"]);
    }
    #[test]
    fn match_only_same_operation() {
        let sample="OUT\t12\tnet.java.f\t9\nIN\t11\tnet.java.n\t9\nIN\t10\tnet.java.g\t9\nIN\t10\tnet.java.l\t9\nOP\t12\t45\tnet.java.g\nCHANGE\t12\t45\tnet.minecraft.class_310";
        assert!(categories(sample, None).contains(&"dd_stack".to_owned()));
        assert!(!categories(
            &sample.replace("12\t45\tnet.minecraft", "12\t46\tnet.minecraft"),
            None
        )
        .contains(&"dd_stack".to_owned()));
        assert!(
            !categories(&sample.replace("net.java.f\t9", "net.java.f\t2"), None)
                .contains(&"dd_stack".to_owned())
        );
        assert_eq!(
            categories(
                "OP\t12\t56\t\nCHANGE\t12\t56\tnet.minecraft.class_310",
                None
            ),
            ["agent"]
        );
    }
    #[test]
    fn requires_client() {
        assert!(find_client("|--java.lang.String/0x001").is_err());
        assert!(find_client("|--net.minecraft.client.main.Main/0x00012").is_ok());
        assert_eq!(format_time(0), "01.01.1970 00:00:00 UTC");
    }
    #[test]
    #[ignore = "JDK 21 JFR format test with synthetic events only"]
    fn replay_deleted_jar() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = jdk().unwrap();
        let dir = tmp.path();
        let file = dir.join("Fixture.java");
        fs::write(
            &file,
            r#"
import java.nio.file.Path;
import jdk.jfr.*;
public class Fixture {
    @Name("jdk.JavaAgent")
    static class Sample extends Event {
        String name;
        boolean dynamic;
        @Timestamp(Timestamp.MILLISECONDS_SINCE_EPOCH) long initializationTime;
    }
    public static void main(String[] args) throws Exception {
        try (Recording r = new Recording()) {
            r.enable(Sample.class);
            r.start();
            for(boolean dynamic: new boolean[]{false,true}) {
                var sample=new Sample();
                sample.dynamic=dynamic;
                sample.name=dynamic?args[0]:"startup.jar";
                sample.initializationTime=System.currentTimeMillis();
                sample.commit();
            }
            r.stop();
            r.dump(Path.of(args[1]));
        }
    }
}"#,
        )
        .unwrap();
        let jar = dir.join("тест файла.jar");
        fs::write(&jar, b"inert placeholder").unwrap();
        let mut s = Session {
            pid: 7,
            started: now(),
            ..Default::default()
        };
        s.known.insert(key(&jar.to_string_lossy()), now());
        s.save(dir).unwrap();
        let path = s.record(dir);
        execute(
            command(&bin.join("java.exe"))
                .arg(file)
                .arg(&jar)
                .arg(&path),
            30,
        )
        .unwrap();
        fs::remove_file(jar).unwrap();
        let rows = decode(&bin, &path).unwrap();
        assert!(!rows.contains("startup.jar"));
        let report = analyze(&rows, load(&path).as_ref(), &path).unwrap();
        assert_eq!(report.items[0].hits[0].category, "dd_link");
        let imported = analyze(&rows, None, &path).unwrap();
        assert_eq!(imported.items[0].hits[0].category, "dynamic");
    }
    #[test]
    #[ignore = "JDK 21 integration test with inert local process"]
    fn real_recording() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("JFR test");
        fs::create_dir(&dir).unwrap();
        let bin = jdk().unwrap();
        let file = dir.join("Main.java");
        fs::write(&file,br#"package net.minecraft.client.main;
import java.net.*;
public class Main{
 static void load()throws Exception{
  try(var l=new URLClassLoader(new URL[]{Main.class.getProtectionDomain().getCodeSource().getLocation()},null)){
    Class.forName("net.minecraft.client.main.Harmless",true,l);
  }
 }
 public static void main(String[] args)throws Exception{load();System.gc();Thread.sleep(55000);}
}
class Harmless{}"#).unwrap();
        execute(
            command(&bin.join("javac.exe"))
                .arg("-d")
                .arg(&dir)
                .arg(file),
            15,
        )
        .unwrap();
        let mut child = command(&bin.join("java.exe"))
            .arg("-cp")
            .arg(&dir)
            .arg("net.minecraft.client.main.Main")
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let result = (|| -> Answer<()> {
            let before = past::inspect(&bin, child.id())?;
            assert!(!before.items[0].partial);
            assert_eq!(before.items[0].level, 1);
            assert!(before
                .trace_status
                .iter()
                .any(|t| t.starts_with("выгрузка · ") && !t.ends_with("· 0")));
            assert!(entries(&dir).is_empty());
            let s = start(&bin, &dir, child.id(), false)?;
            std::thread::sleep(Duration::from_secs(1));
            let path = finish(&bin, &dir, &s)?;
            let content = decode(&bin, &path)?;
            assert!(content.contains("END\t"));
            let r = analyze(&content, Some(&s), &path)?;
            assert!(r.items[0].level <= 1);
            Ok(())
        })();
        let _ = child.kill();
        let _ = child.wait();
        result.unwrap();
    }
}
