#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod archive;
mod detection;
mod discovery;
mod engine;
mod jvm;
mod logs;
#[cfg(test)]
mod tests;
mod traces;
use std::{
    collections::BTreeSet,
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};
use tauri::{ipc::Channel, Manager};

#[derive(Default)]
struct State {
    allowed: Mutex<BTreeSet<String>>,
    search_stop: AtomicBool,
    scan_stop: AtomicBool,
    searching: AtomicBool,
    scanning: AtomicBool,
    last: Mutex<Option<engine::Report>>,
}
struct Guard<'a>(&'a AtomicBool);
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst)
    }
}
fn start<'a>(flag: &'a AtomicBool, stop: &AtomicBool) -> Result<Guard<'a>, String> {
    if flag.swap(true, Ordering::SeqCst) {
        return Err("Проверка уже запущена".into());
    }
    stop.store(false, Ordering::SeqCst);
    Ok(Guard(flag))
}
#[tauri::command]
fn cancel(state: tauri::State<'_, Arc<State>>, search: bool) {
    (if search {
        &state.search_stop
    } else {
        &state.scan_stop
    })
    .store(true, Ordering::Relaxed);
}
#[tauri::command]
async fn discover(
    state: tauri::State<'_, Arc<State>>,
    deep: bool,
    on_event: Channel<discovery::Found>,
) -> Result<discovery::Found, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _g = start(&st.searching, &st.search_stop)?;
        let found = discovery::search(
            deep,
            || engine::cancelled(&st.search_stop),
            |out| {
                st.allowed.lock().unwrap().extend(out.paths.iter().cloned());
                let _ = on_event.send(out.clone());
            },
        );
        st.allowed
            .lock()
            .unwrap()
            .extend(found.paths.iter().cloned());
        Ok(found)
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
async fn select_folder(state: tauri::State<'_, Arc<State>>) -> Result<Option<String>, String> {
    let path = tauri::async_runtime::spawn_blocking(|| {
        rfd::FileDialog::new()
            .set_title("Папка сборки Minecraft")
            .pick_folder()
    })
    .await
    .map_err(|e| e.to_string())?;
    if let Some(p) = path {
        let s = p.to_string_lossy().into_owned();
        state.allowed.lock().unwrap().insert(s.clone());
        Ok(Some(s))
    } else {
        Ok(None)
    }
}
#[tauri::command]
async fn check(
    app: tauri::AppHandle,
    state: tauri::State<'_, Arc<State>>,
    root: String,
    online: bool,
    external: bool,
    history: bool,
    traces: bool,
    on_event: Channel<(usize, usize, String)>,
) -> Result<serde_json::Value, String> {
    let st = state.inner().clone();
    if !st.allowed.lock().unwrap().contains(&root) {
        return Err("Сначала выберите папку".into());
    }
    let storage = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("snapshots");
    tauri::async_runtime::spawn_blocking(move || {
        let _g = start(&st.scanning, &st.scan_stop)?;
        let p = PathBuf::from(root);
        if !p.is_dir() || discovery::linked(&p) {
            return Err("Папка недоступна или является ссылкой".into());
        }
        if discovery::server(&p) {
            return Err("Папка сервера. Выберите клиент Minecraft.".into());
        }
        let mut last = Instant::now();
        let mut r = engine::scan(&p, &storage, online, &st.scan_stop, |i, n, file| {
            if i == 0 || i == n || last.elapsed().as_millis() > 85 {
                let _ = on_event.send((i, n, file.into()));
                last = Instant::now();
            }
        });
        engine::enrich(
            &mut r,
            &storage,
            external,
            history,
            traces,
            &st.scan_stop,
            |i, n, file| {
                let _ = on_event.send((i, n, file.to_owned()));
            },
        );
        let json = serde_json::to_value(&r).map_err(|e| e.to_string())?;
        if !r.stopped {
            *st.last.lock().unwrap() = Some(r)
        }
        Ok(json)
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
async fn save_snapshot(
    app: tauri::AppHandle,
    state: tauri::State<'_, Arc<State>>,
) -> Result<(), String> {
    let storage = app
        .path()
        .app_local_data_dir()
        .map_err(|e| e.to_string())?
        .join("snapshots");
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let lock = st.last.lock().unwrap();
        let r = lock.as_ref().ok_or("Нет отчёта")?;
        if r.standalone
            || r.items.is_empty()
            || r.items.iter().any(|i| i.kind != "external" && i.partial)
            || r.warnings.iter().any(|w| w.starts_with("Не прочитано"))
        {
            return Err("Для снимка нужно завершить чтение всех файлов".into());
        }
        fs::create_dir_all(&storage).map_err(|e| e.to_string())?;
        let path = engine::snapshot_path(&storage, &r.root);
        let tmp = path.with_extension("tmp");
        fs::write(
            &tmp,
            serde_json::to_vec(&r.snapshot).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        fs::rename(tmp, path).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
async fn export_report(state: tauri::State<'_, Arc<State>>) -> Result<bool, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let data = serde_json::to_vec_pretty(st.last.lock().unwrap().as_ref().ok_or("Нет отчёта")?)
            .map_err(|e| e.to_string())?;
        if let Some(path) = rfd::FileDialog::new()
            .set_title("Сохранить отчёт")
            .add_filter("JSON", &["json"])
            .set_file_name("WhatFuckCheck.json")
            .save_file()
        {
            if path
                .extension()
                .is_none_or(|x| !x.eq_ignore_ascii_case("json"))
            {
                return Err("Выберите расширение .json".into());
            }
            fs::write(path, data).map_err(|e| e.to_string())?;
            Ok(true)
        } else {
            Ok(false)
        }
    })
    .await
    .map_err(|e| e.to_string())?
}
#[tauri::command]
async fn check_jar(
    traces: bool,
    state: tauri::State<'_, Arc<State>>,
) -> Result<Option<serde_json::Value>, String> {
    let st = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _g = start(&st.scanning, &st.scan_stop)?;
        let Some(files) = rfd::FileDialog::new()
            .set_title("Выберите JAR")
            .add_filter("JAR / ZIP", &["jar", "zip", "disabled"])
            .pick_files()
        else {
            return Ok(None);
        };
        let mut r = engine::Report {
            standalone: true,
            root: "Выбранные архивы".into(),
            date: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            ..Default::default()
        };
        for p in files {
            if discovery::linked(&p) {
                return Err("Ссылка пропущена".into());
            }
            r.items.push(engine::inspect_external(&p, &st.scan_stop));
            if engine::cancelled(&st.scan_stop) {
                return Ok(None);
            }
        }
        if traces {
            traces::inspect(&mut r, &st.scan_stop);
            if engine::cancelled(&st.scan_stop) {
                return Ok(None);
            }
        }
        let value = serde_json::to_value(&r).map_err(|e| e.to_string())?;
        *st.last.lock().unwrap() = Some(r);
        Ok(Some(value))
    })
    .await
    .map_err(|e| e.to_string())?
}
fn main() {
    tauri::Builder::default()
        .manage(Arc::new(State::default()))
        .manage(jvm::Active::default())
        .invoke_handler(tauri::generate_handler![
            jvm::jvm_info,
            jvm::jvm_action,
            discover,
            cancel,
            select_folder,
            check,
            check_jar,
            save_snapshot,
            export_report
        ])
        .run(tauri::generate_context!())
        .expect("Не удалось запустить WhatFuckCheck");
}
