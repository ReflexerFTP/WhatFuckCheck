use serde::Serialize;
use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    time::Instant,
};
use walkdir::WalkDir;

// WalkDir caches these attributes on Windows. Do not reopen every directory.
pub fn entry_linked(entry: &walkdir::DirEntry) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        entry
            .metadata()
            .map_or(true, |m| m.file_attributes() & 0x400 != 0)
    }
    #[cfg(not(windows))]
    {
        entry.path_is_symlink()
    }
}

#[cfg(windows)]
pub fn linked(p: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 != 0)
}
#[cfg(not(windows))]
pub fn linked(p: &Path) -> bool {
    p.is_symlink()
}

#[cfg(windows)]
fn drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|s| unsafe {
            GetDriveTypeW(format!("{s}\0").encode_utf16().collect::<Vec<_>>().as_ptr()) == 3
        })
        .map(PathBuf::from)
        .collect()
}
#[cfg(not(windows))]
fn drives() -> Vec<PathBuf> {
    vec![]
}

pub fn looks_like(p: &Path) -> bool {
    let n = p
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    let has = |s: &str| p.join(s).is_dir();
    if p.join("options.txt").is_file()
        && [
            "logs",
            "mods",
            "saves",
            "resourcepacks",
            "versions",
            "config",
            "screenshots",
        ]
        .iter()
        .any(|d| has(d))
    {
        return true;
    }
    if [
        "launcher_profiles.json",
        "launcher_profiles_microsoft_store.json",
        "minecraft.jar",
        "servers.dat",
        "optionsof.txt",
    ]
    .iter()
    .any(|f| p.join(f).is_file())
    {
        return true;
    }
    if has("versions") && (has("assets") || has("libraries")) {
        return true;
    }
    if has("mods") && (has("config") || has("resourcepacks") || has("saves") || has("logs")) {
        return true;
    }
    if has("crash-reports") && (has("logs") || has("mods")) {
        return true;
    }
    if has("logs")
        && p.join("logs/latest.log").is_file()
        && (has("config")
            || has("resourcepacks")
            || has("saves")
            || p.join("server.properties").exists())
    {
        return true;
    }
    if n.contains("minecraft") || p.join("instance.cfg").exists() || p.join("profile.json").exists()
    {
        return [
            "mods",
            "versions",
            "crash-reports",
            "logs",
            "resourcepacks",
            "saves",
            "assets",
            "config",
            "javaDownloads",
        ]
        .iter()
        .any(|d| has(d));
    }
    false
}

#[derive(Default, Serialize, Clone)]
pub struct Found {
    pub paths: BTreeSet<String>,
    visited: u64,
    skipped: u64,
    pub stopped: bool,
}
impl Found {
    fn check(&mut self, p: &Path) {
        if !linked(p) && looks_like(p) {
            self.paths.insert(p.to_string_lossy().into_owned());
        }
    }
}
pub fn search(deep: bool, stop: impl Fn() -> bool, mut progress: impl FnMut(&Found)) -> Found {
    let mut out = Found::default();
    let mut roots = vec![];
    for (envkey, suffixes) in [
        (
            "APPDATA",
            &[
                ".minecraft",
                ".tlauncher",
                "PrismLauncher/instances",
                "ModrinthApp/profiles",
                "com.modrinth.theseus/profiles",
                "MultiMC/instances",
                "ATLauncher/instances",
                "GDLauncher",
                "LegacyLauncher",
                ".legacy",
                "FjordLauncher/instances",
            ][..],
        ),
        (
            "USERPROFILE",
            &[
                "curseforge/minecraft/Instances",
                ".lunarclient",
                ".minecraft",
                "Games",
                "Documents/Curse/Minecraft/Instances",
                "Desktop",
                "Downloads",
            ][..],
        ),
        (
            "LOCALAPPDATA",
            &[
                "Packages/Microsoft.4297127D64EC6_8wekyb3d8bbwe/LocalCache/Local/game",
                "Programs/PrismLauncher/instances",
                "GDLauncher_Carbon/data/instances",
            ][..],
        ),
    ] {
        if let Some(home) = env::var_os(envkey) {
            for suffix in suffixes {
                let p =
                    PathBuf::from(&home).join(suffix.replace('/', std::path::MAIN_SEPARATOR_STR));
                if p.is_dir() && !linked(&p) {
                    out.check(&p);
                    roots.push((p, 4))
                }
            }
        }
    }
    for base in drives() {
        if let Ok(entries) = fs::read_dir(&base) {
            for entry in entries.flatten() {
                let n = entry.file_name().to_string_lossy().to_lowercase();
                if [
                    "mine",
                    "game",
                    "launch",
                    "prism",
                    "curseforge",
                    "modrinth",
                    "multimc",
                ]
                .iter()
                .any(|k| n.contains(k))
                    && entry.path().is_dir()
                    && !linked(&entry.path())
                {
                    roots.push((entry.path(), 5))
                }
            }
        }
        if deep {
            roots.push((base, usize::MAX))
        }
    }
    roots.sort_by_key(|r| r.1);
    progress(&out);
    let mut last = Instant::now();
    for (dir, depth) in roots {
        let mut it = WalkDir::new(dir)
            .follow_root_links(false)
            .max_depth(depth)
            .into_iter();
        while let Some(entry) = it.next() {
            if stop() {
                out.stopped = true;
                return out;
            }
            let Ok(e) = entry else {
                out.skipped += 1;
                continue;
            };
            if e.file_type().is_dir() {
                out.visited += 1;
                let n = e.file_name().to_string_lossy().to_ascii_lowercase();
                if matches!(
                    n.as_str(),
                    "windows"
                        | "$recycle.bin"
                        | "system volume information"
                        | "winsxs"
                        | ".git"
                        | "node_modules"
                        | "windowsapps"
                ) || entry_linked(&e)
                {
                    it.skip_current_dir();
                    continue;
                }
                if matches!(n.as_str(), ".minecraft" | "minecraft") {
                    out.check(e.path());
                }
                if matches!(
                    n.as_str(),
                    "mods"
                        | "logs"
                        | "versions"
                        | "crash-reports"
                        | "resourcepacks"
                        | "saves"
                        | "javadownloads"
                        | "assets"
                ) {
                    if let Some(p) = e.path().parent() {
                        out.check(p);
                    }
                }
                if last.elapsed().as_millis() > 300 {
                    progress(&out);
                    last = Instant::now();
                }
            } else if matches!(
                e.file_name().to_str(),
                Some(
                    "options.txt"
                        | "launcher_profiles.json"
                        | "launcher_profiles_microsoft_store.json"
                        | "instance.cfg"
                        | "servers.dat"
                        | "minecraft.jar"
                        | "optionsof.txt"
                )
            ) {
                if let Some(p) = e.path().parent() {
                    out.check(p);
                }
            }
        }
    }
    out
}
