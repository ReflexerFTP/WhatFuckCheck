fn main() {
    // Recent MinGW runtimes already provide a Windows application manifest.
    if std::env::var("TARGET")
        .unwrap_or_default()
        .ends_with("windows-gnu")
    {
        let windows = tauri_build::WindowsAttributes::new_without_app_manifest();
        tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows)).unwrap();
    } else {
        tauri_build::build()
    }
}
