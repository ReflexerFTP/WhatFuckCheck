//! Read only diagnostics already retained by the selected Minecraft JVM.
use super::*;

#[derive(Default)]
pub(crate) struct Past {
    unloaded: BTreeSet<String>,
    loaded: BTreeSet<String>,
    changes: usize,
    first: Option<u64>,
    last: Option<f64>,
}
impl Past {
    pub(crate) fn observe(&mut self, line: &str, position: Option<u64>) {
        let Some(rest) = line.trim().strip_prefix("Event: ") else {
            return;
        };
        let Some(time) = rest
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.)
        else {
            return;
        };
        let (names, raw) = if let Some((_, tail)) = rest.split_once("Unloading class ") {
            let Some(name) = tail.split('\'').nth(1) else {
                return;
            };
            (&mut self.unloaded, name)
        } else if let Some((_, tail)) = rest.split_once("Loading class ") {
            (
                &mut self.loaded,
                tail.split_whitespace().next().unwrap_or(""),
            )
        } else {
            if rest.contains("redefined")
                || rest.contains("redefining")
                || rest.contains("redefine class")
            {
                if rest.contains("net/minecraft/") || rest.contains("net.minecraft.") {
                    self.changes += 1;
                }
            }
            return;
        };
        if raw.len() > 80 {
            return;
        }
        let cls = raw.replace('/', ".");
        if marker(&cls) {
            names.insert(cls);
            self.first = self.first.or(position);
            self.last = Some(self.last.unwrap_or_default().max(time));
        }
    }
    pub(crate) fn signals(&self, item: &mut Item) {
        let all: BTreeSet<_> = self.loaded.union(&self.unloaded).cloned().collect();
        if family(&all) {
            let action = if family(&self.unloaded) {
                "Выгрузка группы классов"
            } else {
                "Группа классов в журнале загрузки и выгрузки"
            };
            item.signal("past_classes",2,format!("{action} · совпадение с именами из образца Doomsday. Разных имён при загрузке — {}, при выгрузке — {}. Последнее совпадение через {:.3} с после старта JVM. Имена не доказывают инжект.",self.loaded.len(),self.unloaded.len(),self.last.unwrap_or_default()),self.first)
        }
        if self.changes > 0 {
            item.signal(
                "agent",
                1,
                format!(
                    "В журнале JVM есть изменения классов Minecraft · {}. Причина неизвестна.",
                    self.changes
                ),
                None,
            );
        }
    }
}
pub(super) fn inspect(bin: &Path, pid: u32) -> Answer<Report> {
    if !processes().iter().any(|(id, _)| *id == pid) {
        return Err("Выберите запущенный процесс Minecraft".into());
    }
    let current = find_client(&diag(bin, pid, &["VM.class_hierarchy"])?)?;
    let title = format!("Minecraft · PID {pid}");
    let mut r = Report {
        standalone: true,
        root: title.clone(),
        date: now() / 1000,
        ..Default::default()
    };
    let mut item = Item {
        path: title,
        kind: "jvm".into(),
        ..Default::default()
    };
    let mut past = Past::default();
    for (key, header, label) in [
        ("unload", "Classes unloaded", "выгрузка"),
        ("load", "Classes loaded", "загрузка"),
        ("redef", "Classes redefined", "изменения"),
    ] {
        match diag(bin, pid, &["VM.events", &format!("log={key}")]) {
            Ok(out) if out.lines().any(|l| l.starts_with(header)) => {
                let mut count = 0;
                for line in out.lines().filter(|l| l.starts_with("Event: ")) {
                    count += 1;
                    past.observe(line, None);
                }
                r.trace_status.push(format!("{label} · {count}"));
            }
            _ => item.fail(format!("JVM не предоставила журнал «{label}»")),
        }
    }
    past.signals(&mut item);
    if family(&current) {
        item.signal("class_set",2,"Среди загруженных классов Minecraft есть группа имён из образца Doomsday. Это косвенный признак.",None)
    }
    if !item
        .hits
        .iter()
        .any(|h| matches!(h.category.as_str(), "class_set" | "past_classes"))
    {
        item.signal(
            "jvm_info",
            1,
            "Совпадений с группой классов образца в доступных данных нет.",
            None,
        )
    }
    r.trace_status.push(
        "Журналы ограничены текущим запуском и могут содержать только последние события.".into(),
    );
    item.hits.sort_by_key(|h| std::cmp::Reverse(h.level));
    r.items.push(item);
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unloaded_before_first_scan() {
        let mut p = Past::default();
        for (i, c) in ["f", "g", "l", "n"].into_iter().enumerate() {
            p.observe(
                &format!("Event: 3.40 Thread 0x123 Unloading class 0x100 'net/java/{c}'"),
                Some(20 + i as u64),
            )
        }
        let mut item = Item::default();
        p.signals(&mut item);
        assert_eq!(item.hits[0].category, "past_classes");
        assert_eq!(item.hits[0].line, Some(20));
        assert_eq!(item.level, 2);
    }
    #[test]
    fn no_single_or_chat_match() {
        let mut p = Past::default();
        for c in ["f", "g", "l", "n"] {
            p.observe(
                &format!("[CHAT] Event: 3.40 Unloading class 0x1 'net/java/{c}'"),
                None,
            );
        }
        p.observe("Event: 2.350 Loading class net/java/f done", None);
        let mut i = Item::default();
        p.signals(&mut i);
        assert!(i.hits.is_empty());
    }
}
