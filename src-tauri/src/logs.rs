use crate::engine::{cancelled, Item};
use aho_corasick::AhoCorasick;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::{
    io::{self, BufRead, BufReader, Read},
    sync::{atomic::AtomicBool, LazyLock},
};

pub const SIGS: &[&str] = &[
    "killaura",
    "kill_aura",
    "kill-aura",
    "aimbot",
    "aimassist",
    "triggerbot",
    "autocrystal",
    "xray",
    "x-ray",
    "wallhack",
    "chestesp",
    "playeresp",
    "freecam",
    "autoattack",
    "antiknockback",
    "meteorclient",
    "meteor-client",
    "wurstclient",
    "liquidbounce",
    "aristois",
    "bleachhack",
    "baritone",
    "impactclient",
    "futureclient",
    "inertia-client",
    "thunderhack",
    "vapeclient",
    "autototem",
    "crystalaura",
    "reachhack",
    "nukerhack",
    "autoclicker",
    "bypassanticheat",
    "velocityhack",
    "nofallhack",
    "inventorymove",
    "scaffoldhack",
    "packetfly",
    "speedhack",
    "flightmodule",
    "autoarmor",
    "hitboxexpander",
    "autopot",
    "entityesp",
    "mobaura",
    "infiniteaura",
    "cheststealer",
    "autoclick",
    "elytrafly",
    "multiaura",
    "criticalshack",
    "bowaimbot",
    "airjump",
    "antibotmodule",
    "ghostclient",
    "ravenclient",
    "wurstminecraft",
    "meteor_client",
];
pub static MATCH: LazyLock<AhoCorasick> = LazyLock::new(|| {
    aho_corasick::AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(SIGS)
        .unwrap()
});
static TS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[?(?:\d{2,4}[-/.]\d\d[-/.]\d{2,4}[ T])?(\d\d):(\d\d):(\d\d)").unwrap()
});
static EX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|Caused by:\s*|Exception in thread [^ ]+ )([\w.$]+(?:Exception|Error))\b")
        .unwrap()
});
static CLEARED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:log(?:s| file)? (?:was |were )?(?:cleared|deleted|truncated)|(?:clear|delete|clean)(?:ing|ed)? (?:the )?logs?\b|логи? (?:был[аи]? )?(?:очищен|удал[её]н)|строк[аи] удален[аы]|\[(?:redacted|deleted|removed)\]|<removed>)").unwrap()
});
fn cause(line: &str) -> Option<&'static str> {
    let pairs = [
        (
            "outofmemoryerror",
            "JVM исчерпала память. Проверьте лимит памяти и нагрузку модов.",
        ),
        (
            "unsupportedclassversionerror",
            "Версия Java слишком старая для одного из классов.",
        ),
        (
            "mixin apply failed",
            "Не удалось применить Mixin. Проверьте совместимость модов и загрузчика.",
        ),
        (
            "mixintransformererror",
            "Ошибка преобразования Mixin. Возможен конфликт модов.",
        ),
        (
            "invalidmixinexception",
            "Некорректный Mixin или несовместимая версия мода.",
        ),
        (
            "incompatible mods",
            "Загрузчик сообщил о несовместимых модах.",
        ),
        (
            "noclassdeffounderror",
            "Класс недоступен. Возможна отсутствующая зависимость или ошибка инициализации.",
        ),
        (
            "classnotfoundexception",
            "Не найден Java-класс. Проверьте зависимости.",
        ),
        (
            "nosuchmethoderror",
            "Отсутствует метод. Возможна несовместимость версий библиотек.",
        ),
        (
            "glfw error 65542",
            "OpenGL недоступен. Проверьте графический драйвер.",
        ),
        (
            "exception_access_violation",
            "Нативный сбой JVM. Проверьте модуль в секции Problematic frame.",
        ),
        ("stackoverflowerror", "Переполнение стека вызовов."),
        (
            "nullpointerexception",
            "Код обратился к пустому объекту. Для поиска виновника нужен стек вызовов.",
        ),
        (
            "modloadingexception",
            "Сбой загрузки мода. Проверьте требования к версиям и зависимостям.",
        ),
    ];
    pairs
        .into_iter()
        .find(|(k, _)| line.contains(k))
        .map(|(_, why)| why)
}
pub fn scan(
    input: impl Read,
    item: &mut Item,
    stop: &AtomicBool,
    budget: &mut usize,
    entry: &str,
) -> io::Result<()> {
    const LIMIT: u64 = 512 * 1024 * 1024;
    const CHUNK: u64 = 1024 * 1024;
    let mut reader = BufReader::with_capacity(65536, input);
    let mut bytes = Vec::new();
    let mut prev = None;
    let mut endings = 0;
    let mut total = 0;
    let mut fragments = false;
    let mut has_cause = false;
    let mut count = 0;
    let mut last_nl = true;
    let mut blanks = 0;
    let mut local = 0;
    let crash = item.kind == "crash";
    let log = item.kind == "logs";
    let mut context = String::new();
    while !cancelled(stop) {
        bytes.clear();
        let n = (&mut reader).take(CHUNK).read_until(b'\n', &mut bytes)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > LIMIT {
            item.fail("Лимит чтения • 512 МиБ распакованного текста");
            break;
        }
        if !fragments {
            item.lines += 1;
            local += 1;
        }
        let line = Some(item.lines);
        last_nl = bytes.ends_with(b"\n");
        let long = n as u64 == CHUNK && !last_nl;
        if long && !fragments {
            item.fail(
                "Строка от 1 МиБ • проверена фрагментами, совпадение на стыке может быть пропущено",
            )
        }
        if (log || crash)
            && *budget > 0
            && !fragments
            && !long
            && item.marks.len() + 1 == item.lines as usize
        {
            item.marks.push(u64::from_le_bytes(
                Sha256::digest(&bytes)[..8].try_into().unwrap(),
            ));
            *budget -= 1;
        }
        fragments = long;
        if last_nl {
            endings |= if bytes.ends_with(b"\r\n") { 2 } else { 1 }
        }
        let text = String::from_utf8_lossy(&bytes);
        if matches!(text, std::borrow::Cow::Owned(_)) {
            item.add(1, "Байты вне UTF-8 • возможна другая кодировка", line)
        }
        if text.contains('\0') {
            item.add(
                2,
                "Нулевые байты в тексте • возможна порча или двоичный формат",
                line,
            )
        }
        if text.contains([
            '\u{200b}', '\u{200c}', '\u{200d}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}',
            '\u{202e}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
        ]) {
            item.add(2, "Скрытые символы или смена направления текста", line)
        }
        if (log || crash) && CLEARED.is_match(&text) {
            item.add(
                2,
                "Упоминание очистки или маркер удаления текста. Проверьте контекст.",
                line,
            )
        }
        if log {
            if text.trim().is_empty() {
                blanks += 1;
                if blanks == 6 {
                    item.add(1, "Серия пустых строк", line)
                }
            } else {
                blanks = 0
            }
            if let Some(t) = TS.captures(&text) {
                let num = |i: usize| t[i].parse::<i32>().unwrap_or_default();
                let (h, m, s) = (num(1), num(2), num(3));
                if h > 23 || m > 59 || s > 59 {
                    item.add(2, "Некорректное время записи", line)
                } else {
                    let now = h * 3600 + m * 60 + s;
                    if let Some(old) = prev {
                        if now + 5 < old && !(old >= 82800 && now < 3600) {
                            item.add(
                                1,
                                "Время пошло назад • проверьте смену сеанса и системных часов",
                                line,
                            )
                        }
                    }
                    prev = Some(now)
                }
            }
        }
        for m in MATCH.find_iter(&bytes) {
            let sig = SIGS[m.pattern().as_usize()];
            if item.kind == "config" {
                let tail = &bytes[m.end()..bytes.len().min(m.end() + 48)];
                let s = String::from_utf8_lossy(tail).to_ascii_lowercase();
                let s = s.trim_start_matches(['"', '\'', ' ', '\t']);
                if let Some(value) = s.strip_prefix([':', '=']) {
                    let val = value
                        .trim_start()
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .next()
                        .unwrap_or_default();
                    if matches!(val, "true" | "on" | "false" | "off") {
                        let active = matches!(val, "true" | "on");
                        item.add(if active{2}else{1},format!("Параметр «{sig}» • значение {val}. Конфиг не подтверждает запуск мода."),line);
                        continue;
                    }
                }
            }
            item.add(
                if log || crash { 1 } else { 2 },
                format!("Упоминание «{sig}» • проверьте контекст и состояние функции"),
                line,
            );
        }
        if crash
            || log
                && (text.contains("Exception")
                    || text.contains("Error")
                    || text.contains("Caused by:")
                    || text.contains("ERROR"))
        {
            let lower = text.to_ascii_lowercase();
            if let Some(why) = cause(&lower) {
                if crash {
                    has_cause = true;
                }
                item.add(if crash { 2 } else { 1 }, why, line);
            }
            if crash {
                if let Some(c) = EX.captures(text.trim_start()) {
                    let ex = c[1].chars().take(140).collect::<String>();
                    if item.description.is_empty() || lower.contains("caused by:") {
                        item.description = ex.clone()
                    }
                    item.add(1, format!("Исключение • {ex}"), line);
                }
                if lower.starts_with("description:") {
                    context = text[12..].trim().chars().take(120).collect()
                }
            } else if lower.contains("/error]") || lower.contains("/fatal]") {
                item.add(1, "Ошибки или критические события в журнале", line)
            }
        }
        count += 1;
    }
    if count == 0 {
        item.add(1, "Пустой файл или запись архива", None)
    }
    if endings == 3 {
        item.add(1, "Смешаны окончания строк LF и CRLF", None)
    }
    if log && !last_nl && total > 0 {
        item.add(
            1,
            "Нет перевода строки в конце • возможна незавершённая запись",
            Some(item.lines),
        )
    }
    if crash && !has_cause {
        item.add(
            1,
            "Точная причина сбоя не определена. Проверьте стек вызовов.",
            None,
        )
    }
    if crash && !context.is_empty() {
        item.add(1, format!("Описание сбоя • {context}"), None)
    }
    if !entry.is_empty() {
        item.add(
            1,
            format!(
                "ZIP • {entry} • строки {}–{}",
                item.lines - local + 1,
                item.lines
            ),
            None,
        )
    }
    Ok(())
}
