use crate::engine::Item;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::LazyLock;

// Fingerprints only. Never load a target class or run a mod.
pub const DOOMSDAY:&str="ef138111642f6cd99a445d0e60500abc429ec09aec652d8717a5bf754326bb39058e028418d1710881c49528908611526553ca9b24d11fcb67a082cea517d4a9";
pub const RX_STAFF:&str="80e0c8fbcc19fd6f6d2133b9e69f9604d9ee6ce7b6fc83da92a9178f79fafcacbaa7b39f971f329fd71d2fa9ea586ea003bd0b6ba068beee143bd936c37a55d4";
const PARTS: &[(usize, &str)] = &[
    (
        1055,
        "f1b38099aab39f663bfd06616497a80e2a03b055cce95e008966e811a65e3e07",
    ),
    (
        2108,
        "2d3811426ca351606866ee3de255e83fad8ae9ccf6ac5ce70d32ab22149e520e",
    ),
    (
        15135,
        "81462d6ecff3c4bd97ebd65697f700e25d68c1b2e1915d735dc0d932e7017a02",
    ),
    (
        15809,
        "8b2ea1f7447055d8a4020d3bc5438c83a86a37931f320996dd188c90da13c337",
    ),
    (
        214419,
        "c0b812818073b5a417c97fd0e717720efe2301b383fae03952fde257ad62a896",
    ),
    (
        2278288,
        "62455db765c096ef128818340cc7cac40acd48af7ba5bd97a9ea3bd27f9d7fd7",
    ),
];
#[derive(Default)]
pub struct Jar {
    parts: BTreeSet<usize>,
    agent: bool,
    transform: bool,
    dd: bool,
    legacy: bool,
    main: bool,
    agent_entry: bool,
    payload: bool,
}
impl Jar {
    pub fn feed(&mut self, name: &str, data: &[u8]) {
        for (i, (size, hash)) in PARTS.iter().enumerate() {
            if *size == data.len() && format!("{:x}", Sha256::digest(data)) == *hash {
                self.parts.insert(i);
            }
        }
        if data.len() < 1024 * 1024 {
            match name {
                "meta-inf/manifest.mf" => {
                    let text = String::from_utf8_lossy(data).to_ascii_lowercase();
                    for line in text.lines() {
                        let Some((key, value)) = line.split_once(':') else {
                            continue;
                        };
                        match key.trim() {
                            "premain-class" | "agent-class" => {
                                self.agent = true;
                                self.agent_entry |= value.trim() == "net.java.f"
                            }
                            "can-retransform-classes" => self.transform |= value.trim() == "true",
                            "main-class" => self.main |= value.trim() == "net.java.n",
                            _ => (),
                        }
                    }
                }
                "fabric.mod.json" => {
                    self.dd = serde_json::from_slice::<serde_json::Value>(data)
                        .is_ok_and(|v| v["id"] == "dd")
                }
                "mod_d.class" => self.legacy = true,
                _ => (),
            }
        }
        self.payload |= data.len() >= 1024 * 1024 && !name.contains('.') && !name.contains('/');
    }
    pub fn finish(self, item: &mut Item, prefix: &str) {
        let location = if prefix.is_empty() {
            String::new()
        } else {
            format!(" · {}", prefix.trim_end_matches(" → "))
        };
        if item.hash == DOOMSDAY && prefix.is_empty() {
            item.description = "Doomsday".into();
        } else if self.parts.len() >= 3 {
            item.signal(
                "file",
                3,
                format!(
                    "Doomsday · совпало компонентов по SHA-256: {}{location}",
                    self.parts.len()
                ),
                None,
            );
        } else if self.dd
            && self.legacy
            && self.agent_entry
            && self.main
            && self.transform
            && self.payload
        {
            item.signal(
                "file",
                2,
                format!(
                    "Вероятный Doomsday · структура загрузчика, агент и метаданные dd{location}"
                ),
                None,
            );
        } else if self.agent && self.transform {
            item.signal(
                "agent",
                1,
                format!("JAR объявляет Java-агент с преобразованием классов{location}"),
                None,
            );
        }
    }
}

pub fn canonical(sig: &str) -> &str {
    match sig {
        "kill_aura" | "kill-aura" | "kill aura" => "killaura",
        "trigger bot" => "triggerbot",
        "aim assist" => "aimassist",
        "dooms day" => "doomsday",
        "net.ccbluex.liquidbounce" => "liquidbounce",
        "net.wurstclient" => "wurstminecraft",
        "meteordevelopment.meteorclient" => "meteorclient",
        "x-ray" => "xray",
        "meteor_client" | "meteor-client" => "meteorclient",
        "autoclicker" => "autoclick",
        "wurstclient" => "wurstminecraft",
        _ => sig,
    }
}
pub fn brand(sig: &str) -> bool {
    matches!(
        canonical(sig),
        "doomsday"
            | "liquidbounce"
            | "meteorclient"
            | "wurstminecraft"
            | "thunderhack"
            | "aristois"
            | "vapeclient"
            | "bleachhack"
            | "impactclient"
            | "futureclient"
            | "nursultan"
            | "rusherhack"
            | "ravenclient"
            | "wexside"
            | "inertia-client"
            | "slinkyclient"
            | "expensiveclient"
            | "novoline"
            | "celestialclient"
            | "wurstplus"
            | "prestigeclient"
            | "zamorozka"
            | "sigma5"
            | "moonlightclient"
    )
}
static RUNTIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(?:initializ(?:ed|ing)|initialis(?:ed|ing)|loading|loaded|injected|attached|enabled|started|starting|unhooked|unloaded|detached|disabled|self[- ]?destruct(?:ed)?|hooked|activated)\b|загружен|успешно запущен|инициализи[рз]|выгружен|инжектирован|запуск клиента|^[-+]\s*[\w-]+\s+v?\d+\.|^\s*at\s+(?:meteordevelopment|net\.ccbluex|net\.wurstclient)\.)").unwrap()
});
static AGENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:a (?:java |jvm ti )?agent has been loaded dynamically|(?:^|[\s\x22\[,=])-(?:javaagent|agentpath|agentlib):|(?:java|jvm) agent (?:attached|detached|loaded)|(?:agentmain|premain)\(|\b(?:agent|client|dll) (?:injection successful|injected successfully)|(?:injected|attached) (?:into|to) (?:minecraft|jvm)|successfully (?:injected|unhooked)|инжект (?:успешен|выполнен))").unwrap()
});
static DD_MARK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^\s*[-+]\s*dd\s+1\.0\.0\b|\bnet\.java\.f\.premain\(|\bnet\.java\.n\.main\(|\bmod_d\.load\()").unwrap()
});
static CHAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\[(?:chat|system chat|game_info|chat message)\]|<chat>|:\s*<[\w-]{1,24}>\s|(?:player|system) chat:|received chat message)").unwrap()
});
static NORMALIZE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:§[0-9a-fklmnorx]|\x1b\[[0-9;]*m|[\u{200b}-\u{200f}\u{202a}-\u{202e}\u{2060}-\u{2069}\u{feff}])").unwrap()
});
static DENIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:failed|failure|unable to|not (?:loaded|enabled)|did not|could not|cannot|error loading|incompatible|missing|blacklist|anticheat|anti-cheat|ban reason|banned|не удалось|ошибка загрузки)").unwrap()
});
static AGENT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:loaded dynamically\s*\(|-(?:javaagent|agentpath):)[^)\r\n]*?([\w.+-]{1,100}\.(?:jar|dll))\b"#).unwrap()
});
static HINTS: LazyLock<aho_corasick::AhoCorasick> = LazyLock::new(|| {
    aho_corasick::AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build([
            "agent",
            "attach",
            "inject",
            "unhook",
            "premain",
            "net.java.",
            "mod_d.",
            "dd",
            "инжект",
            "Инжект",
            "ИНЖЕКТ",
        ])
        .unwrap()
});
pub fn log_line(item: &mut Item, raw: &str, line: Option<u64>) -> bool {
    use crate::logs::{MATCH, SIGS};
    let text = NORMALIZE.replace_all(raw, "");
    let chat = CHAT.is_match(&text);
    if !MATCH.is_match(text.as_bytes()) && (chat || !HINTS.is_match(text.as_bytes())) {
        return chat;
    }
    let agent = !chat && AGENT.is_match(&text);
    let denied = DENIED.is_match(&text);
    if agent && !denied {
        let msg = if text.contains("-javaagent:")
            || text.contains("-agentpath:")
            || text.contains("-agentlib:")
        {
            "Параметр запуска агента JVM"
        } else {
            "Запись о подключении или отключении агента"
        };
        let name = AGENT_NAME
            .captures(&text)
            .map(|m| m[1].to_owned())
            .unwrap_or_else(|| "без имени".into());
        let option = msg.starts_with("Параметр");
        item.signal(
            "agent",
            if option { 1 } else { 2 },
            format!("{msg} · {name}"),
            line,
        );
    }
    let payload = text
        .split_once("]: ")
        .map(|(_, m)| m)
        .unwrap_or(&text)
        .trim_start();
    if !chat && DD_MARK.is_match(payload) {
        item.signal(
            "agent",
            2,
            "Возможный след Doomsday · идентификатор dd или класс загрузчика. Нужна сверка с JAR.",
            line,
        )
    }
    let mut seen = BTreeSet::new();
    for m in MATCH.find_iter(text.as_bytes()) {
        let sig = canonical(SIGS[m.pattern().as_usize()]);
        if !seen.insert(sig) {
            continue;
        }
        if chat {
            item.signal("chat", 1, format!("Чат · {sig}"), line);
            continue;
        }
        let load = !denied && (agent || RUNTIME.is_match(payload));
        if load && brand(sig) {
            let lower = payload.to_lowercase();
            if lower.contains("unload")
                || lower.contains("detach")
                || lower.contains("unhook")
                || lower.contains("выгружен")
                || lower.contains("self-destruct")
            {
                item.signal("detach", 3, format!("Запись о выгрузке · {sig}"), line);
                continue;
            }
            if lower.contains("injected")
                || lower.contains("attached")
                || lower.contains("инжектирован")
                || lower.contains("loaded dynamically")
            {
                item.signal("attach", 3, format!("Запись о подключении · {sig}"), line);
                continue;
            }
            let event = if payload.starts_with('-') {
                "Список модов"
            } else {
                "Событие клиента"
            };
            item.signal("runtime", 3, format!("{event} · {sig}"), line);
        } else if load {
            item.signal("feature", 2, format!("Запись о модуле · {sig}"), line);
        } else {
            item.signal("mention", 1, format!("Упоминание · {sig}"), line);
        }
    }
    chat
}
