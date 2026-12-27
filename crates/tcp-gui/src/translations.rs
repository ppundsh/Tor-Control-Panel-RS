//! Custom translations (successor of the original `Translations.ini`).
//!
//! Every `*.toml` file in `<program>\Data\Translations\` either adds a language or
//! overrides strings of a built-in one:
//!
//! ```toml
//! [meta]
//! code = "ja"        # "zh-TW" / "en" override the built-in language
//! name = "日本語"     # shown in the language list
//! base = "en"        # fallback for keys the file does not translate
//!
//! [log]            # optional: Tor's English log messages, {name} = placeholder
//! "Bootstrapped {pct}% ({tag}): {summary}" = "起動 {pct}%（{tag}）：{summary}"
//!
//! [texts]
//! nav_monitor = "監視"
//! "adv.client.title" = "高度なクライアント設定"
//! "adv.client.title#hint" = "..."
//! ```
//!
//! Files are untrusted input: size/count limited, unknown keys ignored, control and
//! bidi-spoofing characters stripped, values length-limited.
use crate::i18n::{builtin_adv, get_texts, AdvTable, Language, Texts};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

const MAX_FILES: usize = 64;
const MAX_FILE_BYTES: u64 = 512 * 1024;
const MAX_VALUE_CHARS: usize = 2000;

pub struct LangPack {
    pub code: String,
    pub name: String,
    pub texts: Texts,
}

pub struct TranslationRegistry {
    packs: Vec<LangPack>,
    pub dir: PathBuf,
    pub report: Vec<String>,
}

/// Interns strings with a `'static` lifetime (labels are `&'static str` throughout the
/// UI). Identical strings are leaked only once, so reloading does not grow memory.
fn intern(s: String) -> &'static str {
    static POOL: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut pool = POOL
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = pool.get(s.as_str()) {
        return existing;
    }
    let leaked: &'static str = Box::leak(s.into_boxed_str());
    pool.insert(leaked);
    leaked
}

/// Like [`intern`] for a whole table: loading unchanged files again leaks nothing more.
fn intern_table(t: AdvTable) -> &'static AdvTable {
    static POOL: OnceLock<Mutex<Vec<&'static AdvTable>>> = OnceLock::new();
    let mut pool = POOL
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = pool.iter().copied().find(|p| **p == t) {
        return existing;
    }
    let leaked: &'static AdvTable = Box::leak(Box::new(t));
    pool.push(leaked);
    leaked
}

fn clean_value(v: &str) -> String {
    v.chars()
        .filter(|&c| (c == '\n' || !c.is_control()) && !tcp_core::sanitize::is_spoofing_char(c))
        .take(MAX_VALUE_CHARS)
        .collect()
}

fn valid_code(code: &str) -> bool {
    (2..=16).contains(&code.len())
        && code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn builtin_pack(lang: Language) -> LangPack {
    let (code, name) = match lang {
        Language::ZhTw => ("zh-TW", "繁體中文"),
        Language::En => ("en", "English"),
    };
    LangPack {
        code: code.into(),
        name: name.into(),
        texts: get_texts(lang),
    }
}

impl TranslationRegistry {
    /// Built-in languages only (used until/unless a translations folder is loaded).
    pub fn builtin(dir: PathBuf) -> Self {
        Self {
            packs: vec![builtin_pack(Language::ZhTw), builtin_pack(Language::En)],
            dir,
            report: Vec::new(),
        }
    }

    pub fn load(dir: &Path) -> Self {
        let mut reg = Self::builtin(dir.to_path_buf());
        let Ok(rd) = std::fs::read_dir(dir) else {
            return reg;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
                    && !p
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
                    && !p
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with("template."))
            })
            .collect();
        files.sort();
        if files.len() > MAX_FILES {
            reg.report.push(crate::trf!("translations.only_first_translation_files_loaded", MAX_FILES = MAX_FILES));
            files.truncate(MAX_FILES);
        }
        for f in files {
            let fname = f
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            match reg.apply_file(&f) {
                Ok(msg) => reg.report.push(format!("{fname}: {msg}")),
                Err(e) => reg.report.push(crate::trf!("translations.skipped", fname = fname, e = e)),
            }
        }
        reg
    }

    fn apply_file(&mut self, path: &Path) -> Result<String, String> {
        let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
        if meta.len() > MAX_FILE_BYTES {
            return Err(crate::i18n::tr("translations.file_too_large").into());
        }
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let doc: toml::Table = text
            .parse()
            .map_err(|e: toml::de::Error| e.message().to_string())?;
        let m = doc
            .get("meta")
            .and_then(|v| v.as_table())
            .ok_or(crate::i18n::tr("translations.missing_meta"))?;
        let code = m
            .get("code")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if !valid_code(&code) {
            return Err(crate::i18n::tr("translations.invalid_meta_code").into());
        }
        let name = clean_value(m.get("name").and_then(|v| v.as_str()).unwrap_or(&code));
        let base = m.get("base").and_then(|v| v.as_str()).unwrap_or("en");
        let texts_tbl = doc
            .get("texts")
            .and_then(|v| v.as_table())
            .ok_or(crate::i18n::tr("translations.missing_texts"))?;

        // Start from the existing pack (override) or from the base language (new pack).
        let existing = self
            .packs
            .iter()
            .position(|p| p.code.eq_ignore_ascii_case(&code));
        let mut texts = match existing {
            Some(i) => self.packs[i].texts.clone(),
            None => {
                let base_en = !base.eq_ignore_ascii_case("zh-TW");
                let mut t = get_texts(if base_en {
                    Language::En
                } else {
                    Language::ZhTw
                });
                t.is_en = base_en;
                t
            }
        };
        let mut adv = AdvTable {
            labels: texts.adv.labels.clone(),
            hints: texts.adv.hints.clone(),
            log: texts.adv.log.clone(),
        };
        // `[log]`: "English Tor log pattern" = "translation" ({name} placeholders).
        if let Some(log_tbl) = doc.get("log").and_then(|v| v.as_table()) {
            for (k, v) in log_tbl {
                let Some(v) = v.as_str() else { continue };
                let src = intern(clean_value(k));
                let val = intern(clean_value(v));
                if src.trim().is_empty() {
                    continue;
                }
                match adv.log.iter_mut().find(|(s, _)| *s == src) {
                    Some(e) => e.1 = val,
                    None => adv.log.push((src, val)),
                }
            }
        }
        let known_adv: HashSet<&'static str> = builtin_adv(true).labels.keys().copied().collect();

        let (mut applied, mut unknown) = (0usize, 0usize);
        for (k, v) in texts_tbl {
            let Some(v) = v.as_str() else {
                unknown += 1;
                continue;
            };
            let val = intern(clean_value(v));
            let (key, is_hint) = match k.strip_suffix("#hint") {
                Some(base_key) => (base_key, true),
                None => (k.as_str(), false),
            };
            if let Some(&static_key) = known_adv.get(key) {
                if is_hint {
                    adv.hints.insert(static_key, val);
                } else {
                    adv.labels.insert(static_key, val);
                }
                applied += 1;
            } else if !is_hint && texts.set_field(key, val) {
                applied += 1;
            } else {
                unknown += 1;
            }
        }
        texts.adv = intern_table(adv);

        let verb = match existing {
            Some(i) => {
                self.packs[i].texts = texts;
                if !name.is_empty() {
                    self.packs[i].name = name;
                }
                crate::i18n::tr("translations.overrides")
            }
            None => {
                self.packs.push(LangPack { code, name, texts });
                crate::i18n::tr("translations.new_language")
            }
        };
        Ok(crate::trf!("translations.entries_applied_unknown", verb = verb, applied = applied, unknown = unknown))
    }

    /// Texts for a language code (falls back to the first built-in, zh-TW).
    pub fn get(&self, code: &str) -> &Texts {
        self.packs
            .iter()
            .find(|p| p.code.eq_ignore_ascii_case(code))
            .map(|p| &p.texts)
            .unwrap_or(&self.packs[0].texts)
    }

    /// `(code, display name)` for the language dropdown.
    pub fn languages(&self) -> Vec<(String, String)> {
        self.packs
            .iter()
            .map(|p| (p.code.clone(), p.name.clone()))
            .collect()
    }

    /// Writes `template.<code>.toml` with every key and the current strings of `code`.
    pub fn export_template(&self, code: &str) -> Result<PathBuf, String> {
        let t = self.get(code);
        let mut texts = toml::Table::new();
        for (k, v) in t.fields() {
            texts.insert(k.to_string(), toml::Value::String(v.to_string()));
        }
        for (k, v) in &t.adv.labels {
            texts.insert(k.to_string(), toml::Value::String(v.to_string()));
        }
        for (k, v) in &t.adv.hints {
            texts.insert(format!("{k}#hint"), toml::Value::String(v.to_string()));
        }
        let mut meta = toml::Table::new();
        meta.insert("code".into(), toml::Value::String("xx".into()));
        meta.insert("name".into(), toml::Value::String("My Language".into()));
        meta.insert(
            "base".into(),
            toml::Value::String(if t.is_en { "en" } else { "zh-TW" }.into()),
        );
        let mut doc = toml::Table::new();
        doc.insert("meta".into(), toml::Value::Table(meta));
        doc.insert("texts".into(), toml::Value::Table(texts));
        // Tor log patterns: keys are Tor's English messages with {name} placeholders.
        let mut log = toml::Table::new();
        let patterns: Vec<(&str, &str)> = if t.adv.log.is_empty() {
            crate::log_i18n::builtin_zh_patterns().iter().map(|(s, _)| (*s, *s)).collect()
        } else {
            t.adv.log.clone()
        };
        for (src, val) in patterns {
            log.insert(src.to_string(), toml::Value::String(val.to_string()));
        }
        doc.insert("log".into(), toml::Value::Table(log));
        let body = toml::to_string_pretty(&doc).map_err(|e| e.to_string())?;
        let header = "# Tor Control Panel RS custom translation template.\n\
                      # Copy to <name>.toml in this folder, set meta.code/name/base,\n\
                      # translate the values you need and delete the rest.\n\
                      # Use meta.code = \"zh-TW\" or \"en\" to override built-in strings.\n\n";
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let path = self.dir.join(format!("template.{code}.toml"));
        std::fs::write(&path, format!("{header}{body}")).map_err(|e| e.to_string())?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tcp_tr_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn adds_language_and_overrides_builtin() {
        let d = tmpdir("a");
        std::fs::write(
            d.join("ja.toml"),
            "[meta]\ncode=\"ja\"\nname=\"日本語\"\nbase=\"en\"\n[texts]\nnav_monitor=\"監視\"\n\"adv.client.title\"=\"高度\"\nbogus=\"x\"\n",
        )
        .unwrap();
        std::fs::write(
            d.join("zh.toml"),
            "[meta]\ncode=\"zh-TW\"\n[texts]\nnav_settings=\"設定\\u202e\\u0007ok\"\n",
        )
        .unwrap();
        let r = TranslationRegistry::load(&d);
        let ja = r.get("ja");
        assert_eq!(ja.nav_monitor, "監視");
        assert_eq!(ja.x("adv.client.title"), "高度");
        assert!(ja.is_en);
        assert_eq!(
            ja.nav_settings,
            get_texts(Language::En).nav_settings,
            "falls back to base"
        );
        assert_eq!(
            r.get("zh-TW").nav_settings,
            "設定ok",
            "control/bidi chars stripped"
        );
        assert!(r
            .languages()
            .iter()
            .any(|(c, n)| c == "ja" && n == "日本語"));
        assert!(r.report.iter().any(|l| l.contains("未知 1")));
    }

    #[test]
    fn reloading_unchanged_files_keeps_the_same_table() {
        let d = tmpdir("reload");
        std::fs::write(d.join("ja.toml"), "[meta]\ncode=\"ja\"\nname=\"x\"\nbase=\"en\"\n[texts]\n\"adv.client.title\"=\"y\"\n").unwrap();
        let table = || TranslationRegistry::load(&d).get("ja").adv;
        let first = table();
        assert!(std::ptr::eq(first, table()), "nothing more is kept in memory");
        std::fs::write(d.join("ja.toml"), "[meta]\ncode=\"ja\"\nname=\"x\"\nbase=\"en\"\n[texts]\n\"adv.client.title\"=\"z\"\n").unwrap();
        assert_eq!(TranslationRegistry::load(&d).get("ja").x("adv.client.title"), "z", "a changed file is read");
    }

    #[test]
    fn rejects_bad_files_and_roundtrips_template() {
        let d = tmpdir("b");
        std::fs::write(d.join("bad.toml"), "[meta]\ncode=\"../x\"\n[texts]\n").unwrap();
        std::fs::write(
            d.join("big.toml"),
            vec![b'#'; (MAX_FILE_BYTES + 1) as usize],
        )
        .unwrap();
        let r = TranslationRegistry::load(&d);
        assert_eq!(r.languages().len(), 2);
        let p = r.export_template("en").unwrap();
        let s = std::fs::read_to_string(&p).unwrap();
        let fixed = s.replace("code = \"xx\"", "code = \"en-x\"");
        std::fs::write(d.join("enx.toml"), fixed).unwrap();
        let r2 = TranslationRegistry::load(&d);
        assert_eq!(
            r2.get("en-x").nav_monitor,
            get_texts(Language::En).nav_monitor
        );
        assert_eq!(
            r2.get("en-x").x("adv.br.title"),
            r2.get("en").x("adv.br.title")
        );
    }
}
