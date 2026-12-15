use crate::procs;
use crate::registry::Registry;
use regex::Regex;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Ctx {
    pub registry: Registry,
    pub root: PathBuf,
    pub full_cmds: HashMap<i32, String>,
    pub cwds: HashMap<i32, String>,
    pub software_cache: HashMap<String, String>,
    pub current_dir: String,
}

impl Ctx {
    pub fn full_cmd(&self, pid: i32) -> String {
        self.full_cmds.get(&pid).cloned().unwrap_or_default()
    }
    pub fn cwd(&mut self, pid: i32) -> String {
        if let Some(c) = self.cwds.get(&pid) {
            return c.clone();
        }
        let c = procs::pid_cwd(pid);
        self.cwds.insert(pid, c.clone());
        c
    }
}

pub fn home() -> String {
    std::env::var("HOME").unwrap_or_default()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn file_age(path: &Path) -> Option<u64> {
    let mt = fs::metadata(path).ok()?.modified().ok()?;
    let secs = mt.duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(now_secs().saturating_sub(secs))
}

fn read_json(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn read_tail(path: &Path, max: u64) -> Option<String> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path).ok()?;
    let size = f.metadata().ok()?.len();
    let start = size.saturating_sub(max);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).to_string())
}

fn latest_file(dir: &Path, ext: &str, max_age: Option<u64>) -> Option<PathBuf> {
    let mut best: Option<(SystemTime, PathBuf)> = None;
    for entry in fs::read_dir(dir).ok()? {
        let p = entry.ok()?.path();
        if !p.is_file() || !p.file_name()?.to_string_lossy().ends_with(ext) {
            continue;
        }
        if let Some(age) = max_age {
            if file_age(&p).unwrap_or(u64::MAX) >= age {
                continue;
            }
        }
        let mt = fs::metadata(&p).ok()?.modified().ok()?;
        if best.as_ref().map(|(t, _)| mt > *t).unwrap_or(true) {
            best = Some((mt, p));
        }
    }
    best.map(|(_, p)| p)
}

fn proc_model_flag(ctx: &Ctx, pid: i32, agent: &str) -> Option<(String, String)> {
    if pid <= 0 {
        return None;
    }
    let cmd = ctx.full_cmd(pid);
    if cmd.is_empty() {
        return None;
    }
    let toks: Vec<&str> = cmd.split_whitespace().collect();
    for (i, tok) in toks.iter().enumerate() {
        if (*tok == "--model" || *tok == "-m") && i + 1 < toks.len() {
            return Some((toks[i + 1].trim().to_string(), format!("{agent}_proc:--model")));
        }
        if let Some(rest) = tok.strip_prefix("--model=") {
            return Some((rest.trim().to_string(), format!("{agent}_proc:--model")));
        }
    }
    None
}

fn first_env(vars: &[&str]) -> Option<(String, String)> {
    for var in vars {
        if let Ok(val) = std::env::var(var) {
            let t = val.trim();
            if !t.is_empty() {
                return Some((t.to_string(), format!("env:{var}")));
            }
        }
    }
    None
}

// --- software versions ---
pub fn software_version(ctx: &mut Ctx, name: &str) -> Option<String> {
    let lookup = ctx
        .registry
        .software_keys
        .get(name)
        .cloned()
        .unwrap_or_else(|| name.to_string());
    if let Some(v) = ctx.software_cache.get(&lookup) {
        return Some(v.clone());
    }
    let mut val: Option<String> = None;
    let items: Vec<_> = ctx
        .registry
        .software
        .iter()
        .filter(|s| s.key == lookup)
        .cloned()
        .collect();
    for item in items {
        if let Some(rc) = item.read_current {
            if rc.kind == "command" && !rc.args.is_empty() {
                if let Some(out) = procs::run_cmd_timeout(&rc.args[0], &rc.args[1..], 2) {
                    let text = out.trim();
                    if let Some(cap) = Regex::new(r"(\d+\.\d+(?:\.\d+)?)").ok().and_then(|re| {
                        re.captures(text).and_then(|c| c.get(1).map(|m| m.as_str().to_string()))
                    }) {
                        val = Some(cap);
                        break;
                    }
                }
            } else if rc.kind == "resolver" && rc.name == "readAmiBrokerVersion" {
                val = ami_broker_version();
                break;
            }
        }
    }
    if val.is_none() {
        let pkg = ctx.root.join("v2").join("package.json");
        if let Some(data) = read_json(&pkg) {
            for section in ["dependencies", "devDependencies"] {
                if let Some(v) = data.get(section).and_then(|s| s.get(&lookup)).and_then(|v| v.as_str()) {
                    val = Some(v.trim_start_matches(|c| c == '^' || c == '~' || c == '>' || c == '=' || c == '<').to_string());
                    break;
                }
            }
        }
    }
    if val.is_none() {
        val = match lookup.as_str() {
            "vector" => Some("0.56.0".to_string()),
            "node-red" => Some("5.0.1".to_string()),
            _ => None,
        };
    }
    if let Some(v) = &val {
        ctx.software_cache.insert(lookup, v.clone());
    }
    val
}

fn ami_broker_version() -> Option<String> {
    let bottles = PathBuf::from(home()).join("Library/Application Support/CrossOver/Bottles");
    for entry in fs::read_dir(&bottles).ok()? {
        let p = entry.ok()?.path().join("drive_c/Program Files/AmiBroker/Broker.exe");
        if !p.is_file() {
            continue;
        }
        let data = fs::read(&p).ok()?;
        let marker: Vec<u8> = "ProductVersion".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        if let Some(idx) = data.windows(marker.len()).position(|w| w == marker.as_slice()) {
            let start = idx + 30;
            let end = (start + 120).min(data.len());
            if start < end {
                let slice = &data[start..end];
                let units: Vec<u16> = slice
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let mut text = String::new();
                for u in units {
                    if u == 0 {
                        break;
                    }
                    if let Some(ch) = char::from_u32(u as u32) {
                        text.push(ch);
                    }
                }
                let cleaned = text.trim().to_string();
                let parts: Vec<&str> = cleaned.split(',').map(|s| s.trim()).collect();
                if parts.len() >= 3 {
                    return Some(parts[..3].join("."));
                }
                return Some(cleaned);
            }
        }
    }
    Some("6.30.5".to_string())
}

// --- individual resolvers ---
fn opencode_session_model(ctx: &Ctx) -> Option<(String, String)> {
    let db_path = PathBuf::from(home()).join(".local/share/opencode/opencode.db");
    if !db_path.is_file() {
        return None;
    }
    let conn = rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let mut tables = std::collections::HashSet::new();
    if let Ok(mut stmt) = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for t in rows.flatten() {
                tables.insert(t);
            }
        }
    }
    let directory = ctx.current_dir.clone();
    let mut row: Option<String> = None;
    for table in ["session_v2", "session"] {
        if !tables.contains(table) {
            continue;
        }
        let sql = format!("SELECT model FROM {table} WHERE directory = ? AND model IS NOT NULL ORDER BY time_updated DESC LIMIT 1");
        if let Ok(mut stmt) = conn.prepare(&sql) {
            if let Ok(mut rows) = stmt.query([&directory]) {
                if let Ok(Some(m)) = rows.next() {
                    if let Ok(Some(s)) = m.get::<_, Option<String>>(0) {
                        row = Some(s);
                        if row.is_some() { break; }
                    }
                }
            }
        }
        if row.is_none() {
            let sql = format!("SELECT model FROM {table} WHERE model IS NOT NULL ORDER BY time_updated DESC LIMIT 1");
            if let Ok(mut stmt) = conn.prepare(&sql) {
                if let Ok(mut rows) = stmt.query([]) {
                    if let Ok(Some(m)) = rows.next() {
                        if let Ok(Some(s)) = m.get::<_, Option<String>>(0) {
                            row = Some(s);
                            if row.is_some() { break; }
                        }
                    }
                }
            }
        }
    }
    let raw = row?;
    let d: Value = serde_json::from_str(&raw).ok()?;
    let mid = d.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    if mid.is_empty() {
        return None;
    }
    let prov = d.get("providerID").and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
    if !prov.is_empty() && prov != "opencode-go" && !mid.contains('/') {
        return Some((format!("{prov}/{mid}"), "opencode_db:session".to_string()));
    }
    Some((mid, "opencode_db:session".to_string()))
}

fn claude_model_norm(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    let re = Regex::new(r"\[[^\]]*\]$").ok()?;
    let norm = re.replace(trimmed, "").trim().to_string();
    if norm.is_empty() { None } else { Some(norm) }
}

fn claude_transcript_model(ctx: &Ctx) -> Option<String> {
    let slug = ctx.current_dir.replace(['/', '.'], "-");
    let proj = PathBuf::from(home()).join(".claude/projects").join(slug);
    let latest = latest_file(&proj, ".jsonl", Some(3600))?;
    let tail = read_tail(&latest, 65536)?;
    let mut model: Option<String> = None;
    for line in tail.lines() {
        let Ok(d) = serde_json::from_str::<Value>(line) else { continue };
        let m = d.get("message").and_then(|v| v.get("model")).and_then(|v| v.as_str()).unwrap_or("");
        if !m.is_empty() && !m.starts_with('<') {
            model = Some(m.to_string());
        }
    }
    model.and_then(|m| claude_model_norm(&m))
}

fn claude_settings_model() -> Option<String> {
    let cfg = read_json(&PathBuf::from(home()).join(".claude/settings.json"))?;
    let m = cfg.get("model").and_then(|v| v.as_str()).unwrap_or("");
    claude_model_norm(m)
}

fn ante_settings_model() -> Option<(String, String)> {
    let cfg = read_json(&PathBuf::from(home()).join(".ante/settings.json"))?;
    let m = cfg.get("model").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if m.is_empty() { None } else { Some((m, "ante_cli:settings".to_string())) }
}

fn claude_session_model(ctx: &Ctx, pid: i32) -> Option<(String, String)> {
    if let Some((m, s)) = proc_model_flag(ctx, pid, "claude") {
        return claude_model_norm(&m).map(|n| (n, s));
    }
    if let Some(m) = claude_transcript_model(ctx) {
        return Some((m, "claude_cli:transcript".to_string()));
    }
    claude_settings_model().map(|m| (m, "claude_cli:settings".to_string()))
}

fn n8n_session_model(ctx: &mut Ctx) -> Option<(String, String)> {
    for p in ["/opt/homebrew/lib/node_modules/n8n/package.json", "/usr/local/lib/node_modules/n8n/package.json"] {
        if let Some(data) = read_json(Path::new(p)) {
            if let Some(v) = data.get("version").and_then(|v| v.as_str()) {
                let t = v.trim();
                if !t.is_empty() {
                    return Some((format!("v {t}"), "n8n_proc:--version".to_string()));
                }
            }
        }
    }
    if let Some(out) = procs::run_cmd_timeout("n8n", &["--version".to_string()], 10) {
        let v = out.trim().to_string();
        if !v.is_empty() {
            return Some((format!("v {v}"), "n8n_proc:--version".to_string()));
        }
    }
    software_version(ctx, "n8n").map(|v| (format!("v {v}"), "n8n_proc:--version".to_string()))
}

fn config_json_model(path: &Path, key: &str, source: &str) -> Option<(String, String)> {
    let cfg = read_json(path)?;
    let m = cfg.get(key)?.as_str()?.trim().to_string();
    if m.is_empty() { None } else { Some((m, source.to_string())) }
}

fn kimi_session_model() -> Option<(String, String)> {
    let path = PathBuf::from(home()).join(".kimi-code/config.toml");
    let raw = fs::read_to_string(path).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    let m = val.get("default_model")?.as_str()?.trim().to_string();
    if m.is_empty() { None } else { Some((m, "kimi_cli:config".to_string())) }
}

fn dsh_session_model(_pid: i32) -> Option<(String, String)> {
    if let Some(e) = first_env(&["DEEPSEEK_MODEL", "DSH_MODEL", "AI_MODEL"]) {
        return Some(e);
    }
    let home_dsh = PathBuf::from(home()).join(".dsh");
    if home_dsh.is_dir() {
        let mut files = Vec::new();
        if let Ok(proj) = fs::read_dir(home_dsh.join("sessions")) {
            for p in proj.flatten() {
                if let Ok(sub) = fs::read_dir(p.path()) {
                    for s in sub.flatten() {
                        let f = s.path().join("session.jsonl.zstd");
                        if f.is_file() {
                            if let Ok(mt) = fs::metadata(&f).and_then(|m| m.modified()) {
                                files.push((mt, f));
                            }
                        }
                    }
                }
            }
        }
        files.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, latest)) = files.first() {
            if let Ok(raw) = fs::read(latest) {
                if let Ok(text) = zstd::stream::decode_all(&raw[..]) {
                    let text = String::from_utf8_lossy(&text);
                    for line in text.lines().take(50) {
                        if !line.contains("\"model\":") {
                            continue;
                        }
                        if let Ok(d) = serde_json::from_str::<Value>(line) {
                            let m = d
                                .get("data")
                                .and_then(|v| v.get("header"))
                                .and_then(|v| v.get("config"))
                                .and_then(|v| v.get("model"))
                                .and_then(|v| v.as_str())
                                .or_else(|| {
                                    d.get("data")
                                        .and_then(|v| v.get("model"))
                                        .and_then(|v| v.as_str())
                                });
                            if let Some(m) = m {
                                let t = m.trim();
                                if !t.is_empty() {
                                    return Some((t.to_string(), "dsh_session:log".to_string()));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Some(("deepseek-v4-flash".to_string(), "dsh_cli:default".to_string()))
}

fn reasonix_session_model() -> Option<(String, String)> {
    if let Some(e) = first_env(&["REASONIX_MODEL", "DEEPSEEK_MODEL", "AI_MODEL"]) {
        return Some(e);
    }
    let path = PathBuf::from(home()).join(".reasonix/config.toml");
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(val) = toml::from_str::<toml::Value>(&raw) {
            if let Some(dm) = val.get("default_model").and_then(|v| v.as_str()).map(|s| s.trim().to_string()) {
                if !dm.is_empty() {
                    if let Some(providers) = val.get("providers").and_then(|v| v.as_array()) {
                        for p in providers {
                            if p.get("name").and_then(|v| v.as_str()).unwrap_or("") == dm {
                                if let Some(eff) = p
                                    .get("default")
                                    .and_then(|v| v.as_str())
                                    .or_else(|| p.get("model").and_then(|v| v.as_str()))
                                {
                                    let t = eff.trim();
                                    if !t.is_empty() {
                                        return Some((t.to_string(), "reasonix_cli:config".to_string()));
                                    }
                                }
                                break;
                            }
                        }
                    }
                    return Some((dm, "reasonix_cli:config".to_string()));
                }
            }
        }
    }
    Some(("deepseek-v4-flash".to_string(), "reasonix_cli:default".to_string()))
}

fn hermes_live_model() -> Option<(String, String)> {
    let path = PathBuf::from(home()).join(".hermes/logs/gui.log");
    let raw = fs::read_to_string(path).ok()?;
    let mut model: Option<String> = None;
    for line in raw.lines() {
        if !line.contains("session.create") {
            continue;
        }
        if let Some(idx) = line.find("model=") {
            let rest = &line[idx + 6..];
            let val = rest.split_whitespace().next().unwrap_or("").trim();
            if !val.is_empty() {
                model = Some(val.to_string());
            }
        }
    }
    model.map(|m| (m, "hermes_cli:session".to_string()))
}

fn hermes_config_model() -> Option<(String, String)> {
    if let Some(live) = hermes_live_model() {
        return Some(live);
    }
    let raw = fs::read_to_string(PathBuf::from(home()).join(".hermes/config.yaml")).ok()?;
    let mut in_model = false;
    let mut model_indent: Option<usize> = None;
    for line in raw.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if stripped.starts_with("model:") {
            in_model = true;
            model_indent = Some(indent);
            continue;
        }
        if in_model {
            if let Some(mi) = model_indent {
                if indent <= mi {
                    break;
                }
            }
            if let Some(rest) = stripped.strip_prefix("default:") {
                let val = rest.trim();
                if !val.is_empty() {
                    return Some((val.to_string(), "hermes_cli:config".to_string()));
                }
            }
        }
    }
    None
}

fn agy_transcript_model() -> Option<String> {
    let brain = PathBuf::from(home()).join(".gemini/antigravity-cli/brain");
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(&brain) {
        for e in entries.flatten() {
            let p = e.path();
            if !p.is_dir() {
                continue;
            }
            let log = p.join(".system_generated/logs/transcript.jsonl");
            if log.is_file() && file_age(&log).unwrap_or(u64::MAX) < 7200 {
                if let Ok(mt) = fs::metadata(&log).and_then(|m| m.modified()) {
                    files.push((mt, log));
                }
            }
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, log_path) in files.iter().take(2) {
        if let Some(tail) = read_tail(log_path, 65536) {
            for raw in tail.lines().rev() {
                let line = raw.trim();
                if !line.starts_with('{') {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<Value>(line) {
                    if let Some(m) = rec.get("model").and_then(|v| v.as_str()).map(|s| s.trim()) {
                        if !m.is_empty() {
                            return Some(m.to_string());
                        }
                    }
                }
            }
        }
        if let Ok(raw) = fs::read_to_string(log_path) {
            let head: String = raw.chars().take(32768).collect();
            if let Ok(re) = Regex::new(r"Model Selection`\s+from\s+\S+\s+to\s+([A-Za-z0-9. -]+?)(?:\s*\([^)]*\))?\.\s+[A-Z]") {
                if let Some(c) = re.captures(&head) {
                    let v = c.get(1).map(|m| m.as_str().trim().to_lowercase().replace(' ', "-")).unwrap_or_default();
                    if !v.is_empty() {
                        return Some(v);
                    }
                }
            }
            if let Ok(re) = Regex::new(r"(?i)Gemini\s+([0-9.]+\s+[A-Za-z]+)") {
                if let Some(c) = re.captures(&head) {
                    let v = c.get(1).map(|m| format!("gemini-{}", m.as_str().trim().to_lowercase().replace(' ', "-"))).unwrap_or_default();
                    if !v.is_empty() {
                        return Some(v);
                    }
                }
            }
        }
    }
    None
}

fn agy_session_model(ctx: &Ctx, pid: i32) -> Option<(String, String)> {
    if let Some(e) = first_env(&["ANTIGRAVITY_MODEL", "GEMINI_MODEL", "AI_MODEL"]) {
        return Some(e);
    }
    if pid > 0 {
        let cmd = ctx.full_cmd(pid);
        for (i, tok) in cmd.split_whitespace().enumerate() {
            if tok == "--model" {
                if let Some(next) = cmd.split_whitespace().nth(i + 1) {
                    return Some((next.trim().to_string(), "agy_proc:--model".to_string()));
                }
            }
            if let Some(rest) = tok.strip_prefix("--model=") {
                return Some((rest.trim().to_string(), "agy_proc:--model".to_string()));
            }
        }
    }
    if let Some(m) = agy_transcript_model() {
        return Some((m, "agy_cli:transcript".to_string()));
    }
    if let Some(cfg) = read_json(&PathBuf::from(home()).join(".gemini/settings.json")) {
        if let Some(m) = cfg.get("model").and_then(|v| v.get("name")).and_then(|v| v.as_str()) {
            let m = m.trim();
            if !m.is_empty() {
                return Some((m.to_string(), "gemini_cli:settings".to_string()));
            }
        }
    }
    Some(("gemini-3.8-flash".to_string(), "agy_cli:default".to_string()))
}

fn percent_encode(cwd: &str) -> String {
    let mut out = String::new();
    for b in cwd.bytes() {
        let ok = b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~';
        if ok {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn grok_session_model(ctx: &Ctx, pid: i32) -> Option<(String, String)> {
    let grok_home = PathBuf::from(home()).join(".grok");
    if !grok_home.is_dir() {
        return None;
    }
    if pid > 0 {
        if let Some(rows) = read_json(&grok_home.join("active_sessions.json")) {
            if let Some(arr) = rows.as_array() {
                for row in arr {
                    if row.get("pid").and_then(|v| v.as_i64()).unwrap_or(0) == pid as i64 {
                        let sid = row.get("session_id").and_then(|v| v.as_str()).unwrap_or("").trim();
                        let cwd = row.get("cwd").and_then(|v| v.as_str()).unwrap_or("").trim();
                        if !sid.is_empty() && !cwd.is_empty() {
                            let sp = grok_home.join("sessions").join(percent_encode(cwd)).join(sid).join("signals.json");
                            if let Some(sig) = read_json(&sp) {
                                let mut model = sig.get("primaryModelId").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                                if model.is_empty() {
                                    if let Some(first) = sig.get("modelsUsed").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()) {
                                        model = first.trim().to_string();
                                    }
                                }
                                if !model.is_empty() {
                                    return Some((model, "grok_cli:signals".to_string()));
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }
    }
    let _ = ctx;
    let raw = fs::read_to_string(grok_home.join("config.toml")).ok()?;
    let val: toml::Value = toml::from_str(&raw).ok()?;
    let m = val.get("models")?.get("default")?.as_str()?.trim().to_string();
    if m.is_empty() { None } else { Some((m, "grok_cli:config".to_string())) }
}

fn codex_log_model(codex_home: &Path) -> Option<(String, String)> {
    let sessions = codex_home.join("sessions");
    let mut files = Vec::new();
    fn walk(dir: &Path, files: &mut Vec<(SystemTime, PathBuf)>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, files);
            } else if p.to_string_lossy().ends_with(".jsonl") && file_age(&p).unwrap_or(u64::MAX) < 3600 {
                if let Ok(mt) = fs::metadata(&p).and_then(|m| m.modified()) {
                    files.push((mt, p));
                }
            }
        }
    }
    walk(&sessions, &mut files);
    files.sort_by(|a, b| b.0.cmp(&a.0));
    let (_, latest) = files.first()?;
    let raw = fs::read_to_string(latest).ok()?;
    for line in raw.lines().rev() {
        let Ok(rec) = serde_json::from_str::<Value>(line) else { continue };
        let ty = rec.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if ty != "session_meta" && ty != "turn_context" {
            continue;
        }
        if let Some(m) = rec.get("payload").and_then(|p| p.get("model")).and_then(|v| v.as_str()) {
            let t = m.trim();
            if !t.is_empty() {
                return Some((t.to_string(), "codex_cli:session_log".to_string()));
            }
        }
    }
    None
}

fn codex_settings_model(codex_home: &Path) -> Option<(String, String)> {
    let raw = fs::read_to_string(codex_home.join("config.toml")).ok()?;
    let re = Regex::new(r#"model\s*=\s*["']([^"']+)["']"#).ok()?;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            break;
        }
        if t.starts_with("model =") {
            if let Some(c) = re.captures(t) {
                let m = c.get(1).map(|x| x.as_str().trim().to_string()).unwrap_or_default();
                if !m.is_empty() {
                    return Some((m, "codex_cli:config.toml".to_string()));
                }
            }
        }
    }
    None
}

fn codex_session_model(ctx: &Ctx, pid: i32) -> Option<(String, String)> {
    if let Some(flag) = proc_model_flag(ctx, pid, "codex") {
        return Some(flag);
    }
    let default_home = PathBuf::from(home()).join(".codex");
    let codex_home = std::env::var("CODEX_HOME").map(PathBuf::from).unwrap_or_else(|_| default_home.clone());
    if let Some(m) = codex_log_model(&codex_home) {
        return Some(m);
    }
    if let Some(m) = codex_settings_model(&codex_home) {
        return Some(m);
    }
    if codex_home != default_home {
        if let Some(m) = codex_log_model(&default_home) {
            return Some(m);
        }
        return codex_settings_model(&default_home);
    }
    None
}

fn pi_session_model(ctx: &Ctx, agent: &str, pid: i32) -> Option<(String, String)> {
    if let Some(flag) = proc_model_flag(ctx, pid, "pi") {
        return Some(flag);
    }
    let mut base = PathBuf::from(home()).join(format!(".{agent}/agent"));
    if !base.is_dir() && agent == "omp" {
        base = PathBuf::from(home()).join(".pi/agent");
    }
    let sessions = base.join("sessions");
    if sessions.is_dir() {
        let mut files = Vec::new();
        fn walk(dir: &Path, files: &mut Vec<(SystemTime, PathBuf)>) {
            let Ok(rd) = fs::read_dir(dir) else { return };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { walk(&p, files); }
                else if p.to_string_lossy().ends_with(".jsonl") && file_age(&p).unwrap_or(u64::MAX) < 3600 {
                    if let Ok(mt) = fs::metadata(&p).and_then(|m| m.modified()) { files.push((mt, p)); }
                }
            }
        }
        walk(&sessions, &mut files);
        files.sort_by(|a, b| b.0.cmp(&a.0));
        if let Some((_, latest)) = files.first() {
            if let Some(tail) = read_tail(latest, 65536) {
                for line in tail.lines().rev() {
                    let Ok(d) = serde_json::from_str::<Value>(line) else { continue };
                    let msg = d.get("message");
                    let mid = d.get("modelId").and_then(|v| v.as_str())
                        .or_else(|| msg.and_then(|m| m.get("model")).and_then(|v| v.as_str()))
                        .or_else(|| d.get("model").and_then(|v| v.as_str()))
                        .unwrap_or("")
                        .trim();
                    if !mid.is_empty() {
                        return Some((mid.to_string(), "pi_cli:session_log".to_string()));
                    }
                }
            }
        }
    }
    for cfg_path in [base.join("settings.json"), base.parent().map(|p| p.join("settings.json")).unwrap_or_default()] {
        if let Some(cfg) = read_json(&cfg_path) {
            if let Some(m) = cfg.get("defaultModel") {
                let t = match m {
                    Value::String(s) => s.trim().to_string(),
                    other => other.to_string().trim().to_string(),
                };
                if !t.is_empty() {
                    return Some((t, "pi_cli:settings.json".to_string()));
                }
            }
        }
    }
    None
}

fn cursor_session_model() -> Option<(String, String)> {
    let cfg = read_json(&PathBuf::from(home()).join(".cursor/cli-config.json"))?;
    let harness_ids = ["cursor-auto", ""];
    let auto_ids = ["default", "auto"];
    for block_key in ["selectedModel", "model"] {
        let Some(block) = cfg.get(block_key).and_then(|v| v.as_object()) else { continue };
        let mid = block.get("modelId").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let display = block
            .get("displayModelId")
            .or_else(|| block.get("displayNameShort"))
            .or_else(|| block.get("displayName"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if auto_ids.contains(&mid.to_lowercase().as_str()) || auto_ids.contains(&display.to_lowercase().as_str()) {
            return Some(("auto".to_string(), "cursor_cli:config".to_string()));
        }
        let cand = if mid.is_empty() { display } else { mid };
        if harness_ids.contains(&cand.to_lowercase().as_str()) {
            continue;
        }
        if !cand.is_empty() {
            return Some((cand, "cursor_cli:config".to_string()));
        }
    }
    None
}

fn omp_session_dirs(ctx: &mut Ctx, pid: i32) -> Vec<PathBuf> {
    let root = PathBuf::from(home()).join(".omp/agent/sessions");
    if !root.is_dir() {
        return Vec::new();
    }
    let mut cwd = if pid > 0 { ctx.cwd(pid) } else { ctx.current_dir.clone() };
    if cwd.is_empty() { cwd = ctx.current_dir.clone(); }
    let cwd_real = fs::canonicalize(&cwd).unwrap_or_else(|_| PathBuf::from(&cwd));
    let home_real = fs::canonicalize(home()).unwrap_or_else(|_| PathBuf::from(home()));
    let rel = match cwd_real.strip_prefix(&home_real) {
        Ok(r) => r.to_string_lossy().to_string(),
        Err(_) => cwd_real.to_string_lossy().to_string(),
    };
    let slug = format!("/{}", rel.trim_start_matches('/')).replace('/', "-");
    let direct = root.join(slug.trim_start_matches('/'));
    let direct2 = root.join(format!("-{}", rel.replace('/', "-")));
    for cand in [direct, direct2] {
        if cand.is_dir() {
            return vec![cand];
        }
    }
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(&root) {
        for e in entries.flatten() {
            let path = e.path();
            if !path.is_dir() { continue; }
            let Some(newest) = latest_file(&path, ".jsonl", None) else { continue };
            if let Ok(raw) = fs::read_to_string(&newest) {
                let head: String = raw.chars().take(4096).collect();
                for line in head.lines() {
                    if let Ok(rec) = serde_json::from_str::<Value>(line) {
                        if rec.get("type").and_then(|v| v.as_str()) == Some("session") {
                            let scwd = rec.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
                            let scwd_real = fs::canonicalize(scwd).unwrap_or_else(|_| PathBuf::from(scwd));
                            if scwd_real == cwd_real { found.push(path); }
                            break;
                        }
                    }
                }
            }
        }
    }
    found
}

fn omp_log_model(ctx: &mut Ctx, pid: i32) -> Option<(String, String)> {
    let mut files = Vec::new();
    for dir in omp_session_dirs(ctx, pid) {
        if let Ok(entries) = fs::read_dir(&dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.to_string_lossy().ends_with(".jsonl") {
                    if let Ok(mt) = fs::metadata(&p).and_then(|m| m.modified()) {
                        files.push((mt, p));
                    }
                }
            }
        }
    }
    files.sort_by(|a, b| b.0.cmp(&a.0));
    let (_, latest) = files.first()?;
    let size = fs::metadata(latest).ok()?.len();
    let mut blocks = Vec::new();
    if size <= 131072 {
        blocks.push(read_tail(latest, size)?);
    } else {
        use std::io::{Read, Seek, SeekFrom};
        if let Ok(mut f) = fs::File::open(latest) {
            let mut head = vec![0u8; 4096];
            if f.read_exact(&mut head).is_ok() {
                blocks.push(String::from_utf8_lossy(&head).to_string());
            }
            if f.seek(SeekFrom::Start(size - 131072)).is_ok() {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    blocks.push(String::from_utf8_lossy(&buf).to_string());
                }
            }
        }
    }
    let mut model: Option<String> = None;
    for block in blocks {
        for line in block.lines() {
            if !line.contains("\"model_change\"") { continue; }
            let Ok(rec) = serde_json::from_str::<Value>(line) else { continue };
            if rec.get("type").and_then(|v| v.as_str()) == Some("model_change") {
                if let Some(m) = rec.get("model").and_then(|v| v.as_str()) {
                    let t = m.trim();
                    if !t.is_empty() { model = Some(t.to_string()); }
                }
            }
        }
    }
    model.map(|m| (m, "omp_cli:session_log".to_string()))
}

fn omp_db_model() -> Option<(String, String)> {
    let db_path = PathBuf::from(home()).join(".omp/agent/agent.db");
    if !db_path.is_file() { return None; }
    let conn = rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let row: Option<String> = conn
        .query_row("SELECT model_key FROM model_usage ORDER BY last_used_at DESC LIMIT 1", [], |r| r.get(0))
        .ok();
    row.map(|m| (m.trim().to_string(), "omp_db:model_usage".to_string())).filter(|(m, _)| !m.is_empty())
}

fn omp_session_model(ctx: &mut Ctx, pid: i32) -> Option<(String, String)> {
    if let Some(m) = omp_log_model(ctx, pid) { return Some(m); }
    if let Some(m) = omp_db_model() { return Some(m); }
    let cfg_path = PathBuf::from(home()).join(".omp/agent/config.yml");
    let raw = fs::read_to_string(cfg_path).ok()?;
    let mut in_roles = false;
    for line in raw.lines() {
        let stripped = line.trim();
        if stripped.is_empty() || stripped.starts_with('#') { continue; }
        if stripped.starts_with("modelRoles:") { in_roles = true; continue; }
        if in_roles {
            if !line.starts_with([' ', '\t']) { break; }
            if let Some((key, value)) = stripped.split_once(':') {
                if key.trim() == "default" && !value.trim().is_empty() {
                    return Some((value.trim().to_string(), "omp_cli:config".to_string()));
                }
            }
        }
    }
    None
}

pub fn resolve_model(ctx: &mut Ctx, agent: &str, static_model: &str, pid: i32) -> (Option<String>, String) {
    let fn_name = ctx
        .registry
        .by_key
        .get(agent)
        .and_then(|&i| ctx.registry.agents.get(i))
        .map(|a| a.model_fn.clone())
        .unwrap_or_default();
    let mut found: Option<(String, String)> = None;
    match fn_name.as_str() {
        "opencode_db_model" => found = opencode_session_model(ctx),
        "claude_session_model" => found = claude_session_model(ctx, pid),
        "ante_settings_model" => found = ante_settings_model(),
        "vector_session_model" => found = Some(("vector".to_string(), "vector_proc:--version".to_string())),
        "nodered_session_model" => found = Some(("node-red".to_string(), "nodered_proc:--version".to_string())),
        "n8n_session_model" => found = n8n_session_model(ctx),
        "autos_session_model" => {
            let v = software_version(ctx, "bun");
            found = Some((v.map(|x| format!("bun {x}")).unwrap_or_else(|| "bun".to_string()), "bun_proc:--version".to_string()));
        }
        "kimi_session_model" => found = kimi_session_model(),
        "freebuff_session_model" => found = config_json_model(&PathBuf::from(home()).join(".config/manicode/settings.json"), "freebuffModel", "freebuff_cli:settings"),
        "dsh_session_model" => found = dsh_session_model(pid),
        "reasonix_session_model" => found = reasonix_session_model(),
        "ori_session_model" => found = first_env(&["ORI_MODEL", "OPENROUTER_MODEL"]),
        "hermes_config_model" => found = hermes_config_model(),
        "agy_session_model" => found = agy_session_model(ctx, pid),
        "grok_session_model" => found = grok_session_model(ctx, pid),
        "codex_config_model" => found = codex_session_model(ctx, pid),
        "pi_config_model" => found = pi_session_model(ctx, agent, pid),
        "commandcode_config_model" => found = config_json_model(&PathBuf::from(home()).join(".commandcode/config.json"), "model", "commandcode_cli:config"),
        "cursor_session_model" => found = cursor_session_model(),
        "omp_session_model" => found = omp_session_model(ctx, pid),
        _ => {}
    }
    if let Some((m, s)) = found {
        if !m.is_empty() {
            return (Some(m), s);
        }
    }
    if let Some(sw_ver) = software_version(ctx, agent) {
        let sw_name = ctx.registry.software_keys.get(agent).cloned().unwrap_or_default();
        let display = if sw_name.is_empty() { format!("v {sw_ver}") } else { format!("{sw_name} {sw_ver}") };
        return (Some(display), "software_json:version".to_string());
    }
    if !fn_name.is_empty() {
        return (None, "unresolved".to_string());
    }
    (Some(static_model.to_string()), "registry:identity_agents.model".to_string())
}
