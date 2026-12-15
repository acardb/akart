use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct AgentMeta {
    pub key: String,
    pub model: String,
    pub comm_override: String,
    pub comm_match: String,
    pub args_contain: Vec<String>,
    pub args_exclude: Vec<String>,
    pub detection_priority: i64,
    pub model_fn: String,
    pub software_key: String,
}

#[derive(Clone, Debug)]
pub struct SoftwareRead {
    pub kind: String,
    pub args: Vec<String>,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct SoftwareItem {
    pub key: String,
    pub runtime: bool,
    pub read_current: Option<SoftwareRead>,
}

pub struct Registry {
    pub agents: Vec<AgentMeta>,
    pub by_key: HashMap<String, usize>,
    pub sorted_idx: Vec<usize>,
    pub software: Vec<SoftwareItem>,
    pub software_keys: HashMap<String, String>,
}

pub fn lower_text(v: &str) -> String {
    v.trim().to_lowercase()
}

fn as_args_list(v: Option<&Value>) -> Vec<String> {
    match v {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t.to_string()]
            }
        }
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|x| x.as_str().unwrap_or("").trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Some(other) => {
            let t = other.to_string().trim().to_string();
            if t.is_empty() {
                Vec::new()
            } else {
                vec![t]
            }
        }
    }
}

pub fn load_registry(root: &Path) -> Result<Registry, String> {
    let path = root.join("sys").join("jsons").join("agents.json");
    let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let data: Value = serde_json::from_str(&raw).map_err(|e| format!("agents.json: {e}"))?;
    let mut agents = Vec::new();
    let mut by_key = HashMap::new();
    if let Some(rows) = data.get("identity_agents").and_then(|v| v.as_array()) {
        for row in rows {
            let key = lower_text(row.get("key").and_then(|v| v.as_str()).unwrap_or(""));
            if key.is_empty() {
                continue;
            }
            let opts = row.get("options");
            let models = opts
                .and_then(|o| o.get("models"))
                .and_then(|m| m.as_array());
            let model = models
                .and_then(|m| m.first())
                .and_then(|m| m.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            let meta = AgentMeta {
                key: key.clone(),
                model,
                comm_override: lower_text(row.get("comm_override").and_then(|v| v.as_str()).unwrap_or("")),
                comm_match: row
                    .get("comm_match")
                    .and_then(|v| v.as_str())
                    .unwrap_or("exact")
                    .trim()
                    .to_lowercase(),
                args_contain: as_args_list(row.get("args_contain")),
                args_exclude: as_args_list(row.get("args_exclude")),
                detection_priority: row.get("detection_priority").and_then(|v| v.as_i64()).unwrap_or(0),
                model_fn: row.get("model_fn").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                software_key: lower_text(row.get("software_key").and_then(|v| v.as_str()).unwrap_or("")),
            };
            by_key.insert(key, agents.len());
            agents.push(meta);
        }
    }
    let mut sorted_idx: Vec<usize> = (0..agents.len()).collect();
    sorted_idx.sort_by(|&a, &b| agents[b].detection_priority.cmp(&agents[a].detection_priority));
    let mut software = Vec::new();
    if let Some(rows) = data.get("software").and_then(|v| v.as_array()) {
        for row in rows {
            let key = lower_text(row.get("key").and_then(|v| v.as_str()).unwrap_or(""));
            if key.is_empty() {
                continue;
            }
            let runtime = row.get("runtime").and_then(|v| v.as_bool()).unwrap_or(false);
            let read_current = row.get("read_current").and_then(|rc| {
                let kind = rc.get("type").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let name = rc.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let args = rc
                    .get("args")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(|s| s.to_string()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                if kind.is_empty() {
                    None
                } else {
                    Some(SoftwareRead {
                        kind,
                        args,
                        name,
                    })
                }
            });
            software.push(SoftwareItem {
                key,
                runtime,
                read_current,
            });
        }
    }
    let mut software_keys = HashMap::new();
    for a in &agents {
        if !a.software_key.is_empty() {
            software_keys.insert(a.key.clone(), a.software_key.clone());
        }
    }
    Ok(Registry {
        agents,
        by_key,
        sorted_idx,
        software,
        software_keys,
    })
}

pub fn comm_matches_agent(key: &str, meta: &AgentMeta, comm: &str) -> bool {
    if key == comm {
        return true;
    }
    let head = comm.split_whitespace().next().unwrap_or("");
    if !head.is_empty() && head != comm && key == head {
        return true;
    }
    if !meta.comm_override.is_empty() {
        for part in meta.comm_override.split(',') {
            let p = part.trim().to_lowercase();
            if p.is_empty() {
                continue;
            }
            if meta.comm_match == "substring" && comm.contains(&p) {
                return true;
            }
            if meta.comm_match == "exact" && p == comm {
                return true;
            }
        }
    }
    false
}

fn split_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in text.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if ch == '\\' && q == '"' {
                cur.push(ch);
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn args_hit(full_cmd: &str, needles: &[String]) -> bool {
    if needles.is_empty() || full_cmd.is_empty() {
        return false;
    }
    let tokens = split_tokens(full_cmd);
    let interps = [
        "bash", "sh", "zsh", "dash", "env", "bun", "node", "python", "python3", "npx", "bunx",
        "npm", "exec", "pnpm",
    ];
    let low = full_cmd.to_lowercase();
    for needle in needles {
        let n = needle.trim().to_lowercase();
        if n.is_empty() {
            continue;
        }
        if n.contains(' ') {
            if low.contains(&n) {
                return true;
            }
            continue;
        }
        let nbase = n.rsplit('/').next().unwrap_or(&n);
        for (i, tok) in tokens.iter().enumerate() {
            let t = tok.to_lowercase().trim_matches(|c| c == '"' || c == '\'').to_string();
            let base = t.rsplit('/').next().unwrap_or(&t);
            if base != nbase {
                continue;
            }
            if i == 0 {
                return true;
            }
            let prev_raw = tokens[i - 1].to_lowercase();
            let prev = prev_raw
                .rsplit('/')
                .next()
                .unwrap_or(&prev_raw)
                .trim_matches(|c| c == '"' || c == '\'');
            if interps.contains(&prev) {
                return true;
            }
        }
    }
    false
}

pub fn is_excluded_cmd(full_cmd: &str, meta: &AgentMeta) -> bool {
    if meta.args_exclude.is_empty() {
        return false;
    }
    let low = full_cmd.to_lowercase();
    meta.args_exclude.iter().any(|e| low.contains(&e.to_lowercase()))
}
