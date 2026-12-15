use crate::procs;
use crate::registry::lower_text;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::path::Path;

#[derive(Serialize)]
pub struct ProbeResult {
    files_agent: Option<String>,
    env_agent: Option<String>,
    env_model: Option<String>,
}

pub fn run_probe(pid: i32, root: &Path) -> Result<ProbeResult, String> {
    let reg_path = root.join("sys/agents/registry.json");
    let mut files_agent = None;
    let mut env_agent = None;
    let mut env_model = None;
    let Ok(raw) = fs::read_to_string(&reg_path) else {
        return Ok(ProbeResult { files_agent, env_agent, env_model });
    };
    let Ok(reg) = serde_json::from_str::<Value>(&raw) else {
        return Ok(ProbeResult { files_agent, env_agent, env_model });
    };
    if let Some(map) = reg.as_object() {
        let paths = procs::open_paths(pid);
        let joined = paths
            .iter()
            .map(|p| format!("n{p}"))
            .collect::<Vec<_>>()
            .join("\n");
        let envs = procs::proc_env(pid);
        let env_text = envs.join(" ");
        let claude_re = Regex::new(r"CLAUDE_MODEL=([^\s]+)").ok();
        for (key, entry) in map {
            let _ = lower_text(key);
            if files_agent.is_none() {
                if let Some(pat) = entry.get("session_pattern").and_then(|v| v.as_str()) {
                    if let Ok(re) = Regex::new(pat) {
                        if re.is_match(&joined) {
                            files_agent = Some(key.clone());
                        }
                    }
                }
            }
            if env_agent.is_none() {
                if let Some(pat) = entry.get("env_var").and_then(|v| v.as_str()) {
                    if let Ok(re) = Regex::new(pat) {
                        if re.is_match(&env_text) {
                            env_agent = Some(key.clone());
                            if let Some(re) = &claude_re {
                                if let Some(c) = re.captures(&env_text) {
                                    env_model = c.get(1).map(|m| m.as_str().to_string());
                                }
                            }
                        }
                    }
                }
            }
            if files_agent.is_some() && env_agent.is_some() && env_model.is_some() {
                break;
            }
        }
    }
    Ok(ProbeResult { files_agent, env_agent, env_model })
}
