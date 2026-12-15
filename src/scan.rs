use crate::models::{self, Ctx};
use crate::procs::{self, ProcInfo};
use crate::registry::{args_hit, comm_matches_agent, is_excluded_cmd, lower_text, load_registry, AgentMeta, Registry};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
struct Ident {
    agent: String,
    model: Option<String>,
    model_source: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct OutEntry {
    agent: String,
    model: Option<String>,
    pid: i32,
    model_source: Option<String>,
    identity_source: String,
    executable: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_pid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    depth: Option<i32>,
    launcher_ppid: Option<i32>,
    launcher_comm: String,
    launcher_args: String,
    tty: String,
    is_interactive: bool,
    cwd: String,
}

fn load_pid_map(root: &Path) -> HashMap<i32, String> {
    let mut map = HashMap::new();
    let cfg_path = root.join("sys/jsons/cfg.json");
    let Ok(raw) = fs::read_to_string(&cfg_path) else { return map };
    let Ok(cfg) = serde_json::from_str::<Value>(&raw) else { return map };
    let Some(rel) = cfg.get("database").and_then(|d| d.get("files")).and_then(|f| f.get("exe")).and_then(|v| v.as_str()) else { return map };
    let db_path = root.join(rel);
    let Ok(conn) = rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else { return map };
    let Ok(mut stmt) = conn.prepare("SELECT worker, pid FROM agents WHERE status != 'done' AND pid > 0") else { return map };
    if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
        for row in rows.flatten() {
            map.insert(row.1 as i32, lower_text(&row.0));
        }
    }
    map
}

fn match_process_agent(
    ctx: &Ctx,
    pid_map: &HashMap<i32, String>,
    procs_by_pid: &HashMap<i32, &ProcInfo>,
    pid: i32,
    comm: &str,
) -> Option<String> {
    let full_cmd = ctx.full_cmd(pid);
    if !full_cmd.is_empty() {
        for &idx in &ctx.registry.sorted_idx {
            let m = &ctx.registry.agents[idx];
            if !m.args_contain.is_empty()
                && args_hit(&full_cmd, &m.args_contain)
                && !is_excluded_cmd(&full_cmd, m)
            {
                return Some(m.key.clone());
            }
        }
    }
    let fcmd = procs_by_pid.get(&pid).map(|p| p.args.clone()).unwrap_or_default();
    let _ = fcmd;
    for &idx in &ctx.registry.sorted_idx {
        let m = &ctx.registry.agents[idx];
        if comm_matches_agent(&m.key, m, comm) {
            if !m.args_contain.is_empty() && comm != m.key && !args_hit(&full_cmd, &m.args_contain) {
                continue;
            }
            if is_excluded_cmd(&full_cmd, m) {
                continue;
            }
            if m.key == "autos" && comm == "bun" {
                if !full_cmd.contains("ts/index.ts") {
                    continue;
                }
                let root_str = ctx.root.to_string_lossy().to_string();
                if !full_cmd.contains(&root_str) {
                    let cwd = procs::pid_cwd(pid);
                    let parent = root_str.trim_end_matches('/').to_string();
                    if cwd != parent && !cwd.starts_with(&format!("{parent}/")) {
                        continue;
                    }
                }
            }
            let _ = pid_map;
            return Some(m.key.clone());
        }
    }
    None
}

fn redact_launcher_args(cmd_line: &str) -> String {
    if cmd_line.is_empty() {
        return String::new();
    }
    let re1 = Regex::new(r"(?i)(--?[a-z0-9_-]*(?:token|key|secret|pass|auth|bearer|cred)[=\s]+)(\S+)").unwrap();
    let redacted = re1.replace_all(cmd_line, "${1}***");
    let re2 = Regex::new(r"(?i)(bearer\s+)[a-z0-9._~+/-]+").unwrap();
    let redacted = re2.replace_all(&redacted, "${1}***");
    let mut norm = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if norm.chars().count() > 120 {
        norm = norm.chars().take(120).collect::<String>() + "…";
    }
    norm
}

fn resolve_launcher(
    ctx: &Ctx,
    pid_map: &HashMap<i32, String>,
    procs_by_pid: &HashMap<i32, &ProcInfo>,
    pid: i32,
    agent_key: &str,
) -> (Option<i32>, String, String, String, bool) {
    let mut cur = procs_by_pid.get(&pid).map(|p| p.ppid).unwrap_or(0);
    let mut visited = HashSet::new();
    visited.insert(pid);
    let mut launcher_pid = 0;
    while cur != 0 && !visited.contains(&cur) && cur != 1 {
        visited.insert(cur);
        let comm = procs_by_pid.get(&cur).map(|p| p.comm.clone()).unwrap_or_default();
        let anc_agent = pid_map.get(&cur).cloned().or_else(|| match_process_agent(ctx, pid_map, procs_by_pid, cur, &comm));
        if anc_agent.as_deref() != Some(agent_key) {
            launcher_pid = cur;
            break;
        }
        cur = procs_by_pid.get(&cur).map(|p| p.ppid).unwrap_or(0);
    }
    if launcher_pid == 0 && cur == 1 {
        let pgid = procs_by_pid.get(&pid).map(|p| p.pgid).unwrap_or(0);
        if pgid != 0 && pgid != pid && pgid != 1 && procs_by_pid.contains_key(&pgid) {
            launcher_pid = pgid;
        } else {
            launcher_pid = 1;
        }
    }
    let launcher_comm = procs_by_pid.get(&launcher_pid).map(|p| p.comm.clone()).unwrap_or_default();
    let raw_args = if launcher_pid > 0 { ctx.full_cmd(launcher_pid) } else { String::new() };
    let launcher_args = redact_launcher_args(&raw_args);
    let mut agent_tty = procs_by_pid.get(&pid).map(|p| p.tty.clone()).unwrap_or_default();
    if agent_tty.is_empty() && launcher_pid > 0 && launcher_pid != 1 {
        agent_tty = procs_by_pid.get(&launcher_pid).map(|p| p.tty.clone()).unwrap_or_default();
    }
    let is_interactive = !agent_tty.is_empty();
    (
        if launcher_pid > 0 { Some(launcher_pid) } else { None },
        launcher_comm,
        launcher_args,
        agent_tty,
        is_interactive,
    )
}

fn runtime_comms(registry: &Registry) -> HashSet<String> {
    registry
        .software
        .iter()
        .filter(|s| s.runtime)
        .map(|s| s.key.clone())
        .collect()
}

pub fn run_scan(root: &Path) -> Result<Vec<OutEntry>, String> {
    let registry = load_registry(root)?;
    let pid_map = load_pid_map(root);
    let proc_list = procs::scan_procs();
    let procs_by_pid: HashMap<i32, &ProcInfo> = proc_list.iter().map(|p| (p.pid, p)).collect();
    let full_cmds: HashMap<i32, String> = proc_list
        .iter()
        .map(|p| (p.pid, p.args.clone()))
        .filter(|(_, a)| !a.is_empty())
        .collect();
    let current_dir = std::env::current_dir()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut ctx = Ctx {
        registry,
        root: root.to_path_buf(),
        full_cmds,
        cwds: HashMap::new(),
        software_cache: HashMap::new(),
        current_dir,
    };
    let mut out: Vec<OutEntry> = Vec::new();
    let mut missing_model_warned: HashSet<String> = HashSet::new();
    for p in &proc_list {
        let pid = p.pid;
        let comm = p.comm.clone();
        let mut agent_key = pid_map.get(&pid).cloned();
        if let Some(key) = agent_key.clone() {
            let meta: Option<AgentMeta> = ctx
                .registry
                .by_key
                .get(&key)
                .and_then(|&i| ctx.registry.agents.get(i))
                .cloned();
            match meta {
                Some(m) => {
                    let full = ctx.full_cmd(pid);
                    if !comm_matches_agent(&key, &m, &comm) || is_excluded_cmd(&full, &m) {
                        agent_key = None;
                    } else if comm != key && !m.args_contain.is_empty() && !args_hit(&full, &m.args_contain) {
                        agent_key = None;
                    }
                }
                None => agent_key = None,
            }
            let _ = key;
        }
        if agent_key.is_none() {
            agent_key = match_process_agent(&ctx, &pid_map, &procs_by_pid, pid, &comm);
        }
        let Some(key) = agent_key else { continue };
        let Some(meta) = ctx
            .registry
            .by_key
            .get(&key)
            .and_then(|&i| ctx.registry.agents.get(i))
            .cloned()
        else { continue };
        let static_model = meta.model.clone();
        if static_model.is_empty() {
            if missing_model_warned.insert(key.clone()) {
                eprintln!(
                    "[scan] skipping running agent '{key}' (pid {pid}): no model in identity_agents (add options.models or a model_fn) - it will NOT show in the Agents box"
                );
            }
            continue;
        }
        let (resolved_model, resolved_source) = models::resolve_model(&mut ctx, &key, &static_model, pid);
        out.push(OutEntry {
            agent: key,
            model: resolved_model,
            pid,
            model_source: Some(resolved_source),
            identity_source: "registry:shell_identity".to_string(),
            executable: comm,
            parent_pid: None,
            depth: None,
            launcher_ppid: None,
            launcher_comm: String::new(),
            launcher_args: String::new(),
            tty: String::new(),
            is_interactive: false,
            cwd: String::new(),
        });
    }
    // ancestor dedupe: drop ancestor parents sharing the same agent
    let by_pid: HashMap<i32, usize> = out.iter().enumerate().map(|(i, e)| (e.pid, i)).collect();
    let mut drop_pids: HashSet<i32> = HashSet::new();
    for e in &out {
        let mut cur = procs_by_pid.get(&e.pid).map(|p| p.ppid).unwrap_or(0);
        let mut visited = HashSet::new();
        while cur != 0 && !visited.contains(&cur) && cur != 1 {
            visited.insert(cur);
            if let Some(&idx) = by_pid.get(&cur) {
                if out[idx].agent == e.agent {
                    drop_pids.insert(out[idx].pid);
                }
            }
            cur = procs_by_pid.get(&cur).map(|p| p.ppid).unwrap_or(0);
        }
    }
    out.retain(|e| !drop_pids.contains(&e.pid));
    for e in &mut out {
        let (lppid, lcomm, largs, tty, interactive) = resolve_launcher(&ctx, &pid_map, &procs_by_pid, e.pid, &e.agent);
        e.launcher_ppid = lppid;
        e.launcher_comm = lcomm;
        e.launcher_args = largs;
        e.tty = tty;
        e.is_interactive = interactive;
        e.cwd = ctx.cwd(e.pid);
    }
    let runtime_set = runtime_comms(&ctx.registry);
    let mut children_of: HashMap<i32, Vec<i32>> = HashMap::new();
    for p in &proc_list {
        if p.ppid != 0 {
            children_of.entry(p.ppid).or_default().push(p.pid);
        }
    }
    let final_pids: HashSet<i32> = out.iter().map(|e| e.pid).collect();
    let mut candidate_descendants: Vec<i32> = Vec::new();
    let mut cand_set: HashSet<i32> = HashSet::new();
    for e in &out {
        let mut q = VecDeque::from([e.pid]);
        while let Some(p) = q.pop_front() {
            if let Some(kids) = children_of.get(&p) {
                for &ch in kids {
                    if !cand_set.contains(&ch) && !final_pids.contains(&ch) {
                        cand_set.insert(ch);
                        candidate_descendants.push(ch);
                        q.push_back(ch);
                    }
                }
            }
        }
    }
    let listen_set = procs::listening_pids(&candidate_descendants);
    let mut subordinate: Vec<OutEntry> = Vec::new();
    for e in &out {
        let ident0 = Ident {
            agent: e.agent.clone(),
            model: e.model.clone(),
            model_source: e.model_source.clone(),
        };
        let mut queue: VecDeque<(i32, i32, Ident)> = VecDeque::from([(e.pid, 1, ident0)]);
        let mut seen_in_walk: HashSet<i32> = HashSet::from([e.pid]);
        while let Some((parent, depth, ident)) = queue.pop_front() {
            if depth > 8 {
                continue;
            }
            let Some(kids) = children_of.get(&parent) else { continue };
            for &child in kids {
                if seen_in_walk.contains(&child) || final_pids.contains(&child) {
                    continue;
                }
                seen_in_walk.insert(child);
                let child_proc = procs_by_pid.get(&child);
                let child_comm = child_proc.map(|p| p.comm.clone()).unwrap_or_default();
                let child_age = child_proc.map(|p| p.age).unwrap_or(0);
                if ["launchd", "init", "kthreadd"].contains(&child_comm.as_str()) {
                    continue;
                }
                if child_age < 60 {
                    continue;
                }
                let mut child_ident = ident.clone();
                let mut child_key = match_process_agent(&ctx, &pid_map, &procs_by_pid, child, &child_comm);
                if child_key.is_some()
                    && listen_set.contains(&child)
                    && runtime_set.contains(child_comm.trim_end_matches(|c: char| c.is_ascii_digit()))
                {
                    child_key = None;
                }
                if child_key.is_none() && listen_set.contains(&child) {
                    continue;
                }
                if let Some(ck) = &child_key {
                    if *ck != ident.agent {
                        let child_meta = ctx
                            .registry
                            .by_key
                            .get(ck)
                            .and_then(|&i| ctx.registry.agents.get(i))
                            .cloned();
                        if let Some(cm) = child_meta {
                            if !cm.model.is_empty() {
                                let (cmodel, csource) = models::resolve_model(&mut ctx, ck, &cm.model, child);
                                child_ident = Ident {
                                    agent: ck.clone(),
                                    model: cmodel,
                                    model_source: Some(csource),
                                };
                            }
                        }
                    }
                }
                let is_subshell = ["zsh", "bash", "sh", "fish", "dash", "csh", "tcsh", "ksh"].contains(&child_comm.as_str());
                let is_nested_agent = child_key.as_ref().map(|k| *k != ident.agent).unwrap_or(false);
                if is_subshell || is_nested_agent {
                    let child_tty = child_proc.map(|p| p.tty.clone()).unwrap_or_default();
                    subordinate.push(OutEntry {
                        agent: child_ident.agent.clone(),
                        model: child_ident.model.clone(),
                        pid: child,
                        model_source: child_ident.model_source.clone(),
                        identity_source: "scanner:descendant".to_string(),
                        executable: if child_comm.is_empty() { "sub-shell".to_string() } else { child_comm.clone() },
                        parent_pid: Some(parent),
                        depth: Some(depth),
                        launcher_ppid: Some(parent),
                        launcher_comm: procs_by_pid.get(&parent).map(|p| p.comm.clone()).unwrap_or_default(),
                        launcher_args: redact_launcher_args(&ctx.full_cmd(parent)),
                        tty: child_tty.clone(),
                        is_interactive: !child_tty.is_empty(),
                        cwd: ctx.cwd(child),
                    });
                }
                queue.push_back((child, depth + 1, child_ident));
            }
        }
    }
    out.extend(subordinate);
    Ok(out)
}
