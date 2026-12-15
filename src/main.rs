mod models;
mod probe;
mod procs;
mod registry;
mod scan;

use std::path::PathBuf;
use std::process::ExitCode;

fn arg_or_empty(args: &[String], idx: usize) -> String {
    args.get(idx).cloned().unwrap_or_default()
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = arg_or_empty(&args, 0);
    match cmd.as_str() {
        "scan" => {
            let root = PathBuf::from(arg_or_empty(&args, 1));
            let out = scan::run_scan(&root)?;
            println!("{}", serde_json::to_string(&out).map_err(|e| e.to_string())?);
        }
        "procs" => {
            let procs = procs::scan_procs();
            println!("{}", serde_json::to_string(&procs).map_err(|e| e.to_string())?);
        }
        "probe" => {
            let pid: i32 = arg_or_empty(&args, 1).parse().map_err(|_| "invalid pid")?;
            let root = PathBuf::from(arg_or_empty(&args, 2));
            let out = probe::run_probe(pid, &root)?;
            println!("{}", serde_json::to_string(&out).map_err(|e| e.to_string())?);
        }
        "children" => {
            let pid: i32 = arg_or_empty(&args, 1).parse().map_err(|_| "invalid pid")?;
            let procs = procs::scan_procs();
            let kids = procs::descendants(pid, &procs);
            println!("{}", serde_json::to_string(&kids).map_err(|e| e.to_string())?);
        }
        _ => return Err(format!("usage: akart <scan ROOT|procs|probe PID ROOT|children PID> (got {cmd})")),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("akart: {e}");

            ExitCode::FAILURE
        }
    }
}
