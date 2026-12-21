// SPDX-License-Identifier: Apache-2.0
//! Calling Flashwarden from a program, such as a GUI.
//!
//! Each function runs what the command line runs, writes the same files and
//! returns plain JSON instead of printing. The options are the commands' own,
//! so a GUI can send them as JSON:
//!
//! ```no_run
//! let result = flashwarden::api::scan_json(r#"{"cubeide": "path/to/project", "output": "out"}"#);
//! let report = flashwarden::api::check_json(r#"{"kind": "make", "project": "fw", "output": "check-out"}"#);
//! ```
//!
//! scan() returns {"code": 0|2|3, "results": [scan.json content, ...]}.
//! check() returns the content of report.json (format "flashwarden-check/1");
//! its "exit_code" is what the command would exit with.

use serde_json::{json, Value};

use crate::check::{self, CheckOptions};
use crate::commands::{self, ScanOptions};
use crate::{util, Error, Result};

/// Write an SBOM, as `flashwarden scan` does, without printing.
pub fn scan(options: &ScanOptions) -> Result<Value> {
    if options.cubeide.is_none() && options.zephyr.is_none() && options.make.is_none() && options.cmake.is_none() {
        return Err(Error::msg("give cubeide, zephyr, make or cmake"));
    }
    let records = commands::run_scan(options, true)?;
    let mut results = Vec::new();
    for record in &records {
        let path = record.output.join("scan.json");
        let value = util::read_text(&path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok());
        results.push(value.unwrap_or_else(|| json!({"output": util::posix(&record.output), "problems": record.problems})));
    }
    let code = records.iter().map(|r| r.code).max().unwrap_or(0);
    Ok(json!({"code": code, "results": results}))
}

/// Build, scan and check a project, as `flashwarden check` does, without
/// printing the report. Returns what report.json holds.
pub fn check(options: &CheckOptions) -> Result<Value> {
    Ok(check::check(options)?.to_json())
}

/// scan() with its options as JSON; an error comes back as {"error": "..."}.
pub fn scan_json(options: &str) -> String {
    let result = serde_json::from_str::<ScanOptions>(options).map_err(|e| Error::msg(e.to_string())).and_then(|o| scan(&o));
    as_json(result)
}

/// check() with its options as JSON; an error comes back as {"error": "..."}.
pub fn check_json(options: &str) -> String {
    let result = serde_json::from_str::<CheckOptions>(options).map_err(|e| Error::msg(e.to_string())).and_then(|o| check(&o));
    as_json(result)
}

fn as_json(result: Result<Value>) -> String {
    match result {
        Ok(v) => v.to_string(),
        Err(e) => json!({"error": e.to_string()}).to_string(),
    }
}

/// Check an SPDX 3.0.1 file offline: schema, references and, where it is
/// installed, spdx-python-model. Returns its problems; empty means it passed.
pub fn validate(path: &std::path::Path) -> Vec<String> {
    crate::validate::check_file(path, true).problems
}
