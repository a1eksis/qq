//! Bounded queries to the host package metadata tool.

use std::collections::{BTreeMap, btree_map::Entry};
use std::io::Read;
use std::process::{Command, Stdio};

const MAX_OUTPUT: u64 = 65536;

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Libs,
    Headers,
}

impl Mode {
    fn flag(self) -> &'static str {
        match self {
            Self::Libs => "--libs",
            Self::Headers => "--cflags-only-I",
        }
    }
}

enum QueryError {
    Unavailable,
    Failed,
    Io,
    Limit,
}

impl QueryError {
    fn diagnostic(self, name: &str) -> String {
        match self {
            Self::Unavailable => format!("link_pkg_config_unavailable:{name}"),
            Self::Failed => format!("link_pkg_config_failed:{name}"),
            Self::Io => "link_pkg_config_io".into(),
            Self::Limit => "link_pkg_config_limit".into(),
        }
    }
}

fn query_tool(tool: &str, name: &str, mode: Mode) -> Result<String, QueryError> {
    let exe = crate::backend::resolve_tool(tool).map_err(|_| QueryError::Unavailable)?;
    let mut child = Command::new(exe)
        .args([mode.flag(), name])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| QueryError::Unavailable)?;
    let mut bytes = Vec::new();
    let read = child
        .stdout
        .take()
        .unwrap()
        .take(MAX_OUTPUT + 1)
        .read_to_end(&mut bytes);
    let overflow = bytes.len() as u64 > MAX_OUTPUT;
    if read.is_err() || overflow {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|_| QueryError::Io)?;
    read.map_err(|_| QueryError::Io)?;
    if overflow {
        return Err(QueryError::Limit);
    }
    if !status.success() {
        return Err(QueryError::Failed);
    }
    String::from_utf8(bytes).map_err(|_| QueryError::Io)
}

fn query(name: &str, mode: Mode) -> Result<String, String> {
    let result = match query_tool("pkg-config", name, mode) {
        Err(QueryError::Unavailable) => query_tool("pkgconf", name, mode),
        result => result,
    };
    result.map_err(|error| error.diagnostic(name))
}

// Decode quoted arguments without evaluating shell syntax.
pub(super) fn tokens(output: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut arg = String::new();
    let mut quote = None;
    let mut active = false;
    let mut chars = output.chars();
    while let Some(c) = chars.next() {
        if quote.is_none() && c.is_ascii_whitespace() {
            if active {
                args.push(std::mem::take(&mut arg));
            }
            active = false;
            continue;
        }
        active = true;
        match c {
            '\\' if quote != Some('\'') => arg.push(chars.next().ok_or("link_pkg_config_quoting")?),
            _ if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(c),
            _ => arg.push(c),
        }
    }
    if quote.is_some() {
        return Err("link_pkg_config_quoting".into());
    }
    if active {
        args.push(arg);
    }
    Ok(args)
}

pub(super) fn cached(
    outputs: &mut BTreeMap<String, String>,
    name: String,
    mode: Mode,
) -> Result<&str, String> {
    match outputs.entry(name) {
        Entry::Occupied(entry) => Ok(entry.into_mut()),
        Entry::Vacant(entry) => {
            let flags = query(entry.key(), mode)?;
            Ok(entry.insert(flags))
        }
    }
}
