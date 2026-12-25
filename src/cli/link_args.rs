//! Parses validated C linker arguments for Stage 0 commands.

use std::path::Path;

#[path = "link_manifest.rs"]
mod link_manifest;

/// Resolve native flags from the project that owns this source file.
pub(super) fn manifest(source: &Path, include_dev: bool) -> Result<Vec<String>, String> {
    let Some(mut mf) = super::project::Manifest::nearest(source, None, true)? else {
        return Ok(Vec::new());
    };
    if include_dev {
        mf.activate_dev();
    }
    link_manifest::collect(&mf)
}

pub(super) fn parse(
    args: &[String],
    index: &mut usize,
    cmd: &str,
    out: &mut Vec<String>,
) -> Result<bool, String> {
    let flag = args[*index].as_str();
    let (is_lib, value) = if flag == "-l" {
        let Some(value) = args.get(*index + 1) else {
            return Err(format!("qqc {cmd}: missing value for -l"));
        };
        *index += 1;
        (true, value.as_str())
    } else if flag == "-L" {
        let Some(value) = args.get(*index + 1) else {
            return Err(format!("qqc {cmd}: missing value for -L"));
        };
        *index += 1;
        (false, value.as_str())
    } else if let Some(value) = flag.strip_prefix("-l") {
        (true, value)
    } else if let Some(value) = flag.strip_prefix("-L") {
        (false, value)
    } else {
        return Ok(false);
    };

    let valid = if is_lib {
        valid_lib(value)
    } else {
        valid_dir(value)
    };
    if !valid {
        let kind = if is_lib {
            "library name"
        } else {
            "search path"
        };
        return Err(format!("qqc {cmd}: invalid {kind} '{value}'"));
    }
    out.push(format!("{}{value}", if is_lib { "-l" } else { "-L" }));
    Ok(true)
}

fn valid_lib(value: &str) -> bool {
    if value.is_empty() || value.starts_with('-') {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+'))
}

fn valid_dir(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

#[cfg(test)]
mod tests {
    use super::parse;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).into()).collect()
    }

    #[test]
    fn preserves_validated_link_order() {
        let input = args(&[
            "-L",
            "./vendor/lib",
            "-lsqlite3",
            "-L/usr/local/lib",
            "-l",
            "z",
        ]);
        let mut out = Vec::new();
        let mut index = 0;
        while index < input.len() {
            assert!(parse(&input, &mut index, "build", &mut out).unwrap());
            index += 1;
        }
        assert_eq!(
            out,
            ["-L./vendor/lib", "-lsqlite3", "-L/usr/local/lib", "-lz"]
        );
    }

    #[test]
    fn rejects_flags_that_could_change_compiler_behavior() {
        for input in [
            args(&["-l-Wl,--whole-archive"]),
            args(&["-L", "-fplugin=bad.so"]),
            args(&["-l"]),
        ] {
            let mut out = Vec::new();
            let mut index = 0;
            let result = parse(&input, &mut index, "build", &mut out);
            assert!(result.is_err());
            assert!(out.is_empty());
        }
    }
}
