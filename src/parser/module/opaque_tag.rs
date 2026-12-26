use crate::types::is_scalar_type_name;

fn keyword(name: &str) -> bool {
    matches!(name,
        "auto" | "break" | "case" | "char" | "const" | "continue" | "default" | "do" | "double"
        | "else" | "enum" | "extern" | "float" | "for" | "goto" | "if" | "inline" | "int" | "long"
        | "register" | "restrict" | "return" | "short" | "signed" | "sizeof" | "static" | "struct"
        | "switch" | "typedef" | "union" | "unsigned" | "void" | "volatile" | "while" | "bool"
        | "_Alignas" | "_Alignof" | "_Atomic" | "_Bool" | "_Complex" | "_Generic" | "_Imaginary"
        | "_Noreturn" | "_Static_assert" | "_Thread_local" | "alignas" | "alignof" | "and" | "and_eq"
        | "asm" | "bitand" | "bitor" | "catch" | "char8_t" | "char16_t" | "char32_t" | "class"
        | "compl" | "concept" | "const_cast" | "consteval" | "constexpr" | "constinit" | "co_await"
        | "co_return" | "co_yield" | "decltype" | "delete" | "dynamic_cast" | "explicit" | "export"
        | "false" | "friend" | "mutable" | "namespace" | "new" | "noexcept" | "not" | "not_eq"
        | "nullptr" | "operator" | "or" | "or_eq" | "private" | "protected" | "public"
        | "reinterpret_cast" | "requires" | "static_assert" | "static_cast" | "template" | "this"
        | "thread_local" | "throw" | "true" | "try" | "typeid" | "typename" | "using" | "virtual"
        | "wchar_t" | "xor" | "xor_eq" | "typeof" | "typeof_unqual" | "_Pragma" | "_BitInt"
        | "_Nonnull" | "_Nullable" | "_Nullable_result" | "_Null_unspecified" | "_declspec"
        | "_int8" | "_int16" | "_int32" | "_int64" | "_cdecl" | "_fastcall" | "_stdcall"
        | "_thiscall" | "_vectorcall" | "_inline")
}

fn header_typedef(name: &str) -> bool {
    let Some(base) = name.strip_suffix("_t") else { return false };
    matches!(base, "max_align" | "nullptr" | "ptrdiff" | "rsize" | "size" | "wchar")
        || base.strip_prefix("int").or_else(|| base.strip_prefix("uint")).is_some_and(|rest| {
            let width = rest.strip_prefix("_least").or_else(|| rest.strip_prefix("_fast"));
            matches!(width.unwrap_or(rest), "8" | "16" | "32" | "64") || matches!(rest, "max" | "ptr")
        })
}

fn header_macro(name: &str) -> bool {
    if matches!(name, "defined" | "offsetof" | "NULL" | "EOF" | "errno" | "stdin" | "stdout"
        | "stderr" | "NAN" | "INFINITY" | "HUGE_VAL") { return true; }
    let Some((base, suffix)) = name.rsplit_once('_') else { return false };
    if suffix == "MAX" && matches!(base, "UINTPTR" | "UINTMAX" | "SIZE") { return true; }
    if matches!(suffix, "MIN" | "MAX") && matches!(base, "PTRDIFF" | "SIG_ATOMIC" | "WCHAR" | "WINT") { return true; }
    let (unsigned, rest) = if let Some(rest) = base.strip_prefix("UINT") { (true, rest) }
        else if let Some(rest) = base.strip_prefix("INT") { (false, rest) }
        else { return false };
    let width = rest.strip_prefix("_LEAST").or_else(|| rest.strip_prefix("_FAST")).unwrap_or(rest);
    match suffix {
        "MIN" => !unsigned && (matches!(width, "8" | "16" | "32" | "64") || matches!(rest, "PTR" | "MAX")),
        "MAX" => matches!(width, "8" | "16" | "32" | "64") || matches!(rest, "PTR" | "MAX"),
        "C" => matches!(rest, "8" | "16" | "32" | "64" | "MAX"),
        _ => false,
    }
}

pub(super) fn valid(name: &str) -> bool {
    let mut chars = name.bytes();
    chars.next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && chars.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !is_scalar_type_name(name) && !keyword(name) && !header_macro(name) && !header_typedef(name)
        && !matches!(name, "qq_str" | "qq_bytes")
        && !["__", "_Float", "_Decimal", "QQ_", "qq_", "qqt_", "qqs_", "qqsl_", "qqa_", "qqo_", "qqe_", "qqf_", "qqg_", "qqr_"]
            .iter().any(|prefix| name.starts_with(prefix))
        && !name.strip_prefix("qq_rec").is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}
