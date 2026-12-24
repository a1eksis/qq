use crate::span::{FileId, Span};

#[derive(Debug, Clone, PartialEq)]
pub enum TokKind {
    // Literals, identifiers, and doc comments
    Ident(String),
    Int(u64),
    Float(f64),
    Char(u8),
    Str(Vec<u8>),
    FStr(Vec<u8>),
    Doc(String),

    // Keywords
    Struct,
    Packed,
    Enum,
    Iface,
    Type,
    Const,
    Mut,
    Extern,
    Import,
    Fn,
    Pub,
    Uses,
    If,
    Elif,
    Else,
    While,
    For,
    In,
    Match,
    Return,
    Fail,
    Catch,
    Break,
    Continue,
    Defer,
    Trust,
    Use, // Contextual statement tags. Both words lex as identifiers.
    With,
    As,
    True,
    False,
    None,
    Test,

    // Multi-char operators
    EqEq,
    BangEq,
    LtEq,
    GtEq,
    AndAnd,
    OrOr,
    Shl,
    Shr,
    DotDot,
    DotDotEq,
    QDot,
    QLBrack,
    QQEq,
    QQ,
    PlusPlus,
    MinusMinus,
    PlusEq,
    MinusEq,
    StarEq,
    SlashEq,
    PctEq,
    AndEq,
    OrEq,
    CaretEq,
    ShlEq,
    ShrEq,
    ColonEq,
    MaxEq,
    MinEq,
    Arrow,
    FatArrow,

    // Single-char punctuation
    LParen,
    RParen,
    LBrack,
    RBrack,
    LBrace,
    RBrace,
    Colon,
    Semi,
    Comma,
    Dot,
    Eq,
    Bang,
    Question,
    Plus,
    Minus,
    Star,
    Slash,
    Pct,
    Amp,
    Pipe,
    Caret,
    Tilde,
    Lt,
    Gt,
    At,

    // Layout
    Newline,
    Indent,
    Dedent,
    Eof,
}

#[derive(Debug, Clone)]
pub struct Token {
    pub kind: TokKind,
    pub span: Span,
    pub ws_before: bool,
    pub nl_before: bool,
}

/// Sentinel token returned when indexing past the end of a (possibly empty) token slice.
pub(crate) static EOF_TOKEN: Token = Token {
    kind: TokKind::Eof,
    span: Span {
        file: FileId(0),
        start: 0,
        end: 0,
    },
    ws_before: false,
    nl_before: false,
};

pub(crate) fn keyword_or_ident(w: &str) -> TokKind {
    match w {
        "struct" => TokKind::Struct,
        "packed" => TokKind::Packed,
        "enum" => TokKind::Enum,
        "iface" => TokKind::Iface,
        "type" => TokKind::Type,
        "const" => TokKind::Const,
        "mut" => TokKind::Mut,
        "extern" => TokKind::Extern,
        "import" => TokKind::Import,
        "fn" => TokKind::Fn,
        "pub" => TokKind::Pub,
        "uses" => TokKind::Uses,
        "if" => TokKind::If,
        "elif" => TokKind::Elif,
        "else" => TokKind::Else,
        "while" => TokKind::While,
        "for" => TokKind::For,
        "in" => TokKind::In,
        "match" => TokKind::Match,
        "return" => TokKind::Return,
        "fail" => TokKind::Fail,
        "catch" => TokKind::Catch,
        "break" => TokKind::Break,
        "continue" => TokKind::Continue,
        "defer" => TokKind::Defer,
        "trust" => TokKind::Trust,
        "as" => TokKind::As,
        "true" => TokKind::True,
        "false" => TokKind::False,
        "none" => TokKind::None,
        "test" => TokKind::Test,
        _ => TokKind::Ident(w.to_string()),
    }
}

pub(crate) fn match_punct(
    b: u8,
    next: u8,
    next2: u8,
    allow_qlbrack: bool,
) -> Option<(TokKind, usize)> {
    Some(match (b, next, next2) {
        (b'?', b'?', b'=') => (TokKind::QQEq, 3),
        (b'<', b'<', b'=') => (TokKind::ShlEq, 3),
        (b'>', b'>', b'=') => (TokKind::ShrEq, 3),
        (b'.', b'.', b'=') => (TokKind::DotDotEq, 3),
        (b'=', b'=', _) => (TokKind::EqEq, 2),
        (b'!', b'=', _) => (TokKind::BangEq, 2),
        (b'<', b'=', _) => (TokKind::LtEq, 2),
        (b'>', b'=', _) => (TokKind::GtEq, 2),
        (b'&', b'&', _) => (TokKind::AndAnd, 2),
        (b'|', b'|', _) => (TokKind::OrOr, 2),
        (b'<', b'<', _) => (TokKind::Shl, 2),
        (b'>', b'>', _) => (TokKind::Shr, 2),
        (b'.', b'.', _) => (TokKind::DotDot, 2),
        (b'?', b'.', c) if c != b'.' => (TokKind::QDot, 2),
        (b'?', b'[', _) if allow_qlbrack => (TokKind::QLBrack, 2),
        (b'?', b'?', _) => (TokKind::QQ, 2),
        (b'+', b'+', _) => (TokKind::PlusPlus, 2),
        (b'-', b'-', _) => (TokKind::MinusMinus, 2),
        (b'+', b'=', _) => (TokKind::PlusEq, 2),
        (b'-', b'=', _) => (TokKind::MinusEq, 2),
        (b'*', b'=', _) => (TokKind::StarEq, 2),
        (b'/', b'=', _) => (TokKind::SlashEq, 2),
        (b'%', b'=', _) => (TokKind::PctEq, 2),
        (b'&', b'=', _) => (TokKind::AndEq, 2),
        (b'|', b'=', _) => (TokKind::OrEq, 2),
        (b'^', b'=', _) => (TokKind::CaretEq, 2),
        (b':', b'=', _) => (TokKind::ColonEq, 2),
        (b'-', b'>', _) => (TokKind::Arrow, 2),
        (b'=', b'>', _) => (TokKind::FatArrow, 2),
        (b'(', _, _) => (TokKind::LParen, 1),
        (b')', _, _) => (TokKind::RParen, 1),
        (b'[', _, _) => (TokKind::LBrack, 1),
        (b']', _, _) => (TokKind::RBrack, 1),
        (b'{', _, _) => (TokKind::LBrace, 1),
        (b'}', _, _) => (TokKind::RBrace, 1),
        (b':', _, _) => (TokKind::Colon, 1),
        (b';', _, _) => (TokKind::Semi, 1),
        (b',', _, _) => (TokKind::Comma, 1),
        (b'.', _, _) => (TokKind::Dot, 1),
        (b'=', _, _) => (TokKind::Eq, 1),
        (b'!', _, _) => (TokKind::Bang, 1),
        (b'?', _, _) => (TokKind::Question, 1),
        (b'+', _, _) => (TokKind::Plus, 1),
        (b'-', _, _) => (TokKind::Minus, 1),
        (b'*', _, _) => (TokKind::Star, 1),
        (b'/', _, _) => (TokKind::Slash, 1),
        (b'%', _, _) => (TokKind::Pct, 1),
        (b'&', _, _) => (TokKind::Amp, 1),
        (b'|', _, _) => (TokKind::Pipe, 1),
        (b'^', _, _) => (TokKind::Caret, 1),
        (b'~', _, _) => (TokKind::Tilde, 1),
        (b'<', _, _) => (TokKind::Lt, 1),
        (b'>', _, _) => (TokKind::Gt, 1),
        (b'@', _, _) => (TokKind::At, 1),
        _ => return None,
    })
}

pub(crate) fn prev_allows_qlbrack(k: &TokKind) -> bool {
    matches!(
        k,
        TokKind::Ident(_)
            | TokKind::RBrack
            | TokKind::RParen
            | TokKind::RBrace
            | TokKind::Str(_)
            | TokKind::Question
    )
}

pub(crate) fn hex_digit(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b - b'A' + 10,
    }
}
