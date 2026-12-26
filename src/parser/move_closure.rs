use super::Parser;
use crate::lexer::TokKind;

impl Parser<'_> {
    // Scan delimiters without parsing types. An array index can contain another move | a[i].
    pub(super) fn move_header(&self) -> bool {
        use TokKind::*;
        if self.peek(1).kind == OrOr { return self.peek(2).kind == Colon || !self.in_list_item && self.peek(2).kind == LBrace; }
        if self.peek(1).kind != Pipe || !matches!(self.peek(2).kind, Ident(_)) { return false; }
        let (mut i, mut depth) = (3, 0usize);
        loop {
            match self.peek(i).kind {
                Eof | Semi | Newline | Dedent | RBrace | LBrace => return false,
                LParen | LBrack | QLBrack => depth += 1,
                RParen | RBrack if depth > 0 => depth -= 1,
                _ if depth > 0 => {}
                // In a call, move | x y | z can be two arguments.
                Pipe => return matches!(self.peek(i + 1).kind, LBrace | Colon) || (!self.in_call_arg && !self.in_list_item
                    && matches!(self.peek(3).kind, Ident(_) | Colon)),
                Ident(_) | Star | Colon | Comma | Dot | Lt | Gt | Shr | Fn | Arrow | Uses | Const | Question | Type => {}
                _ => return false,
            }
            i += 1;
        }
    }

    // A bare prefix cannot supply a parameter type at the closing pipe or a separator.
    pub(super) fn missing_move_type(&mut self) -> bool {
        use TokKind::*;
        let mut i = 0;
        loop {
            match self.peek(i).kind {
                Star | Const | Question => i += 1,
                LBrack | QLBrack if self.peek(i + 1).kind == RBrack => i += 2,
                Pipe | Comma => {
                    for _ in 0..i { self.bump(); }
                    self.diags.error("E010", self.cur().span, "expected a type for the closure parameter");
                    return true;
                }
                _ => return false,
            }
        }
    }
}
