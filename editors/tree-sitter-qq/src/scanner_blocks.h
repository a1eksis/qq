#ifndef TREE_SITTER_QQ_SCANNER_BLOCKS_H_
#define TREE_SITTER_QQ_SCANNER_BLOCKS_H_

static bool word_is(const char *word, const char *expected) {
    unsigned i = 0;
    while (word[i] && word[i] == expected[i]) i++;
    return word[i] == '\0' && expected[i] == '\0';
}

static bool use_statement_tail(TSLexer *l) {
    spaces(l);
    if (!ident_start(l->lookahead)) return false;
    do { step(l); } while (ident_continue(l->lookahead));
    spaces(l);
    return l->lookahead == '=';
}

static bool with_statement_tail(TSLexer *l) {
    spaces(l);
    int c = l->lookahead;
    if (c == '(') {
        step(l);
        spaces(l);
        return l->lookahead != ')';
    }
    return c && c != ':' && c != '=' && c != ',' && c != '.' && c != '(' &&
        c != ')' && c != '}' && c != ';';
}

static bool block_statement_word(TSLexer *l, const char *word) {
    if (word_is(word, "for") || word_is(word, "while") ||
        word_is(word, "return") || word_is(word, "fail") ||
        word_is(word, "break") || word_is(word, "continue") ||
        word_is(word, "defer")) return true;
    if (word_is(word, "use")) return use_statement_tail(l);
    if (word_is(word, "with")) return with_statement_tail(l);
    return false;
}

static bool block_update_operator(TSLexer *l) {
    int c = l->lookahead;
    step(l);
    if (c == '+' || c == '-') return l->lookahead == c || l->lookahead == '=';
    if (c == '*' || c == '%' || c == '&' || c == '|' || c == '^' || c == ':')
        return l->lookahead == '=';
    if (c == '?') {
        if (l->lookahead != '?') return false;
        step(l);
        return l->lookahead == '=';
    }
    if (c == '<' || c == '>') {
        if (l->lookahead != c) return false;
        step(l);
        return l->lookahead == '=';
    }
    return false;
}

static bool in_separator(TSLexer *l) {
    if (!take(l, ',')) return false;
    l->mark_end(l);
    while (l->lookahead == ' ' || l->lookahead == '\t' ||
           l->lookahead == '\n' || l->lookahead == '\r') step(l);
    while (l->lookahead == '/') {
        step(l);
        if (l->lookahead != '/') return false;
        while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
        while (l->lookahead == ' ' || l->lookahead == '\t' ||
               l->lookahead == '\n' || l->lookahead == '\r') step(l);
    }
    int c = l->lookahead;
    if (ident_start(c) || (c >= '0' && c <= '9') || c == '"' ||
        c == '\'' || c == '.' || c == '(' || c == '[' || c == '{' ||
        c == '-' || c == '*' || c == '&' || c == '~' || c == '!' || c == '|')
        l->result_symbol = IN_SEPARATOR;
    else return false;
    return true;
}

static bool hard_braced_block_start(TSLexer *l, TSSymbol symbol) {
    l->mark_end(l);
    spaces(l);
    if (!take(l, '{')) return false;
    l->mark_end(l);
    l->result_symbol = symbol;
    return true;
}

static bool braced_block_start(TSLexer *l, TSSymbol symbol, bool match_arm) {
    spaces(l);
    if (!take(l, '{')) return false;
    l->mark_end(l);
    unsigned braces = 1;
    unsigned parens = 0;
    unsigned brackets = 0;
    bool statement_start = true;
    bool body_empty = true;
    bool lhs_complex = false;
    bool assigned = false;
    bool indirect_lhs = false;
    int previous = 0;
    while (!l->eof(l) && braces) {
        int c = l->lookahead;
        if (c == '"' || c == '\'') {
            body_empty = false;
            skip_quoted(l);
            previous = c;
            statement_start = false;
            continue;
        }
        if (c == '/') {
            step(l);
            if (l->lookahead == '/') {
                while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
                statement_start = true;
                lhs_complex = false;
                assigned = false;
                indirect_lhs = false;
                previous = '/';
                continue;
            }
            if (braces == 1 && parens == 0 && brackets == 0 && l->lookahead == '=') {
                l->result_symbol = symbol;
                return true;
            }
            if (braces == 1 && parens == 0 && brackets == 0) {
                body_empty = false;
                statement_start = false;
                if (!assigned) lhs_complex = true;
            }
            previous = '/';
            continue;
        }
        if (braces == 1 && parens == 0 && brackets == 0 && ident_start(c)) {
            body_empty = false;
            char word[16];
            unsigned len = 0;
            bool overflow = false;
            do {
                if (len + 1 < sizeof(word)) word[len++] = (char)l->lookahead;
                else overflow = true;
                step(l);
            } while (ident_continue(l->lookahead));
            word[len] = '\0';
            if (statement_start && !overflow && block_statement_word(l, word)) {
                l->result_symbol = symbol;
                return true;
            }
            statement_start = false;
            previous = (unsigned char)word[len ? len - 1 : 0];
            continue;
        }
        if (c == '{') {
            body_empty = false;
            braces++;
            step(l);
            previous = c;
            statement_start = false;
            continue;
        }
        if (c == '}') {
            braces--;
            step(l);
            if (braces == 0 && match_arm && body_empty) {
                l->result_symbol = symbol;
                return true;
            }
            previous = c;
            continue;
        }
        if (c == '(') {
            body_empty = false;
            parens++; step(l); previous = c; statement_start = false; continue;
        }
        if (c == ')' && parens) {
            body_empty = false;
            parens--;
            step(l);
            previous = c;
            continue;
        }
        if (c == '[') {
            body_empty = false;
            if (braces == 1 && parens == 0 && brackets == 0 && !assigned) lhs_complex = true;
            brackets++; step(l); previous = c; statement_start = false; continue;
        }
        if (c == ']' && brackets) {
            body_empty = false;
            brackets--;
            step(l);
            previous = c;
            continue;
        }
        if (braces == 1 && parens == 0 && brackets == 0 &&
            (c == '+' || c == '-' || c == '*' || c == '%' || c == '&' || c == '|' ||
             c == '^' || c == ':' || c == '?' || c == '<' || c == '>')) {
            body_empty = false;
            if (block_update_operator(l)) {
                l->result_symbol = symbol;
                return true;
            }
            if (c == '*' && statement_start && !assigned) indirect_lhs = true;
            previous = c;
            statement_start = false;
            continue;
        }
        if (braces == 1 && parens == 0 && brackets == 0) {
            if (c == ';' && match_arm) {
                l->result_symbol = symbol;
                return true;
            }
            if (c == ';' || c == '\n' || c == '\r') {
                statement_start = true;
                lhs_complex = false;
                assigned = false;
                indirect_lhs = false;
                step(l);
                previous = c;
                continue;
            }
            if (c == ' ' || c == '\t') {
                step(l);
                continue;
            } else if (c == ',') {
                lhs_complex = false;
                assigned = false;
                indirect_lhs = false;
                statement_start = false;
            } else if (c == '.') {
                if (!assigned) lhs_complex = true;
                statement_start = false;
            } else if (c == '*' && statement_start && !assigned) {
                indirect_lhs = true;
                statement_start = false;
            } else if (c == '=') {
                step(l);
                if (previous != '=' && previous != '!' && previous != '<' && previous != '>' &&
                    l->lookahead != '=' && l->lookahead != '>') {
                    if (lhs_complex || indirect_lhs) {
                        l->result_symbol = symbol;
                        return true;
                    }
                    assigned = true;
                }
                statement_start = false;
                previous = c;
                continue;
            } else {
                statement_start = false;
            }
        }
        if (c != ' ' && c != '\t' && c != '\n' && c != '\r') body_empty = false;
        step(l);
        previous = c;
    }
    return false;
}

static bool if_braced_block_start(TSLexer *l, TSSymbol symbol) {
    if (braced_block_start(l, symbol, false)) return true;
    while (l->lookahead == ' ' || l->lookahead == '\t' ||
           l->lookahead == '\n' || l->lookahead == '\r' || l->lookahead == ';') step(l);
    while (l->lookahead == '/') {
        step(l);
        if (l->lookahead != '/') return false;
        while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
        while (l->lookahead == ' ' || l->lookahead == '\t' ||
               l->lookahead == '\n' || l->lookahead == '\r' || l->lookahead == ';') step(l);
    }
    if (branch(l)) return false;
    l->result_symbol = symbol;
    return true;
}


#endif
