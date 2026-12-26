// A dedent leaves the newline for the enclosing block. Several levels can
// end at the same offset, including the end of an unterminated last line.
#include "tree_sitter/alloc.h"
#include "tree_sitter/parser.h"

enum Token { INDENT, DEDENT, NEWLINE, BRACED_BLOCK_START, SEMICOLON_ELIF,
    CAST_TYPE_ARGUMENTS_START, GENERIC_TYPE_ARGUMENTS_START,
    IN_SEPARATOR, HARD_BRACED_BLOCK_START, MATCH_COLON_BLOCK_START,
    MATCH_ARROW_BLOCK_START, IF_BRACED_BLOCK_START };
typedef struct {
    uint16_t col[TREE_SITTER_SERIALIZATION_BUFFER_SIZE / sizeof(uint16_t)];
    unsigned depth;
    bool pending_newline;
} Layout;

void *tree_sitter_qq_external_scanner_create(void) {
    return ts_calloc(1, sizeof(Layout));
}

void tree_sitter_qq_external_scanner_destroy(void *p) {
    ts_free(p);
}

unsigned tree_sitter_qq_external_scanner_serialize(void *p, char *buf) {
    Layout *s = p;
    if (s->depth > sizeof(s->col) / sizeof(uint16_t)) return 0;
    unsigned size = 0;
    unsigned prev = 0;
    for (unsigned i = 0; i < s->depth; i++) {
        unsigned col = s->col[i];
        if (col <= prev) return 0;
        unsigned delta = col - prev;
        prev = col;
        while (delta >= 0x80) {
            if (size >= TREE_SITTER_SERIALIZATION_BUFFER_SIZE - 1) return 0;
            buf[size++] = (char)((delta & 0x7f) | 0x80);
            delta >>= 7;
        }
        if (size >= TREE_SITTER_SERIALIZATION_BUFFER_SIZE - 1) return 0;
        buf[size++] = (char)delta;
    }
    if (size >= TREE_SITTER_SERIALIZATION_BUFFER_SIZE) return 0;
    buf[size++] = s->pending_newline ? 1 : 0;
    return size;
}

void tree_sitter_qq_external_scanner_deserialize(void *p, const char *buf, unsigned len) {
    Layout *s = p;
    s->depth = 0;
    s->pending_newline = false;
    if (len == 0 || len > TREE_SITTER_SERIALIZATION_BUFFER_SIZE ||
        (unsigned char)buf[len - 1] > 1) return;
    s->pending_newline = (unsigned char)buf[len - 1] != 0;
    unsigned pos = 0;
    unsigned prev = 0;
    while (pos + 1 < len) {
        unsigned delta = 0;
        unsigned shift = 0;
        unsigned byte;
        do {
            if (pos + 1 >= len || shift > 14) goto invalid;
            byte = (unsigned char)buf[pos++];
            delta |= (byte & 0x7f) << shift;
            shift += 7;
        } while ((byte & 0x80) != 0);
        if (delta == 0 || delta > UINT16_MAX - prev ||
            s->depth >= sizeof(s->col) / sizeof(uint16_t)) goto invalid;
        prev += delta;
        s->col[s->depth++] = (uint16_t)prev;
    }
    if (pos + 1 != len) goto invalid;
    return;

invalid:
    s->depth = 0;
    s->pending_newline = false;
}

static void step(TSLexer *l) {
    l->advance(l, false);
}

static unsigned spaces(TSLexer *l) {
    unsigned col = 0;
    while (l->lookahead == ' ' || l->lookahead == '\t') {
        col = l->lookahead == ' ' ? col + 1 : (col + 4) & ~3u;
        step(l);
    }
    return col;
}

static bool newline(TSLexer *l) {
    if (l->lookahead != '\r' && l->lookahead != '\n') return false;
    if (l->lookahead == '\r') step(l);
    if (l->lookahead == '\n') step(l);
    return true;
}

static bool take(TSLexer *l, int c) {
    if (l->lookahead != c) return false;
    step(l);
    return true;
}

static bool skip_line_comment(TSLexer *l) {
    if (!take(l, '/') || !take(l, '/')) return false;
    while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
    return true;
}

// Peek through comment lines, but keep the comment nodes in the tree.
static unsigned next_line(TSLexer *l) {
    do {
        unsigned col = spaces(l);
        if (!skip_line_comment(l)) return col;
    } while (newline(l));
    return 0;
}

static bool branch(TSLexer *l) {
    if (!take(l, 'e') || !take(l, 'l')) return false;
    if (l->lookahead == 's') {
        if (!take(l, 's') || !take(l, 'e')) return false;
    } else if (!take(l, 'i') || !take(l, 'f')) return false;
    int c = l->lookahead;
    return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_');
}

static bool semicolon_elif(TSLexer *l) {
    spaces(l);
    if (!take(l, ';')) return false;
    l->mark_end(l);
    while (true) {
        spaces(l);
        if (l->lookahead != '/') break;
        step(l);
        if (l->lookahead != '/') return false;
        step(l);
        while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
        if (!newline(l)) return false;
    }
    spaces(l);
    if (!take(l, 'e') || !take(l, 'l') || !take(l, 'i') || !take(l, 'f')) return false;
    int c = l->lookahead;
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_') return false;
    l->result_symbol = SEMICOLON_ELIF;
    return true;
}

static bool ident_start(int c);
static bool ident_continue(int c);
static bool cast_followed_by_operand(TSLexer *l);
static bool type_arguments_end(TSLexer *l, const bool *valid);

static bool type_argument_start(TSLexer *l) {
    while (true) {
        while (l->lookahead == ' ' || l->lookahead == '\t' ||
               l->lookahead == '\n' || l->lookahead == '\r') step(l);
        if (l->lookahead != '/') break;
        step(l);
        if (l->lookahead != '/') return false;
        while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
    }
    int c = l->lookahead;
    return ident_start(c) || c == '*' || c == '[' || c == '?' || c == '(';
}

static bool type_arguments_start(TSLexer *l, const bool *valid) {
    if (!take(l, '<')) return false;
    l->mark_end(l);
    if (!type_argument_start(l)) return false;
    unsigned angles = 1;
    unsigned parens = 0;
    unsigned brackets = 0;
    bool closed_nested_type = false;
    int quote = 0;
    bool escaped = false;
    while (!l->eof(l)) {
        int c = l->lookahead;
        if (quote) {
            step(l);
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == quote) quote = 0;
            continue;
        }
        if (c == '"' || c == '\'') {
            quote = c;
            step(l);
            continue;
        }
        if (parens == 0 && brackets == 0 && angles == 1 &&
            (c == ';' || c == '|' || c == '&')) return false;
        if (c == '/') {
            step(l);
            if (l->lookahead == '/') {
                while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
            }
            continue;
        }
        if (c == '-' && parens == 0 && brackets == 0 && angles == 1) {
            step(l);
            if (l->lookahead == '>') step(l);
            continue;
        }
        if (c == '(') parens++;
        else if (c == ')' && parens) parens--;
        else if (c == '[') brackets++;
        else if (c == ']' && brackets) brackets--;
        else if (parens == 0 && brackets == 0 && c == '<') angles++;
        else if (parens == 0 && brackets == 0 && c == '>') {
            if (angles == 1) {
                step(l);
                if (l->lookahead == '=' || (l->lookahead == '>' && !closed_nested_type)) return false;
                return type_arguments_end(l, valid);
            }
            angles--;
            closed_nested_type = true;
        }
        step(l);
    }
    return false;
}

static void skip_quoted(TSLexer *l) {
    int quote = l->lookahead;
    step(l);
    bool escaped = false;
    while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') {
        int c = l->lookahead;
        step(l);
        if (escaped) escaped = false;
        else if (c == '\\') escaped = true;
        else if (c == quote) return;
    }
}

#include "scanner_blocks.h"

static bool ident_start(int c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
}

static bool cast_followed_by_operand(TSLexer *l) {
    while (l->lookahead == ' ' || l->lookahead == '\t') step(l);
    int c = l->lookahead;
    if (ident_start(c) || (c >= '0' && c <= '9') || c == '"' || c == '\'' ||
        c == '(' || c == '[' || c == '+' || c == '-' || c == '~' || c == '*') return true;
    if (c == '!') {
        step(l);
        return l->lookahead != '=';
    }
    if (c == '&') {
        step(l);
        return l->lookahead != '&';
    }
    return false;
}

static bool branch_after_layout(TSLexer *l) {
    do {
        spaces(l);
        if (l->lookahead == '/' && !skip_line_comment(l)) return false;
    } while (newline(l));
    return branch(l);
}

static bool type_arguments_end(TSLexer *l, const bool *valid) {
    bool generic = valid[GENERIC_TYPE_ARGUMENTS_START];
    if (generic) {
        while (l->lookahead == ' ' || l->lookahead == '\t' ||
               l->lookahead == '\n' || l->lookahead == '\r') step(l);
    } else {
        spaces(l);
    }
    int c = l->lookahead;
    if (c == 'e') {
        // Every other identifier here can be an operand of a comparison.
        if (!branch(l)) return false;
        l->result_symbol = generic ? GENERIC_TYPE_ARGUMENTS_START : CAST_TYPE_ARGUMENTS_START;
        return true;
    }
    if (generic && (c == '(' || c == ')' || c == '.' || c == '[' || c == '{' || c == '?' ||
                    (c == '/' && branch_after_layout(l)))) {
        l->result_symbol = GENERIC_TYPE_ARGUMENTS_START;
        return true;
    }
    if (!valid[CAST_TYPE_ARGUMENTS_START] || (c != '/' && cast_followed_by_operand(l))) return false;
    l->result_symbol = CAST_TYPE_ARGUMENTS_START;
    return true;
}

static bool ident_continue(int c) {
    return ident_start(c) || (c >= '0' && c <= '9');
}

bool tree_sitter_qq_external_scanner_scan(void *p, TSLexer *l, const bool *valid) {
    Layout *s = p;
    bool spaced = false;
    if (valid[HARD_BRACED_BLOCK_START] || valid[MATCH_ARROW_BLOCK_START] ||
        valid[MATCH_COLON_BLOCK_START] || valid[IF_BRACED_BLOCK_START] ||
        valid[BRACED_BLOCK_START]) {
        l->mark_end(l);
        spaces(l);
        spaced = true;
        if (l->lookahead == '{') {
            if (valid[IF_BRACED_BLOCK_START])
                return if_braced_block_start(l, IF_BRACED_BLOCK_START);
            if (valid[MATCH_ARROW_BLOCK_START])
                return hard_braced_block_start(l, MATCH_ARROW_BLOCK_START);
            if (valid[MATCH_COLON_BLOCK_START])
                return braced_block_start(l, MATCH_COLON_BLOCK_START, true);
            if (valid[HARD_BRACED_BLOCK_START])
                return hard_braced_block_start(l, HARD_BRACED_BLOCK_START);
            return braced_block_start(l, BRACED_BLOCK_START, false);
        }
    }
    bool type_args = valid[CAST_TYPE_ARGUMENTS_START] || valid[GENERIC_TYPE_ARGUMENTS_START];
    if (valid[SEMICOLON_ELIF] && (l->lookahead == ' ' || l->lookahead == '\t')) {
        l->mark_end(l);
        spaces(l);
        if (l->lookahead == ';') return semicolon_elif(l);
    }
    if (valid[SEMICOLON_ELIF] && l->lookahead == ';')
        return semicolon_elif(l);
    if (type_args && (l->lookahead == ' ' || l->lookahead == '\t')) {
        l->mark_end(l);
        spaces(l);
        if (type_args && l->lookahead == '<') return type_arguments_start(l, valid);
        spaced = true;
    }
    if (type_args && l->lookahead == '<') return type_arguments_start(l, valid);
    if (valid[IN_SEPARATOR] && l->lookahead == ',') return in_separator(l);
    if (s->pending_newline) {
        s->pending_newline = false;
        if (valid[NEWLINE]) {
            l->result_symbol = NEWLINE;
            return true;
        }
    }
    if (valid[INDENT] && valid[DEDENT] && valid[NEWLINE]) return false;
    if (!spaced) {
        l->mark_end(l);
        spaces(l);
    }
    bool line = newline(l);
    if (!line && !l->eof(l)) return false;
    unsigned top = s->depth ? s->col[s->depth - 1] : 0;
    if (valid[INDENT] && line) {
        l->mark_end(l);
        unsigned col = next_line(l);
        if (col > top && col <= UINT16_MAX && s->depth < sizeof(s->col) / sizeof(uint16_t) && !l->eof(l)) {
            s->col[s->depth++] = col;
            l->result_symbol = INDENT;
            return true;
        }
        if (valid[NEWLINE]) {
            s->pending_newline = true;
            l->result_symbol = NEWLINE;
            return true;
        }
        return false;
    }

    unsigned col = spaces(l);
    while (newline(l)) col = spaces(l);
    if (valid[DEDENT] && s->depth && (l->eof(l) || (col < top && l->lookahead != '/'))) {
        s->depth--;
        l->result_symbol = DEDENT;
        return true;
    }
    if (!valid[NEWLINE] || !line) return false;
    l->mark_end(l);
    if (branch_after_layout(l)) return false;
    l->result_symbol = NEWLINE;
    return true;
}
