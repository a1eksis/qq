// A dedent leaves the newline for the enclosing block. Several levels can
// end at the same offset, including the end of an unterminated last line.
#include "tree_sitter/alloc.h"
#include "tree_sitter/parser.h"
#include <string.h>

enum Token { INDENT, DEDENT, NEWLINE };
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
    unsigned size = s->depth * sizeof(uint16_t);
    if (size + sizeof(uint8_t) > TREE_SITTER_SERIALIZATION_BUFFER_SIZE) return 0;
    memcpy(buf, s->col, size);
    buf[size] = s->pending_newline;
    return size + sizeof(uint8_t);
}

void tree_sitter_qq_external_scanner_deserialize(void *p, const char *buf, unsigned len) {
    Layout *s = p;
    if (len > sizeof(s->col)) len = 0;
    s->pending_newline = false;
    if (len && len % sizeof(uint16_t) == sizeof(uint8_t)) {
        s->depth = (len - sizeof(uint8_t)) / sizeof(uint16_t);
        memcpy(s->col, buf, len - sizeof(uint8_t));
        s->pending_newline = buf[len - 1];
    } else {
        s->depth = len / sizeof(uint16_t);
        if (len) memcpy(s->col, buf, len);
    }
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

// Peek through comment lines, but keep the comment nodes in the tree.
static unsigned next_line(TSLexer *l) {
    do {
        unsigned col = spaces(l);
        if (l->lookahead != '/') return col;
        step(l);
        if (l->lookahead != '/') return col;
        while (!l->eof(l) && l->lookahead != '\n' && l->lookahead != '\r') step(l);
    } while (newline(l));
    return 0;
}

static bool take(TSLexer *l, int c) {
    if (l->lookahead != c) return false;
    step(l);
    return true;
}

static bool branch(TSLexer *l) {
    if (!take(l, 'e') || !take(l, 'l')) return false;
    if (!(take(l, 's') && take(l, 'e')) && !(take(l, 'i') && take(l, 'f'))) return false;
    int c = l->lookahead;
    return !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_');
}

bool tree_sitter_qq_external_scanner_scan(void *p, TSLexer *l, const bool *valid) {
    Layout *s = p;
    if (s->pending_newline) {
        s->pending_newline = false;
        if (valid[NEWLINE]) {
            l->result_symbol = NEWLINE;
            return true;
        }
    }
    if (valid[INDENT] && valid[DEDENT] && valid[NEWLINE]) return false;
    l->mark_end(l);
    spaces(l);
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
    next_line(l);
    if (branch(l)) return false;
    l->result_symbol = NEWLINE;
    return true;
}
