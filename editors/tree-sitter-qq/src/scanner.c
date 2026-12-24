// A dedent leaves the newline for the enclosing block. Several levels can
// end at the same offset, including the end of an unterminated last line.
#include "tree_sitter/alloc.h"
#include "tree_sitter/parser.h"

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
