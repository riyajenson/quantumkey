/* A small, bounded JSON reader for token frames and canonical policies.
 * No heap: nodes and decoded strings live in a caller-provided document. */
#ifndef QK_JSON_H
#define QK_JSON_H
#include <stddef.h>

#ifndef QJ_MAX_NODES
#define QJ_MAX_NODES 1024
#endif
#define QJ_MAX_DEPTH 32

typedef enum { QJ_NULL, QJ_BOOL, QJ_INT, QJ_STR, QJ_ARR, QJ_OBJ, QJ_FLOAT } qj_type;

typedef struct {
    qj_type type;
    const char *key; size_t key_len; /* set when the node is an object member */
    const char *str; size_t str_len; /* QJ_STR: decoded bytes (UTF-8) */
    long long num;                   /* QJ_INT */
    int boolean;                     /* QJ_BOOL */
    int child, next;                 /* first child and next sibling, -1 if none */
} qj_node;

typedef struct {
    qj_node nodes[QJ_MAX_NODES];
    int count;
    char *arena; size_t arena_cap, arena_len;
} qj_doc;

/* Parse `text` into `doc` (arena must hold at least `len` bytes). Returns the
 * root node index, or -1 if the text is not valid JSON or exceeds the limits. */
int qj_parse(qj_doc *doc, const char *text, size_t len);
/* The member named `key` of object node `obj` (last one if repeated), or -1. */
int qj_get(const qj_doc *doc, int obj, const char *key);
#endif
