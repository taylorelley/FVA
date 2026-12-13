/* tokenizer: legacy C implementation. With IMPL_TOKENIZER=rust this file
   is not linked; tokenizer-shim/ provides the same symbols in Rust. */
#include "tokenizer.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct tok {
    char *text;
    size_t pos;
};

static int is_word(unsigned char c)
{
    /* ASCII only: isalnum's answer depends on the process locale, and the
       Rust implementation classifies bytes as ASCII. In the default C
       locale this is unchanged. */
    return (c < 128 && isalnum(c)) || c == '_';
}

/* Finds the token at or after *pos: start in *start, length returned
   (0 at the end of the input). */
static size_t next_span(const char *s, size_t pos, size_t *start)
{
    size_t n;

    while (s[pos] != '\0' && isspace((unsigned char)s[pos]))
        pos++;
    *start = pos;
    if (s[pos] == '\0')
        return 0;
    if (!is_word((unsigned char)s[pos]))
        return 1;
    n = 0;
    while (is_word((unsigned char)s[pos + n]))
        n++;
    return n;
}

tok_t *tok_new(const char *text)
{
    tok_t *t;
    size_t n;

    if (text == NULL)
        return NULL;
    t = malloc(sizeof *t);
    if (t == NULL)
        return NULL;
    n = strlen(text);
    t->text = malloc(n + 1);
    if (t->text == NULL) {
        free(t);
        return NULL;
    }
    memcpy(t->text, text, n + 1);
    t->pos = 0;
    return t;
}

int tok_next(tok_t *t, char *buf, size_t cap, size_t *out_len)
{
    size_t start, n;

    if (t == NULL || (buf == NULL && cap != 0) || cap > PTRDIFF_MAX || out_len == NULL)
        return -EINVAL;
    n = next_span(t->text, t->pos, &start);
    if (n == 0) {
        t->pos = start;
        return -ENODATA;
    }
    if (n > cap)
        return -ERANGE;
    memcpy(buf, t->text + start, n);
    t->pos = start + n;
    *out_len = n;
    return 0;
}

int tok_count(const char *text, size_t *out)
{
    size_t pos = 0, start, n, count = 0;

    if (text == NULL || out == NULL)
        return -EINVAL;
    while ((n = next_span(text, pos, &start)) != 0) {
        count++;
        pos = start + n;
    }
    *out = count;
    return 0;
}

void tok_free(tok_t *t)
{
    if (t == NULL)
        return;
    free(t->text);
    free(t);
}
