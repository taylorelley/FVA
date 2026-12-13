/* tokenizer: splits text into tokens (the module being moved to Rust).
   A token is a run of [A-Za-z0-9_] or a single other printable character;
   whitespace separates tokens. Errors are negated errno values. */
#ifndef TOKENIZER_H
#define TOKENIZER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tok tok_t;

/* Starts tokenizing a copy of the NUL-terminated text. Returns NULL if
   text is NULL or memory runs out. */
tok_t *tok_new(const char *text);

/* Copies the next token into buf[0..cap) (no NUL is added) and writes its
   length to *out_len. Returns 0; -ENODATA at the end of the input; -ERANGE
   if cap is too small (the token is not consumed and *out_len is not
   written); -EINVAL for a NULL t or out_len, a NULL buf with cap > 0, or a
   cap above PTRDIFF_MAX. */
int tok_next(tok_t *t, char *buf, size_t cap, size_t *out_len);

/* Counts the tokens in the NUL-terminated text. Returns 0 and writes
   *out, or -EINVAL for a NULL text or out. */
int tok_count(const char *text, size_t *out);

/* Frees t. tok_free(NULL) does nothing. */
void tok_free(tok_t *t);

#ifdef __cplusplus
}
#endif

#endif
