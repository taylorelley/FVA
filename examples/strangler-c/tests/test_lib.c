/* Requirements-based tests for the library. The same program is linked
   against the C or the Rust tokenizer; both builds must print identical
   output and exit 0. */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "checksum.h"
#include "tokenizer.h"

static int failures = 0;

#define EXPECT(cond)                                                     \
    do {                                                                 \
        if (!(cond)) {                                                   \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            failures++;                                                  \
        }                                                                \
    } while (0)

static void dump_tokens(const char *text)
{
    char buf[16];
    size_t len = 0, count = 99;
    uint32_t sum = 0;
    tok_t *t = tok_new(text);
    int rc;

    EXPECT(t != NULL);
    EXPECT(tok_count(text, &count) == 0);
    printf("text \"%s\": %zu tokens\n", text, count);
    while ((rc = tok_next(t, buf, sizeof buf, &len)) == 0) {
        EXPECT(ck_adler32((const uint8_t *)buf, len, &sum) == 0);
        printf("  token \"%.*s\" len=%zu adler32=%08x\n", (int)len, buf, len, (unsigned)sum);
    }
    printf("  end rc=%d\n", rc);
    EXPECT(rc == -ENODATA);
    EXPECT(tok_next(t, buf, sizeof buf, &len) == -ENODATA);
    tok_free(t);
}

int main(void)
{
    char small[3];
    size_t len = 7, count = 7;
    uint16_t f16 = 0;
    uint32_t a32 = 0;
    tok_t *t;

    /* Checksums (legacy C in both builds). */
    EXPECT(ck_adler32((const uint8_t *)"Wikipedia", 9, &a32) == 0);
    EXPECT(a32 == 0x11E60398u);
    EXPECT(ck_fletcher16((const uint8_t *)"abcde", 5, &f16) == 0);
    EXPECT(f16 == 0xC8F0u);
    EXPECT(ck_adler32(NULL, 0, &a32) == 0 && a32 == 1u);
    EXPECT(ck_adler32(NULL, 1, &a32) == -EINVAL);

    /* Tokens. */
    dump_tokens("int x = foo(a, b_2);");
    dump_tokens("   ");
    dump_tokens("");
    dump_tokens("hello,world  42");

    /* Argument checks: the same codes from both implementations. */
    EXPECT(tok_new(NULL) == NULL);
    EXPECT(tok_count(NULL, &count) == -EINVAL);
    EXPECT(tok_count("a b", NULL) == -EINVAL);
    t = tok_new("abcdef g");
    EXPECT(tok_next(NULL, small, sizeof small, &len) == -EINVAL);
    EXPECT(tok_next(t, NULL, 4, &len) == -EINVAL);
    EXPECT(tok_next(t, small, sizeof small, NULL) == -EINVAL);
    EXPECT(tok_next(t, small, (size_t)PTRDIFF_MAX + 1u, &len) == -EINVAL);

    /* Too small: -ERANGE, token not consumed, out_len untouched. */
    len = 7;
    EXPECT(tok_next(t, small, sizeof small, &len) == -ERANGE);
    EXPECT(len == 7);
    EXPECT(tok_next(t, NULL, 0, &len) == -ERANGE);
    {
        char big[8];
        EXPECT(tok_next(t, big, sizeof big, &len) == 0);
        EXPECT(len == 6 && memcmp(big, "abcdef", 6) == 0);
        EXPECT(tok_next(t, big, sizeof big, &len) == 0);
        EXPECT(len == 1 && big[0] == 'g');
    }
    tok_free(t);
    tok_free(NULL);

    printf("%s (%d failures)\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
