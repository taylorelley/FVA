/* checksum: legacy C implementation (stays in C in this example). */
#include "checksum.h"

#include <errno.h>

int ck_adler32(const uint8_t *buf, size_t len, uint32_t *out)
{
    uint32_t a = 1, b = 0;
    size_t i;

    if ((buf == NULL && len != 0) || out == NULL)
        return -EINVAL;
    for (i = 0; i < len; i++) {
        a = (a + buf[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    *out = (b << 16) | a;
    return 0;
}

int ck_fletcher16(const uint8_t *buf, size_t len, uint16_t *out)
{
    uint16_t s1 = 0, s2 = 0;
    size_t i;

    if ((buf == NULL && len != 0) || out == NULL)
        return -EINVAL;
    for (i = 0; i < len; i++) {
        s1 = (uint16_t)((s1 + buf[i]) % 255u);
        s2 = (uint16_t)((s2 + s1) % 255u);
    }
    *out = (uint16_t)((s2 << 8) | s1);
    return 0;
}
