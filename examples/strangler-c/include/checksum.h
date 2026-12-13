/* checksum: small checksums over byte buffers (legacy C module). */
#ifndef CHECKSUM_H
#define CHECKSUM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Adler-32 of buf[0..len). Returns 0 and writes *out, or -EINVAL for a
   NULL buf with len > 0 or a NULL out. */
int ck_adler32(const uint8_t *buf, size_t len, uint32_t *out);

/* Fletcher-16 of buf[0..len). Same conventions as ck_adler32. */
int ck_fletcher16(const uint8_t *buf, size_t len, uint16_t *out);

#ifdef __cplusplus
}
#endif

#endif
