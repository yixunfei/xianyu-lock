#ifndef CVT_DARWIN_SECURE_MEMORY_H_
#define CVT_DARWIN_SECURE_MEMORY_H_

#include <stddef.h>

// Available before the Rust library is loaded. Volatile writes keep the
// compiler from eliding the last stores before Swift releases the buffer.
static inline void cvt_darwin_secure_zero(void *buffer, size_t length) {
  volatile unsigned char *cursor = (volatile unsigned char *)buffer;
  while (length > 0) {
    *cursor++ = 0;
    --length;
  }
}

#endif  // CVT_DARWIN_SECURE_MEMORY_H_
