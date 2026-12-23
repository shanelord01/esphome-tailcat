/* Host test stand-in: the one thing nacl_box.c takes from the real header. */
#pragma once
#include <stdlib.h>
static inline void *ml_psram_calloc(size_t n, size_t size) { return calloc(n, size); }
