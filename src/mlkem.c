// Compiles mlkem-native once for each parameter set in use. The first one brings the code that all sets share.
#include "mlkem.h"

// Shared code that only another parameter set needs. The compiler leaves it out.
#pragma GCC diagnostic ignored "-Wunused-function"

#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

#ifndef NOWSEAL_MLKEM_STACK
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#ifdef ESP_PLATFORM
// External RAM is slower and easier to read from outside the chip.
#include "esp_heap_caps.h"
#define MLK_CUSTOM_ALLOC(v, T, N) \
    T *v = heap_caps_aligned_alloc(MLK_DEFAULT_ALIGN, sizeof(T) * (N), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)
#define MLK_CUSTOM_FREE(v, T, N) heap_caps_free(v)
#else
#include <stdlib.h>
#define MLK_CUSTOM_ALLOC(v, T, N) T *v = aligned_alloc(MLK_DEFAULT_ALIGN, MLK_ALIGN_UP(sizeof(T) * (N)))
#define MLK_CUSTOM_FREE(v, T, N) free(v)
#endif
#endif

#define MLK_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#define MLK_CONFIG_MULTILEVEL_WITH_SHARED

#if NOWSEAL_MLKEM_512
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#endif

#if NOWSEAL_MLKEM_768
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.c"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_CONFIG_MULTILEVEL_WITH_SHARED
#define MLK_CONFIG_MULTILEVEL_NO_SHARED
#endif

#if NOWSEAL_MLKEM_1024
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.c"
#endif
