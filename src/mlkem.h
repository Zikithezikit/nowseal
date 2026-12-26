// mlkem-native settings and declarations, shared by mlkem.c and kem.cpp.
#pragma once

#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#define NOWSEAL_MLKEM_512 CONFIG_NOWSEAL_MLKEM_512
#define NOWSEAL_MLKEM_768 CONFIG_NOWSEAL_MLKEM_768
#define NOWSEAL_MLKEM_1024 CONFIG_NOWSEAL_MLKEM_1024
#ifdef CONFIG_NOWSEAL_MLKEM_STACK
#define NOWSEAL_MLKEM_STACK
#endif
#else
#define NOWSEAL_MLKEM_512 1
#define NOWSEAL_MLKEM_768 1
#define NOWSEAL_MLKEM_1024 1
#endif

#define MLK_CONFIG_NAMESPACE_PREFIX nowseal_mlkem
#define MLK_CONFIG_MULTILEVEL_BUILD
#define MLK_CONFIG_NO_RANDOMIZED_API

#if NOWSEAL_MLKEM_512
#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#endif

#if NOWSEAL_MLKEM_768
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#endif

#if NOWSEAL_MLKEM_1024
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_H
#endif
