#ifndef GX_MONOTONIC_CLOCK_H
#define GX_MONOTONIC_CLOCK_H

#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

// Monotonic milliseconds. Subtract unsigned timestamps before converting to seconds.
static inline unsigned long GXMonotonicMilliseconds()
{
#ifdef _WIN32
    return GetTickCount();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000UL + ts.tv_nsec / 1000000UL;
#endif
}

#endif
