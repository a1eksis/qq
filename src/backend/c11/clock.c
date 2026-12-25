#ifdef _WIN32
#include <windows.h>
static int64_t qq_clock_ms(uint64_t boot) {
 if (boot) return (int64_t)GetTickCount64();
 FILETIME t;
 GetSystemTimeAsFileTime(&t);
 uint64_t ticks=((uint64_t)t.dwHighDateTime<<32)|t.dwLowDateTime;
 return (int64_t)(ticks/10000)-11644473600000LL;
}
#else
static int64_t qq_clock_ms(uint64_t boot) {
 clockid_t id=CLOCK_REALTIME;
#ifdef CLOCK_BOOTTIME
 if (boot) id=CLOCK_BOOTTIME;
#elif defined(__APPLE__)
 if (boot) id=CLOCK_MONOTONIC;
#else
 if (boot) return INT64_MIN;
#endif
 struct timespec t;
 if (clock_gettime(id,&t) || (uint64_t)t.tv_nsec>=1000000000) return INT64_MIN;
 int64_t s=t.tv_sec;
 if (s<INT64_MIN/1000-1 || s>INT64_MAX/1000) return INT64_MIN;
 uint64_t ms=(uint64_t)s*1000+(uint64_t)t.tv_nsec/1000000;
 return (ms>>63)!=(s<0) ? INT64_MIN : (int64_t)ms;
}
#endif
