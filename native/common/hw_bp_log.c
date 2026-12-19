#include "hw_bp.h"
#include <stdarg.h>
#include <stdio.h>

static HWBP_LogFn g_log = NULL;

void hwbp_set_logger(HWBP_LogFn fn) {
    g_log = fn;
}

void hwbp_logf(int level, const char* fmt, ...) {
    if (!g_log) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_log(level, buf);
}
