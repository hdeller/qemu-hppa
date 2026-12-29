/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Check Linux SIGFPE delivery for vector floating-point exceptions. */
#include <float.h>
#include <signal.h>
#include <stdio.h>

typedef double v2df __attribute__((vector_size(16)));

static volatile sig_atomic_t code;

static void handler(int sig, siginfo_t *info, void *context)
{
    code = info->si_code;
}

static int check(double a, double b, int expected)
{
    /* Only the second element traps, so the VXC includes an element index. */
    v2df x = { 1.0, a }, y = { 1.0, b }, result;

    code = 0;
    asm volatile("vfddb %0,%1,%2" : "=v"(result) : "v"(x), "v"(y));
    if (code != expected) {
        fprintf(stderr, "Expected si_code %d, got %d\n", expected, code);
        return 1;
    }
    return 0;
}

int main(void)
{
    struct sigaction act = { .sa_sigaction = handler, .sa_flags = SA_SIGINFO };

    sigemptyset(&act.sa_mask);
    if (sigaction(SIGFPE, &act, NULL)) {
        perror("sigaction");
        return 1;
    }

    /* Enable all five IEEE floating-point traps. */
    asm volatile("sfpc %0" : : "r"(0xf8000000u));
    return check(1.0, 0.0, FPE_FLTDIV) ||
           check(0.0, 0.0, FPE_FLTINV) ||
           check(DBL_MAX, 0.5, FPE_FLTOVF) ||
           check(DBL_MIN, 3.0, FPE_FLTUND) ||
           check(1.0, 3.0, FPE_FLTRES);
}
