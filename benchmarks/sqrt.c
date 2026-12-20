/* sqrt.c - the same computation as sqrt.uol, written by hand. */
#include <stdio.h>

static double newton(double x) {
    double guess = x / 2.0;
    for (int i = 0; i < 8; i++) {
        guess = 0.5 * (guess + x / guess);
    }
    return guess;
}

int main(void) {
    long long limit = 20000000;
    double total = 0.0;
    for (long long i = 1; i <= limit; i++) {
        total += newton((double)i + 1.0);
    }
    printf("%lld\n", (long long)total);
    return 0;
}
