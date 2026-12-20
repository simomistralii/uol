/* collatz.c - the same computation as collatz.uol, written by hand. */
#include <stdio.h>

static long long steps(long long n) {
    long long x = n;
    long long count = 0;
    while (x != 1) {
        if (x % 2 == 0) {
            x = x / 2;
        } else {
            x = x * 3 + 1;
        }
        count += 1;
    }
    return count;
}

int main(void) {
    long long limit = 2000000;
    long long total = 0;
    for (long long i = 1; i <= limit; i++) {
        total += steps(i);
    }
    printf("%lld\n", total);
    return 0;
}
