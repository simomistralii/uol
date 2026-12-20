/* primes.c - the same computation as primes.uol, written by hand. */
#include <stdbool.h>
#include <stdio.h>

static bool is_prime(long long n) {
    if (n < 2) return false;
    for (long long d = 2; d * d <= n; d++) {
        if (n % d == 0) return false;
    }
    return true;
}

int main(void) {
    long long limit = 2000000;
    long long count = 0;
    for (long long i = 2; i < limit; i++) {
        if (is_prime(i)) count++;
    }
    printf("%lld\n", count);
    return 0;
}
