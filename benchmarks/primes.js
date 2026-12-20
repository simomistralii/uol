// primes.js - the same computation as primes.uol, written by hand.
function is_prime(n) {
  if (n < 2) return false;
  for (let d = 2; d * d <= n; d++) {
    if (n % d === 0) return false;
  }
  return true;
}

const limit = 2000000;
let count = 0;
for (let i = 2; i < limit; i++) {
  if (is_prime(i)) count++;
}
console.log(count);
