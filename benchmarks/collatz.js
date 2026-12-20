// collatz.js - the same computation as collatz.uol, written by hand.
function steps(n) {
  let x = n;
  let count = 0;
  while (x !== 1) {
    if (x % 2 === 0) {
      x = x / 2;
    } else {
      x = x * 3 + 1;
    }
    count += 1;
  }
  return count;
}

const limit = 2000000;
let total = 0;
for (let i = 1; i <= limit; i++) {
  total += steps(i);
}
console.log(total);
