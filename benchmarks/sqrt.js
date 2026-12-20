// sqrt.js - the same computation as sqrt.uol, written by hand.
function newton(x) {
  let guess = x / 2.0;
  for (let i = 0; i < 8; i++) {
    guess = 0.5 * (guess + x / guess);
  }
  return guess;
}

const limit = 20000000;
let total = 0.0;
for (let i = 1; i <= limit; i++) {
  total += newton(i + 1.0);
}
console.log(Math.trunc(total));
