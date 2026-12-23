// Small seeded random source. The Python project seeds everything with 42; the
// browser cannot reproduce Python's generator exactly, so live runs here use
// their own seeds and their own numbers.
export function createRandom(seed) {
  let a = 0x9e3779b9 ^ seed, b = 0x243f6a88, c = 0xb7e15162, d = (seed * 2654435761) >>> 0;
  function next() {                                   // sfc32
    a |= 0; b |= 0; c |= 0; d |= 0;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  }
  for (let i = 0; i < 20; i++) next();

  const r = {
    random: next,
    uniform: (lo, hi) => lo + (hi - lo) * next(),
    int: (lo, hi) => lo + Math.floor(next() * (hi - lo + 1)),          // inclusive
    choice: (list) => list[Math.floor(next() * list.length)],
    weighted(list, weights) {
      let total = 0;
      for (let i = 0; i < list.length; i++) total += weights[i];
      let x = next() * total;
      for (let i = 0; i < list.length; i++) { x -= weights[i]; if (x < 0) return list[i]; }
      return list[list.length - 1];
    },
    sample(list, n) {
      const pool = list.slice();
      for (let i = 0; i < n; i++) {
        const j = i + Math.floor(next() * (pool.length - i));
        [pool[i], pool[j]] = [pool[j], pool[i]];
      }
      return pool.slice(0, n);
    },
    gauss(mu, sigma) {
      let u = 0;
      while (u === 0) u = next();
      return mu + sigma * Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * next());
    },
    lognormal: (mu, sigma) => Math.exp(r.gauss(mu, sigma)),
    poisson(lambda) {
      const limit = Math.exp(-lambda);
      let k = 0, p = 1;
      do { k++; p *= next(); } while (p > limit);
      return k - 1;
    },
  };
  return r;
}
