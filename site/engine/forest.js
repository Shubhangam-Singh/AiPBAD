// Isolation Forest, following scikit-learn's defaults as the project uses them:
// 300 trees, 256 rows each, depth 8, threshold set from the contamination rate.
// The project standardises features first; that cannot change this forest,
// because every split is drawn uniformly between a feature's own min and max.
import { createRandom } from './random.js';

const TREES = 300, SAMPLE = 256, MAX_DEPTH = 8;
export const CONTAMINATION = 0.011;

const EULER = 0.5772156649015329;
const pathNorm = (n) => (n <= 1 ? 0 : n === 2 ? 1 : 2 * (Math.log(n - 1) + EULER) - (2 * (n - 1)) / n);

export class IsolationForest {
  constructor(width) { this.width = width; this.feature = []; this.split = []; this.left = []; this.right = []; this.value = []; this.roots = []; }

  static fit(X, rows, width, seed, onProgress) {
    const f = new IsolationForest(width);
    const r = createRandom(seed);
    for (let t = 0; t < TREES; t++) {
      const picked = new Set();
      while (picked.size < Math.min(SAMPLE, rows)) picked.add(Math.floor(r.random() * rows));
      f.roots.push(f.grow(X, [...picked], 0, r));
    }
    f.feature = Int8Array.from(f.feature); f.split = Float64Array.from(f.split);
    f.left = Int32Array.from(f.left); f.right = Int32Array.from(f.right); f.value = Float64Array.from(f.value);

    // Freeze the threshold and the slope of the 0-100 mapping on the training window.
    const scores = new Float64Array(rows);
    for (let i = 0; i < rows; i++) {
      scores[i] = f.raw(X, i * width);
      if (onProgress && i % 2000 === 0) onProgress(i / rows);
    }
    const sorted = Float64Array.from(scores).sort();
    const at = CONTAMINATION * (rows - 1), lo = Math.floor(at);
    f.offset = sorted[lo] + (at - lo) * (sorted[lo + 1] - sorted[lo]);
    let mean = 0; for (const s of scores) mean += s; mean /= rows;
    let m2 = 0; for (const s of scores) m2 += (s - mean) ** 2;
    f.slope = Math.sqrt(m2 / rows) || 1;
    return f;
  }

  grow(X, rows, depth, r) {
    const id = this.feature.length;
    this.feature.push(-1); this.split.push(0); this.left.push(-1); this.right.push(-1);
    this.value.push(depth + pathNorm(rows.length));
    if (depth >= MAX_DEPTH || rows.length <= 1) return id;

    const w = this.width, order = Array.from({ length: w }, (_, i) => i);
    for (let k = 0; k < w; k++) {                       // first feature that is not constant here
      const j = k + Math.floor(r.random() * (w - k));
      [order[k], order[j]] = [order[j], order[k]];
      const c = order[k];
      let min = Infinity, max = -Infinity;
      for (const i of rows) { const x = X[i * w + c]; if (x < min) min = x; if (x > max) max = x; }
      if (max - min <= 1e-7) continue;
      const cut = r.uniform(min, max);
      const a = [], b = [];
      for (const i of rows) (X[i * w + c] <= cut ? a : b).push(i);
      if (!a.length || !b.length) continue;
      this.feature[id] = c; this.split[id] = cut;
      this.left[id] = this.grow(X, a, depth + 1, r);
      this.right[id] = this.grow(X, b, depth + 1, r);
      return id;
    }
    return id;
  }

  raw(X, o) {                                           // score_samples: lower is stranger
    let sum = 0;
    const { feature, split, left, right, value, roots } = this;
    for (let t = 0; t < roots.length; t++) {
      let n = roots[t];
      while (feature[n] >= 0) n = X[o + feature[n]] <= split[n] ? left[n] : right[n];
      sum += value[n];
    }
    return -(2 ** (-(sum / roots.length) / pathNorm(SAMPLE)));
  }

  score(X, o = 0) {                                     // 0-100, higher is stranger
    return 100 / (1 + Math.exp((this.raw(X, o) - this.offset) / this.slope));
  }
}
