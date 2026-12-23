// Talks to the worker that holds the detector and its 14 days of memory.
const worker = new Worker('/engine/worker.js', { type: 'module' });
const waiting = new Map();
let next = 1, onProgress = () => {};

worker.onmessage = ({ data }) => {
  if (data.progress) { onProgress(data.progress, data.done); return; }
  const job = waiting.get(data.id);
  if (!job) return;
  waiting.delete(data.id);
  if (data.error) job.reject(new Error(data.error)); else job.resolve(data.ok);
};
worker.onerror = (e) => { for (const job of waiting.values()) job.reject(new Error(e.message || 'The detector could not start')); waiting.clear(); };

export const progress = (fn) => { onProgress = fn; };
export const ask = (job, args = {}) => new Promise((resolve, reject) => {
  const id = next++;
  waiting.set(id, { resolve, reject });
  worker.postMessage({ id, job, ...args });
});
