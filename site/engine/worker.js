import { runExperiment, rank, evaluate, proveCausality } from './detector.js';
import { prepare, play } from './scenario.js';

let run = null, rankings = {};
const ranking = (gate) => (rankings[gate] ??= rank(run, gate));

const jobs = {
  run({ seed }) {
    run = runExperiment(seed, (stage, done) => postMessage({ progress: stage, done, events: run?.n }));
    rankings = {};
    return { seed, result: evaluate(run, ranking(true), 1) };
  },
  evaluate: ({ budget, gate }) => ({ budget, gate, result: evaluate(run, ranking(gate), budget) }),
  scene({ attack, pick }) {
    const scene = prepare(run, attack, pick);
    const threshold = evaluate(run, ranking(true), 1).threshold;
    return { attack, pick, threshold, target: scene.target, accounts: scene.accounts, past: scene.past, live: play(run, scene) };
  },
  causality: () => proveCausality(run),
};

onmessage = ({ data }) => {
  try {
    postMessage({ id: data.id, ok: jobs[data.job](data) });
  } catch (error) {
    postMessage({ id: data.id, error: String(error?.message ?? error) });
  }
};
