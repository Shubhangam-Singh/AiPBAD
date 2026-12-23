// What the project recorded for the settings a visitor can choose in the live
// test. Sources: dashboard/index.html, and the report's sections 5.2 (rules for
// new accounts switched off) and 6.2 (2% budget).
export const RECORDED_NUMBERS = {
  '1.0|true': { k: 479, tp: 356, precision: 0.7432, recall: 0.6807, fp: 123, coldFalse: 60 },
  '2.0|true': { k: 959, tp: 384, precision: 0.4004, recall: 0.7342, fp: 575 },
  '1.0|false': { k: 479, tp: 335, precision: 0.6994, recall: 335 / 523, fp: 144, coldFalse: 117 },
};
