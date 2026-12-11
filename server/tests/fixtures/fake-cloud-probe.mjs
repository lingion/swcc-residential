import fs from 'node:fs';
const { candidates } = JSON.parse(fs.readFileSync(process.env.GNS_FREE_CANDIDATES_JSON, 'utf8'));
const final = process.env.GNS_FREE_CANDIDATES_JSON.includes('-final-');
const fail = process.env.SWCC_TEST_FAIL === 'true' && final;
const statePath = `${process.env.GNS_FREE_CN_RESULTS_JSON}.attempt`;
const attempt = Number(fs.existsSync(statePath) ? fs.readFileSync(statePath, 'utf8') : 0);
if (final) fs.writeFileSync(statePath, String(attempt + 1));
const failures = final && attempt === 0 ? Number(process.env.SWCC_TEST_FINAL_FAILURES || 0) : 0;
const rotate = final && process.env.SWCC_TEST_FINAL_ROTATE === 'true';
const hardLimit = final ? Number(process.env.SWCC_TEST_FINAL_HARD_LIMIT || 0) : 0;
const passed = (index) => rotate ? (Number(candidates[index].fingerprint.slice(-3)) + attempt) % 12 < 10
  : (hardLimit ? Number(candidates[index].fingerprint.slice(-3)) < hardLimit : index >= failures);
const results = candidates.map(({ fingerprint }, index) => ({
  fingerprint, checked: true, ok: !fail && passed(index), https: !fail && passed(index), stable_passes: 2,
  egress_ip: `203.0.113.${Math.floor(Number(fingerprint.slice(-3)) / 10) + 1}`, checked_at: new Date().toISOString(),
  ...(fail ? { error: 'simulated_final_failure' } : {}),
}));
fs.writeFileSync(process.env.GNS_FREE_CN_RESULTS_JSON, JSON.stringify({ generated_at: new Date().toISOString(), results }, null, 2));
