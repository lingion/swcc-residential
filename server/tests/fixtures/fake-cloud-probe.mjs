import fs from 'node:fs';
const { candidates } = JSON.parse(fs.readFileSync(process.env.GNS_FREE_CANDIDATES_JSON, 'utf8'));
const fail = process.env.SWCC_TEST_FAIL === 'true' && process.env.GNS_FREE_CANDIDATES_JSON.includes('-final-');
const results = candidates.map(({ fingerprint }, index) => ({
  fingerprint, checked: true, ok: !fail, https: !fail, stable_passes: 2,
  egress_ip: `203.0.113.${Math.floor(index / 10) + 1}`, checked_at: new Date().toISOString(),
  ...(fail ? { error: 'simulated_final_failure' } : {}),
}));
fs.writeFileSync(process.env.GNS_FREE_CN_RESULTS_JSON, JSON.stringify({ generated_at: new Date().toISOString(), results }, null, 2));
