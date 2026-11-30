import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildGroundTruth, buildIncidentFixtures } from './incident-fixtures';

const dir = join(__dirname, '..', 'data', 'eval-incidents');
// Runtime copies for the public Shared Wi-Fi demo: logs only, never ground truth or labels.
const publicDir = join(__dirname, '..', 'public', 'samples', 'shared-wifi');
const publicCopies: Record<string, string> = { 'C1.log': 'same-account.log', 'C2.log': 'shared-ip.log' };
mkdirSync(dir, { recursive: true });
mkdirSync(publicDir, { recursive: true });
for (const f of buildIncidentFixtures().fixtures) {
  writeFileSync(join(dir, f.truth.logFile), f.log);
  const publicName = publicCopies[f.truth.logFile];
  if (publicName) writeFileSync(join(publicDir, publicName), f.log);
}
writeFileSync(join(dir, 'ground-truth.json'), JSON.stringify(buildGroundTruth(), null, 2) + '\n');
