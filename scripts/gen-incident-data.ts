import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildGroundTruth, buildIncidentFixtures } from './incident-fixtures';

const dir = join(__dirname, '..', 'data', 'eval-incidents');
mkdirSync(dir, { recursive: true });
for (const f of buildIncidentFixtures().fixtures) writeFileSync(join(dir, f.truth.logFile), f.log);
writeFileSync(join(dir, 'ground-truth.json'), JSON.stringify(buildGroundTruth(), null, 2) + '\n');
