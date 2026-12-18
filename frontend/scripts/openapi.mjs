import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const check = process.argv.includes('--check');
const cwd = new URL('../', import.meta.url);
const generatorPackage = new URL(import.meta.resolve('openapi-typescript/package.json'));
const { bin } = JSON.parse(readFileSync(generatorPackage, 'utf8'));
const cli = fileURLToPath(new URL(bin['openapi-typescript'], generatorPackage));
const contracts = [
  ['auth', '002-authentication'],
  ['rbac', '003-rbac-access-control'],
  ['admin', '004-admin-operations'],
];

for (const [name, feature] of contracts) {
  const canonical = `../specs/${feature}/contracts/${name}-api.yaml`;
  const backend = `../backend/api/openapi/finflow-${name}-api.yaml`;
  const output = `src/api/generated/${name}.ts`;

  try {
    if (check && !readFileSync(new URL(canonical, cwd)).equals(readFileSync(new URL(backend, cwd)))) {
      console.error(`${name}: ${backend} differs from ${canonical}`);
      process.exitCode = 1;
    }

    const args = [cli, backend, '-o', output, ...(check ? ['--check'] : [])];
    const result = spawnSync(process.execPath, args, { cwd, stdio: 'inherit' });
    if (result.error) throw result.error;
    if (result.status !== 0) {
      console.error(`${name}: Failed to ${check ? 'verify' : 'generate'} ${output} from ${backend}`);
      process.exitCode = 1;
    }
  } catch (error) {
    console.error(`${name}: ${error.message}`);
    process.exitCode = 1;
  }
}
