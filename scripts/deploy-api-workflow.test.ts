import { describe, expect, test } from 'bun:test';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';

const repoRoot = resolve(import.meta.dir, '..');
const workflowPath = resolve(repoRoot, '.github/workflows/deploy-api.yml');
const workflowText = readFileSync(workflowPath, 'utf8');
const workflow = Bun.YAML.parse(workflowText) as {
  env: Record<string, string>;
  jobs: Record<
    string,
    {
      steps: Array<{
        id?: string;
        if?: string;
        name?: string;
        run?: string;
        env?: Record<string, string>;
      }>;
    }
  >;
};

const APP_ID = workflow.env.PHALA_APP_ID!;
const OS_PIN = workflow.env.PHALA_OS_IMAGE!;
const OS_HASH = workflow.env.PHALA_OS_IMAGE_HASH!;
const SWITCH_FROM = workflow.env.PHALA_OS_SWITCH_FROM!;
const SWITCH_HASH = workflow.env.PHALA_OS_SWITCH_FROM_HASH!;

const UUID_1 = '11111111-1111-4111-8111-111111111111';
const UUID_2 = '22222222-2222-4222-8222-222222222222';
const INSTANCE_1 = '1'.repeat(40);
const INSTANCE_2 = '2'.repeat(40);

function getDeployStepScript(name: string): string {
  const step = workflow.jobs.deploy?.steps.find((item) => item.name === name);
  if (!step?.run) throw new Error(`Missing deploy step: ${name}`);
  return step.run;
}

function makeStubEnv() {
  const dir = mkdtempSync(resolve(tmpdir(), 'openkey-deploy-api-'));
  const binDir = resolve(dir, 'bin');
  const runnerTemp = resolve(dir, 'runner-temp');
  const githubEnv = resolve(dir, 'github.env');
  const githubOutput = resolve(dir, 'github.output');
  const githubSummary = resolve(dir, 'github.summary');
  const opsDir = resolve(dir, 'ops/phala-prelaunch');
  mkdirSync(binDir, { recursive: true });
  mkdirSync(runnerTemp, { recursive: true });
  mkdirSync(opsDir, { recursive: true });
  writeFileSync(githubEnv, '');
  writeFileSync(githubOutput, '');
  writeFileSync(githubSummary, '');
  const prelaunchBytes = readFileSync(resolve(repoRoot, 'ops/phala-prelaunch/prelaunch.sh'));
  const prelaunchSha = readFileSync(resolve(repoRoot, 'ops/phala-prelaunch/prelaunch.sh.sha256'));
  writeFileSync(resolve(opsDir, 'prelaunch.sh'), prelaunchBytes);
  writeFileSync(resolve(opsDir, 'prelaunch.sh.sha256'), prelaunchSha);
  writeFileSync(resolve(dir, 'docker-compose.prod.yml'), 'services:\n  api:\n    image: skgbafa/openkey-api@sha256:00\n');
  return { dir, binDir, runnerTemp, githubEnv, githubOutput, githubSummary };
}

function installStubPhala(binDir: string, scriptBody: string) {
  const path = resolve(binDir, 'phala');
  writeFileSync(path, `#!/usr/bin/env bash\nset -euo pipefail\n${scriptBody}\n`);
  chmodSync(path, 0o755);
}

function installStubCurl(binDir: string, scriptBody: string) {
  const path = resolve(binDir, 'curl');
  writeFileSync(path, `#!/usr/bin/env bash\nset -euo pipefail\n${scriptBody}\n`);
  chmodSync(path, 0o755);
}

function installStubBun(binDir: string, scriptBody: string) {
  const path = resolve(binDir, 'bun');
  writeFileSync(path, `#!/usr/bin/env bash\nset -euo pipefail\n${scriptBody}\n`);
  chmodSync(path, 0o755);
}

function installStubNode(binDir: string, scriptBody: string) {
  const path = resolve(binDir, 'node');
  writeFileSync(path, `#!/usr/bin/env bash\nset -euo pipefail\n${scriptBody}\n`);
  chmodSync(path, 0o755);
}

function runStepScript(
  cwd: string,
  script: string,
  env: Record<string, string>,
  binDir: string,
) {
  return Bun.spawnSync(['bash', '-c', script], {
    cwd,
    env: {
      ...process.env,
      PATH: `${binDir}:${process.env.PATH}`,
      PHALA_APP_ID: APP_ID,
      PHALA_OS_IMAGE: OS_PIN,
      PHALA_OS_IMAGE_HASH: OS_HASH,
      PHALA_OS_SWITCH_FROM: SWITCH_FROM,
      PHALA_OS_SWITCH_FROM_HASH: SWITCH_HASH,
      PHALA_CLOUD_API_KEY: 'test-phala-token',
      GITHUB_SHA: '0123456789abcdef0123456789abcdef01234567',
      IMAGE: `skgbafa/openkey-api@sha256:${'ab'.repeat(32)}`,
      INGRESS_URL: 'https://api.openkey.so',
      POLL_SLEEP_SECONDS: '0',
      OS_POLL_ATTEMPTS: '3',
      POST_DEPLOY_POLL_ATTEMPTS: '3',
      POST_DEPLOY_POLL_SLEEP_SECONDS: '0',
      HEALTH_POLL_ATTEMPTS: '3',
      HEALTH_POLL_SLEEP_SECONDS: '0',
      TC1012_PROBE_ATTEMPTS: '5',
      TC1012_PROBE_SLEEP_SECONDS: '0',
      ...env,
    },
    stdout: 'pipe',
    stderr: 'pipe',
  });
}

describe('.github/workflows/deploy-api.yml multi-CVM + phala@1.3.1', () => {
  test('uses phala@1.3.1, pins PHALA_APP_ID, and avoids openkey-api CVM targeting', () => {
    expect(workflow.env.PHALA_APP_ID).toMatch(/^[0-9a-f]{40}$/);
    const preflightInstall = workflow.jobs.preflight?.steps.find((s) => s.name === 'Install Phala CLI');
    const deployInstall = workflow.jobs.deploy?.steps.find((s) => s.name === 'Install Phala CLI');
    const recordStep = workflow.jobs.deploy?.steps.find((s) => s.name === 'Record the deployed image for the compose publication');
    expect(preflightInstall?.run).toContain('npm install -g phala@1.3.1');
    expect(deployInstall?.run).toContain('npm install -g phala@1.3.1');
    expect(recordStep?.if).toContain('(success() || failure())');
    expect(workflowText).not.toContain('phala@1.1.22');
    expect(workflowText).not.toContain('--cvm-id openkey-api');
    expect(workflowText).not.toContain('/cvms/openkey-api');
    expect(workflowText).not.toContain('Move the CVM to the pinned OS');
  });

  test('every bash step passes bash -n', () => {
    for (const [jobName, job] of Object.entries(workflow.jobs)) {
      for (const step of job.steps) {
        if (!step.run) continue;
        const cleaned = step.run.replaceAll(/\$\{\{[\s\S]*?\}\}/g, 'GITHUB_EXPR');
        const check = Bun.spawnSync(['bash', '-n'], {
          stdin: Buffer.from(cleaned, 'utf8'),
          stdout: 'pipe',
          stderr: 'pipe',
        });
        expect(check.exitCode, `${jobName} / ${step.name}: ${check.stderr.toString()}`).toBe(0);
      }
    }
  });

  test('rolls 2-CVM mixed fleet (0.6.6 + 0.5.15), verifies OS, and probes both gateways and instances', () => {
    const tmp = makeStubEnv();
    try {
      const logFile = resolve(tmp.dir, 'calls.log');
      const stateFile = resolve(tmp.dir, 'cvm2-switched');
      const pollFile = resolve(tmp.dir, 'cvm2-polls');
      writeFileSync(logFile, '');
      writeFileSync(pollFile, '0');

      const fleetInitial = JSON.stringify([
        {
          vm_uuid: UUID_2,
          app_id: APP_ID,
          instance_id: INSTANCE_2,
          status: 'running',
          in_progress: false,
          deleted_at: null,
          os: { name: SWITCH_FROM, is_dev: false, os_image_hash: SWITCH_HASH },
          gateway: { base_domain: 'gw2.phala.network' },
        },
        {
          vm_uuid: UUID_1,
          app_id: APP_ID,
          instance_id: INSTANCE_1,
          status: 'running',
          in_progress: false,
          deleted_at: null,
          os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
          gateway: { base_domain: 'gw1.phala.network' },
        },
      ]);

      const fleetFinal = JSON.stringify([
        {
          vm_uuid: UUID_2,
          app_id: APP_ID,
          instance_id: INSTANCE_2,
          status: 'running',
          in_progress: false,
          deleted_at: null,
          os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
          gateway: { base_domain: 'gw2.phala.network' },
        },
        {
          vm_uuid: UUID_1,
          app_id: APP_ID,
          instance_id: INSTANCE_1,
          status: 'running',
          in_progress: false,
          deleted_at: null,
          os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
          gateway: { base_domain: 'gw1.phala.network' },
        },
      ]);

      installStubPhala(
        tmp.binDir,
        `
echo "phala $*" >> ${JSON.stringify(logFile)}
case "$1" in
  api)
    if [[ "$2" == "-X" && "$3" == "PATCH" && "$4" == "/cvms/${UUID_2}/os-image" ]]; then
      touch ${JSON.stringify(stateFile)}
      exit 0
    fi
    if [[ "$2" == "/apps/${APP_ID}/cvms" ]]; then
      if [[ -f ${JSON.stringify(stateFile)} ]]; then
        printf '%s\\n' ${JSON.stringify(fleetFinal)}
      else
        printf '%s\\n' ${JSON.stringify(fleetInitial)}
      fi
      exit 0
    fi
    exit 1
    ;;
  deploy)
    exit 0
    ;;
  cvms)
    if [[ "$2" == "get" && "$3" == "${UUID_1}" ]]; then
      printf '%s\\n' ${JSON.stringify(
        JSON.stringify({
          vm_uuid: UUID_1,
          app_id: APP_ID,
          instance_id: INSTANCE_1,
          status: 'running',
          in_progress: false,
          os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
          gateway: { base_domain: 'gw1.phala.network' },
        }),
      )}
      exit 0
    fi
    if [[ "$2" == "get" && "$3" == "${UUID_2}" ]]; then
      if [[ -f ${JSON.stringify(stateFile)} ]]; then
        n=$(( $(cat ${JSON.stringify(pollFile)}) + 1 ))
        echo "$n" > ${JSON.stringify(pollFile)}
        if [[ "$n" -lt 2 ]]; then
          printf '%s\\n' ${JSON.stringify(
            JSON.stringify({
              vm_uuid: UUID_2,
              app_id: APP_ID,
              instance_id: INSTANCE_2,
              status: 'stopping',
              in_progress: true,
              os: { name: SWITCH_FROM, is_dev: false, os_image_hash: SWITCH_HASH },
              gateway: { base_domain: 'gw2.phala.network' },
            }),
          )}
        else
          printf '%s\\n' ${JSON.stringify(
            JSON.stringify({
              vm_uuid: UUID_2,
              app_id: APP_ID,
              instance_id: INSTANCE_2,
              status: 'running',
              in_progress: false,
              os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
              gateway: { base_domain: 'gw2.phala.network' },
            }),
          )}
        fi
        exit 0
      fi
    fi
    exit 1
    ;;
esac
exit 1
`,
      );

      installStubBun(
        tmp.binDir,
        `
echo "bun $*" >> ${JSON.stringify(logFile)}
printf '{"status":"ok","tee_mode":"production","commit":"0123456789abcdef0123456789abcdef01234567","version":"0.0.4"}\\n'
`,
      );

      installStubCurl(
        tmp.binDir,
        `
url="\${@: -1}"
echo "curl $url" >> ${JSON.stringify(logFile)}
if [[ "$url" == "https://api.openkey.so/health" ]]; then
  printf '200'
  exit 0
fi
printf '000'
exit 56
`,
      );

      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };

      const pre = runStepScript(tmp.dir, getDeployStepScript('Require production OS image on every CVM'), commonEnv, tmp.binDir);
      expect(pre.exitCode, pre.stderr.toString()).toBe(0);
      expect(readFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), 'utf8').trim().split('\n')).toEqual([
        UUID_1,
        UUID_2,
      ]);
      expect(readFileSync(resolve(tmp.runnerTemp, 'phala-switch-vm-uuids.txt'), 'utf8').trim().split('\n')).toEqual([
        UUID_2,
      ]);

      const dep = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(dep.exitCode, dep.stderr.toString()).toBe(0);
      expect(readFileSync(tmp.githubOutput, 'utf8')).toContain('any_deployed=true');
      const record = JSON.parse(readFileSync(resolve(tmp.runnerTemp, 'api-deploy-record/record.json'), 'utf8'));
      expect(record.commit).toBe('0123456789abcdef0123456789abcdef01234567');

      const postOs = runStepScript(tmp.dir, getDeployStepScript('Verify production OS image after deploy'), commonEnv, tmp.binDir);
      expect(postOs.exitCode, postOs.stderr.toString()).toBe(0);

      const tc1012 = runStepScript(
        tmp.dir,
        getDeployStepScript('Verify ingress health and app port not public (TC-1012)'),
        commonEnv,
        tmp.binDir,
      );
      expect(tc1012.exitCode, tc1012.stderr.toString()).toBe(0);

      const calls = readFileSync(logFile, 'utf8').split('\n');
      const deploy1 = calls.find((line) => line.startsWith('phala deploy') && line.includes(UUID_1))!;
      const deploy2 = calls.find((line) => line.startsWith('phala deploy') && line.includes(UUID_2))!;
      expect(deploy1).toContain(`--image ${OS_PIN}`);
      expect(deploy2).not.toContain('--image');

      const deploy1Idx = calls.findIndex((line) => line.startsWith('phala deploy') && line.includes(UUID_1));
      const probe1Idx = calls.findIndex(
        (line) =>
          line.startsWith('bun scripts/probe-cvm-health.ts') &&
          line.includes(`--instance-id ${INSTANCE_1}`) &&
          line.includes('--gateway-domain gw1.phala.network') &&
          line.includes('--ingress-url https://api.openkey.so') &&
          line.includes('--expected-commit 0123456789abcdef0123456789abcdef01234567'),
      );
      const ingress1Idx = calls.findIndex((line) => line === 'curl https://api.openkey.so/health');
      const deploy2Idx = calls.findIndex((line) => line.startsWith('phala deploy') && line.includes(UUID_2));
      const patch2Idx = calls.findIndex(
        (line) => line.startsWith('phala api -X PATCH') && line.includes(`/cvms/${UUID_2}/os-image`),
      );
      const probe2Idx = calls.findIndex(
        (line) =>
          line.startsWith('bun scripts/probe-cvm-health.ts') &&
          line.includes(`--instance-id ${INSTANCE_2}`) &&
          line.includes('--gateway-domain gw2.phala.network'),
      );

      expect(deploy1Idx).toBeGreaterThanOrEqual(0);
      expect(probe1Idx).toBeGreaterThan(deploy1Idx);
      expect(ingress1Idx).toBeGreaterThan(probe1Idx);
      expect(deploy2Idx).toBeGreaterThan(ingress1Idx);
      expect(patch2Idx).toBeGreaterThan(deploy2Idx);
      expect(probe2Idx).toBeGreaterThan(patch2Idx);

      expect(calls).toContain(`curl https://${APP_ID}-3001.gw1.phala.network/health`);
      expect(calls).toContain(`curl https://${APP_ID}-3001.gw2.phala.network/health`);
      expect(calls).toContain(`curl https://${INSTANCE_1}-3001.gw1.phala.network/health`);
      expect(calls).toContain(`curl https://${INSTANCE_2}-3001.gw2.phala.network/health`);
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('fails closed on bad OS, wrong app_id, empty fleet, mid-rollout error, and open TC-1012 port', () => {
    const tmp = makeStubEnv();
    try {
      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };

      // 1. Empty fleet fails pre-deploy check
      installStubPhala(tmp.binDir, 'printf "[]\\n"');
      let res = runStepScript(tmp.dir, getDeployStepScript('Require production OS image on every CVM'), commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);

      // 2. Dev OS fails pre-deploy check
      installStubPhala(
        tmp.binDir,
        `printf '%s\\n' ${JSON.stringify(
          JSON.stringify([
            {
              vm_uuid: UUID_1,
              app_id: APP_ID,
              status: 'running',
              in_progress: false,
              deleted_at: null,
              os: { name: OS_PIN, is_dev: true, os_image_hash: OS_HASH },
            },
          ]),
        )}`,
      );
      res = runStepScript(tmp.dir, getDeployStepScript('Require production OS image on every CVM'), commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);

      // 3. Mid-rollout failure on CVM 2 preserves record.json from CVM 1 and exits non-zero
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n${UUID_2}\n`);
      writeFileSync(resolve(tmp.runnerTemp, 'phala-switch-vm-uuids.txt'), '');
      installStubPhala(
        tmp.binDir,
        `
if [[ "$1" == "deploy" && "$*" == *"${UUID_2}"* ]]; then
  exit 1
fi
if [[ "$1" == "cvms" && "$2" == "get" ]]; then
  printf '%s\\n' ${JSON.stringify(
    JSON.stringify({
      vm_uuid: UUID_1,
      app_id: APP_ID,
      instance_id: INSTANCE_1,
      status: 'running',
      in_progress: false,
      os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
      gateway: { base_domain: 'gw1.phala.network' },
    }),
  )}
fi
`,
      );
      installStubBun(tmp.binDir, 'printf \'{"status":"ok","tee_mode":"production"}\\n\'');
      installStubCurl(tmp.binDir, 'printf "200"');
      res = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);
      expect(readFileSync(tmp.githubOutput, 'utf8')).toContain('any_deployed=true');
      expect(readFileSync(resolve(tmp.runnerTemp, 'api-deploy-record/record.json'), 'utf8')).toContain('0123456789abcdef');

      // 4. Open app port on instance 2 fails TC-1012
      installStubPhala(
        tmp.binDir,
        `printf '%s\\n' ${JSON.stringify(
          JSON.stringify([
            {
              vm_uuid: UUID_1,
              app_id: APP_ID,
              instance_id: INSTANCE_1,
              status: 'running',
              in_progress: false,
              deleted_at: null,
              gateway: { base_domain: 'gw1.phala.network' },
            },
            {
              vm_uuid: UUID_2,
              app_id: APP_ID,
              instance_id: INSTANCE_2,
              status: 'running',
              in_progress: false,
              deleted_at: null,
              gateway: { base_domain: 'gw1.phala.network' },
            },
          ]),
        )}`,
      );
      installStubCurl(
        tmp.binDir,
        `
url="\${@: -1}"
if [[ "$url" == "https://api.openkey.so/health" ]]; then
  printf '200'
  exit 0
fi
if [[ "$url" == "https://${INSTANCE_2}-3001.gw1.phala.network/health" ]]; then
  printf '200'
  exit 0
fi
printf '000'
exit 56
`,
      );
      res = runStepScript(
        tmp.dir,
        getDeployStepScript('Verify ingress health and app port not public (TC-1012)'),
        commonEnv,
        tmp.binDir,
      );
      expect(res.exitCode).not.toBe(0);
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('SF-1: blocks advancing to CVM 2 when updated CVM 1 is unhealthy/wrong-commit even if shared ingress returns 200', () => {
    const tmp = makeStubEnv();
    try {
      const logFile = resolve(tmp.dir, 'calls.log');
      writeFileSync(logFile, '');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n${UUID_2}\n`);
      writeFileSync(resolve(tmp.runnerTemp, 'phala-switch-vm-uuids.txt'), '');

      installStubPhala(
        tmp.binDir,
        `
echo "phala $*" >> ${JSON.stringify(logFile)}
if [[ "$1" == "deploy" ]]; then
  exit 0
fi
if [[ "$1" == "cvms" && "$2" == "get" && "$3" == "${UUID_1}" ]]; then
  printf '%s\\n' ${JSON.stringify(
    JSON.stringify({
      vm_uuid: UUID_1,
      app_id: APP_ID,
      instance_id: INSTANCE_1,
      status: 'running',
      in_progress: false,
      os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
      gateway: { base_domain: 'gw1.phala.network' },
    }),
  )}
  exit 0
fi
exit 1
`,
      );
      installStubCurl(tmp.binDir, 'printf "200"');
      installStubBun(
        tmp.binDir,
        `
echo "bun $*" >> ${JSON.stringify(logFile)}
echo "HTTP 503" >&2
exit 1
`,
      );

      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };

      const res = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);
      expect(res.stderr.toString()).toContain(`CVM ${UUID_1}`);
      expect(res.stderr.toString()).toContain('HTTP 503');

      const calls = readFileSync(logFile, 'utf8');
      expect(calls).toContain(`phala deploy --api-token test-phala-token --cvm-id ${UUID_1}`);
      expect(calls).not.toContain(`--cvm-id ${UUID_2}`);
      expect(readFileSync(tmp.githubOutput, 'utf8')).toContain('any_deployed=true');
      expect(readFileSync(resolve(tmp.runnerTemp, 'api-deploy-record/record.json'), 'utf8')).toContain(
        '0123456789abcdef',
      );
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('SF-1: retries transient CVM 1 probe failures, refreshes rotated instance_id, and catches unhealthy final CVM 2', () => {
    const tmp = makeStubEnv();
    try {
      const logFile = resolve(tmp.dir, 'calls.log');
      const probe1CountFile = resolve(tmp.dir, 'probe1-count');
      const rotatedInstance1 = '3'.repeat(40);
      writeFileSync(logFile, '');
      writeFileSync(probe1CountFile, '0');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n${UUID_2}\n`);
      writeFileSync(resolve(tmp.runnerTemp, 'phala-switch-vm-uuids.txt'), '');

      installStubPhala(
        tmp.binDir,
        `
echo "phala $*" >> ${JSON.stringify(logFile)}
if [[ "$1" == "deploy" ]]; then
  exit 0
fi
if [[ "$1" == "cvms" && "$2" == "get" && "$3" == "${UUID_1}" ]]; then
  n=$(cat ${JSON.stringify(probe1CountFile)})
  if [[ "$n" -eq 0 ]]; then
    printf '%s\\n' ${JSON.stringify(
      JSON.stringify({
        vm_uuid: UUID_1,
        app_id: APP_ID,
        instance_id: INSTANCE_1,
        status: 'running',
        in_progress: false,
        os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
        gateway: { base_domain: 'gw1.phala.network' },
      }),
    )}
  else
    printf '%s\\n' ${JSON.stringify(
      JSON.stringify({
        vm_uuid: UUID_1,
        app_id: APP_ID,
        instance_id: rotatedInstance1,
        status: 'running',
        in_progress: false,
        os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
        gateway: { base_domain: 'gw1.phala.network' },
      }),
    )}
  fi
  exit 0
fi
if [[ "$1" == "cvms" && "$2" == "get" && "$3" == "${UUID_2}" ]]; then
  printf '%s\\n' ${JSON.stringify(
    JSON.stringify({
      vm_uuid: UUID_2,
      app_id: APP_ID,
      instance_id: INSTANCE_2,
      status: 'running',
      in_progress: false,
      os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
      gateway: { base_domain: 'gw2.phala.network' },
    }),
  )}
  exit 0
fi
exit 1
`,
      );
      installStubCurl(tmp.binDir, 'printf "200"');
      installStubBun(
        tmp.binDir,
        `
echo "bun $*" >> ${JSON.stringify(logFile)}
if [[ "$*" == *"--instance-id ${INSTANCE_1}"* ]]; then
  echo "1" > ${JSON.stringify(probe1CountFile)}
  echo "HTTP 503" >&2
  exit 1
fi
if [[ "$*" == *"--instance-id ${rotatedInstance1}"* ]]; then
  printf '{"status":"ok","tee_mode":"production","commit":"0123456789abcdef0123456789abcdef01234567","version":"0.0.4"}\\n'
  exit 0
fi
if [[ "$*" == *"--instance-id ${INSTANCE_2}"* ]]; then
  echo "commit=deadbeef, expected 0123456789abcdef0123456789abcdef01234567" >&2
  exit 1
fi
exit 1
`,
      );

      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };

      const res = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);
      const calls = readFileSync(logFile, 'utf8');
      expect(calls).toContain(`--instance-id ${INSTANCE_1}`);
      expect(calls).toContain(`--instance-id ${rotatedInstance1}`);
      expect(calls).toContain(`--cvm-id ${UUID_2}`);
      expect(calls).toContain(`--instance-id ${INSTANCE_2}`);
      expect(res.stderr.toString()).toContain(`CVM ${UUID_2}`);
      expect(res.stderr.toString()).toContain('commit=deadbeef');
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('SF-2: bounded retry recovers transient post-deploy phala cvms get failures on needs_os_switch == 0 and fails closed when exhausted', () => {
    const tmp = makeStubEnv();
    try {
      const attemptFile = resolve(tmp.dir, 'attempt');
      const logFile = resolve(tmp.dir, 'calls.log');
      writeFileSync(attemptFile, '0');
      writeFileSync(logFile, '');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n`);
      writeFileSync(resolve(tmp.runnerTemp, 'phala-switch-vm-uuids.txt'), '');

      installStubPhala(
        tmp.binDir,
        `
if [[ "$1" == "deploy" ]]; then
  exit 0
fi
if [[ "$1" == "cvms" && "$2" == "get" && "$3" == "${UUID_1}" ]]; then
  n=$(( $(cat ${JSON.stringify(attemptFile)}) + 1 ))
  echo "$n" > ${JSON.stringify(attemptFile)}
  echo "get_attempt_$n" >> ${JSON.stringify(logFile)}
  if [[ "$n" -eq 1 ]]; then
    exit 1
  fi
  if [[ "$n" -eq 2 ]]; then
    printf '%s\\n' ${JSON.stringify(
      JSON.stringify({
        vm_uuid: UUID_1,
        app_id: APP_ID,
        instance_id: INSTANCE_1,
        status: 'running',
        in_progress: true,
        os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
        gateway: { base_domain: 'gw1.phala.network' },
      }),
    )}
    exit 0
  fi
  printf '%s\\n' ${JSON.stringify(
    JSON.stringify({
      vm_uuid: UUID_1,
      app_id: APP_ID,
      instance_id: INSTANCE_1,
      status: 'running',
      in_progress: false,
      os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
      gateway: { base_domain: 'gw1.phala.network' },
    }),
  )}
  exit 0
fi
exit 1
`,
      );
      installStubBun(tmp.binDir, 'printf \'{"status":"ok","tee_mode":"production"}\\n\'');
      installStubCurl(tmp.binDir, 'printf "200"');

      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };

      const passRes = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(passRes.exitCode, passRes.stderr.toString()).toBe(0);
      expect(passRes.stdout.toString()).toContain('unreadable, attempt 1/3');
      expect(passRes.stdout.toString()).toContain('"in_progress":true');
      expect(readFileSync(logFile, 'utf8')).toContain('get_attempt_3');

      // Exhausted retries (persistent in_progress=true) fail closed
      installStubPhala(
        tmp.binDir,
        `
if [[ "$1" == "deploy" ]]; then
  exit 0
fi
if [[ "$1" == "cvms" && "$2" == "get" ]]; then
  printf '%s\\n' ${JSON.stringify(
    JSON.stringify({
      vm_uuid: UUID_1,
      app_id: APP_ID,
      instance_id: INSTANCE_1,
      status: 'running',
      in_progress: true,
      os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
      gateway: { base_domain: 'gw1.phala.network' },
    }),
  )}
  exit 0
fi
exit 1
`,
      );
      const failRes = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(failRes.exitCode).not.toBe(0);
      expect(failRes.stderr.toString()).toContain(`CVM ${UUID_1}`);
      expect(failRes.stderr.toString()).toContain('"in_progress":true');
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('Minor nit: handles empty or malformed $cvm safely during needs_os_switch == 1 polling without crashing jq', () => {
    const tmp = makeStubEnv();
    try {
      const pollFile = resolve(tmp.dir, 'poll');
      writeFileSync(pollFile, '0');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_2}\n`);
      writeFileSync(resolve(tmp.runnerTemp, 'phala-switch-vm-uuids.txt'), `${UUID_2}\n`);

      installStubPhala(
        tmp.binDir,
        `
case "$1" in
  deploy) exit 0 ;;
  api) exit 0 ;;
  cvms)
    n=$(( $(cat ${JSON.stringify(pollFile)}) + 1 ))
    echo "$n" > ${JSON.stringify(pollFile)}
    if [[ "$n" -eq 1 ]]; then
      exit 1
    fi
    if [[ "$n" -eq 2 ]]; then
      printf 'not-json\\n'
      exit 0
    fi
    printf '%s\\n' ${JSON.stringify(
      JSON.stringify({
        vm_uuid: UUID_2,
        app_id: APP_ID,
        instance_id: INSTANCE_2,
        status: 'running',
        in_progress: false,
        os: { name: OS_PIN, is_dev: false, os_image_hash: OS_HASH },
        gateway: { base_domain: 'gw2.phala.network' },
      }),
    )}
    exit 0
    ;;
esac
exit 1
`,
      );
      installStubBun(tmp.binDir, 'printf \'{"status":"ok","tee_mode":"production"}\\n\'');
      installStubCurl(tmp.binDir, 'printf "200"');

      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };

      const res = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const stdout = res.stdout.toString();
      expect(stdout).toContain(`Waiting for CVM ${UUID_2} on ${OS_PIN}: unreadable, attempt 1/3`);
      expect(stdout).toContain(`Waiting for CVM ${UUID_2} on ${OS_PIN}: unreadable, attempt 2/3`);
      expect(stdout).toContain(`CVM ${UUID_2} runs ${OS_PIN} (attempt 3/3)`);

      // Also verify exhausted empty responses fail cleanly with Last state: unreadable
      installStubPhala(
        tmp.binDir,
        `
case "$1" in
  deploy) exit 0 ;;
  api) exit 0 ;;
  cvms) exit 1 ;;
esac
exit 1
`,
      );
      const failRes = runStepScript(tmp.dir, getDeployStepScript('Deploy to Phala Cloud'), commonEnv, tmp.binDir);
      expect(failRes.exitCode).not.toBe(0);
      expect(failRes.stdout.toString()).toContain(`Waiting for CVM ${UUID_2} on ${OS_PIN}: unreadable, attempt 3/3`);
      expect(failRes.stderr.toString()).toContain('Last state: unreadable');
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('TC-3701 pre-flight orders pinned-URI and allowed_envs check before migrations and Phala deploy, and passes on pinned multi-CVM fleet', () => {
    const names = workflow.jobs.deploy?.steps.map((s) => s.name) ?? [];
    const osIdx = names.indexOf('Require production OS image on every CVM');
    const logshipIdx = names.indexOf('Require pinned log shipper URI and CVM allowed_envs');
    const migrateIdx = names.indexOf('Deploy and verify production migrations');
    const deployIdx = names.indexOf('Deploy to Phala Cloud');
    expect(osIdx).toBeGreaterThanOrEqual(0);
    expect(logshipIdx).toBeGreaterThan(osIdx);
    expect(migrateIdx).toBeGreaterThan(logshipIdx);
    expect(deployIdx).toBeGreaterThan(migrateIdx);

    const tmp = makeStubEnv();
    try {
      const logFile = resolve(tmp.dir, 'calls.log');
      writeFileSync(logFile, '');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n${UUID_2}\n`);
      installStubNode(
        tmp.binDir,
        `echo "node $*" >> ${JSON.stringify(logFile)}\nexit 0`,
      );
      installStubPhala(
        tmp.binDir,
        `
echo "phala $*" >> ${JSON.stringify(logFile)}
if [[ "$1" == "api" && ( "$2" == "/cvms/${UUID_1}/compose_file" || "$2" == "/cvms/${UUID_2}/compose_file" ) ]]; then
  printf '%s\\n' '{"allowed_envs":["DATABASE_URL","BETTERSTACK_SOURCE_TOKEN"]}'
  exit 0
fi
exit 1
`,
      );

      const res = runStepScript(
        tmp.dir,
        getDeployStepScript('Require pinned log shipper URI and CVM allowed_envs'),
        {
          RUNNER_TEMP: tmp.runnerTemp,
          GITHUB_ENV: tmp.githubEnv,
          GITHUB_OUTPUT: tmp.githubOutput,
          GITHUB_STEP_SUMMARY: tmp.githubSummary,
        },
        tmp.binDir,
      );
      expect(res.exitCode, res.stderr.toString()).toBe(0);
      const calls = readFileSync(logFile, 'utf8').trim().split('\n');
      expect(calls[0]).toBe('node scripts/tc3701-logship.mjs check --require-pinned');
      expect(calls).toContain(
        `phala api /cvms/${UUID_1}/compose_file --api-token test-phala-token --api-version 2026-11-11`,
      );
      expect(calls).toContain(
        `phala api /cvms/${UUID_2}/compose_file --api-token test-phala-token --api-version 2026-11-11`,
      );
      expect(res.stdout.toString()).toContain(`CVM ${UUID_1} allows BETTERSTACK_SOURCE_TOKEN.`);
      expect(res.stdout.toString()).toContain(`CVM ${UUID_2} allows BETTERSTACK_SOURCE_TOKEN.`);
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });

  test('TC-3701 pre-flight fails closed on unpinned URI, missing or malformed allowed_envs, phala API failure, or empty fleet without echoing responses', () => {
    const tmp = makeStubEnv();
    try {
      const commonEnv = {
        RUNNER_TEMP: tmp.runnerTemp,
        GITHUB_ENV: tmp.githubEnv,
        GITHUB_OUTPUT: tmp.githubOutput,
        GITHUB_STEP_SUMMARY: tmp.githubSummary,
      };
      const stepScript = getDeployStepScript('Require pinned log shipper URI and CVM allowed_envs');
      const logFile = resolve(tmp.dir, 'calls.log');

      // 1. Pinned-URI check failure blocks before calling phala
      writeFileSync(logFile, '');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n`);
      installStubNode(tmp.binDir, 'echo "draft sink URI refused" >&2; exit 1');
      installStubPhala(tmp.binDir, `echo "phala $*" >> ${JSON.stringify(logFile)}; exit 0`);
      let res = runStepScript(tmp.dir, stepScript, commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);
      expect(readFileSync(logFile, 'utf8')).toBe('');

      // 2. Empty target UUID list fails closed
      installStubNode(tmp.binDir, 'exit 0');
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), '');
      res = runStepScript(tmp.dir, stepScript, commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);

      // 3. CVM 2 omits BETTERSTACK_SOURCE_TOKEN from allowed_envs
      writeFileSync(resolve(tmp.runnerTemp, 'phala-target-vm-uuids.txt'), `${UUID_1}\n${UUID_2}\n`);
      installStubPhala(
        tmp.binDir,
        `
if [[ "$2" == "/cvms/${UUID_1}/compose_file" ]]; then
  printf '%s\\n' '{"allowed_envs":["DATABASE_URL","BETTERSTACK_SOURCE_TOKEN"]}'
  exit 0
fi
printf '%s\\n' '{"allowed_envs":["DATABASE_URL"],"canary":"RAW_RESPONSE_CANARY"}'
exit 0
`,
      );
      res = runStepScript(tmp.dir, stepScript, commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);
      expect(res.stderr.toString()).toContain(`CVM ${UUID_2} is missing BETTERSTACK_SOURCE_TOKEN in allowed_envs`);
      expect(`${res.stdout.toString()}${res.stderr.toString()}`).not.toContain('RAW_RESPONSE_CANARY');

      // 4. Malformed / non-array allowed_envs or invalid env names fail closed without echoing response
      for (const payload of [
        '{"allowed_envs":"BETTERSTACK_SOURCE_TOKEN","canary":"RAW_RESPONSE_CANARY"}',
        '{"allowed_envs":["BETTERSTACK_SOURCE_TOKEN","BAD-NAME"],"canary":"RAW_RESPONSE_CANARY"}',
        'not-json-RAW_RESPONSE_CANARY',
      ]) {
        installStubPhala(tmp.binDir, `printf '%s\\n' ${JSON.stringify(payload)}`);
        res = runStepScript(tmp.dir, stepScript, commonEnv, tmp.binDir);
        expect(res.exitCode).not.toBe(0);
        expect(`${res.stdout.toString()}${res.stderr.toString()}`).not.toContain('RAW_RESPONSE_CANARY');
      }

      // 5. phala api failure fails closed without leaking stderr payload
      installStubPhala(tmp.binDir, 'echo "RAW_RESPONSE_CANARY" >&2; exit 1');
      res = runStepScript(tmp.dir, stepScript, commonEnv, tmp.binDir);
      expect(res.exitCode).not.toBe(0);
      expect(res.stderr.toString()).toContain(`Failed to inspect compose_file allowed_envs for CVM ${UUID_1}`);
      expect(`${res.stdout.toString()}${res.stderr.toString()}`).not.toContain('RAW_RESPONSE_CANARY');
    } finally {
      rmSync(tmp.dir, { recursive: true, force: true });
    }
  });
});
