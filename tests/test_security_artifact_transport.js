'use strict';
// Synthetic transport controls: no network request and no real credential.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const root = path.resolve(__dirname, '..');
const workflows = ['.github/workflows/ci.yml', '.github/workflows/log4j-runtime-reachability.yml'];
function actionScript(workflow) {
  const source = fs.readFileSync(path.join(root, workflow), 'utf8');
  const step = source.split('      - name: Verify immutable security artifact bytes\n');
  assert.equal(step.length, 2);
  const body = step[1].split('      - ')[0];
  const parts = body.split('          script: |\n');
  assert.equal(parts.length, 2);
  const lines = parts[1].split('\n');
  if (lines.at(-1) === '') lines.pop();
  assert(lines.every(line => line.startsWith('            ')));
  return lines.map(line => line.slice(12)).join('\n');
}
const script = actionScript(workflows[0]);
assert.equal(script, actionScript(workflows[1]), 'the two security transports must remain identical');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const execute = new AsyncFunction('require', 'process', 'fetch', 'core', 'console', script);
const token = 'fixed-synthetic-placeholder-token';
const source = 'a'.repeat(40);
const checkout = 'b'.repeat(40);
const tree = 'c'.repeat(40);
const bytes = Buffer.from('fixed synthetic artifact bytes');
const digest = 'sha256:' + crypto.createHash('sha256').update(bytes).digest('hex');
const origin = 'https://api.github.com/repos/skyRolly/third-person-readable-maps/actions/artifacts/';
const redirect = 'https://productionresults-test.blob.core.windows.net/artifact?signature=placeholder';

async function control(mode, profile = 'ci') {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'security-transport-'));
  const reportPath = path.join(directory, 'observation.json');
  const count = profile === 'ci' ? 4 : 2;
  const report = {profile, status: 'awaiting-artifact-verification', source_commit: source,
    checkout_commit: checkout, source_tree: tree, security_acceptance: false,
    authorizes_merge: false, authorizes_release: false, observation: {run_id: 123,
      artifacts: Array.from({length: count}, (_, index) => ({artifact_id: index + 1,
        bytes: bytes.length, digest, bytes_verified: false}))}};
  if (mode === 'wrong-source') report.checkout_commit = 'd'.repeat(40);
  if (mode === 'duplicate') report.observation.artifacts[1].artifact_id = 1;
  if (mode === 'bad-digest') report.observation.artifacts[0].digest = 'sha256:' + '0'.repeat(64);
  fs.writeFileSync(reportPath, JSON.stringify(report));
  const environment = {env: {SECURITY_OBSERVATION_TOKEN: token, INPUT_GITHUB_TOKEN: token,
    SECURITY_OBSERVATION_PATH: reportPath, GITHUB_SHA: checkout}};
  const failures = [];
  const messages = [];
  const urls = [];
  const core = {setFailed: message => failures.push(message)};
  const fakeConsole = {log: message => messages.push(message)};
  async function fakeFetch(url, options) {
    urls.push(url);
    if (url.startsWith(origin)) {
      assert.match(url, /^https:\/\/api\.github\.com\/repos\/skyRolly\/third-person-readable-maps\/actions\/artifacts\/[1-9][0-9]*\/zip$/);
      assert.equal(options.redirect, 'manual');
      assert.equal(options.headers.Authorization, 'Bearer ' + token);
      if (mode === 'api-failure') throw new Error('private diagnostic ' + token);
      return {status: 302, headers: {get: () => mode === 'bad-host' ? 'https://example.invalid/secret' : redirect}};
    }
    assert.equal(url, redirect);
    assert.equal(options.redirect, 'error');
    assert.equal(options.headers.Authorization, undefined, 'the token must not reach artifact storage');
    const payload = mode === 'short' ? bytes.subarray(1) : mode === 'long' ? Buffer.concat([bytes, bytes]) : bytes;
    return {ok: true, body: {async *[Symbol.asyncIterator]() { yield payload; }}};
  }
  try {
    await execute(require, environment, fakeFetch, core, fakeConsole);
    const result = JSON.parse(fs.readFileSync(reportPath, 'utf8'));
    assert.equal(environment.env.SECURITY_OBSERVATION_TOKEN, undefined);
    assert.equal(environment.env.INPUT_GITHUB_TOKEN, undefined);
    assert(!JSON.stringify({failures, messages}).includes(token));
    assert(!JSON.stringify({failures, messages}).includes('signature=placeholder'));
    if (mode === 'success') {
      assert.deepEqual(failures, []);
      assert.equal(result.status, 'awaiting-run-recheck');
      assert(result.observation.artifacts.every(item => item.bytes_verified === true));
      assert.equal(urls.length, count * 2);
      assert.equal(result.security_acceptance, false);
      assert.equal(result.authorizes_merge, false);
      assert.equal(result.authorizes_release, false);
    } else {
      assert.deepEqual(failures, ['Exact-source artifact verification failed.']);
      assert.equal(result.status, 'awaiting-artifact-verification');
      assert(result.observation.artifacts.every(item => item.bytes_verified === false));
    }
  } finally {
    fs.rmSync(directory, {recursive: true, force: true});
  }
}

async function reviewControl(mode, profile, main = false) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'pr-inputs-'));
  const reportPath = path.join(directory, 'intake.json');
  const retained = 'docs/dependency-evidence/critical-reachability-2026-11-21/issue45-review-2026-11-22/';
  const selection = 'docs/version-consistency-1.0.0/';
  const inputs = {};
  for (const name of [retained + 'artifact-byte-inspection.json', retained + 'exact-runtime-verification.json',
                      retained + 'log4j-configuration-attribution.json', selection + 'current-heads.json',
                      selection + 'current-evidence.json']) {
    inputs[name] = crypto.createHash('sha256').update(fs.readFileSync(path.join(root, name))).digest('hex');
  }
  const scope = main ? 'main' : 'pr';
  const report = {status: 'awaiting-' + scope + '-input-verification', profile, checkout_commit: checkout,
    source_commit: main ? checkout : source, source_tree: tree, security_acceptance: false, authorizes_merge: false,
    authorizes_release: false, review: {inputs, matching_runs: 0, platform: 'Linux'}};
  if (mode === 'digest') inputs[selection + 'current-heads.json'] = '0'.repeat(64);
  if (mode === 'missing') delete inputs[selection + 'current-evidence.json'];
  if (mode === 'extra') inputs['another-file'] = '0'.repeat(64);
  if (mode === 'mixed') report.observation = {};
  if (mode === 'wrong-source') report.checkout_commit = source;
  if (mode === 'positive') report.review.matching_runs = 1;
  if (mode === 'wrong-head') report.source_commit = source;
  const environment = {env: {GITHUB_WORKSPACE: root, SECURITY_OBSERVATION_TOKEN: token,
    SECURITY_OBSERVATION_PATH: reportPath, GITHUB_SHA: checkout, RUNNER_OS: 'Linux',
    GITHUB_REF: mode === 'coordination' ? 'refs/heads/coordination/other' : 'refs/heads/main',
    GITHUB_EVENT_NAME: (main !== (mode === 'wrong-event')) ? 'push' : 'pull_request'}};
  const failures = [];
  let requests = 0;
  try {
    fs.writeFileSync(reportPath, JSON.stringify(report));
    await execute(require, environment, async () => { requests++; throw new Error('unexpected request'); },
                  {setFailed: message => failures.push(message)}, {log: () => {}});
    const result = JSON.parse(fs.readFileSync(reportPath));
    assert.equal(requests, 0);
    assert.equal(environment.env.SECURITY_OBSERVATION_TOKEN, undefined);
    assert.equal(failures.length, mode === 'success' ? 0 : 1);
    assert.equal(result.status, mode === 'success' ? 'awaiting-' + scope + '-input-recheck' : report.status);
    assert.equal(result.authorizes_release, false);
  } finally {
    fs.rmSync(directory, {recursive: true, force: true});
  }
}

(async () => {
  for (const profile of ['ci', 'log4j']) {
    for (const mode of ['success', 'digest', 'missing', 'extra', 'mixed', 'wrong-source', 'positive', 'wrong-event']) {
      await reviewControl(mode, profile);
      await reviewControl(mode, profile, true);
    }
    await reviewControl('coordination', profile, true);
    await reviewControl('wrong-head', profile, true);
  }
  for (const profile of ['ci', 'log4j']) await control('success', profile);
  for (const mode of ['wrong-source', 'duplicate', 'bad-digest', 'api-failure', 'bad-host', 'short', 'long']) {
    await control(mode);
  }
  console.log('PR and main input and synthetic artifact transport controls passed without network or real credentials.');
})().catch(error => { console.error(error.stack); process.exitCode = 1; });
