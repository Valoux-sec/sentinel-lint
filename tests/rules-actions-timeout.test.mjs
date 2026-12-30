import test from 'node:test';
import assert from 'node:assert/strict';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/ci.yml';
const RULE = 'actions/missing-timeout-minutes';

function workflow(lines) {
  return { [WORKFLOW]: `${lines.join('\n')}\n` };
}

test('actions/missing-timeout-minutes flags a job without a timeout as information', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npm test',
  ]));
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
  assert.equal(findings[0].column, 3);
  assert.equal(findings[0].severity, 'info');
  assert.equal(findings[0].category, 'actions');
  assert.equal(findings[0].cwe, 'CWE-770');
  assert.match(findings[0].message, /Job "test" has no timeout-minutes/);
});

test('actions/missing-timeout-minutes accepts a job timeout', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: 20',
    '    steps:',
    '      - run: npm test',
  ]));
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes accepts a timeout on every step', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npm test',
    '        timeout-minutes: 10',
    '      - uses: ./.github/actions/composite',
    '        timeout-minutes: 5',
  ]));
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes reports when one step lacks a timeout', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npm test',
    '        timeout-minutes: 10',
    '      - run: npm pack',
  ]));
  assert.equal(byRule(result, RULE).length, 1);
});

test('actions/missing-timeout-minutes skips a reusable workflow call', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  call:',
    '    uses: example-org/example-repo/.github/workflows/ci.yml@main',
  ]));
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes accepts expressions and values above 360 as explicit choices', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  expression:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: ${{ inputs.timeout }}',
    '    steps:',
    '      - run: npm test',
    '  long:',
    '    runs-on: self-hosted',
    '    timeout-minutes: 720',
    '    steps:',
    '      - run: npm test',
  ]));
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes reads anchors and reports a shared job once', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test: &job',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npm test',
    '  again: *job',
  ]));
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 2);
});

test('actions/missing-timeout-minutes reads an anchored timeout and step list', async (t) => {
  const result = await scanTree(t, workflow([
    'x-timeout: &timeout 15',
    'x-steps: &steps',
    '  - run: npm test',
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes: *timeout',
    '    steps: *steps',
  ]));
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes reads timeout, steps and uses through merge keys', async (t) => {
  const result = await scanTree(t, workflow([
    'x-timeout: &timeout',
    '  timeout-minutes: 15',
    'x-steps: &steps',
    '  steps:',
    '    - run: npm test',
    'x-call: &call',
    '  uses: example-org/example-repo/.github/workflows/ci.yml@main',
    'jobs:',
    '  test:',
    '    <<: [*timeout, *steps]',
    '    runs-on: ubuntu-latest',
    '  call:',
    '    <<: *call',
  ]));
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes reports merged steps without coverage', async (t) => {
  const result = await scanTree(t, workflow([
    'x-steps: &steps',
    '  steps:',
    '    - run: npm test',
    'jobs:',
    '  test:',
    '    <<: *steps',
    '    runs-on: ubuntu-latest',
  ]));
  assert.equal(byRule(result, RULE).length, 1);
});

test('actions/missing-timeout-minutes lets a direct empty timeout override a merged one', async (t) => {
  const result = await scanTree(t, workflow([
    'x-timeout: &timeout',
    '  timeout-minutes: 15',
    'jobs:',
    '  test:',
    '    <<: *timeout',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes:',
    '    steps:',
    '      - run: npm test',
  ]));
  assert.equal(byRule(result, RULE).length, 1);
});

test('actions/missing-timeout-minutes treats an empty timeout as missing', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    timeout-minutes:',
    '    steps:',
    '      - run: npm test',
  ]));
  assert.equal(byRule(result, RULE).length, 1);
});

test('actions/missing-timeout-minutes reports each distinct job', async (t) => {
  const result = await scanTree(t, workflow([
    'jobs:',
    '  test:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npm test',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - run: npm run build',
  ]));
  assert.deepEqual(byRule(result, RULE).map((finding) => finding.line), [2, 6]);
});

test('actions/missing-timeout-minutes ignores composite action metadata', async (t) => {
  const result = await scanTree(t, {
    'action.yml': 'runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: npm test\n',
  });
  assert.equal(byRule(result, RULE).length, 0);
});

test('actions/missing-timeout-minutes handles CRLF and flow style', async (t) => {
  const result = await scanTree(t, {
    [WORKFLOW]: 'jobs: {test: {runs-on: ubuntu-latest, steps: [{run: npm test}]}}\r\n',
  });
  const findings = byRule(result, RULE);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].line, 1);
});
