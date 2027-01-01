import test from 'node:test';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import Ajv from 'ajv';
import assert from 'node:assert/strict';
import { loadConfig, validateConfig, ConfigError } from '../src/config.mjs';
import { defineRule } from '../src/rule-api.mjs';
import { scan } from '../src/engine.mjs';
import { planFixes } from '../src/fix.mjs';
import { filterChanged } from '../src/changed.mjs';
import { byRule, makeTree, scanTree } from './helpers.mjs';

const CASES = [
  {
    kind: 'dockerfile',
    path: 'Containerfile-api',
    text: 'FROM alpine:3.20.3\nUSER root\n',
    rule: 'container/explicit-root-user',
  },
  {
    kind: 'compose',
    path: 'compose.staging.yml.j2',
    text: 'services:\n  web:\n    image: nginx:1.27.4\n    privileged: true\n',
    rule: 'container/privileged-mode',
  },
  {
    kind: 'workflow',
    path: '.github/workflows/deploy.yml.j2',
    text: [
      'name: mapped',
      'on: push',
      'permissions: write-all',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: echo ok',
      '',
    ].join('\n'),
    rule: 'actions/write-all-permissions',
  },
  {
    kind: 'kubernetes',
    path: 'deploy.yaml.in',
    text: [
      'apiVersion: v1',
      'kind: Pod',
      'metadata:',
      '  name: bad',
      'spec:',
      '  containers:',
      '    - name: app',
      '      image: nginx:1.27.4',
      '      securityContext:',
      '        privileged: true',
      '',
    ].join('\n'),
    rule: 'k8s/privileged-container',
  },
  {
    kind: 'terraform',
    path: 'main.tf.tmpl',
    text: 'resource "aws_s3_bucket" "bad" {\n  bucket = "example"\n  acl    = "public-read"\n}\n',
    rule: 'terraform/public-bucket-acl',
  },
  {
    kind: 'python',
    path: 'runner.py.j2',
    text: 'import subprocess\nsubprocess.run("echo hi", shell=True)\n',
    rule: 'repo/python-subprocess-shell-true',
  },
  {
    kind: 'mcp',
    path: 'mcp-servers.dev.json',
    text: '{"servers":{"bad":{"command":"sh","args":["-c","echo hi"]}}}\n',
    rule: 'mcp/shell-command-wrapper',
  },
];

function configFor(fileTypes) {
  return validateConfig({ fileTypes }).config;
}

test('validateConfig accepts file type mappings and rejects bad ones clearly', () => {
  const { config, warnings } = validateConfig({
    fileTypes: {
      'Containerfile-*': 'dockerfile',
      'compose.*.yml.j2': 'compose',
    },
  });
  assert.deepEqual(warnings, []);
  assert.equal(config.fileTypes['Containerfile-*'], 'dockerfile');
  assert.equal(config.fileTypes['compose.*.yml.j2'], 'compose');

  assert.throws(() => validateConfig({ fileTypes: ['Containerfile-*'] }), ConfigError);
  assert.throws(() => validateConfig({ fileTypes: { 'Containerfile-*': 'container' } }), /unknown file type/);
  assert.throws(() => validateConfig({ fileTypes: { 'bad/{glob': 'dockerfile' } }), /invalid glob/);
  assert.throws(() => validateConfig({ fileTypes: { 'Containerfile-*': 3 } }), ConfigError);
});

test('the published configuration schema accepts known kinds and rejects unknown ones', async () => {
  const schema = JSON.parse(await readFile(new URL('../schemas/sentinelrc.schema.json', import.meta.url), 'utf8'));
  const validate = new Ajv({ strict: false }).compile(schema);
  assert.equal(validate({ fileTypes: { 'Containerfile-*': 'dockerfile' } }), true);
  assert.equal(validate({ fileTypes: { 'Containerfile-*': 'container' } }), false);
  assert.equal(validate({ fileTypes: ['Containerfile-*'] }), false);
});

test('unusual names are silent without fileTypes and run the rules of their mapped kinds with it', async (t) => {
  const tree = Object.fromEntries(CASES.map((item) => [item.path, item.text]));
  const before = await scanTree(t, tree);
  for (const item of CASES) {
    assert.equal(byRule(before, item.rule).length, 0, `${item.kind} was already reported without a mapping`);
  }

  const fileTypes = Object.fromEntries(CASES.map((item) => [item.path, item.kind]));
  const result = await scanTree(t, tree, { config: configFor(fileTypes) });
  for (const item of CASES) {
    assert.equal(byRule(result, item.rule).length, 1, `${item.kind} did not run ${item.rule}`);
    const file = result.files.find((entry) => entry.path === item.path);
    assert.ok(file.fileTypes.includes(item.kind), `${item.path} does not carry ${item.kind}`);
    assert.ok(file.mappedFileTypes.includes(item.kind), `${item.path} does not carry the mapped ${item.kind}`);
  }
});

test('Dockerfile template suffixes that the fixed matcher already knows stay covered', async (t) => {
  const result = await scanTree(t, { 'Dockerfile.prod.tmpl': CASES[0].text });
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
});

test('fileTypes is read from the repository configuration file', async (t) => {
  const root = await makeTree(t, {
    '.sentinelrc.json': '{"fileTypes":{"Containerfile-*":"dockerfile"}}\n',
    'Containerfile-api': CASES[0].text,
  });
  const { config, warnings } = await loadConfig({ root, cwd: root });
  assert.deepEqual(warnings, []);
  const result = await scan({ root, config });
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
});

test('natural kind matching keeps the case rules of the existing matchers', async (t) => {
  const text = '{"mcpServers":{"bad":{"command":"sh","args":["-c","echo hi"]}}}\n';
  const result = await scanTree(t, { 'settings.JSON': text });
  assert.equal(byRule(result, 'mcp/shell-command-wrapper').length, 1);
});

test('a file keeps its natural kind and gains the mapped kind', async (t) => {
  const path = '.github/workflows/ci.yml';
  const text = [
    'name: both',
    'on: push',
    'permissions: write-all',
    'jobs: {}',
    'securityContext:',
    '  privileged: true',
    '',
  ].join('\n');
  const result = await scanTree(t, { [path]: text }, { config: configFor({ [path]: 'kubernetes' }) });
  assert.equal(byRule(result, 'actions/write-all-permissions').length, 1);
  assert.equal(byRule(result, 'k8s/privileged-container').length, 1);
});

test('exclude wins over fileTypes', async (t) => {
  const path = 'Containerfile-api';
  const config = configFor({ [path]: 'dockerfile' });
  const result = await scanTree(t, { [path]: CASES[0].text }, {
    config: { ...config, exclude: [path] },
  });
  assert.equal(result.files.some((file) => file.path === path), false);
  assert.equal(byRule(result, 'container/explicit-root-user').length, 0);
});

test('single-file targets do not report patterns for the rest of the repository', async (t) => {
  const root = await makeTree(t, {
    'Containerfile-api': CASES[0].text,
    'note.txt': 'plain\n',
  });
  const config = configFor({
    'Containerfile-*': 'dockerfile',
    'missing/**/*.tf.tmpl': 'terraform',
  });
  const result = await scan({ root: path.join(root, 'Containerfile-api'), config });
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
  assert.equal(result.diagnostics.some((entry) => entry.code === 'unused-file-type-pattern'), false);
});

test('changed scans do not report unused patterns outside the changed list', async (t) => {
  const result = await scanTree(t, { 'note.txt': 'plain\n' }, {
    config: configFor({ 'missing-*.tmpl': 'dockerfile' }),
  });
  assert.equal(result.diagnostics.filter((entry) => entry.code === 'unused-file-type-pattern').length, 1);
  const changed = filterChanged(result, new Set(['note.txt']));
  assert.equal(changed.diagnostics.some((entry) => entry.code === 'unused-file-type-pattern'), false);
});

test('a fileTypes pattern that matches nothing is said once and is not an error', async (t) => {
  const result = await scanTree(t, { 'note.txt': 'plain\n' }, {
    config: configFor({ 'missing-*.tmpl': 'dockerfile' }),
  });
  const diagnostics = result.diagnostics.filter((entry) => entry.code === 'unused-file-type-pattern');
  assert.equal(diagnostics.length, 1);
  assert.match(diagnostics[0].message, /missing-\*\.tmpl/);
  assert.equal(result.complete, true);
});

test('many unmatched patterns are aggregated into one diagnostic', async (t) => {
  const fileTypes = Object.fromEntries(Array.from({ length: 30 }, (_, index) => [`missing-${index}-*.tmpl`, 'dockerfile']));
  const result = await scanTree(t, { 'note.txt': 'plain\n' }, { config: configFor(fileTypes) });
  const diagnostics = result.diagnostics.filter((entry) => entry.code === 'unused-file-type-pattern');
  assert.equal(diagnostics.length, 1);
  assert.match(diagnostics[0].message, /30 fileTypes patterns matched no file/);
});

test('terraform python and shell mappings are read before ordinary files', async (t) => {
  for (const kind of ['terraform', 'python', 'shell']) {
    const result = await scanTree(t, {
      'aaa.txt': 'ordinary\n',
      'zzz-template': 'mapped\n',
    }, {
      config: { ...configFor({ 'zzz-template': kind }), maxFiles: 1 },
    });
    assert.deepEqual(result.files.map((file) => file.path), ['zzz-template'], `${kind} was not read first`);
  }
});

test('binary content in a mapped file is read leniently', async (t) => {
  for (const kind of ['terraform', 'python', 'shell']) {
    const result = await scanTree(t, { 'zzz-template': 'aa\0bb\0cc\0dd\0\n' }, {
      config: configFor({ 'zzz-template': kind }),
    });
    assert.deepEqual(result.files.map((file) => file.path), ['zzz-template'], `${kind} was skipped`);
  }
});

test('an oversized mapped file of every kind is reported', async (t) => {
  for (const kind of ['terraform', 'python', 'shell']) {
    const result = await scanTree(t, { 'zzz-template': 'this is too large\n' }, {
      config: { ...configFor({ 'zzz-template': kind }), maxFileSize: 4 },
    });
    assert.ok(result.diagnostics.some((entry) => entry.code === 'security-file-too-large'), `${kind} was silent`);
  }
});

test('shell mappings reach rules that name shell files', async (t) => {
  const shellRule = defineRule({
    id: 'demo/shell-file',
    title: 'Demo shell file rule',
    severity: 'warning',
    appliesTo: ['**/*.sh'],
    check: () => [{ line: 1, column: 1, message: 'shell file' }],
  });
  const result = await scanTree(t, { 'runner.sh.tmpl': 'echo hi\n' }, {
    config: configFor({ 'runner.sh.tmpl': 'shell' }),
    rules: [shellRule],
  });
  assert.equal(byRule(result, 'demo/shell-file').length, 1);
});

test('a fixable workflow finding in a mapped file passes the after-edit check', async (t) => {
  const path = '.github/workflows/inject.yml.j2';
  const result = await scanTree(t, {
    [path]: [
      'name: mapped',
      'on: issues',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: echo "${{ github.event.issue.title }}"',
      '',
    ].join('\n'),
  }, {
    config: configFor({ [path]: 'workflow' }),
  });
  assert.equal(byRule(result, 'actions/script-injection').length, 1);
  const plan = planFixes(result);
  assert.equal(plan.files.length, 1);
  assert.match(plan.files[0].after, /env:\n/s);
});

test('a mapped Dockerfile is read inside a build folder', async (t) => {
  const path = 'build/Containerfile-api';
  const result = await scanTree(t, { [path]: CASES[0].text }, {
    config: configFor({ [path]: 'dockerfile' }),
  });
  assert.equal(byRule(result, 'container/explicit-root-user').length, 1);
});

test('mapped YAML templates report a syntax diagnostic instead of silence', async (t) => {
  const result = await scanTree(t, {
    'deploy.yaml.in': 'apiVersion: {{ .Values.apiVersion }}\nkind: Pod\n',
    '.github/workflows/deploy.yml.j2': [
      'name: template',
      'on: push',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: echo "{{ .Values.version }}"',
      '',
    ].join('\n'),
    '.github/workflows/expressions.yml.j2': [
      'name: expressions',
      'on: push',
      'permissions:',
      '  contents: read',
      'jobs:',
      '  test:',
      '    runs-on: ubuntu-latest',
      '    timeout-minutes: 5',
      '    steps:',
      '      - run: echo "${{ github.sha }}"',
      '',
    ].join('\n'),
  }, {
    config: configFor({
      'deploy.yaml.in': 'kubernetes',
      '.github/workflows/*.yml.j2': 'workflow',
    }),
  });
  const syntax = result.diagnostics.filter((entry) => entry.code === 'yaml-syntax');
  assert.ok(syntax.some((entry) => entry.message.startsWith('deploy.yaml.in:')), 'no Kubernetes template diagnostic was reported');
  assert.equal(syntax.filter((entry) => entry.message.startsWith('.github/workflows/deploy.yml.j2:')).length, 1, 'workflow template diagnostic was missing or repeated');
  assert.equal(syntax.some((entry) => entry.message.startsWith('.github/workflows/expressions.yml.j2:')), false, 'a GitHub expression was mistaken for template markup');
});
