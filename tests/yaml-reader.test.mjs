import test from 'node:test';
import assert from 'node:assert/strict';
import { defineRule } from '../src/rule-api.mjs';
import { readWorkflow } from '../src/rules/workflow-steps.mjs';
import { readYamlFile } from '../src/rules/yaml-file.mjs';
import { planFixes } from '../src/fix.mjs';
import { readYaml, scalarOffset } from '../src/rules/yaml-reader.mjs';
import { byRule, scanTree } from './helpers.mjs';

const WORKFLOW = '.github/workflows/example.yml';
const HEAD = 'on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n';

test('a Unicode separator ends a comment, as it does for the GitHub runner and Docker Compose', async (t) => {
  const text = HEAD + '      # old\u2028      - uses: vendor/tool@v1\n      - run: echo ok\n';
  const result = await scanTree(t, {
    [WORKFLOW]: text,
    'compose.yml': 'services:\n  web:\n    image: alpine\n    # old\u0085    privileged: true\n',
    '.gitlab-ci.yml': 'build:\n  # old\u2029  image: alpine\n  script: echo ok\n',
  });
  assert.equal(byRule(result, 'actions/unpinned-action').length, 1);
  assert.equal(byRule(result, 'container/privileged-mode').length, 1);
  assert.equal(byRule(result, 'gitlab/mutable-image-tag').length, 1);
  assert.equal(readWorkflow(text).steps.length, 2);
});

test('a document cannot borrow an image from an anchor in the previous document', async (t) => {
  const text = 'spec: {inputs: {base: {default: &img alpine}}}\n---\nbuild: {image: *img}\n';
  const result = await scanTree(t, { '.gitlab-ci.yml': text });
  assert.deepEqual(byRule(result, 'gitlab/mutable-image-tag'), []);
});

test('the last anchor in source order wins, even inside another anchor of the same name', async (t) => {
  const result = await scanTree(t, {
    '.gitlab-ci.yml': 'variables: &base {BASE: &base alpine}\nbuild: {image: *base, script: echo ok}\n',
    'compose.yml': 'x-options: &flag\n  enabled: &flag true\nservices:\n  web: {image: alpine, privileged: *flag}\n',
  });
  assert.deepEqual(byRule(result, 'gitlab/mutable-image-tag').map((f) => f.line), [2]);
  assert.deepEqual(byRule(result, 'container/privileged-mode').map((f) => f.line), [4]);
});

test('a byte order mark at the start of another document is not part of its key', async (t) => {
  const text = 'spec: {inputs: {}}\n...\n\ufeff--- {build: {image: alpine, script: echo ok}}\n';
  const result = await scanTree(t, { '.gitlab-ci.yml': text });
  assert.deepEqual(byRule(result, 'gitlab/mutable-image-tag').map((f) => f.line), [3]);
  assert.equal(result.diagnostics.some((d) => d.code === 'yaml-syntax'), false);
});

test('clip and keep terminate a final block without moving its source end', () => {
  for (const style of ['|', '>', '|2+', '>+2', '|2-', '>-2']) {
    const text = HEAD + '      - run: ' + style + '\r\n          echo ok';
    const { node } = readWorkflow(text).steps[0].run;
    assert.equal(node.value, style.includes('-') ? 'echo ok' : 'echo ok\n');
    assert.equal(node.end, text.length);
    assert.equal(scalarOffset(node, 5), text.indexOf('ok'));
    if (!style.includes('-')) assert.equal(scalarOffset(node, 7), text.length);
  }
});

test('a fix cannot reuse a final block value that includes a newline', async (t) => {
  const title = '${{ github.event.pull_request.title }}';
  const text = HEAD + '      - run: echo "' + title + '"\n        env:\n          LABEL: |\n            ' + title;
  const result = await scanTree(t, { [WORKFLOW]: text });
  assert.deepEqual(planFixes(result).fixed.map((fix) => fix.name), ['PR_TITLE']);
});

test('a broken workflow file is named as not read even with template markup', async (t) => {
  const result = await scanTree(t, {
    [WORKFLOW]: 'on: push\nbroken: {{ item\n',
  });
  assert.deepEqual(result.incomplete.map((entry) => entry.code), ['security-file-unread']);
  assert.match(result.incomplete[0].message, /was not read: not valid YAML/);
});

test('a GitHub YAML file that template markup breaks is named as not read', async (t) => {
  const yamlRule = defineRule({
    id: 'demo/read-yaml',
    title: 'Read YAML',
    severity: 'info',
    appliesTo: ['.github/dependabot.yml', '.github/workflows/*.yml', 'k8s/*.yaml'],
    check(ctx) {
      readYamlFile(ctx);
      return [];
    },
  });
  const result = await scanTree(t, {
    '.github/dependabot.yml': 'version: 2\nbroken: {{ item\n',
    '.github/workflows/bad.yml': 'on: push\nbroken: {{ item\n',
    'k8s/a.yaml': 'apiVersion: v1\nbroken: {{ item\n',
  }, { rules: [yamlRule] });
  assert.deepEqual(result.incomplete.map((entry) => [entry.code, entry.message.startsWith('.github/')]), [['security-file-unread', true], ['security-file-unread', true]]);
  assert.equal(result.diagnostics.some((entry) => entry.code === 'yaml-syntax' && entry.message.startsWith('k8s/')), false);
});

test('text behind an end marker is reported and still read', async (t) => {
  const step = 'run: echo "${{ github.event.pull_request.title }}"';
  const text = 'on: pull_request\n' + HEAD.slice(9) + '      - ' + step + '\n... {jobs: {b: {steps: [{' + step + '}]}}}\n';
  const result = await scanTree(t, { [WORKFLOW]: text });
  assert.deepEqual(byRule(result, 'actions/script-injection').map((f) => f.line), [6, 7]);
  assert.ok(result.diagnostics.some((d) => d.code === 'security-file-unread'));
  const { documents, errors } = readYaml('a: 1\n... # done\n---\nb: 2\n...\n');
  assert.deepEqual([documents.length, errors], [2, []]);
});
