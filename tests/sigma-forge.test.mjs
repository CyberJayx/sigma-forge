import test from 'node:test';
import assert from 'node:assert/strict';
import { tool } from '../src/sigma-forge.js';

test('sample generates Sigma YAML with MITRE tag and score 95', () => {
  const r = tool.run(tool.sample);
  assert.equal(r.score, 95);
  assert.match(r.output, /attack\.t1059\.001/);
  assert.match(r.output, /level: high/);
});
test('selection fields are indented under selection (valid YAML nesting)', () => {
  const r = tool.run(tool.sample);
  assert.match(r.output, / {4}selection:\n {8}Image\|endswith:/);
  assert.match(r.output, / {8}CommandLine\|contains:\n {12}- /);
});
test('free-text intent maps to a technique (certutil -> T1105)', () => {
  const r = tool.run('certutil download cradle');
  assert.match(r.output, /attack\.t1105/);
});
test('shadow-copy deletion maps to T1490 at critical level', () => {
  const r = tool.run('vssadmin delete shadows ransomware');
  assert.match(r.output, /attack\.t1490/);
  assert.match(r.output, /level: critical/);
});
test('bare wildcard selection is flagged overly broad', () => {
  const r = tool.run(JSON.stringify({ intent: 'powershell', selection: { 'CommandLine|contains': '*' } }));
  assert.ok(r.findings.some((f) => /wildcard/i.test(f.title)));
  assert.ok(r.score < 70);
});
test('filter block switches condition to selection and not filter', () => {
  const r = tool.run(JSON.stringify({ intent: 'powershell encoded command', filter: { 'Image|endswith': '\\trusted.exe' } }));
  assert.match(r.output, /condition: selection and not filter/);
  assert.ok(!r.findings.some((f) => /No filter/.test(f.title)));
});
test('malformed technique ID is flagged', () => {
  const r = tool.run(JSON.stringify({ intent: 'powershell', technique: 'XYZ' }));
  assert.ok(r.findings.some((f) => /Malformed MITRE/.test(f.title)));
});
test('empty and unrecognised input degrade gracefully', () => {
  assert.equal(tool.run('').score, 0);
  const r = tool.run('something entirely unrelated zzz');
  assert.ok(r.findings.some((f) => /not recognised/i.test(f.title)));
});
