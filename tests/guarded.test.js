import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { analyze } from '../inference/solve.js';
import { recommend } from '../lab/suggest.js';
import { certify, translate } from '../lab/cards.js';
import { inspectFrame, payloadDiagnostic } from '../lab/diagnostics.js';
import { compileGuarded, guardedPlan, guardedPayloadFor, guardedSynthetic } from '../fixtures/guarded.js';
import { acquireTrusted } from '../protocol/acquire.js';
import { response } from '../protocol/wire.js';
import { planIdentity } from '../protocol/plan.js';
import { validateRecord } from '../protocol/trials.js';
import { EvidenceArchive } from '../evidence/archive.js';

const allIds = ['g-zero', 'g-rise', 'g-check-low', 'g-check-high'];

test('zero point cannot assign the water level, then a real change fixes the reading location', () => {
  const plan = guardedPlan();
  const zero = analyze(plan, guardedSynthetic(plan, ['g-zero']));
  assert.equal(zero.outcome, 'ambiguous');
  assert.deepEqual(zero.fields.find(field => field.id === 'level').surviving,
    ['level-guard-word', 'level-real']);
  const diagnostic = payloadDiagnostic(plan, guardedSynthetic(plan, ['g-zero']));
  const level = diagnostic.readingAttribution.find(item => item.field === 'level');
  assert.equal(level.status, 'reading-location-contested');
  // 诊断明确指出伪装候选占用了已声明的本地一致性字存储。
  assert.deepEqual(level.candidates.find(item => item.id === 'level-guard-word').occupiesInvariantStorage,
    [{ invariant: 'guard-word', kind: 'check' }]);
  assert.deepEqual(diagnostic.invariantStorage,
    [{ field: 'level', candidate: 'level-guard-word', invariant: 'guard-word', kind: 'check' }]);

  const fitted = analyze(plan, guardedSynthetic(plan, ['g-zero', 'g-rise']));
  assert.deepEqual(fitted.fields.find(field => field.id === 'level').surviving, ['level-real']);
  // 载荷内部性质已证实也不能掩盖错误的读数位置：guard-word 候选已被参考排除。
  assert.equal(fitted.integrity.status, 'unproven');
});

test('recommendation prefers a genuinely new discriminating setting over a same-setting repeat', () => {
  const plan = guardedPlan();
  const suggestion = recommend(plan, analyze(plan, guardedSynthetic(plan, ['g-zero'])));
  assert.equal(suggestion.reason, 'distinguish-layouts');
  const names = suggestion.probes.map(probe => probe.probe);
  assert.ok(names.includes('g-rise'));
  assert.ok(names.indexOf('g-rise') < names.indexOf('g-repeat-zero'));
  // 每个结构判别试验都标注了它能否决占用校验存储的布局。
  assert.ok(suggestion.probes.every(probe => probe.structuralHits >= 1));
});

test('a transport-valid frame with corrupted payload is independently rejected from raw bytes', () => {
  const plan = guardedPlan();
  const source = guardedSynthetic(plan, ['g-rise']);
  const good = inspectFrame(plan, source.trials[0].frame);
  assert.equal(good.transport, 'valid');
  assert.equal(good.localStatus, 'verified');
  const payload = Buffer.from(source.trials[0].payload);
  payload[2] ^= 1;
  const reFramed = response(source.trials[0].seq, payload).toString('hex');
  const bad = inspectFrame(plan, reFramed);
  assert.equal(bad.transport, 'valid');
  assert.equal(bad.localStatus, 'failed');
  assert.ok(bad.local.some(item => item.invariant === 'guard-word' && item.pass === false));
});

test('a card cannot be issued while payload invariants are unproven or failed', () => {
  const plan = guardedPlan();
  const fitOnly = certify(plan, guardedSynthetic(plan, ['g-zero', 'g-rise']), ['fit']);
  assert.equal(fitOnly.issued, false);
  assert.equal(fitOnly.outcome, 'more-evidence');
  const full = certify(plan, guardedSynthetic(plan, allIds), ['full']);
  assert.equal(full.issued, true);
  assert.deepEqual(full.card.invariants.markers.map(marker => marker.id), ['mark-13', 'mark-29']);
  // 标识位被翻转的证据即使读数布局仍唯一，也必须阻断签发。
  const base = guardedSynthetic(plan, allIds);
  const trials = base.trials.map((trial, index) => {
    if (trial.id !== 'g-check-high') return { id: trial.id, frame: trial.frame };
    const payload = Buffer.from(trial.payload);
    payload[12] ^= 0xff;
    return { id: trial.id, frame: response(index + 1, payload).toString('hex') };
  });
  const spoiled = validateRecord({
    schema: 1, device: base.identity.device, build: base.identity.build,
    plan: planIdentity(plan), trials,
  }, plan);
  const blocked = certify(plan, spoiled, ['spoiled']);
  assert.equal(blocked.issued, false);
  assert.equal(blocked.outcome, 'integrity-failed');
});

test('reading enforces payload invariants, so a valid transport frame cannot smuggle a bad payload', () => {
  const plan = guardedPlan();
  const record = guardedSynthetic(plan, allIds);
  const { card } = certify(plan, record, ['full']);
  const clean = record.trials.find(trial => trial.id === 'g-check-low').payload.toString('hex');
  const reading = translate(plan, card, clean);
  assert.equal(reading.payloadIntegrity.status, 'verified');
  assert.equal(reading.values.find(value => value.field === 'level').numerator, '-170');
  const corrupted = Buffer.from(clean, 'hex');
  corrupted[7] ^= 1;
  assert.throws(() => translate(plan, card, corrupted.toString('hex')), { code: 'PAYLOAD_INTEGRITY' });
});

test('archived trial recheck reports local integrity alongside the transport-valid frame', async t => {
  const directory = await mkdtemp(tmpdir() + '/flowglass-trial-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const vault = new EvidenceArchive(directory);
  const plan = guardedPlan();
  const submitted = await vault.submit(plan, guardedSynthetic(plan, ['g-rise']));
  const view = await vault.trial(submitted.id, 'g-rise');
  assert.equal(view.localIntegrity, 'verified');
  assert.deepEqual(view.localFailures, []);
});

test('native guarded workbench produces payloads whose invariants and readings match the synthetic model', async t => {
  const directory = await mkdtemp(tmpdir() + '/flowglass-guarded-');
  t.after(() => rm(directory, { recursive: true, force: true }));
  const binary = compileGuarded(directory);
  const plan = guardedPlan();
  const acquired = await acquireTrusted(binary, 'guarded-01', plan, ['g-zero', 'g-rise', 'g-check-low']);
  const record = validateRecord(acquired.document, plan);
  for (const trial of record.trials) {
    const expected = guardedPayloadFor(trial.definition.settings);
    assert.deepEqual(trial.payload, expected);
  }
  const zero = record.trials.find(trial => trial.id === 'g-zero').payload;
  assert.equal(zero.subarray(0, 2).toString('hex'), zero.subarray(4, 6).toString('hex'));
  const rise = record.trials.find(trial => trial.id === 'g-rise').payload;
  assert.notEqual(rise.subarray(0, 2).toString('hex'), rise.subarray(4, 6).toString('hex'));
});

test('legacy plans without invariant declarations keep the original behavior end to end', async () => {
  const { makePlan, synthetic } = await import('../fixtures/bench.js');
  const { combineRecords } = await import('../protocol/trials.js');
  const plan = makePlan();
  assert.equal(plan.markers.length, 0);
  assert.equal(plan.checks.length, 0);
  const record = combineRecords(plan, [synthetic(plan, ['zero', 'rise', 'check-low', 'check-high'])]);
  const result = analyze(plan, record);
  assert.equal(result.outcome, 'qualified');
  assert.equal(result.integrity.declared, false);
  const { card } = certify(plan, record, ['legacy']);
  assert.equal(Object.hasOwn(card, 'invariants'), false);
  const reading = translate(plan, card, record.trials[0].payload.toString('hex'));
  assert.equal(reading.payloadIntegrity.status, 'not-declared');
});
