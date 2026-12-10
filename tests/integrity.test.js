import assert from 'node:assert/strict';
import test from 'node:test';
import { checksumBytes, checksumRanges, evaluateInvariants, validateInvariants, verifyPayloadInvariants } from '../protocol/integrity.js';
import { guardedPlan, guardedPayloadFor, guardedSynthetic } from '../fixtures/guarded.js';
import { response } from '../protocol/wire.js';
import { planIdentity } from '../protocol/plan.js';
import { validateRecord } from '../protocol/trials.js';

test('checksum algorithms are stable including the sum that zeroes at the origin', () => {
  const zeros = Buffer.alloc(8);
  assert.equal(checksumBytes('xor8', zeros), 0);
  assert.equal(checksumBytes('sum16', zeros), 0);
  // FNV 变体即使输入全零也会逐字节混合，结果确定且与初始值不同。
  assert.notEqual(checksumBytes('fnv1a16', zeros), 0x811c);
  assert.notEqual(checksumBytes('fnv1a32', zeros), 2166136261);
  assert.equal(checksumBytes('fnv1a16', zeros), checksumBytes('fnv1a16', Buffer.alloc(8)));
  const data = Buffer.from([0x40, 0x01, 0xff, 0x88, 0x9a, 0x01]);
  const manual = data.reduce((sum, byte) => (sum + byte) & 0xffff, 0) >>> 0;
  assert.equal(checksumBytes('sum16', data), manual);
  // 多区间校验等价于跳过中间字节的连续校验。
  const payload = Buffer.from('4001ff8800009a01', 'hex');
  const spliced = Buffer.concat([payload.subarray(0, 4), payload.subarray(6, 8)]);
  assert.equal(checksumRanges('sum16', payload, [{ start: 0, end: 4 }, { start: 6, end: 8 }]),
    checksumBytes('sum16', spliced));
  // 单区间与连续校验完全一致。
  assert.equal(checksumRanges('xor8', payload, [{ start: 0, end: 8 }]),
    checksumBytes('xor8', payload));
});

test('guarded plan declares disjoint invariant storage and keeps the two level locations contested at zero', () => {
  const plan = guardedPlan();
  const intervals = [
    ...plan.markers.map(marker => [marker.offset, marker.offset + 1]),
    ...plan.checks.map(check => [check.offset, check.offset + check.width]),
  ].sort((a, b) => a[0] - b[0]);
  for (let index = 1; index < intervals.length; index += 1) {
    assert.ok(intervals[index][0] >= intervals[index - 1][1], 'invariant storage intervals must be disjoint');
  }
  const zero = guardedSynthetic(plan, ['g-zero']).trials[0].payload;
  // 常用零点设置下，真实水位位置与本地一致性字同为零，现有参考无法区分。
  assert.equal(zero.subarray(0, 2).toString('hex'), '0000');
  assert.equal(zero.subarray(4, 6).toString('hex'), '0000');
  const rise = guardedPayloadFor(plan.probes.find(probe => probe.id === 'g-rise').settings);
  assert.notEqual(rise.subarray(0, 2).toString('hex'), rise.subarray(4, 6).toString('hex'));
});

test('invariant evaluation is proven only after independent fit and verification settings', () => {
  const plan = guardedPlan();
  const fitOnly = evaluateInvariants(plan, guardedSynthetic(plan, ['g-zero', 'g-rise']).trials);
  assert.equal(fitOnly.declared, true);
  assert.equal(fitOnly.status, 'unproven');
  assert.ok(fitOnly.shortages.some(item => item.role === 'verify'));
  const full = evaluateInvariants(plan,
    guardedSynthetic(plan, ['g-zero', 'g-rise', 'g-check-low', 'g-check-high']).trials);
  assert.equal(full.status, 'proven');
  assert.equal(full.failures.length, 0);
  assert.equal(full.markers.length, 2);
  assert.equal(full.checks.length, 3);
});

test('a payload that keeps a valid transport frame can still fail every local invariant', () => {
  const plan = guardedPlan();
  const source = guardedSynthetic(plan, ['g-rise']);
  const payload = Buffer.from(source.trials[0].payload);
  payload[0] ^= 0x01;
  // 重新封帧后传输校验仍然有效，但载荷内部性质必须失败。
  const frame = response(source.trials[0].seq, payload);
  const record = validateRecord({
    schema: 1, device: source.identity.device, build: source.identity.build,
    plan: planIdentity(plan), trials: [{ id: 'g-rise', frame: frame.toString('hex') }],
  }, plan);
  const result = evaluateInvariants(plan, record.trials);
  assert.equal(result.status, 'failed');
  assert.ok(result.failures.length >= 2);
  const direct = verifyPayloadInvariants({
    markers: plan.markers,
    checks: plan.checks.map(({ id, algorithm, offset, width, endian, ranges }) =>
      ({ id, algorithm, offset, width, endian, ranges })),
  }, payload);
  assert.ok(direct.some(failure => failure.invariant === 'guard-word'));
});

test('markers alone can fail while every reading still fits, isolating flag duties from readings', () => {
  const plan = guardedPlan();
  const ids = ['g-zero', 'g-rise', 'g-check-low', 'g-check-high'];
  const base = guardedSynthetic(plan, ids);
  const trials = base.trials.map((trial, index) => {
    if (trial.id !== 'g-check-high') return { id: trial.id, frame: trial.frame };
    const payload = Buffer.from(trial.payload);
    payload[11] ^= 0xff; // 标识位在读数与校验覆盖区之外
    return { id: trial.id, frame: response(index + 1, payload).toString('hex') };
  });
  const record = validateRecord({
    schema: 1, device: base.identity.device, build: base.identity.build,
    plan: planIdentity(plan), trials,
  }, plan);
  const result = evaluateInvariants(plan, record.trials);
  assert.equal(result.status, 'failed');
  assert.deepEqual(result.failures.map(failure => failure.invariant), ['mark-13']);
});

test('validateInvariants rejects overlapping storage, self-covered ranges and duplicate identifiers', () => {
  const size = 16;
  assert.throws(() => validateInvariants({
    markers: [{ id: 'm', offset: 8, value: 1 }],
    checks: [{ id: 'c', algorithm: 'xor8', offset: 8, coverStart: 0, coverEnd: 8 }],
  }, size), /occupies bytes already used/);
  assert.throws(() => validateInvariants({
    checks: [{ id: 'c', algorithm: 'xor8', offset: 4, coverStart: 4, coverEnd: 6 }],
  }, size), /cannot store itself/);
  assert.throws(() => validateInvariants({
    markers: [{ id: 'same', offset: 1, value: 0 }, { id: 'same', offset: 2, value: 1 }],
  }, size), /duplicate invariant ID/);
  assert.throws(() => validateInvariants({
    checks: [{ id: 'r', algorithm: 'sum16', endian: 'be', offset: 4,
      ranges: [{ start: 0, end: 5 }, { start: 4, end: 8 }] }],
  }, size), /ranges overlap|contains its own storage/);
  const valid = validateInvariants({
    checks: [{ id: 'r', algorithm: 'sum16', endian: 'be', offset: 4,
      ranges: [{ start: 0, end: 4 }, { start: 6, end: 8 }] }],
  }, size);
  assert.equal(valid.checks[0].ranges.length, 2);
});
