import { execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checksumBytes, checksumRanges } from '../protocol/integrity.js';
import { response } from '../protocol/wire.js';
import { planIdentity, validatePlan } from '../protocol/plan.js';
import { validateRecord } from '../protocol/trials.js';
import { candidate, probe } from './bench.js';

const source = fileURLToPath(new URL('native/guarded.c', import.meta.url));

export function compileGuarded(directory) {
  const binary = join(directory, 'guarded-source');
  execFileSync('clang', ['-O2', '-std=c17', '-Wall', '-Wextra', '-Werror', source, '-o', binary],
    { timeout: 10000 });
  return binary;
}

// 偏移 4 的候选伪装成第二个水位位置：零点与真实水位同值，参考拟合在 rise 上把它排除。
export function guardedPlan(options = {}) {
  const raw = {
    schema: 1,
    id: 'guarded-register',
    payloadBytes: 16,
    maxCost: 20,
    minimum: { fit: 2, verify: 2 },
    fields: [
      { id: 'level', unit: 'mm', candidates: [
        candidate('level-real', 0, 'i16le'),
        candidate('level-guard-word', 4, 'i16be'),
      ] },
      { id: 'temperature', unit: 'degc', candidates: [
        candidate('temperature-real', 2, 'i16be', 1, 10),
      ] },
      { id: 'conductance', unit: 'us', candidates: [
        candidate('conductance-real', 6, 'u16le'),
      ] },
    ],
    markers: [
      { id: 'mark-13', offset: 11, value: 0x13 },
      { id: 'mark-29', offset: 12, value: 0x29 },
    ],
    checks: [
      // 偏移 4 的本地一致性字：覆盖读数区中除自身存储外的全部字节。
      // 它在零点设置下与水位读数同为 0，因此两个水位候选在零点无法区分。
      { id: 'guard-word', algorithm: 'sum16', endian: 'be', offset: 4,
        ranges: [{ start: 0, end: 4 }, { start: 6, end: 8 }] },
      { id: 'xor-cover', algorithm: 'xor8', offset: 8, coverStart: 0, coverEnd: 8 },
      { id: 'fnv-cover', algorithm: 'fnv1a16', endian: 'le', offset: 9, coverStart: 0, coverEnd: 8 },
    ],
    probes: [
      probe('g-zero', 'fit', 1, 0, 0, 0),
      probe('g-rise', 'fit', 2, 320, -12, 410),
      probe('g-repeat-zero', 'offer', 1, 0, 0, 0),
      probe('g-negative', 'offer', 2, -240, -8, 900),
      probe('g-high', 'offer', 4, 780, 44, 1500),
      probe('g-check-low', 'verify', 2, -170, -20, 260),
      probe('g-check-high', 'verify', 3, 560, 31, 1250),
    ],
    ...options,
  };
  return validatePlan(raw);
}

export function guardedPayloadFor({ level, temperature, conductance }) {
  const payload = Buffer.alloc(16);
  payload.writeInt16LE(level, 0);
  payload.writeInt16BE(temperature * 10, 2);
  payload.writeUInt16LE(conductance, 6);
  // 本地一致性字：读数区（0..3、6..7）的模 65536 字节和，大端存放。
  payload.writeUInt16BE(checksumRanges('sum16', payload,
    [{ start: 0, end: 4 }, { start: 6, end: 8 }]), 4);
  payload[8] = checksumBytes('xor8', payload.subarray(0, 8));
  payload.writeUInt16LE(checksumBytes('fnv1a16', payload.subarray(0, 8)), 9);
  payload[11] = 0x13;
  payload[12] = 0x29;
  return payload;
}

export function guardedRecord(plan, trials, { device = 'guarded-01', build = 'c'.repeat(64) } = {}) {
  return {
    schema: 1,
    device,
    build,
    plan: planIdentity(plan),
    trials: trials.map(([id, payload], index) => ({ id, frame: response(index + 1, payload).toString('hex') })),
  };
}

export function guardedSynthetic(plan, trialIds, alternatives = {}, identity = {}) {
  const found = new Map(plan.probes.map(item => [item.id, item]));
  const trials = trialIds.map(id =>
    [id, alternatives[id] ?? guardedPayloadFor(found.get(id).settings)]);
  return validateRecord(guardedRecord(plan, trials, identity), plan);
}
