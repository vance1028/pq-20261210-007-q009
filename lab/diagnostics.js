import { analyze } from '../inference/solve.js';
import { check } from '../protocol/rules.js';
import { ENCODINGS } from '../protocol/plan.js';
import { FRAME_MAX, HEADER_SIZE, readFrame } from '../protocol/wire.js';
import { bytesFromHex } from '../protocol/rules.js';
import { checksumRanges } from '../protocol/integrity.js';

function candidateSpan(candidate) {
  return { start: candidate.offset, end: candidate.offset + ENCODINGS[candidate.encoding].width };
}

// 诊断的第一部分：字段归属。同一字段的多个存活候选意味着读数位置尚未分清，
// 与某一不变量存储位置重合的候选必须等不变量和参考读数共同裁决。
function fieldAttribution(plan, result) {
  const storageOwner = invariantOwnership(plan);
  return plan.fields.map(field => {
    const domain = result.fields.find(item => item.id === field.id);
    const candidates = field.candidates.map(candidate => {
      const inLayouts = result.layouts.filter(layout => layout.some(
        member => member.field === field.id && member.candidate.id === candidate.id));
      const claimedBy = storageOwner
        .filter(entry => entry.field === field.id && entry.candidate === candidate.id)
        .map(entry => ({ invariant: entry.invariant, kind: entry.kind }));
      return {
        id: candidate.id,
        offset: candidate.offset,
        encoding: candidate.encoding,
        locallyFits: domain.surviving.includes(candidate.id),
        completeLayouts: inLayouts.length,
        occupiesInvariantStorage: claimedBy,
      };
    });
    return {
      field: field.id,
      unit: field.unit,
      status: domain.surviving.length === 1 && result.layouts.length === 1 ? 'reading-location-fixed'
        : domain.surviving.length === 0 ? 'no-viable-reading' : 'reading-location-contested',
      surviving: domain.surviving,
      candidates,
    };
  });
}

function invariantOwnership(plan) {
  const storage = [];
  for (const marker of plan.markers ?? []) {
    storage.push({ invariant: marker.id, kind: 'marker', start: marker.offset, end: marker.offset + 1 });
  }
  for (const item of plan.checks ?? []) {
    storage.push({ invariant: item.id, kind: 'check', start: item.offset, end: item.offset + item.width });
  }
  const overlaps = [];
  for (const field of plan.fields) {
    for (const candidate of field.candidates) {
      const span = candidateSpan(candidate);
      for (const owner of storage) {
        if (span.start < owner.end && owner.start < span.end) {
          overlaps.push({ field: field.id, candidate: candidate.id, invariant: owner.invariant, kind: owner.kind });
        }
      }
    }
  }
  return overlaps;
}

function recheckTrial(plan, trial) {
  const frame = readFrame(bytesFromHex(trial.frame, HEADER_SIZE + 4, FRAME_MAX, 'trial frame'));
  const payload = frame.payload;
  const markerResults = (plan.markers ?? []).map(marker => ({
    invariant: marker.id,
    pass: payload[marker.offset] === marker.value,
    actual: payload[marker.offset],
    expected: marker.value,
  }));
  const checkResults = (plan.checks ?? []).map(definition => {
    const expected = checksumRanges(definition.algorithm, payload, definition.ranges);
    const actual = definition.width === 1 ? payload.readUInt8(definition.offset) :
      payload[`readUInt${definition.width * 8}${definition.endian === 'le' ? 'LE' : 'BE'}`](definition.offset);
    return { invariant: definition.id, algorithm: definition.algorithm, pass: actual === expected, actual, expected };
  });
  const local = [...markerResults, ...checkResults];
  return {
    id: trial.id,
    role: trial.definition.role,
    sequence: frame.seq,
    transport: 'valid',
    localStatus: !local.length ? 'not-declared' : local.every(item => item.pass) ? 'verified' : 'failed',
    local,
  };
}

// 诊断的第二部分：逐试验载荷完整性，直接从原始帧重算，不依赖先前保存的判断。
function frameRecheck(plan, record) {
  const declared = Boolean(plan.markers?.length || plan.checks?.length);
  return { declared, trials: record.trials.map(trial => recheckTrial(plan, trial)) };
}

export function payloadDiagnostic(plan, record) {
  const result = analyze(plan, record);
  return {
    identity: record.identity,
    outcome: result.outcome,
    readingAttribution: fieldAttribution(plan, result),
    invariantStorage: invariantOwnership(plan),
    integrity: result.integrity,
    frameRecheck: frameRecheck(plan, record),
    issueBlocked: result.outcome !== 'qualified' ? result.outcome : false,
  };
}

// 对单个外部帧的独立复查：另一个工位只凭计划和原始帧即可复查字段归属与完整性，
// 传输帧有效但载荷本地性质不过的帧会被明确标为 failed，不能据此签发读法。
export function inspectFrame(plan, frameHex) {
  const frame = readFrame(bytesFromHex(frameHex, HEADER_SIZE + 4, FRAME_MAX, 'captured frame'));
  check(frame.payload.length === plan.payloadBytes, 'WIRE_HEADER',
    'frame payload length does not match the plan');
  const payload = frame.payload;
  const markerResults = (plan.markers ?? []).map(marker => ({
    invariant: marker.id,
    pass: payload[marker.offset] === marker.value,
    actual: payload[marker.offset],
    expected: marker.value,
  }));
  const checkResults = (plan.checks ?? []).map(definition => {
    const expected = checksumRanges(definition.algorithm, payload, definition.ranges);
    const actual = definition.width === 1 ? payload.readUInt8(definition.offset) :
      payload[`readUInt${definition.width * 8}${definition.endian === 'le' ? 'LE' : 'BE'}`](definition.offset);
    return { invariant: definition.id, pass: actual === expected, actual, expected };
  });
  const local = [...markerResults, ...checkResults];
  return {
    sequence: frame.seq,
    transport: 'valid',
    payload: payload.toString('hex'),
    localStatus: !local.length ? 'not-declared' : local.every(item => item.pass) ? 'verified' : 'failed',
    local,
  };
}
