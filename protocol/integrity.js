import { check, index, label, list, shape, unique } from './rules.js';
import { settingsKey } from './coverage.js';
import { ENCODINGS } from './plan.js';

export const MARKER_LIMIT = 8;
export const CHECK_LIMIT = 8;

// 16 位 FNV-1a 使用 FNV 参考实现公布的 16 位参数；32 位参数与传输帧校验相同。
// sum16 为模 65536 的字节求和，全零读数区下校验字为 0，适合演示常用零点设置。
export const CHECK_ALGORITHMS = {
  xor8: { width: 1, endian: null },
  sum16: { width: 2, endian: 'required' },
  fnv1a16: { width: 2, endian: 'required' },
  fnv1a32: { width: 4, endian: 'required' },
};

function xor8(bytes) {
  let value = 0;
  for (const byte of bytes) value ^= byte;
  return value >>> 0;
}

function sum16(bytes) {
  let value = 0;
  for (const byte of bytes) value = (value + byte) & 0xffff;
  return value >>> 0;
}

function fnv1a16(bytes) {
  let hash = 0x811c;
  for (const byte of bytes) hash = Math.imul(hash ^ byte, 0x0193) & 0xffff;
  return hash >>> 0;
}

function fnv1a32(bytes) {
  let hash = 2166136261;
  for (const byte of bytes) hash = Math.imul(hash ^ byte, 16777619) >>> 0;
  return hash >>> 0;
}

export function checksumBytes(algorithm, bytes) {
  switch (algorithm) {
    case 'xor8': return xor8(bytes);
    case 'sum16': return sum16(bytes);
    case 'fnv1a16': return fnv1a16(bytes);
    case 'fnv1a32': return fnv1a32(bytes);
    default: throw new Error(`unknown check algorithm ${algorithm}`);
  }
}

export function checksumRanges(algorithm, payload, ranges) {
  const chunks = ranges.map(range => payload.subarray(range.start, range.end));
  if (algorithm === 'xor8') {
    let value = 0;
    for (const chunk of chunks) for (const byte of chunk) value ^= byte;
    return value >>> 0;
  }
  if (algorithm === 'sum16') {
    let value = 0;
    for (const chunk of chunks) for (const byte of chunk) value = (value + byte) & 0xffff;
    return value >>> 0;
  }
  let value = algorithm === 'fnv1a16' ? 0x811c : 2166136261;
  const mask = algorithm === 'fnv1a16' ? 0xffff : 0xffffffff;
  const prime = algorithm === 'fnv1a16' ? 0x0193 : 16777619;
  for (const chunk of chunks) {
    for (const byte of chunk) value = Math.imul(value ^ byte, prime) & mask;
  }
  return value >>> 0;
}

function intervalsDisjoint(left, right) {
  return left.end <= right.start || right.end <= left.start;
}

function validateMarker(item, size, occupied) {
  shape(item, ['id', 'offset', 'value'], 'payload marker');
  label(item.id, 'marker ID');
  index(item.offset, 0, size - 1, 'marker offset');
  index(item.value, 0, 255, 'marker value');
  const cell = { start: item.offset, end: item.offset + 1, owner: item.id };
  for (const other of occupied) {
    check(intervalsDisjoint(cell, other), 'INVALID_PLAN',
      `marker ${item.id} occupies bytes already used by invariant ${other.owner}`);
  }
  occupied.push(cell);
  return { ...item };
}

function normalizeCheckShape(item) {
  const ranged = Object.hasOwn(item, 'ranges');
  const required = ['algorithm', 'id', 'offset', ...(ranged ? ['ranges'] : ['coverEnd', 'coverStart'])];
  // width 是 validateCheck 的规范化输出，重新校验已规范化对象时允许出现。
  const optional = ['width', ...(item.algorithm === 'xor8' ? [] : ['endian'])];
  const allowed = [...new Set([...required, ...optional])];
  const keys = Object.keys(item);
  check(required.every(key => Object.hasOwn(item, key)) &&
    keys.every(key => allowed.includes(key)),
    'INVALID_DOCUMENT', 'payload check has missing fields or extra fields');
  return ranged;
}

function validateCheck(item, size, occupied) {
  const ranged = normalizeCheckShape(item);
  label(item.id, 'check ID');
  check(Object.hasOwn(CHECK_ALGORITHMS, item.algorithm), 'INVALID_PLAN',
    `unsupported payload check algorithm ${item.algorithm}`);
  const { width, endian } = CHECK_ALGORITHMS[item.algorithm];
  if (endian === 'required') {
    check(item.endian === 'le' || item.endian === 'be', 'INVALID_PLAN',
      `check ${item.id} requires a le or be endian`);
  } else {
    check(item.endian === undefined, 'INVALID_PLAN', `check ${item.id} must not declare an endian`);
  }
  index(item.offset, 0, size - width, 'check offset');
  const storage = { start: item.offset, end: item.offset + width, owner: item.id };
  let ranges;
  if (ranged) {
    ranges = list(item.ranges, 1, 8, `check ${item.id} ranges`).map((range, at) => {
      const rangeKeys = Object.keys(range).sort();
      check(rangeKeys.length === 2 && rangeKeys[0] === 'end' && rangeKeys[1] === 'start',
        'INVALID_DOCUMENT', 'check range must declare start and end only');
      index(range.start, 0, size - 1, `check ${item.id} range ${at} start`);
      index(range.end, 1, size, `check ${item.id} range ${at} end`);
      check(range.start < range.end, 'INVALID_PLAN', `check ${item.id} range ${at} is empty`);
      check(intervalsDisjoint(storage, range), 'INVALID_PLAN',
        `check ${item.id} range ${at} contains its own storage`);
      return { start: range.start, end: range.end };
    }).sort((a, b) => a.start - b.start || a.end - b.end);
    for (let at = 1; at < ranges.length; at += 1) {
      check(intervalsDisjoint(ranges[at - 1], ranges[at]), 'INVALID_PLAN',
        `check ${item.id} ranges overlap`);
    }
  } else {
    index(item.coverStart, 0, size - 1, 'check cover start');
    index(item.coverEnd, 1, size, 'check cover end');
    check(item.coverStart < item.coverEnd, 'INVALID_PLAN', `check ${item.id} covers an empty range`);
    const covered = { start: item.coverStart, end: item.coverEnd };
    check(intervalsDisjoint(storage, covered), 'INVALID_PLAN',
      `check ${item.id} cannot store itself inside its covered range`);
    ranges = [covered];
  }
  for (const other of occupied) {
    check(intervalsDisjoint(storage, other), 'INVALID_PLAN',
      `check ${item.id} occupies bytes already used by invariant ${other.owner}`);
  }
  occupied.push(storage);
  // 规范化输出只保留统一的 ranges 形态与推导宽度，去掉输入形态差异，保证可往返。
  return {
    algorithm: item.algorithm, id: item.id, offset: item.offset,
    ...(item.endian === undefined ? {} : { endian: item.endian }), width, ranges,
  };
}

export function validateInvariants(document, size) {
  const occupied = [];
  const markers = list(document.markers ?? [], 0, MARKER_LIMIT, 'payload markers')
    .map(item => validateMarker(item, size, occupied));
  const checks = list(document.checks ?? [], 0, CHECK_LIMIT, 'payload checks')
    .map(item => validateCheck(item, size, occupied));
  unique([...markers, ...checks], item => item.id, 'invariant ID');
  return { markers: markers.sort(sortById), checks: checks.sort(sortById) };
}

const sortById = (a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0;

function storedCheckValue(payload, definition) {
  const { offset, width, endian } = definition;
  if (width === 1) return payload.readUInt8(offset);
  if (width === 2) return payload[`readUInt16${endian === 'le' ? 'LE' : 'BE'}`](offset);
  return payload[`readUInt32${endian === 'le' ? 'LE' : 'BE'}`](offset);
}

function distinctSettings(trials, role) {
  const settings = new Set();
  for (const trial of trials) {
    const probe = trial.definition;
    if ((probe.role === 'verify') !== (role === 'verify')) continue;
    settings.add(settingsKey(probe));
  }
  return settings.size;
}

function evaluateMarker(marker, trials, minimum) {
  const verdicts = [];
  const failures = [];
  for (const trial of trials) {
    const actual = trial.payload[marker.offset];
    const pass = actual === marker.value;
    verdicts.push({ trial: trial.id, role: trial.definition.role, pass, actual, expected: marker.value });
    if (!pass) failures.push({ kind: 'marker', invariant: marker.id, trial: trial.id, expected: marker.value, actual });
  }
  const fit = distinctSettings(trials, 'fit');
  const verify = distinctSettings(trials, 'verify');
  return {
    kind: 'marker',
    id: marker.id,
    offset: marker.offset,
    value: marker.value,
    storage: { start: marker.offset, end: marker.offset + 1 },
    covers: [],
    fitSettings: fit,
    verifySettings: verify,
    verdicts,
    failures,
    shortages: shortageEntries('marker', marker.id, fit, verify, minimum),
  };
}

function evaluateCheck(definition, trials, minimum) {
  const verdicts = [];
  const failures = [];
  for (const trial of trials) {
    const expected = checksumRanges(definition.algorithm, trial.payload, definition.ranges);
    const actual = storedCheckValue(trial.payload, definition);
    const pass = actual === expected;
    verdicts.push({ trial: trial.id, role: trial.definition.role, pass, actual, expected });
    if (!pass) failures.push({ kind: 'check', invariant: definition.id, trial: trial.id, expected, actual });
  }
  const fit = distinctSettings(trials, 'fit');
  const verify = distinctSettings(trials, 'verify');
  return {
    kind: 'check',
    id: definition.id,
    algorithm: definition.algorithm,
    coverStart: definition.ranges[0].start,
    coverEnd: definition.ranges[definition.ranges.length - 1].end,
    ranges: definition.ranges,
    offset: definition.offset,
    width: definition.width,
    endian: definition.endian ?? null,
    storage: { start: definition.offset, end: definition.offset + definition.width },
    covers: definition.ranges,
    fitSettings: fit,
    verifySettings: verify,
    verdicts,
    failures,
    shortages: shortageEntries('check', definition.id, fit, verify, minimum),
  };
}

function shortageEntries(kind, invariant, fit, verify, minimum) {
  const entries = [];
  if (fit < minimum.fit) entries.push({ kind, invariant, role: 'fit', observed: fit, need: minimum.fit });
  if (verify < minimum.verify) entries.push({ kind, invariant, role: 'verify', observed: verify, need: minimum.verify });
  return entries;
}

function buildByteMap(plan, markers, checks) {
  const roles = Array.from({ length: plan.payloadBytes }, () => new Set());
  function tag(start, end, name) {
    for (let offset = start; offset < end; offset += 1) roles[offset].add(name);
  }
  for (const field of plan.fields) {
    for (const candidate of field.candidates) {
      const width = ENCODINGS[candidate.encoding].width;
      tag(candidate.offset, candidate.offset + width, `candidate:${field.id}`);
    }
  }
  for (const marker of markers) tag(marker.offset, marker.offset + 1, `marker:${marker.id}`);
  for (const definition of checks) {
    for (const range of definition.ranges) tag(range.start, range.end, `check-covered:${definition.id}`);
    tag(definition.offset, definition.offset + definition.width, `check-storage:${definition.id}`);
  }
  return roles.map((entry, offset) => ({ offset, roles: [...entry].sort() }));
}

export function evaluateInvariants(plan, trials) {
  const markers = plan.markers ?? [];
  const checks = plan.checks ?? [];
  if (!markers.length && !checks.length) {
    return { declared: false, status: 'not-declared', markers: [], checks: [], failures: [], shortages: [], byteMap: [] };
  }
  const markerReports = markers.map(marker => evaluateMarker(marker, trials, plan.minimum));
  const checkReports = checks.map(definition => evaluateCheck(definition, trials, plan.minimum));
  const failures = [...markerReports, ...checkReports].flatMap(report => report.failures);
  const shortages = [...markerReports, ...checkReports].flatMap(report => report.shortages);
  const status = failures.length ? 'failed' : shortages.length ? 'unproven' : 'proven';
  return {
    declared: true,
    status,
    markers: markerReports,
    checks: checkReports,
    failures,
    shortages,
    byteMap: buildByteMap(plan, markers, checks),
  };
}

// 读卡路径：卡片自带不变量定义，不依赖原计划即可复核任意载荷。
export function verifyPayloadInvariants(declarations, payload) {
  const failures = [];
  for (const marker of declarations.markers ?? []) {
    const actual = payload[marker.offset];
    if (actual !== marker.value) {
      failures.push({ kind: 'marker', invariant: marker.id, expected: marker.value, actual });
    }
  }
  for (const definition of declarations.checks ?? []) {
    const ranges = definition.ranges ?? [{ start: definition.coverStart, end: definition.coverEnd }];
    const expected = checksumRanges(definition.algorithm, payload, ranges);
    const actual = storedCheckValue(payload, definition);
    if (actual !== expected) failures.push({ kind: 'check', invariant: definition.id, expected, actual });
  }
  return failures;
}
