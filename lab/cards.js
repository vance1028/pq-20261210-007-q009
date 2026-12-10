import { analyze } from '../inference/solve.js';
import { interpreted } from '../inference/encoding.js';
import { check, digest, fingerprint, label, shape, shapeAllowing } from '../protocol/rules.js';
import { payloadHex } from '../protocol/plan.js';
import { FRAME_MAX, HEADER_SIZE, readFrame } from '../protocol/wire.js';
import { bytesFromHex } from '../protocol/rules.js';
import { verifyPayloadInvariants } from '../protocol/integrity.js';

export const CARD_LIMIT = 24 * 1024;

function invariantDeclarations(plan) {
  if (!(plan.markers?.length || plan.checks?.length)) return null;
  return {
    markers: plan.markers.map(({ id, offset, value }) => ({ id, offset, value })),
    checks: plan.checks.map(definition => ({
      id: definition.id, algorithm: definition.algorithm, offset: definition.offset,
      width: definition.width, endian: definition.endian ?? null, ranges: definition.ranges,
    })),
  };
}

function material(plan, record, materials, layout) {
  const invariants = invariantDeclarations(plan);
  return {
    schema: 1,
    ...record.identity,
    payloadBytes: plan.payloadBytes,
    materials,
    trials: record.trials.map(trial => ({
      id: trial.id,
      role: trial.definition.role,
      witness: fingerprint(trial.frames),
    })),
    fields: layout.map(({ field, candidate }) => ({
      field,
      unit: plan.fields.find(item => item.id === field).unit,
      candidate,
    })),
    ...(invariants ? { invariants } : {}),
  };
}

export function certify(plan, record, materials) {
  const evidence = analyze(plan, record);
  if (evidence.outcome !== 'qualified') {
    return { issued: false, outcome: evidence.outcome, search: evidence.search,
      shortages: evidence.shortages, validation: evidence.validation };
  }
  const data = material(plan, record, materials, evidence.layouts[0]);
  return { issued: true, card: { ...data, id: fingerprint(data) } };
}

export function cardMaterials(document) {
  const required = ['schema', 'device', 'build', 'plan', 'payloadBytes', 'materials', 'trials', 'fields', 'id'];
  const allowed = [...required, 'invariants'];
  shapeAllowing(document, required, allowed, 'reading card');
  check(document.schema === 1, 'INVALID_CARD', 'unsupported card schema');
  label(document.device, 'card device');
  digest(document.id, 'card identity');
  digest(document.plan, 'card plan');
  digest(document.build, 'card build');
  check(Array.isArray(document.materials) && document.materials.length > 0 &&
    document.materials.length <= 32, 'INVALID_CARD', 'reading card has an invalid material index');
  if (document.invariants !== undefined) validateCardInvariants(document.invariants);
  return document.materials.map(id => digest(id, 'card material'));
}

function validateCardInvariants(declarations) {
  shape(declarations, ['markers', 'checks'], 'card invariants');
  check(Array.isArray(declarations.markers) && Array.isArray(declarations.checks),
    'INVALID_CARD', 'card invariants must list markers and checks');
  const ids = new Set();
  for (const marker of declarations.markers) {
    shape(marker, ['id', 'offset', 'value'], 'card marker');
    check(ids.has(marker.id) === false, 'INVALID_CARD', `duplicate invariant ${marker.id}`);
    ids.add(marker.id);
  }
  for (const definition of declarations.checks) {
    shape(definition, ['id', 'algorithm', 'offset', 'width', 'endian', 'ranges'], 'card check');
    check(ids.has(definition.id) === false, 'INVALID_CARD', `duplicate invariant ${definition.id}`);
    ids.add(definition.id);
    check(Array.isArray(definition.ranges) && definition.ranges.length > 0, 'INVALID_CARD',
      `card check ${definition.id} has no covered ranges`);
  }
}

export function verifyCard(document, expected) {
  check(expected.issued && fingerprint(document) === fingerprint(expected.card),
    'CARD_MISMATCH', 'card is not supported by the addressed calibration evidence');
  return expected.card;
}

export function translate(plan, card, raw) {
  const payload = payloadHex(raw, plan);
  enforcePayloadIntegrity(card, payload);
  return {
    card: card.id,
    device: card.device,
    build: card.build,
    payloadIntegrity: integrityVerdict(card),
    values: card.fields.map(({ field, unit, candidate }) => ({
      field,
      unit,
      ...interpreted(payload, candidate),
    })),
  };
}

export function translateFrame(plan, card, input, expectedBuild) {
  digest(expectedBuild, 'observed build identity');
  check(expectedBuild === card.build, 'CARD_MISMATCH',
    'observed frame belongs to a different instrument build');
  const frame = readFrame(bytesFromHex(input, HEADER_SIZE + 4, FRAME_MAX, 'captured frame'));
  return {
    sequence: frame.seq,
    ...translate(plan, card, frame.payload.toString('hex')),
  };
}

function integrityVerdict(card) {
  if (!card.invariants) return { declared: false, status: 'not-declared', failures: [] };
  return { declared: true, status: 'verified', failures: [] };
}

export function enforcePayloadIntegrity(card, payload) {
  if (!card.invariants) return;
  const failures = verifyPayloadInvariants(card.invariants, payload);
  check(!failures.length, 'PAYLOAD_INTEGRITY',
    `payload failed local invariants [${failures.map(item => item.invariant).join(',')}]`);
}

function semanticFields(before, after) {
  const later = new Map(after.fields.map(field => [field.field, field]));
  const earlier = new Map(before.fields.map(field => [field.field, field]));
  const results = [];
  for (const name of [...new Set([...earlier.keys(), ...later.keys()])].sort()) {
    const a = earlier.get(name);
    const b = later.get(name);
    if (!a || !b) {
      results.push({ field: name, kind: a ? 'unavailable-on-candidate' : 'new-field' });
      continue;
    }
    if (a.unit !== b.unit) {
      results.push({ field: name, kind: 'different-units', before: a.unit, after: b.unit });
      continue;
    }
    const { id: ignoreA, ...before } = a.candidate;
    const { id: ignoreB, ...after } = b.candidate;
    const kind = fingerprint(before) === fingerprint(after) ? 'same-reading-rule' : 'reader-change';
    results.push({ field: name, kind, unit: a.unit, before, after });
  }
  return results;
}

export function compareCards(before, after) {
  check(before.device === after.device, 'CARD_MISMATCH', 'cards are for different instruments');
  const fields = semanticFields(before, after);
  const byteSizeChanges = before.payloadBytes !== after.payloadBytes;
  return {
    baseline: before.id,
    candidate: after.id,
    changedBuild: before.build !== after.build,
    byteSizeChanges,
    readerCompatible: !byteSizeChanges && fields.every(field => field.kind === 'same-reading-rule'),
    fields,
  };
}
