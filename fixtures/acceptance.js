import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileBench, fit, held, makePlan } from './bench.js';
import { compileGuarded, guardedPlan, guardedPayloadFor } from './guarded.js';
import { response } from '../protocol/wire.js';

const directory = await mkdtemp(join(tmpdir(), 'flowglass-demo-'));
try {
  const [first, second] = compileBench(directory);
  const cli = fileURLToPath(new URL('../cli/main.js', import.meta.url));
  const plan = makePlan();
  const planFile = join(directory, 'plan.json');
  await writeFile(planFile, JSON.stringify(plan));
  const local = join(directory, 'archive');
  const remote = join(directory, 'other-workbench');
  function cliAt(location, ...args) {
    return JSON.parse(execFileSync(process.execPath, [cli, '--archive', location, ...args],
      { timeout: 8500, encoding: 'utf8' }));
  }
  const call = (...args) => cliAt(local, ...args);
  async function gather(binary, probeIds) {
    const acquired = call('acquire-trusted', binary, 'intake-02', planFile, ...probeIds);
    const file = join(directory, acquired.identity + '.json');
    await writeFile(file, JSON.stringify(acquired.document));
    return call('submit', planFile, file);
  }
  const narrow = await gather(first, ['zero']);
  const ambiguous = call('analyze', narrow.id);
  assert.equal(ambiguous.outcome, 'ambiguous');
  assert.equal(call('issue', narrow.id).issued, false);
  const suggested = call('suggest', narrow.id);
  assert.equal(suggested.reason, 'distinguish-layouts');
  assert.ok(suggested.probes.some(probe => probe.probe === 'rise'));
  const trained = await gather(first, [suggested.probes[0].probe]);
  const checked = await gather(first, held);
  const afterFit = call('analyze', narrow.id, trained.id);
  assert.equal(afterFit.outcome, 'more-evidence');
  const approved = call('issue', narrow.id, trained.id, checked.id);
  assert.equal(approved.issued, true);
  const baseTrial = call('trial', checked.id, 'check-low');
  const reading = call('read', approved.saved, baseTrial.payload);
  assert.deepEqual(reading.values.map(item => [item.field, item.numerator]), [
    ['conductance', '312'], ['level', '-55'], ['temperature', '-18'],
  ]);
  const secondCapture = await gather(second, [...fit, ...held]);
  const other = call('issue', secondCapture.id);
  assert.equal(other.issued, true);
  const diff = call('compare', approved.saved, other.saved);
  assert.equal(diff.changedBuild, true);
  assert.equal(diff.readerCompatible, false);
  assert.equal(diff.fields.filter(item => item.kind === 'reader-change').length, 3);
  const secondTrial = call('trial', secondCapture.id, 'check-low');
  assert.notEqual(secondTrial.payload, baseTrial.payload);
  assert.deepEqual(call('read', other.saved, secondTrial.payload).values.map(item => item.numerator),
    reading.values.map(item => item.numerator));
  const transfer = call('export', approved.saved);
  const packageFile = join(directory, 'portable.json');
  await writeFile(packageFile, JSON.stringify(transfer));
  const imported = cliAt(remote, 'import', packageFile);
  assert.equal(imported.card, approved.saved);
  assert.deepEqual(cliAt(remote, 'read', imported.card, baseTrial.payload), reading);

  // 载荷内一致性诊断：旧巡检记录在传输帧之外还携带本地校验字与标识位。
  const guardedBinary = compileGuarded(directory);
  const guarded = guardedPlan();
  const guardedPlanFile = join(directory, 'guarded-plan.json');
  await writeFile(guardedPlanFile, JSON.stringify(guarded));
  async function gatherGuarded(probeIds) {
    const acquired = call('acquire-trusted', guardedBinary, 'guarded-01', guardedPlanFile, ...probeIds);
    const file = join(directory, acquired.identity + '.json');
    await writeFile(file, JSON.stringify(acquired.document));
    return call('submit', guardedPlanFile, file);
  }
  const guardedZero = await gatherGuarded(['g-zero']);
  const zeroDiagnostic = call('integrity', guardedZero.id);
  assert.equal(zeroDiagnostic.outcome, 'ambiguous');
  const contested = zeroDiagnostic.readingAttribution.find(item => item.field === 'level');
  assert.equal(contested.status, 'reading-location-contested');
  assert.deepEqual(
    contested.candidates.find(item => item.id === 'level-guard-word').occupiesInvariantStorage,
    [{ invariant: 'guard-word', kind: 'check' }]);
  const guardedSuggestion = call('suggest', guardedZero.id);
  assert.equal(guardedSuggestion.reason, 'distinguish-layouts');
  assert.ok(guardedSuggestion.probes[0].probe !== 'g-repeat-zero');

  const guardedFit = await gatherGuarded(['g-rise']);
  const guardedChecks = await gatherGuarded(['g-check-low', 'g-check-high']);
  const guardedCard = call('issue', guardedZero.id, guardedFit.id, guardedChecks.id);
  assert.equal(guardedCard.issued, true);
  const guardedTrial = call('trial', guardedChecks.id, 'g-check-low');
  const guardedReading = call('read', guardedCard.saved, guardedTrial.payload);
  assert.equal(guardedReading.payloadIntegrity.status, 'verified');
  assert.equal(guardedReading.values.find(item => item.field === 'level').numerator, '-170');

  // 只确认传输有效、无法复核载荷的来件不得用于签发读法。
  const spoiled = Buffer.from(guardedTrial.payload, 'hex');
  spoiled[0] ^= 1;
  const reFramed = response(guardedTrial.sequence, spoiled).toString('hex');
  const frameVerdict = call('inspect-frame', guardedChecks.id, reFramed);
  assert.equal(frameVerdict.transport, 'valid');
  assert.equal(frameVerdict.localStatus, 'failed');
  assert.throws(() => call('read', guardedCard.saved, spoiled.toString('hex')), /PAYLOAD_INTEGRITY/);
  // 合成载荷与原生台架在同一设置下逐字节一致。
  const nativePayload = guardedTrial.payload;
  assert.equal(guardedPayloadFor(guarded.probes.find(p => p.id === 'g-check-low').settings).toString('hex'),
    nativePayload);

  console.log(JSON.stringify({
    outcomes: [ambiguous.outcome, afterFit.outcome, approved.issued && 'qualified'],
    originalLayouts: ambiguous.search.layoutCount,
    discriminator: suggested.probes[0].probe,
    leftBuild: approved.card.build, rightBuild: other.card.build,
    samePhysicalReferences: reading.values.map(item => [item.field, item.numerator]),
    differentPayloads: [baseTrial.payload, secondTrial.payload],
    readerCompatible: diff.readerCompatible,
    portableCardVerified: imported.card === approved.saved,
    guardedReadingLocation: ['level-real', 'guard-word-is-check-storage'],
    guardedPayloadRecheck: frameVerdict.localStatus,
  }, null, 2));
} finally {
  await rm(directory, { recursive: true, force: true });
}
