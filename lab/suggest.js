import { agrees, predict, rawValue } from '../inference/encoding.js';
import { ENCODINGS } from '../protocol/plan.js';
import { spendLimit } from './budget.js';
import { settingsKey } from '../protocol/coverage.js';

const PLANNING_BUDGET = 1200000;
const TOP_PROBES = 8;
const UNKNOWN = -1;

function prediction(layout, probe, size) {
  const bytes = new Int16Array(size).fill(UNKNOWN);
  for (const { field, candidate } of layout) {
    const reference = probe.reference[field];
    if (reference === null) continue;
    const expected = predict(reference, candidate);
    if (expected === null) return { representable: false, bytes };
    expected.forEach((byte, index) => { bytes[candidate.offset + index] = byte; });
  }
  return { representable: true, bytes };
}

function conflictsAtSharedByte(left, right) {
  if (!left.representable || !right.representable) return true;
  for (let index = 0; index < left.bytes.length; index += 1) {
    const a = left.bytes[index];
    const b = right.bytes[index];
    if (a !== UNKNOWN && b !== UNKNOWN && a !== b) return true;
  }
  return false;
}

// 候选位置互不重叠时，按 producer 布局预测的载荷中，rival 候选读取的字节若全部
// 已确定，就可以直接按 rival 的换算规则解码并与参考比较；解码值不等于参考意味着
// 真实载荷一旦出现就会淘汰 rival。rival 读取了 producer 未预测的字节时无法预判，
// 该对布局不计入鉴别（保守处理，相同设置的重测因此不会被误判）。
function rivalRejectedByPayload(rivalLayout, probe, predictedBytes) {
  const fixed = Buffer.alloc(predictedBytes.length);
  for (let index = 0; index < predictedBytes.length; index += 1) {
    fixed[index] = predictedBytes[index] === UNKNOWN ? 0 : predictedBytes[index];
  }
  for (const { field, candidate } of rivalLayout) {
    const reference = probe.reference[field];
    if (reference === null) continue;
    const width = ENCODINGS[candidate.encoding].width;
    for (let index = 0; index < width; index += 1) {
      if (predictedBytes[candidate.offset + index] === UNKNOWN) return false;
    }
    if (!agrees(rawValue(fixed, candidate), candidate, reference)) return true;
  }
  return false;
}

// 收集所有已声明不变量的存储字节区间。读数候选若完全落在这些区间内，其位置归属
// 就是本地一致性内容而非读数；任何真实载荷都能用不变量复核否决这种布局。
function invariantStorageRanges(plan) {
  const ranges = [];
  for (const marker of plan.markers ?? []) {
    ranges.push({ start: marker.offset, end: marker.offset + 1, invariant: marker.id });
  }
  for (const check of plan.checks ?? []) {
    ranges.push({ start: check.offset, end: check.offset + check.width, invariant: check.id });
  }
  return ranges;
}

function candidateOccupiesInvariant(candidate, storageRanges) {
  const width = ENCODINGS[candidate.encoding].width;
  const start = candidate.offset;
  const end = candidate.offset + width;
  return storageRanges.some(range => start >= range.start && end <= range.end);
}

// 结构性判别：两个布局中若恰有一个把某字段放进了不变量存储位置，那么任意一次
// 能复核该不变量的新设置试验都会淘汰它，无需依赖具体参考预测。
function structurallyRejectedPairs(layouts, storageRanges) {
  const pairs = new Set();
  for (let i = 0; i < layouts.length; i += 1) {
    for (let j = i + 1; j < layouts.length; j += 1) {
      const tainted = layouts.map(layout => layout.some(({ candidate }) =>
        candidateOccupiesInvariant(candidate, storageRanges)));
      if (tainted[i] !== tainted[j]) pairs.add(`${i}:${j}`);
    }
  }
  return pairs;
}

function split(layouts, probe, size, storageRanges, structuralPairs) {
  const guesses = layouts.map(layout => prediction(layout, probe, size));
  const neighbors = guesses.map(item => Number(item.representable));
  let positionalPairs = 0;
  let incompatiblePairs = 0;
  let structuralHits = 0;
  let rejectedByReference = 0;
  for (const guess of guesses) {
    if (!guess.representable) rejectedByReference += 1;
  }
  for (let i = 0; i < guesses.length; i += 1) {
    for (let j = i + 1; j < guesses.length; j += 1) {
      if (structuralPairs.has(`${i}:${j}`)) {
        structuralHits += 1;
        incompatiblePairs += 1;
        continue;
      }
      const sharedConflict = conflictsAtSharedByte(guesses[i], guesses[j]);
      if (sharedConflict) {
        positionalPairs += 1;
        incompatiblePairs += 1;
        continue;
      }
      const crossReject = guesses[i].representable && guesses[j].representable &&
        (rivalRejectedByPayload(layouts[j], probe, guesses[i].bytes) ||
          rivalRejectedByPayload(layouts[i], probe, guesses[j].bytes));
      if (crossReject) incompatiblePairs += 1;
      else {
        neighbors[i] += 1;
        neighbors[j] += 1;
      }
    }
  }
  return {
    worstRemaining: Math.max(...neighbors),
    incompatiblePairs,
    positionalPairs,
    structuralHits,
    rejectedByReference,
  };
}

function compare(a, b) {
  return a.worstRemaining - b.worstRemaining || b.positionalPairs - a.positionalPairs ||
    b.structuralHits - a.structuralHits ||
    b.incompatiblePairs - a.incompatiblePairs ||
    Number(a.observedSetting ?? false) - Number(b.observedSetting ?? false) ||
    a.cost - b.cost || (a.probe < b.probe ? -1 : a.probe > b.probe ? 1 : 0);
}

function shortageOptions(result, probes) {
  return probes.map(probe => ({
    probe: probe.id,
    role: probe.role,
    cost: probe.cost,
    covers: result.shortages.filter(item => {
      if (item.kind === 'invariant') {
        return (probe.role === item.role || (probe.role === 'offer' && item.role === 'fit'));
      }
      return probe.reference[item.field] !== null &&
        (probe.role === item.role || (probe.role === 'offer' && item.role === 'fit')) &&
        (item.role === 'verify' ||
          !(result.referenceGroups[item.field] ?? []).some(group => group.settings === settingsKey(probe)));
    }).map(item => item.kind === 'invariant'
      ? { kind: 'invariant', invariant: item.invariant, role: item.role }
      : { kind: 'field', field: item.field, role: item.role }),
  })).filter(probe => probe.covers.length)
    .sort((a, b) => b.covers.length - a.covers.length || a.cost - b.cost ||
      (a.probe < b.probe ? -1 : a.probe > b.probe ? 1 : 0));
}

export function recommend(plan, result) {
  const { available: remaining, reserve, forFit } = spendLimit(plan, result);
  const tried = new Set(result.includedProbes.map(entry => entry.id));
  const unused = plan.probes.filter(probe => !tried.has(probe.id) && probe.cost <= remaining);
  const common = { remaining, reserve, forFit, candidates: result.search.layoutCount };
  if (result.outcome === 'search-limited' || result.outcome === 'inconsistent' ||
    result.outcome === 'verification-failed' || result.outcome === 'integrity-failed') {
    return { ...common, reason: result.outcome, probes: [] };
  }
  if (result.outcome === 'qualified') return { ...common, reason: 'already-qualified', probes: [] };

  // 多个完整布局仍在竞争时，先推荐能分清读数位置的判别试验；
  // 判别试验同时也会为载荷不变量和字段覆盖积累新设置的证据。
  let discriminators = [];
  if (result.layouts.length > 1) {
    if (reserve.minimum === null) return { ...common, reason: 'verification-budget-unresolved', probes: [] };
    const storageRanges = invariantStorageRanges(plan);
    const structuralPairs = structurallyRejectedPairs(result.layouts, storageRanges);
    const offers = unused.filter(probe => probe.role !== 'verify' && probe.cost <= forFit);
    const pairs = result.layouts.length * (result.layouts.length - 1) / 2;
    if (offers.length * pairs > PLANNING_BUDGET) {
      return { ...common, reason: 'planning-limited', probes: [], pairEvaluations: offers.length * pairs };
    }
    discriminators = offers.map(probe => {
      const observedSetting = result.referenceGroups &&
        Object.values(result.referenceGroups).some(groups =>
          groups.some(group => group.settings === settingsKey(probe)));
      return {
        probe: probe.id,
        role: probe.role,
        cost: probe.cost,
        observedSetting: Boolean(observedSetting),
        ...split(result.layouts, probe, plan.payloadBytes, storageRanges, structuralPairs),
      };
    }).filter(probe => probe.incompatiblePairs > 0)
      .sort(compare);
    if (discriminators.length) {
      return { ...common, reason: 'distinguish-layouts', probes: discriminators.slice(0, TOP_PROBES) };
    }
  }

  const choices = shortageOptions(result, unused.filter(probe => probe.role === 'verify' || probe.cost <= forFit))
    .slice(0, TOP_PROBES);
  if (choices.length) {
    const invariantShortage = result.shortages.some(item => item.kind === 'invariant');
    // 布局仍在竞争但没有可负担的判别试验时，只有声明了载荷不变量、确实需要补
    // 独立设置来复核本地性质，才回退为补证据建议；否则保持旧的判别器语义。
    if (result.layouts.length > 1 && !invariantShortage) {
      return { ...common, reason: 'no-affordable-discriminator', probes: [] };
    }
    const reason = result.layouts.length > 1
      ? 'fill-invariant-evidence'
      : invariantShortage ? 'fill-invariant-evidence' : 'fill-evidence';
    return { ...common, reason, probes: choices };
  }
  return { ...common, reason: 'no-affordable-discriminator', probes: [] };
}
