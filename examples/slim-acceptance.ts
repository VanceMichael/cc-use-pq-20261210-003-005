import assert from 'node:assert/strict';
import { buildSlimScenario } from './slimScenario.js';
import { openWitness } from '../src/storage/witness.js';
import {
  encodeSlim,
  openSlimWitness,
  parseSlim,
  type ParsedSlimDocument,
} from '../src/storage/slim.js';
import { fingerprint, sum, WireFault } from '../src/wire/bytes.js';
import { decodeEvent } from '../src/wire/event.js';

function resign(raw: Buffer): Buffer {
  const copy = Buffer.from(raw);
  sum(copy.subarray(0, -32)).copy(copy, copy.length - 32);
  return copy;
}

function failureKind(fn: () => unknown): string {
  try {
    fn();
  } catch (error) {
    if (error instanceof WireFault) {
      return `${error.kind}: ${error.message}`;
    }
    return `non-wire: ${error instanceof Error ? error.message : String(error)}`;
  }
  return 'UNEXPECTED-ACCEPT';
}

const scenario = buildSlimScenario();
const { slim, anchor, fullWitness, items, verified } = scenario;

// --- 1. The headline byte budget with thirty unrelated incoming objects. ---
const byteComparison = {
  unrelatedItems: items.length,
  fullWitnessBytes: fullWitness.length,
  slimCredentialBytes: slim.length,
  anchorBytes: anchor.length,
  savedBytes: fullWitness.length - slim.length,
  ratio: Number((slim.length / fullWitness.length).toFixed(3)),
  slimSmaller: slim.length < fullWitness.length,
};
assert.ok(byteComparison.slimSmaller, `slim ${slim.length} is not smaller than full witness ${fullWitness.length}`);
assert.equal(items.length, 30);

// --- 2. No unrelated description or inventory detail reaches the receiver. ---
const leaked: string[] = [];
for (const entry of items) {
  if (slim.includes(entry.token)) {
    leaked.push(entry.token.toString('utf8'));
  }
  if (slim.includes(Buffer.from(entry.mark, 'utf8'))) {
    leaked.push(entry.mark);
  }
  if (slim.includes(Buffer.from(entry.item, 'utf8'))) {
    leaked.push(entry.item);
  }
  if (slim.includes(Buffer.from(entry.id, 'utf8'))) {
    leaked.push(entry.id);
  }
}
assert.deepEqual(leaked, []);
// Sanity: the legacy full credential really does carry the unrelated records.
assert.ok(fullWitness.includes(items[0]!.token), 'full witness should embed unrelated originals');

// --- 3. The valid credential verifies against the pre-confirmed anchor and
//      reproduces the unique eligible target plus the full candidate scope. ---
assert.equal(verified.verified, true);
assert.equal(verified.anchored, true);
assert.equal(verified.target.pickup, 'take-pouch');
assert.equal(verified.target.counter, 'gallery');
assert.equal(verified.target.seal, 'seal-f');
assert.equal(verified.scope.result, 'ready');
assert.equal(verified.scope.item, 'pouch');
assert.deepEqual(verified.scope.candidates.map(candidate => candidate.item), scenario.candidateItems);
assert.deepEqual(
  verified.scope.candidates.map(candidate => [candidate.item, candidate.matchingMarks, candidate.qualifies, candidate.hold]),
  [
    ['near-absent', 2, false, 'absence'],
    ['near-mark', 1, false, 'none'],
    ['near-transit', 2, false, 'in-transit'],
    ['pouch', 2, true, 'none'],
  ],
);

// --- 4. The legacy complete credential still reads and verifies unchanged. ---
const legacy = openWitness(fullWitness);
assert.equal(legacy.verified, true);
assert.equal(legacy.receipt.pickup, 'take-pouch');
assert.equal(legacy.packetDigests.length, 3);

// --- 5. Failure matrix: every tamper / omission must be an explicit failure. ---
const checks: Record<string, string> = {};

// 5a. Outer checksum damage.
const outerTampered = Buffer.from(slim);
outerTampered[outerTampered.length - 1]! ^= 1;
checks.outerChecksumTamper = failureKind(() => openSlimWitness(outerTampered, anchor));

// 5b. A selected original record byte changed, checksum repaired by attacker.
const recordTampered = Buffer.from(slim);
const targetRecord = scenario.verified.sources
  .flatMap(source => source.records)
  .find(record => record.eventId === 'count-pouch');
assert.ok(targetRecord, 'target count record view missing');
// Locate the record payload inside the slim bundle via its known digest slice:
// mutate the first payload byte of the count-pouch record using its parsed offset.
const parsed = parseSlim(slim);
const countRecord = parsed.sources.flatMap(source => source.records).find(record => {
  const event = decodeEvent(record.raw, record.offset);
  return event.id === 'count-pouch';
})!;
recordTampered[countRecord.offset]! ^= 0x01;
checks.recordByteTamper = failureKind(() => openSlimWitness(resign(recordTampered), anchor));

// 5c. Missing candidate material: strip the near-mark candidate row and all of
//     its original records, then re-seal the bundle. The museum anchor still
//     confirms the complete scope, so verification must fail.
const trimmed: ParsedSlimDocument = parseSlim(slim);
trimmed.candidates = trimmed.candidates.filter(row => row.item !== 'near-mark');
for (const source of trimmed.sources) {
  source.records = source.records.filter(record => {
    const event = decodeEvent(record.raw, record.offset);
    return event.item !== 'near-mark';
  });
}
checks.missingCandidate = failureKind(() => openSlimWitness(encodeSlim(trimmed), anchor));

// 5d. Candidate row kept but its records removed (material gap only).
const materialGap: ParsedSlimDocument = parseSlim(slim);
for (const source of materialGap.sources) {
  source.records = source.records.filter(record => {
    const event = decodeEvent(record.raw, record.offset);
    return event.item !== 'near-transit';
  });
}
checks.missingCandidateRecords = failureKind(() => openSlimWitness(encodeSlim(materialGap), anchor));

// 5e. Boundary/source mismatch: rebind a source block to an unrelated digest.
const sourceSwap: ParsedSlimDocument = parseSlim(slim);
sourceSwap.sources[0]!.packetDigest = 'f'.repeat(64);
checks.sourceMismatch = failureKind(() => openSlimWitness(encodeSlim(sourceSwap), anchor));

// 5f. Anchor itself tampered and its checksum repaired (content commitment).
const anchorTampered = Buffer.from(anchor);
// Flip a byte inside the anchor's target/collect identity area, then resign.
anchorTampered[40]! ^= 0x01;
checks.anchorTamper = failureKind(() => openSlimWitness(slim, resign(anchorTampered)));

// 5g. Truncated credential.
checks.truncated = failureKind(() => openSlimWitness(slim.subarray(0, 16), anchor));

// 5h. No anchor supplied to a CLI-style check is an API-only convenience; the
//     self-contained in-band verification still succeeds and reports anchored=false.
const standalone = openSlimWitness(slim);
assert.equal(standalone.verified, true);
assert.equal(standalone.anchored, false);

for (const [name, outcome] of Object.entries(checks)) {
  assert.notEqual(outcome, 'UNEXPECTED-ACCEPT', `tamper case ${name} was accepted`);
  assert.ok(outcome.startsWith('') && !outcome.startsWith('non-wire:'), `tamper case ${name} gave an unclear failure: ${outcome}`);
  assert.match(outcome, /^(integrity|framing|truncated|schema|limit|value|trailing):/, `tamper case ${name} missing a machine-readable fault kind: ${outcome}`);
}

const summary = {
  task: 'pq-20261210-003-005',
  scenario: 'single pouch pickup with 30 unrelated incoming objects and 3 similar candidates',
  ...byteComparison,
  candidateScope: scenario.candidateItems,
  candidateDetails: verified.scope.candidates,
  slimRecords: verified.recordCount,
  slimSources: verified.sources.map(source => ({
    counter: source.counter,
    packet: source.packet,
    packetDigest: source.packetDigest,
    records: source.records.map(record => record.eventId),
  })),
  privacyLeakTokens: leaked,
  legacyWitness: { verified: legacy.verified, pickup: legacy.receipt.pickup, bytes: fullWitness.length, digest: fingerprint(fullWitness) },
  failureMatrix: checks,
  verdict: 'PASS',
};
process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
