import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { DEFAULT_POLICY, matchAt } from '../src/custody/docket.js';
import { openWitness, sealWitness } from '../src/storage/witness.js';
import {
  encodeSlim,
  openAnchor,
  openSlimWitness,
  parseSlim,
  sealAnchor,
  sealSlimWitness,
  type ParsedSlimDocument,
} from '../src/storage/slim.js';
import { fingerprint, sum, WireFault } from '../src/wire/bytes.js';
import { decodeEvent } from '../src/wire/event.js';
import { buildSlimScenario } from '../examples/slimScenario.js';
import { beforePickup, packAt } from '../examples/fixtures.js';

const fault = (kind: string) => (error: unknown): boolean => error instanceof WireFault && error.kind === kind;

function resign(raw: Buffer): Buffer {
  const copy = Buffer.from(raw);
  sum(copy.subarray(0, -32)).copy(copy, copy.length - 32);
  return copy;
}

function cli(...args: string[]) {
  return spawnSync(process.execPath, ['dist/src/main.js', ...args], { encoding: 'utf8' });
}

test('the slim credential verifies against the anchor and reproduces the whole candidate scope', () => {
  const scenario = buildSlimScenario();
  const { slim, anchor } = scenario;
  const result = openSlimWitness(slim, anchor);
  assert.equal(result.verified, true);
  assert.equal(result.format, 'SLIM1');
  assert.equal(result.anchored, true);
  assert.equal(result.anchorRegisters, 3);
  assert.equal(result.target.item, 'pouch');
  assert.equal(result.target.pickup, 'take-pouch');
  assert.equal(result.target.request, 'claim-pouch');
  assert.equal(result.target.counter, 'gallery');
  assert.equal(result.target.seal, 'seal-f');
  assert.equal(result.scope.result, 'ready');
  assert.equal(result.scope.item, 'pouch');
  assert.deepEqual(result.scope.candidates.map(candidate => candidate.item), [
    'near-absent', 'near-mark', 'near-transit', 'pouch',
  ]);
  assert.deepEqual(
    result.scope.candidates.map(candidate => [candidate.item, candidate.matchingMarks, candidate.qualifies, candidate.hold]),
    [
      ['near-absent', 2, false, 'absence'],
      ['near-mark', 1, false, 'none'],
      ['near-transit', 2, false, 'in-transit'],
      ['pouch', 2, true, 'none'],
    ],
  );
  assert.equal(result.recordCount, 16);
  assert.deepEqual(result.sources.map(source => `${source.counter}/${source.packet}`), [
    'gallery/release',
    'gallery/received',
    'foyer/outbound',
  ]);

  const anchorDocument = openAnchor(anchor);
  assert.equal(anchorDocument.format, 'ANCH1');
  assert.deepEqual(
    anchorDocument.registers.map(register => register.digest),
    scenario.inputs.map(raw => fingerprint(raw)).sort(),
  );
  assert.equal(sealAnchor(scenario.inputs, scenario.claim).equals(anchor), true);
  assert.equal(sealSlimWitness(scenario.inputs, scenario.claim, anchor).equals(slim), true);

  // In-band verification also works without the anchor (anchored=false), while
  // the production workflow always cross-checks the museum document.
  const standalone = openSlimWitness(slim);
  assert.equal(standalone.verified, true);
  assert.equal(standalone.anchored, false);
});

test('with thirty unrelated items the slim credential is smaller than the complete witness and hides their data', () => {
  const scenario = buildSlimScenario();
  assert.equal(scenario.items.length, 30);
  assert.ok(
    scenario.slim.length < scenario.fullWitness.length,
    `slim ${scenario.slim.length} bytes must be below full witness ${scenario.fullWitness.length} bytes`,
  );
  assert.ok(scenario.fullWitness.length - scenario.slim.length > 1000);
  for (const entry of scenario.items) {
    assert.equal(scenario.slim.includes(entry.token), false, `slim leaks token ${entry.token}`);
    assert.equal(scenario.slim.includes(Buffer.from(entry.mark, 'utf8')), false, `slim leaks mark ${entry.mark}`);
    assert.equal(scenario.slim.includes(Buffer.from(entry.item, 'utf8')), false, `slim leaks item ${entry.item}`);
    assert.equal(scenario.slim.includes(Buffer.from(entry.id, 'utf8')), false, `slim leaks event ${entry.id}`);
  }
  // The legacy credential still contains the unrelated originals.
  assert.ok(scenario.fullWitness.includes(scenario.items[15]!.token));
  const legacy = openWitness(scenario.fullWitness);
  assert.equal(legacy.verified, true);
  assert.equal(legacy.receipt.pickup, 'take-pouch');
});

test('when a rival also qualifies the pickup is ambiguous and no slim credential can be minted', () => {
  const before = beforePickup();
  const duplicateBook = packAt('gallery', 'second-item',
    { id: 'found-dup', item: 'duplicate', kind: 'found', minute: 21, counter: 'gallery', family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe'] },
    { id: 'seal-dup', item: 'duplicate', kind: 'sealed', minute: 22, counter: 'gallery', seal: 'seal-g' },
    { id: 'count-dup', item: 'duplicate', kind: 'count', minute: 31, counter: 'gallery', seal: 'seal-g', sight: 'seen' },
  );
  const allBefore = [...before, duplicateBook];
  const report = matchAt(allBefore, DEFAULT_POLICY, 33, 'claim-pouch');
  assert.equal(report.result, 'ambiguous');
  assert.deepEqual(report.candidates.map(candidate => candidate.item), ['duplicate', 'pouch']);
  const release = packAt('gallery', 'release', {
    id: 'take-pouch', item: 'pouch', kind: 'collect', minute: 33, counter: 'gallery',
    seal: 'seal-f', request: 'claim-pouch', report: report.proof,
  });
  const inputs = [...allBefore, release];
  const claim = { item: 'pouch', minute: 34, policy: DEFAULT_POLICY };
  assert.throws(() => sealAnchor(inputs, claim), fault('value'));
  assert.throws(() => sealSlimWitness(inputs, claim), fault('value'));
});

test('a credential missing candidate material that could change the judgment fails against the anchor', () => {
  const scenario = buildSlimScenario();
  const { slim, anchor } = scenario;

  const trimmed: ParsedSlimDocument = parseSlim(slim);
  trimmed.candidates = trimmed.candidates.filter(row => row.item !== 'near-mark');
  for (const source of trimmed.sources) {
    source.records = source.records.filter(record => {
      const event = decodeEvent(record.raw, record.offset);
      return event.item !== 'near-mark';
    });
  }
  const cut = encodeSlim(trimmed);
  assert.throws(() => openSlimWitness(cut, anchor), ex => {
    assert.ok(ex instanceof WireFault);
    assert.equal(ex.kind, 'integrity');
    assert.match(ex.message, /candidate scope proof|candidate list/);
    return true;
  });

  // The anchor itself still names the missing candidate scope.
  const anchorDoc = openAnchor(anchor);
  assert.ok(anchorDoc.scope.candidates.some(row => row.item === 'near-mark'));

  // Keeping the claimed row but dropping the candidate's records also fails.
  const gap: ParsedSlimDocument = parseSlim(slim);
  for (const source of gap.sources) {
    source.records = source.records.filter(record => {
      const event = decodeEvent(record.raw, record.offset);
      return event.item !== 'near-transit';
    });
  }
  assert.throws(() => openSlimWitness(encodeSlim(gap), anchor), fault('integrity'));
});

test('tampered records, boundaries, sources, checksums and anchors all fail explicitly', () => {
  const scenario = buildSlimScenario();
  const { slim, anchor } = scenario;

  // Outer checksum damage is detected before structural parsing.
  const outer = Buffer.from(slim);
  outer[outer.length - 1]! ^= 1;
  assert.throws(() => openSlimWitness(outer, anchor), fault('integrity'));
  assert.throws(() => openSlimWitness(slim.subarray(0, 20), anchor), fault('truncated'));

  // A mutated original record fails its directory digest even after re-sealing
  // the outer bundle checksum.
  const parsed = parseSlim(slim);
  const countRecord = parsed.sources.flatMap(source => source.records).find(record => {
    return decodeEvent(record.raw, record.offset).id === 'count-pouch';
  })!;
  const recordTampered = Buffer.from(slim);
  recordTampered[countRecord.offset]! ^= 0x01;
  assert.throws(() => openSlimWitness(resign(recordTampered), anchor), ex => {
    assert.ok(ex instanceof WireFault);
    assert.equal(ex.kind, 'integrity');
    assert.match(ex.message, /record digest mismatch/);
    return true;
  });

  // Swapping two declared ordinals breaks the record boundary/digest binding.
  const swapped = parseSlim(slim);
  const gallery = swapped.sources.find(source => source.packet === 'received')!;
  const first = gallery.records[0]!;
  const second = gallery.records[1]!;
  const ordinal = first.ordinal;
  first.ordinal = second.ordinal;
  second.ordinal = ordinal;
  assert.throws(() => openSlimWitness(encodeSlim(swapped), anchor), ex => {
    assert.ok(ex instanceof WireFault);
    assert.ok(['integrity', 'framing'].includes(ex.kind));
    return true;
  });

  // Rebinding a source block to an unconfirmed register digest fails the anchor.
  const rebound = parseSlim(slim);
  rebound.sources[0]!.packetDigest = 'f'.repeat(64);
  assert.throws(() => openSlimWitness(encodeSlim(rebound), anchor), ex => {
    assert.ok(ex instanceof WireFault);
    assert.equal(ex.kind, 'integrity');
    assert.match(ex.message, /anchor does not confirm register/);
    return true;
  });

  // A tampered but re-sealed anchor no longer matches the slim binding.
  const badAnchor = Buffer.from(anchor);
  badAnchor[40]! ^= 0x01;
  assert.throws(() => openSlimWitness(slim, resign(badAnchor)), ex => {
    assert.ok(ex instanceof WireFault);
    assert.equal(ex.kind, 'integrity');
    assert.match(ex.message, /not bound to the supplied pre-confirmed anchor|anchor/);
    return true;
  });

  // A garbage anchor cannot parse as ANCH1.
  assert.throws(() => openSlimWitness(slim, Buffer.alloc(64, 0x78)), fault('integrity'));
});

test('CLI runs the anchor -> slim -> verify-slim workflow and keeps legacy verify working', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'counter-slim-cli-'));
  try {
    const scenario = buildSlimScenario();
    const policyPath = join(directory, 'policy.json');
    await writeFile(policyPath, JSON.stringify(DEFAULT_POLICY));
    const paths: string[] = [];
    await Promise.all(scenario.inputs.map((raw, index) => {
      const path = join(directory, `packet-${index}.bin`);
      paths.push(path);
      return writeFile(path, raw);
    }));
    const anchorPath = join(directory, 'day.anchor');
    const slimPath = join(directory, 'pickup.slim');
    const fullPath = join(directory, 'pickup.wit');

    const anchorCli = cli('anchor', '33', policyPath, 'pouch', anchorPath, ...paths);
    assert.equal(anchorCli.status, 0, anchorCli.stderr);
    const anchorJson = JSON.parse(anchorCli.stdout);
    assert.equal(anchorJson.format, 'ANCH1');
    assert.equal(anchorJson.scope.result, 'ready');
    assert.equal(anchorJson.scope.candidates.length, 4);
    assert.equal(anchorJson.registers.length, 3);
    assert.equal(anchorJson.bytes, (await readFile(anchorPath)).length);

    const slimCli = cli('slim', '33', policyPath, 'pouch', anchorPath, slimPath, ...paths);
    assert.equal(slimCli.status, 0, slimCli.stderr);
    const slimJson = JSON.parse(slimCli.stdout);
    assert.equal(slimJson.verified, true);
    assert.equal(slimJson.anchored, true);
    assert.equal(slimJson.target.pickup, 'take-pouch');
    assert.equal(slimJson.bytes, (await readFile(slimPath)).length);

    const verifyCli = cli('verify-slim', slimPath, anchorPath);
    assert.equal(verifyCli.status, 0, verifyCli.stderr);
    assert.deepEqual(JSON.parse(verifyCli.stdout), slimJson);

    const unified = cli('verify', slimPath, anchorPath);
    assert.equal(unified.status, 0, unified.stderr);
    assert.equal(JSON.parse(unified.stdout).format, 'SLIM1');

    const missingAnchor = cli('verify', slimPath);
    assert.equal(missingAnchor.status, 1);
    const diagnosis = JSON.parse(missingAnchor.stderr);
    assert.equal(diagnosis.reason, 'schema');
    assert.match(diagnosis.message, /anchor/);

    // The 'auto' anchor convenience path stays self-consistent.
    const autoSlim = join(directory, 'auto.slim');
    const autoCli = cli('slim', '33', policyPath, 'pouch', 'auto', autoSlim, ...paths);
    assert.equal(autoCli.status, 0, autoCli.stderr);
    assert.equal(JSON.parse(autoCli.stdout).anchored, true);

    // Legacy complete witness is still produced and verified in WIT1 format.
    const witnessCli = cli('witness', '33', policyPath, 'pouch', fullPath, ...paths);
    assert.equal(witnessCli.status, 0, witnessCli.stderr);
    const legacyVerify = cli('verify', fullPath);
    assert.equal(legacyVerify.status, 0, legacyVerify.stderr);
    assert.equal(JSON.parse(legacyVerify.stdout).receipt.pickup, 'take-pouch');
    const [slimBytes, fullBytes] = await Promise.all([readFile(slimPath), readFile(fullPath)]);
    assert.ok(slimBytes.length < fullBytes.length, `${slimBytes.length} < ${fullBytes.length}`);

    // A tampered CLI credential is rejected with a machine-readable diagnosis.
    const badSlim = join(directory, 'bad.slim');
    const corrupted = Buffer.from(slimBytes);
    corrupted[10]! ^= 0xff;
    await writeFile(badSlim, corrupted);
    const badVerify = cli('verify-slim', badSlim, anchorPath);
    assert.equal(badVerify.status, 1);
    assert.equal(JSON.parse(badVerify.stderr).reason, 'integrity');
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('the standalone slim acceptance script reports PASS with the byte proof and failure matrix', () => {
  const run = spawnSync(process.execPath, ['dist/examples/slim-acceptance.js'], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr || run.stdout);
  const summary = JSON.parse(run.stdout);
  assert.equal(summary.verdict, 'PASS');
  assert.equal(summary.unrelatedItems, 30);
  assert.equal(summary.slimSmaller, true);
  assert.ok(summary.slimCredentialBytes < summary.fullWitnessBytes);
  assert.deepEqual(summary.privacyLeakTokens, []);
  for (const outcome of Object.values(summary.failureMatrix)) {
    assert.notEqual(outcome, 'UNEXPECTED-ACCEPT');
  }
});
