import { pathToFileURL } from 'node:url';
import { inspectDesk, matchAt, policyOf } from './custody/docket.js';
import { MAX_INTAKE_BYTES, MAX_PACKETS } from './custody/intake.js';
import { compareCounts, holdingReview } from './service/holds.js';
import { compareDiscovery, movementLedger } from './service/ledger.js';
import { boundedInput, jsonInput, writeOutput } from './storage/files.js';
import { openWitness, sealWitness } from './storage/witness.js';
import {
  MAX_ANCHOR_BYTES,
  MAX_SLIM_BYTES,
  openAnchor,
  openSlimWitness,
  sealAnchor,
  sealSlimWitness,
} from './storage/slim.js';
import { identifier, integer, requireWire, WireFault } from './wire/bytes.js';
import { MAX_MINUTE } from './wire/event.js';
import { inspectRegister, MAX_REGISTER_BYTES, packRegister } from './wire/register.js';

const usage = [
  'pack COUNTER PACKET EVENTS_JSON OUTPUT',
  'inspect PACKET',
  'desk MINUTE POLICY PACKET…',
  'match MINUTE POLICY REQUEST PACKET…',
  'holding MINUTE POLICY COUNTER PACKET…',
  'counts EARLIER LATER POLICY COUNTER PACKET…',
  'witness MINUTE POLICY ITEM OUTPUT PACKET…',
  'verify WITNESS [ANCHOR]',
  'anchor MINUTE POLICY ITEM ANCHOR_OUTPUT PACKET…',
  'slim MINUTE POLICY ITEM ANCHOR INPUT OUTPUT PACKET…',
  'verify-slim SLIM ANCHOR',
  'movements FROM THROUGH POLICY COUNTER PACKET…',
  'discovery MINUTE POLICY ITEM PACKET…',
];

function parseMinute(raw: string | undefined, label = 'minute'): number {
  requireWire(raw && /^[1-9][0-9]{0,9}$/.test(raw), 'value', `invalid ${label}`);
  return integer(Number(raw), label, 1, MAX_MINUTE);
}

function fields(args: string[], count: number, description: string): void {
  requireWire(args.length === count, 'schema', description);
}

async function inputs(paths: string[]) {
  requireWire(paths.length >= 1 && paths.length <= MAX_PACKETS, 'limit', 'order must include one to 32 packet files');
  const packets: Buffer[] = [];
  let remaining = MAX_INTAKE_BYTES;
  for (const path of paths) {
    const raw = await boundedInput(path, Math.min(remaining, MAX_REGISTER_BYTES));
    packets.push(raw);
    remaining -= raw.length;
  }
  return packets;
}

export async function execute(command: string | undefined, args: string[]): Promise<unknown> {
  if (!command || command === 'help' || command === '--help') {
    return { usage };
  }
  if (command === 'pack') {
    fields(args, 4, usage[0]!);
    const [counter, packet, input, output] = args as [string, string, string, string];
    const events = await jsonInput(input, MAX_REGISTER_BYTES * 2);
    requireWire(Array.isArray(events), 'schema', 'expected an array of events');
    const raw = packRegister(counter, packet, events);
    await writeOutput(output, raw);
    return { counter, packet, records: events.length, bytes: raw.length };
  }
  if (command === 'inspect') {
    fields(args, 1, usage[1]!);
    return inspectRegister(await boundedInput(args[0]!, MAX_REGISTER_BYTES));
  }
  if (command === 'verify') {
    requireWire(args.length >= 1 && args.length <= 2, 'schema', usage[7]!);
    const raw = await boundedInput(args[0]!, MAX_SLIM_BYTES);
    if (raw.subarray(0, 5).toString('ascii') === 'SLIM1') {
      requireWire(args[1], 'schema', 'SLIM1 credential requires the pre-confirmed anchor path');
      const anchor = await boundedInput(args[1]!, MAX_ANCHOR_BYTES);
      return openSlimWitness(raw, anchor);
    }
    return openWitness(raw);
  }
  if (command === 'verify-slim' || command === 'verify-slim-witness' || command === 'slim-verify') {
    fields(args, 2, usage[10]!);
    const slim = await boundedInput(args[0]!, MAX_SLIM_BYTES);
    const anchor = await boundedInput(args[1]!, MAX_ANCHOR_BYTES);
    return openSlimWitness(slim, anchor);
  }
  if (command === 'anchor' || command === 'seal-anchor' || command === 'manifest') {
    requireWire(args.length >= 4, 'schema', usage[8]!);
    const minute = parseMinute(args[0]);
    const policy = policyOf(await jsonInput(args[1]!, 4096));
    const item = identifier(args[2]!, 'item');
    const output = args[3]!;
    const packets = await inputs(args.slice(4));
    const anchor = sealAnchor(packets, { item, minute, policy });
    const document = openAnchor(anchor);
    await writeOutput(output, anchor);
    return { ...document, bytes: anchor.length };
  }
  if (command === 'slim' || command === 'slim-witness') {
    requireWire(args.length >= 5, 'schema', usage[9]!);
    const minute = parseMinute(args[0]);
    const policy = policyOf(await jsonInput(args[1]!, 4096));
    const item = identifier(args[2]!, 'item');
    const anchorPath = args[3]!;
    const output = args[4]!;
    requireWire(output, 'schema', 'slim output path is required');
    const packets = await inputs(args.slice(5));
    const anchorRaw = anchorPath === 'auto'
      ? sealAnchor(packets, { item, minute, policy })
      : await boundedInput(anchorPath, MAX_ANCHOR_BYTES);
    const slim = sealSlimWitness(packets, { item, minute, policy }, anchorRaw);
    const result = openSlimWitness(slim, anchorRaw);
    await writeOutput(output, slim);
    return result;
  }
  requireWire(['desk', 'match', 'holding', 'counts', 'witness', 'movements', 'discovery'].includes(command), 'schema', 'unknown command');
  const minute = parseMinute(args[0]);
  const extra = command === 'counts' || command === 'movements' ? 1 : 0;
  const policyFile = args[1 + extra];
  requireWire(policyFile, 'schema', 'policy file is required');
  const policy = policyOf(await jsonInput(policyFile, 4096));
  if (command === 'desk') {
    return inspectDesk(await inputs(args.slice(2)), policy, minute);
  }
  if (command === 'counts') {
    const later = parseMinute(args[1], 'later minute');
    return compareCounts(await inputs(args.slice(4)), policy, minute, later, identifier(args[3], 'counter'));
  }
  if (command === 'movements') {
    return movementLedger(await inputs(args.slice(4)), policy, identifier(args[3], 'counter'), minute, parseMinute(args[1], 'review through minute'));
  }
  if (command === 'discovery') {
    return compareDiscovery(await inputs(args.slice(3)), policy, minute, identifier(args[2], 'item'));
  }
  if (command === 'match') {
    return matchAt(await inputs(args.slice(3)), policy, minute, identifier(args[2], 'request id'));
  }
  if (command === 'holding') {
    return holdingReview(await inputs(args.slice(3)), policy, minute, identifier(args[2], 'counter'));
  }
  const item = identifier(args[2], 'item');
  const output = args[3];
  requireWire(output, 'schema', 'witness output path is required');
  const witness = sealWitness(await inputs(args.slice(4)), { item, minute, policy });
  const result = openWitness(witness);
  await writeOutput(output, witness);
  return result;
}

export async function main(argv: string[]): Promise<number> {
  const [command, ...args] = argv;
  try {
    const result = await execute(command, args);
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    return 0;
  } catch (error) {
    const problem = error instanceof WireFault
      ? { reason: error.kind, message: error.message, offset: error.offset }
      : { reason: 'input', message: error instanceof Error ? error.message : 'command failed' };
    process.stderr.write(JSON.stringify(problem) + '\n');
    return 1;
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  process.exitCode = await main(process.argv.slice(2));
}
