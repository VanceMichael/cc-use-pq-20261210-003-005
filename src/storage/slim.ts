import { fingerprint, identifier, integer, matchesSum, Reader, requireWire, stable, sum, WireFault, Writer } from '../wire/bytes.js';
import { decodeEvent, MAX_EVENT_BYTES, MAX_MINUTE, type Collect, type RequestSlip } from '../wire/event.js';
import { MAX_EVENTS, MAX_REGISTER_BYTES } from '../wire/register.js';
import { assemble, type Entry, type Intake, type Origin } from '../custody/intake.js';
import { phase, replay, reportMatch, type Candidate, type MatchReport, type Policy } from '../custody/case.js';
import { policyOf, DEFAULT_POLICY } from '../custody/docket.js';
import { caseEvidence, type Collection } from './witness.js';

export const SLIM_MAGIC = 'SLIM1';
export const ANCHOR_MAGIC = 'ANCH1';
const REGISTER_MAGIC = 'LFR1';

export const MAX_SLIM_BYTES = 2 * 1024 * 1024 + 32 * 4096 + 8192;
export const MAX_ANCHOR_BYTES = 256 * 1024;
const MAX_CANDIDATES = MAX_EVENTS * 10;

const RESULT_CODE: Record<MatchReport['result'], number> = {
  ready: 1,
  expired: 2,
  ambiguous: 3,
  'no-match': 4,
  hold: 5,
};
const RESULT_FROM: Record<number, MatchReport['result']> = {
  1: 'ready', 2: 'expired', 3: 'ambiguous', 4: 'no-match', 5: 'hold',
};
const HOLD_CODE: Record<Candidate['hold'], number> = {
  none: 0,
  'in-transit': 1,
  'not-sealed': 2,
  absence: 3,
};
const HOLD_FROM: Record<number, Candidate['hold']> = {
  0: 'none', 1: 'in-transit', 2: 'not-sealed', 3: 'absence',
};

export interface SlimRequest {
  item: string;
  minute: number;
  policy: Policy;
}

export interface CandidateRow {
  item: string;
  counter: string;
  matchingMarks: number;
  qualifies: boolean;
  hold: Candidate['hold'];
}

export interface AnchorRegister {
  counter: string;
  packet: string;
  digest: string;
  directoryDigest: string;
  recordCount: number;
  bodyLength: number;
}

export interface AnchorScope {
  request: string;
  minute: number;
  result: MatchReport['result'];
  item: string | null;
  proof: string;
  candidates: CandidateRow[];
}

export interface AnchorDocument {
  format: 'ANCH1';
  targetItem: string;
  reviewMinute: number;
  collectMinute: number;
  requestId: string;
  collectId: string;
  policy: Policy;
  scope: AnchorScope;
  registers: AnchorRegister[];
}

export interface SlimSourceRecord {
  ordinal: number;
  raw: Buffer;
}

export interface ParsedSlimSourceRecord extends SlimSourceRecord {
  offset: number;
}

export interface SlimSource {
  counter: string;
  packet: string;
  packetDigest: string;
  directoryDigest: string;
  recordCount: number;
  bodyLength: number;
  /** Exact serialized directory table (count * 38 bytes); metadata only. */
  table: Buffer;
  records: SlimSourceRecord[];
}

export interface ParsedSlimSource extends Omit<SlimSource, 'records'> {
  records: ParsedSlimSourceRecord[];
}

export interface SlimDocument {
  target: { item: string; reviewMinute: number; counter: string; seal: string };
  policy: Policy;
  requestId: string;
  collectId: string;
  collectMinute: number;
  result: MatchReport['result'];
  proof: string;
  candidates: CandidateRow[];
  anchorDigest: string;
  sources: SlimSource[];
}

export interface ParsedSlimDocument extends Omit<SlimDocument, 'sources'> {
  sources: ParsedSlimSource[];
}

export interface SlimSourceRecordView {
  ordinal: number;
  eventId: string;
  item: string;
  kind: string;
  minute: number;
  absoluteOffset: number;
  length: number;
  digest: string;
}

export interface SlimSourceView {
  counter: string;
  packet: string;
  packetDigest: string;
  directoryDigest: string;
  recordCount: number;
  bodyLength: number;
  records: SlimSourceRecordView[];
}

export interface SlimVerification {
  verified: true;
  format: 'SLIM1';
  anchored: boolean;
  anchorDigest: string;
  target: {
    item: string;
    reviewMinute: number;
    counter: string;
    seal: string;
    request: string;
    pickup: string;
    collectMinute: number;
  };
  policy: Policy;
  scope: MatchReport;
  sources: SlimSourceView[];
  recordCount: number;
  bytes: number;
  anchorRegisters: number | null;
}

function claimOf(input: SlimRequest): SlimRequest {
  return {
    item: identifier(input.item, 'item'),
    minute: integer(input.minute, 'review minute', 1, MAX_MINUTE),
    policy: policyOf(input.policy ?? DEFAULT_POLICY),
  };
}

function toRow(candidate: Candidate): CandidateRow {
  return {
    item: candidate.item,
    counter: candidate.counter,
    matchingMarks: candidate.matchingMarks,
    qualifies: candidate.qualifies,
    hold: candidate.hold,
  };
}

function writePolicy(writer: Writer, policy: Policy): Writer {
  return writer
    .u8(policy.minimumMarks, 'minimum marks')
    .u16(policy.requestMinutes, 'request minutes')
    .u16(policy.countMinutes, 'count minutes')
    .u16(policy.transferMinutes, 'transfer minutes');
}

function readPolicy(reader: Reader): Policy {
  return {
    minimumMarks: reader.u8('minimum marks'),
    requestMinutes: reader.u16('request minutes'),
    countMinutes: reader.u16('count minutes'),
    transferMinutes: reader.u16('transfer minutes'),
  };
}

function writeRow(writer: Writer, row: CandidateRow): Writer {
  return writer
    .string(row.item, 32, 'candidate item')
    .string(row.counter, 32, 'candidate counter')
    .u8(row.matchingMarks, 'matching marks')
    .u8(row.qualifies ? 1 : 0, 'qualifies')
    .u8(HOLD_CODE[row.hold], 'candidate hold');
}

function readRow(reader: Reader): CandidateRow {
  const item = identifier(reader.string(32, 'candidate item'), 'candidate item');
  const counter = identifier(reader.string(32, 'candidate counter'), 'candidate counter');
  const matchingMarks = reader.u8('matching marks');
  requireWire(matchingMarks <= 6, 'limit', 'matching mark count out of range', reader.absoluteOffset - 1);
  const qualifiesByte = reader.u8('qualifies');
  requireWire(qualifiesByte === 0 || qualifiesByte === 1, 'schema', 'invalid candidate qualification flag', reader.absoluteOffset - 1);
  const holdCode = reader.u8('candidate hold');
  const hold = HOLD_FROM[holdCode];
  requireWire(hold !== undefined, 'schema', 'unknown candidate hold state', reader.absoluteOffset - 1);
  return { item, counter, matchingMarks, qualifies: qualifiesByte === 1, hold };
}

function writeResultCode(writer: Writer, result: MatchReport['result']): void {
  writer.u8(RESULT_CODE[result], 'match result');
}

function readResultCode(reader: Reader): MatchReport['result'] {
  const code = reader.u8('match result');
  const result = RESULT_FROM[code];
  requireWire(result !== undefined, 'schema', 'unknown match result', reader.absoluteOffset - 1);
  return result;
}

interface DirectoryMeta {
  ordinal: number;
  at: number;
  bytes: number;
  digest: Buffer;
}

interface RegisterLayout {
  counter: string;
  packet: string;
  count: number;
  bodyLength: number;
  headerPrefix: Buffer;
  table: Buffer;
  directoryDigest: Buffer;
  entries: DirectoryMeta[];
}

/** Parse an original LFR1 register far enough to bind every directory entry. */
function readRegisterLayout(raw: Buffer): RegisterLayout {
  requireWire(raw.length <= MAX_REGISTER_BYTES, 'limit', 'register packet byte budget exceeded');
  const reader = new Reader(raw);
  reader.magic(REGISTER_MAGIC);
  const counter = reader.string(32, 'counter');
  const packet = reader.string(32, 'packet');
  const count = reader.u16('event count');
  requireWire(count > 0 && count <= MAX_EVENTS, 'limit', 'packet event count out of range', reader.absoluteOffset - 2);
  const bodyLength = reader.u32('payload length');
  requireWire(bodyLength <= count * MAX_EVENT_BYTES, 'limit', 'declared body byte budget exceeded', reader.absoluteOffset - 4);
  const tableStart = reader.offset;
  const entries = readDirectoryEntries(reader, count, bodyLength);
  const tableEnd = reader.offset;
  const headerPrefix = raw.subarray(0, tableEnd);
  const directoryDigest = reader.bytes(32, 'directory digest');
  requireWire(matchesSum(headerPrefix, directoryDigest), 'integrity', 'packet directory failed its checksum', tableEnd);
  reader.bytes(bodyLength, 'packet body');
  reader.finish();
  return {
    counter,
    packet,
    count,
    bodyLength,
    headerPrefix,
    table: raw.subarray(tableStart, tableEnd),
    directoryDigest,
    entries,
  };
}

function readDirectoryEntries(reader: Reader, count: number, bodyLength: number): DirectoryMeta[] {
  const out: DirectoryMeta[] = [];
  let next = 0;
  for (let ordinal = 1; ordinal <= count; ordinal++) {
    const position = reader.absoluteOffset;
    const at = reader.u32('record offset');
    const bytes = reader.u16('record length');
    const digest = reader.bytes(32, 'record digest');
    requireWire(at === next, 'framing', 'directory contains a gap, overlap or reordered record', position);
    requireWire(bytes >= 1 && bytes <= MAX_EVENT_BYTES, 'limit', 'record length out of range', position + 4);
    requireWire(bytes <= bodyLength - next, 'framing', 'record extends beyond the packet body', position);
    next += bytes;
    out.push({ ordinal, at, bytes, digest });
  }
  requireWire(next === bodyLength, 'framing', 'directory does not span the full body', reader.absoluteOffset);
  return out;
}

function parseTable(table: Buffer, count: number, bodyLength: number): DirectoryMeta[] {
  requireWire(table.length === count * 38, 'framing', 'slim directory table length does not match its record count');
  return readDirectoryEntries(new Reader(table), count, bodyLength);
}

function compareMinutesAndIds(left: Entry, right: Entry): number {
  const order = left.event.minute - right.event.minute;
  if (order !== 0) {
    return order;
  }
  return left.event.id < right.event.id ? -1 : left.event.id === right.event.id ? 0 : 1;
}

interface DerivedClaim {
  anchor: AnchorDocument;
  document: Omit<SlimDocument, 'anchorDigest'>;
  scope: MatchReport;
  collection: Collection;
}

/**
 * Replay the complete incoming registers exactly as the desk does, locate the
 * accepted pickup, reconstruct the candidate scope at the pickup minute from
 * the ordered prefix, and select every original record that scope depends on.
 * The thirty (or more) unrelated records never enter the selection.
 */
function deriveClaim(inputs: readonly Buffer[], request: SlimRequest): DerivedClaim {
  const claim = claimOf(request);
  const collection = caseEvidence(inputs, claim);
  const intake = assemble(inputs);
  const ordered = intake.entries;

  const collectEntry = ordered.find(entry => entry.event.id === collection.pickup);
  requireWire(collectEntry, 'value', 'accepted pickup record is missing from the assembled registers');
  requireWire(collectEntry.event.kind === 'collect', 'schema', 'accepted pickup is not a collect record');
  const collect = collectEntry.event as Collect;

  const requestEntry = ordered.find(entry => entry.event.id === collect.request);
  requireWire(requestEntry, 'value', 'pickup references a request slip absent from the registers');
  requireWire(requestEntry.event.kind === 'request', 'schema', 'pickup references a non-request record');
  const requestEvent = requestEntry.event as RequestSlip;

  const collectIndex = ordered.indexOf(collectEntry);
  const prefixIntake: Intake = { ...intake, entries: ordered.slice(0, collectIndex) };
  const prefixDesk = replay(prefixIntake, claim.policy, collect.minute);
  const scope = reportMatch(prefixDesk, requestEvent, collect.minute);

  requireWire(scope.proof === collect.report, 'integrity', 'pickup report does not match the candidate scope reconstructed from the registers');
  requireWire(scope.result === 'ready' && scope.item === claim.item, 'value', 'target item is not the unique eligible candidate at pickup minute');

  const chosen = new Map<string, Entry>();
  const choose = (entry: Entry): void => {
    if (!chosen.has(entry.event.id)) {
      chosen.set(entry.event.id, entry);
    }
  };
  choose(requestEntry);
  choose(collectEntry);
  for (const candidate of scope.candidates) {
    const state = prefixDesk.cases.get(candidate.item);
    requireWire(state, 'integrity', `candidate ${candidate.item} has no reconstructed custody case`);
    for (const entry of state.evidence) {
      choose(entry);
    }
  }

  const rawByDigest = new Map<string, Buffer>();
  for (const raw of inputs) {
    const digest = fingerprint(raw);
    if (!rawByDigest.has(digest)) {
      rawByDigest.set(digest, raw);
    }
  }

  const groups = new Map<string, Entry[]>();
  for (const entry of chosen.values()) {
    const group = groups.get(entry.origin.packetDigest);
    if (group) {
      group.push(entry);
    } else {
      groups.set(entry.origin.packetDigest, [entry]);
    }
  }

  const registers: AnchorRegister[] = [];
  const sources: SlimSource[] = [];
  for (const packetDigest of [...rawByDigest.keys()].sort()) {
    const raw = rawByDigest.get(packetDigest);
    requireWire(raw, 'integrity', 'source register bytes disappeared while building the credential');
    const layout = readRegisterLayout(raw);
    requireWire(layout.counter && layout.packet, 'schema', 'register identity is incomplete');
    requireWire(packetDigest === fingerprint(raw), 'integrity', 'register digest map is inconsistent');
    registers.push({
      counter: layout.counter,
      packet: layout.packet,
      digest: packetDigest,
      directoryDigest: layout.directoryDigest.toString('hex'),
      recordCount: layout.count,
      bodyLength: layout.bodyLength,
    });

    const group = groups.get(packetDigest);
    if (!group) {
      continue;
    }
    const records: SlimSourceRecord[] = [];
    const sortedGroup = [...group].sort((left, right) => left.origin.ordinal - right.origin.ordinal);
    for (const entry of sortedGroup) {
      const meta = layout.entries[entry.origin.ordinal - 1];
      requireWire(meta, 'framing', `ordinal ${entry.origin.ordinal} is outside the register directory`);
      const absoluteOffset = layout.headerPrefix.length + 32 + meta.at;
      requireWire(absoluteOffset === entry.origin.byteOffset, 'framing', 'record boundary does not match the directory origin');
      requireWire(meta.digest.equals(Buffer.from(entry.origin.eventDigest, 'hex')), 'integrity', 'origin event digest differs from the sealed directory entry');
      const slice = raw.subarray(absoluteOffset, absoluteOffset + meta.bytes);
      requireWire(slice.length === meta.bytes, 'framing', 'selected record slice has the wrong boundary');
      requireWire(matchesSum(slice, meta.digest), 'integrity', 'selected original record fails its directory digest');
      records.push({ ordinal: meta.ordinal, raw: slice });
    }
    sources.push({
      counter: layout.counter,
      packet: layout.packet,
      packetDigest,
      directoryDigest: layout.directoryDigest.toString('hex'),
      recordCount: layout.count,
      bodyLength: layout.bodyLength,
      table: layout.table,
      records,
    });
  }
  sources.sort((left, right) => left.packetDigest < right.packetDigest ? -1 : left.packetDigest > right.packetDigest ? 1 : 0);
  requireWire(sources.length === groups.size, 'integrity', 'some selected records have no source register block');

  const anchor: AnchorDocument = {
    format: 'ANCH1',
    targetItem: claim.item,
    reviewMinute: claim.minute,
    collectMinute: collect.minute,
    requestId: requestEvent.id,
    collectId: collect.id,
    policy: claim.policy,
    scope: {
      request: scope.request,
      minute: scope.minute,
      result: scope.result,
      item: scope.item,
      proof: scope.proof,
      candidates: scope.candidates.map(toRow),
    },
    registers,
  };

  const document: Omit<SlimDocument, 'anchorDigest'> = {
    target: {
      item: claim.item,
      reviewMinute: claim.minute,
      counter: collection.counter,
      seal: collection.seal,
    },
    policy: claim.policy,
    requestId: requestEvent.id,
    collectId: collect.id,
    collectMinute: collect.minute,
    result: scope.result,
    proof: scope.proof,
    candidates: scope.candidates.map(toRow),
    sources,
  };

  return { anchor, document, scope, collection };
}

export function encodeAnchor(document: AnchorDocument): Buffer {
  requireWire(document.format === 'ANCH1', 'schema', 'not an anchor document');
  const writer = new Writer(MAX_ANCHOR_BYTES - 32);
  writer.bytes(Buffer.from(ANCHOR_MAGIC, 'ascii'))
    .string(identifier(document.targetItem, 'target item'), 32, 'target item')
    .u32(integer(document.reviewMinute, 'review minute', 1, MAX_MINUTE), 'review minute')
    .u32(integer(document.collectMinute, 'collect minute', 1, MAX_MINUTE), 'collect minute')
    .string(identifier(document.requestId, 'request id'), 32, 'request id')
    .string(identifier(document.collectId, 'collect id'), 32, 'collect id');
  writePolicy(writer, policyOf(document.policy));
  writer.bytes(Buffer.from(document.scope.proof, 'hex'))
    .u8(RESULT_CODE[document.scope.result], 'scope result')
    .u8(document.scope.item !== null ? 1 : 0, 'scope item presence');
  if (document.scope.item !== null) {
    writer.string(identifier(document.scope.item, 'scope item'), 32, 'scope item');
  }
  writer.u16(document.scope.candidates.length, 'candidate count');
  requireWire(document.scope.candidates.length <= MAX_CANDIDATES, 'limit', 'candidate count out of range');
  for (const row of document.scope.candidates) {
    writeRow(writer, row);
  }
  requireWire(document.registers.length >= 1 && document.registers.length <= 32, 'limit', 'anchor register count out of range');
  writer.u8(document.registers.length, 'register count');
  for (const register of document.registers) {
    writer
      .string(identifier(register.counter, 'register counter'), 32, 'register counter')
      .string(identifier(register.packet, 'register packet'), 32, 'register packet')
      .bytes(Buffer.from(register.digest, 'hex'))
      .bytes(Buffer.from(register.directoryDigest, 'hex'))
      .u16(integer(register.recordCount, 'record count', 1, MAX_EVENTS), 'record count')
      .u32(integer(register.bodyLength, 'body length', 0, MAX_EVENTS * MAX_EVENT_BYTES), 'body length');
  }
  const content = writer.finish();
  return Buffer.concat([content, sum(content)]);
}

export function openAnchor(raw: Buffer): AnchorDocument {
  requireWire(raw.length <= MAX_ANCHOR_BYTES, 'limit', 'anchor byte budget exceeded');
  requireWire(raw.length > 32, 'truncated', 'anchor checksum is missing');
  const content = raw.subarray(0, -32);
  requireWire(matchesSum(content, raw.subarray(-32)), 'integrity', 'anchor failed its checksum', content.length);
  const reader = new Reader(content);
  reader.magic(ANCHOR_MAGIC);
  const targetItem = identifier(reader.string(32, 'target item'), 'target item');
  const reviewMinute = reader.u32('review minute');
  const collectMinute = reader.u32('collect minute');
  const requestId = identifier(reader.string(32, 'request id'), 'request id');
  const collectId = identifier(reader.string(32, 'collect id'), 'collect id');
  const policy = policyOf(readPolicy(reader));
  const proof = reader.bytes(32, 'scope proof').toString('hex');
  const result = readResultCode(reader);
  const hasScopeItem = reader.u8('scope item presence');
  requireWire(hasScopeItem === 0 || hasScopeItem === 1, 'schema', 'invalid scope item presence', reader.absoluteOffset - 1);
  const scopeItem = hasScopeItem === 1 ? identifier(reader.string(32, 'scope item'), 'scope item') : null;
  const candidateCount = reader.u16('candidate count');
  requireWire(candidateCount <= MAX_CANDIDATES, 'limit', 'candidate count out of range', reader.absoluteOffset - 2);
  const candidates: CandidateRow[] = [];
  for (let index = 0; index < candidateCount; index++) {
    candidates.push(readRow(reader));
  }
  const registerCount = reader.u8('register count');
  requireWire(registerCount >= 1 && registerCount <= 32, 'limit', 'anchor register count out of range', reader.absoluteOffset - 1);
  const registers: AnchorRegister[] = [];
  for (let index = 0; index < registerCount; index++) {
    const counter = identifier(reader.string(32, 'register counter'), 'register counter');
    const packet = identifier(reader.string(32, 'register packet'), 'register packet');
    const digest = reader.bytes(32, 'register digest').toString('hex');
    const directoryDigest = reader.bytes(32, 'directory digest').toString('hex');
    const recordCount = reader.u16('record count');
    requireWire(recordCount >= 1 && recordCount <= MAX_EVENTS, 'limit', 'record count out of range', reader.absoluteOffset - 2);
    const bodyLength = reader.u32('body length');
    requireWire(bodyLength <= recordCount * MAX_EVENT_BYTES, 'limit', 'declared body byte budget exceeded', reader.absoluteOffset - 4);
    registers.push({ counter, packet, digest, directoryDigest, recordCount, bodyLength });
  }
  reader.finish();
  return {
    format: 'ANCH1',
    targetItem,
    reviewMinute,
    collectMinute,
    requestId,
    collectId,
    policy,
    scope: { request: requestId, minute: collectMinute, result, item: scopeItem, proof, candidates },
    registers,
  };
}

export function encodeSlim(document: SlimDocument): Buffer {
  const writer = new Writer(MAX_SLIM_BYTES - 32);
  writer.bytes(Buffer.from(SLIM_MAGIC, 'ascii'))
    .string(identifier(document.target.item, 'target item'), 32, 'target item')
    .u32(integer(document.target.reviewMinute, 'review minute', 1, MAX_MINUTE), 'review minute')
    .string(identifier(document.target.counter, 'target counter'), 32, 'target counter')
    .string(identifier(document.target.seal, 'target seal'), 32, 'target seal');
  writePolicy(writer, policyOf(document.policy));
  writer
    .string(identifier(document.requestId, 'request id'), 32, 'request id')
    .string(identifier(document.collectId, 'collect id'), 32, 'collect id')
    .u32(integer(document.collectMinute, 'collect minute', 1, MAX_MINUTE), 'collect minute');
  writeResultCode(writer, document.result);
  writer.bytes(Buffer.from(document.proof, 'hex'))
    .u16(document.candidates.length, 'candidate count');
  requireWire(document.candidates.length <= MAX_CANDIDATES, 'limit', 'candidate count out of range');
  for (const row of document.candidates) {
    writeRow(writer, row);
  }
  writer.bytes(Buffer.from(document.anchorDigest, 'hex'));
  requireWire(document.sources.length >= 1 && document.sources.length <= 32, 'limit', 'slim source count out of range');
  writer.u8(document.sources.length, 'source count');
  for (const source of document.sources) {
    writer
      .string(identifier(source.counter, 'source counter'), 32, 'source counter')
      .string(identifier(source.packet, 'source packet'), 32, 'source packet')
      .bytes(Buffer.from(source.packetDigest, 'hex'))
      .bytes(Buffer.from(source.directoryDigest, 'hex'))
      .u16(integer(source.recordCount, 'record count', 1, MAX_EVENTS), 'record count')
      .u32(integer(source.bodyLength, 'body length', 0, MAX_EVENTS * MAX_EVENT_BYTES), 'body length')
      .u16(source.table.length, 'directory table length')
      .bytes(source.table)
      .u16(source.records.length, 'selected record count');
    requireWire(source.records.length >= 1 && source.records.length <= source.recordCount, 'limit', 'selected record count out of range');
    for (const record of source.records) {
      requireWire(record.ordinal >= 1 && record.ordinal <= source.recordCount, 'framing', 'selected ordinal outside directory');
      requireWire(record.raw.length >= 1 && record.raw.length <= MAX_EVENT_BYTES, 'limit', 'selected record length out of range');
      writer.u16(record.ordinal, 'record ordinal')
        .u16(record.raw.length, 'record length')
        .bytes(record.raw);
    }
  }
  const content = writer.finish();
  return Buffer.concat([content, sum(content)]);
}

export function parseSlim(raw: Buffer): ParsedSlimDocument {
  requireWire(raw.length <= MAX_SLIM_BYTES, 'limit', 'slim credential byte budget exceeded');
  requireWire(raw.length > 32, 'truncated', 'slim credential checksum is missing');
  const content = raw.subarray(0, -32);
  requireWire(matchesSum(content, raw.subarray(-32)), 'integrity', 'slim credential failed its checksum', content.length);
  const reader = new Reader(content);
  reader.magic(SLIM_MAGIC);
  const item = identifier(reader.string(32, 'target item'), 'target item');
  const reviewMinute = reader.u32('review minute');
  const counter = identifier(reader.string(32, 'target counter'), 'target counter');
  const seal = identifier(reader.string(32, 'target seal'), 'target seal');
  const policy = policyOf(readPolicy(reader));
  const requestId = identifier(reader.string(32, 'request id'), 'request id');
  const collectId = identifier(reader.string(32, 'collect id'), 'collect id');
  const collectMinute = reader.u32('collect minute');
  const result = readResultCode(reader);
  const proof = reader.bytes(32, 'scope proof').toString('hex');
  const candidateCount = reader.u16('candidate count');
  requireWire(candidateCount <= MAX_CANDIDATES, 'limit', 'candidate count out of range', reader.absoluteOffset - 2);
  const candidates: CandidateRow[] = [];
  for (let index = 0; index < candidateCount; index++) {
    candidates.push(readRow(reader));
  }
  const anchorDigest = reader.bytes(32, 'anchor digest').toString('hex');
  const sourceCount = reader.u8('source count');
  requireWire(sourceCount >= 1 && sourceCount <= 32, 'limit', 'slim source count out of range', reader.absoluteOffset - 1);
  const sources: ParsedSlimSource[] = [];
  for (let index = 0; index < sourceCount; index++) {
    const sourceCounter = identifier(reader.string(32, 'source counter'), 'source counter');
    const packet = identifier(reader.string(32, 'source packet'), 'source packet');
    const packetDigest = reader.bytes(32, 'source packet digest').toString('hex');
    const directoryDigest = reader.bytes(32, 'source directory digest').toString('hex');
    const recordCount = reader.u16('record count');
    requireWire(recordCount >= 1 && recordCount <= MAX_EVENTS, 'limit', 'record count out of range', reader.absoluteOffset - 2);
    const bodyLength = reader.u32('body length');
    requireWire(bodyLength <= recordCount * MAX_EVENT_BYTES, 'limit', 'declared body byte budget exceeded', reader.absoluteOffset - 4);
    const tableLength = reader.u16('directory table length');
    requireWire(tableLength === recordCount * 38, 'framing', 'directory table length does not match the record count', reader.absoluteOffset - 2);
    const table = reader.bytes(tableLength, 'directory table');
    const selectedCount = reader.u16('selected record count');
    requireWire(selectedCount >= 1 && selectedCount <= recordCount, 'limit', 'selected record count out of range', reader.absoluteOffset - 2);
    const records: ParsedSlimSourceRecord[] = [];
    const seenOrdinals = new Set<number>();
    for (let recordIndex = 0; recordIndex < selectedCount; recordIndex++) {
      const ordinal = reader.u16('record ordinal');
      requireWire(ordinal >= 1 && ordinal <= recordCount, 'framing', 'record ordinal outside the directory', reader.absoluteOffset - 2);
      requireWire(!seenOrdinals.has(ordinal), 'framing', 'duplicate selected record ordinal', reader.absoluteOffset - 2);
      seenOrdinals.add(ordinal);
      const length = reader.u16('record length');
      requireWire(length >= 1 && length <= MAX_EVENT_BYTES, 'limit', 'record length out of range', reader.absoluteOffset - 2);
      const offset = reader.absoluteOffset;
      const rawRecord = reader.bytes(length, 'original record');
      records.push({ ordinal, raw: rawRecord, offset });
    }
    sources.push({
      counter: sourceCounter,
      packet,
      packetDigest,
      directoryDigest,
      recordCount,
      bodyLength,
      table,
      records,
    });
  }
  reader.finish();
  return {
    target: { item, reviewMinute, counter, seal },
    policy,
    requestId,
    collectId,
    collectMinute,
    result,
    proof,
    candidates,
    anchorDigest,
    sources,
  };
}

/**
 * Build the concise credential. When the museum's ANCH1 document (delivered
 * through the original handover channel) is supplied, the bundle is bound to
 * its exact bytes and its confirmed register identities / candidate scope;
 * otherwise an anchor is derived from the same registers for API convenience.
 */
export function sealSlimWitness(inputs: readonly Buffer[], request: SlimRequest, anchorRaw?: Buffer): Buffer {
  const derived = deriveClaim(inputs, request);
  let anchorDigest: string;
  if (anchorRaw !== undefined) {
    const supplied = openAnchor(anchorRaw);
    requireWire(
      stable(supplied) === stable(derived.anchor),
      'integrity',
      'anchor does not confirm this pickup, its candidate scope and the complete register identities',
    );
    anchorDigest = fingerprint(anchorRaw.subarray(0, anchorRaw.length - 32));
  } else {
    const generated = encodeAnchor(derived.anchor);
    anchorDigest = fingerprint(generated.subarray(0, generated.length - 32));
  }
  const document: SlimDocument = { ...derived.document, anchorDigest };
  return encodeSlim(document);
}

export function sealAnchor(inputs: readonly Buffer[], request: SlimRequest): Buffer {
  return encodeAnchor(deriveClaim(inputs, request).anchor);
}

function verifyAgainstAnchor(document: ParsedSlimDocument, anchorRaw: Buffer): AnchorDocument {
  const anchor = openAnchor(anchorRaw);
  requireWire(
    fingerprint(anchorRaw.subarray(0, anchorRaw.length - 32)) === document.anchorDigest,
    'integrity',
    'slim credential is not bound to the supplied pre-confirmed anchor',
  );
  requireWire(
    anchor.targetItem === document.target.item &&
      anchor.reviewMinute === document.target.reviewMinute &&
      anchor.collectMinute === document.collectMinute &&
      anchor.requestId === document.requestId &&
      anchor.collectId === document.collectId &&
      stable(anchor.policy) === stable(document.policy),
    'integrity',
    'anchor target, minute or policy differs from the slim credential',
  );
  requireWire(
    anchor.scope.proof === document.proof &&
      anchor.scope.result === document.result &&
      anchor.scope.item === document.target.item &&
      stable(anchor.scope.candidates) === stable(document.candidates),
    'integrity',
    'anchor candidate scope differs from the slim credential',
  );
  const registers = new Map(anchor.registers.map(register => [register.digest, register]));
  for (const source of document.sources) {
    const register = registers.get(source.packetDigest);
    requireWire(register, 'integrity', `anchor does not confirm register ${source.counter}/${source.packet} (${source.packetDigest})`);
    requireWire(
      register.counter === source.counter &&
        register.packet === source.packet &&
        register.directoryDigest === source.directoryDigest &&
        register.recordCount === source.recordCount &&
        register.bodyLength === source.bodyLength,
      'integrity',
      `register identity or directory binding differs from the anchor for ${source.counter}/${source.packet}`,
    );
  }
  return anchor;
}

/**
 * Independently re-verify a SLIM1 credential: outer checksum, per-record
 * directory digest/boundary/source binding, replay of the reassembled original
 * records, candidate-scope proof equality with the pickup report, and (when
 * the museum anchor is provided) cross-confirmation of register identities
 * and the complete candidate scope. Any missing candidate material or
 * mismatched boundary/source aborts with a WireFault.
 */
export function openSlimWitness(raw: Buffer, anchorRaw?: Buffer): SlimVerification {
  const document = parseSlim(raw);
  const policy = policyOf(document.policy);

  const entries: Entry[] = [];
  const sources: SlimSourceView[] = [];
  let recordCount = 0;

  for (const source of document.sources) {
    const headerWriter = new Writer(MAX_REGISTER_BYTES);
    headerWriter
      .bytes(Buffer.from(REGISTER_MAGIC, 'ascii'))
      .string(source.counter, 32, 'counter')
      .string(source.packet, 32, 'packet')
      .u16(source.recordCount, 'event count')
      .u32(source.bodyLength, 'payload length')
      .bytes(source.table);
    const rebuiltHeader = headerWriter.finish();
    requireWire(
      fingerprint(rebuiltHeader) === source.directoryDigest,
      'integrity',
      `rebuilt directory commitment mismatch for ${source.counter}/${source.packet}`,
    );
    const directory = parseTable(source.table, source.recordCount, source.bodyLength);

    const records: SlimSourceRecordView[] = [];
    for (const record of source.records) {
      const meta = directory[record.ordinal - 1];
      requireWire(meta, 'framing', `ordinal ${record.ordinal} is outside the sealed directory`, record.offset);
      requireWire(record.raw.length === meta.bytes, 'framing', `record boundary length mismatch at ordinal ${record.ordinal}`, record.offset);
      requireWire(matchesSum(record.raw, meta.digest), 'integrity', `original record digest mismatch at ${source.counter}/${source.packet}#${record.ordinal}`, record.offset);
      const event = decodeEvent(record.raw, record.offset);
      const absoluteOffset = rebuiltHeader.length + 32 + meta.at;
      const issuerCounter = event.kind === 'dispatch' ? event.from : event.counter;
      requireWire(
        issuerCounter === source.counter,
        'integrity',
        `record ${event.id} was issued by ${issuerCounter} but is bound to register ${source.counter}/${source.packet}`,
        record.offset,
      );
      const origin: Origin = {
        counter: source.counter,
        packet: source.packet,
        packetDigest: source.packetDigest,
        ordinal: record.ordinal,
        byteOffset: absoluteOffset,
        eventDigest: meta.digest.toString('hex'),
      };
      entries.push({ event, origin });
      records.push({
        ordinal: record.ordinal,
        eventId: event.id,
        item: event.item,
        kind: event.kind,
        minute: event.minute,
        absoluteOffset,
        length: meta.bytes,
        digest: meta.digest.toString('hex'),
      });
      recordCount += 1;
    }
    sources.push({
      counter: source.counter,
      packet: source.packet,
      packetDigest: source.packetDigest,
      directoryDigest: source.directoryDigest,
      recordCount: source.recordCount,
      bodyLength: source.bodyLength,
      records,
    });
  }

  // Exact retries collapse; conflicting copies of one event id fail closed.
  const byEvent = new Map<string, Entry>();
  for (const entry of entries) {
    const existing = byEvent.get(entry.event.id);
    if (!existing) {
      byEvent.set(entry.event.id, entry);
    } else {
      requireWire(
        existing.origin.eventDigest === entry.origin.eventDigest,
        'integrity',
        `conflicting record bytes for event ${entry.event.id}`,
      );
    }
  }
  const ordered = [...byEvent.values()].sort(compareMinutesAndIds);

  const collectEntry = ordered.find(entry => entry.event.id === document.collectId);
  requireWire(collectEntry && collectEntry.event.kind === 'collect', 'integrity', 'slim credential is missing the original pickup record');
  const collect = collectEntry.event as Collect;
  const requestEntry = ordered.find(entry => entry.event.id === document.requestId);
  requireWire(requestEntry && requestEntry.event.kind === 'request', 'integrity', 'slim credential is missing the request slip');
  const requestEvent = requestEntry.event as RequestSlip;
  requireWire(collect.request === document.requestId, 'integrity', 'pickup record references a different request');
  requireWire(
    collect.counter === document.target.counter && collect.seal === document.target.seal,
    'integrity',
    'pickup counter or seal does not match the credential claim',
  );

  // Replay the pre-pickup prefix exactly as the pickup validation did.
  const prefixEntries = ordered.filter(entry => entry.event.id !== document.collectId);
  const prefixIntake: Intake = {
    entries: prefixEntries,
    issues: [],
    packetDigests: document.sources.map(source => source.packetDigest),
    exactRetries: 0,
    repeatedEvents: 0,
  };
  const prefixDesk = replay(prefixIntake, policy, document.collectMinute);
  const request = prefixDesk.requests.get(document.requestId);
  requireWire(request, 'value', 'the request slip did not survive reassembly');
  const scope = reportMatch(prefixDesk, request, document.collectMinute);

  requireWire(scope.proof === document.proof, 'integrity', 'reassembled candidate scope proof differs from the credential claim');
  requireWire(scope.result === document.result && scope.item === document.target.item, 'integrity', 'reassembled match result differs from the credential claim');
  requireWire(stable(scope.candidates.map(toRow)) === stable(document.candidates), 'integrity', 'candidate list cannot be reproduced from the reassembled original records');
  requireWire(collect.report === document.proof, 'integrity', 'the original pickup record commits to a different candidate scope');

  // Replay everything (including the pickup) and confirm the accepted state.
  const fullIntake: Intake = { ...prefixIntake, entries: ordered };
  const desk = replay(fullIntake, policy, document.target.reviewMinute);
  const targetState = desk.cases.get(document.target.item);
  requireWire(
    targetState && targetState.collected?.id === document.collectId,
    'integrity',
    'reassembled records do not reproduce the accepted pickup',
  );
  const refusal = desk.refusals.find(record => record.id === document.collectId);
  requireWire(!refusal, 'integrity', `the pickup record is refused on replay: ${refusal?.reason ?? 'unknown reason'}`);
  requireWire(targetState!.seal === document.target.seal, 'integrity', 'replayed custody seal differs from the credential claim');
  requireWire(phase(targetState!, document.target.reviewMinute) === 'collected', 'integrity', 'target item is not collected at the review minute');

  let anchored = false;
  let anchorRegisters: number | null = null;
  if (anchorRaw !== undefined) {
    const anchor = verifyAgainstAnchor(document, anchorRaw);
    anchored = true;
    anchorRegisters = anchor.registers.length;
  }

  return {
    verified: true,
    format: 'SLIM1',
    anchored,
    anchorDigest: document.anchorDigest,
    target: {
      item: document.target.item,
      reviewMinute: document.target.reviewMinute,
      counter: document.target.counter,
      seal: document.target.seal,
      request: document.requestId,
      pickup: document.collectId,
      collectMinute: document.collectMinute,
    },
    policy,
    scope,
    sources,
    recordCount,
    bytes: raw.length,
    anchorRegisters,
  };
}
