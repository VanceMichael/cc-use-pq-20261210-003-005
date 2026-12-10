import { DEFAULT_POLICY, matchAt } from '../src/custody/docket.js';
import type { Collect, Event } from '../src/wire/event.js';
import { packRegister } from '../src/wire/register.js';
import { sealWitness } from '../src/storage/witness.js';
import {
  openAnchor,
  openSlimWitness,
  sealAnchor,
  sealSlimWitness,
  type SlimRequest,
  type SlimVerification,
} from '../src/storage/slim.js';

export const UNRELATED_COUNT = 30;
export const SCENARIO_MINUTE = 33;
export const TARGET_ITEM = 'pouch';
export const REQUEST_ID = 'claim-pouch';

export interface UnrelatedItem {
  index: number;
  item: string;
  id: string;
  token: Buffer;
  mark: string;
}

export function unrelatedItems(count = UNRELATED_COUNT): UnrelatedItem[] {
  return Array.from({ length: count }, (_, offset) => {
    const index = offset + 1;
    const label = String(index).padStart(2, '0');
    const mark = `噪声标记-${label}`;
    return {
      index,
      item: `noise-${label}`,
      id: `found-noise-${label}`,
      token: Buffer.from(`noise-mark-${label}-a`, 'utf8'),
      mark,
    };
  });
}

function noiseEvents(items: UnrelatedItem[]): Event[] {
  return items.map((entry, position) => ({
    id: entry.id,
    item: entry.item,
    kind: 'found' as const,
    minute: 2 + ((position * 7) % 28),
    counter: 'foyer',
    family: 'misc',
    color: `tone-${String(entry.index).padStart(2, '0')}`,
    marks: [entry.mark, `noise-mark-${String(entry.index).padStart(2, '0')}-a`, `zz-unrelated-${String(entry.index).padStart(2, '0')}`],
  }));
}

/**
 * The same sign-off as examples/fixtures.ts, but the shift register at the
 * foyer counter also carries thirty unrelated described objects and the
 * gallery register carries three feature-similar candidates that exercise
 * every non-qualifying hold. The target stays the unique eligible candidate.
 */
export function buildSlimScenario() {
  const items = unrelatedItems();

  const foundPouch: Event = {
    id: 'found-pouch', item: 'pouch', kind: 'found', minute: 10, counter: 'foyer',
    family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe', 'round tab'],
  };
  const sealPouch: Event = {
    id: 'seal-pouch', item: 'pouch', kind: 'sealed', minute: 12, counter: 'foyer', seal: 'seal-f',
  };
  const shipPouch: Event = {
    id: 'ship-pouch', item: 'pouch', kind: 'dispatch', minute: 20, from: 'foyer', to: 'gallery',
    seal: 'seal-f', until: 36,
  };
  const arrivePouch: Event = {
    id: 'arrive-pouch', item: 'pouch', kind: 'receive', minute: 30, counter: 'gallery',
    dispatch: 'ship-pouch', seal: 'seal-f',
  };
  const countPouch: Event = {
    id: 'count-pouch', item: 'pouch', kind: 'count', minute: 31, counter: 'gallery',
    seal: 'seal-f', sight: 'seen',
  };
  const claimPouch: Event = {
    id: REQUEST_ID, item: 'pouch', kind: 'request', minute: 32, counter: 'gallery',
    family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe'],
  };

  const nearMark: Event = {
    id: 'found-near-mark', item: 'near-mark', kind: 'found', minute: 26, counter: 'gallery',
    family: 'bag', color: 'gray', marks: ['铜扣', 'scuffed edge'],
  };
  const sealNearMark: Event = {
    id: 'seal-near-mark', item: 'near-mark', kind: 'sealed', minute: 27, counter: 'gallery', seal: 'seal-nm',
  };
  const countNearMark: Event = {
    id: 'count-near-mark', item: 'near-mark', kind: 'count', minute: 31, counter: 'gallery',
    seal: 'seal-nm', sight: 'seen',
  };

  const nearTransit: Event = {
    id: 'found-near-transit', item: 'near-transit', kind: 'found', minute: 24, counter: 'gallery',
    family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe', 'tag x'],
  };
  const sealNearTransit: Event = {
    id: 'seal-near-transit', item: 'near-transit', kind: 'sealed', minute: 25, counter: 'gallery', seal: 'seal-nt',
  };
  const shipNearTransit: Event = {
    id: 'ship-near-transit', item: 'near-transit', kind: 'dispatch', minute: 28,
    from: 'gallery', to: 'foyer', seal: 'seal-nt', until: 60,
  };

  const nearAbsent: Event = {
    id: 'found-near-absent', item: 'near-absent', kind: 'found', minute: 22, counter: 'gallery',
    family: 'bag', color: 'gray', marks: ['铜扣', 'blue stripe'],
  };
  const sealNearAbsent: Event = {
    id: 'seal-near-absent', item: 'near-absent', kind: 'sealed', minute: 23, counter: 'gallery', seal: 'seal-na',
  };
  const countNearAbsent: Event = {
    id: 'count-near-absent', item: 'near-absent', kind: 'count', minute: 30, counter: 'gallery',
    seal: 'seal-na', sight: 'absent',
  };

  const foyerBook = packRegister('foyer', 'outbound', [foundPouch, sealPouch, shipPouch, ...noiseEvents(items)]);
  const galleryBook = packRegister('gallery', 'received', [
    arrivePouch,
    countPouch,
    claimPouch,
    nearMark,
    sealNearMark,
    countNearMark,
    nearTransit,
    sealNearTransit,
    shipNearTransit,
    nearAbsent,
    sealNearAbsent,
    countNearAbsent,
  ]);

  const before = [foyerBook, galleryBook];
  const report = matchAt(before, DEFAULT_POLICY, SCENARIO_MINUTE, REQUEST_ID);
  if (report.result !== 'ready' || report.item !== TARGET_ITEM) {
    throw new Error(`scenario setup failed: ${report.result} ${report.item}`);
  }
  const collect: Collect = {
    id: 'take-pouch',
    item: TARGET_ITEM,
    kind: 'collect',
    minute: SCENARIO_MINUTE,
    counter: 'gallery',
    seal: 'seal-f',
    request: REQUEST_ID,
    report: report.proof,
  };
  const releaseBook = packRegister('gallery', 'release', [collect]);
  const inputs = [foyerBook, galleryBook, releaseBook];

  const claim: SlimRequest = { item: TARGET_ITEM, minute: SCENARIO_MINUTE, policy: DEFAULT_POLICY };
  const fullWitness = sealWitness(inputs, { item: TARGET_ITEM, minute: SCENARIO_MINUTE, policy: DEFAULT_POLICY });
  const anchor = sealAnchor(inputs, claim);
  const anchorDocument = openAnchor(anchor);
  const slim = sealSlimWitness(inputs, claim, anchor);
  const verified: SlimVerification = openSlimWitness(slim, anchor);

  return {
    items,
    inputs,
    packets: { foyerBook, galleryBook, releaseBook },
    claim,
    report,
    collect,
    anchor,
    anchorDocument,
    slim,
    verified,
    fullWitness,
    candidateItems: report.candidates.map(candidate => candidate.item),
  };
}

export type SlimScenario = ReturnType<typeof buildSlimScenario>;
