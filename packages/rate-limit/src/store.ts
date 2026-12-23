import { hash } from 'node:crypto';
import { Heap, HeapNode } from './heap.ts';
import { Link, List } from './list.ts';

export interface StoreWindow {
  readonly max: number;
  readonly ms: number;
}

/** Why a key may not be counted now. `window` is the index of the refusing window; null when the store is full. */
export interface Refusal {
  waitMs: number;
  window: number | null;
}

export interface Hit {
  /** Takes this one hit back; a second call does nothing. */
  undo(): void;
}

/** A fixed-size stand-in for a key of any length. It also keeps addresses and e-mails out of a memory dump. */
export function digest(text: string): string {
  return hash('sha256', text, 'base64url');
}

class StoreRecord {
  readonly key: string;
  /** The hits of the longest window, oldest first; never more than that window's `max`. */
  readonly times: number[] = [];
  /** The place in `counted`, while the record does not refuse. */
  readonly group = new Link<StoreRecord>(this);
  /** The place in `held`, while it does. */
  readonly hold = new HeapNode<StoreRecord>(this);
  /** The place in `expiry`. */
  readonly expiry = new HeapNode<StoreRecord>(this);

  constructor(key: string) {
    this.key = key;
  }
}

/** How many records of each kind one call brings up to date. A call adds one hit, so more than one catches up. */
const TIDY = 4;

/**
 * Counts hits per key in exact sliding windows, for at most `maxKeys` keys at a time.
 *
 * When a new key needs room, empty records go first and then the one with the fewest hits. A record that refuses is
 * never forgotten; when all of them refuse, a new key is refused too. So filling the store with made-up keys clears
 * neither a refusal nor a count: those keys only push each other out.
 *
 * Every call touches a small, fixed number of records, whatever the keys are and whatever state the records are in.
 */
export class WindowStore {
  readonly #windows: readonly StoreWindow[];
  readonly #longest: number;
  readonly #maxKeys: number;
  readonly #records = new Map<string, StoreRecord>();
  /** Records that do not refuse, by their number of hits. */
  readonly #counted: List<StoreRecord>[];
  /** Records that refuse, by the time they stop. */
  readonly #held = new Heap<StoreRecord>();
  /** Every record, by the time its oldest hit runs out. */
  readonly #expiry = new Heap<StoreRecord>();
  #now = 0;
  /** How many records the calls so far have touched; the tests hold the work per call to a limit with it. */
  visited = 0;

  constructor(windows: readonly StoreWindow[], maxKeys: number) {
    this.#windows = windows;
    this.#longest = Math.max(...windows.map(({ ms }) => ms));
    this.#maxKeys = maxKeys;
    const most = Math.max(...windows.map(({ max }) => max));
    this.#counted = Array.from({ length: most + 1 }, () => new List<StoreRecord>());
  }

  get size(): number {
    return this.#records.size;
  }

  /** Whether `key` is remembered. */
  has(key: string): boolean {
    return this.#records.has(key);
  }

  /** Whether `key` is refused now. Counts nothing. */
  check(key: string, now: number): Refusal | null {
    this.#now = now;
    this.#tidy();
    const record = this.#records.get(key);
    if (record) return this.#refusal(record);
    if (this.#records.size < this.#maxKeys || this.#fewestHits()) return null;
    // Every record refuses, and those that were about to stop did so in `#tidy`.
    return { waitMs: (this.#held.first as HeapNode<StoreRecord>).at - now, window: null };
  }

  /** Counts one hit. Call it only right after `check` returned null for the same key and time. */
  add(key: string, now: number): Hit {
    this.#now = now;
    let record = this.#records.get(key);
    if (!record) {
      const forgotten = this.#records.size >= this.#maxKeys ? this.#fewestHits() : null;
      if (forgotten) this.#drop(forgotten);
      record = new StoreRecord(key);
      this.#records.set(key, record);
    }
    record.times.push(now);
    this.#place(record);
    return { undo: this.#undo(record, now) };
  }

  delete(key: string): void {
    const record = this.#records.get(key);
    if (record) this.#drop(record);
  }

  #undo(record: StoreRecord, at: number): () => void {
    let done = false;
    return () => {
      // A record that was dropped is not the one its key has now.
      if (done || this.#records.get(record.key) !== record) return;
      done = true;
      const i = record.times.lastIndexOf(at);
      if (i === -1) return;
      record.times.splice(i, 1);
      this.#place(record);
    };
  }

  /** The refusing window with the longest wait. */
  #refusal({ times }: StoreRecord): Refusal | null {
    let refusal: Refusal | null = null;
    this.#windows.forEach(({ max, ms }, window) => {
      const freed = times[times.length - max];
      const waitMs = freed === undefined ? 0 : freed + ms - this.#now;
      if (waitMs > (refusal?.waitMs ?? 0)) refusal = { waitMs, window };
    });
    return refusal;
  }

  /** Forgets the hits that left the longest window and puts the record where it belongs now. */
  #place(record: StoreRecord): void {
    this.visited += 1;
    const { times } = record;
    let expired = 0;
    while (expired < times.length && (times[expired] as number) + this.#longest <= this.#now) expired += 1;
    if (expired > 0) times.splice(0, expired);
    const [oldest] = times;
    if (oldest === undefined) {
      this.#drop(record);
      return;
    }
    this.#expiry.set(record.expiry, oldest + this.#longest);
    const refusal = this.#refusal(record);
    if (refusal) {
      record.group.remove();
      this.#held.set(record.hold, this.#now + refusal.waitMs);
    } else {
      this.#held.remove(record.hold);
      this.#counted[times.length]?.append(record.group);
    }
  }

  #drop(record: StoreRecord): void {
    this.visited += 1;
    record.group.remove();
    this.#held.remove(record.hold);
    this.#expiry.remove(record.expiry);
    this.#records.delete(record.key);
  }

  /** Brings the records up to date whose hits ran out or that stopped refusing, a few at a time. */
  #tidy(): void {
    for (const heap of [this.#expiry, this.#held]) {
      for (let i = 0; i < TIDY; i += 1) {
        const { first } = heap;
        if (!first || first.at > this.#now) break;
        this.#place(first.item);
      }
    }
  }

  /** The record to forget when room is needed; null when every record refuses. */
  #fewestHits(): StoreRecord | null {
    for (const { head } of this.#counted) if (head) return head.item;
    return null;
  }
}
