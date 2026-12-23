import { hash } from 'node:crypto';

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

/** A place in one list. */
class Link {
  readonly record: StoreRecord;
  prev: Link | null = null;
  next: Link | null = null;
  list: List | null = null;

  constructor(record: StoreRecord) {
    this.record = record;
  }

  remove(): void {
    if (!this.list) return;
    if (this.prev) this.prev.next = this.next;
    else this.list.head = this.next;
    if (this.next) this.next.prev = this.prev;
    else this.list.tail = this.prev;
    this.prev = null;
    this.next = null;
    this.list = null;
  }
}

/**
 * A linked list, oldest first. Not a `Map` or a `Set`: finding the first entry of one walks over the entries deleted
 * before it, a cost that someone who keeps creating keys could drive up.
 */
class List {
  head: Link | null = null;
  tail: Link | null = null;

  append(link: Link): void {
    link.remove();
    link.list = this;
    link.prev = this.tail;
    if (this.tail) this.tail.next = link;
    else this.head = link;
    this.tail = link;
  }
}

class StoreRecord {
  readonly key: string;
  /** The hits of the longest window, oldest first; never more than that window's `max`. */
  readonly times: number[] = [];
  /** The place by last hit. */
  readonly recency = new Link(this);
  /** The place in `counted` or `held`. */
  readonly group = new Link(this);

  constructor(key: string) {
    this.key = key;
  }

  get last(): number {
    return this.times.at(-1) as number;
  }
}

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
  /** Every record, by its last hit. */
  readonly #recency = new List();
  /** Records that do not refuse, by their number of hits. */
  readonly #counted: List[];
  /** Records that refuse, by the longest window that refuses, for `ms` after their last hit. */
  readonly #held: List[];
  #now = 0;
  /** How many records the calls so far have touched; the tests hold the work per call to a limit with it. */
  visited = 0;

  constructor(windows: readonly StoreWindow[], maxKeys: number) {
    this.#windows = windows;
    this.#longest = Math.max(...windows.map(({ ms }) => ms));
    this.#maxKeys = maxKeys;
    const most = Math.max(...windows.map(({ max }) => max));
    this.#counted = Array.from({ length: most + 1 }, () => new List());
    this.#held = windows.map(() => new List());
  }

  get size(): number {
    return this.#records.size;
  }

  /** Whether `key` is refused now. Counts nothing. */
  check(key: string, now: number): Refusal | null {
    this.#now = now;
    this.#tidy();
    const record = this.#records.get(key);
    if (record) {
      this.#place(record);
      return this.#refusal(record);
    }
    if (this.#records.size < this.#maxKeys || this.#fewestHits()) return null;
    let waitMs = Number.POSITIVE_INFINITY;
    this.#held.forEach(({ head }, i) => {
      if (head) waitMs = Math.min(waitMs, head.record.last + this.#ms(i) - now);
    });
    return { waitMs: Math.max(1, waitMs), window: null };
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
    this.#recency.append(record.recency);
    this.#place(record);
    return { undo: this.#undo(record, now) };
  }

  delete(key: string): void {
    const record = this.#records.get(key);
    if (record) this.#drop(record);
  }

  #ms(window: number): number {
    return (this.#windows[window] as StoreWindow).ms;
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

  /** Forgets the hits that left the longest window and puts the record in the list it belongs to now. */
  #place(record: StoreRecord): void {
    this.visited += 1;
    const { times } = record;
    let expired = 0;
    while (expired < times.length && (times[expired] as number) + this.#longest <= this.#now) expired += 1;
    if (expired > 0) times.splice(0, expired);
    if (times.length === 0) {
      this.#drop(record);
      return;
    }
    let hold: number | null = null;
    this.#windows.forEach(({ max, ms }, window) => {
      const freed = times[times.length - max];
      if (freed !== undefined && freed + ms > this.#now && (hold === null || ms > this.#ms(hold)))
        hold = window;
    });
    (hold === null ? this.#counted[times.length] : this.#held[hold])?.append(record.group);
  }

  #drop(record: StoreRecord): void {
    this.visited += 1;
    record.recency.remove();
    record.group.remove();
    this.#records.delete(record.key);
  }

  /** Drops records that are empty by now and releases those that no longer refuse, two from each list at most. */
  #tidy(): void {
    for (let i = 0; i < 2; i += 1) {
      const oldest = this.#recency.head?.record;
      if (oldest && oldest.last + this.#longest <= this.#now) this.#drop(oldest);
      this.#held.forEach(({ head }, window) => {
        if (head && head.record.last + this.#ms(window) <= this.#now) this.#place(head.record);
      });
    }
  }

  /** The record to forget when room is needed; null when every record refuses. */
  #fewestHits(): StoreRecord | null {
    for (const { head } of this.#counted) if (head) return head.record;
    return null;
  }
}
