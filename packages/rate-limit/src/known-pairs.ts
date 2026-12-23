import { Link, List } from './list.ts';

const KNOWN_MS = 30 * 86_400_000;
const PER_ACCOUNT = 10;
const MAX_PAIRS = 100_000;

interface Pair {
  account: string;
  client: string;
  /** When the client last signed in to the account. */
  at: number;
}

/**
 * Which clients signed in to which account in the last 30 days: the last 10 of an account and `maxPairs` in total.
 * Only a finished sign-in adds a pair, so nobody can push out the pairs of an account they cannot enter, except by
 * filling the whole memory with accounts of their own.
 */
export class KnownPairs {
  readonly #maxPairs: number;
  /** Clients of an account, the one that signed in the longest ago first. */
  readonly #accounts = new Map<string, Map<string, Link<Pair>>>();
  readonly #recency = new List<Pair>();
  #size = 0;

  constructor(maxPairs = MAX_PAIRS) {
    this.#maxPairs = maxPairs;
  }

  get size(): number {
    return this.#size;
  }

  has(account: string, client: string, now: number): boolean {
    const link = this.#accounts.get(account)?.get(client);
    return link !== undefined && link.item.at + KNOWN_MS > now;
  }

  remember(account: string, client: string, now: number): void {
    for (let i = 0; i < 2; i += 1) {
      const oldest = this.#recency.head;
      if (oldest && oldest.item.at + KNOWN_MS <= now) this.#drop(oldest);
    }
    const known = this.#accounts.get(account)?.get(client);
    if (known) this.#drop(known);
    let clients = this.#accounts.get(account);
    if (!clients) {
      clients = new Map();
      this.#accounts.set(account, clients);
    }
    const link = new Link<Pair>({ account, client, at: now });
    clients.set(client, link);
    this.#recency.append(link);
    this.#size += 1;
    if (clients.size > PER_ACCOUNT) this.#drop(clients.values().next().value);
    if (this.#size > this.#maxPairs) this.#drop(this.#recency.head);
  }

  forget(account: string): void {
    for (const link of [...(this.#accounts.get(account)?.values() ?? [])]) this.#drop(link);
  }

  #drop(link: Link<Pair> | null | undefined): void {
    if (!link) return;
    const { account, client } = link.item;
    link.remove();
    const clients = this.#accounts.get(account);
    clients?.delete(client);
    if (clients?.size === 0) this.#accounts.delete(account);
    this.#size -= 1;
  }
}
