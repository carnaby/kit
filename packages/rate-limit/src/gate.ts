const PER_CLIENT = 2;
const PER_KNOWN_ACCOUNT = 2;
const PER_NETWORK = 4;
const WAITING = 16;
const KNOWN_WAITING = 8;
const WAIT_MS = 10_000;
const HOLD_MS = 60_000;

/** Whose attempt it is. */
export interface Entrant {
  client: string;
  account: string;
  /** The IPv6 /48 of the client, if it has one. */
  network: string | null;
  /** Whether the client signed in to the account before. */
  known: boolean;
}

/** A place among the running checks. */
export interface Slot {
  /** Frees the place; a second call does nothing. */
  release(): void;
}

interface Waiter {
  holders: Holders;
  onExpire: () => void;
  timer: NodeJS.Timeout;
  resolve: (slot: Slot | null) => void;
}

/** Who a place is counted for, with the most places each may hold or wait for. */
type Holders = readonly (readonly [holder: string, most: number])[];

/**
 * The seats of known attempts are shared out by account too, or somebody with one account of their own could take them
 * all from a few networks. Only known attempts count there: strangers who guess at an account must not use up the
 * places of its owner.
 */
function holdersOf({ client, account, network, known }: Entrant): Holders {
  const holders: [string, number][] = [[`client ${client}`, PER_CLIENT]];
  if (known) holders.push([`account ${account}`, PER_KNOWN_ACCOUNT]);
  else if (network) holders.push([`network ${network}`, PER_NETWORK]);
  return holders;
}

/** A timer that does not keep the process alive. */
function later(run: () => void, ms: number): NodeJS.Timeout {
  return setTimeout(run, ms).unref();
}

/**
 * Lets a few password checks run at a time, because each one costs memory and a thread. Known attempts have seats of
 * their own and go first, so strangers who fill the queue do not keep an owner out.
 */
export class Gate {
  readonly #maxConcurrent: number;
  readonly #known: Waiter[] = [];
  readonly #strangers: Waiter[] = [];
  /** How many places each holder has, waiting ones included. */
  readonly #places = new Map<string, number>();
  #running = 0;

  constructor(maxConcurrent: number) {
    this.#maxConcurrent = maxConcurrent;
  }

  /**
   * Resolves with a place, or with null when there is none to wait for or the wait took 10 seconds. A place held for
   * 60 seconds is freed, and `onExpire` tells its holder.
   */
  enter(entrant: Entrant, onExpire: () => void): Promise<Slot | null> {
    const holders = holdersOf(entrant);
    if (holders.some(([holder, most]) => (this.#places.get(holder) ?? 0) >= most))
      return Promise.resolve(null);
    const queue = entrant.known ? this.#known : this.#strangers;
    if (this.#running >= this.#maxConcurrent && queue.length >= (entrant.known ? KNOWN_WAITING : WAITING)) {
      return Promise.resolve(null);
    }
    for (const [holder] of holders) this.#places.set(holder, (this.#places.get(holder) ?? 0) + 1);
    if (this.#running < this.#maxConcurrent) {
      this.#running += 1;
      return Promise.resolve(this.#slot(holders, onExpire));
    }
    return new Promise((resolve) => {
      const waiter: Waiter = {
        holders,
        onExpire,
        resolve,
        timer: later(() => {
          queue.splice(queue.indexOf(waiter), 1);
          this.#leave(holders);
          resolve(null);
        }, WAIT_MS),
      };
      queue.push(waiter);
    });
  }

  #slot(holders: Holders, onExpire: () => void): Slot {
    let held = true;
    const release = () => {
      if (!held) return;
      held = false;
      clearTimeout(timer);
      this.#leave(holders);
      const next = this.#known.shift() ?? this.#strangers.shift();
      if (!next) {
        this.#running -= 1;
        return;
      }
      // The place goes straight to the next one, so nobody who comes meanwhile can take it.
      clearTimeout(next.timer);
      next.resolve(this.#slot(next.holders, next.onExpire));
    };
    const timer = later(() => {
      release();
      onExpire();
    }, HOLD_MS);
    return { release };
  }

  #leave(holders: Holders): void {
    for (const [holder] of holders) {
      const places = (this.#places.get(holder) ?? 0) - 1;
      if (places > 0) this.#places.set(holder, places);
      else this.#places.delete(holder);
    }
  }
}
