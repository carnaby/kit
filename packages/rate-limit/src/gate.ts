const PER_CLIENT = 2;
const WAITING = 16;
const KNOWN_WAITING = 8;
const WAIT_MS = 10_000;
const HOLD_MS = 60_000;

/** A place among the running checks. */
export interface Slot {
  /** Frees the place; a second call does nothing. */
  release(): void;
}

interface Waiter {
  client: string;
  onExpire: () => void;
  timer: NodeJS.Timeout;
  resolve: (slot: Slot | null) => void;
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
  /** How many places each client holds or waits for. */
  readonly #perClient = new Map<string, number>();
  #running = 0;

  constructor(maxConcurrent: number) {
    this.#maxConcurrent = maxConcurrent;
  }

  /**
   * Resolves with a place, or with null when there is none to wait for or the wait took 10 seconds. A place held for
   * 60 seconds is freed, and `onExpire` tells its holder.
   */
  enter(client: string, known: boolean, onExpire: () => void): Promise<Slot | null> {
    const places = this.#perClient.get(client) ?? 0;
    if (places >= PER_CLIENT) return Promise.resolve(null);
    const queue = known ? this.#known : this.#strangers;
    if (this.#running >= this.#maxConcurrent && queue.length >= (known ? KNOWN_WAITING : WAITING)) {
      return Promise.resolve(null);
    }
    this.#perClient.set(client, places + 1);
    if (this.#running < this.#maxConcurrent) {
      this.#running += 1;
      return Promise.resolve(this.#slot(client, onExpire));
    }
    return new Promise((resolve) => {
      const waiter: Waiter = {
        client,
        onExpire,
        resolve,
        timer: later(() => {
          queue.splice(queue.indexOf(waiter), 1);
          this.#leave(client);
          resolve(null);
        }, WAIT_MS),
      };
      queue.push(waiter);
    });
  }

  #slot(client: string, onExpire: () => void): Slot {
    let held = true;
    const release = () => {
      if (!held) return;
      held = false;
      clearTimeout(timer);
      this.#leave(client);
      const next = this.#known.shift() ?? this.#strangers.shift();
      if (!next) {
        this.#running -= 1;
        return;
      }
      // The place goes straight to the next one, so nobody who comes meanwhile can take it.
      clearTimeout(next.timer);
      next.resolve(this.#slot(next.client, next.onExpire));
    };
    const timer = later(() => {
      release();
      onExpire();
    }, HOLD_MS);
    return { release };
  }

  #leave(client: string): void {
    const places = (this.#perClient.get(client) ?? 0) - 1;
    if (places > 0) this.#perClient.set(client, places);
    else this.#perClient.delete(client);
  }
}
