/** A place in one heap at a time. */
export class HeapNode<T> {
  readonly item: T;
  at = 0;
  /** Where the heap keeps it; -1 when it is in none. */
  index = -1;

  constructor(item: T) {
    this.item = item;
  }
}

/** Keeps the item with the lowest `at` first. Moving an item costs the logarithm of their number, in any order. */
export class Heap<T> {
  readonly #nodes: HeapNode<T>[] = [];

  get first(): HeapNode<T> | undefined {
    return this.#nodes[0];
  }

  /** Puts the item in, or moves it when it is there already. */
  set(node: HeapNode<T>, at: number): void {
    node.at = at;
    if (node.index === -1) node.index = this.#nodes.push(node) - 1;
    this.#settle(node);
  }

  remove(node: HeapNode<T>): void {
    if (node.index === -1) return;
    const last = this.#nodes.pop() as HeapNode<T>;
    if (last !== node) {
      last.index = node.index;
      this.#settle(last);
    }
    node.index = -1;
  }

  /** Writes the node where it belongs, starting from its index. */
  #settle(node: HeapNode<T>): void {
    const nodes = this.#nodes;
    let i = node.index;
    while (i > 0) {
      const parent = nodes[(i - 1) >> 1] as HeapNode<T>;
      if (parent.at <= node.at) break;
      nodes[i] = parent;
      parent.index = i;
      i = (i - 1) >> 1;
    }
    for (;;) {
      let child = nodes[2 * i + 1];
      const right = nodes[2 * i + 2];
      if (right && child && right.at < child.at) child = right;
      if (!child || child.at >= node.at) break;
      const down = child.index;
      nodes[i] = child;
      child.index = i;
      i = down;
    }
    nodes[i] = node;
    node.index = i;
  }
}
