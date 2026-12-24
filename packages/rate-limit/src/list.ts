/** A place in one list at a time. */
export class Link<T> {
  readonly item: T;
  prev: Link<T> | null = null;
  next: Link<T> | null = null;
  list: List<T> | null = null;

  constructor(item: T) {
    this.item = item;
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
export class List<T> {
  head: Link<T> | null = null;
  tail: Link<T> | null = null;

  append(link: Link<T>): void {
    link.remove();
    link.list = this;
    link.prev = this.tail;
    if (this.tail) this.tail.next = link;
    else this.head = link;
    this.tail = link;
  }
}
