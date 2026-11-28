/** Dots and slashes that some servers fold into "." and "/" (fullwidth, halfwidth, small, division slash, ...). */
const LOOK_ALIKES = /[․⁄∕⧸。﹒﹨．／＼｡]/;

export function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

/**
 * Decodes a URL path (as `URL.pathname` serializes it: ASCII with %XX escapes) as strict UTF-8. Returns null for
 * anything a lenient server might decode differently: overlong forms such as %C0%AE (a dot), surrogates, code
 * points above U+10FFFF, stray continuation bytes and raw non-ASCII.
 */
function decodePathStrict(path: string): string | null {
  const bytes: number[] = [];
  for (let i = 0; i < path.length; i += 1) {
    const code = path.charCodeAt(i);
    if (code > 0x7f) {
      return null;
    }
    if (path[i] === '%') {
      bytes.push(Number.parseInt(path.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      bytes.push(code);
    }
  }
  let out = '';
  for (let i = 0; i < bytes.length; ) {
    const b = bytes[i] ?? 0;
    let need: number;
    let min: number;
    let cp: number;
    if (b < 0x80) [need, min, cp] = [0, 0, b];
    else if (b >= 0xc2 && b <= 0xdf) [need, min, cp] = [1, 0x80, b & 0x1f];
    else if (b >= 0xe0 && b <= 0xef) [need, min, cp] = [2, 0x800, b & 0x0f];
    else if (b >= 0xf0 && b <= 0xf4) [need, min, cp] = [3, 0x10000, b & 0x07];
    else return null;
    for (let k = 1; k <= need; k += 1) {
      const next = bytes[i + k];
      if (next === undefined || (next & 0xc0) !== 0x80) {
        return null;
      }
      cp = (cp << 6) | (next & 0x3f);
    }
    if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return null;
    }
    out += String.fromCodePoint(cp);
    i += need + 1;
  }
  return out;
}

/**
 * Whether a path could mean something else to the server than to us, which matters only under a path prefix. A
 * strict reading: every "%" starts a two-digit escape ("%u002e" is decoded by some servers); no encoded "/", "\",
 * "%" (decoded twice) or ";" ("..%3b"); `..;` segments (a dot segment to many Java servers); valid, shortest-form
 * UTF-8 only; no control characters and no look-alike dots or slashes. Ordinary escaped UTF-8 passes.
 */
export function unsafePath(path: string): boolean {
  if (/%(?![0-9a-fA-F]{2})/.test(path) || /%(2f|5c|25|3b)/i.test(path)) {
    return true;
  }
  const decoded = decodePathStrict(path);
  if (decoded === null) {
    return true;
  }
  if (hasControlCharacter(decoded) || LOOK_ALIKES.test(decoded)) {
    return true;
  }
  return decoded.split('/').some((segment) => {
    const head = segment.split(';')[0] ?? '';
    return head === '.' || head === '..';
  });
}
