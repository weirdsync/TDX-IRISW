// UTF-8 helpers. Frida's QuickJS runtime has no TextEncoder/TextDecoder.

export function utf8Encode(str) {
  const bytes = [];
  for (let i = 0; i < str.length; i++) {
    let c = str.charCodeAt(i);
    if (c < 0x80) {
      bytes.push(c);
    } else if (c < 0x800) {
      bytes.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      const next = str.charCodeAt(++i);
      if (next >= 0xdc00 && next <= 0xdfff) {
        const cp = 0x10000 + ((c & 0x3ff) << 10) + (next & 0x3ff);
        bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
      } else {
        bytes.push(0xef, 0xbf, 0xbd);
      }
    } else {
      bytes.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return new Uint8Array(bytes);
}

export function utf8Decode(u8) {
  let out = '';
  for (let i = 0; i < u8.length; ) {
    const b = u8[i++];
    if (b < 0x80) {
      out += String.fromCharCode(b);
    } else if (b < 0xe0 && i <= u8.length) {
      out += String.fromCharCode(((b & 0x1f) << 6) | (u8[i++] & 0x3f));
    } else if (b < 0xf0 && i + 1 <= u8.length) {
      const c = ((b & 0x0f) << 12) | ((u8[i++] & 0x3f) << 6) | (u8[i++] & 0x3f);
      out += String.fromCharCode(c);
    } else if (i + 2 <= u8.length) {
      let cp = ((b & 0x07) << 18) | ((u8[i++] & 0x3f) << 12) | ((u8[i++] & 0x3f) << 6) | (u8[i++] & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      out += '\ufffd';
    }
  }
  return out;
}

export function truncate(value, max) {
  if (value === null || value === undefined) return '';
  const s = String(value);
  return s.length > max ? s.slice(0, max) + '... (' + s.length + ' chars)' : s;
}
