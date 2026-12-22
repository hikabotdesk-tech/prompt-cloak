// Screenshot redaction pad. Every image is redrawn onto a fresh canvas, so EXIF / GPS / XMP and
// other container metadata cannot survive: the export is encoded from pixels only.

export const MAX_IMAGE_BYTES = 25 * 1024 * 1024;
// Source limits, checked from the file header before anything is decoded.
export const MAX_IMAGE_PIXELS = 50_000_000;
export const MAX_SOURCE_EDGE = 20_000;
// Working-canvas limits. An area cap (not a long-edge cap) keeps tall phone screenshots sharp.
export const MAX_OUTPUT_PIXELS = 12_000_000;
export const MAX_IMAGE_EDGE = 16_384;
export const PIXEL_BLOCK = 14;

const ACCEPTED_TYPES = new Set([
  'image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/bmp', 'image/avif'
]);

export class ImageLoadError extends Error {
  /** @param {'tooLarge'|'unsupported'|'failed'} code */
  constructor(code) {
    super(`image ${code}`);
    this.name = 'ImageLoadError';
    this.code = code;
  }
}

export function fitWithin(width, height, maxEdge = MAX_IMAGE_EDGE, maxPixels = MAX_OUTPUT_PIXELS) {
  const scale = Math.min(1, maxEdge / Math.max(width, height), Math.sqrt(maxPixels / (width * height)));
  return {
    // Rounded down so that neither cap can be exceeded.
    width: Math.max(1, Math.floor(width * scale)),
    height: Math.max(1, Math.floor(height * scale)),
    scaled: scale < 1
  };
}

export function exceedsSourceLimit(width, height) {
  return width > MAX_SOURCE_EDGE || height > MAX_SOURCE_EDGE || width * height > MAX_IMAGE_PIXELS;
}

const ascii = (bytes, at, value) => [...value].every((char, i) => bytes[at + i] === char.charCodeAt(0));
const uintBE = (bytes, at, size) => {
  let value = 0;
  for (let i = 0; i < size; i += 1) value = value * 256 + bytes[at + i];
  return value;
};
const uintLE = (bytes, at, size) => {
  let value = 0;
  for (let i = size - 1; i >= 0; i -= 1) value = value * 256 + bytes[at + i];
  return value;
};
const dimensions = (width, height) => (width > 0 && height > 0 ? { width, height } : null);

function jpegDimensions(bytes) {
  let i = 2;
  while (i + 1 < bytes.length) {
    // Decoders skip stray and fill bytes between segments, so this walker does too.
    if (bytes[i] !== 0xff || bytes[i + 1] === 0xff) {
      i += 1;
      continue;
    }
    const marker = bytes[i + 1];
    i += 2;
    if (marker <= 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue; // no payload
    if (marker === 0xd9 || marker === 0xda) return null; // the frame header precedes the scan
    // SOF0..SOF15, minus DHT (C4), JPG (C8) and DAC (CC) which share the range.
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
      if (i + 7 > bytes.length) return null;
      return dimensions(uintBE(bytes, i + 5, 2), uintBE(bytes, i + 3, 2));
    }
    if (i + 2 > bytes.length) return null;
    i += Math.max(2, uintBE(bytes, i, 2));
  }
  return null;
}

// The logical screen can be smaller than the first frame, and browsers then grow to the frame.
function gifDimensions(bytes) {
  if (bytes.length < 13) return null;
  const width = uintLE(bytes, 6, 2);
  const height = uintLE(bytes, 8, 2);
  let i = 13 + (bytes[10] & 0x80 ? 3 * (2 << (bytes[10] & 0x07)) : 0);
  while (bytes[i] === 0x21) { // skip extension blocks and their sub-blocks
    i += 2;
    while (i < bytes.length && bytes[i] !== 0) i += bytes[i] + 1;
    i += 1;
  }
  if (bytes[i] !== 0x2c || i + 9 > bytes.length) return dimensions(width, height);
  return dimensions(
    Math.max(width, uintLE(bytes, i + 1, 2) + uintLE(bytes, i + 5, 2)),
    Math.max(height, uintLE(bytes, i + 3, 2) + uintLE(bytes, i + 7, 2)));
}

function webpDimensions(bytes) {
  if (bytes.length < 25) return null;
  if (ascii(bytes, 12, 'VP8L')) {
    if (bytes[20] !== 0x2f) return null;
    const bits = uintLE(bytes, 21, 4);
    return dimensions((bits % 0x4000) + 1, (Math.floor(bits / 0x4000) % 0x4000) + 1);
  }
  if (bytes.length < 30) return null;
  if (ascii(bytes, 12, 'VP8X')) return dimensions(uintLE(bytes, 24, 3) + 1, uintLE(bytes, 27, 3) + 1);
  if (ascii(bytes, 12, 'VP8 ') && bytes[23] === 0x9d && bytes[24] === 0x01 && bytes[25] === 0x2a) {
    return dimensions(uintLE(bytes, 26, 2) % 0x4000, uintLE(bytes, 28, 2) % 0x4000);
  }
  return null;
}

/**
 * Read the pixel size of a PNG, JPEG, GIF or WebP from its bytes without decoding it, so that a
 * "decompression bomb" is refused before it allocates memory. Null when the size cannot be read.
 * @param {Uint8Array} bytes
 * @returns {{ width: number, height: number } | null}
 */
export function readImageDimensionsFromBytes(bytes) {
  if (ascii(bytes, 0, '\x89PNG\r\n\x1a\n')) {
    if (bytes.length < 24 || !ascii(bytes, 12, 'IHDR')) return null;
    return dimensions(uintBE(bytes, 16, 4), uintBE(bytes, 20, 4));
  }
  if (bytes[0] === 0xff && bytes[1] === 0xd8) return jpegDimensions(bytes);
  if (ascii(bytes, 0, 'GIF87a') || ascii(bytes, 0, 'GIF89a')) return gifDimensions(bytes);
  if (ascii(bytes, 0, 'RIFF') && ascii(bytes, 8, 'WEBP')) return webpDimensions(bytes);
  return null;
}

/**
 * Turn two drag points into a whole-pixel rectangle. Edges are rounded outward so that no
 * partially covered (anti-aliased) pixel of the original can remain at the border.
 */
export function normalizeRect(a, b, width, height, minSize = 1) {
  let x0 = Math.floor(Math.min(a.x, b.x));
  let y0 = Math.floor(Math.min(a.y, b.y));
  let x1 = Math.ceil(Math.max(a.x, b.x));
  let y1 = Math.ceil(Math.max(a.y, b.y));
  x1 = Math.max(x1, x0 + minSize);
  y1 = Math.max(y1, y0 + minSize);
  x0 = Math.max(0, Math.min(x0, width - minSize));
  y0 = Math.max(0, Math.min(y0, height - minSize));
  x1 = Math.min(width, x1);
  y1 = Math.min(height, y1);
  if (x1 <= x0 || y1 <= y0) return null;
  return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
}

// Block boundaries along one axis. A short remainder is merged into the previous block, because
// a 1–2px sliver "average" would reproduce the original pixels almost exactly.
function blockEdges(length, block) {
  const count = Math.max(1, Math.floor(length / block));
  const edges = [];
  for (let i = 0; i < count; i += 1) edges.push(i * block);
  edges.push(length);
  return edges;
}

/** Replace each block of an RGBA buffer with its average colour (in place, not reversible). */
export function pixelateBuffer(data, width, height, block = PIXEL_BLOCK) {
  const xs = blockEdges(width, block);
  const ys = blockEdges(height, block);
  for (let row = 0; row < ys.length - 1; row += 1) {
    for (let col = 0; col < xs.length - 1; col += 1) {
      let r = 0;
      let g = 0;
      let b = 0;
      let n = 0;
      for (let y = ys[row]; y < ys[row + 1]; y += 1) {
        for (let x = xs[col]; x < xs[col + 1]; x += 1) {
          const i = (y * width + x) * 4;
          r += data[i];
          g += data[i + 1];
          b += data[i + 2];
          n += 1;
        }
      }
      r = Math.round(r / n);
      g = Math.round(g / n);
      b = Math.round(b / n);
      for (let y = ys[row]; y < ys[row + 1]; y += 1) {
        for (let x = xs[col]; x < xs[col + 1]; x += 1) {
          const i = (y * width + x) * 4;
          data[i] = r;
          data[i + 1] = g;
          data[i + 2] = b;
          data[i + 3] = 255;
        }
      }
    }
  }
  return data;
}

function makeCanvas(doc, width, height) {
  const canvas = doc.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  return canvas;
}

function canvasToPng(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error('PNG encoding failed'))), 'image/png');
  });
}

/** Trigger a local download for a Blob without any network request. */
export function saveBlob(blob, filename, doc = globalThis.document) {
  const url = URL.createObjectURL(blob);
  const link = doc.createElement('a');
  link.href = url;
  link.download = filename;
  link.hidden = true;
  doc.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

export function timestampedName(prefix, now = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${prefix}-${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}`
    + `-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}.png`;
}

async function decodeImage(blob, doc) {
  if (typeof globalThis.createImageBitmap === 'function') {
    try {
      return await globalThis.createImageBitmap(blob, { imageOrientation: 'from-image' });
    } catch {
      // Fall through to the <img> decoder, which supports a few more formats on some browsers.
    }
  }
  const url = URL.createObjectURL(blob);
  try {
    const image = doc.createElement('img');
    image.src = url;
    await image.decode();
    return image;
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** A fictional "customer dashboard" drawn from scratch, for trying the pad without real data. */
export function createDemoScreenshotCanvas(labels, doc = globalThis.document) {
  const canvas = makeCanvas(doc, 1400, 820);
  const ctx = canvas.getContext('2d');
  const sans = 'system-ui, "Segoe UI", "Yu Gothic UI", Meiryo, sans-serif';
  const mono = 'ui-monospace, Consolas, monospace';
  const box = (x, y, w, h, color) => {
    ctx.fillStyle = color;
    ctx.fillRect(x, y, w, h);
  };
  const text = (value, x, y, { size = 24, color = '#1f2937', family = sans, weight = 400 } = {}) => {
    ctx.fillStyle = color;
    ctx.font = `${weight} ${size}px ${family}`;
    ctx.fillText(value, x, y);
  };

  box(0, 0, 1400, 820, '#eef2f7');
  box(0, 0, 1400, 86, '#1e293b');
  text(labels.title, 40, 54, { size: 30, color: '#f8fafc', weight: 700 });
  box(1150, 24, 210, 40, '#dc2626');
  text(labels.badge, 1170, 52, { size: 22, color: '#ffffff', weight: 700 });

  box(40, 120, 1320, 380, '#ffffff');
  const columns = [70, 450, 700, 1120];
  [labels.colCompany, labels.colPerson, labels.colMail, labels.colAmount]
    .forEach((heading, i) => text(heading, columns[i], 170, { size: 22, color: '#64748b', weight: 700 }));
  const rows = [
    [labels.company1, labels.person1, 'taro@kakuu-shoji.example', '¥12,400,000'],
    [labels.company2, labels.person2, 'hanako@kakuu-seimitsu.example', '¥8,950,000'],
    [labels.company3, labels.person3, 'jiro@sample-butsuryu.example', '¥3,210,000']
  ];
  rows.forEach((row, index) => {
    const y = 250 + index * 92;
    box(60, y - 52, 1280, 2, '#e2e8f0');
    row.forEach((value, i) => text(value, columns[i], y, { size: i === 2 ? 20 : 24 }));
  });

  box(40, 530, 1320, 220, '#0f172a');
  text(labels.keyLabel, 70, 585, { size: 22, color: '#94a3b8' });
  text('sk-demo-FICTIONAL-9f8a7b6c5d4e3f2a1b0c', 70, 630, { size: 28, color: '#f87171', family: mono });
  text(labels.hostLabel, 70, 685, { size: 22, color: '#94a3b8' });
  text('postgres://demo:not-a-real-pass@192.0.2.45:5432/customers', 70, 726, { size: 26, color: '#7dd3fc', family: mono });
  text(labels.note, 40, 794, { size: 20, color: '#64748b' });
  return canvas;
}

export class ScreenshotRedactor {
  /**
   * @param {HTMLCanvasElement} canvas visible canvas
   * @param {{ onChange?: () => void, doc?: Document }} [options]
   */
  constructor(canvas, { onChange = () => {}, doc = globalThis.document } = {}) {
    this.canvas = canvas;
    this.doc = doc;
    this.onChange = onChange;
    this.mode = 'blackout';
    this.base = null;
    this.downscaled = false;
    this.history = [[]];
    this.index = 0;
    this.drag = null;
    this.activePointerId = null; // only the first finger draws
    this.generation = 0;
    this.bindPointer();
  }

  get hasImage() { return this.base !== null; }
  get ops() { return this.history[this.index]; }
  get canUndo() { return this.index > 0; }
  get canRedo() { return this.index < this.history.length - 1; }
  get width() { return this.base?.width ?? 0; }
  get height() { return this.base?.height ?? 0; }

  setMode(mode) {
    this.mode = mode === 'pixelate' ? 'pixelate' : 'blackout';
  }

  /** Returns false when the load was superseded (newer load, discard or burn). */
  async load(blob) {
    if (!blob || blob.size > MAX_IMAGE_BYTES) throw new ImageLoadError('tooLarge');
    if (blob.type && !ACCEPTED_TYPES.has(blob.type)) throw new ImageLoadError('unsupported');
    const generation = ++this.generation;
    if (typeof blob.arrayBuffer === 'function') {
      let bytes;
      try {
        bytes = new Uint8Array(await blob.arrayBuffer());
      } catch {
        throw new ImageLoadError('failed');
      }
      if (generation !== this.generation) return false;
      const header = readImageDimensionsFromBytes(bytes);
      if (header && exceedsSourceLimit(header.width, header.height)) throw new ImageLoadError('tooLarge');
    }
    let source;
    try {
      source = await decodeImage(blob, this.doc);
    } catch {
      throw new ImageLoadError('failed');
    }
    try {
      if (generation !== this.generation) return false;
      const width = source.naturalWidth || source.width;
      const height = source.naturalHeight || source.height;
      if (!width || !height) throw new ImageLoadError('failed');
      // Again after decoding, for the formats whose header is not read above (BMP, AVIF).
      if (exceedsSourceLimit(width, height)) throw new ImageLoadError('tooLarge');
      this.adopt(source, width, height);
      return true;
    } finally {
      source.close?.();
    }
  }

  loadCanvas(source) {
    this.generation += 1;
    this.adopt(source, source.width, source.height);
  }

  adopt(source, width, height) {
    const size = fitWithin(width, height);
    const base = makeCanvas(this.doc, size.width, size.height);
    const ctx = base.getContext('2d');
    // Flatten onto opaque white: nothing can stay hidden underneath transparency.
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, size.width, size.height);
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(source, 0, 0, size.width, size.height);
    this.base = base;
    this.downscaled = size.scaled;
    this.history = [[]];
    this.index = 0;
    this.drag = null;
    this.activePointerId = null;
    this.canvas.width = size.width;
    this.canvas.height = size.height;
    this.render();
    this.onChange();
  }

  commit(ops) {
    this.history = this.history.slice(0, this.index + 1);
    this.history.push(ops);
    this.index += 1;
    this.render();
    this.onChange();
  }

  addRect(rect, mode = this.mode) {
    if (!this.hasImage || !rect) return;
    this.commit([...this.ops, { ...rect, mode }]);
  }

  undo() {
    if (!this.canUndo) return;
    this.index -= 1;
    this.render();
    this.onChange();
  }

  redo() {
    if (!this.canRedo) return;
    this.index += 1;
    this.render();
    this.onChange();
  }

  clear() {
    if (this.hasImage && this.ops.length) this.commit([]);
  }

  /** Drop the image and every redaction from memory. */
  reset() {
    this.generation += 1;
    if (this.base) {
      this.base.width = 0;
      this.base.height = 0;
    }
    this.base = null;
    this.downscaled = false;
    this.history = [[]];
    this.index = 0;
    this.drag = null;
    this.activePointerId = null;
    this.canvas.width = 0;
    this.canvas.height = 0;
    this.onChange();
  }

  paint(ctx) {
    ctx.drawImage(this.base, 0, 0);
    for (const op of this.ops) {
      if (op.mode === 'pixelate') {
        const image = ctx.getImageData(op.x, op.y, op.w, op.h);
        pixelateBuffer(image.data, op.w, op.h);
        ctx.putImageData(image, op.x, op.y);
      } else {
        ctx.fillStyle = '#000000';
        ctx.fillRect(op.x, op.y, op.w, op.h);
      }
    }
  }

  render() {
    if (!this.hasImage) return;
    const ctx = this.canvas.getContext('2d', { willReadFrequently: true });
    this.paint(ctx);
    if (this.drag?.current) {
      const rect = normalizeRect(this.drag.start, this.drag.current, this.width, this.height);
      if (!rect) return;
      ctx.save();
      ctx.lineWidth = Math.max(2, this.width / 600);
      ctx.strokeStyle = '#34d399';
      ctx.setLineDash([10, 6]);
      ctx.fillStyle = 'rgba(52, 211, 153, 0.18)';
      ctx.fillRect(rect.x, rect.y, rect.w, rect.h);
      ctx.strokeRect(rect.x, rect.y, rect.w, rect.h);
      ctx.restore();
    }
  }

  pointFrom(event) {
    const bounds = this.canvas.getBoundingClientRect();
    return {
      x: (event.clientX - bounds.left) * (this.canvas.width / bounds.width),
      y: (event.clientY - bounds.top) * (this.canvas.height / bounds.height)
    };
  }

  bindPointer() {
    const canvas = this.canvas;
    canvas.addEventListener('pointerdown', (event) => {
      if (!this.hasImage || event.button !== 0 || this.activePointerId !== null) return;
      event.preventDefault();
      this.activePointerId = event.pointerId;
      canvas.setPointerCapture?.(event.pointerId);
      this.drag = { start: this.pointFrom(event), current: null };
    });
    canvas.addEventListener('pointermove', (event) => {
      if (!this.drag || event.pointerId !== this.activePointerId) return;
      this.drag.current = this.pointFrom(event);
      this.render();
    });
    canvas.addEventListener('pointerup', (event) => {
      if (!this.drag || event.pointerId !== this.activePointerId) return;
      const { start } = this.drag;
      const end = this.pointFrom(event);
      this.drag = null;
      this.activePointerId = null;
      // A plain click (no real drag) must not create a box.
      if (Math.abs(end.x - start.x) < 3 && Math.abs(end.y - start.y) < 3) {
        this.render();
        return;
      }
      const minSize = this.mode === 'pixelate' ? PIXEL_BLOCK : 1;
      const rect = normalizeRect(start, end, this.width, this.height, minSize);
      if (rect) this.addRect(rect);
      else this.render();
    });
    // A lost capture without a pointerup must not leave the pad stuck on a finger that is gone.
    const abort = (event) => {
      if (event.pointerId !== this.activePointerId) return;
      this.drag = null;
      this.activePointerId = null;
      this.render();
    };
    canvas.addEventListener('pointercancel', abort);
    canvas.addEventListener('lostpointercapture', abort);
  }

  /** Encode from a fresh canvas so the drag preview can never leak into the file. */
  async toBlob() {
    if (!this.hasImage) throw new Error('no image');
    const output = makeCanvas(this.doc, this.width, this.height);
    this.paint(output.getContext('2d', { willReadFrequently: true }));
    return canvasToPng(output);
  }

  async copyPng() {
    if (!globalThis.ClipboardItem || !globalThis.navigator?.clipboard?.write) {
      throw new Error('clipboard unavailable');
    }
    const item = new globalThis.ClipboardItem({ 'image/png': this.toBlob() });
    await globalThis.navigator.clipboard.write([item]);
  }

  async downloadPng() {
    const blob = await this.toBlob();
    saveBlob(blob, timestampedName('promptcloak-redacted'), this.doc);
  }
}
