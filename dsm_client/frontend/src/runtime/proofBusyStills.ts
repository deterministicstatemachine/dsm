// SPDX-License-Identifier: Apache-2.0
// While a proof job runs on this device (proof.busy, from the SDK), every animated image on the page holds its
// current frame. The WebView decodes and repaints a looping GIF at the GIF's own frame delay (the ERA coin's is
// 20 ms: fifty repaints a second, on the wallet screen six times over), and that work competes with the prover for
// the CPU. CSS cannot pause a GIF, so each one shows a still of its frame, drawn once per source, until the job ends.

import logger from '../utils/logger';

/** The attribute that keeps an image's own source while it shows a still. */
const OWN_SRC = 'data-proof-still-src';

/** One still per source, drawn the first time a job finds it. */
const stills = new Map<string, string>();

let watching: MutationObserver | null = null;

/** Sources that may animate: GIF files and GIF data, and the blob URLs TokenCoin makes of its coin GIFs. */
function mayAnimate(src: string): boolean {
  return /\.gif([?#]|$)/i.test(src) || src.startsWith('data:image/gif') || src.startsWith('blob:');
}

function stillOf(img: HTMLImageElement, src: string): string | null {
  const known = stills.get(src);
  if (known) return known;
  const canvas = document.createElement('canvas');
  canvas.width = img.naturalWidth;
  canvas.height = img.naturalHeight;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    logger.warn('[proofBusyStills] no 2d context: the image keeps animating');
    return null;
  }
  ctx.drawImage(img, 0, 0);
  try {
    const drawn = canvas.toDataURL('image/png');
    stills.set(src, drawn);
    return drawn;
  } catch (e) {
    // A source the page may not read back (another origin) keeps animating; the job is unaffected.
    logger.warn('[proofBusyStills] no still for an image: it keeps animating', e);
    return null;
  }
}

function hold(img: HTMLImageElement): void {
  if (img.hasAttribute(OWN_SRC)) return;
  const src = img.currentSrc || img.src;
  if (!src || !mayAnimate(src) || !img.complete || img.naturalWidth === 0) return;
  const still = stillOf(img, src);
  if (!still) return;
  img.setAttribute(OWN_SRC, img.getAttribute('src') ?? src);
  img.src = still;
}

function release(img: HTMLImageElement): void {
  const own = img.getAttribute(OWN_SRC);
  if (own === null) return;
  img.removeAttribute(OWN_SRC);
  img.src = own;
}

/** Hold an image added while a job runs once it has loaded; the listener goes when it has run. */
function holdWhenLoaded(img: HTMLImageElement): void {
  hold(img);
  const loaded = () => {
    img.removeEventListener('load', loaded);
    hold(img);
  };
  img.addEventListener('load', loaded);
}

/**
 * A job started (`running`): hold every animated image, and any the page adds or re-sources, until it ends.
 * It ended: every held image shows its own source again.
 */
export function holdAnimatedImagesWhile(running: boolean): void {
  if (!running) {
    watching?.disconnect();
    watching = null;
    document.querySelectorAll(`img[${OWN_SRC}]`).forEach((i) => release(i as HTMLImageElement));
    return;
  }
  document.querySelectorAll('img').forEach(hold);
  if (watching) return;
  watching = new MutationObserver((records) => {
    for (const r of records) {
      if (r.type === 'attributes' && r.target instanceof HTMLImageElement) {
        const img = r.target;
        // The page gave a held image a new source: that source is its own now, held in turn.
        if (img.hasAttribute(OWN_SRC) && !img.src.startsWith('data:image/png')) img.removeAttribute(OWN_SRC);
        holdWhenLoaded(img);
      }
      r.addedNodes.forEach((n) => {
        if (n instanceof HTMLImageElement) holdWhenLoaded(n);
        if (n instanceof Element) n.querySelectorAll('img').forEach(holdWhenLoaded);
      });
    }
  });
  // The page's whole tree is watched while the job runs: images added anywhere, and new sources (an attribute
  // filter watches those attributes).
  watching.observe(document.body, { subtree: running, childList: running, attributeFilter: ['src'] });
}
