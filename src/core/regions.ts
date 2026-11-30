/**
 * Bookkeeping for "which parts of the document did the user just type or paste?".
 * Regions are offset ranges in the current document text and are shifted as edits arrive,
 * so they stay correct while the user keeps typing before the debounced scan runs.
 */

export type EntrySource = 'paste' | 'typing';

export interface Region {
  start: number;
  end: number;
  source: EntrySource;
}

/** The shape of vscode.TextDocumentContentChangeEvent that matters here. */
export interface ContentChange {
  rangeOffset: number;
  rangeLength: number;
  text: string;
}

/** Inserting this many non-blank characters at once counts as a paste (or a similar bulk insert). */
export const PASTE_THRESHOLD = 8;

export function classifyChange(change: ContentChange): EntrySource {
  return change.text.trim().length >= PASTE_THRESHOLD ? 'paste' : 'typing';
}

export function mergeRegions(regions: readonly Region[]): Region[] {
  const sorted = [...regions].sort((a, b) => a.start - b.start || a.end - b.end);
  const out: Region[] = [];
  for (const r of sorted) {
    const last = out[out.length - 1];
    if (last && r.start <= last.end) {
      last.end = Math.max(last.end, r.end);
      if (r.source === 'paste') {
        last.source = 'paste';
      }
    } else {
      out.push({ ...r });
    }
  }
  return out;
}

/**
 * Updates regions for one content change (VS Code applies a change event's changes in order,
 * each relative to the text produced by the previous one). `source` marks the inserted text as
 * a new region; pass null for edits that should only shift existing regions (undo, formatters…).
 */
export function applyChange(regions: readonly Region[], change: ContentChange, source: EntrySource | null): Region[] {
  const delStart = change.rangeOffset;
  const delEnd = change.rangeOffset + change.rangeLength;
  const insEnd = delStart + change.text.length;
  const delta = change.text.length - change.rangeLength;
  const out: Region[] = [];
  for (const r of regions) {
    if (r.end <= delStart && !(r.end === delStart && r.start === delStart && change.rangeLength > 0)) {
      out.push({ ...r }); // entirely before the change
    } else if (r.start >= delEnd) {
      out.push({ ...r, start: r.start + delta, end: r.end + delta }); // entirely after
    } else {
      // Overlaps the replaced text: it now spans the edited area.
      const start = Math.min(r.start, delStart);
      const end = Math.max(insEnd, r.end <= delEnd ? insEnd : r.end + delta);
      out.push({ start, end, source: r.source });
    }
  }
  if (source) {
    out.push({ start: delStart, end: insEnd, source });
  }
  return mergeRegions(out);
}

/**
 * The slice of text to scan for a region: the full lines it touches, limited to `context`
 * characters on either side (minified files have very long lines) and `maxLength` in total.
 */
export function scanWindow(
  region: Region,
  lineStart: number,
  lineEnd: number,
  context = 2048,
  maxLength = 2_000_000,
): { start: number; end: number } {
  const start = Math.max(lineStart, region.start - context);
  const end = Math.min(lineEnd, Math.max(region.end + context, start), start + maxLength);
  return { start, end: Math.max(start, end) };
}

/** True if [start, end] touches the region (inclusive, so a key ending at the caret counts). */
export function touches(start: number, end: number, region: { start: number; end: number }): boolean {
  return start <= region.end && end >= region.start;
}

/**
 * True if the region's text is part of [start, end): inserted text overlapping it, or a deletion
 * point strictly inside it. Merely touching the edges does not count.
 */
export function overlaps(start: number, end: number, region: { start: number; end: number }): boolean {
  if (region.start === region.end) {
    return start < region.start && end > region.start;
  }
  return start < region.end && end > region.start;
}
