import * as assert from 'assert';
import { applyChange, classifyChange, ContentChange, mergeRegions, overlaps, Region, scanWindow, touches } from '../../core/regions';

/** Applies a change to a string the same way VS Code does. */
function edit(text: string, c: ContentChange): string {
  return text.slice(0, c.rangeOffset) + c.text + text.slice(c.rangeOffset + c.rangeLength);
}

describe('regions', () => {
  it('classifies bulk inserts as pastes and keystrokes as typing', () => {
    assert.strictEqual(classifyChange({ rangeOffset: 0, rangeLength: 0, text: 'a' }), 'typing');
    assert.strictEqual(classifyChange({ rangeOffset: 0, rangeLength: 0, text: '""' }), 'typing');
    assert.strictEqual(classifyChange({ rangeOffset: 0, rangeLength: 0, text: '\n        ' }), 'typing');
    assert.strictEqual(classifyChange({ rangeOffset: 0, rangeLength: 3, text: 'ghp_abcdefgh' }), 'paste');
  });

  it('accumulates consecutive keystrokes into one region', () => {
    let regions: Region[] = [];
    let text = 'const k = "";';
    for (const ch of 'abcdef') {
      const at = text.indexOf('"') + 1 + (text.match(/"([^"]*)"/)?.[1].length ?? 0);
      const change = { rangeOffset: at, rangeLength: 0, text: ch };
      text = edit(text, change);
      regions = applyChange(regions, change, 'typing');
    }
    assert.strictEqual(text, 'const k = "abcdef";');
    assert.deepStrictEqual(regions, [{ start: 11, end: 17, source: 'typing' }]);
    assert.strictEqual(text.slice(regions[0].start, regions[0].end), 'abcdef');
  });

  it('shifts regions when text is inserted or deleted before them', () => {
    const regions: Region[] = [{ start: 20, end: 30, source: 'paste' }];
    assert.deepStrictEqual(applyChange(regions, { rangeOffset: 0, rangeLength: 0, text: 'xxxxx' }, null), [{ start: 25, end: 35, source: 'paste' }]);
    assert.deepStrictEqual(applyChange(regions, { rangeOffset: 5, rangeLength: 10, text: '' }, null), [{ start: 10, end: 20, source: 'paste' }]);
    assert.deepStrictEqual(applyChange(regions, { rangeOffset: 40, rangeLength: 2, text: 'y' }, null), regions);
  });

  it('clamps regions when their text is partly replaced', () => {
    const regions: Region[] = [{ start: 10, end: 20, source: 'typing' }];
    // Replace 15..25 with 2 chars: the region now runs 10..17.
    assert.deepStrictEqual(applyChange(regions, { rangeOffset: 15, rangeLength: 10, text: 'ab' }, null), [{ start: 10, end: 17, source: 'typing' }]);
    // Delete the whole region: it collapses to the deletion point.
    assert.deepStrictEqual(applyChange(regions, { rangeOffset: 5, rangeLength: 20, text: '' }, null), [{ start: 5, end: 5, source: 'typing' }]);
  });

  it('keeps an empty region for deletions so the touched line is still scanned', () => {
    assert.deepStrictEqual(applyChange([], { rangeOffset: 7, rangeLength: 1, text: '' }, 'typing'), [{ start: 7, end: 7, source: 'typing' }]);
  });

  it('marks merged regions as pasted if any part was pasted', () => {
    assert.deepStrictEqual(
      mergeRegions([
        { start: 0, end: 5, source: 'typing' },
        { start: 5, end: 20, source: 'paste' },
        { start: 30, end: 31, source: 'typing' },
      ]),
      [
        { start: 0, end: 20, source: 'paste' },
        { start: 30, end: 31, source: 'typing' },
      ],
    );
  });

  it('stays consistent with the text across random edit sequences', () => {
    // Property test: a marker pasted into the text must stay inside its tracked region.
    let seed = 42;
    const rnd = (n: number) => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed % n;
    };
    for (let round = 0; round < 300; round++) {
      let text = 'lorem ipsum dolor sit amet '.repeat(4);
      const at = rnd(text.length);
      const paste = { rangeOffset: at, rangeLength: 0, text: 'SECRET_MARKER' };
      text = edit(text, paste);
      let regions = applyChange([], paste, 'paste');
      for (let i = 0; i < 20; i++) {
        const markerAt = text.indexOf('SECRET_MARKER');
        let offset = rnd(text.length + 1);
        // Edits elsewhere only: never inside the marker itself.
        if (offset > markerAt && offset < markerAt + 13) {
          offset = markerAt;
        }
        const maxLen = offset <= markerAt ? markerAt - offset : text.length - offset;
        const change = { rangeOffset: offset, rangeLength: rnd(Math.min(4, maxLen) + 1), text: 'z'.repeat(rnd(3)) };
        text = edit(text, change);
        regions = applyChange(regions, change, null);
      }
      const markerAt = text.indexOf('SECRET_MARKER');
      assert.ok(
        regions.some((r) => r.start <= markerAt && r.end >= markerAt + 13),
        `round ${round}: marker at ${markerAt} not covered by ${JSON.stringify(regions)}`,
      );
    }
  });

  it('overlaps() ignores keys that merely touch an edit (Enter after a key, joined lines)', () => {
    // Key at [10, 20); Enter typed at 20 inserts [20, 21).
    assert.ok(!overlaps(10, 20, { start: 20, end: 21 }));
    assert.ok(touches(10, 20, { start: 20, end: 21 }));
    // Typing the last character of a key does overlap it.
    assert.ok(overlaps(10, 21, { start: 20, end: 21 }));
    // Deletions: only a point strictly inside the key counts.
    assert.ok(!overlaps(10, 20, { start: 20, end: 20 }));
    assert.ok(!overlaps(10, 20, { start: 10, end: 10 }));
    assert.ok(overlaps(10, 20, { start: 15, end: 15 }));
  });

  it('scans whole lines but caps very long ones', () => {
    assert.deepStrictEqual(scanWindow({ start: 50, end: 60, source: 'typing' }, 40, 100), { start: 40, end: 100 });
    assert.deepStrictEqual(scanWindow({ start: 50_000, end: 50_010, source: 'typing' }, 0, 1_000_000), { start: 47_952, end: 52_058 });
  });
});
