import * as vscode from 'vscode';
import type { Finding, SecretDetector } from '../core/detector';
import { fingerprint } from '../core/redact';
import { applyChange, classifyChange, EntrySource, mergeRegions, overlaps, Region, scanWindow, touches } from '../core/regions';
import type { GuardConfig } from './config';

/** A secret the user just typed or pasted; offsets are document offsets. */
export interface Entry {
  finding: Finding;
  source: EntrySource;
}

/** Documents in these schemes are places a user can type a key into. */
export const WATCHED_SCHEMES = new Set([
  'file',
  'untitled',
  'vscode-notebook-cell',
  'vscode-scm', // the Source Control commit message box
  'vscode-userdata', // settings.json, keybindings, snippets
  'vscode-vfs', // GitHub/Azure Repos virtual workspaces
  'vscode-remote',
  'vsls', // Live Share
  'gist', // GistPad
]);

/** File-backed schemes, where VS Code can also change the text by reloading it from disk. */
const FILE_BACKED = new Set(['file', 'vscode-userdata', 'vscode-remote']);

/** Documents larger than this skip the "what was already there" baseline scan. */
const MAX_BASELINE_CHARS = 2_000_000;

/** How long to wait for VS Code to mark a document dirty before treating a change as a reload. */
const CONFIRM_TIMEOUT_MS = 1000;

interface DocState {
  /** Typed/pasted text not scanned yet. */
  pending: Region[];
  /** Fingerprints of secrets that were in the document before the user started editing it. */
  baseline?: Set<string>;
  /** Fingerprints already reported for this document. */
  reported: Set<string>;
  timer?: ReturnType<typeof setTimeout>;
  /** A typed key was skipped because the caret was still at its end; re-check on cursor moves. */
  deferred: boolean;
  /**
   * Set when text changed while the document looked unmodified. The isDirty flag VS Code passes
   * with a change event still describes the state before the change; the dirty state follows in
   * a separate event. A user edit makes the document dirty, a reload from disk leaves it clean.
   */
  unconfirmed?: { timer: ReturnType<typeof setTimeout>; paste: boolean };
}

/**
 * Turns document edits into "the user entered this secret" events:
 * - pastes (bulk inserts) are scanned immediately;
 * - typing is scanned after a pause, and not while the caret still sits at the end of the token;
 * - secrets that were already in the document before the user's first edit are ignored, as are
 *   reloads from disk, undo/redo and edits to documents the user isn't working in.
 */
export class EditWatcher implements vscode.Disposable {
  private readonly states = new Map<string, DocState>();
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly detector: () => SecretDetector,
    private readonly config: () => GuardConfig,
    private readonly onEntries: (doc: vscode.TextDocument, entries: Entry[]) => Promise<void>,
    private readonly log: vscode.LogOutputChannel,
  ) {
    this.disposables.push(
      vscode.workspace.onDidChangeTextDocument((e) => this.guard(() => this.onChange(e))),
      vscode.window.onDidChangeTextEditorSelection((e) => this.guard(() => this.onSelection(e))),
      vscode.workspace.onWillSaveTextDocument((e) => this.guard(() => this.onWillSave(e))),
      vscode.window.onDidChangeActiveTextEditor((editor) => this.flushOthers(editor?.document)),
      vscode.window.onDidChangeWindowState((s) => {
        if (!s.focused) {
          this.flushOthers(undefined);
        }
      }),
      vscode.workspace.onDidCloseTextDocument((doc) => this.forgetDocument(doc)),
    );
  }

  dispose(): void {
    this.reset();
    vscode.Disposable.from(...this.disposables).dispose();
  }

  /** Lets a secret be reported again (e.g. after it was removed from the document). */
  forgetFingerprint(doc: vscode.TextDocument, fp: string): void {
    this.states.get(doc.uri.toString())?.reported.delete(fp);
  }

  /** Scans everything still waiting for a typing pause. */
  async flushAll(): Promise<void> {
    const docs = vscode.workspace.textDocuments.filter((d) => this.states.get(d.uri.toString())?.pending.length);
    await Promise.all(docs.map((d) => this.flush(d, true)));
  }

  reset(): void {
    for (const s of this.states.values()) {
      clearTimeout(s.timer);
      clearTimeout(s.unconfirmed?.timer);
    }
    this.states.clear();
  }

  private guard(fn: () => void): void {
    try {
      fn();
    } catch (err) {
      this.log.error('API Key Guard: edit handling failed', err as Error);
    }
  }

  private isUserEdit(doc: vscode.TextDocument): boolean {
    if (doc.uri.scheme === 'vscode-scm') {
      return true; // the commit message box is never the active text editor
    }
    // Refactorings, formatters and other extensions also edit background documents; only the
    // document in the focused editor is being typed or pasted into.
    return vscode.window.activeTextEditor?.document === doc;
  }

  private onChange(e: vscode.TextDocumentChangeEvent): void {
    const doc = e.document;
    const key = doc.uri.toString();
    let state = this.states.get(key);
    if (e.contentChanges.length === 0) {
      // Dirty-state notification: confirms that an earlier change was an edit, not a reload.
      if (state?.unconfirmed && doc.isDirty) {
        this.confirm(doc, state);
      }
      return;
    }
    const cfg = this.config();
    const userEdit = cfg.enabled && WATCHED_SCHEMES.has(doc.uri.scheme) && e.reason === undefined && this.isUserEdit(doc);
    if (!state && !userEdit) {
      return;
    }
    if (!state) {
      state = { pending: [], reported: new Set(), deferred: false };
      this.states.set(key, state);
    }

    let regions = state.pending;
    // A dirty-state event follows every edit immediately. If another change arrives while an
    // earlier one is still unconfirmed and the document is still clean, the earlier change was a
    // reload from disk: drop it and treat what it brought in as pre-existing.
    const settledReload = state.unconfirmed !== undefined && !doc.isDirty;
    if (settledReload && state.unconfirmed) {
      clearTimeout(state.unconfirmed.timer);
      state.unconfirmed = undefined;
      regions = [];
    }
    let pasted = false;
    let added = false;
    for (const change of e.contentChanges) {
      let source: EntrySource | null = null;
      if (userEdit) {
        const kind = classifyChange(change);
        if ((kind === 'paste' && cfg.scanPastes) || (kind === 'typing' && cfg.scanTyping)) {
          source = kind;
        }
      }
      regions = applyChange(regions, change, source);
      pasted ||= source === 'paste';
      added ||= source !== null;
    }
    state.pending = regions;
    if (settledReload) {
      const existing = this.baselineOf(doc, regions);
      state.baseline = state.baseline ? new Set([...state.baseline, ...existing]) : existing;
    }
    if (!added) {
      return;
    }
    state.baseline ??= this.baselineOf(doc, regions);

    if (state.unconfirmed || (FILE_BACKED.has(doc.uri.scheme) && !doc.isDirty)) {
      const s = state;
      const unconfirmed = (s.unconfirmed ??= {
        paste: false,
        timer: setTimeout(() => this.guard(() => this.confirmTimedOut(doc, s)), CONFIRM_TIMEOUT_MS),
      });
      unconfirmed.paste ||= pasted;
      if (doc.isDirty) {
        this.confirm(doc, state);
      }
      return;
    }
    if (pasted) {
      void this.flush(doc, false);
    } else {
      this.schedule(doc, state, cfg.typingDelay);
    }
  }

  private confirm(doc: vscode.TextDocument, state: DocState): void {
    const pending = state.unconfirmed;
    if (!pending) {
      return;
    }
    clearTimeout(pending.timer);
    state.unconfirmed = undefined;
    if (pending.paste) {
      void this.flush(doc, false);
    } else {
      this.schedule(doc, state, this.config().typingDelay);
    }
  }

  private confirmTimedOut(doc: vscode.TextDocument, state: DocState): void {
    if (!state.unconfirmed || doc.isClosed) {
      return;
    }
    if (doc.isDirty) {
      this.confirm(doc, state);
      return;
    }
    // Still clean: the text came from disk (checkout, pull, another program), not the user.
    // Whatever keys it contains count as pre-existing.
    state.unconfirmed = undefined;
    state.pending = [];
    for (const fp of this.baselineOf(doc, [])) {
      state.baseline?.add(fp);
    }
  }

  private onWillSave(e: vscode.TextDocumentWillSaveEvent): void {
    const state = this.states.get(e.document.uri.toString());
    if (!state) {
      return;
    }
    if (state.unconfirmed) {
      // An explicit save also runs for unmodified documents, so only a dirty one confirms the edit.
      if (!e.document.isDirty) {
        return;
      }
      clearTimeout(state.unconfirmed.timer);
      state.unconfirmed = undefined;
    }
    if (e.reason !== vscode.TextDocumentSaveReason.AfterDelay) {
      void this.flush(e.document, true);
    } else if (state.pending.length > 0 && !state.timer) {
      this.schedule(e.document, state, this.config().typingDelay);
    }
  }

  private onSelection(e: vscode.TextEditorSelectionChangeEvent): void {
    const doc = e.textEditor.document;
    const state = this.states.get(doc.uri.toString());
    if (state?.deferred && !state.unconfirmed) {
      this.schedule(doc, state, this.config().typingDelay);
    }
  }

  private schedule(doc: vscode.TextDocument, state: DocState, delay: number): void {
    clearTimeout(state.timer);
    state.timer = setTimeout(() => {
      state.timer = undefined;
      void this.flush(doc, false);
    }, delay);
  }

  private flushOthers(except: vscode.TextDocument | undefined): void {
    for (const doc of vscode.workspace.textDocuments) {
      if (doc !== except && this.states.get(doc.uri.toString())?.pending.length) {
        void this.flush(doc, true);
      }
    }
  }

  private forgetDocument(doc: vscode.TextDocument): void {
    const state = this.states.get(doc.uri.toString());
    if (state) {
      clearTimeout(state.timer);
      clearTimeout(state.unconfirmed?.timer);
    }
    this.states.delete(doc.uri.toString());
  }

  /** Fingerprints of secrets already in the document, excluding what the user just entered. */
  private baselineOf(doc: vscode.TextDocument, fresh: readonly Region[]): Set<string> {
    const text = doc.getText();
    if (text.length > MAX_BASELINE_CHARS) {
      return new Set();
    }
    // Only keys the new text actually overlaps are "new". Keys that merely end where the user
    // pressed Enter (or start where they joined two lines) were already there.
    const existing = this.detector()
      .scan(text, { minConfidence: 'low', maxFindings: 1000 })
      .filter((f) => !fresh.some((r) => overlaps(f.start, f.end, r)));
    return new Set(existing.map((f) => fingerprint(f.secret)));
  }

  private caretOffsets(doc: vscode.TextDocument): number[] {
    return vscode.window.visibleTextEditors
      .filter((ed) => ed.document === doc)
      .flatMap((ed) => ed.selections.map((s) => doc.offsetAt(s.active)));
  }

  /** Scans pending regions. `force` ignores the caret (used on save, focus loss, editor switch). */
  async flush(doc: vscode.TextDocument, force: boolean): Promise<void> {
    const key = doc.uri.toString();
    const state = this.states.get(key);
    if (!state) {
      return;
    }
    clearTimeout(state.timer);
    state.timer = undefined;
    if (state.unconfirmed) {
      if (!doc.isDirty) {
        return; // not yet known to be a user edit; confirm()/confirmTimedOut() decide
      }
      clearTimeout(state.unconfirmed.timer);
      state.unconfirmed = undefined;
    }
    if (state.pending.length === 0) {
      return;
    }
    if (doc.isClosed) {
      this.states.delete(key);
      return;
    }
    const cfg = this.config();
    const detector = this.detector();
    const regions = state.pending;
    state.pending = [];
    state.deferred = false;
    const carets = force ? [] : this.caretOffsets(doc);
    const docEnd = doc.offsetAt(doc.lineAt(doc.lineCount - 1).range.end);

    const entries: Entry[] = [];
    const keep: Region[] = [];
    const seen = new Set<string>();
    for (const region of regions) {
      const r = { ...region, start: Math.min(region.start, docEnd), end: Math.min(region.end, docEnd) };
      const lineStart = doc.offsetAt(new vscode.Position(doc.positionAt(r.start).line, 0));
      const lineEnd = doc.offsetAt(doc.lineAt(doc.positionAt(r.end).line).range.end);
      const win = scanWindow(r, lineStart, lineEnd);
      const text = doc.getText(new vscode.Range(doc.positionAt(win.start), doc.positionAt(win.end)));
      let deferred = false;
      for (const f of detector.scan(text, { minConfidence: cfg.minimumConfidence })) {
        const start = win.start + f.start;
        const end = win.start + f.end;
        if (!touches(start, end, r)) {
          continue; // on the same line, but not something the user just entered
        }
        if (r.source === 'typing' && carets.some((c) => c >= start && c <= end)) {
          deferred = true; // still typing this token
          continue;
        }
        const fp = fingerprint(f.secret);
        if (state.baseline?.has(fp) || state.reported.has(fp) || seen.has(fp)) {
          continue;
        }
        seen.add(fp);
        entries.push({ finding: { ...f, start, end }, source: r.source });
      }
      if (deferred) {
        keep.push(r);
      }
    }
    if (keep.length > 0) {
      state.pending = mergeRegions([...keep, ...state.pending]);
      state.deferred = true;
    }
    if (entries.length === 0) {
      return;
    }
    for (const e of entries) {
      state.reported.add(fingerprint(e.finding.secret));
    }
    try {
      await this.onEntries(doc, entries);
    } catch (err) {
      this.log.error('API Key Guard: reporting failed', err as Error);
    }
  }
}
