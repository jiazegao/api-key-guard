import * as vscode from 'vscode';
import type { Finding, SecretDetector } from '../core/detector';
import { assessLocation, LocationVerdict, Risk, RISK_RANK } from '../core/location';
import { fingerprint, redact } from '../core/redact';
import type { EntrySource } from '../core/regions';
import { CONFIDENCE_RANK } from '../core/rules';
import { GuardConfig, readConfig } from './config';
import type { EditWatcher } from './editWatcher';
import type { IgnoreStore } from './ignoreStore';
import type { LocationService } from './locationService';

export const DIAGNOSTIC_SOURCE = 'API Key Guard';

export type ReportSource = EntrySource | 'scan';

export interface TrackedSecret {
  id: string;
  /** Last known position (document offsets) and details. */
  finding: Finding;
  fingerprint: string;
  verdict: LocationVerdict;
  source: ReportSource;
}

/** What other code (and tests) may learn about a detection: never the secret itself. */
export interface ReportEvent {
  uri: string;
  ruleId: string;
  ruleName: string;
  risk: Risk;
  where: string;
  summary: string;
  source: ReportSource | 'terminal';
  redacted: string;
  fingerprint: string;
  notified: boolean;
}

export interface FixAction {
  id: 'moveToEnv' | 'addToGitignore' | 'untrackFile' | 'removeSecret';
  /** Short button label, e.g. "Move to .env". */
  title: string;
  /** Longer Quick Fix label, e.g. "Move OpenAI API key to .env". */
  longTitle: string;
  run(): Promise<void>;
}

export interface FixProvider {
  available(doc: vscode.TextDocument, secret: TrackedSecret): Promise<FixAction[]>;
}

const VERB: Record<ReportSource, string> = { paste: 'pasted into', typing: 'typed into', scan: 'found in' };

function nearestOccurrence(text: string, needle: string, near: number): number {
  let best = -1;
  for (let i = text.indexOf(needle); i !== -1; i = text.indexOf(needle, i + 1)) {
    if (best === -1 || Math.abs(i - near) < Math.abs(best - near)) {
      best = i;
    }
  }
  return best;
}

/**
 * Decides whether an entered key is in an unsafe place, keeps unsafe keys underlined while the
 * user edits, and tells the user — once per key — with a fix they can apply in one click.
 */
export class AlertManager implements vscode.Disposable {
  private readonly diagnostics = vscode.languages.createDiagnosticCollection('api-key-guard');
  private readonly tracked = new Map<string, TrackedSecret[]>();
  private readonly refreshTimers = new Map<string, ReturnType<typeof setTimeout>>();
  /** Fingerprints of keys entered in untitled editors, to catch "Save As" into an unsafe file. */
  private readonly untitledSecrets = new Set<string>();
  private readonly reportEmitter = new vscode.EventEmitter<ReportEvent>();
  private readonly changeEmitter = new vscode.EventEmitter<void>();
  private readonly disposables: vscode.Disposable[] = [];
  private nextId = 1;
  /** Bumped when protection is paused, so in-flight async work doesn't resurrect warnings. */
  private generation = 0;
  fixes?: FixProvider;
  watcher?: EditWatcher;

  readonly onDidReport = this.reportEmitter.event;
  /** Fires when the set of tracked unsafe keys changes (for the status bar). */
  readonly onDidChangeTracked = this.changeEmitter.event;

  constructor(
    private readonly locations: LocationService,
    private readonly ignores: IgnoreStore,
    private readonly detector: () => SecretDetector,
    private readonly log: vscode.LogOutputChannel,
  ) {
    this.disposables.push(
      this.diagnostics,
      this.reportEmitter,
      this.changeEmitter,
      vscode.workspace.onDidChangeTextDocument((e) => this.scheduleRefresh(e.document)),
      vscode.workspace.onDidCloseTextDocument((doc) => this.forget(doc)),
      vscode.workspace.onDidSaveTextDocument((doc) => void this.onSave(doc)),
    );
  }

  dispose(): void {
    for (const t of this.refreshTimers.values()) {
      clearTimeout(t);
    }
    vscode.Disposable.from(...this.disposables).dispose();
  }

  /** Unsafe keys currently tracked in a document. */
  trackedIn(doc: vscode.TextDocument | vscode.Uri): readonly TrackedSecret[] {
    const uri = 'uri' in doc ? doc.uri : doc;
    return this.tracked.get(uri.toString()) ?? [];
  }

  find(doc: vscode.TextDocument, id: string): TrackedSecret | undefined {
    return this.trackedIn(doc).find((t) => t.id === id);
  }

  /** The tracked key under a diagnostic range. */
  trackedAt(doc: vscode.TextDocument, range: vscode.Range): TrackedSecret | undefined {
    return this.trackedIn(doc).find((t) => {
      const r = new vscode.Range(doc.positionAt(t.finding.start), doc.positionAt(t.finding.end));
      return r.intersection(range) !== undefined;
    });
  }

  /** Current offsets of a tracked key, or undefined if it is no longer in the document. */
  locate(doc: vscode.TextDocument, t: TrackedSecret): { start: number; end: number } | undefined {
    const at = nearestOccurrence(doc.getText(), t.finding.secret, t.finding.start);
    return at === -1 ? undefined : { start: at, end: at + t.finding.secret.length };
  }

  /**
   * Evaluates keys the user just entered (or that a scan found) in `doc`.
   * With `explainSafe`, also says so when every key is in a safe place (manual scans).
   */
  async report(
    doc: vscode.TextDocument,
    entries: ReadonlyArray<{ finding: Finding; source: ReportSource }>,
    options: { explainSafe?: boolean; ignoreFileList?: boolean } = {},
  ): Promise<void> {
    const cfg = readConfig(doc.uri);
    const { uri } = this.locations.documentUri(doc);
    if (!options.ignoreFileList && this.ignores.isFileIgnored(uri)) {
      this.log.info(`Skipped ${entries.length} key(s) in ${vscode.workspace.asRelativePath(uri)} (file is ignored).`);
      return;
    }
    const fresh = entries.filter((e) => !this.ignores.isSecretIgnored(fingerprint(e.finding.secret)));
    if (fresh.length === 0) {
      return;
    }
    const generation = this.generation;
    const facts = await this.locations.facts(doc, cfg);
    if (doc.isClosed || generation !== this.generation) {
      return; // closed or paused while git was being asked
    }
    const assessed = fresh.map((e) => ({ ...e, verdict: assessLocation(facts, { variableName: e.finding.variableName }) }));
    if (doc.uri.scheme === 'untitled') {
      assessed.forEach((a) => this.untitledSecrets.add(fingerprint(a.finding.secret)));
    }

    const unsafe = assessed.filter((a) => a.verdict.risk !== 'none');
    const threshold = cfg.notifyLevel === 'off' ? Infinity : RISK_RANK[cfg.notifyLevel];
    const toNotify = unsafe.filter((a) => RISK_RANK[a.verdict.risk] >= threshold);
    for (const a of assessed) {
      this.log.info(
        `[${a.source}] ${a.finding.ruleName} (${redact(a.finding.secret)}) in ${a.verdict.where} → ` +
          (a.verdict.risk === 'none' ? `safe: ${a.verdict.summary}` : `${a.verdict.risk} risk: ${a.verdict.summary}`),
      );
      this.reportEmitter.fire({
        uri: doc.uri.toString(),
        ruleId: a.finding.ruleId,
        ruleName: a.finding.ruleName,
        risk: a.verdict.risk,
        where: a.verdict.where,
        summary: a.verdict.summary,
        source: a.source,
        redacted: redact(a.finding.secret),
        fingerprint: fingerprint(a.finding.secret),
        notified: toNotify.includes(a),
      });
    }

    if (unsafe.length === 0) {
      if (options.explainSafe) {
        const v = assessed[0].verdict;
        void vscode.window.showInformationMessage(
          `API Key Guard: found ${assessed.length} key${assessed.length === 1 ? '' : 's'} in ${v.where}, and that is a safe place for ${assessed.length === 1 ? 'it' : 'them'} (${v.summary}).`,
        );
      }
      return;
    }
    const tracked = unsafe.map((a) => this.track(doc, a.finding, a.verdict, a.source));
    this.refresh(doc);
    if (toNotify.length > 0) {
      const notifySet = new Set(toNotify.map((a) => fingerprint(a.finding.secret)));
      void this.notify(doc, tracked.filter((t) => notifySet.has(t.fingerprint)), cfg).catch((err) =>
        this.log.error('API Key Guard: notification failed', err as Error),
      );
    }
  }

  private track(doc: vscode.TextDocument, finding: Finding, verdict: LocationVerdict, source: ReportSource): TrackedSecret {
    const key = doc.uri.toString();
    const list = this.tracked.get(key) ?? [];
    const fp = fingerprint(finding.secret);
    const existing = list.find((t) => t.fingerprint === fp);
    if (existing) {
      Object.assign(existing, { finding, verdict, source });
      return existing;
    }
    const t: TrackedSecret = { id: String(this.nextId++), finding, fingerprint: fp, verdict, source };
    list.push(t);
    this.tracked.set(key, list);
    return t;
  }

  private scheduleRefresh(doc: vscode.TextDocument): void {
    const key = doc.uri.toString();
    if (!this.tracked.has(key)) {
      return;
    }
    clearTimeout(this.refreshTimers.get(key));
    this.refreshTimers.set(
      key,
      setTimeout(() => {
        this.refreshTimers.delete(key);
        if (!doc.isClosed) {
          this.refresh(doc);
        }
      }, 250),
    );
  }

  /** Re-locates tracked keys after edits, drops removed ones and republishes diagnostics. */
  refresh(doc: vscode.TextDocument): void {
    const key = doc.uri.toString();
    const text = doc.getText();
    const alive: TrackedSecret[] = [];
    for (const t of this.tracked.get(key) ?? []) {
      const at = nearestOccurrence(text, t.finding.secret, t.finding.start);
      if (at === -1) {
        this.watcher?.forgetFingerprint(doc, t.fingerprint); // re-entering it later warns again
        continue;
      }
      t.finding = { ...t.finding, start: at, end: at + t.finding.secret.length };
      alive.push(t);
    }
    if (alive.length > 0) {
      this.tracked.set(key, alive);
    } else {
      this.tracked.delete(key);
    }
    if (readConfig(doc.uri).showDiagnostics && alive.length > 0) {
      this.diagnostics.set(doc.uri, alive.map((t) => this.toDiagnostic(doc, t)));
    } else {
      this.diagnostics.delete(doc.uri);
    }
    this.changeEmitter.fire();
  }

  private toDiagnostic(doc: vscode.TextDocument, t: TrackedSecret): vscode.Diagnostic {
    const range = new vscode.Range(doc.positionAt(t.finding.start), doc.positionAt(t.finding.end));
    const d = new vscode.Diagnostic(
      range,
      `${t.finding.ruleName}: ${t.verdict.summary}.`,
      t.verdict.risk === 'high' ? vscode.DiagnosticSeverity.Warning : vscode.DiagnosticSeverity.Information,
    );
    d.source = DIAGNOSTIC_SOURCE;
    d.code = t.finding.rotateUrl ? { value: t.finding.ruleId, target: vscode.Uri.parse(t.finding.rotateUrl) } : t.finding.ruleId;
    return d;
  }

  /**
   * Re-runs the location rules for every tracked key (after .gitignore, trust or settings
   * changes) and drops keys the current settings no longer report.
   */
  async reassess(): Promise<void> {
    const generation = this.generation;
    for (const doc of vscode.workspace.textDocuments) {
      const key = doc.uri.toString();
      if (!this.tracked.has(key)) {
        continue;
      }
      const cfg = readConfig(doc.uri);
      const facts = await this.locations.facts(doc, cfg);
      if (generation !== this.generation) {
        return; // paused (or reset) meanwhile; don't bring old warnings back
      }
      const current = this.tracked.get(key); // re-read: keys may have been added or removed meanwhile
      if (!current || doc.isClosed) {
        continue;
      }
      const detector = this.detector();
      const ruleIds = new Set(detector.rules.map((r) => r.id));
      const fileIgnored = this.ignores.isFileIgnored(this.locations.documentUri(doc).uri);
      const keep = current.filter((t) => {
        t.verdict = assessLocation(facts, { variableName: t.finding.variableName });
        return (
          t.verdict.risk !== 'none' &&
          !fileIgnored &&
          !this.ignores.isSecretIgnored(t.fingerprint) &&
          !detector.isAllowlisted(t.finding.secret) &&
          ruleIds.has(t.finding.ruleId) &&
          CONFIDENCE_RANK[t.finding.confidence] >= CONFIDENCE_RANK[cfg.minimumConfidence]
        );
      });
      this.tracked.set(key, keep);
      this.refresh(doc);
    }
  }

  clearAll(): void {
    this.generation++;
    this.tracked.clear();
    this.diagnostics.clear();
    this.changeEmitter.fire();
  }

  async ignoreSecret(fp: string): Promise<void> {
    await this.ignores.ignoreSecret(fp);
    for (const [key, list] of this.tracked) {
      this.tracked.set(key, list.filter((t) => t.fingerprint !== fp));
    }
    for (const doc of vscode.workspace.textDocuments) {
      if (this.tracked.has(doc.uri.toString())) {
        this.refresh(doc);
      }
    }
    void vscode.window.showInformationMessage('API Key Guard will not warn about this value again. (Undo with "API Key Guard: Reset Ignored Files and Secrets".)');
  }

  async ignoreFile(doc: vscode.TextDocument): Promise<void> {
    const { uri } = this.locations.documentUri(doc);
    await this.ignores.ignoreFile(uri);
    for (const d of vscode.workspace.textDocuments) {
      if (this.locations.documentUri(d).uri.toString() === uri.toString()) {
        this.tracked.delete(d.uri.toString());
        this.refresh(d);
      }
    }
    void vscode.window.showInformationMessage(
      `API Key Guard will not warn about keys in ${vscode.workspace.asRelativePath(uri)} in this workspace.`,
    );
  }

  private forget(doc: vscode.TextDocument): void {
    clearTimeout(this.refreshTimers.get(doc.uri.toString()));
    if (this.tracked.delete(doc.uri.toString())) {
      this.changeEmitter.fire();
    }
    this.diagnostics.delete(doc.uri);
  }

  /** "Save As" from an untitled editor: the pasted key now lives in a real file. */
  private async onSave(doc: vscode.TextDocument): Promise<void> {
    if (this.untitledSecrets.size === 0 || doc.uri.scheme !== 'file') {
      return;
    }
    const cfg = readConfig(doc.uri);
    const carried = this.detector()
      .scan(doc.getText(), { minConfidence: cfg.minimumConfidence })
      .filter((f) => this.untitledSecrets.delete(fingerprint(f.secret)));
    if (carried.length > 0) {
      await this.report(doc, carried.map((finding) => ({ finding, source: 'paste' as const })));
    }
  }

  private detailText(t: TrackedSecret): string {
    const lines = [
      `${t.finding.ruleName} (${redact(t.finding.secret)}) ${VERB[t.source]} ${t.verdict.where}.`,
      '',
      'Why this is risky',
      ...t.verdict.reasons.map((r) => `• ${r}`),
    ];
    if (t.verdict.advice.length > 0) {
      lines.push('', 'What to do', ...t.verdict.advice.map((a) => `• ${a}`));
    }
    if (t.finding.note) {
      lines.push('', `Note: ${t.finding.note}`);
    }
    return lines.join('\n');
  }

  private async notify(doc: vscode.TextDocument, list: TrackedSecret[], cfg: GuardConfig): Promise<void> {
    const primary = [...list].sort(
      (a, b) =>
        RISK_RANK[b.verdict.risk] - RISK_RANK[a.verdict.risk] ||
        CONFIDENCE_RANK[b.finding.confidence] - CONFIDENCE_RANK[a.finding.confidence],
    )[0];
    const others = list.length - 1;
    const message =
      `${primary.finding.ruleName} ${VERB[primary.source]} ${primary.verdict.where}: ${primary.verdict.summary}.` +
      (others > 0 ? ` (${others} more key${others === 1 ? '' : 's'} in this file.)` : '');
    const fix = (await this.fixes?.available(doc, primary))?.[0];
    const modal = cfg.notificationStyle === 'modal';
    const buttons = [fix?.title, modal ? undefined : 'Details…', 'Not a Secret', modal ? 'Ignore This File' : undefined].filter(
      (b): b is string => !!b,
    );
    const pick = modal
      ? await vscode.window.showWarningMessage(message, { modal: true, detail: this.detailText(primary) }, ...buttons)
      : await vscode.window.showWarningMessage(message, ...buttons);
    await this.handlePick(doc, primary, pick, fix ? [fix] : []);
  }

  async showDetails(doc: vscode.TextDocument, t: TrackedSecret): Promise<void> {
    const fixes = (await this.fixes?.available(doc, t)) ?? [];
    const buttons = [
      ...fixes.slice(0, 2).map((f) => f.title),
      ...(t.finding.rotateUrl ? ['Revoke or Rotate Key…'] : []),
      'Not a Secret',
      'Ignore This File',
    ];
    const pick = await vscode.window.showWarningMessage(
      `${t.finding.ruleName} in ${t.verdict.where}`,
      { modal: true, detail: this.detailText(t) },
      ...buttons,
    );
    await this.handlePick(doc, t, pick, fixes);
  }

  private async handlePick(doc: vscode.TextDocument, t: TrackedSecret, pick: string | undefined, fixes: FixAction[]): Promise<void> {
    if (!pick) {
      return;
    }
    const fix = fixes.find((f) => f.title === pick);
    if (fix) {
      // Notifications can't be withdrawn, so a button may outlive the problem it was offered for.
      if (doc.isClosed) {
        void vscode.window.showInformationMessage(`${t.verdict.where} was closed; reopen it and use the Quick Fix on the underlined key.`);
      } else if ((fix.id === 'moveToEnv' || fix.id === 'removeSecret') && !this.locate(doc, t)) {
        void vscode.window.showInformationMessage(`Nothing left to fix: the ${t.finding.ruleName} is no longer in ${t.verdict.where}.`);
      } else {
        await fix.run();
      }
    } else if (pick === 'Details…') {
      await this.showDetails(doc, t);
    } else if (pick === 'Not a Secret') {
      await this.ignoreSecret(t.fingerprint);
    } else if (pick === 'Ignore This File') {
      await this.ignoreFile(doc);
    } else if (pick === 'Revoke or Rotate Key…' && t.finding.rotateUrl) {
      await vscode.env.openExternal(vscode.Uri.parse(t.finding.rotateUrl));
    }
  }

  /** Publishes a terminal detection to listeners (the terminal has no document to track). */
  fireTerminalReport(ev: Omit<ReportEvent, 'source'>): void {
    this.reportEmitter.fire({ ...ev, source: 'terminal' });
  }
}
