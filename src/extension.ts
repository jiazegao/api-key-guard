import * as path from 'path';
import * as vscode from 'vscode';
import { SecretDetector } from './core/detector';
import { setGitExecutable } from './core/git';
import type { FixId, Risk } from './core/location';
import { redact } from './core/redact';
import { AlertManager, ReportEvent, TrackedSecret } from './vscode/alerts';
import { GuardConfig, readConfig, SECTION } from './vscode/config';
import { EditWatcher } from './vscode/editWatcher';
import { Fixes, GuardCodeActions } from './vscode/fixes';
import { IgnoreStore } from './vscode/ignoreStore';
import { LocationService } from './vscode/locationService';
import { StatusBar } from './vscode/statusBar';
import { TerminalWatcher } from './vscode/terminal';

/** Returned from activate(). Exposes redacted information only — never a secret value. */
export interface ApiKeyGuardApi {
  readonly onDidReport: vscode.Event<ReportEvent>;
  /** Scans text that is still waiting for a typing pause. */
  flushPending(): Promise<void>;
  /** Unsafe keys currently underlined in a document. */
  tracked(uri: vscode.Uri): Array<{ id: string; ruleId: string; risk: Risk; redacted: string; fixes: FixId[] }>;
}

function buildDetector(cfg: GuardConfig, log: vscode.LogOutputChannel): SecretDetector {
  const detector = new SecretDetector({
    disabledRules: cfg.disabledRules,
    customPatterns: cfg.customPatterns,
    allowlist: cfg.allowlist,
  });
  if (detector.configErrors.length > 0) {
    detector.configErrors.forEach((e) => log.warn(`Invalid setting: ${e}`));
    void vscode.window
      .showWarningMessage(`API Key Guard: invalid pattern in settings — ${detector.configErrors[0]}`, 'Show Log')
      .then((pick) => pick && log.show());
  }
  return detector;
}

/** Uses VS Code's own "git.path" setting (machine-scoped, so a workspace can't set it) when it is absolute. */
function applyGitPathSetting(): void {
  const configured = vscode.workspace.getConfiguration('git').get<unknown>('path');
  const candidates = Array.isArray(configured) ? configured : [configured];
  const absolute = candidates.find((p): p is string => typeof p === 'string' && path.isAbsolute(p));
  setGitExecutable(absolute);
}

export function activate(context: vscode.ExtensionContext): ApiKeyGuardApi {
  const log = vscode.window.createOutputChannel('API Key Guard', { log: true });
  applyGitPathSetting();
  let config = readConfig();
  let detector = buildDetector(config, log);

  const locations = new LocationService();
  const ignores = new IgnoreStore(context);
  const alerts = new AlertManager(locations, ignores, () => detector, log);
  const fixes = new Fixes(alerts, locations, log);
  alerts.fixes = fixes;
  const watcher = new EditWatcher(
    () => detector,
    () => config,
    (doc, entries) => alerts.report(doc, entries),
    log,
  );
  alerts.watcher = watcher;
  const terminal = new TerminalWatcher(() => detector, () => config, alerts, ignores, log);
  const status = new StatusBar(alerts, () => config);

  /** Resolves the key a command refers to: explicit (Quick Fix) or the one under the cursor. */
  const resolve = (uriArg?: unknown, idArg?: unknown): { doc: vscode.TextDocument; t: TrackedSecret } | undefined => {
    const doc =
      typeof uriArg === 'string'
        ? vscode.workspace.textDocuments.find((d) => d.uri.toString() === uriArg)
        : vscode.window.activeTextEditor?.document;
    if (!doc) {
      return undefined;
    }
    let t = typeof idArg === 'string' ? alerts.find(doc, idArg) : undefined;
    const editor = vscode.window.activeTextEditor;
    if (!t && idArg === undefined && editor?.document === doc) {
      t = alerts.trackedAt(doc, editor.selection) ?? alerts.trackedIn(doc)[0];
    }
    return t ? { doc, t } : undefined;
  };
  const withTracked = (fn: (doc: vscode.TextDocument, t: TrackedSecret) => Promise<void>) => async (uri?: unknown, id?: unknown) => {
    const target = resolve(uri, id);
    if (!target) {
      void vscode.window.showInformationMessage('API Key Guard: no exposed key found here (it may already have been fixed).');
      return;
    }
    await fn(target.doc, target.t);
  };

  const toggle = async () => {
    const section = vscode.workspace.getConfiguration(SECTION);
    const inspected = section.inspect<boolean>('enabled');
    const target =
      inspected?.workspaceValue !== undefined ? vscode.ConfigurationTarget.Workspace : vscode.ConfigurationTarget.Global;
    const next = !readConfig().enabled;
    await section.update('enabled', next, target);
    void vscode.window.showInformationMessage(next ? 'API Key Guard is on.' : 'API Key Guard is paused.');
  };

  const scanActiveFile = async () => {
    const doc = vscode.window.activeTextEditor?.document;
    if (!doc) {
      void vscode.window.showInformationMessage('Open a file to scan it for API keys.');
      return;
    }
    const findings = detector.scan(doc.getText(), { minConfidence: readConfig(doc.uri).minimumConfidence, maxFindings: 500 });
    if (findings.length === 0) {
      void vscode.window.showInformationMessage(`API Key Guard: no API keys found in ${vscode.workspace.asRelativePath(doc.uri)}.`);
      return;
    }
    await alerts.report(doc, findings.map((finding) => ({ finding, source: 'scan' as const })), {
      explainSafe: true,
      ignoreFileList: true,
    });
  };

  const resetIgnored = async () => {
    await ignores.reset();
    void vscode.window.showInformationMessage('API Key Guard: ignored files and values have been reset.');
  };

  const menu = async () => {
    const doc = vscode.window.activeTextEditor?.document;
    const counts = ignores.counts();
    const items: Array<vscode.QuickPickItem & { run: () => unknown }> = [
      { label: config.enabled ? '$(debug-pause) Pause protection' : '$(play) Resume protection', run: toggle },
      ...(doc ? [{ label: '$(search) Scan current file', run: scanActiveFile }] : []),
      { label: '$(warning) Show problems', run: () => vscode.commands.executeCommand('workbench.actions.view.problems') },
      {
        label: '$(discard) Reset ignored files and values',
        description: `${counts.files} file${counts.files === 1 ? '' : 's'}, ${counts.secrets} value${counts.secrets === 1 ? '' : 's'}`,
        run: resetIgnored,
      },
      { label: '$(output) Show log', run: () => log.show() },
      { label: '$(settings-gear) Settings', run: () => vscode.commands.executeCommand('workbench.action.openSettings', SECTION) },
    ];
    const pick = await vscode.window.showQuickPick(items, { title: 'API Key Guard' });
    await pick?.run();
  };

  let reassessTimer: ReturnType<typeof setTimeout> | undefined;
  const gitignoreChanged = () => {
    locations.invalidate();
    clearTimeout(reassessTimer);
    reassessTimer = setTimeout(() => void alerts.reassess(), 300);
  };
  const gitignoreWatcher = vscode.workspace.createFileSystemWatcher('**/.gitignore');

  context.subscriptions.push(
    log,
    alerts,
    watcher,
    terminal,
    status,
    gitignoreWatcher,
    gitignoreWatcher.onDidChange(gitignoreChanged),
    gitignoreWatcher.onDidCreate(gitignoreChanged),
    gitignoreWatcher.onDidDelete(gitignoreChanged),
    { dispose: () => clearTimeout(reassessTimer) },
    vscode.languages.registerCodeActionsProvider('*', new GuardCodeActions(alerts, fixes), GuardCodeActions.metadata),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration('git.path')) {
        applyGitPathSetting();
        locations.invalidate();
      }
      if (!e.affectsConfiguration(SECTION)) {
        return;
      }
      const wasEnabled = config.enabled;
      config = readConfig();
      detector = buildDetector(config, log);
      if (!config.enabled) {
        watcher.reset();
        alerts.clearAll();
      } else if (!wasEnabled) {
        log.info('Protection resumed.');
      }
      status.update();
      void alerts.reassess();
    }),
    vscode.workspace.onDidGrantWorkspaceTrust(() => {
      locations.invalidate();
      void alerts.reassess();
    }),
    vscode.commands.registerCommand('apiKeyGuard.toggle', toggle),
    vscode.commands.registerCommand('apiKeyGuard.scanActiveFile', scanActiveFile),
    vscode.commands.registerCommand('apiKeyGuard.resetIgnored', resetIgnored),
    vscode.commands.registerCommand('apiKeyGuard.showLog', () => log.show()),
    vscode.commands.registerCommand('apiKeyGuard.menu', menu),
    vscode.commands.registerCommand('apiKeyGuard.moveToEnv', withTracked((doc, t) => fixes.moveToEnv(doc, t))),
    vscode.commands.registerCommand('apiKeyGuard.removeSecret', withTracked((doc, t) => fixes.removeSecret(doc, t))),
    vscode.commands.registerCommand('apiKeyGuard.addToGitignore', withTracked((doc) => fixes.addToGitignore(doc))),
    vscode.commands.registerCommand('apiKeyGuard.untrackFile', withTracked((doc) => fixes.untrackFile(doc))),
    vscode.commands.registerCommand('apiKeyGuard.ignoreSecret', withTracked((_doc, t) => alerts.ignoreSecret(t.fingerprint))),
    vscode.commands.registerCommand('apiKeyGuard.ignoreFile', withTracked((doc) => alerts.ignoreFile(doc))),
    vscode.commands.registerCommand('apiKeyGuard.showDetails', withTracked((doc, t) => alerts.showDetails(doc, t))),
  );

  log.info(`API Key Guard ${context.extension.packageJSON.version} active (${detector.rules.length} detection rules).`);

  return {
    onDidReport: alerts.onDidReport,
    flushPending: () => watcher.flushAll(),
    tracked: (uri) =>
      alerts.trackedIn(uri).map((t) => ({
        id: t.id,
        ruleId: t.finding.ruleId,
        risk: t.verdict.risk,
        redacted: redact(t.finding.secret),
        fixes: t.verdict.fixes,
      })),
  };
}

export function deactivate(): void {
  // Everything is disposed through context.subscriptions.
}
