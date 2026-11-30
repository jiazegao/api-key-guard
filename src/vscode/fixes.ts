import * as path from 'path';
import * as vscode from 'vscode';
import { MovePlan, planMoveToEnv, supportsMoveToEnv } from '../core/envMove';
import { classifyFile } from '../core/fileKinds';
import { appendGitignoreEntry, escapeGitignore, gitignoreEntryFor, repoRelativePath, untrack } from '../core/git';
import { AlertManager, DIAGNOSTIC_SOURCE, FixAction, FixProvider, TrackedSecret } from './alerts';
import type { LocationService } from './locationService';

type FileText = { ok: true; text: string; doc?: vscode.TextDocument } | { ok: false; error: string };

/** Reads a file, preferring an open editor's (possibly unsaved) text. A missing file reads as ''. */
async function readForUpdate(uri: vscode.Uri): Promise<FileText> {
  const doc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === uri.toString());
  if (doc) {
    return { ok: true, text: doc.getText(), doc };
  }
  try {
    return { ok: true, text: Buffer.from(await vscode.workspace.fs.readFile(uri)).toString('utf8') };
  } catch (err) {
    if (err instanceof vscode.FileSystemError && err.code === 'FileNotFound') {
      return { ok: true, text: '' };
    }
    return { ok: false, error: (err as Error).message };
  }
}

/** Writes new content; an open document is edited and saved instead, so no unsaved change is lost. */
async function writeUpdate(uri: vscode.Uri, current: { doc?: vscode.TextDocument }, content: string): Promise<boolean> {
  const doc = current.doc;
  if (doc && !doc.isClosed) {
    const edit = new vscode.WorkspaceEdit();
    edit.replace(uri, new vscode.Range(doc.positionAt(0), doc.positionAt(doc.getText().length)), content);
    return (await vscode.workspace.applyEdit(edit)) && (await doc.save());
  }
  await vscode.workspace.fs.writeFile(uri, Buffer.from(content, 'utf8'));
  return true;
}

const ROTATE_HINT = 'If it was already committed, pushed or shared, revoke it and create a new one.';

type Prepared = { ok: true; plan: Extract<MovePlan, { ok: true }>; envUri: vscode.Uri; env: { doc?: vscode.TextDocument } } | { ok: false; reason: string };

export class Fixes implements FixProvider {
  constructor(
    private readonly alerts: AlertManager,
    private readonly locations: LocationService,
    private readonly log: vscode.LogOutputChannel,
  ) {}

  private canUseGit(doc: vscode.TextDocument): boolean {
    return vscode.workspace.isTrusted && this.locations.documentUri(doc).uri.scheme === 'file';
  }

  async available(doc: vscode.TextDocument, t: TrackedSecret): Promise<FixAction[]> {
    const name = path.basename(this.locations.documentUri(doc).uri.path);
    const out: FixAction[] = [];
    for (const id of t.verdict.fixes) {
      if (id === 'moveToEnv' && (await this.prepareMove(doc, t)).ok) {
        out.push({ id, title: 'Move to .env', longTitle: `Move ${t.finding.ruleName} to .env`, run: () => this.moveToEnv(doc, t) });
      } else if (id === 'addToGitignore' && this.canUseGit(doc)) {
        out.push({ id, title: 'Add to .gitignore', longTitle: `Add ${name} to .gitignore`, run: () => this.addToGitignore(doc) });
      } else if (id === 'untrackFile' && this.canUseGit(doc)) {
        out.push({ id, title: 'Stop Tracking File…', longTitle: `Stop tracking ${name} and add it to .gitignore`, run: () => this.untrackFile(doc) });
      } else if (id === 'removeSecret') {
        out.push({ id, title: 'Remove Key', longTitle: `Remove ${t.finding.ruleName}`, run: () => this.removeSecret(doc, t) });
      }
    }
    return out;
  }

  /** Plans a move against the document's current text (synchronous apart from reading .env). */
  private plan(doc: vscode.TextDocument, t: TrackedSecret, envFileContent: string): MovePlan {
    const at = this.alerts.locate(doc, t);
    if (!at) {
      return { ok: false, reason: 'the key is no longer in the document' };
    }
    return planMoveToEnv({
      languageId: doc.languageId,
      filePath: this.locations.documentUri(doc).uri.path,
      text: doc.getText(),
      secretStart: at.start,
      secretEnd: at.end,
      ruleId: t.finding.ruleId,
      variableName: t.finding.variableName,
      suggestedEnvVar: t.finding.envVar,
      envFileContent,
    });
  }

  private async prepareMove(doc: vscode.TextDocument, t: TrackedSecret): Promise<Prepared> {
    if (doc.isClosed) {
      return { ok: false, reason: 'the file was closed' };
    }
    const { uri } = this.locations.documentUri(doc);
    if (!supportsMoveToEnv(doc.languageId, uri.path)) {
      return { ok: false, reason: `moving keys to .env is not supported for ${doc.languageId} files` };
    }
    const kind = classifyFile(uri.path, doc.languageId);
    const folder = await this.locations.envFolder(doc, kind.dotenv || kind.composeFile ? 'sameDir' : 'project');
    if (!folder) {
      return { ok: false, reason: 'open a folder first, so there is a place for the .env file' };
    }
    const envUri = vscode.Uri.joinPath(folder, '.env');
    if (envUri.toString() === uri.toString()) {
      return { ok: false, reason: 'the key is already in .env' };
    }
    const env = await readForUpdate(envUri);
    if (!env.ok) {
      return { ok: false, reason: `${vscode.workspace.asRelativePath(envUri)} could not be read (${env.error})` };
    }
    const plan = this.plan(doc, t, env.text);
    return plan.ok ? { ok: true, plan, envUri, env } : { ok: false, reason: plan.reason.replace(/\.$/, '') };
  }

  async moveToEnv(doc: vscode.TextDocument, t: TrackedSecret): Promise<void> {
    const prep = await this.prepareMove(doc, t);
    if (!prep.ok) {
      void vscode.window.showWarningMessage(`API Key Guard can't move this key automatically: ${prep.reason}.`);
      return;
    }
    const { plan, envUri } = prep;
    const envLabel = vscode.workspace.asRelativePath(envUri);
    const fileLabel = path.basename(doc.uri.path);

    // 1. Make sure .env can't be committed before the key goes into it.
    let gitNote = '';
    const state =
      envUri.scheme === 'file'
        ? await this.locations.git(envUri.fsPath, true)
        : ({ kind: 'unknown', reason: 'not a local file' } as const);
    if (state.kind === 'tracked') {
      void vscode.window.showErrorMessage(
        `${envLabel} is tracked by git, so moving the key there would still commit it. Stop tracking it first (git rm --cached .env) and add it to .gitignore.`,
      );
      return;
    }
    try {
      if (state.kind === 'untracked') {
        gitNote = ` and added ${await this.appendGitignore(envUri, state.repoRoot)} to .gitignore`;
      } else if (state.kind === 'unknown' && envUri.scheme === 'file') {
        // Git can't be asked (Restricted Mode, git missing or failing): a .gitignore next to the
        // file still keeps it out of any repository it ends up in.
        const entry = escapeGitignore(path.basename(envUri.fsPath));
        await this.appendEntry(vscode.Uri.joinPath(envUri, '..', '.gitignore'), entry);
        gitNote = ` and added ${entry} to the .gitignore next to it (git status could not be checked: ${state.reason}, so make sure ${envLabel} isn't already committed)`;
      }
    } catch (err) {
      void vscode.window.showErrorMessage(`API Key Guard did not move the key: updating .gitignore failed (${(err as Error).message}).`);
      return;
    }

    // 2. Store the key.
    if (plan.envFileChanged && !(await writeUpdate(envUri, prep.env, plan.envFileContent))) {
      void vscode.window.showErrorMessage(`API Key Guard did not move the key: ${envLabel} could not be written.`);
      return;
    }

    // 3. Re-plan against the document as it is *now* and apply without awaiting in between, so
    //    typing that happened meanwhile can't shift the edit onto the wrong text.
    const fresh = doc.isClosed ? undefined : this.plan(doc, t, plan.envFileContent);
    if (!fresh?.ok || fresh.envVar !== plan.envVar) {
      void vscode.window.showWarningMessage(
        `Saved the key to ${envLabel} as ${plan.envVar}, but ${fileLabel} changed in the meantime: replace the key with ${plan.reference || 'an empty value'} by hand.`,
      );
      return;
    }
    const edit = new vscode.WorkspaceEdit();
    for (const e of fresh.edits) {
      edit.replace(doc.uri, new vscode.Range(doc.positionAt(e.start), doc.positionAt(e.end)), e.newText);
    }
    if (!(await vscode.workspace.applyEdit(edit))) {
      void vscode.window.showErrorMessage(`Saved the key to ${envLabel} as ${plan.envVar}, but could not edit ${fileLabel}; replace the key by hand.`);
      return;
    }
    this.log.info(`Moved ${t.finding.ruleName} to ${envLabel} as ${plan.envVar}.`);
    const replaced = fresh.reference ? ` (the code now reads ${fresh.reference})` : '';
    // Not awaited: the command finishes now; the message stays until the user dismisses it.
    void vscode.window
      .showInformationMessage(`Moved the ${t.finding.ruleName} to ${envLabel} as ${plan.envVar}${replaced}${gitNote}. ${plan.hint}`, 'Open .env')
      .then((pick) => (pick === 'Open .env' ? vscode.window.showTextDocument(envUri, { preview: true }) : undefined));
  }

  async removeSecret(doc: vscode.TextDocument, t: TrackedSecret): Promise<void> {
    const at = doc.isClosed ? undefined : this.alerts.locate(doc, t);
    if (!at) {
      void vscode.window.showInformationMessage(`Nothing to remove: the ${t.finding.ruleName} is no longer there.`);
      return;
    }
    const edit = new vscode.WorkspaceEdit();
    edit.delete(doc.uri, new vscode.Range(doc.positionAt(at.start), doc.positionAt(at.end)));
    if (await vscode.workspace.applyEdit(edit)) {
      void vscode.window.showInformationMessage(`Removed the ${t.finding.ruleName}. ${ROTATE_HINT}`);
    }
  }

  /** Appends a line to a .gitignore (open in an editor or not). Throws if it can't be read. */
  private async appendEntry(gitignore: vscode.Uri, entry: string): Promise<void> {
    const current = await readForUpdate(gitignore);
    if (!current.ok) {
      throw new Error(`${gitignore.fsPath} could not be read (${current.error})`);
    }
    const updated = appendGitignoreEntry(current.text, entry);
    if (updated !== current.text && !(await writeUpdate(gitignore, current, updated))) {
      throw new Error(`${gitignore.fsPath} could not be written`);
    }
    this.locations.invalidate();
    this.log.info(`Added "${entry}" to ${gitignore.fsPath}.`);
  }

  /** Appends the file's .gitignore entry at the repository root; returns the entry. */
  private async appendGitignore(fileUri: vscode.Uri, repoRoot: string): Promise<string> {
    const rel =
      (await repoRelativePath(fileUri.fsPath)) ?? path.relative(repoRoot, fileUri.fsPath).split(path.sep).join('/');
    const entry = gitignoreEntryFor(rel);
    await this.appendEntry(vscode.Uri.file(path.join(repoRoot, '.gitignore')), entry);
    return entry;
  }

  async addToGitignore(doc: vscode.TextDocument): Promise<void> {
    const { uri } = this.locations.documentUri(doc);
    const name = path.basename(uri.fsPath);
    if (!this.canUseGit(doc)) {
      void vscode.window.showInformationMessage(`API Key Guard can only update .gitignore for local files in a trusted workspace.`);
      return;
    }
    const state = await this.locations.git(uri.fsPath, true);
    if (state.kind !== 'untracked') {
      void vscode.window.showInformationMessage(
        state.kind === 'ignored' ? `${name} is already git-ignored.` : `${name} can't be added to .gitignore (${state.kind}).`,
      );
      await this.alerts.reassess();
      return;
    }
    let entry: string;
    try {
      entry = await this.appendGitignore(uri, state.repoRoot);
    } catch (err) {
      void vscode.window.showErrorMessage(`Could not update .gitignore: ${(err as Error).message}`);
      return;
    }
    const after = await this.locations.git(uri.fsPath, true);
    if (after.kind === 'ignored') {
      void vscode.window.showInformationMessage(`Added ${entry} to .gitignore — ${name} is now git-ignored.`);
    } else {
      void vscode.window.showWarningMessage(
        `Added ${entry} to .gitignore, but git still doesn't ignore ${name}; another .gitignore rule probably un-ignores it.`,
      );
    }
    await this.alerts.reassess();
  }

  async untrackFile(doc: vscode.TextDocument): Promise<void> {
    const { uri } = this.locations.documentUri(doc);
    const name = path.basename(uri.fsPath);
    if (!this.canUseGit(doc)) {
      void vscode.window.showInformationMessage(`API Key Guard only runs git for local files in a trusted workspace.`);
      return;
    }
    const confirm = await vscode.window.showWarningMessage(
      `Stop tracking ${name}?`,
      {
        modal: true,
        detail: `This runs "git rm --cached ${name}" (the file stays on disk) and adds it to .gitignore. Commit that change afterwards.\n\nKeys that were already pushed stay in the repository history, so revoke and replace them.`,
      },
      'Stop Tracking',
    );
    if (confirm !== 'Stop Tracking') {
      return;
    }
    const res = await untrack(uri.fsPath);
    if (res.code !== 0) {
      void vscode.window.showErrorMessage(`git rm --cached failed: ${res.stderr.trim()}`);
      return;
    }
    this.locations.invalidate();
    const state = await this.locations.git(uri.fsPath, true);
    try {
      if (state.kind === 'untracked') {
        await this.appendGitignore(uri, state.repoRoot);
      }
    } catch (err) {
      void vscode.window.showErrorMessage(`Stopped tracking ${name}, but could not update .gitignore: ${(err as Error).message}`);
      return;
    }
    void vscode.window.showInformationMessage(
      `Stopped tracking ${name} and added it to .gitignore. Commit this change, then revoke any key that was pushed before.`,
    );
    await this.alerts.reassess();
  }
}

/** Quick Fixes on API Key Guard diagnostics. */
export class GuardCodeActions implements vscode.CodeActionProvider {
  static readonly metadata: vscode.CodeActionProviderMetadata = { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] };

  constructor(
    private readonly alerts: AlertManager,
    private readonly fixes: Fixes,
  ) {}

  async provideCodeActions(
    doc: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext,
  ): Promise<vscode.CodeAction[]> {
    const actions: vscode.CodeAction[] = [];
    for (const diagnostic of context.diagnostics.filter((d) => d.source === DIAGNOSTIC_SOURCE)) {
      const t = this.alerts.trackedAt(doc, diagnostic.range);
      if (!t) {
        continue;
      }
      const args = [doc.uri.toString(), t.id];
      const fixes = await this.fixes.available(doc, t);
      const entries: Array<[string, string]> = [
        ...fixes.map((f): [string, string] => [`apiKeyGuard.${f.id}`, f.longTitle]),
        ['apiKeyGuard.showDetails', 'API Key Guard: Why is this unsafe?'],
        ['apiKeyGuard.ignoreSecret', 'API Key Guard: Not a secret (ignore this value)'],
        ['apiKeyGuard.ignoreFile', 'API Key Guard: Ignore keys in this file'],
      ];
      entries.forEach(([command, title], i) => {
        const action = new vscode.CodeAction(title, vscode.CodeActionKind.QuickFix);
        action.diagnostics = [diagnostic];
        action.isPreferred = i === 0 && fixes.length > 0;
        action.command = { command, title, arguments: args };
        actions.push(action);
      });
    }
    return actions;
  }
}
