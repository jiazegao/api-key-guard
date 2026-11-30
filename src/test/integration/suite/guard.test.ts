import * as assert from 'assert';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import * as vscode from 'vscode';
import type { ApiKeyGuardApi } from '../../../extension';
import type { ReportEvent } from '../../../vscode/alerts';
import { ALNUM, B64URL, DIGITS, HEX, k, rand, UPPER } from '../../unit/fakes';

const ws = process.env.AKG_TEST_WORKSPACE as string;
let api: ApiKeyGuardApi;

const openaiKey = () => k('sk-', 'proj-', rand(120, B64URL));
const githubToken = () => k('gh', 'p_', rand(36));
const stripeKey = () => k('sk', '_live_', rand(32));

function waitForReport(match: (e: ReportEvent) => boolean, timeoutMs = 10_000): Promise<ReportEvent> {
  return new Promise((resolve, reject) => {
    const sub = api.onDidReport((e) => {
      if (match(e)) {
        clearTimeout(timer);
        sub.dispose();
        resolve(e);
      }
    });
    const timer = setTimeout(() => {
      sub.dispose();
      reject(new Error('timed out waiting for an API Key Guard report'));
    }, timeoutMs);
  });
}

function expectNoReport(match: (e: ReportEvent) => boolean, ms = 1500): Promise<void> {
  return new Promise((resolve, reject) => {
    const sub = api.onDidReport((e) => {
      if (match(e)) {
        clearTimeout(timer);
        sub.dispose();
        reject(new Error(`unexpected report: ${JSON.stringify(e)}`));
      }
    });
    const timer = setTimeout(() => {
      sub.dispose();
      resolve();
    }, ms);
  });
}

const forDoc = (doc: vscode.TextDocument) => (e: ReportEvent) => e.uri === doc.uri.toString();

async function waitFor(condition: () => boolean, what: string, timeoutMs = 5000): Promise<void> {
  const started = Date.now();
  while (!condition()) {
    if (Date.now() - started > timeoutMs) {
      throw new Error(`timed out waiting for ${what}`);
    }
    await new Promise((r) => setTimeout(r, 50));
  }
}

async function open(rel: string, content?: string): Promise<vscode.TextEditor> {
  const file = path.join(ws, rel);
  if (content !== undefined) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, content);
  }
  const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(file));
  return vscode.window.showTextDocument(doc);
}

/** Inserts text at the end of the document in one edit, the way a paste arrives. */
async function insertAtEnd(editor: vscode.TextEditor, text: string): Promise<void> {
  const end = editor.document.lineAt(editor.document.lineCount - 1).range.end;
  await editor.edit((b) => b.insert(end, text));
}

async function moveToEnd(editor: vscode.TextEditor): Promise<void> {
  const end = editor.document.lineAt(editor.document.lineCount - 1).range.end;
  editor.selection = new vscode.Selection(end, end);
}

async function typeText(text: string): Promise<void> {
  for (const ch of text) {
    await vscode.commands.executeCommand('type', { text: ch });
  }
}

const ours = (uri: vscode.Uri) => vscode.languages.getDiagnostics(uri).filter((d) => d.source === 'API Key Guard');

async function closeAll(): Promise<void> {
  for (let i = 0; i < 30 && vscode.window.activeTextEditor; i++) {
    await vscode.commands.executeCommand('workbench.action.revertAndCloseActiveEditor');
  }
}

describe('API Key Guard (end-to-end, real VS Code)', function () {
  this.timeout(40_000);

  before(async () => {
    const ext = vscode.extensions.getExtension<ApiKeyGuardApi>('apikeyguard.api-key-guard');
    assert.ok(ext, 'extension is installed');
    api = await ext.activate();
    assert.ok(vscode.workspace.isTrusted, 'test workspace should be trusted');
  });

  afterEach(closeAll);

  it('warns when a key is pasted into a file tracked by git, and underlines it', async () => {
    const editor = await open('src/config.ts');
    const key = openaiKey();
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `\nexport const apiKey = "${key}";\n`);
    const e = await report;
    assert.strictEqual(e.ruleId, 'openai-api-key');
    assert.strictEqual(e.risk, 'high');
    assert.strictEqual(e.source, 'paste');
    assert.strictEqual(e.notified, true);
    assert.strictEqual(e.where, 'src/config.ts');
    assert.match(e.summary, /tracked by git/);
    assert.ok(!JSON.stringify(e).includes(key.slice(8)), 'reports never contain the key');
    const diagnostics = ours(editor.document.uri);
    assert.strictEqual(diagnostics.length, 1);
    assert.strictEqual(editor.document.getText(diagnostics[0].range), key);
    assert.strictEqual(diagnostics[0].severity, vscode.DiagnosticSeverity.Warning);
  });

  it('handles a real clipboard paste', async () => {
    const editor = await open('src/notes.ts');
    await moveToEnd(editor);
    const token = githubToken();
    await vscode.env.clipboard.writeText(`const token = "${token}";`);
    const report = waitForReport(forDoc(editor.document));
    await vscode.commands.executeCommand('editor.action.clipboardPasteAction');
    const e = await report;
    assert.strictEqual(e.ruleId, 'github-token');
    assert.strictEqual(e.source, 'paste');
    assert.strictEqual(e.risk, 'high');
  });

  it('catches a key typed character by character, once the caret moves past it', async () => {
    const editor = await open('src/app.py');
    await moveToEnd(editor);
    const key = stripeKey();
    await typeText('\nSTRIPE_KEY = "');
    const report = waitForReport(forDoc(editor.document));
    await typeText(`${key}"`); // the closing quote overtypes the auto-closed one
    const e = await report;
    assert.strictEqual(e.ruleId, 'stripe-secret-key');
    assert.strictEqual(e.source, 'typing');
    assert.strictEqual(e.risk, 'high');
  });

  it('does not fire while the caret is still at the end of a key being typed', async () => {
    const editor = await open('src/other.ts');
    await moveToEnd(editor);
    const token = githubToken();
    await typeText(`\n// ${token}`);
    await expectNoReport(forDoc(editor.document), 1200); // typingDelay is 150ms
    const report = waitForReport(forDoc(editor.document));
    await vscode.commands.executeCommand('cursorHome');
    assert.strictEqual((await report).ruleId, 'github-token');
  });

  it('stays quiet about keys in a git-ignored .env', async () => {
    const editor = await open('.env', 'DEBUG=1\n');
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `ANTHROPIC_API_KEY=${k('sk-ant-', 'api03-', rand(90, B64URL), 'AA')}\n`);
    const e = await report;
    assert.strictEqual(e.risk, 'none');
    assert.strictEqual(e.notified, false);
    assert.match(e.summary, /git-ignored/);
    assert.strictEqual(ours(editor.document.uri).length, 0);
  });

  it('flags NEXT_PUBLIC_ variables even inside a git-ignored .env.local', async () => {
    const editor = await open('.env.local', '');
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `NEXT_PUBLIC_STRIPE_SECRET=${stripeKey()}\n`);
    const e = await report;
    assert.strictEqual(e.risk, 'high');
    assert.match(e.summary, /browser bundle/);
  });

  it('flags real keys in a committed .env.example', async () => {
    const editor = await open('.env.example');
    const line = editor.document.lineAt(0);
    const report = waitForReport(forDoc(editor.document));
    await editor.edit((b) => b.insert(line.range.end, openaiKey()));
    const e = await report;
    assert.strictEqual(e.risk, 'high');
    assert.match(e.summary, /template/);
  });

  it('ignores keys that were already in the file before the user edited it', async () => {
    const editor = await open('src/existing.ts');
    const quiet = expectNoReport(forDoc(editor.document), 1500);
    await editor.edit((b) => b.insert(new vscode.Position(0, 0), '/* touched */ '));
    await insertAtEnd(editor, 'export const another = 2;\n');
    await quiet;
    assert.strictEqual(ours(editor.document.uri).length, 0);
  });

  it('does not report a pre-existing key when the first edit is Enter right after it', async () => {
    const editor = await open('src/existing.ts');
    const line = editor.document.lineAt(0);
    editor.selection = new vscode.Selection(line.range.end, line.range.end);
    const quiet = expectNoReport(forDoc(editor.document), 1500);
    await vscode.commands.executeCommand('type', { text: '\n' });
    await quiet;
  });

  it('does not blame the user for keys a reload brought in, even if they type right after', async () => {
    const editor = await open('src/reload.ts', 'export const reloaded = false;\n');
    await new Promise((r) => setTimeout(r, 300));
    const fromBranch = githubToken();
    const quiet = expectNoReport(forDoc(editor.document), 3000);
    fs.writeFileSync(editor.document.uri.fsPath, `export const reloaded = "${fromBranch}";\n`);
    await waitFor(() => editor.document.getText().includes(fromBranch), 'the external change to load', 8000);
    await moveToEnd(editor);
    await typeText('// x'); // immediately, well within the confirmation window
    await quiet;
  });

  it('"Move to .env" appends to an open .env with unsaved changes without losing them', async () => {
    const envEditor = await open('.env');
    await insertAtEnd(envEditor, 'UNSAVED_SETTING=1\n');
    assert.ok(envEditor.document.isDirty);
    const editor = await open('src/notes.ts');
    const key = githubToken();
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `export const deployToken = "${key}";\n`);
    await report;
    const [tracked] = api.tracked(editor.document.uri);
    await vscode.commands.executeCommand('apiKeyGuard.moveToEnv', editor.document.uri.toString(), tracked.id);
    assert.match(editor.document.getText(), /export const deployToken = process\.env\.DEPLOY_TOKEN!;/);
    const onDisk = fs.readFileSync(path.join(ws, '.env'), 'utf8');
    assert.ok(onDisk.includes('UNSAVED_SETTING=1'), 'the unsaved line was kept');
    assert.ok(onDisk.includes(`DEPLOY_TOKEN=${key}`), 'the key was stored');
    assert.ok(!envEditor.document.isDirty, '.env was saved');
  });

  it('ignores files reloaded from disk and edits to background documents', async () => {
    const editor = await open('src/reload.ts');
    const quiet = expectNoReport(() => true, 2500);
    // External change (e.g. git checkout) while the file is open and unmodified.
    const token = githubToken();
    fs.writeFileSync(editor.document.uri.fsPath, `export const reloaded = "${token}";\n`);
    await waitFor(() => editor.document.getText().includes(token), 'the external change to load', 8000);
    // Another extension editing a file that isn't the active editor.
    const background = await vscode.workspace.openTextDocument(path.join(ws, 'README.md'));
    const edit = new vscode.WorkspaceEdit();
    edit.insert(background.uri, new vscode.Position(0, 0), `token: ${githubToken()}\n`);
    await vscode.workspace.applyEdit(edit);
    await quiet;
  });

  it('"Move to .env" rewrites the code and stores the key in a git-ignored .env', async () => {
    const editor = await open('src/service.ts');
    const key = openaiKey();
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `export const client2 = new OpenAI({ apiKey: "${key}" });\n`);
    await report;
    const [tracked] = api.tracked(editor.document.uri);
    assert.deepStrictEqual(tracked.fixes, ['moveToEnv', 'removeSecret']);
    await vscode.commands.executeCommand('apiKeyGuard.moveToEnv', editor.document.uri.toString(), tracked.id);
    const text = editor.document.getText();
    assert.ok(!text.includes(key), 'key removed from source');
    assert.match(text, /apiKey: process\.env\.OPENAI_API_KEY(?:_\d+)?! \}/);
    const env = fs.readFileSync(path.join(ws, '.env'), 'utf8');
    assert.match(env, new RegExp(`^OPENAI_API_KEY(?:_\\d+)?=${key.replace(/[-]/g, '\\-')}$`, 'm'));
    execFileSync('git', ['check-ignore', '-q', '.env'], { cwd: ws }); // throws if not ignored
    await waitFor(() => ours(editor.document.uri).length === 0, 'the diagnostic to clear');
  });

  it('"Add to .gitignore" fixes an env file that git would commit', async () => {
    const editor = await open('.env.staging', '');
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `SENDGRID_API_KEY=${k('SG', '.', rand(22, B64URL), '.', rand(43, B64URL))}\n`);
    const e = await report;
    assert.strictEqual(e.risk, 'high');
    const [tracked] = api.tracked(editor.document.uri);
    assert.strictEqual(tracked.fixes[0], 'addToGitignore');
    await vscode.commands.executeCommand('apiKeyGuard.addToGitignore', editor.document.uri.toString(), tracked.id);
    assert.match(fs.readFileSync(path.join(ws, '.gitignore'), 'utf8'), /^\.env\.staging$/m);
    await waitFor(() => api.tracked(editor.document.uri).length === 0, 'the warning to clear');
  });

  it('"Remove Key" deletes the key from the document', async () => {
    const editor = await open('src/config.ts');
    const key = githubToken();
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `const t = "${key}";\n`);
    await report;
    const [tracked] = api.tracked(editor.document.uri);
    await vscode.commands.executeCommand('apiKeyGuard.removeSecret', editor.document.uri.toString(), tracked.id);
    assert.ok(!editor.document.getText().includes(key));
    assert.ok(editor.document.getText().includes('const t = "";'));
  });

  it('does not warn about untitled editors by default', async () => {
    const doc = await vscode.workspace.openTextDocument({ language: 'plaintext', content: 'scratch\n' });
    const editor = await vscode.window.showTextDocument(doc);
    const report = waitForReport(forDoc(doc));
    await insertAtEnd(editor, `key ${openaiKey()}\n`);
    const e = await report;
    assert.strictEqual(e.risk, 'none');
    assert.strictEqual(e.notified, false);
  });

  it('remembers "Not a Secret" for a value everywhere', async () => {
    const value = k('sk', '_test_', rand(24));
    const first = await open('src/config.ts');
    const report = waitForReport(forDoc(first.document));
    await insertAtEnd(first, `const testKey = "${value}";\n`);
    await report;
    const [tracked] = api.tracked(first.document.uri);
    await vscode.commands.executeCommand('apiKeyGuard.ignoreSecret', first.document.uri.toString(), tracked.id);
    assert.strictEqual(api.tracked(first.document.uri).length, 0);
    await closeAll();
    const second = await open('src/service.ts');
    const quiet = expectNoReport(forDoc(second.document), 1200);
    await insertAtEnd(second, `const again = "${value}";\n`);
    await quiet;
    await vscode.commands.executeCommand('apiKeyGuard.resetIgnored');
  });

  it('"Scan Current File" reports keys that were already there', async () => {
    const editor = await open('src/existing.ts');
    const report = waitForReport(forDoc(editor.document));
    await vscode.commands.executeCommand('apiKeyGuard.scanActiveFile');
    const e = await report;
    assert.strictEqual(e.source, 'scan');
    assert.strictEqual(e.ruleId, 'github-token');
    assert.strictEqual(e.risk, 'high');
  });

  it('warns about a key typed into the Source Control commit message box', async function () {
    const gitExtension = vscode.extensions.getExtension('vscode.git');
    assert.ok(gitExtension, 'built-in git extension');
    const gitApi = (await gitExtension.activate()).getAPI(1);
    await waitFor(() => gitApi.repositories.length > 0, 'the git extension to open the repository', 15_000);
    await vscode.commands.executeCommand('workbench.view.scm');
    await vscode.commands.executeCommand('scm.focusInput').then(undefined, () => undefined);
    const token = githubToken();
    const report = waitForReport((e) => e.uri.startsWith('vscode-scm:'), 10_000);
    gitApi.repositories[0].inputBox.value = `fix: rotate deploy token ${token}`;
    const e = await report;
    assert.strictEqual(e.where, 'the commit message');
    assert.strictEqual(e.risk, 'high');
    // "Remove Key" must work on the commit message box too.
    const scmDoc = vscode.workspace.textDocuments.find((d) => d.uri.toString() === e.uri);
    assert.ok(scmDoc, 'commit message document is available');
    const [tracked] = api.tracked(scmDoc.uri);
    await vscode.commands.executeCommand('apiKeyGuard.removeSecret', e.uri, tracked.id);
    await waitFor(() => !gitApi.repositories[0].inputBox.value.includes(token), 'the key to be removed from the commit message');
    assert.strictEqual(gitApi.repositories[0].inputBox.value, 'fix: rotate deploy token ');
    gitApi.repositories[0].inputBox.value = '';
  });

  it('warns when a key pasted into an untitled editor is saved into the repository', async () => {
    const key = githubToken();
    const scratch = await vscode.window.showTextDocument(await vscode.workspace.openTextDocument({ language: 'typescript', content: '' }));
    const untitledReport = waitForReport(forDoc(scratch.document));
    await insertAtEnd(scratch, `export const token = "${key}";\n`);
    assert.strictEqual((await untitledReport).risk, 'none');
    // Stand-in for "Save As…": the same content ends up in a tracked file that gets saved.
    const editor = await open('src/saved.ts', `export const token = "${key}";\n`);
    execFileSync('git', ['add', 'src/saved.ts'], { cwd: ws });
    const report = waitForReport(forDoc(editor.document));
    await editor.edit((b) => b.insert(new vscode.Position(0, 0), '// saved from scratch\n'));
    assert.ok(await editor.document.save());
    const e = await report;
    assert.strictEqual(e.risk, 'high');
    assert.strictEqual(e.ruleId, 'github-token');
  });

  it('warns about a key run in the integrated terminal', async function () {
    const terminal = vscode.window.createTerminal({ name: 'akg-test', shellPath: '/bin/bash', env: { HISTFILE: '/dev/null' } });
    terminal.show();
    try {
      const integration = await new Promise<vscode.TerminalShellIntegration | undefined>((resolve) => {
        if (terminal.shellIntegration) {
          resolve(terminal.shellIntegration);
          return;
        }
        const sub = vscode.window.onDidChangeTerminalShellIntegration((e) => {
          if (e.terminal === terminal) {
            sub.dispose();
            resolve(e.shellIntegration);
          }
        });
        setTimeout(() => {
          sub.dispose();
          resolve(undefined);
        }, 15_000);
      });
      if (!integration) {
        this.skip(); // shell integration unavailable in this environment
      }
      const key = k('AK', 'IA', rand(16, UPPER + DIGITS));
      const secret = rand(40, ALNUM + '/+');
      const report = waitForReport((e) => e.source === 'terminal', 15_000);
      integration!.executeCommand(`export AWS_ACCESS_KEY_ID=${key} AWS_SECRET_ACCESS_KEY=${secret}`);
      const e = await report;
      assert.strictEqual(e.risk, 'medium');
      assert.match(e.summary, /bash history/);
      assert.strictEqual(e.ruleId, 'aws-access-key-id');
    } finally {
      terminal.dispose();
    }
  });

  it('"Toggle Protection" pauses and resumes the guard', async () => {
    await vscode.commands.executeCommand('apiKeyGuard.toggle');
    try {
      assert.strictEqual(vscode.workspace.getConfiguration('apiKeyGuard').get('enabled'), false);
      const editor = await open('src/config.ts');
      const quiet = expectNoReport(forDoc(editor.document), 1200);
      await insertAtEnd(editor, `const paused = "${githubToken()}";\n`);
      await quiet;
    } finally {
      await vscode.commands.executeCommand('apiKeyGuard.toggle');
    }
    assert.strictEqual(vscode.workspace.getConfiguration('apiKeyGuard').get('enabled'), true);
    const editor = vscode.window.activeTextEditor!;
    const report = waitForReport(forDoc(editor.document));
    await insertAtEnd(editor, `const resumed = "${githubToken()}";\n`);
    assert.strictEqual((await report).risk, 'high');
  });

  it('can be paused', async () => {
    await vscode.workspace.getConfiguration('apiKeyGuard').update('enabled', false, vscode.ConfigurationTarget.Workspace);
    try {
      const editor = await open('src/config.ts');
      const quiet = expectNoReport(forDoc(editor.document), 1200);
      await insertAtEnd(editor, `const k = "${rand(32, HEX)}"; const t = "${githubToken()}";\n`);
      await quiet;
    } finally {
      await vscode.workspace.getConfiguration('apiKeyGuard').update('enabled', undefined, vscode.ConfigurationTarget.Workspace);
    }
  });
});
