import { runTests } from '@vscode/test-electron';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { k, rand } from '../unit/fakes';

function git(cwd: string, ...args: string[]): void {
  execFileSync('git', args, { cwd, stdio: 'pipe' });
}

/** A small git repository with tracked, untracked and ignored files to type keys into. */
function createWorkspace(): string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'akg-e2e-'));
  const ws = path.join(root, 'workspace');
  const files: Record<string, string> = {
    '.gitignore': '.env\n.env.local\nnode_modules/\n',
    'package.json': '{ "name": "demo-app", "version": "1.0.0" }\n',
    '.env.example': 'OPENAI_API_KEY=\n',
    'README.md': '# Demo\n',
    'src/config.ts': 'export const config = {\n  region: "eu-west-1",\n};\n',
    'src/service.ts': 'export function client() {\n  return null;\n}\n',
    'src/app.py': 'import sys\n\nprint("hello")\n',
    'src/reload.ts': 'export const reloaded = false;\n',
    'src/other.ts': 'export const other = 1;\n',
    'src/notes.ts': '// notes\n',
    'src/existing.ts': `export const legacyToken = "${k('gh', 'p_', rand(36))}";\nexport const unrelated = 1;\n`,
    '.vscode/settings.json': JSON.stringify(
      {
        'apiKeyGuard.typingDelay': 150,
        'files.autoSave': 'off',
        'git.autoRepositoryDetection': true,
        'terminal.integrated.shellIntegration.enabled': true,
      },
      null,
      2,
    ),
  };
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(ws, rel)), { recursive: true });
    fs.writeFileSync(path.join(ws, rel), content);
  }
  git(ws, 'init', '-q');
  git(ws, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', 'add', '.');
  git(ws, '-c', 'user.email=test@example.com', '-c', 'user.name=Test', 'commit', '-q', '-m', 'fixture');
  return ws;
}

async function main(): Promise<void> {
  const workspace = createWorkspace();
  try {
    await runTests({
      version: process.env.VSCODE_VERSION || 'stable',
      extensionDevelopmentPath: path.resolve(__dirname, '../../..'),
      extensionTestsPath: path.resolve(__dirname, './suite/index'),
      launchArgs: [workspace, '--disable-extensions', '--disable-workspace-trust', '--skip-welcome', '--skip-release-notes'],
      extensionTestsEnv: { AKG_TEST_WORKSPACE: workspace },
    });
  } catch (err) {
    console.error('Integration tests failed:', err);
    process.exitCode = 1;
  } finally {
    fs.rmSync(path.dirname(workspace), { recursive: true, force: true });
  }
}

void main();
