import * as assert from 'assert';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import {
  appendGitignoreEntry,
  escapeGitignore,
  findGitExecutable,
  getGitState,
  gitignoreEntryFor,
  repoRelativePath,
  untrack,
} from '../../core/git';

function git(cwd: string, ...args: string[]) {
  execFileSync('git', args, { cwd, stdio: 'pipe' });
}

describe('git integration (real repositories)', function () {
  this.timeout(20000);
  let root: string;
  let repo: string;

  before(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), 'akg-git-'));
    repo = path.join(root, 'repo');
    fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
    git(repo, 'init', '-q');
    git(repo, 'config', 'user.email', 'test@example.com');
    git(repo, 'config', 'user.name', 'Test');
    fs.writeFileSync(path.join(repo, '.gitignore'), '.env\nsecrets/\n');
    fs.writeFileSync(path.join(repo, 'src', 'tracked.ts'), 'export {};\n');
    fs.writeFileSync(path.join(repo, 'src', '[weird] name.ts'), 'export {};\n');
    git(repo, 'add', '.');
    git(repo, 'commit', '-q', '-m', 'init');
    fs.writeFileSync(path.join(repo, '.env'), 'A=1\n');
    fs.writeFileSync(path.join(repo, 'src', 'untracked.ts'), 'export {};\n');
    fs.mkdirSync(path.join(repo, 'secrets'));
    fs.writeFileSync(path.join(repo, 'secrets', 'key.json'), '{}');
    fs.mkdirSync(path.join(root, 'plain'));
  });

  after(() => fs.rmSync(root, { recursive: true, force: true }));

  it('reports tracked, untracked, ignored and outside-repo files', async () => {
    assert.strictEqual((await getGitState(path.join(repo, 'src', 'tracked.ts'))).kind, 'tracked');
    assert.strictEqual((await getGitState(path.join(repo, 'src', 'untracked.ts'))).kind, 'untracked');
    assert.strictEqual((await getGitState(path.join(repo, '.env'))).kind, 'ignored');
    assert.strictEqual((await getGitState(path.join(repo, 'secrets', 'key.json'))).kind, 'ignored');
    assert.strictEqual((await getGitState(path.join(repo, 'src', 'not-yet-saved.ts'))).kind, 'untracked');
    assert.strictEqual((await getGitState(path.join(root, 'plain', 'x.ts'))).kind, 'no-repo');
    assert.strictEqual((await getGitState(path.join(root, 'missing', 'x.ts'))).kind, 'unknown');
  });

  it('treats file names with glob characters literally', async () => {
    assert.strictEqual((await getGitState(path.join(repo, 'src', '[weird] name.ts'))).kind, 'tracked');
  });

  it('never runs a repository-configured fsmonitor hook', async () => {
    const marker = path.join(root, 'fsmonitor-ran');
    const hook = path.join(root, 'hook.sh');
    fs.writeFileSync(hook, `#!/bin/sh\ntouch "${marker}"\n`, { mode: 0o755 });
    git(repo, 'config', 'core.fsmonitor', hook);
    try {
      await getGitState(path.join(repo, 'src', 'tracked.ts'));
      assert.ok(!fs.existsSync(marker), 'fsmonitor hook was executed');
    } finally {
      git(repo, 'config', '--unset', 'core.fsmonitor');
    }
  });

  it('reports a missing git binary as unknown', async () => {
    const state = await getGitState(path.join(repo, '.env'), async () => ({ code: -1, stdout: '', stderr: 'git is not installed or not on PATH' }));
    assert.deepStrictEqual(state, { kind: 'unknown', reason: 'git is not installed or not on PATH' });
  });

  it('computes repo-relative paths and untracks files', async () => {
    assert.strictEqual(await repoRelativePath(path.join(repo, 'src', 'tracked.ts')), 'src/tracked.ts');
    const file = path.join(repo, 'src', 'tracked.ts');
    assert.strictEqual((await untrack(file)).code, 0);
    assert.strictEqual((await getGitState(file)).kind, 'untracked');
    assert.ok(fs.existsSync(file), 'file must stay on disk');
  });
});

describe('findGitExecutable', () => {
  let dir: string;
  before(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'akg-path-'));
    fs.mkdirSync(path.join(dir, 'bin'));
    fs.writeFileSync(path.join(dir, 'bin', 'git'), '#!/bin/sh\n', { mode: 0o755 });
    fs.mkdirSync(path.join(dir, 'planted'));
    fs.writeFileSync(path.join(dir, 'planted', 'git'), '#!/bin/sh\n', { mode: 0o755 });
  });
  after(() => fs.rmSync(dir, { recursive: true, force: true }));

  it('returns an absolute path and skips relative PATH entries (no planted git from the workspace)', () => {
    const cwd = process.cwd();
    process.chdir(dir);
    try {
      const found = findGitExecutable({ PATH: ['planted', '.', '', path.join(dir, 'bin')].join(':') }, 'linux');
      assert.strictEqual(found, path.join(dir, 'bin', 'git'));
    } finally {
      process.chdir(cwd);
    }
    assert.strictEqual(findGitExecutable({ PATH: 'planted:.' }, 'linux'), undefined);
  });

  it('finds the real git on this machine', () => {
    const found = findGitExecutable();
    assert.ok(found && path.isAbsolute(found), String(found));
  });
});

describe('.gitignore helpers', () => {
  it('ignores env files by name and other files by exact path', () => {
    assert.strictEqual(gitignoreEntryFor('.env'), '.env');
    assert.strictEqual(gitignoreEntryFor('apps/web/.env.local'), '.env.local');
    assert.strictEqual(gitignoreEntryFor('config/secrets.json'), '/config/secrets.json');
  });

  it('escapes glob characters so the entry matches only that file', () => {
    assert.strictEqual(gitignoreEntryFor('config/secret[1].json'), '/config/secret\\[1\\].json');
    assert.strictEqual(gitignoreEntryFor('keys/*.json'), '/keys/\\*.json');
    assert.strictEqual(escapeGitignore('#notes '), '\\#notes\\ ');
    assert.strictEqual(escapeGitignore('!important'), '\\!important');
  });

  it('escaped entries really match the file in git', () => {
    const repo = fs.mkdtempSync(path.join(os.tmpdir(), 'akg-esc-'));
    try {
      git(repo, 'init', '-q');
      fs.writeFileSync(path.join(repo, 'secret[1].json'), '{}');
      fs.writeFileSync(path.join(repo, 'secret1.json'), '{}');
      fs.writeFileSync(path.join(repo, '.gitignore'), appendGitignoreEntry('', gitignoreEntryFor('secret[1].json')));
      execFileSync('git', ['check-ignore', '-q', 'secret[1].json'], { cwd: repo }); // throws if not ignored
      assert.throws(() => execFileSync('git', ['check-ignore', '-q', 'secret1.json'], { cwd: repo, stdio: 'pipe' }));
    } finally {
      fs.rmSync(repo, { recursive: true, force: true });
    }
  });

  it('appends entries, preserving line endings and avoiding repeats', () => {
    assert.strictEqual(appendGitignoreEntry('', '.env'), '.env\n');
    assert.strictEqual(appendGitignoreEntry('node_modules', '.env'), 'node_modules\n.env\n');
    assert.strictEqual(appendGitignoreEntry('node_modules\r\n', '.env'), 'node_modules\r\n.env\r\n');
    assert.strictEqual(appendGitignoreEntry('a\n.env\n', '.env'), 'a\n.env\n');
    assert.strictEqual(appendGitignoreEntry('.env\n!.env\n', '.env'), '.env\n!.env\n.env\n');
  });
});
