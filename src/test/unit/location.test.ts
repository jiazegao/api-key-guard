import * as assert from 'assert';
import { classifyFile } from '../../core/fileKinds';
import { matchesAnyGlob } from '../../core/glob';
import { assessLocation, GitState, LocationFacts } from '../../core/location';

const tracked: GitState = { kind: 'tracked', repoRoot: '/repo' };
const untracked: GitState = { kind: 'untracked', repoRoot: '/repo' };
const ignored: GitState = { kind: 'ignored', repoRoot: '/repo' };

function facts(path: string, git: GitState, extra: Partial<LocationFacts> = {}): LocationFacts {
  return { scheme: 'file', path, relativePath: path.replace(/^\/repo\//, ''), languageId: 'plaintext', git, ...extra };
}

describe('assessLocation', () => {
  it('flags source files tracked by git as high risk and offers Move to .env', () => {
    const v = assessLocation(facts('/repo/src/config.ts', tracked, { languageId: 'typescript' }));
    assert.strictEqual(v.risk, 'high');
    assert.match(v.summary, /tracked by git/);
    assert.strictEqual(v.where, 'src/config.ts');
    assert.deepStrictEqual(v.fixes, ['moveToEnv', 'removeSecret']);
  });

  it('flags untracked, non-ignored files because "git add ." would commit them', () => {
    const v = assessLocation(facts('/repo/src/new.py', untracked, { languageId: 'python' }));
    assert.strictEqual(v.risk, 'high');
    assert.match(v.summary, /not git-ignored/);
  });

  it('treats git-ignored files as safe', () => {
    assert.strictEqual(assessLocation(facts('/repo/.env', ignored)).risk, 'none');
    assert.strictEqual(assessLocation(facts('/repo/config/local.json', ignored, { languageId: 'json' })).risk, 'none');
  });

  it('suggests .gitignore for a .env file that is not ignored, and untracking for one that is tracked', () => {
    const notIgnored = assessLocation(facts('/repo/.env', untracked));
    assert.strictEqual(notIgnored.risk, 'high');
    assert.strictEqual(notIgnored.fixes[0], 'addToGitignore');
    const trackedEnv = assessLocation(facts('/repo/.env.local', tracked));
    assert.strictEqual(trackedEnv.risk, 'high');
    assert.strictEqual(trackedEnv.fixes[0], 'untrackFile');
    assert.match(trackedEnv.reasons[0], /not enough/);
  });

  it('flags real keys in committed templates such as .env.example', () => {
    const v = assessLocation(facts('/repo/.env.example', tracked));
    assert.strictEqual(v.risk, 'high');
    assert.match(v.summary, /template/);
    assert.strictEqual(v.fixes[0], 'moveToEnv');
  });

  it('flags NEXT_PUBLIC_/VITE_ variables even in a git-ignored .env', () => {
    for (const variableName of ['NEXT_PUBLIC_OPENAI_KEY', 'VITE_STRIPE_SECRET', 'REACT_APP_TOKEN', 'EXPO_PUBLIC_API_KEY']) {
      const v = assessLocation(facts('/repo/.env.local', ignored), { variableName });
      assert.strictEqual(v.risk, 'high', variableName);
      assert.match(v.summary, /browser bundle/);
    }
    assert.strictEqual(assessLocation(facts('/repo/.env.local', ignored), { variableName: 'OPENAI_API_KEY' }).risk, 'none');
  });

  it('flags Dockerfiles and public asset folders regardless of git', () => {
    assert.strictEqual(assessLocation(facts('/repo/Dockerfile', ignored, { languageId: 'dockerfile' })).risk, 'high');
    assert.strictEqual(assessLocation(facts('/repo/docker/api.Dockerfile', ignored)).risk, 'high');
    assert.strictEqual(assessLocation(facts('/repo/public/config.js', ignored, { languageId: 'javascript' })).risk, 'high');
  });

  it('flags the commit message box and commit messages edited as files', () => {
    const box = assessLocation({ scheme: 'vscode-scm', path: '', languageId: 'scminput', git: { kind: 'unknown', reason: 'n/a' } });
    assert.strictEqual(box.risk, 'high');
    assert.strictEqual(box.where, 'the commit message');
    const file = assessLocation(facts('/repo/.git/COMMIT_EDITMSG', { kind: 'unknown', reason: 'inside .git' }, { languageId: 'git-commit' }));
    assert.strictEqual(file.risk, 'high');
    assert.strictEqual(assessLocation(facts('/repo/.git/config', { kind: 'unknown', reason: 'x' })).risk, 'none');
  });

  it('flags Live Share, hosted repositories and gists; warns about synced settings', () => {
    const base = { path: '/x/settings.json', languageId: 'jsonc', git: { kind: 'unknown', reason: 'n/a' } as GitState };
    assert.strictEqual(assessLocation({ ...base, scheme: 'vsls' }).risk, 'high');
    assert.strictEqual(assessLocation({ ...base, scheme: 'vscode-vfs' }).risk, 'high');
    assert.strictEqual(assessLocation({ ...base, scheme: 'gist' }).risk, 'high');
    assert.strictEqual(assessLocation({ ...base, scheme: 'vscode-userdata' }).risk, 'medium');
  });

  it('only warns about untitled editors when asked to', () => {
    const base = { scheme: 'untitled', path: 'Untitled-1', languageId: 'plaintext', git: { kind: 'unknown', reason: 'n/a' } as GitState };
    assert.strictEqual(assessLocation(base).risk, 'none');
    assert.strictEqual(assessLocation({ ...base, warnInUntitled: true }).risk, 'medium');
  });

  it('outside git: code is medium risk, .env files and notes are fine', () => {
    const noRepo: GitState = { kind: 'no-repo' };
    assert.strictEqual(assessLocation(facts('/home/me/scratch/app.js', noRepo, { languageId: 'javascript' })).risk, 'medium');
    assert.strictEqual(assessLocation(facts('/home/me/.zshrc', noRepo, { languageId: 'shellscript' })).risk, 'none');
    assert.strictEqual(assessLocation(facts('/home/me/project/.env', noRepo)).risk, 'none');
    assert.strictEqual(assessLocation(facts('/home/me/notes.md', noRepo, { languageId: 'markdown' })).risk, 'none');
  });

  it('is cautious when git status is unknown (e.g. Restricted Mode)', () => {
    const v = assessLocation(facts('/repo/.env', { kind: 'unknown', reason: 'Restricted Mode' }));
    assert.strictEqual(v.risk, 'medium');
    assert.match(v.summary, /Restricted Mode/);
  });

  it('lets user settings override the built-in verdict', () => {
    assert.strictEqual(assessLocation(facts('/repo/test/fixtures/keys.ts', tracked, { userSafe: true })).risk, 'none');
    assert.strictEqual(assessLocation(facts('/repo/dist/.env', ignored, { userUnsafe: true })).risk, 'high');
  });

  it('mentions notebook outputs for notebook cells', () => {
    const v = assessLocation(facts('/repo/analysis.ipynb', tracked, { languageId: 'python', inNotebook: true }));
    assert.ok(v.reasons.some((r) => /Notebook outputs/.test(r)));
  });

  it('points CI configs at the CI secret store', () => {
    const v = assessLocation(facts('/repo/.github/workflows/deploy.yml', tracked, { languageId: 'yaml' }));
    assert.ok(v.advice.some((a) => /secret store/.test(a)));
    assert.deepStrictEqual(v.fixes, ['removeSecret']);
  });
});

describe('classifyFile', () => {
  const cases: Array<[string, string, Partial<ReturnType<typeof classifyFile>>]> = [
    ['/r/.env', 'dotenv', { secretStore: true, dotenv: true, template: false }],
    ['/r/.env.production', 'plaintext', { secretStore: true, dotenv: true }],
    ['/r/.env.example', 'plaintext', { secretStore: false, template: true, dotenv: true }],
    ['/r/config.json.sample', 'json', { template: true, secretStore: false }],
    ['/r/certs/server.pem', 'plaintext', { secretStore: true }],
    ['/home/u/.aws/credentials', 'ini', { secretStore: true }],
    ['/r/Dockerfile.dev', 'plaintext', { dockerfile: true }],
    ['/r/docker-compose.override.yml', 'yaml', { composeFile: true }],
    ['/r/compose.yaml', 'yaml', { composeFile: true }],
    ['/r/.github/workflows/ci.yml', 'yaml', { ciConfig: true }],
    ['/r/.gitlab-ci.yml', 'yaml', { ciConfig: true }],
    ['/r/web/public/app.js', 'javascript', { publicAsset: true }],
    ['/r/node_modules/pkg/public/x.js', 'javascript', { publicAsset: false }],
    ['C:\\r\\src\\static\\main.js', 'javascript', { publicAsset: true }],
    ['/r/.git/COMMIT_EDITMSG', 'git-commit', { commitMessage: true, insideGitDir: true }],
    ['/r/src/index.ts', 'typescript', { secretStore: false, template: false, publicAsset: false, prose: false }],
  ];
  for (const [path, lang, expected] of cases) {
    it(`${path}`, () => {
      const kind = classifyFile(path, lang);
      for (const [key, value] of Object.entries(expected)) {
        assert.strictEqual(kind[key as keyof typeof kind], value, `${key} for ${path}`);
      }
    });
  }
});

describe('matchesAnyGlob', () => {
  const target = { path: '/home/me/app/test/fixtures/keys.json', relativePath: 'test/fixtures/keys.json' };
  it('matches file-name patterns anywhere', () => {
    assert.ok(matchesAnyGlob(['*.json'], target));
    assert.ok(matchesAnyGlob(['keys.{json,yaml}'], target));
    assert.ok(!matchesAnyGlob(['*.yaml'], target));
  });
  it('matches **/ patterns anywhere and other patterns relative to the workspace folder', () => {
    assert.ok(matchesAnyGlob(['**/fixtures/**'], target));
    assert.ok(matchesAnyGlob(['test/**'], target));
    assert.ok(matchesAnyGlob(['test/'], target));
    assert.ok(!matchesAnyGlob(['fixtures/**'], target));
    assert.ok(matchesAnyGlob(['/home/me/app/**'], target));
    assert.ok(matchesAnyGlob(['test/fixtures/key?.json'], target));
    assert.ok(matchesAnyGlob(['test/fixtures/[jk]eys.json'], target));
    assert.ok(!matchesAnyGlob(['test/fixtures/[!k]eys.json'], target));
  });
  it('supports case-insensitive matching (Windows/macOS)', () => {
    assert.ok(!matchesAnyGlob(['**/FIXTURES/**'], target));
    assert.ok(matchesAnyGlob(['**/FIXTURES/**'], target, true));
  });
  it('treats regex characters in patterns literally', () => {
    assert.ok(matchesAnyGlob(['keys(1).json'], { path: '/a/keys(1).json' }));
    assert.ok(!matchesAnyGlob(['keys.json'], { path: '/a/keysXjson' }));
  });
});
