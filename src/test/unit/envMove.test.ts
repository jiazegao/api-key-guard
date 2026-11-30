import * as assert from 'assert';
import { applyEdits, formatEnvValue, goImportOs, parseDotenv, planMoveToEnv, pythonImportOs, toEnvName } from '../../core/envMove';
import { rand } from './fakes';

const KEY = rand(40);

function plan(text: string, languageId: string, filePath: string, extra: { variableName?: string; suggestedEnvVar?: string; envFileContent?: string } = {}) {
  const start = text.indexOf(KEY);
  assert.ok(start >= 0, 'fixture must contain KEY');
  return planMoveToEnv({
    languageId,
    filePath,
    text,
    secretStart: start,
    secretEnd: start + KEY.length,
    variableName: extra.variableName,
    suggestedEnvVar: extra.suggestedEnvVar,
    envFileContent: extra.envFileContent ?? '',
  });
}

function moved(text: string, languageId: string, filePath: string, extra: Parameters<typeof plan>[3] = {}) {
  const p = plan(text, languageId, filePath, extra);
  assert.ok(p.ok, p.ok ? '' : p.reason);
  return { ...p, text: applyEdits(text, p.edits) };
}

describe('planMoveToEnv', () => {
  it('JavaScript/TypeScript: replaces the literal with process.env and uses the provider name for generic variables', () => {
    const r = moved(`const apiKey = "${KEY}";\n`, 'typescript', '/r/src/a.ts', { variableName: 'apiKey', suggestedEnvVar: 'OPENAI_API_KEY' });
    assert.strictEqual(r.text, 'const apiKey = process.env.OPENAI_API_KEY!;\n'); // `!`: strict TS expects a string
    assert.strictEqual(r.envFileContent, `OPENAI_API_KEY=${KEY}\n`);
    assert.strictEqual(r.envLocation, 'project');
  });

  it('keeps a specific variable name chosen by the user', () => {
    const r = moved(`const githubDeployToken = '${KEY}'`, 'javascript', '/r/a.js', { variableName: 'githubDeployToken', suggestedEnvVar: 'GITHUB_TOKEN' });
    assert.strictEqual(r.envVar, 'GITHUB_DEPLOY_TOKEN');
    assert.strictEqual(r.text, 'const githubDeployToken = process.env.GITHUB_DEPLOY_TOKEN');
  });

  it('Python: uses os.environ and adds "import os" after existing imports/docstring', () => {
    const src = `"""Module docstring."""\nfrom __future__ import annotations\nimport sys\n\nclient = OpenAI(api_key="${KEY}")\n`;
    const r = moved(src, 'python', '/r/app.py', { variableName: 'api_key', suggestedEnvVar: 'OPENAI_API_KEY' });
    assert.strictEqual(
      r.text,
      '"""Module docstring."""\nfrom __future__ import annotations\nimport os\nimport sys\n\nclient = OpenAI(api_key=os.environ["OPENAI_API_KEY"])\n',
    );
  });

  it('Python: does not duplicate an existing os import and handles string prefixes', () => {
    const r = moved(`import os, sys\nTOKEN = r'${KEY}'\n`, 'python', '/r/app.py', { variableName: 'TOKEN', suggestedEnvVar: 'HF_TOKEN' });
    assert.strictEqual(r.text, 'import os, sys\nTOKEN = os.environ["HF_TOKEN"]\n');
  });

  it('Go: adds "os" to the import block', () => {
    const src = `package main\n\nimport (\n\t"fmt"\n)\n\nvar apiKey = "${KEY}"\n`;
    const r = moved(src, 'go', '/r/main.go', { variableName: 'apiKey', suggestedEnvVar: 'STRIPE_SECRET_KEY' });
    assert.strictEqual(r.text, 'package main\n\nimport (\n\t"os"\n\t"fmt"\n)\n\nvar apiKey = os.Getenv("STRIPE_SECRET_KEY")\n');
  });

  it('Ruby, Java, C# and PHP use their environment lookups', () => {
    assert.match(moved(`KEY = "${KEY}"`, 'ruby', '/r/a.rb', { variableName: 'KEY', suggestedEnvVar: 'X_KEY' }).text, /ENV\.fetch\("X_KEY"\)/);
    assert.match(moved(`String k = "${KEY}";`, 'java', '/r/A.java', { suggestedEnvVar: 'X_KEY' }).text, /System\.getenv\("X_KEY"\)/);
    assert.match(moved(`var k = @"${KEY}";`, 'csharp', '/r/A.cs', { suggestedEnvVar: 'X_KEY' }).text, /var k = Environment\.GetEnvironmentVariable\("X_KEY"\);/);
    assert.match(moved(`$k = '${KEY}';`, 'php', '/r/a.php', { suggestedEnvVar: 'X_KEY' }).text, /getenv\('X_KEY'\)/);
  });

  it('.env.example: clears the value and stores the real key under the same name', () => {
    const r = moved(`DEBUG=1\nOPENAI_API_KEY=${KEY}\n`, 'plaintext', '/r/.env.example', { variableName: 'OPENAI_API_KEY' });
    assert.strictEqual(r.text, 'DEBUG=1\nOPENAI_API_KEY=\n');
    assert.strictEqual(r.envFileContent, `OPENAI_API_KEY=${KEY}\n`);
    assert.strictEqual(r.envLocation, 'sameDir');
  });

  it('docker compose: substitutes ${VAR}', () => {
    const r = moved(`services:\n  api:\n    environment:\n      - OPENAI_API_KEY=${KEY}\n`, 'yaml', '/r/docker-compose.yml', { variableName: 'OPENAI_API_KEY', suggestedEnvVar: 'OPENAI_API_KEY' });
    assert.ok(r.text.includes('- OPENAI_API_KEY=${OPENAI_API_KEY}'));
    assert.strictEqual(r.envLocation, 'sameDir');
  });

  it('avoids clobbering a different value already in .env, and reuses an identical one', () => {
    const clash = moved(`const k = "${KEY}"`, 'javascript', '/r/a.js', { suggestedEnvVar: 'STRIPE_SECRET_KEY', envFileContent: 'STRIPE_SECRET_KEY=sk_other\n' });
    assert.strictEqual(clash.envVar, 'STRIPE_SECRET_KEY_2');
    assert.strictEqual(clash.envFileContent, `STRIPE_SECRET_KEY=sk_other\nSTRIPE_SECRET_KEY_2=${KEY}\n`);
    const same = moved(`const k = "${KEY}"`, 'javascript', '/r/a.js', { suggestedEnvVar: 'STRIPE_SECRET_KEY', envFileContent: `STRIPE_SECRET_KEY="${KEY}"` });
    assert.strictEqual(same.envVar, 'STRIPE_SECRET_KEY');
    assert.strictEqual(same.envFileChanged, false);
  });

  it('adds a line break before appending to a .env without a trailing newline', () => {
    const r = moved(`const k = "${KEY}"`, 'javascript', '/r/a.js', { suggestedEnvVar: 'A_KEY', envFileContent: 'X=1' });
    assert.strictEqual(r.envFileContent, `X=1\nA_KEY=${KEY}\n`);
  });

  it('refuses cases it cannot rewrite safely', () => {
    const partial = plan(`fetch(url, { headers: { Authorization: "Bearer ${KEY}" } })`, 'javascript', '/r/a.js');
    assert.ok(!partial.ok && /longer string/.test(partial.reason));
    const triple = plan(`k = """${KEY}"""`, 'python', '/r/a.py');
    assert.ok(!triple.ok);
    const unsupported = plan(`{"key": "${KEY}"}`, 'json', '/r/a.json');
    assert.ok(!unsupported.ok && /not supported/.test(unsupported.reason));
  });
});

describe('planMoveToEnv — never writes broken code (review regressions)', () => {
  it('wraps JSX attribute values in braces, on the tag line or on attribute-only lines', () => {
    assert.strictEqual(
      moved(`const m = <Map apiKey="${KEY}" zoom={3} />;`, 'typescriptreact', '/r/a.tsx', { suggestedEnvVar: 'GOOGLE_API_KEY' }).text,
      'const m = <Map apiKey={process.env.GOOGLE_API_KEY!} zoom={3} />;',
    );
    assert.strictEqual(
      moved(`<Provider\n  locale="en" disabled\n  apiKey="${KEY}"\n/>`, 'javascriptreact', '/r/a.jsx', { suggestedEnvVar: 'K' }).text,
      '<Provider\n  locale="en" disabled\n  apiKey={process.env.K}\n/>',
    );
  });

  it('treats unformatted code and member assignments as code, not attributes', () => {
    assert.strictEqual(moved(`var a="${KEY}";`, 'javascript', '/r/a.js', { suggestedEnvVar: 'K' }).text, 'var a=process.env.K;');
    assert.strictEqual(moved(`config.apiKey="${KEY}";`, 'javascript', '/r/a.js', { suggestedEnvVar: 'K' }).text, 'config.apiKey=process.env.K;');
  });

  it('refuses Vue template attributes', () => {
    const p = plan(`<my-map api-key="${KEY}" />`, 'vue', '/r/A.vue');
    assert.ok(!p.ok && /Vue/.test(p.reason));
  });

  it('refuses keys inside another string, a comment, a docstring or a template', () => {
    const cases: Array<[string, string, RegExp]> = [
      [`const body = '{"token":"${KEY}"}';`, 'javascript', /inside another string/],
      [`subprocess.run("export TOKEN='${KEY}' && deploy", shell=True)`, 'python', /inside another string/],
      [`// const old = "${KEY}";`, 'typescript', /comment/],
      [`x = 1  # was "${KEY}"`, 'python', /comment/],
      [`/*\n const old = "${KEY}";\n*/`, 'javascript', /block comment/],
      [`DOC = """\nkey = "${KEY}"\n"""`, 'python', /triple-quoted/],
      [`const t = \`\n  key: "${KEY}"\n\`;`, 'javascript', /template/],
    ];
    for (const [src, lang, reason] of cases) {
      const p = plan(src, lang, '/r/file');
      assert.ok(!p.ok && reason.test(p.reason), `${src} → ${p.ok ? 'moved' : p.reason}`);
    }
  });

  it('puts "import os" after the module docstring even if it contains "from …" lines', () => {
    const src = `"""\nHelpers copied\nfrom the old service.\n"""\nimport sys\n\nTOKEN = "${KEY}"\n`;
    assert.strictEqual(
      moved(src, 'python', '/r/a.py', { variableName: 'TOKEN', suggestedEnvVar: 'GITHUB_TOKEN' }).text,
      '"""\nHelpers copied\nfrom the old service.\n"""\nimport os\nimport sys\n\nTOKEN = os.environ["GITHUB_TOKEN"]\n',
    );
    // A later triple-quoted string with an "import" line inside is not treated as code either.
    const later = `x = """\nimport json\n"""\nTOKEN = "${KEY}"\n`;
    assert.strictEqual(moved(later, 'python', '/r/b.py', { suggestedEnvVar: 'T' }).text, `import os\nx = """\nimport json\n"""\nTOKEN = os.environ["T"]\n`);
  });

  it('handles constants per language', () => {
    assert.strictEqual(
      moved(`package main\n\nconst apiKey = "${KEY}"\n`, 'go', '/r/main.go', { suggestedEnvVar: 'K' }).text,
      'package main\n\nimport "os"\n\nvar apiKey = os.Getenv("K")\n',
    );
    const block = plan(`package main\n\nconst (\n\tapiKey = "${KEY}"\n)\n`, 'go', '/r/main.go');
    assert.ok(!block.ok && /const block/.test(block.reason));
    const cs = plan(`class C { private const string ApiKey = "${KEY}"; }`, 'csharp', '/r/C.cs');
    assert.ok(!cs.ok && /static readonly/.test(cs.reason));
    assert.strictEqual(
      moved(`object Keys { const val MAPS = "${KEY}" }`, 'kotlin', '/r/K.kt', { suggestedEnvVar: 'MAPS' }).text,
      'object Keys { val MAPS = System.getenv("MAPS") }',
    );
  });

  it('.env templates: moves the whole value under the line\'s own name (URLs, quotes, comments)', () => {
    const url = `postgres://admin:${KEY}@db.internal:5432/app`;
    const r = moved(`DATABASE_URL=${url}\n`, 'plaintext', '/r/.env.example', { variableName: 'admin' });
    assert.strictEqual(r.text, 'DATABASE_URL=\n');
    assert.strictEqual(r.envVar, 'DATABASE_URL');
    assert.strictEqual(r.envFileContent, `DATABASE_URL=${url}\n`);
    const quoted = moved(`export API_KEY="${KEY}" # prod\n`, 'plaintext', '/r/.env.sample');
    assert.strictEqual(quoted.text, 'export API_KEY= # prod\n');
    assert.strictEqual(quoted.envFileContent, `API_KEY=${KEY}\n`);
  });

  it('fills in an empty placeholder in .env instead of adding NAME_2', () => {
    const r = moved(`const k = "${KEY}"`, 'javascript', '/r/a.js', { suggestedEnvVar: 'OPENAI_API_KEY', envFileContent: 'DEBUG=1\nOPENAI_API_KEY=\nPORT=3000\n' });
    assert.strictEqual(r.envVar, 'OPENAI_API_KEY');
    assert.strictEqual(r.envFileContent, `DEBUG=1\nOPENAI_API_KEY=${KEY}\nPORT=3000\n`);
  });

  it('refuses to move part of a URL or header out of code or compose files', () => {
    const p2 = planMoveToEnv({
      languageId: 'yaml',
      filePath: '/r/compose.yaml',
      text: `      DATABASE_URL: postgres://u:${KEY}@db/x`,
      secretStart: `      DATABASE_URL: postgres://u:`.length,
      secretEnd: `      DATABASE_URL: postgres://u:`.length + KEY.length,
      ruleId: 'url-credentials',
      envFileContent: '',
    });
    assert.ok(!p2.ok && /part of a longer value/.test(p2.reason));
  });
});

describe('env helpers', () => {
  it('toEnvName converts identifiers to SCREAMING_SNAKE_CASE', () => {
    assert.strictEqual(toEnvName('openaiApiKey'), 'OPENAI_API_KEY');
    assert.strictEqual(toEnvName('APIKey'), 'API_KEY');
    assert.strictEqual(toEnvName('x-api-key'), 'X_API_KEY');
    assert.strictEqual(toEnvName('$stripeSecret'), 'STRIPE_SECRET');
    assert.strictEqual(toEnvName('config.github.token'), 'TOKEN');
    assert.strictEqual(toEnvName('2fa'), '_2FA');
  });

  it('parseDotenv reads plain, quoted and exported values', () => {
    const vars = parseDotenv('A=1\nexport B="two words"\nC=\'x\' \nD=val # comment\n# E=no\n');
    assert.deepStrictEqual([...vars.entries()], [['A', '1'], ['B', 'two words'], ['C', 'x'], ['D', 'val']]);
  });

  it('formatEnvValue quotes only when needed', () => {
    assert.strictEqual(formatEnvValue('abc_DEF-123.x/y+z='), 'abc_DEF-123.x/y+z=');
    assert.strictEqual(formatEnvValue('has space'), "'has space'");
    assert.strictEqual(formatEnvValue(`it's "x"`), '"it\'s \\"x\\""');
  });

  it('pythonImportOs handles headers, CRLF and empty modules', () => {
    const header = '#!/usr/bin/env python\n# coding: utf-8\n';
    assert.deepStrictEqual(pythonImportOs(`${header}print(1)\n`), { start: header.length, end: header.length, newText: 'import os\n' });
    assert.strictEqual(applyEdits('x = 1', [pythonImportOs('x = 1')!]), 'import os\nx = 1');
    assert.strictEqual(applyEdits('import sys\r\n', [pythonImportOs('import sys\r\n')!]), 'import os\r\nimport sys\r\n');
    assert.strictEqual(pythonImportOs('import os.path\n'), undefined);
  });

  it('goImportOs handles single imports and files without imports', () => {
    assert.strictEqual(applyEdits('package main\n\nimport "fmt"\n', [goImportOs('package main\n\nimport "fmt"\n')!]), 'package main\n\nimport "os"\nimport "fmt"\n');
    assert.strictEqual(applyEdits('package main\n\nfunc main() {}\n', [goImportOs('package main\n\nfunc main() {}\n')!]), 'package main\n\nimport "os"\n\nfunc main() {}\n');
    assert.strictEqual(goImportOs('package main\nimport (\n\t"os"\n)\n'), undefined);
  });
});
