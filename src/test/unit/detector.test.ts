import * as assert from 'assert';
import { findVariableName, SecretDetector } from '../../core/detector';
import { fingerprint, redact } from '../../core/redact';
import { ALNUM, B64, B64URL, DIGITS, fakeJwt, fakePem, HEX, k, prng, rand, UPPER } from './fakes';

const detector = new SecretDetector();

function only(text: string, minConfidence: 'high' | 'medium' | 'low' = 'medium') {
  const found = detector.scan(text, { minConfidence });
  assert.strictEqual(found.length, 1, `expected exactly one finding in ${JSON.stringify(text)}, got ${JSON.stringify(found.map((f) => f.ruleId))}`);
  return found[0];
}

function none(text: string, minConfidence: 'high' | 'medium' | 'low' = 'medium') {
  const found = detector.scan(text, { minConfidence });
  assert.deepStrictEqual(
    found.map((f) => `${f.ruleId}: ${f.secret}`),
    [],
    `expected no findings in ${JSON.stringify(text)}`,
  );
}

describe('SecretDetector — provider formats', () => {
  const cases: Array<[string, string]> = [
    ['anthropic-api-key', k('sk-ant-', 'api03-', rand(93, B64URL), 'AA')],
    ['openai-api-key', k('sk-', 'proj-', rand(156, B64URL))],
    ['openai-api-key', k('sk-', rand(20), 'T3Blbk', 'FJ', rand(20))],
    ['openrouter-api-key', k('sk-or-', 'v1-', rand(64, HEX))],
    ['google-api-key', k('AI', 'za', rand(35, B64URL))],
    ['groq-api-key', k('gsk', '_', rand(52))],
    ['xai-api-key', k('xai', '-', rand(80))],
    ['perplexity-api-key', k('pplx', '-', rand(48))],
    ['replicate-api-token', k('r8', '_', rand(37))],
    ['huggingface-token', k('hf', '_', rand(34))],
    ['tavily-api-key', k('tvly', '-dev-', rand(32))],
    ['pinecone-api-key', k('pcsk', '_', rand(5), '_', rand(60))],
    ['langsmith-api-key', k('lsv2', '_pt_', rand(32, HEX), '_', rand(10, HEX))],
    ['github-token', k('gh', 'p_', rand(36))],
    ['github-token', k('github', '_pat_', rand(22), '_', rand(59))],
    ['gitlab-token', k('glpat', '-', rand(20, B64URL))],
    ['npm-token', k('npm', '_', rand(36))],
    ['pypi-token', k('pypi-', 'AgEIcHlwaS5vcmc', rand(70, B64URL))],
    ['aws-access-key-id', k('AK', 'IA', rand(16, UPPER + DIGITS))],
    ['google-oauth-client-secret', k('GOCSPX', '-', rand(28, B64URL))],
    ['google-oauth-token', k('ya29', '.', rand(60, B64URL))],
    ['digitalocean-token', k('dop', '_v1_', rand(64, HEX))],
    ['databricks-token', k('dapi', rand(32, HEX))],
    ['supabase-secret-key', k('sb_', 'secret_', rand(32, B64URL))],
    ['fcm-server-key', k('AAAA', rand(7, B64URL), ':', rand(140, B64URL))],
    ['stripe-secret-key', k('sk', '_live_', rand(99))],
    ['stripe-webhook-secret', k('whsec', '_', rand(32))],
    ['slack-token', k('xo', 'xb-', rand(12, DIGITS), '-', rand(13, DIGITS), '-', rand(24))],
    ['slack-webhook', k('https://hooks.slack.com/', 'services/T', rand(10, UPPER + DIGITS), '/B', rand(10, UPPER + DIGITS), '/', rand(24))],
    ['discord-webhook', k('https://discord.com/api/', 'webhooks/', rand(18, DIGITS), '/', rand(68, B64URL))],
    ['telegram-bot-token', k(rand(10, DIGITS), ':', 'AA', rand(33, B64URL))],
    ['sendgrid-api-key', k('SG', '.', rand(22, B64URL), '.', rand(43, B64URL))],
    ['mailchimp-api-key', k(rand(32, HEX), '-', 'us21')],
    ['shopify-token', k('shp', 'at_', rand(32, HEX))],
    ['square-token', k('sq0', 'atp-', rand(22, B64URL))],
    ['atlassian-api-token', k('ATA', 'TT3', rand(186, B64URL))],
    ['linear-api-key', k('lin', '_api_', rand(40))],
    ['notion-token', k('ntn', '_', rand(46))],
    ['postman-api-key', k('PMAK', '-', rand(24, HEX), '-', rand(34, HEX))],
    ['sentry-auth-token', k('sntrys', '_', rand(64))],
    ['grafana-token', k('glsa', '_', rand(32), '_', rand(8, HEX))],
    ['vault-token', k('hvs', '.', rand(95, B64URL))],
    ['doppler-token', k('dp.', 'pt.', rand(43))],
  ];

  for (const [ruleId, key] of cases) {
    it(`detects ${ruleId} (${key.slice(0, 6)}…) in code, env and JSON contexts`, () => {
      for (const line of [`const value = "${key}";`, `KEY=${key}`, `{"value": "${key}"}`, key]) {
        const f = only(line);
        assert.strictEqual(f.ruleId, ruleId, line);
        assert.strictEqual(f.secret, key);
        assert.strictEqual(line.slice(f.start, f.end), key);
      }
    });
  }

  it('labels Stripe test keys separately', () => {
    const f = only(k('sk', '_test_', rand(24)));
    assert.strictEqual(f.ruleName, 'Stripe test-mode secret key');
  });

  it('detects AWS secret access keys next to their usual names', () => {
    for (const line of [
      `aws_secret_access_key = ${rand(40, B64)}`,
      `AWS_SECRET_ACCESS_KEY="${rand(40, B64)}"`,
      `secretAccessKey: '${rand(40, B64)}',`,
    ]) {
      assert.strictEqual(only(line, 'high').ruleId, 'aws-secret-access-key', line);
    }
  });

  it('detects Azure storage account keys inside connection strings', () => {
    const conn = k('DefaultEndpointsProtocol=https;AccountName=acct;Account', 'Key=', rand(86, B64), '==;EndpointSuffix=core.windows.net');
    const f = only(conn);
    assert.strictEqual(f.ruleId, 'azure-storage-key');
    assert.ok(f.secret.endsWith('=='));
  });

  it('detects whole private key blocks, including JSON-escaped ones', () => {
    const pem = fakePem();
    const f = only(`key = """\n${pem}\n"""`);
    assert.strictEqual(f.ruleId, 'private-key');
    assert.strictEqual(f.secret, pem);

    const escaped = pem.replace(/\n/g, '\\n');
    const g = only(`{"type": "service_account", "private_key": "${escaped}\\n"}`);
    assert.strictEqual(g.ruleId, 'private-key');
    assert.strictEqual(g.secret, escaped);
  });

  it('ignores private key headers with no key material (docs, regexes)', () => {
    none(k('-----BEGIN ', 'PRIVATE KEY-----\n...\n-----END ', 'PRIVATE KEY-----'));
    none('if (text.includes("-----BEGIN RSA PRIVATE KEY-----")) {');
  });
});

describe('SecretDetector — context-based rules', () => {
  it('detects JWTs but not public Supabase anon keys or the jwt.io sample', () => {
    assert.strictEqual(only(`token = "${fakeJwt({ sub: 'user-42', iat: 1730000000 })}"`).ruleId, 'jwt');
    none(`SUPABASE_ANON_KEY=${fakeJwt({ role: 'anon', iss: 'supabase' })}`);
    none(fakeJwt({ sub: '1234567890', name: 'John Doe', iat: 1516239022 }));
  });

  it('upgrades Supabase service-role JWTs to high confidence', () => {
    const f = only(`SUPABASE_SERVICE_ROLE_KEY=${fakeJwt({ role: 'service_role', iss: 'supabase' })}`, 'high');
    assert.strictEqual(f.ruleName, 'Supabase service role key');
    assert.strictEqual(f.envVar, 'SUPABASE_SERVICE_ROLE_KEY');
  });

  it('detects passwords in connection URLs, but not local defaults or references', () => {
    const pw = rand(20);
    const f = only(`DATABASE_URL=postgres://admin:${pw}@db.prod.internal:5432/app`);
    assert.strictEqual(f.ruleId, 'url-credentials');
    assert.strictEqual(f.secret, pw);
    none('DATABASE_URL=postgres://postgres:postgres@localhost:5432/dev');
    none('url = "mysql://root:secret123@127.0.0.1/app"');
    none('const url = `https://user:${process.env.DB_PASSWORD}@db.example.com`;');
    none('git clone git@github.com:org/repo.git');
  });

  it('detects Basic and Bearer authorization headers', () => {
    const basic = Buffer.from(`deploy:${rand(20)}`).toString('base64');
    assert.strictEqual(only(`Authorization: Basic ${basic}`).ruleId, 'basic-auth');
    none(`Authorization: Basic ${Buffer.from('user:password').toString('base64')}`);
    assert.strictEqual(only(`curl -H "Authorization: Bearer ${rand(40, B64URL)}" https://api.example.com`).ruleId, 'bearer-token');
    none('headers: { Authorization: `Bearer ${token}` }');
  });

  it('detects unprefixed keys assigned to secret-sounding names', () => {
    const cases: Array<[string, string]> = [
      ['const paymentApiKey = "%s";', 'paymentApiKey'],
      ['MISTRAL_API_KEY=%s', 'MISTRAL_API_KEY'],
      ['client_secret: %s', 'client_secret'],
      ['"auth_token": "%s",', 'auth_token'],
      ['self.api_secret = \'%s\'', 'api_secret'],
      ['$apiKey = "%s";', 'apiKey'],
      ['apiKey := "%s"', 'apiKey'],
      ['private readonly accessToken: string = "%s";', 'accessToken'],
      ['const API_KEY: &str = "%s";', 'API_KEY'],
      ['api_key: str = "%s"', 'api_key'],
    ];
    for (const [template, name] of cases) {
      const value = rand(32);
      const line = template.replace('%s', value);
      const f = only(line);
      assert.strictEqual(f.ruleId, 'generic-assignment', line);
      assert.strictEqual(f.secret, value, line);
      assert.strictEqual(f.variableName, name, line);
    }
  });

  it('detects unquoted values in env, YAML, properties and command-line form', () => {
    const lines = [
      'MISTRAL_API_KEY=%s  # from the console',
      '  api.key=%s',
      'export COHERE_API_KEY=%s',
      'docker run -e API_TOKEN=%s my-image',
      'mycli deploy --api-key=%s --region eu',
      'curl -H "X-Api-Key: %s" https://api.example.com/v1',
      'GITHUB_TOKEN_FALLBACK=%s gh pr list',
    ];
    for (const template of lines) {
      const value = rand(32);
      const f = only(template.replace('%s', value));
      assert.strictEqual(f.secret, value, template);
    }
  });

  it('ignores identifiers and expressions that only look like values (real-world false positives)', () => {
    none('  tokenBindingKeyJwkThumbprintMismatch: tokenBindingKeyJwkThumbprintMismatch,');
    none('exports.JsonWebTokenAlgorithms = JsonWebTokenAlgorithms;');
    none('    requestedPasswordAttribute: SignUpAttributeV2;');
    none('scopes:f,account:k,idToken:r?.idToken?.secret||"",idTokenClaims:a||{}');
    none(`{token:${rand(24)}}`);
    none(`fn(apiKey=${rand(24)})`);
    none('  SHA256_TOKEN_TO_REFRESH: "token_sha256_to_refresh",');
    none('const token = "my-dev-token-2024";');
  });

  it('detects unprefixed sk- keys (DeepSeek and other OpenAI-compatible APIs)', () => {
    assert.strictEqual(only(`client = OpenAI(base_url=url, api_key="${k('sk', '-', rand(32, HEX))}")`).ruleId, 'sk-api-key');
  });

  it('prefers the provider rule when generic rules match the same value', () => {
    const key = k('gh', 'p_', rand(36));
    const f = only(`GITHUB_TOKEN=${key}`);
    assert.strictEqual(f.ruleId, 'github-token');
    assert.strictEqual(f.variableName, 'GITHUB_TOKEN');
  });

  it('finds several secrets on one line', () => {
    const line = `AWS_ACCESS_KEY_ID=${k('AK', 'IA', rand(16, UPPER + DIGITS))} AWS_SECRET_ACCESS_KEY=${rand(40, B64)}`;
    assert.deepStrictEqual(
      detector.scan(line).map((f) => f.ruleId),
      ['aws-access-key-id', 'aws-secret-access-key'],
    );
  });
});

describe('SecretDetector — things that are not secrets', () => {
  const negatives = [
    'const apiKey = process.env.OPENAI_API_KEY;',
    'api_key = os.environ["OPENAI_API_KEY"]',
    'api_key = os.getenv("STRIPE_SECRET_KEY")',
    'OPENAI_API_KEY=your-api-key-here',
    'OPENAI_API_KEY=<your openai key>',
    k('OPENAI_API_KEY=', 'sk-', 'proj-', 'x'.repeat(40)),
    k('AWS_ACCESS_KEY_ID=', 'AKIA', 'IOSFODNN7', 'EXAMPLE'),
    k('aws_secret_access_key = ', 'wJalrXUtnFEMI/K7MDENG/', 'bPxRfiCY', 'EXAMPLEKEY'),
    k('const key = "', 'sk_', 'live_', '1234567890abcdefghijklmnop', '";'),
    k('GITHUB_TOKEN=', 'gh', 'p_', 'MyPersonalGithubTokenForTheBuildBot1'),
    'tokenizer = AutoTokenizer.from_pretrained("bert-base-uncased-v2-2024")',
    'const secretName = "projects/my-project/secrets/api-key/versions/latest";',
    'const accessTokenUrl = "https://oauth2.googleapis.com/token";',
    'password = "password"',
    'token: ${{ secrets.GITHUB_TOKEN }}',
    'apiKey: getApiKeyFromVault2(),',
    'const { apiKey } = loadSettings(configurationFile2);',
    'api_key_id = "8b7f3c2e-1d4a-4f6b-9c8e-2a1b3c4d5e6f"',
    'max_tokens = 4096000000000000000',
    `passwordHash = "${k('$2b$10$', 'N9qo8uLOickgx2ZMRZoMye', 'IjZAgcfl7p92ldGxad68LJZdL17lhWy')}"`,
    'const tokens = "the-quick-brown-fox-jumps-1234";',
    'secret_key_file = "/run/secrets/django_secret_key.txt"',
    'const commit = "3f786850e387550fdab836ed7e6dc881de23001b";',
    'id = "123e4567-e89b-12d3-a456-426614174000"',
    'body { font-family: "Segoe UI", sans-serif; }',
    'export const CLIENT_SECRET_ENV_VAR = "MY_SERVICE_CLIENT_SECRET";',
  ];
  for (const line of negatives) {
    it(`ignores ${JSON.stringify(line.length > 70 ? line.slice(0, 70) + '…' : line)}`, () => none(line));
  }

  it('does not report git hashes, UUIDs or SRI hashes even at low confidence', () => {
    none(`commit = "${rand(40, HEX)}"`, 'low');
    none('"integrity": "sha512-0O1nn35aXCbHG7j4BuuRmaz7NHAf6wqBGvGcXjB9ZQ5sYlVO5o9nWJ5gHZ52QGLNs8tIk2W5+YlQ1HPhGrj9pw=="', 'low');
  });

  it('reports random standalone tokens only at low confidence', () => {
    const token = rand(40, ALNUM);
    none(`const value = "${token}";`, 'medium');
    assert.strictEqual(only(`const value = "${token}";`, 'low').ruleId, 'high-entropy-string');
  });
});

describe('SecretDetector — statistical sanity', () => {
  it('never drops real-looking random keys because of the placeholder heuristics', () => {
    const random = prng(7);
    const makers: Array<[string, () => string]> = [
      ['openai', () => k('sk-', 'proj-', rand(156, B64URL, random))],
      ['github', () => k('gh', 'p_', rand(36, ALNUM, random))],
      ['anthropic', () => k('sk-ant-', 'api03-', rand(93, B64URL, random), 'AA')],
      ['stripe', () => k('sk', '_live_', rand(99, ALNUM, random))],
      ['google', () => k('AI', 'za', rand(35, B64URL, random))],
      ['generic', () => `apiKey = "${rand(32, ALNUM, random)}"`],
      ['generic-hex', () => `AZURE_OPENAI_API_KEY=${rand(32, HEX, random)}`],
    ];
    for (const [label, make] of makers) {
      let missed = 0;
      for (let i = 0; i < 2000; i++) {
        if (detector.scan(make()).length !== 1) {
          missed++;
        }
      }
      assert.ok(missed <= 2, `${label}: missed ${missed} of 2000 random keys`);
    }
  });
});

describe('SecretDetector — configuration', () => {
  it('honours the allowlist and disabled rules', () => {
    const key = k('sk', '_test_', rand(24));
    assert.strictEqual(new SecretDetector({ allowlist: ['^sk_test_'] }).scan(`STRIPE_KEY=${key}`, { minConfidence: 'medium' }).length, 0);
    const jwt = fakeJwt({ sub: 'x-1', iat: 1 });
    assert.strictEqual(new SecretDetector({ disabledRules: ['jwt'] }).scan(jwt, { minConfidence: 'medium' }).length, 0);
  });

  it('runs custom patterns and reports invalid ones', () => {
    const d = new SecretDetector({
      customPatterns: [
        { name: 'Acme token', pattern: 'acme_([A-Za-z0-9]{24})', envVar: 'ACME_TOKEN' },
        { name: 'Broken', pattern: '([unclosed' },
      ],
    });
    assert.strictEqual(d.configErrors.length, 1);
    const value = rand(24);
    const [f] = d.scan(`acme_${value}`);
    assert.strictEqual(f.ruleName, 'Acme token');
    assert.strictEqual(f.secret, value);
    assert.strictEqual(f.envVar, 'ACME_TOKEN');
  });

  it('copes with pathological input quickly', () => {
    const started = Date.now();
    detector.scan('a'.repeat(200_000));
    detector.scan('api_key='.repeat(20_000));
    detector.scan(`${'-'.repeat(50_000)}BEGIN PRIVATE KEY-----${'A'.repeat(50_000)}`);
    detector.scan(`postgres://${'u:'.repeat(30_000)}`);
    assert.ok(Date.now() - started < 3000, `took ${Date.now() - started}ms`);
  });
});

describe('findVariableName', () => {
  const cases: Array<[string, string | undefined]> = [
    ['const apiKey = "', 'apiKey'],
    ['export OPENAI_API_KEY=', 'OPENAI_API_KEY'],
    ['  "api_key": "', 'api_key'],
    ['openai.api_key = "', 'api_key'],
    ['apiKey: string = "', 'apiKey'],
    ['client = OpenAI(api_key="', 'api_key'],
    ['ENV OPENAI_API_KEY ', 'OPENAI_API_KEY'],
    ['  - NEXT_PUBLIC_STRIPE_KEY=', 'NEXT_PUBLIC_STRIPE_KEY'],
    ['os.environ["OPENAI_API_KEY"] = "', 'OPENAI_API_KEY'],
    ['headers = {"Authorization": "Bearer ', undefined],
    ['print("', undefined],
  ];
  for (const [prefix, expected] of cases) {
    it(`${JSON.stringify(prefix)} → ${expected}`, () => {
      assert.strictEqual(findVariableName(`${prefix}SECRET`, prefix.length), expected);
    });
  }
});

describe('redaction', () => {
  it('shows at most a quarter of the secret and never more than 6 characters', () => {
    const key = k('sk-', 'proj-', rand(100, B64URL));
    const shown = redact(key);
    assert.ok(shown.startsWith(key.slice(0, 6) + '…'), shown);
    assert.ok(!shown.includes(key.slice(0, 7)));
    assert.strictEqual(redact('abcdefgh'), 'ab… (8 chars)');
    assert.ok(redact(fakePem()).startsWith('-----BEGIN RSA PRIVATE KEY-----…'));
  });

  it('fingerprints are stable and do not contain the secret', () => {
    const key = rand(40);
    assert.strictEqual(fingerprint(key), fingerprint(key));
    assert.notStrictEqual(fingerprint(key), fingerprint(key + 'x'));
    assert.ok(!fingerprint(key).includes(key.slice(0, 8)));
  });
});
