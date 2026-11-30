import * as assert from 'assert';
import {
  alphabetSize,
  isDottedIdentifier,
  looksLikeHash,
  looksLikePlaceholder,
  looksLikeReference,
  looksLikeSlug,
  looksRandom,
  relativeEntropy,
  shannonEntropy,
  wordiness,
} from '../../core/heuristics';
import { ALNUM, B64URL, HEX, k, LOWER, prng, rand } from './fakes';

describe('heuristics', () => {
  it('shannonEntropy', () => {
    assert.strictEqual(shannonEntropy(''), 0);
    assert.strictEqual(shannonEntropy('aaaa'), 0);
    assert.strictEqual(shannonEntropy('abab'), 1);
    assert.strictEqual(shannonEntropy('abcd'), 2);
  });

  it('alphabetSize picks the smallest common alphabet', () => {
    assert.strictEqual(alphabetSize('0123'), 10);
    assert.strictEqual(alphabetSize('deadbeef'), 16);
    assert.strictEqual(alphabetSize('DEADBEEF'), 16);
    assert.strictEqual(alphabetSize('xyz123'), 36);
    assert.strictEqual(alphabetSize('Xyz123'), 62);
    assert.strictEqual(alphabetSize('a-b_c'), 64);
  });

  it('relativeEntropy stays high for random tokens of any alphabet and low for repetitive ones', () => {
    const random = prng(1);
    for (const [len, alphabet] of [
      [32, HEX],
      [24, LOWER + '0123456789'],
      [40, ALNUM],
      [40, B64URL],
    ] as const) {
      let min = 1;
      for (let i = 0; i < 2000; i++) {
        min = Math.min(min, relativeEntropy(rand(len, alphabet, random)));
      }
      assert.ok(min >= 0.7, `${len} chars of a ${alphabet.length}-symbol alphabet dipped to ${min.toFixed(3)}`);
    }
    assert.ok(relativeEntropy('aaaaaaaaaaaaaaab') < 0.3);
  });

  it('wordiness separates human-chosen strings from random tokens', () => {
    for (const human of ['getApiKeyFromVault2', 'HelloWorldPassword123', 'the-quick-brown-fox-jumps-1234', 'staging_webhook_signing_secret_v2']) {
      assert.ok(wordiness(human) > 0.8, `${human}: ${wordiness(human)}`);
    }
    const random = prng(2);
    let over = 0;
    for (let i = 0; i < 5000; i++) {
      if (wordiness(rand(32, ALNUM, random)) > 0.8) {
        over++;
      }
    }
    assert.ok(over <= 5, `${over} of 5000 random tokens looked wordy`);
  });

  it('looksLikePlaceholder catches documentation values but not random keys', () => {
    for (const p of [
      'YOUR_API_KEY',
      'your-api-key-here',
      'sk-xxxxxxxxxxxxxxxxxxxx',
      'XXXXXXXXXXXXXXXX',
      '<api-key>',
      '${API_KEY}',
      '{{ api_key }}',
      'sk-...',
      'abc…xyz',
      k('AKIA', 'IOSFODNN7', 'EXAMPLE'),
      'my-fake-token',
      'replace_me_with_real_key',
      'aaaaaaaaaaaa1',
      'ababababababab',
      '1234567890abcdef',
    ]) {
      assert.ok(looksLikePlaceholder(p), p);
    }
    // Regression: a random key containing "YOur" between digits is not a placeholder.
    assert.ok(!looksLikePlaceholder('L7WhoKS1MtgSnue1YOur0ce3hAF4am40NS3V'));
    const random = prng(3);
    let flagged = 0;
    for (let i = 0; i < 5000; i++) {
      if (looksLikePlaceholder(rand(100, B64URL, random))) {
        flagged++;
      }
    }
    assert.ok(flagged <= 2, `${flagged} of 5000 random 100-char keys looked like placeholders`);
  });

  it('recognises references, identifiers, slugs and hashes', () => {
    assert.ok(isDottedIdentifier('process.env.OPENAI_API_KEY'));
    assert.ok(!isDottedIdentifier('abc.def-ghi'));
    for (const ref of ['https://example.com/x', '/etc/secret', './key.pem', '~/key', 'C:\\keys\\a', 'me@example.com', 'token.json', '$TOKEN', '%TOKEN%', '{token}']) {
      assert.ok(looksLikeReference(ref), ref);
    }
    assert.ok(looksLikeSlug('token_sha256_to_refresh'));
    assert.ok(looksLikeSlug('SHA256_TOKEN_TO_REFRESH'));
    assert.ok(!looksLikeSlug('123e4567-e89b-12d3-a456-426614174000'));
    assert.ok(!looksLikeSlug(rand(32, ALNUM)));
    assert.ok(looksLikeHash('$2b$10$abcdefghijklmnopqrstuv'));
    assert.ok(looksLikeHash('$argon2id$v=19$m=65536'));
  });

  it('looksRandom accepts random keys with no digits, and rejects words, numbers and short strings', () => {
    assert.ok(looksRandom('JMoswaJnQqFaInJJzEMmXHgLeMwIQfdw')); // random, no digit
    assert.ok(looksRandom(rand(32, HEX)));
    assert.ok(!looksRandom('ThisIsMyApiKeyForTheTestServer'));
    assert.ok(!looksRandom('12345678901234567890'));
    assert.ok(!looksRandom('a1B2c3'));
    assert.ok(!looksRandom('lowercaseonlyletters'));
  });
});
