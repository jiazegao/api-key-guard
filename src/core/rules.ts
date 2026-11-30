import {
  hasDigit,
  hasLower,
  hasUpper,
  looksLikePlaceholder,
  looksRandom,
  relativeEntropy,
  shannonEntropy,
  TRIVIAL_PASSWORDS,
  wordiness,
} from './heuristics';

export type Confidence = 'high' | 'medium' | 'low';

export const CONFIDENCE_RANK: Record<Confidence, number> = { low: 0, medium: 1, high: 2 };

export interface MatchContext {
  /** The regular-expression match (created with the `d` flag, so `indices` is available). */
  match: RegExpExecArray;
  /** The complete text being scanned. */
  text: string;
  /** Offset of the secret within `text`. */
  start: number;
}

/** Lets a rule refine what it reports for one particular match. */
export interface MatchOverride {
  name?: string;
  envVar?: string;
  confidence?: Confidence;
}

export interface Rule {
  id: string;
  name: string;
  confidence: Confidence;
  /** Global regex with the `d` flag. The secret is the `secret` named group, else group 1, else the whole match. */
  pattern: RegExp;
  /** Cheap pre-filter: the rule only runs if the text contains one of these. */
  keywords?: string[];
  keywordsIgnoreCase?: boolean;
  /** Custom secret extraction for patterns with several alternative groups. */
  extract?: (m: RegExpExecArray) => { secret: string; start: number } | undefined;
  /** Extra checks; return false to drop the match. */
  validate?: (secret: string, ctx: MatchContext) => boolean | MatchOverride;
  /** Skip the shared placeholder filter (for rules whose values legitimately contain "…" or "<>"). */
  skipPlaceholderCheck?: boolean;
  /** Conventional environment-variable name, used by "Move to .env". */
  envVar?: string;
  /** Where to revoke/rotate this kind of key. */
  rotateUrl?: string;
  note?: string;
}

/** Builds a global regex with match indices. */
export function rx(source: string, extraFlags = ''): RegExp {
  return new RegExp(source, `gd${extraFlags}`);
}

// A key must not be glued to other token characters on either side.
const L = '(?<![A-Za-z0-9_-])';
const R = '(?![A-Za-z0-9_-])';

/**
 * Validator for prefixed tokens: the random part after the prefix must not read like words
 * (rejects things like "ghp_" + "MyPersonalGithubToken…"). The thresholds are loose
 * on purpose — a missed real key is far worse than a flagged fake one.
 */
function tail(prefix: number | RegExp): (s: string) => boolean {
  return (s) => {
    const body = typeof prefix === 'number' ? s.slice(prefix) : s.replace(prefix, '');
    return body.length >= 8 && wordiness(body) <= 0.9 && relativeEntropy(body) >= 0.6;
  };
}

function decodeJwtPart(part: string | undefined): Record<string, unknown> | undefined {
  if (!part) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

/** Base64 that decodes to readable text is encoded data (JSON, config), not a random key. */
function isBase64OfText(s: string): boolean {
  if (!/^[A-Za-z0-9+/_-]+={0,2}$/.test(s)) {
    return false;
  }
  const bytes = Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (bytes.length < 12) {
    return false;
  }
  let printable = 0;
  for (const b of bytes) {
    if ((b >= 0x20 && b < 0x7f) || b === 0x0a || b === 0x0d || b === 0x09) {
      printable++;
    }
  }
  return printable / bytes.length >= 0.95;
}

const METADATA_WORDS = new Set([
  'hash', 'hashed', 'digest', 'salt', 'len', 'length', 'count', 'type', 'types', 'name', 'names',
  'url', 'urls', 'uri', 'endpoint', 'path', 'file', 'filename', 'dir', 'header', 'field', 'env',
  'var', 'ttl', 'expiry', 'expires', 'expiration', 'timeout', 'prefix', 'format', 'id', 'ids',
  'version', 'policy', 'rotation', 'store', 'storage', 'manager', 'provider', 'ref', 'source',
  'location', 'param', 'arg', 'label', 'title', 'placeholder', 'regex', 'pattern', 'validator',
  'schema', 'mask', 'hint', 'limit', 'max', 'min', 'size', 'status', 'enabled', 'required',
  'cache', 'kind', 'mode', 'scope', 'scopes', 'error', 'message', 'msg', 'description', 'help',
  'example', 'default', 'input', 'column', 'class', 'style', 'selector', 'icon',
]);

function splitWords(identifier: string): string[] {
  return identifier
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .map((w) => w.toLowerCase())
    .filter(Boolean);
}

const LOCAL_HOST_RE =
  /^(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|host\.docker\.internal|db|database|postgres(?:ql)?|mysql|mariadb|redis|mongo(?:db)?|rabbitmq|example\.(?:com|org|net))$/i;

/**
 * Built-in rules, most specific first. When matches overlap, the higher confidence wins, then
 * the earlier rule, so provider rules take precedence over the generic ones at the end.
 */
export const BUILTIN_RULES: Rule[] = [
  // ---------------------------------------------------------------- AI platforms
  {
    id: 'anthropic-api-key',
    name: 'Anthropic API key',
    confidence: 'high',
    pattern: rx(`${L}(sk-ant-[a-z]{2,12}\\d{2}-[A-Za-z0-9_-]{32,})${R}`),
    keywords: ['sk-ant-'],
    validate: tail(/^sk-ant-[a-z]+\d+-/),
    envVar: 'ANTHROPIC_API_KEY',
    rotateUrl: 'https://console.anthropic.com/settings/keys',
  },
  {
    id: 'openai-api-key',
    name: 'OpenAI API key',
    confidence: 'high',
    pattern: rx(`${L}(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})${R}`),
    keywords: ['sk-'],
    validate: tail(/^sk-(?:proj-|svcacct-|admin-)?/),
    envVar: 'OPENAI_API_KEY',
    rotateUrl: 'https://platform.openai.com/api-keys',
  },
  {
    id: 'openrouter-api-key',
    name: 'OpenRouter API key',
    confidence: 'high',
    pattern: rx(`${L}(sk-or-v1-[a-f0-9]{64})${R}`),
    keywords: ['sk-or-v1-'],
    validate: tail(9),
    envVar: 'OPENROUTER_API_KEY',
    rotateUrl: 'https://openrouter.ai/settings/keys',
  },
  {
    id: 'google-api-key',
    name: 'Google API key',
    confidence: 'high',
    pattern: rx(`${L}(AIza[0-9A-Za-z_-]{35})${R}`),
    keywords: ['AIza'],
    validate: tail(4),
    envVar: 'GOOGLE_API_KEY',
    rotateUrl: 'https://console.cloud.google.com/apis/credentials',
    note: 'Browser keys (for example in a Firebase web config) are meant to be public when restricted to your domains. If that is the case here, choose "Not a Secret".',
  },
  {
    id: 'groq-api-key',
    name: 'Groq API key',
    confidence: 'high',
    pattern: rx(`${L}(gsk_[A-Za-z0-9]{48,})${R}`),
    keywords: ['gsk_'],
    validate: tail(4),
    envVar: 'GROQ_API_KEY',
    rotateUrl: 'https://console.groq.com/keys',
  },
  {
    id: 'xai-api-key',
    name: 'xAI API key',
    confidence: 'high',
    pattern: rx(`${L}(xai-[A-Za-z0-9]{70,})${R}`),
    keywords: ['xai-'],
    validate: tail(4),
    envVar: 'XAI_API_KEY',
    rotateUrl: 'https://console.x.ai/',
  },
  {
    id: 'perplexity-api-key',
    name: 'Perplexity API key',
    confidence: 'high',
    pattern: rx(`${L}(pplx-[A-Za-z0-9]{40,})${R}`),
    keywords: ['pplx-'],
    validate: tail(5),
    envVar: 'PERPLEXITY_API_KEY',
  },
  {
    id: 'replicate-api-token',
    name: 'Replicate API token',
    confidence: 'high',
    pattern: rx(`${L}(r8_[A-Za-z0-9]{37})${R}`),
    keywords: ['r8_'],
    validate: tail(3),
    envVar: 'REPLICATE_API_TOKEN',
    rotateUrl: 'https://replicate.com/account/api-tokens',
  },
  {
    id: 'huggingface-token',
    name: 'Hugging Face token',
    confidence: 'high',
    pattern: rx(`${L}(hf_[A-Za-z0-9]{34,40})${R}`),
    keywords: ['hf_'],
    validate: (s) => tail(3)(s) && hasUpper(s.slice(3)) && hasLower(s.slice(3)),
    envVar: 'HF_TOKEN',
    rotateUrl: 'https://huggingface.co/settings/tokens',
  },
  {
    id: 'tavily-api-key',
    name: 'Tavily API key',
    confidence: 'high',
    pattern: rx(`${L}(tvly-(?:dev-|prod-)?[A-Za-z0-9]{24,})${R}`),
    keywords: ['tvly-'],
    validate: tail(/^tvly-(?:dev-|prod-)?/),
    envVar: 'TAVILY_API_KEY',
  },
  {
    id: 'pinecone-api-key',
    name: 'Pinecone API key',
    confidence: 'high',
    pattern: rx(`${L}(pcsk_[A-Za-z0-9_]{40,})${R}`),
    keywords: ['pcsk_'],
    validate: tail(5),
    envVar: 'PINECONE_API_KEY',
  },
  {
    id: 'langsmith-api-key',
    name: 'LangSmith API key',
    confidence: 'high',
    pattern: rx(`${L}(lsv2_(?:pt|sk)_[A-Za-z0-9_]{32,})${R}`),
    keywords: ['lsv2_'],
    validate: tail(8),
    envVar: 'LANGSMITH_API_KEY',
  },

  // ---------------------------------------------------------------- code hosting & registries
  {
    id: 'github-token',
    name: 'GitHub token',
    confidence: 'high',
    pattern: rx(`${L}((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})${R}`),
    keywords: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_', 'github_pat_'],
    validate: tail(/^(?:gh[pousr]_|github_pat_)/),
    envVar: 'GITHUB_TOKEN',
    rotateUrl: 'https://github.com/settings/tokens',
  },
  {
    id: 'gitlab-token',
    name: 'GitLab token',
    confidence: 'high',
    pattern: rx(`${L}((?:glpat|gldt|glptt|glrt|glcbt|gloas)-[A-Za-z0-9_-]{20,}(?:\\.[A-Za-z0-9_-]+)*)${R}`),
    keywords: ['glpat-', 'gldt-', 'glptt-', 'glrt-', 'glcbt-', 'gloas-'],
    validate: tail(/^gl[a-z]+-/),
    envVar: 'GITLAB_TOKEN',
    rotateUrl: 'https://gitlab.com/-/user_settings/personal_access_tokens',
  },
  {
    id: 'npm-token',
    name: 'npm access token',
    confidence: 'high',
    pattern: rx(`${L}(npm_[A-Za-z0-9]{36})${R}`),
    keywords: ['npm_'],
    validate: tail(4),
    envVar: 'NPM_TOKEN',
  },
  {
    id: 'pypi-token',
    name: 'PyPI API token',
    confidence: 'high',
    pattern: rx(`${L}(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})${R}`),
    keywords: ['pypi-AgEIcHlwaS5vcmc'],
    envVar: 'PYPI_API_TOKEN',
    rotateUrl: 'https://pypi.org/manage/account/',
  },

  // ---------------------------------------------------------------- cloud providers
  {
    id: 'aws-access-key-id',
    name: 'AWS access key ID',
    confidence: 'high',
    pattern: rx(`(?<![A-Za-z0-9])((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Za-z0-9])`),
    keywords: ['AKIA', 'ASIA', 'ABIA', 'ACCA'],
    validate: (s) => shannonEntropy(s.slice(4)) >= 2.5,
    envVar: 'AWS_ACCESS_KEY_ID',
    rotateUrl: 'https://console.aws.amazon.com/iam/home#/security_credentials',
    note: 'Access key IDs come paired with a secret access key; if one leaked, assume both did.',
  },
  {
    id: 'aws-secret-access-key',
    name: 'AWS secret access key',
    confidence: 'high',
    pattern: rx(
      `(?:aws[_.-]?secret(?:[_.-]?access)?(?:[_.-]?key)?|secret[_.-]?access[_.-]?key)["'\`]?\\]?\\s{0,4}(?:=|:=|=>|:)\\s{0,4}["'\`]?([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])`,
      'i',
    ),
    keywords: ['secret'],
    keywordsIgnoreCase: true,
    validate: (s) => hasDigit(s) && hasUpper(s) && hasLower(s) && shannonEntropy(s) >= 4,
    envVar: 'AWS_SECRET_ACCESS_KEY',
    rotateUrl: 'https://console.aws.amazon.com/iam/home#/security_credentials',
  },
  {
    id: 'google-oauth-client-secret',
    name: 'Google OAuth client secret',
    confidence: 'high',
    pattern: rx(`${L}(GOCSPX-[A-Za-z0-9_-]{28})${R}`),
    keywords: ['GOCSPX-'],
    validate: tail(7),
    envVar: 'GOOGLE_CLIENT_SECRET',
    rotateUrl: 'https://console.cloud.google.com/apis/credentials',
  },
  {
    id: 'google-oauth-token',
    name: 'Google OAuth access token',
    confidence: 'medium',
    pattern: rx(`${L}(ya29\\.[A-Za-z0-9_-]{30,})${R}`),
    keywords: ['ya29.'],
    validate: tail(5),
    envVar: 'GOOGLE_ACCESS_TOKEN',
  },
  {
    id: 'azure-storage-key',
    name: 'Azure Storage account key',
    confidence: 'high',
    pattern: rx(`AccountKey=([A-Za-z0-9+/]{86}==)`),
    keywords: ['AccountKey='],
    envVar: 'AZURE_STORAGE_KEY',
  },
  {
    id: 'digitalocean-token',
    name: 'DigitalOcean token',
    confidence: 'high',
    pattern: rx(`${L}(do[opr]_v1_[a-f0-9]{64})${R}`),
    keywords: ['_v1_'],
    validate: tail(7),
    envVar: 'DIGITALOCEAN_TOKEN',
    rotateUrl: 'https://cloud.digitalocean.com/account/api/tokens',
  },
  {
    id: 'databricks-token',
    name: 'Databricks token',
    confidence: 'high',
    pattern: rx(`${L}(dapi[a-f0-9]{32}(?:-\\d)?)${R}`),
    keywords: ['dapi'],
    validate: tail(4),
    envVar: 'DATABRICKS_TOKEN',
  },
  {
    id: 'supabase-secret-key',
    name: 'Supabase secret key',
    confidence: 'high',
    pattern: rx(`${L}(sb_secret_[A-Za-z0-9_-]{20,})${R}`),
    keywords: ['sb_secret_'],
    validate: tail(10),
    envVar: 'SUPABASE_SECRET_KEY',
  },
  {
    id: 'fcm-server-key',
    name: 'Firebase Cloud Messaging server key',
    confidence: 'high',
    pattern: rx(`${L}(AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140})${R}`),
    keywords: ['AAAA'],
    envVar: 'FCM_SERVER_KEY',
  },

  // ---------------------------------------------------------------- dev tools & SaaS
  {
    id: 'stripe-secret-key',
    name: 'Stripe secret key',
    confidence: 'high',
    pattern: rx(`${L}((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,})${R}`),
    keywords: ['k_live_', 'k_test_'],
    validate: (s) => {
      if (!tail(/^[sr]k_(?:live|test)_/)(s)) {
        return false;
      }
      return s.includes('_test_') ? { name: 'Stripe test-mode secret key' } : true;
    },
    envVar: 'STRIPE_SECRET_KEY',
    rotateUrl: 'https://dashboard.stripe.com/apikeys',
  },
  {
    id: 'stripe-webhook-secret',
    name: 'Stripe webhook signing secret',
    confidence: 'high',
    pattern: rx(`${L}(whsec_[A-Za-z0-9+/=]{32,})${R}`),
    keywords: ['whsec_'],
    validate: tail(6),
    envVar: 'STRIPE_WEBHOOK_SECRET',
  },
  {
    id: 'slack-token',
    name: 'Slack token',
    confidence: 'high',
    pattern: rx(`${L}(xox[abeoprs]-[A-Za-z0-9-]{20,}|xapp-\\d-[A-Za-z0-9-]{20,})${R}`),
    keywords: ['xox', 'xapp-'],
    validate: (s) => hasDigit(s) && tail(5)(s),
    envVar: 'SLACK_TOKEN',
    rotateUrl: 'https://api.slack.com/apps',
  },
  {
    id: 'slack-webhook',
    name: 'Slack webhook URL',
    confidence: 'high',
    pattern: rx(`(https://hooks\\.slack\\.com/(?:services|workflows|triggers)/[A-Za-z0-9_/-]{20,})`),
    keywords: ['hooks.slack.com'],
    envVar: 'SLACK_WEBHOOK_URL',
  },
  {
    id: 'discord-webhook',
    name: 'Discord webhook URL',
    confidence: 'high',
    pattern: rx(`(https://(?:ptb\\.|canary\\.)?discord(?:app)?\\.com/api/webhooks/\\d{17,20}/[A-Za-z0-9_-]{60,})`),
    keywords: ['discord'],
    envVar: 'DISCORD_WEBHOOK_URL',
  },
  {
    id: 'discord-bot-token',
    name: 'Discord bot token',
    confidence: 'medium',
    pattern: rx(`${L}([MNO][A-Za-z0-9_-]{23,27}\\.[A-Za-z0-9_-]{6}\\.[A-Za-z0-9_-]{27,40})${R}`),
    validate: (s) => looksRandom(s.replace(/\./g, ''), { minLength: 50, requireMixedCase: true }),
    envVar: 'DISCORD_BOT_TOKEN',
    rotateUrl: 'https://discord.com/developers/applications',
  },
  {
    id: 'telegram-bot-token',
    name: 'Telegram bot token',
    confidence: 'high',
    pattern: rx(`(?<![A-Za-z0-9_:-])(\\d{8,12}:AA[A-Za-z0-9_-]{33})${R}`),
    keywords: [':AA'],
    validate: tail(/^\d+:/),
    envVar: 'TELEGRAM_BOT_TOKEN',
  },
  {
    id: 'sendgrid-api-key',
    name: 'SendGrid API key',
    confidence: 'high',
    pattern: rx(`${L}(SG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43})${R}`),
    keywords: ['SG.'],
    validate: tail(3),
    envVar: 'SENDGRID_API_KEY',
    rotateUrl: 'https://app.sendgrid.com/settings/api_keys',
  },
  {
    id: 'mailgun-api-key',
    name: 'Mailgun API key',
    confidence: 'medium',
    pattern: rx(`${L}(key-[0-9a-f]{32})${R}`),
    keywords: ['key-'],
    validate: tail(4),
    envVar: 'MAILGUN_API_KEY',
  },
  {
    id: 'mailchimp-api-key',
    name: 'Mailchimp API key',
    confidence: 'high',
    pattern: rx(`${L}([0-9a-f]{32}-us\\d{1,2})${R}`),
    keywords: ['-us'],
    validate: (s) => tail(0)(s.slice(0, 32)),
    envVar: 'MAILCHIMP_API_KEY',
  },
  {
    id: 'shopify-token',
    name: 'Shopify access token',
    confidence: 'high',
    pattern: rx(`${L}(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})${R}`),
    keywords: ['shpat_', 'shpss_', 'shpca_', 'shppa_'],
    validate: tail(6),
    envVar: 'SHOPIFY_ACCESS_TOKEN',
  },
  {
    id: 'square-token',
    name: 'Square access token',
    confidence: 'high',
    pattern: rx(`${L}(sq0(?:atp|csp)-[A-Za-z0-9_-]{22,})${R}`),
    keywords: ['sq0atp-', 'sq0csp-'],
    validate: tail(7),
    envVar: 'SQUARE_ACCESS_TOKEN',
  },
  {
    id: 'atlassian-api-token',
    name: 'Atlassian API token',
    confidence: 'high',
    pattern: rx(`${L}(ATATT3[A-Za-z0-9_=-]{150,})${R}`),
    keywords: ['ATATT3'],
    validate: tail(6),
    envVar: 'ATLASSIAN_API_TOKEN',
    rotateUrl: 'https://id.atlassian.com/manage-profile/security/api-tokens',
  },
  {
    id: 'linear-api-key',
    name: 'Linear API key',
    confidence: 'high',
    pattern: rx(`${L}(lin_api_[A-Za-z0-9]{40})${R}`),
    keywords: ['lin_api_'],
    validate: tail(8),
    envVar: 'LINEAR_API_KEY',
  },
  {
    id: 'notion-token',
    name: 'Notion integration token',
    confidence: 'high',
    pattern: rx(`${L}(ntn_[A-Za-z0-9]{40,}|secret_[A-Za-z0-9]{43})${R}`),
    keywords: ['ntn_', 'secret_'],
    validate: (s) => {
      const body = s.replace(/^(?:ntn|secret)_/, '');
      return tail(0)(body) && hasDigit(body) && hasUpper(body) && hasLower(body);
    },
    envVar: 'NOTION_TOKEN',
    rotateUrl: 'https://www.notion.so/my-integrations',
  },
  {
    id: 'postman-api-key',
    name: 'Postman API key',
    confidence: 'high',
    pattern: rx(`${L}(PMAK-[a-f0-9]{24}-[a-f0-9]{34})${R}`),
    keywords: ['PMAK-'],
    validate: tail(5),
    envVar: 'POSTMAN_API_KEY',
  },
  {
    id: 'sentry-auth-token',
    name: 'Sentry auth token',
    confidence: 'high',
    pattern: rx(`${L}(sntry[su]_[A-Za-z0-9+/=_-]{40,})${R}`),
    keywords: ['sntrys_', 'sntryu_'],
    validate: tail(7),
    envVar: 'SENTRY_AUTH_TOKEN',
  },
  {
    id: 'grafana-token',
    name: 'Grafana token',
    confidence: 'high',
    pattern: rx(`${L}(gl(?:c|sa)_[A-Za-z0-9+/=_-]{32,})${R}`),
    keywords: ['glc_', 'glsa_'],
    validate: tail(/^gl(?:c|sa)_/),
    envVar: 'GRAFANA_TOKEN',
  },
  {
    id: 'vault-token',
    name: 'HashiCorp Vault token',
    confidence: 'high',
    pattern: rx(`${L}(hv[sb]\\.[A-Za-z0-9_-]{90,})${R}`),
    keywords: ['hvs.', 'hvb.'],
    validate: tail(4),
    envVar: 'VAULT_TOKEN',
  },
  {
    id: 'doppler-token',
    name: 'Doppler token',
    confidence: 'high',
    pattern: rx(`${L}(dp\\.(?:pt|st|sa|ct|scim|audit)\\.[A-Za-z0-9]{40,})${R}`),
    keywords: ['dp.'],
    validate: tail(/^dp\.[a-z]+\./),
    envVar: 'DOPPLER_TOKEN',
  },

  // ---------------------------------------------------------------- key material
  {
    id: 'private-key',
    name: 'Private key',
    confidence: 'high',
    pattern: rx(
      `-----BEGIN[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:[\\s\\S]{0,16000}?-----END[ A-Z0-9]{0,40}PRIVATE KEY(?: BLOCK)?-----|(?:[A-Za-z0-9+/=\\s]|\\\\n){0,8000})`,
    ),
    keywords: ['PRIVATE KEY'],
    skipPlaceholderCheck: true,
    // Real key bodies are base64 in long unbroken runs (64 chars per PEM line).
    validate: (s) => /[A-Za-z0-9+/]{40,}/.test(s),
    envVar: 'PRIVATE_KEY',
  },

  // ---------------------------------------------------------------- context-based (no fixed prefix)
  {
    id: 'sk-api-key',
    name: 'API key (sk- prefix)',
    confidence: 'medium',
    pattern: rx(`${L}(sk-[A-Za-z0-9][A-Za-z0-9_-]{23,})${R}`),
    keywords: ['sk-'],
    validate: (s) => looksRandom(s.slice(3), { minLength: 20 }),
    envVar: 'API_KEY',
  },
  {
    id: 'jwt',
    name: 'JSON Web Token',
    confidence: 'medium',
    pattern: rx(`${L}(eyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{16,})${R}`),
    keywords: ['eyJ'],
    validate: (s) => {
      const payload = decodeJwtPart(s.split('.')[1]);
      if (!payload || !decodeJwtPart(s.split('.')[0])) {
        return false;
      }
      if (payload.role === 'anon') {
        return false; // Supabase anon keys are public by design.
      }
      if (payload.sub === '1234567890' && payload.name === 'John Doe') {
        return false; // The jwt.io sample token.
      }
      if (payload.role === 'service_role') {
        return { name: 'Supabase service role key', envVar: 'SUPABASE_SERVICE_ROLE_KEY', confidence: 'high' };
      }
      return true;
    },
    envVar: 'JWT_TOKEN',
    note: 'A JWT works as a password until it expires.',
  },
  {
    id: 'url-credentials',
    name: 'Password in URL',
    confidence: 'medium',
    pattern: rx(`\\b[a-z][a-z0-9+.-]{1,30}://[^\\s:@/'"\`]{1,128}:([^\\s@/'"\`]{6,256})@([A-Za-z0-9._-]+)`, 'i'),
    keywords: ['://'],
    validate: (pw, ctx) => {
      if (TRIVIAL_PASSWORDS.has(pw.toLowerCase()) || /^[$%{<*]/.test(pw)) {
        return false;
      }
      const host = ctx.match[2] ?? '';
      if (LOCAL_HOST_RE.test(host) && !(pw.length >= 12 && shannonEntropy(pw) >= 3.5)) {
        return false; // Default credentials for a local dev database.
      }
      return true;
    },
    envVar: 'DATABASE_URL',
  },
  {
    id: 'basic-auth',
    name: 'Basic auth credentials',
    confidence: 'medium',
    pattern: rx(`\\bBasic\\s+([A-Za-z0-9+/]{12,}={0,2})(?![A-Za-z0-9+/=])`),
    keywords: ['Basic'],
    skipPlaceholderCheck: true,
    validate: (s) => {
      const decoded = Buffer.from(s, 'base64').toString('utf8');
      if (!/^[\x20-\x7e]+$/.test(decoded)) {
        return false;
      }
      const colon = decoded.indexOf(':');
      if (colon <= 0) {
        return false;
      }
      const pw = decoded.slice(colon + 1);
      return pw.length >= 6 && !TRIVIAL_PASSWORDS.has(pw.toLowerCase()) && !looksLikePlaceholder(pw);
    },
    envVar: 'BASIC_AUTH_CREDENTIALS',
  },
  {
    id: 'bearer-token',
    name: 'Bearer token',
    confidence: 'medium',
    pattern: rx(`\\b[Bb]earer\\s+([A-Za-z0-9._~+/-]{20,}=*)(?![A-Za-z0-9._~+/=-])`),
    keywords: ['earer'],
    validate: (s) => looksRandom(s, { minLength: 20 }),
    envVar: 'API_TOKEN',
  },
  {
    // `apiKey = "…"`, `"client_secret": "…"`, `GITHUB_TOKEN=…`, `password: …`
    id: 'generic-assignment',
    name: 'Secret-looking value',
    confidence: 'medium',
    pattern: rx(
      `(api[_.-]?key|apikey|api[_.-]?secret|access[_.-]?key|secret[_.-]?key|private[_.-]?key|client[_.-]?secret|auth[_.-]?token|access[_.-]?token|refresh[_.-]?token|secret|token|passw(?:or)?d|credentials?)` +
        `([A-Za-z0-9_.-]{0,40})(["'\`]?\\]?)` +
        // optional type annotation before "=": `apiKey: string =`, `API_KEY: &str =`, `api_key: str =`
        `(?:\\s{0,4}:\\s{0,4}&?(?:'\\w+\\s+)?[A-Za-z_$][\\w$<>\\[\\]|.?:]{0,40}(?=\\s{0,4}=[^=>]))?` +
        `\\s{0,4}(?:=|:=|=>|:|\\?\\?=|\\|\\|=)\\s{0,4}` +
        // a quoted literal, or an unquoted run of token characters that ends the word (env/YAML/INI/CLI
        // style); an unquoted value followed by , ; ) . ( etc. is code, not a literal
        `(?:(["'\`])([^"'\`\\s]{16,512})\\4|([A-Za-z0-9+/=_.~-]{16,512})(?![^\\s#"'\`]))`,
      'i',
    ),
    keywords: ['key', 'secret', 'token', 'passw', 'credential'],
    keywordsIgnoreCase: true,
    extract: (m) => {
      const group = m[5] !== undefined ? 5 : 6;
      const span = m.indices?.[group];
      return span && m[group] ? { secret: m[group], start: span[0] } : undefined;
    },
    validate: (value, ctx) => {
      const keyword = ctx.match[1] ?? '';
      const suffix = ctx.match[2] ?? '';
      // The keyword must end where the word ends: "tokenizer", "secretary", "TOKENS" are other words.
      const last = keyword[keyword.length - 1] ?? '';
      const next = suffix[0] ?? '';
      if ((/[a-z]/.test(last) && /[a-z]/.test(next)) || (/[A-Z]/.test(last) && /[A-Z]/.test(next))) {
        return false;
      }
      // Names that describe the secret rather than hold it: token_url, secretName, api_key_id.
      if (splitWords(suffix).some((w) => METADATA_WORDS.has(w))) {
        return false;
      }
      const insideString = /["'`]/.test(ctx.text[ctx.start + value.length] ?? '');
      if (ctx.match[5] === undefined && !insideString) {
        // Unquoted values only count when the name stands alone (`KEY=…` at a line start,
        // `export KEY=…`, `docker run -e KEY=…`, `--api-key=…`), not inside code like `{token:x}`.
        // (Values that end a string literal, as in "X-Api-Key: …", are literal text either way.)
        let nameStart = ctx.match.index;
        while (nameStart > 0 && /[A-Za-z0-9_.-]/.test(ctx.text[nameStart - 1])) {
          nameStart--;
        }
        if (nameStart > 0 && !/\s/.test(ctx.text[nameStart - 1])) {
          return false;
        }
      }
      return looksRandom(value, { minLength: 16 });
    },
  },
  {
    // Off by default (low confidence): any random-looking quoted string or bare line.
    id: 'high-entropy-string',
    name: 'Random-looking token',
    confidence: 'low',
    pattern: rx(`(["'\`])([A-Za-z0-9+/_.~-]{24,256}={0,2})\\1|^[ \\t]*([A-Za-z0-9+/_.~-]{24,256}={0,2})[ \\t]*$`, 'm'),
    extract: (m) => {
      const group = m[2] !== undefined ? 2 : 3;
      const span = m.indices?.[group];
      return span && m[group] ? { secret: m[group], start: span[0] } : undefined;
    },
    validate: (s) =>
      !/^[0-9a-f]+$/i.test(s) &&
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(s) &&
      !/^sha(?:1|256|384|512)-/.test(s) &&
      !isBase64OfText(s) &&
      looksRandom(s, { minLength: 24, minEntropy: 0.85, requireMixedCase: true, maxWordiness: 0.4 }),
  },
];
