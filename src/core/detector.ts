import { looksLikePlaceholder } from './heuristics';
import { BUILTIN_RULES, CONFIDENCE_RANK, Confidence, Rule, rx } from './rules';

export interface Finding {
  ruleId: string;
  ruleName: string;
  confidence: Confidence;
  /** Offset of the secret in the scanned text (inclusive). */
  start: number;
  /** Offset just past the secret. */
  end: number;
  /** The secret itself. Kept in memory only; never logged or persisted. */
  secret: string;
  /** Name the secret is assigned to on its line (`OPENAI_API_KEY`, `apiKey`, …), if any. */
  variableName?: string;
  envVar?: string;
  rotateUrl?: string;
  note?: string;
}

export interface CustomPattern {
  name: string;
  pattern: string;
  flags?: string;
  confidence?: Confidence;
  envVar?: string;
}

export interface DetectorConfig {
  disabledRules?: readonly string[];
  customPatterns?: readonly CustomPattern[];
  /** Regular-expression sources; matching secret values are ignored. */
  allowlist?: readonly string[];
}

export interface ScanOptions {
  minConfidence?: Confidence;
  maxFindings?: number;
}

const MAX_MATCHES_PER_RULE = 500;

// `const apiKey = "`, `"api_key": "`, `OPENAI_API_KEY=`, `apiKey: string = '`, `$token = '`, `:key => "`
const ASSIGNMENT_TARGET_RE =
  /([A-Za-z_$][\w$.-]*)["'`]?\]?\s*(?::\s*&?(?:'\w+\s+)?[A-Za-z_$][\w$<>[\]|.?:]*\s*)?(?:=|:=|=>|:|\?\?=|\|\|=)\s*["'`]?$/;
// Dockerfile: `ENV NAME value`
const DOCKER_ENV_RE = /\bENV\s+([A-Za-z_][A-Za-z0-9_]*)\s+["']?$/;

/** Finds the name a secret is being assigned to, looking only at the text before it on its line. */
export function findVariableName(text: string, start: number): string | undefined {
  const lineStart = text.lastIndexOf('\n', start - 1) + 1;
  const prefix = text.slice(Math.max(lineStart, start - 200), start);
  const m = ASSIGNMENT_TARGET_RE.exec(prefix) ?? DOCKER_ENV_RE.exec(prefix);
  if (!m) {
    return undefined;
  }
  const name = m[1].replace(/^\$/, '').split('.').filter(Boolean).pop();
  return name || undefined;
}

function defaultExtract(m: RegExpExecArray): { secret: string; start: number } | undefined {
  const named = m.indices?.groups?.secret;
  if (named && m.groups?.secret) {
    return { secret: m.groups.secret, start: named[0] };
  }
  if (m[1] !== undefined && m.indices?.[1]) {
    return { secret: m[1], start: m.indices[1][0] };
  }
  return { secret: m[0], start: m.index };
}

interface RankedFinding {
  priority: number;
  finding: Finding;
}

/** Keeps the best finding wherever several rules matched overlapping text. */
function resolveOverlaps(items: RankedFinding[]): Finding[] {
  const ranked = [...items].sort(
    (a, b) =>
      CONFIDENCE_RANK[b.finding.confidence] - CONFIDENCE_RANK[a.finding.confidence] ||
      a.priority - b.priority ||
      b.finding.end - b.finding.start - (a.finding.end - a.finding.start) ||
      a.finding.start - b.finding.start,
  );
  const kept: Finding[] = [];
  for (const { finding } of ranked) {
    if (!kept.some((k) => finding.start < k.end && k.start < finding.end)) {
      kept.push(finding);
    }
  }
  return kept.sort((a, b) => a.start - b.start);
}

export class SecretDetector {
  readonly rules: readonly Rule[];
  /** Problems with user configuration (bad regexes), for the log. */
  readonly configErrors: string[] = [];
  private readonly allowlist: RegExp[] = [];

  constructor(config: DetectorConfig = {}) {
    const disabled = new Set(config.disabledRules ?? []);
    const custom: Rule[] = [];
    (config.customPatterns ?? []).forEach((p, i) => {
      try {
        if (!p || typeof p.pattern !== 'string' || !p.pattern) {
          throw new Error('missing "pattern"');
        }
        const flags = Array.from(new Set((p.flags ?? '').replace(/[gyd]/g, ''))).join('');
        custom.push({
          id: `custom-${i + 1}`,
          name: p.name || `Custom pattern ${i + 1}`,
          confidence: p.confidence && p.confidence in CONFIDENCE_RANK ? p.confidence : 'high',
          pattern: rx(p.pattern, flags),
          envVar: p.envVar,
        });
      } catch (err) {
        this.configErrors.push(`apiKeyGuard.customPatterns[${i}]: ${(err as Error).message}`);
      }
    });
    this.rules = [...custom, ...BUILTIN_RULES].filter((r) => !disabled.has(r.id));
    (config.allowlist ?? []).forEach((src, i) => {
      try {
        this.allowlist.push(new RegExp(src));
      } catch (err) {
        this.configErrors.push(`apiKeyGuard.allowlist[${i}]: ${(err as Error).message}`);
      }
    });
  }

  isAllowlisted(secret: string): boolean {
    return this.allowlist.some((re) => re.test(secret));
  }

  scan(text: string, options: ScanOptions = {}): Finding[] {
    if (!text) {
      return [];
    }
    const minRank = CONFIDENCE_RANK[options.minConfidence ?? 'low'];
    let lowered: string | undefined;
    const found: RankedFinding[] = [];

    this.rules.forEach((rule, priority) => {
      if (rule.keywords) {
        const haystack = rule.keywordsIgnoreCase ? (lowered ??= text.toLowerCase()) : text;
        const present = rule.keywords.some((k) => haystack.includes(rule.keywordsIgnoreCase ? k.toLowerCase() : k));
        if (!present) {
          return;
        }
      }
      const re = rule.pattern;
      re.lastIndex = 0;
      let matches = 0;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        if (m[0].length === 0) {
          re.lastIndex++;
          continue;
        }
        if (++matches > MAX_MATCHES_PER_RULE) {
          break;
        }
        const extracted = rule.extract ? rule.extract(m) : defaultExtract(m);
        if (!extracted || !extracted.secret) {
          continue;
        }
        const { secret, start } = extracted;
        if (!rule.skipPlaceholderCheck && looksLikePlaceholder(secret)) {
          continue;
        }
        const verdict = rule.validate ? rule.validate(secret, { match: m, text, start }) : true;
        if (verdict === false) {
          continue;
        }
        const override = typeof verdict === 'object' ? verdict : {};
        found.push({
          priority,
          finding: {
            ruleId: rule.id,
            ruleName: override.name ?? rule.name,
            confidence: override.confidence ?? rule.confidence,
            start,
            end: start + secret.length,
            secret,
            envVar: override.envVar ?? rule.envVar,
            rotateUrl: rule.rotateUrl,
            note: rule.note,
          },
        });
      }
      re.lastIndex = 0;
    });

    const eligible = found.filter(
      (f) => CONFIDENCE_RANK[f.finding.confidence] >= minRank && !this.isAllowlisted(f.finding.secret),
    );
    const findings = resolveOverlaps(eligible).slice(0, options.maxFindings ?? 100);
    for (const f of findings) {
      f.variableName = findVariableName(text, f.start);
    }
    return findings;
  }
}
