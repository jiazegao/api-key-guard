import { classifyFile } from './fileKinds';

/** A replacement in document offsets (all edits refer to the original text). */
export interface TextEdit {
  start: number;
  end: number;
  newText: string;
}

export interface MovePlanInput {
  languageId: string;
  filePath: string;
  /** Full text of the document. */
  text: string;
  secretStart: number;
  secretEnd: number;
  /** Detection rule that found the key (some kinds can't be moved by rewriting a literal). */
  ruleId?: string;
  /** Name the key is assigned to on its line, if any. */
  variableName?: string;
  /** The detection rule's conventional name (OPENAI_API_KEY, GITHUB_TOKEN…). */
  suggestedEnvVar?: string;
  /** Current content of the target .env file ('' if it does not exist). */
  envFileContent: string;
}

export type MovePlan =
  | {
      ok: true;
      envVar: string;
      /** Edits to the source document. */
      edits: TextEdit[];
      /** New content for the .env file. */
      envFileContent: string;
      envFileChanged: boolean;
      /** What now stands where the key was, for messages ('' when the value was just cleared). */
      reference: string;
      /** Where the .env file goes: the workspace/project root, or next to this file. */
      envLocation: 'project' | 'sameDir';
      hint: string;
    }
  | { ok: false; reason: string };

type Comment = '//' | '#';

interface LanguageSpec {
  expression: (name: string) => string;
  hint: string;
  lineComments: Comment[];
  blockComments: boolean;
  importEdit?: (text: string) => TextEdit | undefined;
}

const JS_HINT =
  'Make sure your app loads .env at startup, e.g. `import "dotenv/config"` or `node --env-file=.env` (Next.js, Vite and Bun do it automatically).';
const JS: LanguageSpec = { expression: (n) => `process.env.${n}`, hint: JS_HINT, lineComments: ['//'], blockComments: true };
// `!` keeps strict TypeScript happy where a string is expected (process.env values are string | undefined).
const TS: LanguageSpec = { ...JS, expression: (n) => `process.env.${n}!` };
const JVM: LanguageSpec = {
  expression: (n) => `System.getenv("${n}")`,
  hint: 'The JVM does not read .env files by itself: export the variable, or load .env in your run configuration.',
  lineComments: ['//'],
  blockComments: true,
};

const LANGUAGES: Record<string, LanguageSpec> = {
  javascript: JS,
  javascriptreact: JS,
  typescript: TS,
  typescriptreact: TS,
  vue: JS,
  svelte: JS,
  astro: JS,
  python: {
    expression: (n) => `os.environ["${n}"]`,
    hint: 'Load .env with python-dotenv (`from dotenv import load_dotenv; load_dotenv()`) or export the variable.',
    lineComments: ['#'],
    blockComments: false,
    importEdit: pythonImportOs,
  },
  ruby: {
    expression: (n) => `ENV.fetch("${n}")`,
    hint: 'Load .env with the dotenv gem (Rails: dotenv-rails) or export the variable.',
    lineComments: ['#'],
    blockComments: false,
  },
  go: {
    expression: (n) => `os.Getenv("${n}")`,
    hint: 'Load .env with github.com/joho/godotenv or export the variable.',
    lineComments: ['//'],
    blockComments: true,
    importEdit: goImportOs,
  },
  java: JVM,
  kotlin: JVM,
  csharp: {
    expression: (n) => `Environment.GetEnvironmentVariable("${n}")`,
    hint: '.NET does not read .env files by itself: set the variable in your environment or launchSettings.json, or use a package such as DotNetEnv.',
    lineComments: ['//'],
    blockComments: true,
  },
  php: {
    expression: (n) => `getenv('${n}')`,
    hint: 'Load .env with vlucas/phpdotenv (createUnsafeImmutable, so getenv() sees it) or export the variable.',
    lineComments: ['//', '#'],
    blockComments: true,
  },
};

const JS_FAMILY = new Set(['javascript', 'javascriptreact', 'typescript', 'typescriptreact', 'vue', 'svelte', 'astro']);
/** A JSX attribute name (no dots, unlike member expressions such as `config.key`). */
const ATTR_NAME = '(?<![\\w$.])[A-Za-z_$][\\w$:-]*';
/** Rules whose secret is only part of a value (the password in a URL, base64 credentials). */
const PARTIAL_VALUE_RULES = new Set(['url-credentials', 'basic-auth']);

export function supportsMoveToEnv(languageId: string, filePath: string): boolean {
  const kind = classifyFile(filePath, languageId);
  return languageId in LANGUAGES || kind.composeFile || kind.dotenv;
}

/** `openaiApiKey` → `OPENAI_API_KEY`, `x-api-key` → `X_API_KEY`, `$token` → `TOKEN`. */
export function toEnvName(identifier: string): string | undefined {
  const last = identifier.replace(/^\$/, '').split('.').filter(Boolean).pop() ?? '';
  const snake = last
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .replace(/[^A-Za-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toUpperCase();
  if (!snake) {
    return undefined;
  }
  return /^\d/.test(snake) ? `_${snake}` : snake;
}

const GENERIC_NAMES = new Set([
  'KEY', 'TOKEN', 'SECRET', 'API_KEY', 'APIKEY', 'API_TOKEN', 'API_SECRET', 'PASSWORD', 'PASS', 'PWD', 'VALUE',
  'AUTH', 'AUTH_TOKEN', 'ACCESS_TOKEN', 'ACCESS_KEY', 'SECRET_KEY', 'CLIENT_SECRET', 'CREDENTIAL', 'CREDENTIALS',
  'BEARER', 'BEARER_TOKEN', 'X_API_KEY', 'AUTHORIZATION',
]);

const DOTENV_LINE = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)(.*?)\s*$/;

/** Parses KEY=VALUE lines (enough for collision checks; not a full dotenv implementation). */
export function parseDotenv(content: string): Map<string, string> {
  const vars = new Map<string, string>();
  for (const line of content.split(/\r?\n/)) {
    const m = DOTENV_LINE.exec(line);
    if (m) {
      vars.set(m[2], unquoteDotenvValue(m[4]));
    }
  }
  return vars;
}

function unquoteDotenvValue(raw: string): string {
  if (/^"(?:[^"\\]|\\.)*"$/.test(raw)) {
    return raw.slice(1, -1).replace(/\\(["\\])/g, '$1');
  }
  if (/^'[^']*'$/.test(raw)) {
    return raw.slice(1, -1);
  }
  return raw.replace(/\s+#.*$/, '');
}

/** Quotes a value for a .env file only when needed. */
export function formatEnvValue(value: string): string {
  if (/^[A-Za-z0-9_\-.:/+=~@]*$/.test(value)) {
    return value;
  }
  if (!value.includes("'")) {
    return `'${value}'`;
  }
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

function eolOf(text: string): string {
  return text.includes('\r\n') ? '\r\n' : '\n';
}

function lineStartOf(text: string, offset: number): number {
  return text.lastIndexOf('\n', offset - 1) + 1;
}

function lineEndOf(text: string, offset: number): number {
  const nl = text.indexOf('\n', offset);
  const end = nl === -1 ? text.length : nl;
  return text[end - 1] === '\r' ? end - 1 : end;
}

/** Offsets of the start of every line. */
function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) {
    starts.push(i + 1);
  }
  return starts;
}

/** Updates "inside a Python triple-quoted string" state across one line. */
function tripleQuoteState(line: string, state: string | null): string | null {
  let i = 0;
  while (i < line.length) {
    if (state) {
      const close = line.indexOf(state, i);
      if (close === -1) {
        return state;
      }
      i = close + 3;
      state = null;
    } else {
      const m = /"""|'''/.exec(line.slice(i));
      if (!m) {
        return null;
      }
      state = m[0];
      i += m.index + 3;
    }
  }
  return state;
}

/** Inserts `import os` in a Python module unless `os` is already imported. */
export function pythonImportOs(text: string): TextEdit | undefined {
  const lines = text.split('\n').map((l) => l.replace(/\r$/, ''));
  const header = afterPythonHeader(lines);
  let inTriple: string | null = null;
  let lastFuture = -1;
  let firstImport = -1;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!inTriple && i >= header) {
      const plainImport = /^import\s+([^#]+)/.exec(line);
      if (plainImport && plainImport[1].split(',').some((part) => /^os(?:\.[\w.]+)?$/.test(part.trim()))) {
        return undefined; // already imported
      }
      if (/^from\s+__future__\s+import\b/.test(line)) {
        lastFuture = i;
      } else if (firstImport === -1 && /^(?:import|from)\s+\w/.test(line)) {
        firstImport = i;
      }
    }
    inTriple = tripleQuoteState(line, inTriple);
  }
  let insertAt: number;
  if (lastFuture >= 0) {
    insertAt = firstImport > lastFuture ? firstImport : lastFuture + 1;
  } else {
    insertAt = firstImport >= 0 ? firstImport : header;
  }
  const eol = eolOf(text);
  const starts = lineStarts(text);
  if (insertAt < starts.length && starts[insertAt] < text.length) {
    return { start: starts[insertAt], end: starts[insertAt], newText: `import os${eol}` };
  }
  const needsBreak = text.length > 0 && !text.endsWith('\n');
  return { start: text.length, end: text.length, newText: `${needsBreak ? eol : ''}import os${eol}` };
}

/** Index of the first line after the shebang, leading comments and the module docstring. */
function afterPythonHeader(lines: string[]): number {
  let i = 0;
  while (i < lines.length && (/^\s*#/.test(lines[i]) || /^\s*$/.test(lines[i]))) {
    i++;
  }
  const doc = /^[rRuUbB]{0,2}("""|''')/.exec(lines[i] ?? '');
  if (doc) {
    const quote = doc[1];
    if (lines[i].slice(doc[0].length).includes(quote)) {
      i++;
    } else {
      i++;
      while (i < lines.length && !lines[i].includes(quote)) {
        i++;
      }
      i++;
    }
  }
  return Math.min(i, lines.length);
}

/** Adds "os" to a Go file's imports unless it is already there. */
export function goImportOs(text: string): TextEdit | undefined {
  if (/^import\s+(?:[\w.]+\s+)?"os"/m.test(text)) {
    return undefined;
  }
  const eol = eolOf(text);
  const block = /^import\s*\(\s*?\r?\n/m.exec(text);
  if (block) {
    const end = text.indexOf(')', block.index);
    if (/^\s*(?:[\w.]+\s+)?"os"\s*(?:\/\/.*)?$/m.test(text.slice(block.index, end === -1 ? undefined : end))) {
      return undefined;
    }
    const at = block.index + block[0].length;
    return { start: at, end: at, newText: `\t"os"${eol}` };
  }
  const single = /^import\s+(?:[\w.]+\s+)?"[^"]+"/m.exec(text);
  if (single) {
    return { start: single.index, end: single.index, newText: `import "os"${eol}` };
  }
  const pkg = /^package\s+\w+[^\r\n]*/m.exec(text);
  if (pkg) {
    const at = pkg.index + pkg[0].length;
    return { start: at, end: at, newText: `${eol}${eol}import "os"` };
  }
  return undefined;
}

/**
 * Scans `prefix` (text from the start of a line up to a position) and reports whether that
 * position is inside a string or a line comment. Deliberately simple; callers refuse to edit
 * whenever the answer is not a clean "code".
 */
function lineState(prefix: string, spec: LanguageSpec, rawBackticks: boolean): 'code' | 'string' | 'comment' {
  let quote: string | null = null;
  for (let i = 0; i < prefix.length; i++) {
    const c = prefix[i];
    if (quote) {
      if (c === '\\' && !(rawBackticks && quote === '`')) {
        i++;
      } else if (c === quote) {
        quote = null;
      }
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      quote = c;
    } else if (spec.lineComments.includes('//') && c === '/' && prefix[i + 1] === '/') {
      return 'comment';
    } else if (spec.lineComments.includes('#') && c === '#') {
      return 'comment';
    } else if (spec.blockComments && c === '/' && prefix[i + 1] === '*') {
      const close = prefix.indexOf('*/', i + 2);
      if (close === -1) {
        return 'comment';
      }
      i = close + 1;
    }
  }
  return quote ? 'string' : 'code';
}

function countUnescaped(text: string, ch: string): number {
  let n = 0;
  for (let i = text.indexOf(ch); i !== -1; i = text.indexOf(ch, i + 1)) {
    if (text[i - 1] !== '\\') {
      n++;
    }
  }
  return n;
}

/** Multi-line constructs opened on an earlier line that would contain this line. */
function insideMultilineConstruct(text: string, lineStart: number, languageId: string, spec: LanguageSpec): string | undefined {
  const before = text.slice(0, lineStart);
  if (spec.blockComments && before.lastIndexOf('/*') > before.lastIndexOf('*/')) {
    return 'The key is inside a block comment; remove it instead.';
  }
  if (languageId === 'python') {
    let state: string | null = null;
    for (const line of before.split('\n')) {
      state = tripleQuoteState(line, state);
    }
    if (state) {
      return 'The key is inside a triple-quoted string; move it by hand.';
    }
  }
  if (JS_FAMILY.has(languageId) && countUnescaped(before, '`') % 2 === 1) {
    return 'The key is inside a multi-line template string; move it by hand.';
  }
  return undefined;
}

interface Literal {
  start: number;
  end: number;
  /** Extra edits (e.g. Go `const` → `var`). */
  edits: TextEdit[];
  /** Value of a JSX/Svelte/Astro attribute: the expression must be wrapped in braces. */
  attribute: boolean;
}

/** Finds the string literal that consists of exactly the key, or explains why it can't. */
function enclosingLiteral(input: MovePlanInput, spec: LanguageSpec): Literal | string {
  const { text, secretStart, secretEnd, languageId } = input;
  const secret = text.slice(secretStart, secretEnd);
  const open = text[secretStart - 1];
  const close = text[secretEnd];
  if (!open || open !== close || !/["'`]/.test(open) || secret.includes(open) || secret.includes('\\')) {
    return 'The key is part of a longer string or expression, so it has to be moved by hand.';
  }
  if (text[secretStart - 2] === open || text[secretEnd + 1] === close) {
    return 'Triple-quoted or adjacent strings have to be edited by hand.';
  }
  const lineStart = lineStartOf(text, secretStart);
  const state = lineState(text.slice(lineStart, secretStart - 1), spec, languageId === 'go');
  if (state === 'string') {
    return 'The key sits inside another string (JSON, a shell command…), so it has to be moved by hand.';
  }
  if (state === 'comment') {
    return 'The key is in a comment; remove it instead.';
  }
  const multiline = insideMultilineConstruct(text, lineStart, languageId, spec);
  if (multiline) {
    return multiline;
  }

  let start = secretStart - 1;
  // String prefixes: Python f"" r"" b"", C# @"" $"".
  const prefix = /(?<![\w$@])[A-Za-z@$]{1,2}$/.exec(text.slice(Math.max(0, start - 3), start));
  if (prefix && /^(?:[rRbBuUfF]{1,2}|@|\$|\$@|@\$)$/.test(prefix[0])) {
    start -= prefix[0].length;
  }
  const before = text.slice(lineStart, start);
  const literal: Literal = { start, end: secretEnd + 1, edits: [], attribute: false };

  if (JS_FAMILY.has(languageId) && new RegExp(`${ATTR_NAME}=$`).test(before)) {
    // `name="…"` with no spaces: a JSX/Svelte/Astro attribute (inside `<Tag …` on this line, or on a
    // line holding only attributes), or code written without spaces. Attribute names never contain
    // dots and attribute lists never contain statement keywords.
    const sameLineTag = new RegExp(`<[A-Za-z][\\w.:-]*\\s(?:[^<>]*\\s)?${ATTR_NAME}=$`).test(before);
    const attributesOnly =
      new RegExp(`^\\s*(?:${ATTR_NAME}(?:=(?:"[^"]*"|'[^']*'|\\{[^{}]*\\}))?\\s+)*${ATTR_NAME}=$`).test(before) &&
      !/(?:^|\s)(?:var|let|const|return|export|default|yield|await|typeof|throw|case|else|do|new)\s/.test(before);
    if (sameLineTag || attributesOnly) {
      if (languageId === 'vue') {
        return 'Vue template attributes need a binding (:attr) to read environment values; move it by hand.';
      }
      literal.attribute = true;
    }
  }

  if (languageId === 'go') {
    const single = /^(\s*)const(?=\s+[A-Za-z_]\w*(?:\s+[\w.*[\]]+)?\s*=\s*$)/.exec(before);
    if (single) {
      const at = lineStart + single[1].length;
      literal.edits.push({ start: at, end: at + 'const'.length, newText: 'var' });
    } else {
      const block = text.lastIndexOf('const (', lineStart);
      if (block !== -1 && !/^\s*\)\s*$/m.test(text.slice(block, lineStart))) {
        return 'Go constants need a compile-time value; move this out of the const block by hand.';
      }
    }
  }
  if (languageId === 'csharp' && /\bconst\b/.test(before)) {
    return 'C# const fields need a compile-time value; change it to static readonly first.';
  }
  if (languageId === 'kotlin') {
    const m = /\bconst\s+(?=val\b)/.exec(before);
    if (m) {
      const at = lineStart + m.index;
      literal.edits.push({ start: at, end: at + m[0].length, newText: '' });
    }
  }
  return literal;
}

/** Picks the .env variable name and the new .env content, reusing an identical or empty entry. */
function storeInEnv(envFileContent: string, baseName: string, value: string, eolSource: string) {
  const existing = parseDotenv(envFileContent);
  let envVar = baseName;
  for (let n = 2; existing.has(envVar) && existing.get(envVar) !== value && existing.get(envVar) !== ''; n++) {
    envVar = `${baseName}_${n}`;
  }
  const eol = eolOf(envFileContent || eolSource);
  const line = `${envVar}=${formatEnvValue(value)}`;
  if (existing.get(envVar) === value) {
    return { envVar, envFileContent, envFileChanged: false };
  }
  if (existing.get(envVar) === '') {
    // Fill in an empty placeholder (e.g. copied from .env.example) instead of adding a duplicate.
    const placeholder = new RegExp(`^([ \\t]*(?:export[ \\t]+)?)${envVar.replace(/[.]/g, '\\.')}[ \\t]*=[ \\t]*(?:""|'')?[ \\t]*$`, 'm');
    const m = placeholder.exec(envFileContent);
    if (m) {
      const updated = envFileContent.slice(0, m.index) + m[1] + line + envFileContent.slice(m.index + m[0].length);
      return { envVar, envFileContent: updated, envFileChanged: true };
    }
  }
  const separator = envFileContent && !envFileContent.endsWith('\n') ? eol : '';
  return { envVar, envFileContent: `${envFileContent}${separator}${line}${eol}`, envFileChanged: true };
}

export function planMoveToEnv(input: MovePlanInput): MovePlan {
  const { text, secretStart, secretEnd } = input;
  const secret = text.slice(secretStart, secretEnd);
  if (!secret || /[\r\n]/.test(secret)) {
    return { ok: false, reason: 'Multi-line secrets cannot be moved to .env automatically.' };
  }
  const kind = classifyFile(input.filePath, input.languageId);

  // ---- .env templates: move the whole value of the line, keep the empty KEY=
  if (kind.dotenv) {
    const lineStart = lineStartOf(text, secretStart);
    const lineText = text.slice(lineStart, lineEndOf(text, secretStart));
    const m = DOTENV_LINE.exec(lineText);
    if (!m) {
      return { ok: false, reason: 'Could not find the KEY=value line this key belongs to.' };
    }
    const valueStart = lineStart + m[1].length + m[2].length + m[3].length;
    let raw = m[4];
    if (/^["']/.test(raw)) {
      const closing = raw.indexOf(raw[0], 1);
      raw = closing > 0 ? raw.slice(0, closing + 1) : raw;
    } else {
      raw = raw.replace(/\s+#.*$/, '');
    }
    const valueEnd = valueStart + raw.length;
    if (secretStart < valueStart || secretEnd > valueEnd) {
      return { ok: false, reason: 'The key is not the value of this line.' };
    }
    const stored = storeInEnv(input.envFileContent, m[2], unquoteDotenvValue(raw), text);
    return {
      ok: true,
      ...stored,
      edits: [{ start: valueStart, end: valueEnd, newText: '' }],
      reference: '',
      envLocation: 'sameDir',
      hint: `The real value now lives in .env as ${stored.envVar}; this file keeps the empty placeholder.`,
    };
  }

  if (input.ruleId && PARTIAL_VALUE_RULES.has(input.ruleId)) {
    return { ok: false, reason: 'The key is only part of a longer value (a URL or header), so it has to be moved by hand.' };
  }

  const fromVariable = input.variableName ? toEnvName(input.variableName) : undefined;
  const baseName =
    fromVariable && !GENERIC_NAMES.has(fromVariable) ? fromVariable : input.suggestedEnvVar ?? fromVariable ?? 'API_KEY';

  // ---- docker compose: ${VAR} substitution
  if (kind.composeFile) {
    const stored = storeInEnv(input.envFileContent, baseName, secret, text);
    return {
      ok: true,
      ...stored,
      edits: [{ start: secretStart, end: secretEnd, newText: `\${${stored.envVar}}` }],
      reference: `\${${stored.envVar}}`,
      envLocation: 'sameDir',
      hint: 'Docker Compose substitutes ${…} values from the .env file next to the compose file.',
    };
  }

  // ---- code: replace the whole string literal with an environment lookup
  const spec = LANGUAGES[input.languageId];
  if (!spec) {
    return { ok: false, reason: `Moving keys to .env is not supported for ${input.languageId} files.` };
  }
  const literal = enclosingLiteral(input, spec);
  if (typeof literal === 'string') {
    return { ok: false, reason: literal };
  }
  const stored = storeInEnv(input.envFileContent, baseName, secret, text);
  const expression = spec.expression(stored.envVar);
  const reference = literal.attribute ? `{${expression}}` : expression;
  const edits: TextEdit[] = [{ start: literal.start, end: literal.end, newText: reference }, ...literal.edits];
  const importEdit = spec.importEdit?.(text);
  if (importEdit) {
    edits.push(importEdit);
  }
  return { ok: true, ...stored, edits, reference, envLocation: 'project', hint: spec.hint };
}

/** Applies edits (non-overlapping, original offsets) to a string — used by tests and previews. */
export function applyEdits(text: string, edits: readonly TextEdit[]): string {
  return [...edits]
    .sort((a, b) => b.start - a.start)
    .reduce((acc, e) => acc.slice(0, e.start) + e.newText + acc.slice(e.end), text);
}
