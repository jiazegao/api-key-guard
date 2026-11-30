# API Key Guard

Warns you the moment you **type or paste an API key somewhere it can leak** — a file that git will commit, the commit message box, a `NEXT_PUBLIC_` variable, a Dockerfile, a committed `.env.example`, the terminal — and fixes it in one click.

Keys pasted into a git-ignored `.env` stay quiet. Everything runs locally: no network calls, no telemetry, and the key itself is never logged or stored.

## What it does

- **Watches what you type and paste.** Pastes are checked instantly. Typed text is checked when you pause, and not while the caret is still at the end of a half-typed key.
- **Ignores what was already there.** Opening a file that already contains a key, reloading it from disk (`git checkout`, `git pull`), undo/redo, and edits that formatters or refactorings make in background files never trigger a warning. Run **API Key Guard: Scan Current File for API Keys** to audit existing content.
- **Judges the location** (see below) and only warns when the place is unsafe.
- **Explains and fixes**: a notification names the key and the risk, the key is underlined (with an entry in the Problems panel), and Quick Fixes (`Ctrl+.` / `Cmd+.`) offer:
  - **Move to .env**: replaces the string literal with an environment lookup (`process.env.OPENAI_API_KEY` — with `!` in TypeScript and `{…}` in JSX attributes — `os.environ["OPENAI_API_KEY"]`, `os.Getenv(…)`, `System.getenv(…)`, `ENV.fetch(…)`, `getenv(…)`, `Environment.GetEnvironmentVariable(…)`, or `${VAR}` in Docker Compose), adds the `os` import in Python and Go, turns a Go `const` into `var`, appends the key to the project's `.env` (or fills in an empty `KEY=` placeholder), and makes sure that `.env` is git-ignored first. In a `.env.example` it moves the real value to `.env` and leaves `KEY=` behind. When a rewrite can't be done safely (the key sits inside a larger string, JSON, a shell command, a comment or a docstring; a C# `const`; a Vue template attribute) it says so and leaves your code untouched.
  - **Add to .gitignore**: for `.env`-style files that git would commit.
  - **Stop Tracking File…**: `git rm --cached` + `.gitignore`, after confirmation, for secret files git already tracks.
  - **Remove Key**, **Not a Secret** (never warn about this value again), **Ignore keys in this file**.
- **Watches the integrated terminal** (needs VS Code [shell integration](https://code.visualstudio.com/docs/terminal/shell-integration), on by default). A key in a command ends up in your shell history; you get shell-specific cleanup steps for bash, zsh, fish, PowerShell and cmd.

## When is a location unsafe?

| Where the key was entered | Verdict |
| --- | --- |
| File **tracked by git** | High risk: it goes into your next commit and stays in history |
| File in a git repo that is **not git-ignored** | High risk: one `git add .` away from being committed |
| `.env` / `.npmrc` / `*.pem` / `credentials.json` … that git tracks or doesn't ignore | High risk, with **Add to .gitignore** / **Stop Tracking** fixes |
| `.env.example`, `.env.sample`, `config.json.example` … | High risk: templates are committed and shared |
| `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_`, `PUBLIC_`, `GATSBY_`, `VUE_APP_` … variables | High risk **even in a git-ignored `.env`**: they are compiled into the browser bundle |
| `Dockerfile` / `Containerfile` | High risk: values are baked into image layers (`docker history`) |
| `public/`, `static/`, `wwwroot/` folders | High risk: served to every visitor |
| CI/deploy configs (`.github/workflows`, `.gitlab-ci.yml`, `vercel.json` …) | High risk; advice points to the CI secret store |
| The Source Control **commit message** box (or `.git/COMMIT_EDITMSG`) | High risk: commit messages are pushed with history |
| Live Share sessions, GitHub Repositories (`vscode-vfs`), gists | High risk: shared or committed remotely |
| VS Code `settings.json` and other user data | Medium risk: plain text, uploaded by Settings Sync |
| Source/config file outside any git repo | Medium risk: hard-coded keys get copied and committed later |
| Git status can't be checked (git missing, Restricted Mode) | Medium risk |
| Integrated terminal | Medium risk: saved in your shell history |
| **Git-ignored files**, `.env`/secret files outside git, notes/Markdown outside git, unsaved untitled editors | Safe: no warning |

Your own `apiKeyGuard.safeLocations` / `apiKeyGuard.unsafeLocations` globs override the built-in rules.

## What it detects

**Provider-specific formats (high confidence):** OpenAI, Anthropic, OpenRouter, Google (API keys, OAuth client secrets), Groq, xAI, Perplexity, Replicate, Hugging Face, Tavily, Pinecone, LangSmith, GitHub (classic and fine-grained), GitLab, npm, PyPI, AWS (access key IDs and secret access keys), Azure Storage, DigitalOcean, Databricks, Supabase, Firebase Cloud Messaging, Stripe (secret and webhook keys), Slack (tokens and webhooks), Discord (webhooks), Telegram bots, SendGrid, Mailchimp, Shopify, Square, Atlassian, Linear, Notion, Postman, Sentry, Grafana, HashiCorp Vault, Doppler, and private keys (PEM blocks, including JSON-escaped ones in service-account files).

**Context-based (medium confidence):** secret-looking values assigned to names like `apiKey`, `client_secret`, `GITHUB_TOKEN`, `password`; `Bearer` and `Basic` authorization headers; JWTs (Supabase service-role keys are recognized, public anon keys are not flagged); passwords in connection URLs (default local credentials like `postgres:postgres@localhost` are ignored); unprefixed `sk-…` keys used by OpenAI-compatible APIs; Discord bot tokens; Mailgun keys.

**Optional (low confidence, off by default):** any random-looking quoted string or bare token.

Placeholders (`your-api-key-here`, `sk-xxxx…`, `<token>`, `${TOKEN}`, AWS's documented example keys, the jwt.io sample token), environment lookups (`process.env.X`, `os.environ[…]`), identifiers, file paths, URLs, UUIDs, git hashes, SRI hashes and password hashes are not reported.

How noisy is it? Scanning ~113 MB of real-world code with the default settings (6,595 files from npm packages plus VS Code's 60-odd built-in extensions: JavaScript, TypeScript, JSON, grammars, Markdown) produced 3 findings, all genuine secret-shaped values: two test fixtures and an OAuth client secret embedded in a bundle. Measured on randomly generated keys, the filters miss fewer than 1 in 1,000 real keys.

You can add your own formats with `apiKeyGuard.customPatterns`.

## Privacy

- Detection, git checks and fixes run locally. The extension makes no network requests and collects no telemetry.
- The key itself is never written to logs, settings or extension storage. Notifications and the log show a redacted form (`sk-pro… (164 chars)`). "Not a Secret" remembers a truncated SHA-256 fingerprint, not the value.
- It does not read your clipboard or capture OS-level keystrokes. It sees only the edits VS Code applies to documents, and the command lines of the integrated terminal.
- Git runs from its absolute path on `PATH` (or VS Code's `git.path` setting), never via a shell, with `core.fsmonitor` disabled (a repository could otherwise make git execute a program) and with optional locks off. A `git` binary inside the workspace is never picked up. In untrusted workspaces (Restricted Mode) git is not run at all, "Move to .env" then also writes a `.gitignore` next to the new `.env`, and workspace settings cannot switch the guard off.

## Settings

| Setting | Default | |
| --- | --- | --- |
| `apiKeyGuard.enabled` | `true` | Master switch (also: status bar → Pause protection) |
| `apiKeyGuard.scanTyping` / `scanPastes` / `scanTerminal` | `true` | What to watch |
| `apiKeyGuard.typingDelay` | `800` | ms to wait after you stop typing |
| `apiKeyGuard.minimumConfidence` | `medium` | `high` = provider formats only; `low` = also any random-looking token |
| `apiKeyGuard.notifyLevel` | `medium` | Pop up for `medium`+ or only `high` risks, or `off` (underline only) |
| `apiKeyGuard.notificationStyle` | `toast` | `modal` makes you acknowledge each warning |
| `apiKeyGuard.showDiagnostics` | `true` | Underline keys and list them in Problems |
| `apiKeyGuard.safeLocations` | `[]` | Globs where keys are fine, e.g. `**/test/fixtures/**` |
| `apiKeyGuard.unsafeLocations` | `[]` | Globs that must never hold keys, even if git-ignored, e.g. `**/dist/**` |
| `apiKeyGuard.allowlist` | `[]` | Regexes for values to ignore, e.g. `^sk_test_` |
| `apiKeyGuard.disabledRules` | `[]` | Rule IDs to turn off (shown in the Problems panel), e.g. `jwt` |
| `apiKeyGuard.customPatterns` | `[]` | `{ "name", "pattern", "flags"?, "confidence"?, "envVar"? }` |
| `apiKeyGuard.warnInUntitled` | `false` | Also warn about unsaved untitled editors |

Glob rules: a pattern without `/` matches file names anywhere (`*.secret.json`); `**/…` matches anywhere; `/…` is absolute; anything else is relative to the workspace folder.

## Commands

- **API Key Guard: Toggle Protection**
- **API Key Guard: Scan Current File for API Keys**
- **API Key Guard: Reset Ignored Files and Secrets**
- **API Key Guard: Show Log**

The shield in the status bar shows how many exposed keys the current file has and opens a menu with these actions.

## Limitations

- VS Code extensions can't intercept raw keystrokes, so the guard works on document edits. That covers typing, pasting, drag-and-drop, snippets and AI completions alike, but it warns *after* the text lands. Nothing is committed or sent until you save, commit or push, so there is time to fix it.
- In the terminal, the command is seen when you press Enter. Keys typed into prompts that don't echo (`read -s`, password prompts) are never seen, which is what you want.
- Text fields that aren't editors (the Settings UI, chat panels, webviews, search boxes, other apps) are out of reach. Editing `settings.json` itself is covered.
- Detection is pattern-based. Unusual key formats with no telling variable name need a custom pattern.

## Development

```bash
npm install
npm run compile
npm run test:unit          # unit tests: detector, heuristics, location rules, git, .env rewriting, offsets
npm run test:integration   # end-to-end tests in a real VS Code (on Linux, run under xvfb-run)
npm run package            # builds api-key-guard-<version>.vsix
```

`VSCODE_VERSION=1.93.0 npm run test:integration` runs the end-to-end tests against the oldest supported VS Code. Before publishing to the Marketplace, set your own `publisher` in `package.json` and add a license.
