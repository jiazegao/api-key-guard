/** What a file is for, judged from its path and language — the input to the location rules. */
export interface FileKind {
  /** Files whose job is to hold secrets: .env, .npmrc, *.pem, credentials.json, shell rc files… */
  secretStore: boolean;
  /** Templates meant to be committed with placeholder values: .env.example, config.json.sample… */
  template: boolean;
  /** KEY=VALUE env files, including templates. */
  dotenv: boolean;
  dockerfile: boolean;
  composeFile: boolean;
  /** CI/CD and hosting configs that live in the repository. */
  ciConfig: boolean;
  /** Served to browsers as-is: public/, static/, wwwroot/. */
  publicAsset: boolean;
  /** A commit message being edited as a file (.git/COMMIT_EDITMSG when git uses VS Code as its editor). */
  commitMessage: boolean;
  /** Anything else inside a .git directory (never committed). */
  insideGitDir: boolean;
  /** Prose rather than code or configuration. */
  prose: boolean;
}

const SECRET_STORE_NAMES = new Set([
  '.env', '.envrc', '.dev.vars', '.secrets', '.npmrc', '.yarnrc.yml', '.pypirc', '.netrc', '_netrc',
  '.git-credentials', '.dockercfg', '.pgpass', '.my.cnf', '.s3cfg', '.boto', '.htpasswd', '.terraformrc',
  'credentials', 'credentials.json', 'client_secret.json', 'service-account.json', 'serviceaccount.json',
  'secrets.json', 'secrets.yaml', 'secrets.yml', 'secrets.toml', 'secrets.properties', 'local.properties',
  'local.settings.json', 'appsettings.secrets.json', 'terraform.tfvars',
  '.bashrc', '.bash_profile', '.bash_login', '.profile', '.zshrc', '.zshenv', '.zprofile', 'config.fish',
  'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519',
]);
const SECRET_STORE_EXT = /\.(?:pem|key|p8|p12|pfx|jks|keystore|ppk|tfvars|env)$/i;
const SECRET_STORE_PATHS = /(?:^|\/)(?:\.aws\/(?:credentials|config)|\.docker\/config\.json|\.kube\/config|\.gradle\/gradle\.properties)$/;

const TEMPLATE_RE = [
  /^\.env[._-](?:example|sample|template|tmpl|tpl|dist|defaults?|schema)$/i,
  /^(?:example|sample|template)\.env$/i,
  /\.(?:example|sample|template|tmpl|tpl|dist)$/i,
  /\.(?:example|sample|template)\.(?:json|jsonc|ya?ml|toml|ini|properties|env|conf|cfg)$/i,
];

const CI_NAMES = new Set([
  '.gitlab-ci.yml', 'azure-pipelines.yml', 'azure-pipelines.yaml', 'jenkinsfile', 'bitbucket-pipelines.yml',
  '.travis.yml', '.drone.yml', 'appveyor.yml', '.appveyor.yml', 'cloudbuild.yaml', 'cloudbuild.yml',
  'buildspec.yml', 'codemagic.yaml', 'netlify.toml', 'vercel.json', 'fly.toml', 'render.yaml', 'app.yaml',
  'serverless.yml', 'serverless.yaml',
]);
const CI_PATHS = /(?:^|\/)(?:\.github\/workflows\/[^/]+\.ya?ml|\.github\/actions\/.+\/action\.ya?ml|\.circleci\/config\.ya?ml|\.buildkite\/[^/]+\.ya?ml)$/i;

const COMMIT_MESSAGE_FILES = new Set(['COMMIT_EDITMSG', 'MERGE_MSG', 'TAG_EDITMSG', 'SQUASH_MSG', 'EDIT_DESCRIPTION']);

const PROSE_LANGUAGES = new Set([
  'plaintext', 'markdown', 'restructuredtext', 'asciidoc', 'latex', 'log', 'Log', 'csv', 'tsv', 'org',
]);

export function basename(p: string): string {
  const normalized = p.replace(/\\/g, '/').replace(/\/+$/, '');
  return normalized.slice(normalized.lastIndexOf('/') + 1);
}

export function classifyFile(filePath: string, languageId: string): FileKind {
  const p = filePath.replace(/\\/g, '/');
  const name = basename(p);
  const lower = name.toLowerCase();
  const insideGitDir = /(?:^|\/)\.git\//.test(p);
  const template = TEMPLATE_RE.some((re) => re.test(name));
  const dotenv = /^\.env(?:[._-].*)?$/i.test(name) || /\.env$/i.test(name) || languageId === 'dotenv';
  return {
    secretStore:
      !template &&
      (SECRET_STORE_NAMES.has(lower) || /^\.env[._-]/i.test(name) || SECRET_STORE_EXT.test(name) || SECRET_STORE_PATHS.test(p)),
    template,
    dotenv,
    dockerfile:
      languageId === 'dockerfile' || /^(?:dockerfile|containerfile)(?:[._-].*)?$/i.test(name) || /\.dockerfile$/i.test(name),
    composeFile: languageId === 'dockercompose' || /^(?:docker-)?compose(?:[._-][\w.-]+)?\.ya?ml$/i.test(name),
    ciConfig: CI_NAMES.has(lower) || CI_PATHS.test(p),
    publicAsset: /(?:^|\/)(?:public|static|wwwroot)\//.test(p) && !insideGitDir && !/(?:^|\/)node_modules\//.test(p),
    commitMessage: languageId === 'git-commit' || (insideGitDir && COMMIT_MESSAGE_FILES.has(name)),
    insideGitDir,
    prose: PROSE_LANGUAGES.has(languageId),
  };
}
