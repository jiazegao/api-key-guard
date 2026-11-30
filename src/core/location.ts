import { basename, classifyFile } from './fileKinds';

export type Risk = 'high' | 'medium' | 'none';

export const RISK_RANK: Record<Risk, number> = { none: 0, medium: 1, high: 2 };

export type GitState =
  | { kind: 'tracked'; repoRoot: string }
  | { kind: 'untracked'; repoRoot: string }
  | { kind: 'ignored'; repoRoot: string }
  | { kind: 'no-repo' }
  | { kind: 'unknown'; reason: string };

/** Everything the location rules need to know about where a key was entered. */
export interface LocationFacts {
  /** URI scheme of the document: file, untitled, vscode-scm, vscode-notebook-cell, vsls… */
  scheme: string;
  /** Absolute path, '/'-separated; for notebook cells, the notebook's path. '' if none. */
  path: string;
  /** Path relative to the workspace folder, if inside one. */
  relativePath?: string;
  languageId: string;
  git: GitState;
  inNotebook?: boolean;
  /** Matches apiKeyGuard.safeLocations. */
  userSafe?: boolean;
  /** Matches apiKeyGuard.unsafeLocations. */
  userUnsafe?: boolean;
  warnInUntitled?: boolean;
}

/** Facts about the secret itself that change the verdict. */
export interface SecretContext {
  /** The name the key is assigned to, e.g. NEXT_PUBLIC_STRIPE_KEY. */
  variableName?: string;
}

export type FixId = 'moveToEnv' | 'addToGitignore' | 'untrackFile' | 'removeSecret';

export interface LocationVerdict {
  risk: Risk;
  /** Human label for the place: "src/config.ts", "the commit message". */
  where: string;
  /** One clause for the notification, e.g. "this file is tracked by git, so the key will be committed". */
  summary: string;
  reasons: string[];
  advice: string[];
  /** Applicable fixes, best first. */
  fixes: FixId[];
}

/** Env-var prefixes that front-end build tools inline into browser bundles. */
export const PUBLIC_ENV_PREFIXES = [
  'NEXT_PUBLIC_',
  'NUXT_PUBLIC_',
  'EXPO_PUBLIC_',
  'REACT_APP_',
  'VITE_',
  'VUE_APP_',
  'GATSBY_',
  'STORYBOOK_',
  'NG_APP_',
  'PUBLIC_',
];

const ROTATE = 'If the key was already committed, pushed or shared, revoke it and create a new one.';

export function assessLocation(f: LocationFacts, ctx: SecretContext = {}): LocationVerdict {
  const kind = classifyFile(f.path, f.languageId);
  const name = basename(f.path);
  const where = f.relativePath || name || 'this editor';
  const verdict = (
    risk: Risk,
    summary: string,
    reasons: string[],
    advice: string[] = [],
    fixes: FixId[] = [],
    label = where,
  ): LocationVerdict => {
    if (f.inNotebook && risk !== 'none') {
      reasons = [...reasons, 'Notebook outputs often echo values, so the key can also end up in saved cell output.'];
    }
    return { risk, where: label, summary, reasons, advice, fixes };
  };

  // ---- places that are not ordinary files
  switch (f.scheme) {
    case 'vscode-scm':
      return verdict(
        'high',
        'commit messages become part of the repository history',
        ['Commit messages are stored in the repository history and pushed to every remote. Removing one later means rewriting history.'],
        ['Delete the key from the message before you commit.', ROTATE],
        ['removeSecret'],
        'the commit message',
      );
    case 'vsls':
      return verdict(
        'high',
        'this file is shared through Live Share, so every participant can see the key',
        ['Everyone in the Live Share session can read this file as you type.'],
        ['Remove the key and share it through a secrets manager instead.', ROTATE],
        ['removeSecret'],
      );
    case 'vscode-vfs':
      return verdict(
        'high',
        'this file is edited directly in a hosted repository, so the key will be committed there',
        ['This editor is connected to a remote repository (for example GitHub Repositories); changes here are committed to that repository.'],
        ["Keep the key out of the repository and use the hosting platform's secret store.", ROTATE],
        ['removeSecret'],
      );
    case 'gist':
      return verdict(
        'high',
        'gists can be read by anyone who has the link — even "secret" ones',
        ['Gists are not private: secret gists are only unlisted.'],
        ['Remove the key from the gist.', ROTATE],
        ['removeSecret'],
      );
    case 'vscode-userdata':
      return verdict(
        'medium',
        'VS Code settings are stored in plain text and uploaded by Settings Sync when it is on',
        ['User settings, keybindings and snippets are plain-text files that Settings Sync uploads to the cloud.'],
        ["Prefer extensions that keep keys in VS Code's Secret Storage, or read the key from an environment variable."],
        ['removeSecret'],
      );
    case 'untitled':
      return f.warnInUntitled
        ? verdict('medium', 'this unsaved editor is backed up to disk by VS Code', ['Unsaved editors are kept in VS Code\'s backup folder until you close them.'], ['Check where you save this file.'])
        : verdict('none', 'unsaved editor', []);
  }

  // ---- git internals
  if (kind.commitMessage) {
    return verdict(
      'high',
      'commit messages become part of the repository history',
      ['This is a commit message being edited by git. It will be stored in the repository history and pushed with it.'],
      ['Delete the key from the message before you save and close it.', ROTATE],
      ['removeSecret'],
      'the commit message',
    );
  }
  if (kind.insideGitDir) {
    return verdict('none', 'inside the .git folder, which is never committed', []);
  }

  // ---- explicit user choices
  if (f.userUnsafe) {
    return verdict(
      'high',
      'this file matches your apiKeyGuard.unsafeLocations setting',
      [`${where} matches a pattern in apiKeyGuard.unsafeLocations.`],
      ['Load the key from an environment variable or a git-ignored .env file instead.'],
      ['moveToEnv', 'removeSecret'],
    );
  }
  if (f.userSafe) {
    return verdict('none', 'this file matches your apiKeyGuard.safeLocations setting', []);
  }

  // ---- exposed no matter what git does
  const upperName = ctx.variableName?.toUpperCase() ?? '';
  const publicPrefix = PUBLIC_ENV_PREFIXES.find((p) => upperName.startsWith(p));
  if (publicPrefix) {
    return verdict(
      'high',
      `${publicPrefix} variables are built into the browser bundle, so anyone using your app can read this key`,
      [
        `Front-end build tools inline variables that start with ${publicPrefix} into the JavaScript sent to browsers, even when the .env file itself is git-ignored.`,
      ],
      [
        `Rename it without the ${publicPrefix} prefix and call the API from server-side code (an API route or backend) instead.`,
        ROTATE,
      ],
      ['removeSecret'],
    );
  }
  if (kind.dockerfile) {
    return verdict(
      'high',
      'values in a Dockerfile are baked into the image, where anyone with the image can read them',
      ['ENV/ARG values and RUN commands are stored in image layers and shown by `docker history`, even if the Dockerfile itself is never committed.'],
      ['Pass the key at runtime (`docker run -e`, Compose `env_file`) or use a BuildKit secret mount (`RUN --mount=type=secret`).', ROTATE],
      ['removeSecret'],
    );
  }
  if (kind.publicAsset) {
    return verdict(
      'high',
      'files in public/static folders are served to every visitor',
      [`${where} is in a folder that web frameworks serve to browsers as-is.`],
      ['Keep keys in server-side configuration, never in public assets.', ROTATE],
      ['removeSecret'],
    );
  }

  // ---- git status
  const git = f.git;
  switch (git.kind) {
    case 'ignored':
      return verdict('none', `${name} is git-ignored`, []);

    case 'tracked':
      if (kind.secretStore) {
        return verdict(
          'high',
          `${name} is tracked by git, so the key will be committed`,
          [
            `${name} is tracked by git, so the key goes into your next commit. Adding it to .gitignore now is not enough: git keeps tracking files it already knows about.`,
          ],
          [`Stop tracking it (git rm --cached ${name}) and add it to .gitignore.`, ROTATE],
          ['untrackFile', 'removeSecret'],
        );
      }
      if (kind.template) {
        return verdict(
          'high',
          `${name} is a template that is committed to the repository, so the real key would be shared`,
          [`${name} is tracked by git and is meant to be shared with placeholder values.`],
          ['Put the real key in a git-ignored .env file and leave a placeholder here.', ROTATE],
          ['moveToEnv', 'removeSecret'],
        );
      }
      if (kind.ciConfig) {
        return verdict(
          'high',
          'this CI/deployment config is tracked by git, so the key will be committed',
          [`${where} is tracked by git, so the key goes into your next commit and is visible to everyone with access to the repository.`],
          ["Store the key in your CI or hosting provider's secret store (e.g. GitHub Actions secrets) and reference it from the config.", ROTATE],
          ['removeSecret'],
        );
      }
      return verdict(
        'high',
        'this file is tracked by git, so the key will be committed',
        [
          `${where} is tracked by git, so the key goes into your next commit. Once pushed, it stays in the repository history even if you delete it later.`,
        ],
        [
          kind.composeFile
            ? 'Docker Compose reads ${VARIABLE} values from a .env file next to the compose file; keep the key there.'
            : 'Load the key from an environment variable or a git-ignored .env file instead.',
          ROTATE,
        ],
        ['moveToEnv', 'removeSecret'],
      );

    case 'untracked':
      if (kind.secretStore) {
        return verdict(
          'high',
          `${name} is not git-ignored, so "git add ." would commit it`,
          [`${name} is inside a git repository but not listed in .gitignore, so it is one "git add ." away from being committed.`],
          [`Add ${name} to .gitignore.`],
          ['addToGitignore', 'removeSecret'],
        );
      }
      if (kind.template) {
        return verdict(
          'high',
          `${name} is a template meant to be committed, so the real key would be shared`,
          [`${name} is not git-ignored, and templates like it are meant to be committed with placeholder values.`],
          ['Put the real key in a git-ignored .env file and leave a placeholder here.'],
          ['moveToEnv', 'removeSecret'],
        );
      }
      return verdict(
        'high',
        'this file is not git-ignored, so "git add ." would commit the key',
        [`${where} is inside a git repository but not ignored, so the key will be committed the next time the file is added.`],
        ['Load the key from an environment variable or a git-ignored .env file instead.'],
        ['moveToEnv', 'removeSecret'],
      );

    case 'no-repo':
      if (kind.secretStore || kind.prose) {
        return verdict('none', 'not in a git repository', []);
      }
      return verdict(
        'medium',
        'the key is hard-coded in a source/config file',
        [`${where} is not in a git repository yet, but hard-coded keys tend to get committed, shared or copied along with the code.`],
        ['Load the key from an environment variable or a .env file instead.'],
        ['moveToEnv', 'removeSecret'],
      );

    case 'unknown':
      return verdict(
        'medium',
        `API Key Guard couldn't check whether ${name || 'this file'} is committed (${git.reason})`,
        [`Git status is unavailable: ${git.reason}.`],
        kind.secretStore ? [`Make sure ${name} is listed in .gitignore.`] : ['Load the key from an environment variable or a git-ignored .env file instead.'],
        kind.secretStore ? ['removeSecret'] : ['moveToEnv', 'removeSecret'],
      );
  }
}
