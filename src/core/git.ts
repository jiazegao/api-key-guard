import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import type { GitState } from './location';

export interface GitResult {
  /** Exit code; -1 if git could not be started or timed out. */
  code: number;
  stdout: string;
  stderr: string;
}

export type GitRunner = (args: string[], cwd: string) => Promise<GitResult>;

function isExecutable(file: string, platform: NodeJS.Platform): boolean {
  try {
    if (!fs.statSync(file).isFile()) {
      return false;
    }
    if (platform !== 'win32') {
      fs.accessSync(file, fs.constants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

/**
 * Absolute path of the git executable, searched on PATH while skipping relative entries.
 * Running a bare "git" would let Windows pick up a git.exe planted in the working directory
 * (the workspace), and a "." entry on PATH would do the same on any platform.
 */
export function findGitExecutable(env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): string | undefined {
  const pathVar = env.PATH ?? env.Path ?? '';
  const delimiter = platform === 'win32' ? ';' : ':';
  const isAbsolute = platform === 'win32' ? path.win32.isAbsolute : path.posix.isAbsolute;
  const join = platform === 'win32' ? path.win32.join : path.posix.join;
  const name = platform === 'win32' ? 'git.exe' : 'git';
  for (const dir of pathVar.split(delimiter)) {
    const cleaned = dir.trim().replace(/^"(.*)"$/, '$1');
    if (cleaned && isAbsolute(cleaned) && isExecutable(join(cleaned, name), platform)) {
      return join(cleaned, name);
    }
  }
  return undefined;
}

let gitExecutable: string | undefined | null = null;

/** Overrides the git executable (e.g. VS Code's machine-level "git.path" setting). */
export function setGitExecutable(file: string | undefined): void {
  gitExecutable = file && path.isAbsolute(file) ? file : null;
}

/**
 * Runs git without a shell and with repository-controlled hooks disarmed: core.fsmonitor can
 * name an arbitrary program that git would execute, so it is forced off. Optional index locks
 * are skipped so we never interfere with the user's own git operations.
 */
export const runGit: GitRunner = (args, cwd) =>
  new Promise((resolve) => {
    if (gitExecutable === null) {
      gitExecutable = findGitExecutable();
    }
    if (!gitExecutable) {
      resolve({ code: -1, stdout: '', stderr: 'git is not installed or not on PATH' });
      return;
    }
    execFile(
      gitExecutable,
      ['-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', ...args],
      {
        cwd,
        timeout: 5000,
        windowsHide: true,
        maxBuffer: 1024 * 1024,
        env: {
          ...process.env,
          GIT_OPTIONAL_LOCKS: '0',
          GIT_TERMINAL_PROMPT: '0',
          LC_ALL: 'C',
        },
      },
      (err, stdout, stderr) => {
        if (!err) {
          resolve({ code: 0, stdout, stderr });
          return;
        }
        const e = err as NodeJS.ErrnoException & { code?: number | string; killed?: boolean };
        if (e.code === 'ENOENT') {
          resolve({ code: -1, stdout: '', stderr: 'git is not installed or not on PATH' });
        } else if (e.killed) {
          resolve({ code: -1, stdout: '', stderr: 'git timed out' });
        } else {
          resolve({ code: typeof e.code === 'number' ? e.code : -1, stdout: String(stdout ?? ''), stderr: String(stderr || e.message) });
        }
      },
    );
  });

function firstLine(s: string): string {
  return s.trim().split(/\r?\n/)[0].replace(/^fatal:\s*/, '');
}

/** Is the file tracked, untracked-but-not-ignored, or ignored by the git repository containing it? */
export async function getGitState(filePath: string, run: GitRunner = runGit): Promise<GitState> {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    return { kind: 'unknown', reason: 'the folder does not exist on disk' };
  }
  const top = await run(['rev-parse', '--show-toplevel'], dir);
  if (top.code !== 0) {
    if (/not a git repository/i.test(top.stderr)) {
      return { kind: 'no-repo' };
    }
    return { kind: 'unknown', reason: firstLine(top.stderr) || 'git failed' };
  }
  const repoRoot = top.stdout.trim();
  const name = path.basename(filePath);
  // --literal-pathspecs: "[draft].ts" is a file name, not a glob. (check-ignore takes plain
  // paths and rejects pathspec options, so it must not get the flag.)
  const [tracked, ignored] = await Promise.all([
    run(['--literal-pathspecs', 'ls-files', '--error-unmatch', '--', name], dir),
    run(['check-ignore', '-q', '--', name], dir),
  ]);
  if (tracked.code === 0) {
    return { kind: 'tracked', repoRoot };
  }
  if (ignored.code === 0) {
    return { kind: 'ignored', repoRoot };
  }
  if (ignored.code === 1) {
    return { kind: 'untracked', repoRoot };
  }
  return { kind: 'unknown', reason: firstLine(ignored.stderr) || 'git check-ignore failed' };
}

/** Path of the file relative to the repository root, '/'-separated (symlink-safe). */
export async function repoRelativePath(filePath: string, run: GitRunner = runGit): Promise<string | undefined> {
  const res = await run(['rev-parse', '--show-prefix'], path.dirname(filePath));
  return res.code === 0 ? `${res.stdout.trim()}${path.basename(filePath)}` : undefined;
}

/** Removes the file from the index but keeps it on disk (`git rm --cached`). */
export async function untrack(filePath: string, run: GitRunner = runGit): Promise<GitResult> {
  return run(['--literal-pathspecs', 'rm', '--cached', '--quiet', '--', path.basename(filePath)], path.dirname(filePath));
}

/**
 * The .gitignore line that ignores this file: env files are ignored by name everywhere
 * (`.env`, `.env.local`), anything else by its exact path from the repository root.
 */
export function gitignoreEntryFor(repoRelative: string): string {
  const name = repoRelative.slice(repoRelative.lastIndexOf('/') + 1);
  return /^\.env(?:[._-].+)?$/.test(name) ? escapeGitignore(name) : `/${escapeGitignore(repoRelative)}`;
}

/** Escapes glob characters, a leading # or !, and trailing spaces, so the pattern is literal. */
export function escapeGitignore(p: string): string {
  return p
    .replace(/[\\[\]*?]/g, '\\$&')
    .replace(/^[#!]/, '\\$&')
    .replace(/ +$/, (spaces) => spaces.replace(/ /g, '\\ '));
}

/**
 * Appends an entry to .gitignore content. The entry goes at the end even if an identical line
 * exists earlier, because a later negation (`!.env`) may be what currently un-ignores the file.
 */
export function appendGitignoreEntry(content: string, entry: string): string {
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const lines = content.split(/\r?\n/).filter((l) => l.trim() !== '');
  if (lines.length > 0 && lines[lines.length - 1].trim() === entry) {
    return content; // already the last word
  }
  const separator = content.length === 0 || content.endsWith('\n') ? '' : eol;
  return `${content}${separator}${entry}${eol}`;
}
