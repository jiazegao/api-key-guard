import * as vscode from 'vscode';
import { getGitState } from '../core/git';
import { matchesAnyGlob } from '../core/glob';
import type { GitState, LocationFacts } from '../core/location';
import type { GuardConfig } from './config';

const PROJECT_MARKERS = [
  '.env',
  'package.json',
  'pyproject.toml',
  'requirements.txt',
  'setup.py',
  'Pipfile',
  'go.mod',
  'Gemfile',
  'composer.json',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'Cargo.toml',
  'deno.json',
];

async function exists(uri: vscode.Uri): Promise<boolean> {
  try {
    await vscode.workspace.fs.stat(uri);
    return true;
  } catch {
    return false;
  }
}

/** Collects the facts the location rules need, with a short-lived git status cache. */
export class LocationService {
  private readonly gitCache = new Map<string, { at: number; state: Promise<GitState> }>();

  constructor(private readonly ttlMs = 10_000) {}

  invalidate(): void {
    this.gitCache.clear();
  }

  /** The document's own URI, or for a notebook cell, the notebook's. */
  documentUri(doc: vscode.TextDocument): { uri: vscode.Uri; inNotebook: boolean } {
    if (doc.uri.scheme === 'vscode-notebook-cell') {
      const notebook = vscode.workspace.notebookDocuments.find((nb) => nb.getCells().some((c) => c.document === doc));
      if (notebook) {
        return { uri: notebook.uri, inNotebook: true };
      }
    }
    return { uri: doc.uri, inNotebook: false };
  }

  git(fsPath: string, fresh = false): Promise<GitState> {
    if (!vscode.workspace.isTrusted) {
      return Promise.resolve({ kind: 'unknown', reason: 'Restricted Mode: git checks are off in untrusted workspaces' });
    }
    const cached = this.gitCache.get(fsPath);
    if (!fresh && cached && Date.now() - cached.at < this.ttlMs) {
      return cached.state;
    }
    const state = getGitState(fsPath);
    this.gitCache.set(fsPath, { at: Date.now(), state });
    return state;
  }

  async facts(doc: vscode.TextDocument, cfg: GuardConfig): Promise<LocationFacts> {
    const { uri, inNotebook } = this.documentUri(doc);
    const isFile = uri.scheme === 'file';
    const path = (isFile ? uri.fsPath : uri.path).replace(/\\/g, '/');
    const folder = vscode.workspace.getWorkspaceFolder(uri);
    const relativePath = folder ? vscode.workspace.asRelativePath(uri, false).replace(/\\/g, '/') : undefined;
    const git: GitState = isFile ? await this.git(uri.fsPath) : { kind: 'unknown', reason: `not a local file (${uri.scheme})` };
    const ignoreCase = process.platform === 'win32' || process.platform === 'darwin';
    const target = { path, relativePath };
    return {
      scheme: inNotebook ? uri.scheme : doc.uri.scheme,
      path,
      relativePath,
      languageId: doc.languageId,
      git,
      inNotebook,
      userSafe: matchesAnyGlob(cfg.safeLocations, target, ignoreCase),
      userUnsafe: matchesAnyGlob(cfg.unsafeLocations, target, ignoreCase),
      warnInUntitled: cfg.warnInUntitled,
    };
  }

  /**
   * Folder for the .env file that receives a moved key: next to the file for .env templates and
   * compose files, otherwise the nearest project root (package.json, pyproject.toml, go.mod…)
   * between the file and its workspace folder.
   */
  async envFolder(doc: vscode.TextDocument, placement: 'project' | 'sameDir'): Promise<vscode.Uri | undefined> {
    const { uri } = this.documentUri(doc);
    if (uri.scheme !== 'file') {
      return placement === 'project' ? vscode.workspace.workspaceFolders?.[0]?.uri : undefined;
    }
    const dir = vscode.Uri.joinPath(uri, '..');
    if (placement === 'sameDir') {
      return dir;
    }
    const root = vscode.workspace.getWorkspaceFolder(uri)?.uri;
    if (!root) {
      return dir;
    }
    for (let current = dir; ; current = vscode.Uri.joinPath(current, '..')) {
      for (const marker of PROJECT_MARKERS) {
        if (await exists(vscode.Uri.joinPath(current, marker))) {
          return current;
        }
      }
      if (current.path === root.path || current.path.length <= root.path.length) {
        return root;
      }
    }
  }
}
