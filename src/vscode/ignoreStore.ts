import * as vscode from 'vscode';

const IGNORED_FILES = 'apiKeyGuard.ignoredFiles';
const IGNORED_SECRETS = 'apiKeyGuard.ignoredSecrets';

/**
 * "Ignore this file" (per workspace) and "Not a Secret" (everywhere). Secrets are stored only as
 * fingerprints (truncated SHA-256), never as values.
 */
export class IgnoreStore {
  constructor(private readonly ctx: vscode.ExtensionContext) {}

  isFileIgnored(uri: vscode.Uri): boolean {
    return this.ctx.workspaceState.get<string[]>(IGNORED_FILES, []).includes(uri.toString());
  }

  async ignoreFile(uri: vscode.Uri): Promise<void> {
    const files = new Set(this.ctx.workspaceState.get<string[]>(IGNORED_FILES, []));
    files.add(uri.toString());
    await this.ctx.workspaceState.update(IGNORED_FILES, [...files]);
  }

  isSecretIgnored(fp: string): boolean {
    return this.ctx.globalState.get<string[]>(IGNORED_SECRETS, []).includes(fp);
  }

  async ignoreSecret(fp: string): Promise<void> {
    const secrets = new Set(this.ctx.globalState.get<string[]>(IGNORED_SECRETS, []));
    secrets.add(fp);
    await this.ctx.globalState.update(IGNORED_SECRETS, [...secrets]);
  }

  counts(): { files: number; secrets: number } {
    return {
      files: this.ctx.workspaceState.get<string[]>(IGNORED_FILES, []).length,
      secrets: this.ctx.globalState.get<string[]>(IGNORED_SECRETS, []).length,
    };
  }

  async reset(): Promise<void> {
    await this.ctx.workspaceState.update(IGNORED_FILES, undefined);
    await this.ctx.globalState.update(IGNORED_SECRETS, undefined);
  }
}
