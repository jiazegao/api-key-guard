import * as vscode from 'vscode';
import type { AlertManager } from './alerts';
import type { GuardConfig } from './config';

export class StatusBar implements vscode.Disposable {
  private readonly item = vscode.window.createStatusBarItem('apiKeyGuard.status', vscode.StatusBarAlignment.Right, 100);
  private readonly disposables: vscode.Disposable[] = [];

  constructor(
    private readonly alerts: AlertManager,
    private readonly config: () => GuardConfig,
  ) {
    this.item.name = 'API Key Guard';
    this.item.command = 'apiKeyGuard.menu';
    this.disposables.push(
      this.item,
      alerts.onDidChangeTracked(() => this.update()),
      vscode.window.onDidChangeActiveTextEditor(() => this.update()),
    );
    this.update();
    this.item.show();
  }

  update(): void {
    const doc = vscode.window.activeTextEditor?.document;
    const count = doc ? this.alerts.trackedIn(doc).length : 0;
    if (!this.config().enabled) {
      this.item.text = '$(shield) Off';
      this.item.tooltip = 'API Key Guard is paused. Click for options.';
      this.item.backgroundColor = undefined;
    } else if (count > 0) {
      this.item.text = `$(warning) ${count} exposed key${count === 1 ? '' : 's'}`;
      this.item.tooltip = `${count} API key${count === 1 ? ' is' : 's are'} in an unsafe place in this file. Click for options.`;
      this.item.backgroundColor = new vscode.ThemeColor('statusBarItem.warningBackground');
    } else {
      this.item.text = '$(shield)';
      this.item.tooltip = 'API Key Guard is checking what you type and paste for API keys. Click for options.';
      this.item.backgroundColor = undefined;
    }
  }

  dispose(): void {
    vscode.Disposable.from(...this.disposables).dispose();
  }
}
