import * as os from 'os';
import * as path from 'path';
import * as vscode from 'vscode';
import type { SecretDetector } from '../core/detector';
import { fingerprint, redact } from '../core/redact';
import type { AlertManager } from './alerts';
import type { GuardConfig } from './config';
import type { IgnoreStore } from './ignoreStore';

export interface ShellInfo {
  name: string;
  historyFile?: string;
  steps: string[];
}

export function shellInfo(shellPath: string, home = os.homedir()): ShellInfo {
  const shell = path.basename(shellPath.replace(/\\/g, '/')).toLowerCase().replace(/\.exe$/, '');
  const closeFirst = 'Close this terminal first, so the shell does not write the command back to its history file when it exits.';
  switch (shell) {
    case 'bash':
    case 'sh':
      return {
        name: 'bash',
        historyFile: path.join(home, '.bash_history'),
        steps: [
          closeFirst,
          'Delete the line containing the key from ~/.bash_history.',
          'Next time, start the command with a space (bash skips it when HISTCONTROL includes ignorespace) or read the key from a file.',
        ],
      };
    case 'zsh':
      return {
        name: 'zsh',
        historyFile: path.join(home, '.zsh_history'),
        steps: [
          closeFirst,
          'Delete the line containing the key from ~/.zsh_history (or the file named by $HISTFILE).',
          'Next time, enable `setopt HIST_IGNORE_SPACE` and start the command with a space.',
        ],
      };
    case 'fish':
      return {
        name: 'fish',
        historyFile: path.join(home, '.local', 'share', 'fish', 'fish_history'),
        steps: [
          'Run `history delete --contains <first few characters of the key>` and choose the entry to delete.',
          'Fish never saves commands that start with a space.',
        ],
      };
    case 'pwsh':
    case 'powershell':
      return {
        name: 'PowerShell',
        steps: [
          'Run `Clear-History` to clear this session.',
          'Delete the line from the file shown by `(Get-PSReadLineOption).HistorySavePath`.',
        ],
      };
    case 'cmd':
      return { name: 'Command Prompt', steps: ['cmd.exe keeps history only in memory: press Alt+F7 or close this terminal.'] };
    default:
      return { name: shell || 'shell', steps: ["Delete the command from your shell's history file."] };
  }
}

function shellPathOf(terminal: vscode.Terminal): string {
  const opts = terminal.creationOptions;
  if ('shellPath' in opts && typeof opts.shellPath === 'string' && opts.shellPath) {
    return opts.shellPath;
  }
  return vscode.env.shell;
}

const tildify = (p: string): string => (p.startsWith(os.homedir()) ? `~${p.slice(os.homedir().length)}` : p);

/**
 * Watches commands run in the integrated terminal (via shell integration). A key typed or
 * pasted into a command ends up in the shell's history file, so the user gets cleanup steps.
 */
export class TerminalWatcher implements vscode.Disposable {
  private readonly subscription: vscode.Disposable;
  private readonly recent = new Map<string, number>();

  constructor(
    private readonly detector: () => SecretDetector,
    private readonly config: () => GuardConfig,
    private readonly alerts: AlertManager,
    private readonly ignores: IgnoreStore,
    private readonly log: vscode.LogOutputChannel,
  ) {
    this.subscription = vscode.window.onDidStartTerminalShellExecution((e) =>
      this.onExecution(e).catch((err) => this.log.error('API Key Guard: terminal check failed', err as Error)),
    );
  }

  dispose(): void {
    this.subscription.dispose();
  }

  private async onExecution(e: vscode.TerminalShellExecutionStartEvent): Promise<void> {
    const cfg = this.config();
    const command = e.execution.commandLine.value;
    if (!cfg.enabled || !cfg.scanTerminal || !command || command.length > 100_000) {
      return;
    }
    const shell = shellInfo(shellPathOf(e.terminal));
    // A leading space keeps a command out of history in fish always, and in bash/zsh only when
    // HISTCONTROL=ignorespace / HIST_IGNORE_SPACE is set (not the default everywhere).
    const leadingSpace = /^\s/.test(command);
    if (leadingSpace && shell.name === 'fish') {
      return;
    }
    const now = Date.now();
    const findings = this.detector()
      .scan(command, { minConfidence: cfg.minimumConfidence })
      .filter((f) => {
        const fp = fingerprint(f.secret);
        const last = this.recent.get(fp);
        this.recent.set(fp, now);
        return !this.ignores.isSecretIgnored(fp) && (last === undefined || now - last > 10 * 60_000);
      });
    if (findings.length === 0) {
      return;
    }
    const f = findings[0];
    const history = shell.historyFile ? ` (${tildify(shell.historyFile)})` : '';
    const summary =
      leadingSpace && (shell.name === 'bash' || shell.name === 'zsh')
        ? `it is saved in your ${shell.name} history${history} unless your shell is set to skip commands that start with a space`
        : `commands are saved in your ${shell.name} history${history}`;
    const notify = cfg.notifyLevel === 'medium';
    this.log.info(`[terminal] ${f.ruleName} (${redact(f.secret)}) in a command run in "${e.terminal.name}" → medium risk: ${summary}`);
    this.alerts.fireTerminalReport({
      uri: `terminal:${e.terminal.name}`,
      ruleId: f.ruleId,
      ruleName: f.ruleName,
      risk: 'medium',
      where: 'the terminal',
      summary,
      redacted: redact(f.secret),
      fingerprint: fingerprint(f.secret),
      notified: notify,
    });
    if (!notify) {
      return;
    }
    const more = findings.length > 1 ? ` (${findings.length - 1} more in the same command)` : '';
    const pick = await vscode.window.showWarningMessage(
      `${f.ruleName} entered in the terminal: ${summary}${more}.`,
      'How to Clean Up',
      'Not a Secret',
    );
    if (pick === 'Not a Secret') {
      await this.alerts.ignoreSecret(fingerprint(f.secret));
    } else if (pick === 'How to Clean Up') {
      const detail = [
        ...shell.steps.map((s, i) => `${i + 1}. ${s}`),
        '',
        'VS Code also remembers recent terminal commands: after closing the terminal, run "Terminal: Clear Previous Session History" from the Command Palette.',
        '',
        'If anyone else can access this machine or account, revoke the key and create a new one.',
      ].join('\n');
      const buttons = shell.historyFile ? ['Open History File'] : [];
      const choice = await vscode.window.showWarningMessage(`Remove the ${f.ruleName} from your ${shell.name} history`, { modal: true, detail }, ...buttons);
      if (choice === 'Open History File' && shell.historyFile) {
        await vscode.window.showTextDocument(vscode.Uri.file(shell.historyFile));
      }
    }
  }
}
