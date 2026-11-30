import * as vscode from 'vscode';
import type { CustomPattern } from '../core/detector';
import type { Confidence } from '../core/rules';

export interface GuardConfig {
  enabled: boolean;
  scanTyping: boolean;
  scanPastes: boolean;
  scanTerminal: boolean;
  typingDelay: number;
  minimumConfidence: Confidence;
  notifyLevel: 'medium' | 'high' | 'off';
  notificationStyle: 'toast' | 'modal';
  showDiagnostics: boolean;
  safeLocations: string[];
  unsafeLocations: string[];
  allowlist: string[];
  disabledRules: string[];
  customPatterns: CustomPattern[];
  warnInUntitled: boolean;
}

export const SECTION = 'apiKeyGuard';

function oneOf<T extends string>(value: unknown, allowed: readonly T[], fallback: T): T {
  return allowed.includes(value as T) ? (value as T) : fallback;
}

function strings(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : [];
}

export function readConfig(scope?: vscode.ConfigurationScope): GuardConfig {
  const c = vscode.workspace.getConfiguration(SECTION, scope);
  const delay = Number(c.get('typingDelay', 800));
  return {
    enabled: c.get<boolean>('enabled', true) !== false,
    scanTyping: c.get<boolean>('scanTyping', true) !== false,
    scanPastes: c.get<boolean>('scanPastes', true) !== false,
    scanTerminal: c.get<boolean>('scanTerminal', true) !== false,
    typingDelay: Number.isFinite(delay) ? Math.min(10_000, Math.max(100, delay)) : 800,
    minimumConfidence: oneOf(c.get('minimumConfidence'), ['high', 'medium', 'low'] as const, 'medium'),
    notifyLevel: oneOf(c.get('notifyLevel'), ['medium', 'high', 'off'] as const, 'medium'),
    notificationStyle: oneOf(c.get('notificationStyle'), ['toast', 'modal'] as const, 'toast'),
    showDiagnostics: c.get<boolean>('showDiagnostics', true) !== false,
    safeLocations: strings(c.get('safeLocations')),
    unsafeLocations: strings(c.get('unsafeLocations')),
    allowlist: strings(c.get('allowlist')),
    disabledRules: strings(c.get('disabledRules')),
    customPatterns: Array.isArray(c.get('customPatterns')) ? (c.get('customPatterns') as CustomPattern[]) : [],
    warnInUntitled: c.get<boolean>('warnInUntitled', false) === true,
  };
}
