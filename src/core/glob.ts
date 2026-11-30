/**
 * Minimal glob support for the safe/unsafe location settings: `**`, `*`, `?`, `[abc]`, `[!abc]`
 * and `{a,b}`. Patterns are matched against '/'-separated paths.
 */
export function globToRegExp(glob: string, ignoreCase = false): RegExp {
  let re = '';
  let inGroup = false;
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === '*') {
      if (glob[i + 1] === '*') {
        if (glob[i + 2] === '/') {
          re += '(?:.*/)?'; // "**/" — zero or more directories
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (c === '?') {
      re += '[^/]';
    } else if (c === '[') {
      const end = glob.indexOf(']', i + 2);
      if (end === -1) {
        re += '\\[';
      } else {
        let cls = glob.slice(i + 1, end).replace(/\\/g, '\\\\');
        if (cls.startsWith('!')) {
          cls = `^${cls.slice(1)}`;
        }
        re += `[${cls}]`;
        i = end;
      }
    } else if (c === '{' && !inGroup) {
      inGroup = true;
      re += '(?:';
    } else if (c === '}' && inGroup) {
      inGroup = false;
      re += ')';
    } else if (c === ',' && inGroup) {
      re += '|';
    } else {
      re += c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  if (inGroup) {
    re += ')';
  }
  return new RegExp(`^${re}$`, ignoreCase ? 'i' : '');
}

export interface GlobTarget {
  /** Absolute path, '/'-separated. */
  path: string;
  /** Path relative to the workspace folder, if the file is inside one. */
  relativePath?: string;
}

/**
 * Pattern semantics (documented in the settings):
 * - no "/" (e.g. `*.pem`): matches the file name anywhere;
 * - starts with "/" : matches the absolute path;
 * - starts with a "**" segment followed by "/": matches anywhere (relative or absolute path);
 * - anything else: relative to the workspace folder.
 */
export function matchesAnyGlob(patterns: readonly string[], target: GlobTarget, ignoreCase = false): boolean {
  const abs = target.path.replace(/\\/g, '/');
  const rel = target.relativePath?.replace(/\\/g, '/');
  const name = abs.slice(abs.lastIndexOf('/') + 1);
  return patterns.some((raw) => {
    const pattern = raw.trim().replace(/\\/g, '/');
    if (!pattern) {
      return false;
    }
    const re = globToRegExp(pattern.replace(/\/$/, '/**'), ignoreCase);
    if (!pattern.includes('/')) {
      return re.test(name);
    }
    if (pattern.startsWith('/')) {
      return re.test(abs);
    }
    if (pattern.startsWith('**/')) {
      return re.test(abs) || (rel !== undefined && re.test(rel));
    }
    return rel !== undefined ? re.test(rel) : re.test(abs);
  });
}
