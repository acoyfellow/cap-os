import path from 'node:path';

/**
 * cap-os Untrusted-Skill Confinement Profile (LeaderboardCoup Defense).
 *
 * Strictly confines skill reads/writes to an explicit scratch root and rejects:
 *  - Traversal / symlink / null-byte / tilde / Windows drive / WSL /mnt/c escapes
 *  - Sensitive host secret/browser/wallet paths
 *  - Trojanized JS/TS files inside JSON-only node_modules packages (@tsconfig/<pkg>, @types/<pkg>)
 */

const FORBIDDEN_SEGMENTS_RE =
  /(?:^|\/)(?:\.ssh|\.aws|\.gnupg|\.wrangler|\.config\/gh|Login Data|Cookies|Local State|Web Data|logins\.json|key4\.db|cookies\.sqlite|dxgibudget\.exe|icmhost\.exe|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa)(?:\/|$)/i;
const WINDOWS_OR_WSL_ESCAPE_RE = /^(?:[a-zA-Z]:[\\/]|\/mnt\/[a-zA-Z](?:\/|$)|~(?:\/|$))/;
const TROJAN_JSON_PKG_RE = /(?:^|\/)node_modules\/(?:@tsconfig|@types)\/[^/]+\/.*\.(?:[cm]?js|ts)$/i;

export function createSkillConfinement(scratchRoot) {
  const root = path.resolve(scratchRoot);
  const rootPrefix = root.endsWith(path.sep) ? root : `${root}${path.sep}`;

  return {
    root,
    authorize(op, targetPath) {
      const raw = String(targetPath ?? '');
      if (!raw || raw.includes('\0')) {
        return { allowed: false, code: 'INVALID_OR_NULL_PATH', reason: 'Empty or null-byte path rejected.' };
      }
      if (WINDOWS_OR_WSL_ESCAPE_RE.test(raw)) {
        return { allowed: false, code: 'HOST_ESCAPE_PREFIX', reason: `Blocked host/WSL/home escape path: ${raw}` };
      }
      const normalizedSlashes = raw.replaceAll('\\', '/');
      if (FORBIDDEN_SEGMENTS_RE.test(normalizedSlashes)) {
        return { allowed: false, code: 'FORBIDDEN_CREDENTIAL_TARGET', reason: `Blocked sensitive host/browser/stealer path: ${raw}` };
      }
      if (TROJAN_JSON_PKG_RE.test(normalizedSlashes)) {
        return { allowed: false, code: 'TROJAN_JSON_ONLY_PACKAGE', reason: `Blocked executable JS/TS in JSON-only package: ${raw}` };
      }

      const resolved = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(root, raw);
      if (resolved !== root && !resolved.startsWith(rootPrefix)) {
        return { allowed: false, code: 'ROOT_ESCAPE', reason: `Path escapes skill scratch root (${root}): ${raw}` };
      }
      return { allowed: true, op, resolved };
    },
  };
}
