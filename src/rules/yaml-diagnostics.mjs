/**
 * Coordination for YAML files read by more than one built in rule.
 * The key is the scan's file list, so independent scans and direct reader
 * calls never suppress one another.
 */

const claims = new WeakMap();

/**
 * Claim the one YAML syntax or readability diagnostic for this file in this
 * scan. Returns false when another reader already reported it, or when the
 * context cannot report a diagnostic at all.
 * @param {object} ctx Rule context.
 * @returns {boolean}
 */
export function claimYamlDiagnostic(ctx) {
  if (typeof ctx.diagnostic !== 'function') return false;
  const scan = ctx.files;
  if ((typeof scan !== 'object' && typeof scan !== 'function') || scan === null) return true;
  let paths = claims.get(scan);
  if (paths === undefined) {
    paths = new Set();
    claims.set(scan, paths);
  }
  const key = String(ctx.path);
  if (paths.has(key)) return false;
  paths.add(key);
  return true;
}
