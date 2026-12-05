/**
 * Release-tag comparison shared by the updater and data seeding.
 * Handles Flowseal's `-rcN` prereleases (`2.0.0-rc2` < `2.0.0`) and
 * ordinary `X.Y.Z` tags with an optional leading `v`.
 * @module shared/version
 */

export const RELEASE_VERSION_PATTERN = /^v?(\d+(?:\.\d+)*)(?:-([a-z0-9.-]+))?$/i

/** Compare release tags. Returns 1 if a > b, -1 if a < b, 0 if equal/invalid. */
export function compareVersions(a: string, b: string): number {
  const aa = RELEASE_VERSION_PATTERN.exec(a.trim())
  const bb = RELEASE_VERSION_PATTERN.exec(b.trim())
  if (!aa || !bb) return 0
  const pa = aa[1].split('.').map(Number)
  const pb = bb[1].split('.').map(Number)
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0
    const y = pb[i] ?? 0
    if (x > y) return 1
    if (x < y) return -1
  }
  if (!aa[2] || !bb[2]) return Number(!aa[2]) - Number(!bb[2])
  return Math.sign(aa[2].localeCompare(bb[2], 'en', { numeric: true }))
}
