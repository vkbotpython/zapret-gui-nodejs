/**
 * Resolves filesystem locations for bundled assets and the writable data dir.
 *
 * Layout:
 * - dev:      `<repo>/bundled-assets`, `<repo>/.data` (writable clone)
 * - packaged: `<resources>/bundled-assets` (read-only), `%APPDATA%/zapret-gui/data`
 * @module main/paths
 */
import { app } from 'electron'
import path from 'node:path'
import fs from 'node:fs'
import { engineBinaryName, isLinux } from './platform'
import { ENGINE_VERSION_FILE, LINUX_ONLY_BIN_FILES, WINDOWS_ONLY_BIN_FILES } from '../shared/constants'
import { compareVersions } from '../shared/version'
import { usesZapret2 } from './strategy-parser'

/** Read-only directory shipped inside the installer. */
export function getBundledAssetsDir(): string {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'bundled-assets')
  }
  return path.join(app.getAppPath(), 'bundled-assets')
}

/** Writable per-user data directory: `%APPDATA%/zapret-gui/data`. */
export function getDataDir(): string {
  return path.join(app.getPath('appData'), 'zapret-gui', 'data')
}

/**
 * Marker of the Zapret data version installed in the writable data dir.
 * Written after a GitHub data update; compared against the bundled version
 * on startup so an app update can refresh stale strategies exactly once
 * (and a newer user update is never downgraded).
 */
export function getDataVersionPath(): string {
  return path.join(getDataDir(), 'version.txt')
}

/** Installed data version, or '' when the marker does not exist yet. */
export function readDataZapretVersion(): string {
  try {
    return fs.readFileSync(getDataVersionPath(), 'utf8').trim()
  } catch {
    return ''
  }
}

/** Persist the installed data version (atomic-ish, bounded, best-effort callers). */
export function writeDataZapretVersion(version: string): void {
  const clean = String(version).trim()
  if (!/^\d+(?:\.\d+)*[a-z0-9.\-]*$/i.test(clean)) return
  const file = getDataVersionPath()
  fs.mkdirSync(path.dirname(file), { recursive: true })
  const tmp = `${file}.tmp-${process.pid}-${Date.now().toString(36)}`
  fs.writeFileSync(tmp, `${clean}\n`, 'utf8')
  fs.renameSync(tmp, file)
}

export function getBinDir(): string {
  return path.join(getDataDir(), 'bin')
}

export function getListsDir(): string {
  return path.join(getDataDir(), 'lists')
}

export function getUtilsDir(): string {
  return path.join(getDataDir(), 'utils')
}

export function getStrategiesDir(): string {
  return path.join(getDataDir(), 'strategies')
}

export function getSettingsPath(): string {
  return path.join(app.getPath('appData'), 'zapret-gui', 'settings.json')
}

export function getAppLogPath(): string {
  return path.join(app.getPath('appData'), 'zapret-gui', 'app.log')
}

/** tg-proxy has its own file so session spam never rotates away app logs. */
export function getTgProxyLogPath(): string {
  return path.join(app.getPath('appData'), 'zapret-gui', 'tg-proxy.log')
}

function copyDirRecursive(src: string, dest: string, shouldCopy: (dest: string) => boolean): void {
  fs.mkdirSync(dest, { recursive: true })
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, entry.name)
    const d = path.join(dest, entry.name)
    if (entry.isDirectory()) copyDirRecursive(s, d, shouldCopy)
    else if (entry.isFile() && shouldCopy(d)) fs.copyFileSync(s, d)
  }
}

/** Origin of a stored strategy JSON (`imported`, `bundled`, or unknown). */
function strategyOrigin(file: string): string {
  try {
    const strategy = JSON.parse(fs.readFileSync(file, 'utf8')) as { origin?: unknown }
    return typeof strategy.origin === 'string' ? strategy.origin : ''
  } catch {
    return ''
  }
}

/** True for explicit user imports — never overwritten by seeding. */
function isImportedStrategy(file: string): boolean {
  return strategyOrigin(file) === 'imported'
}

/** Replace seeded Zapret 1 strategies, preserving explicit imports. */
function isLegacyBundledStrategy(file: string): boolean {
  if (isImportedStrategy(file)) return false
  try {
    const strategy = JSON.parse(fs.readFileSync(file, 'utf8'))
    return Array.isArray(strategy.args) && !usesZapret2(strategy.args)
  } catch {
    return false
  }
}

/**
 * Seed bundled assets, migrating the old bundled strategies to Zapret 2.
 * Missing files are restored and imported strategies are preserved. Also creates `*-user.txt`
 * stubs exactly like `service.bat :load_user_lists`.
 *
 * Exception: `utils/check_updates.enabled` is user config behind the
 * Updates toggle (deleting it means "auto-check off"), not a plain
 * bundled asset — it is seeded only on fresh installs and never
 * restored for existing installs, otherwise "off" would flip back
 * on at every restart.
 */
export function ensureDataDirSeeded(): void {
  const bundled = getBundledAssetsDir()
  const data = getDataDir()
  const flagPath = path.join(data, 'utils', 'check_updates.enabled')
  const keepFlagOff = fs.existsSync(data) && !fs.existsSync(flagPath)
  fs.mkdirSync(data, { recursive: true })
  if (fs.existsSync(bundled)) {
    const linux = isLinux()
    const foreignFiles = linux ? WINDOWS_ONLY_BIN_FILES : LINUX_ONLY_BIN_FILES
    const engine = engineBinaryName()
    const migratingEngine = fs.existsSync(path.join(bundled, 'bin', engine)) && !fs.existsSync(path.join(data, 'bin', engine))
    // Write the version before copying the new executable so a failed seed can be retried.
    const version = path.join(bundled, 'bin', ENGINE_VERSION_FILE)
    if (migratingEngine && fs.existsSync(version)) {
      fs.mkdirSync(path.join(data, 'bin'), { recursive: true })
      fs.copyFileSync(version, path.join(data, 'bin', ENGINE_VERSION_FILE))
    }
    // Bundled data changed (app update): refresh the seeded strategies too,
    // otherwise existing installs keep the old pack forever ("nothing applied").
    // A data version newer than the bundled one (GitHub update) is never downgraded.
    let bundledVersion = ''
    try {
      bundledVersion = fs.readFileSync(path.join(bundled, 'service', 'version.txt'), 'utf8').trim()
    } catch {
      bundledVersion = ''
    }
    const dataVersion = readDataZapretVersion()
    const refreshBundled = bundledVersion !== '' && (dataVersion === '' || compareVersions(bundledVersion, dataVersion) > 0)
    for (const sub of ['bin', 'lists', 'utils', 'lua', 'strategies']) {
      const src = path.join(bundled, sub)
      if (!fs.existsSync(src)) continue
      copyDirRecursive(src, path.join(data, sub), (to) => {
        if (sub === 'bin' && foreignFiles.some((name) => name.toLowerCase() === path.basename(to).toLowerCase())) return false
        if (!fs.existsSync(to)) return true
        if (sub !== 'strategies') return false
        if (isImportedStrategy(to)) return false
        // Zapret 1 packs are always migrated; modern packs only when the
        // bundled data is newer than what is installed.
        return isLegacyBundledStrategy(to) || refreshBundled
      })
    }
    if (refreshBundled) {
      try {
        writeDataZapretVersion(bundledVersion)
      } catch {
        /* best-effort: retried on the next launch */
      }
    }
  }
  if (isLinux()) {
    for (const name of LINUX_ONLY_BIN_FILES) {
      try {
        const engine = path.join(data, 'bin', name)
        if (fs.existsSync(engine)) fs.chmodSync(engine, 0o755)
      } catch {
        /* best-effort */
      }
    }
  }
  if (keepFlagOff) fs.rmSync(flagPath, { force: true })
  const lists = getListsDir()
  fs.mkdirSync(lists, { recursive: true })
  const stubs: Array<[string, string]> = [
    ['ipset-exclude-user.txt', '203.0.113.113/32\n'],
    ['list-general-user.txt', '# Never leave this file empty\ndomain.example.abc\n'],
    ['list-exclude-user.txt', 'domain.example.abc\n']
  ]
  for (const [name, content] of stubs) {
    const p = path.join(lists, name)
    if (!fs.existsSync(p)) fs.writeFileSync(p, content, 'utf8')
  }
  // ipset-all.txt must exist for mode detection (mirrors ipset_switch "none" state).
  const ipsetAll = path.join(lists, 'ipset-all.txt')
  if (!fs.existsSync(ipsetAll)) {
    fs.writeFileSync(ipsetAll, '203.0.113.113/32\n', 'utf8')
  }
}
