/**
 * Platform helpers: single place that knows which OS we run on.
 * Windows uses WinDivert and SCM; Linux uses NFQUEUE and nftables.
 * @module main/platform
 */

import { NFQWS2_BIN, NFQWS_BIN, WINWS2_EXE, WINWS_EXE } from '../shared/constants'

export type AppPlatform = 'win32' | 'linux' | 'other'

/** Current OS identifier (overrideable in tests via `TEST_PLATFORM`). */
export function getPlatform(): AppPlatform {
  const override = (process.env.TEST_PLATFORM ?? '').trim().toLowerCase()
  if (override === 'win32' || override === 'windows') return 'win32'
  if (override === 'linux') return 'linux'
  if (process.platform === 'win32') return 'win32'
  if (process.platform === 'linux') return 'linux'
  return 'other'
}

export function isWindows(): boolean {
  return getPlatform() === 'win32'
}

export function isLinux(): boolean {
  return getPlatform() === 'linux'
}

/** Engine binary name for the current platform and strategy generation. */
export function engineBinaryName(zapret2 = true): string {
  if (isLinux()) return zapret2 ? NFQWS2_BIN : NFQWS_BIN
  return zapret2 ? WINWS2_EXE : WINWS_EXE
}
