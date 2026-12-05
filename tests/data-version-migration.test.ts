/** Bundled-data version marker: refresh stale strategies once, never downgrade. */
import { describe, it, expect, vi, afterAll } from 'vitest'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { app } from 'electron'

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zapret-data-version-'))
const appData = path.join(tmp, 'appdata')
vi.spyOn(app, 'getAppPath').mockImplementation(() => tmp)
vi.spyOn(app, 'getPath').mockImplementation((name: string) => {
  if (name === 'appData') return appData
  return tmp
})

import { ensureDataDirSeeded, getDataDir, readDataZapretVersion, writeDataZapretVersion } from '../src/main/paths'
import { getLocalZapretVersion } from '../src/main/strategy-updater'

const bundled = () => path.join(tmp, 'bundled-assets')
const data = () => getDataDir()

function resetDirs(): void {
  fs.rmSync(path.join(tmp, 'appdata'), { recursive: true, force: true })
  fs.rmSync(path.join(tmp, 'bundled-assets'), { recursive: true, force: true })
  for (const sub of ['bin', 'lists', 'utils', 'lua', 'strategies', 'service']) {
    fs.mkdirSync(path.join(bundled(), sub), { recursive: true })
  }
  fs.writeFileSync(path.join(bundled(), 'service', 'version.txt'), '2.0.0\n')
  fs.writeFileSync(path.join(bundled(), 'utils', 'targets.txt'), 'targets\n')
}

afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }))

describe('data version marker', () => {
  it('is written on the first seed and exposed as the local version', () => {
    resetDirs()
    ensureDataDirSeeded()
    expect(readDataZapretVersion()).toBe('2.0.0')
    expect(getLocalZapretVersion()).toBe('2.0.0')
  })

  it('refreshes modern bundled strategies when the bundled data is newer', () => {
    resetDirs()
    fs.mkdirSync(path.join(data(), 'strategies'), { recursive: true })
    fs.writeFileSync(path.join(data(), 'strategies', 'general.json'), JSON.stringify({ origin: 'bundled', args: ['--lua-init=@<LUA>/old.lua'] }))
    fs.writeFileSync(path.join(data(), 'strategies', 'custom.json'), JSON.stringify({ origin: 'imported', args: ['--lua-init=@<LUA>/old.lua'] }))
    fs.writeFileSync(path.join(bundled(), 'strategies', 'general.json'), JSON.stringify({ origin: 'bundled', args: ['--lua-init=@<LUA>/new.lua'] }))
    fs.writeFileSync(path.join(bundled(), 'strategies', 'custom.json'), JSON.stringify({ origin: 'bundled', args: ['--lua-init=@<LUA>/new.lua'] }))
    writeDataZapretVersion('1.10.4')

    ensureDataDirSeeded()

    expect(fs.readFileSync(path.join(data(), 'strategies', 'general.json'), 'utf8')).toContain('new.lua')
    expect(fs.readFileSync(path.join(data(), 'strategies', 'custom.json'), 'utf8')).toContain('old.lua')
    expect(readDataZapretVersion()).toBe('2.0.0')
  })

  it('keeps a newer data pack (GitHub update) instead of downgrading it', () => {
    resetDirs()
    fs.mkdirSync(path.join(data(), 'strategies'), { recursive: true })
    fs.writeFileSync(path.join(data(), 'strategies', 'general.json'), JSON.stringify({ origin: 'bundled', args: ['--lua-init=@<LUA>/github.lua'] }))
    fs.writeFileSync(path.join(bundled(), 'strategies', 'general.json'), JSON.stringify({ origin: 'bundled', args: ['--lua-init=@<LUA>/bundled.lua'] }))
    writeDataZapretVersion('2.0.1')

    ensureDataDirSeeded()

    expect(fs.readFileSync(path.join(data(), 'strategies', 'general.json'), 'utf8')).toContain('github.lua')
    expect(readDataZapretVersion()).toBe('2.0.1')
  })
})
