/**
 * Parser for zapret `.bat` strategy files.
 *
 * Mirrors the parsing logic of `service.bat :service_install`:
 * - finds the line invoking `winws.exe` or `winws2.exe`,
 * - joins `^` continuations,
 * - tokenizes respecting double quotes,
 * - rewrites `%BIN%`/`%~dp0bin\` → `<BIN>`, `%LISTS%` → `<LISTS>`, `%LUA%` → `<LUA>`,
 *   `%GameFilterTCP%` → `<GAME_TCP>`, `%GameFilterUDP%` → `<GAME_UDP>`
 *   placeholders (the GUI substitutes real paths / filter values at apply time).
 * @module main/strategy-parser
 */
import type { ParsedStrategy, Strategy, YoutubeWSMode } from '../shared/types'

const CHDIR_OPTION = /^"?--chdir(?:=|"?$)/i
const ZAPRET2_OPTION = /^"?--(?:lua-init|lua-desync|template|import|payload|blob|wf-(?:tcp|udp)-(?:in|out))=/i

/** The two engine generations use different command-line grammars. */
export function usesZapret2(args: string[]): boolean {
  return args.some((arg) => ZAPRET2_OPTION.test(arg) || CHDIR_OPTION.test(arg))
}

/**
 * Split a command line into tokens, honouring double quotes.
 * Quotes are kept on tokens that need them (paths with spaces/colon).
 */
export function tokenizeCommandLine(line: string): string[] {
  const tokens: string[] = []
  let cur = ''
  let inQuotes = false
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]
    if (ch === '"') {
      inQuotes = !inQuotes
      cur += ch
      continue
    }
    if (!inQuotes && (ch === ' ' || ch === '\t')) {
      if (cur.length > 0) {
        tokens.push(cur)
        cur = ''
      }
      continue
    }
    cur += ch
  }
  if (cur.length > 0) tokens.push(cur)
  return tokens
}

/** Replace bat variables with portable placeholders. */
export function substitutePlaceholders(token: string): string {
  let t = token
  // Strip stray batch caret escapes used for `!` in FAKE TLS AUTO (`^!`).
  t = t.replace(/\^!/g, '!')
  // %BIN%winws.exe prefix itself is dropped by the caller; handle remaining refs.
  t = t
    .replace(/%BIN%/gi, '<BIN>/')
    .replace(/%~dp0bin\\/gi, '<BIN>/')
    .replace(/%LISTS%/gi, '<LISTS>/')
    .replace(/%~dp0lists\\/gi, '<LISTS>/')
    .replace(/%LUA%/gi, '<LUA>/')
    .replace(/%~dp0lua\\/gi, '<LUA>/')
    .replace(/%~dp0/gi, '<ROOT>/')
    .replace(/%GameFilterTCP%/gi, '<GAME_TCP>')
    .replace(/%GameFilterUDP%/gi, '<GAME_UDP>')
    .replace(/%GameFilter%/gi, '<GAME>')
    // service.bat expands these into a whole argument group at install time.
    .replace(/%YoutubeWSOptions%/gi, '<YOUTUBE_WS_OPTIONS>')
    .replace(/%YoutubeWSProfile%/gi, '<YOUTUBE_WS_PROFILE>')
  // "%BIN%foo.bin" style quoted absolute paths referencing the install dir.
  t = t.replace(/"<ROOT>\//g, '"<ROOT>/')
  return t
}

/**
 * Extract winws.exe arguments from raw `.bat` content.
 * Returns tokens (with placeholders) and warnings.
 */
export function extractWinwsArgs(content: string): { args: string[]; warnings: string[] } {
  const warnings: string[] = []
  const lines = content.split(/\r?\n/)

  // 1. join caret continuations
  const joined: string[] = []
  let acc = ''
  for (const raw of lines) {
    const trimmedEnd = raw.replace(/\s+$/, '')
    if (trimmedEnd.endsWith('^')) {
      acc += trimmedEnd.slice(0, -1) + ' '
    } else {
      acc += raw
      joined.push(acc)
      acc = ''
    }
  }
  if (acc.trim()) joined.push(acc)

  // Skip comments and assignments that only mention the binary name.
  const invocation = /\bwinws2?\.exe"?(?=\s+(?:--|$)|$)/i
  const idx = joined.findIndex((line) => !/^\s*(?:::|@?rem\b|@?set\s)/i.test(line) && invocation.test(line))
  if (idx === -1) {
    return { args: [], warnings: ['winws.exe or winws2.exe invocation not found in .bat file'] }
  }

  // 3. take everything after `winws.exe"` (or winws.exe) on that line + following joined lines
  const first = joined[idx]
  const m = first.match(invocation)
  let tail = m ? first.slice(first.indexOf(m[0]) + m[0].length) : ''
  for (let i = idx + 1; i < joined.length; i++) {
    const l = joined[i].trim()
    if (!l || l.startsWith('::') || l.toLowerCase().startsWith('@echo') || l.toLowerCase().startsWith('rem ')) continue
    // stop at batch control flow
    if (/^(if |for |call |goto |exit|pause|set |cd |start |chcp)/i.test(l) && !l.includes('--')) break
    tail += ' ' + l
  }

  const rawTokens = tokenizeCommandLine(tail)
    .map((t) => t.trim())
    .filter((t) => t.length > 0 && t !== '^' && t !== '^^')

  if (rawTokens.length === 0) warnings.push('No arguments found after the engine executable')

  const args = rawTokens.map(substitutePlaceholders)
  return { args, warnings }
}

/** Detect native desync methods and Zapret 2 Lua functions. */
export function detectDesyncMethods(args: string[]): string[] {
  const found = new Set<string>()
  for (const a of args) {
    const lua = a.match(/^--lua-desync=([^: "']+)/i)
    if (lua) found.add(lua[1].toLowerCase())
    const mm = a.match(/--dpi-desync=([^ "']+)/)
    if (mm) {
      for (const part of mm[1].split(',')) {
        const name = part.trim().toLowerCase()
        if (name) found.add(name)
      }
    }
  }
  return [...found]
}

/** Build a short human description from detected methods (RU). */
export function describeStrategy(name: string, methods: string[], args: string[]): string {
  const parts: string[] = []
  const has = (...m: string[]): boolean => m.some((x) => methods.includes(x))
  if (has('multisplit')) parts.push('multisplit (фрагментация TLS)')
  if (has('multidisorder')) parts.push('multidisorder')
  if (has('fakedsplit')) parts.push('fakedsplit')
  if (has('hostfakesplit')) parts.push('hostfakesplit (Google)')
  if (has('syndata')) parts.push('syndata')
  if (has('wssize', 'wssize_compensate')) parts.push('wssize')
  const joined = args.join(' ')
  if (/--dpi-desync-fake-quic=|--lua-desync=fake:blob=quic_/.test(joined)) parts.push('fake QUIC')
  if (/(?:fake-tls-mod|tls_mod)=rnd/.test(joined)) parts.push('auto fake TLS (SNI www.google.com)')
  else if (/--dpi-desync-fake-tls=|--lua-desync=fake:blob=tls_/.test(joined)) parts.push('fake TLS')
  if (/filter-l7=(?:discord|stun)/.test(joined)) parts.push('фильтр Discord voice/STUN')
  if (/--filter-tcp=<GAME_TCP>/.test(joined)) parts.push('game-фильтр')
  if (name.toUpperCase().includes('EXP')) parts.push('экспериментальная')
  if (parts.length === 0) return 'Пользовательская стратегия'
  return parts.join(' + ')
}

/** Parse raw `.bat` content (pure — covered by unit tests). */
export function parseBatContent(content: string, fileName: string): ParsedStrategy {
  const id = fileName.replace(/\.bat$/i, '')
  const { args, warnings } = extractWinwsArgs(content)
  const methods = detectDesyncMethods(args)
  const strategy: Strategy = {
    id,
    name: id,
    fileName,
    description: describeStrategy(id, methods, args),
    args,
    rawArgs: args.join(' '),
    desyncMethods: methods,
    // Default origin; the import flow overrides it with 'imported'.
    origin: 'bundled'
  }
  return { strategy, warnings }
}

/** ClientHello actions per YouTube WS mode (mirrors service.bat). */
const YOUTUBE_WS_ACTIONS: Record<Exclude<YoutubeWSMode, 'disabled'>, string> = {
  'ws-fake':
    '--lua-desync=fake:blob=gz:tcp_seq=-10000:tcp_ack=-66000:ip_id=zero:repeats=5 --lua-desync=multidisorder:pos=1,midsld:ip_id=zero',
  'ws-disorder': '--lua-desync=multidisorder:pos=1,midsld-1:ip_id=zero',
  'ws-disorder2': '--lua-desync=multidisorder:pos=1,sld+2,midsld+2,endhost-3:ip_id=zero'
}

/**
 * Expand `%YoutubeWSOptions%` / `%YoutubeWSProfile%` exactly like service.bat.
 * Returns complete argv tokens (the placeholders stand for several args).
 * Pure.
 */
export function youtubeWsArgs(
  mode: YoutubeWSMode,
  luaDir: string
): { options: string[]; profile: string[] } {
  if (mode === 'disabled') return { options: [], profile: [] }
  const options = [
    '--wf-tcp-empty=1',
    '--ipcache-hostname=1',
    `--lua-init=@"${luaDir}/wssize-compensate.lua"`,
    `--lua-init=@"${luaDir}/wssize-retry.lua"`,
    ...(mode === 'ws-fake' ? ['--blob=gz:0x00000000'] : [])
  ]
  const profile = tokenizeCommandLine(
    '--name=GooglevideoWS --filter-tcp=443 --hostlist-domains=googlevideo.com --payload=all ' +
      '--in-range=-s1 --lua-desync=wssize_first_retry --lua-desync=wssize_compensate ' +
      '--in-range=x --lua-desync=wssize:wsize=1:scale=1 --payload=tls_client_hello ' +
      `${YOUTUBE_WS_ACTIONS[mode]} --new`
  )
  return { options, profile }
}

/**
 * Materialize placeholders into real CLI args for the current machine.
 * @param gameTcp e.g. `1024-65535` or `12`
 */
export function materializeArgs(
  args: string[],
  opts: {
    binDir: string
    listsDir: string
    luaDir?: string
    gameTcp: string
    gameUdp: string
    /** Current YouTube WS mode; upstream default is `ws-disorder`. */
    youtubeWsMode?: YoutubeWSMode
  }
): string[] {
  const yt = youtubeWsArgs(opts.youtubeWsMode ?? 'ws-disorder', opts.luaDir ?? '<LUA>')
  const materialized = args.flatMap((a) => {
    const bare = a.replace(/^"+|"+$/g, '').toLowerCase()
    if (bare === '<youtube_ws_options>' || bare === '%youtubewsoptions%') return yt.options
    if (bare === '<youtube_ws_profile>' || bare === '%youtubewsprofile%') return yt.profile
    return [
      a
        .split('<BIN>').join(opts.binDir)
        .split('<LISTS>').join(opts.listsDir)
        .split('<LUA>').join(opts.luaDir ?? '<LUA>')
        .split('<GAME_TCP>').join(opts.gameTcp)
        .split('<GAME_UDP>').join(opts.gameUdp)
        .split('<GAME>').join(opts.gameTcp)
        .split('<ROOT>').join(opts.binDir)
    ]
  })
  // The upstream blobs.lua resolves payloads relative to the engine directory.
  // A Windows service otherwise inherits System32, and Linux may inherit /.
  return usesZapret2(args) && !args.some((arg) => CHDIR_OPTION.test(arg))
    ? ['--chdir', ...materialized]
    : materialized
}

/** Quote an argument if it contains spaces/cmd-metachars and is not already quoted. */
export function quoteArg(arg: string): string {
  if (/^".*"$/.test(arg)) return arg
  // Strip control chars/newlines first: they would break `cmd /c` parsing
  // even inside quotes (command splitting / injection via imported .bat).
  const clean = arg.replace(/[\r\n]+/g, ' ').replace(/["]/g, '')
  if (/[\s&|<>()^%!`']/.test(clean) || clean !== arg) return `"${clean}"`
  return clean
}

/**
 * Materialize placeholders for a DIRECT `spawn(exe, args)` call (no shell).
 * Stored args keep their `.bat`/`cmd` double quotes
 * (e.g. `--ipset-exclude="<LISTS>/ipset-exclude.txt"`); passing them to
 * spawn verbatim would deliver literal `"` chars inside argv and winws
 * would fail with `cannot access ipset file '"C:\...'"`. Stripping them is
 * safe here because each array element is already exactly one argv entry —
 * no shell tokenizing to protect against.
 * Pure — covered by unit tests.
 */
export function materializeArgsForSpawn(
  args: string[],
  opts: Parameters<typeof materializeArgs>[1]
): string[] {
  return materializeArgs(args, opts).map((a) => a.replace(/"/g, ''))
}

/**
 * Extract `--hostlist*=` / `--ipset*=` file references from materialized
 * engine args (call AFTER placeholder substitution).
 * `--hostlist-domains=` (inline domains, not a file) and `--wf-*` are
 * ignored; values still containing `<...>` placeholders are skipped.
 * Pure — covered by unit tests.
 */
export function extractListFileRefs(args: string[]): string[] {
  const out: string[] = []
  for (const raw of args) {
    const a = String(raw).replace(/"/g, '').trim()
    const m = a.match(/^--(?:hostlist|hostlist-exclude|ipset|ipset-exclude)=(.+)$/i)
    if (!m) continue
    const v = (m[1] ?? '').trim()
    if (v === '' || v.includes('<') || v.includes('>')) continue
    if (!out.includes(v)) out.push(v)
  }
  return out
}

/**
 * Safe stub content for an auto-created list file: the engine fatally
 * rejects a MISSING ipset file (`failed to register ipset`, exit 1), while
 * an empty/missing hostlist is tolerated — but a missing file is never OK
 * to leave, so recreate it. Mirrors the first-run seeding stubs.
 * Pure — covered by unit tests.
 */
export function stubContentForListFile(name: string): string {
  if (pathBasename(name).toLowerCase().startsWith('ipset-')) return '203.0.113.113/32\n'
  return '# Never leave this file empty\ndomain.example.abc\n'
}

/** Basename without fs/path imports (keeps this module dependency-free). */
function pathBasename(p: string): string {
  return String(p).replace(/\\/g, '/').split('/').filter(Boolean).pop() ?? p
}
