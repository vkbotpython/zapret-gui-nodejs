/**
 * Built-in Telegram MTProto → WebSocket bridge proxy.
 *
 * TypeScript port of the Flowseal/tg-ws-proxy v1.12.0 WebSocket routes (MIT):
 * listens on `127.0.0.1:1443`, intercepts the 64-byte MTProto obfuscation
 * init packet, extracts the DC id and bridges the session over a TLS
 * WebSocket to the Telegram DC (`kws{dc}.web.telegram.org/apiws`),
 * with Cloudflare-proxy / direct-TCP fallback.
 *
 * Zero external dependencies — only `node:net`, `node:tls`,
 * `node:crypto` and `node:dgram` (mirrors upstream `RawWebSocket`, which is
 * also a hand-rolled TLS+WS client).
 *
 * Parity with upstream includes FakeTLS (`ee`-secrets with masking relay /
 * 301 redirect), PROXY-protocol v1, CF-proxy + CF-Worker fallbacks
 * (incl. `--no-secure` plain-:80 mode and bare `--dc-ip` no-direct mode),
 * pooled WS upstreams with domain-fronting (`sprinthost.ru` SNI) and
 * exponential-backoff refill.
 *
 * @module main/tg-proxy
 */
import crypto from 'node:crypto'
import dgram from 'node:dgram'
import { setMaxListeners } from 'node:events'
import net from 'node:net'
import tls from 'node:tls'
import { info, warn, err } from './logger'
import {
  TG_PROXY_DC_FALLBACK_IPS,
  TG_PROXY_DC_IPS,
  TG_PROXY_DC_TEST_IPS,
  TG_PROXY_DEFAULT_HOST,
  TG_PROXY_DEFAULT_PORT,
  TG_PROXY_WS_PATH,
  TG_PROXY_WS_PATH_TEST
} from '../shared/constants'
import type { TgProxyStats, TgProxyStatus } from '../shared/types'

// ---------------------------------------------------------------------------
// MTProto obfuscation constants (mirrors proxy/utils.py)
// ---------------------------------------------------------------------------

const HANDSHAKE_LEN = 64
const SKIP_LEN = 8
const PREKEY_LEN = 32
const IV_LEN = 16
const PROTO_TAG_POS = 56
const DC_IDX_POS = 60

const PROTO_TAG_ABRIDGED = Buffer.from([0xef, 0xef, 0xef, 0xef])
const PROTO_TAG_INTERMEDIATE = Buffer.from([0xee, 0xee, 0xee, 0xee])
const PROTO_TAG_SECURE = Buffer.from([0xdd, 0xdd, 0xdd, 0xdd])

const PROTO_ABRIDGED_INT = 0xefefefef
const PROTO_INTERMEDIATE_INT = 0xeeeeeeee
const PROTO_PADDED_INTERMEDIATE_INT = 0xdddddddd

const RESERVED_FIRST_BYTE = 0xef
const RESERVED_STARTS = new Set(['48454144', '504f5354', '47455420', 'eeeeeeee', 'dddddddd', '16030102'])
const RESERVED_CONTINUE = Buffer.from([0x00, 0x00, 0x00, 0x00])

const ZERO_64 = Buffer.alloc(64, 0)

const WS_FAIL_TIMEOUT_MS = 2000
const WS_CONNECT_TIMEOUT_MS = 5000
const CF_CONNECT_TIMEOUT_MS = 10000
const TCP_FALLBACK_TIMEOUT_MS = 10000
const WS_INIT_TIMEOUT_MS = 10000
const WS_CLOSE_TIMEOUT_MS = 2000
const CLIENT_INIT_TIMEOUT_MS = 10000
const IP_FAIL_COOLDOWN_MS = 3600 * 1000
const DC_FAIL_COOLDOWN_MS = 60 * 1000
const WS_POOL_MAX_AGE_MS = 120 * 1000
const WS_POOL_SIZE = 4
const WS_MAX_MESSAGE = 16 * 1024 * 1024

// ---------------------------------------------------------------------------
// Pure helpers (unit-tested)
// ---------------------------------------------------------------------------

/** Coerce an unknown value to a valid listen port (fallback 1443). Pure. */
export function normalizeTgPort(value: unknown): number {
  const n = typeof value === 'number' ? Math.floor(value) : Number.parseInt(String(value ?? ''), 10)
  return Number.isFinite(n) && n >= 1 && n <= 65535 ? n : TG_PROXY_DEFAULT_PORT
}

/** Generate a fresh 32-hex MTProto proxy secret. Pure (random). */
export function generateTgSecret(): string {
  return crypto.randomBytes(16).toString('hex')
}

/** Validate a `tg://proxy` secret (32 hex chars). Pure. */
export function isValidTgSecret(secret: string): boolean {
  return /^[0-9a-f]{32}$/.test(secret.trim().toLowerCase())
}

/**
 * Validate a DNS hostname for proxy settings (letters/digits/hyphens/dots).
 * Pure.
 */
export function isValidDomain(domain: string): boolean {
  if (!domain || domain.length > 253 || domain.startsWith('.') || domain.endsWith('.')) return false
  const labels = domain.split('.')
  if (labels.length < 2) return false
  for (const label of labels) {
    if (!label || label.length > 63 || label.startsWith('-') || label.endsWith('-')) return false
    if (!/^[A-Za-z0-9-]+$/.test(label)) return false
  }
  const tld = labels[labels.length - 1]
  return tld.length >= 2 && /[A-Za-z]/.test(tld)
}

/** Coerce a listen-address value (`--host`). Pure. */
export function normalizeTgHost(value: unknown, fallback: string): string {
  const s = typeof value === 'string' ? value.trim() : ''
  if (s.length === 0 || s.length > 253 || /[\s\x00-\x1f\x7f]/.test(s)) return fallback
  return s
}

/** Split free-form domain input (spaces/commas/semicolons/newlines). Pure. */
export function parseDomainList(value: unknown): string[] {
  const parts: string[] = []
  const push = (s: string): void => {
    for (const item of s.replace(/[,;\n\r\t]+/g, ' ').split(' ')) {
      const t = item.trim()
      if (t !== '') parts.push(t)
    }
  }
  if (typeof value === 'string') push(value)
  else if (Array.isArray(value)) {
    for (const entry of value) {
      if (typeof entry === 'string') push(entry)
    }
  }
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of parts) {
    const key = item.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(item)
  }
  return out
}

/** Keep only valid, deduplicated `DC:IP` entries (last wins per DC). Pure. */
export function normalizeDcIpEntries(value: unknown): string[] {
  const merged: Record<number, string> = {}
  const order: number[] = []
  for (const entry of parseDomainList(value)) {
    try {
      const parsed = parseDcIpList([entry])
      for (const [dcStr, ip] of Object.entries(parsed)) {
        const dc = Number(dcStr)
        if (!order.includes(dc)) order.push(dc)
        merged[dc] = ip
      }
    } catch {
      /* drop malformed entries */
    }
  }
  return order.map((dc) => `${dc}:${merged[dc]}`)
}

/** Keep only valid domains from free-form input. Pure. */
export function normalizeDomainEntries(value: unknown): string[] {
  return parseDomainList(value).filter(isValidDomain)
}

/** Optional domain setting: '' or a valid domain (lowercased). Pure. */
export function normalizeOptionalDomain(value: unknown): string {
  const s = typeof value === 'string' ? value.trim().toLowerCase() : ''
  return s !== '' && isValidDomain(s) ? s : ''
}

/** `tg://proxy` connect link for the tray/dashboard. Pure. */
export function buildTgLink(host: string, port: number, secret: string, fakeTlsDomain = ''): string {
  const domain = fakeTlsDomain.trim().toLowerCase()
  if (domain !== '') {
    // FakeTLS (`ee`) secret: base secret + hex-encoded masking domain.
    return `tg://proxy?server=${host}&port=${port}&secret=ee${secret}${Buffer.from(domain, 'ascii').toString('hex')}`
  }
  return `tg://proxy?server=${host}&port=${port}&secret=dd${secret}`
}

/**
 * Parse a PROXY protocol v1 header line (`PROXY TCP4 1.2.3.4 5.6.7.8 123 456`).
 * Returns a `ip:port` label for logs, or null when the line is not a valid
 * header (caller then treats the bytes as a regular handshake). Pure.
 */
export function parseProxyV1Line(line: string): string | null {
  const text = line.trim()
  if (!text.startsWith('PROXY ')) return null
  const parts = text.split(/\s+/)
  if (parts.length < 6) return null
  const proto = parts[1].toUpperCase()
  if (proto !== 'TCP4' && proto !== 'TCP6') return null
  const srcIp = parts[2]
  const srcPort = Number.parseInt(parts[4], 10)
  if (srcIp.length === 0 || srcIp.length > 64 || !Number.isFinite(srcPort)) return null
  return `${srcIp}:${srcPort}`
}

/** CF-Worker upstream path (`/apiws?dst=<ip>&dc=<n>`). Pure. */
export function buildCfWorkerPath(dst: string, dc: number): string {
  return `/apiws?${new URLSearchParams({ dst, dc: String(dc) }).toString()}`
}

/**
 * LAN IP for `tg://proxy` links when listening on `0.0.0.0`
 * (mirrors `get_link_host`: UDP dial to 8.8.8.8 reveals the outbound IP).
 * Falls back to `127.0.0.1` when the probe fails. Pure-ish (socket probe).
 */
export function getLinkHost(host: string): string {
  if (host !== '0.0.0.0') return host
  try {
    // UDP connect() only sets the default remote — no packets are sent.
    // dgram connect() is sync when called without callback in Node >=12.
    const probe = dgram.createSocket('udp4')
    try {
      probe.connect(80, '8.8.8.8')
      const local = probe.address()
      const addr = typeof local === 'object' && local !== null ? (local as net.AddressInfo).address : ''
      if (addr && addr !== '0.0.0.0') return addr
    } catch {
      /* ignore */
    } finally {
      try {
        probe.close()
      } catch {
        /* ignore */
      }
    }
  } catch {
    /* ignore */
  }
  return '127.0.0.1'
}

/**
 * Censor user domains in log lines (mirrors `DomainCensorFilter`):
 * keeps `*.telegram.org` readable, masks every other label but the TLD.
 * Pure.
 */
export function censorDomains(text: string): string {
  return text.replace(
    /(?<![\w-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?![\w-])/g,
    (domain) => {
      const normalized = domain.toLowerCase().replace(/\.+$/, '')
      if (normalized === 'telegram.org' || normalized.endsWith('.telegram.org') || normalized.endsWith('.log')) {
        return domain
      }
      const parts = domain.split('.')
      if (parts.length < 2) return domain
      return parts
        .map((part, i) => (i === parts.length - 1 ? part : part.slice(0, Math.floor(part.length / 2)) + '*'.repeat(part.length - Math.floor(part.length / 2))))
        .join('.')
    }
  )
}

/** Fisher–Yates shuffle (copy) for worker-domain rotation. Pure. */
export function shuffled<T>(items: T[]): T[] {
  const arr = [...items]
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1))
    const tmp = arr[i]
    arr[i] = arr[j]
    arr[j] = tmp
  }
  return arr
}

/**
 * WebSocket relay domains for a DC, media connections prefer the `-1`
 * host first (mirrors `ws_domains()`). Pure.
 */
export function wsDomains(dc: number, isMedia: boolean): string[] {
  const d = dc === 203 ? 2 : dc
  return isMedia
    ? [`kws${d}-1.web.telegram.org`, `kws${d}.web.telegram.org`]
    : [`kws${d}.web.telegram.org`, `kws${d}-1.web.telegram.org`]
}

/**
 * Parse `--dc-ip`-style `DC:IP` entries into a redirect table.
 * @throws on the first malformed entry. Pure.
 */
export function parseDcIpList(entries: string[]): Record<number, string> {
  const out: Record<number, string> = {}
  for (const entry of entries) {
    const sep = entry.indexOf(':')
    if (sep < 0) throw new Error(`Invalid DC:IP format ${JSON.stringify(entry)}, expected DC:IP`)
    const dc = Number.parseInt(entry.slice(0, sep), 10)
    const ip = entry.slice(sep + 1)
    if (!Number.isInteger(dc) || !net.isIPv4(ip)) {
      throw new Error(`Invalid DC:IP ${JSON.stringify(entry)}`)
    }
    out[dc] = ip
  }
  return out
}

/** Human-readable byte counter (`1.5MB`). Pure. */
export function humanBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'] as const
  let v = n
  for (const u of units) {
    if (Math.abs(v) < 1024 || u === 'TB') return `${v.toFixed(1)}${u}`
    v /= 1024
  }
  return `${v.toFixed(1)}TB`
}

// ---------------------------------------------------------------------------
// AES-CTR (mirrors proxy/_aes.py — Node has it built in)
// ---------------------------------------------------------------------------

/** Stateful AES-256-CTR keystream (CTR encrypt == decrypt). */
export class AesCtr {
  private cipher: crypto.Cipher

  constructor(key: Buffer, iv: Buffer) {
    if (key.length !== 32) throw new Error(`AES-CTR key must be 32 bytes, got ${key.length}`)
    if (iv.length !== 16) throw new Error(`AES-CTR IV must be 16 bytes, got ${iv.length}`)
    this.cipher = crypto.createCipheriv('aes-256-ctr', key, iv)
  }

  update(data: Buffer): Buffer {
    if (data.length === 0) return Buffer.alloc(0)
    return this.cipher.update(data)
  }
}

// ---------------------------------------------------------------------------
// MTProto handshake (mirrors _try_handshake / _generate_relay_init)
// ---------------------------------------------------------------------------

export interface MtHandshake {
  dcId: number
  isMedia: boolean
  protoTag: Buffer
  /** handshake[8:56] — feeds the client crypto context. */
  prekeyIv: Buffer
}

/**
 * Decrypt a 64-byte obfuscated init packet and extract DC/proto.
 * Returns null on wrong secret or unknown protocol tag. Pure.
 */
export function tryHandshake(handshake: Buffer, secret: Buffer): MtHandshake | null {
  if (handshake.length !== HANDSHAKE_LEN || secret.length !== 16) return null
  const prekeyIv = Buffer.from(handshake.subarray(SKIP_LEN, SKIP_LEN + PREKEY_LEN + IV_LEN))
  const decKey = crypto.createHash('sha256').update(Buffer.concat([prekeyIv.subarray(0, PREKEY_LEN), secret])).digest()
  const dec = new AesCtr(decKey, Buffer.from(prekeyIv.subarray(PREKEY_LEN)))
  const decrypted = dec.update(Buffer.from(handshake))
  const protoTag = Buffer.from(decrypted.subarray(PROTO_TAG_POS, PROTO_TAG_POS + 4))
  if (!protoTag.equals(PROTO_TAG_ABRIDGED) && !protoTag.equals(PROTO_TAG_INTERMEDIATE) && !protoTag.equals(PROTO_TAG_SECURE)) {
    return null
  }
  const dcIdx = decrypted.readInt16LE(DC_IDX_POS)
  return { dcId: Math.abs(dcIdx), isMedia: dcIdx < 0, protoTag, prekeyIv }
}

/**
 * Forge a fresh upstream obfuscation init for the same proto/DC
 * (standard obfuscation, no secret hash). Pure (random).
 */
export function generateRelayInit(protoTag: Buffer, dcIdx: number): Buffer {
  let rnd: Buffer
  for (;;) {
    rnd = crypto.randomBytes(HANDSHAKE_LEN)
    if (rnd[0] === RESERVED_FIRST_BYTE) continue
    if (RESERVED_STARTS.has(rnd.subarray(0, 4).toString('hex'))) continue
    if (Buffer.from(rnd.subarray(4, 8)).equals(RESERVED_CONTINUE)) continue
    break
  }
  const enc = new AesCtr(Buffer.from(rnd.subarray(SKIP_LEN, SKIP_LEN + PREKEY_LEN)), Buffer.from(rnd.subarray(SKIP_LEN + PREKEY_LEN, SKIP_LEN + PREKEY_LEN + IV_LEN)))
  const encryptedFull = enc.update(Buffer.from(rnd))
  const tailPlain = Buffer.concat([Buffer.from(protoTag), Buffer.alloc(2), crypto.randomBytes(2)])
  tailPlain.writeInt16LE(dcIdx, 4)
  const out = Buffer.from(rnd)
  for (let i = 0; i < 8; i++) {
    const keystream = encryptedFull[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i]
    out[PROTO_TAG_POS + i] = tailPlain[i] ^ keystream
  }
  return out
}

/** Four re-encryption streams client↔proxy↔telegram (mirrors CryptoCtx). */
export class CryptoCtx {
  constructor(
    public readonly cltDec: AesCtr,
    public readonly cltEnc: AesCtr,
    public readonly tgEnc: AesCtr,
    public readonly tgDec: AesCtr
  ) {}
}

/** Derive the four crypto streams from the client init + relay init. Pure. */
export function buildCryptoCtx(clientPrekeyIv: Buffer, secret: Buffer, relayInit: Buffer): CryptoCtx {
  const cltDecPrekey = Buffer.from(clientPrekeyIv.subarray(0, PREKEY_LEN))
  const cltDecIv = Buffer.from(clientPrekeyIv.subarray(PREKEY_LEN))
  const cltDecKey = crypto.createHash('sha256').update(Buffer.concat([cltDecPrekey, secret])).digest()
  const cltEncPrekeyIv = Buffer.from(clientPrekeyIv).reverse()
  const cltEncKey = crypto.createHash('sha256').update(Buffer.concat([cltEncPrekeyIv.subarray(0, PREKEY_LEN), secret])).digest()
  const cltEncIv = Buffer.from(cltEncPrekeyIv.subarray(PREKEY_LEN))
  const cltDec = new AesCtr(cltDecKey, cltDecIv)
  const cltEnc = new AesCtr(cltEncKey, cltEncIv)
  // Fast-forward the client decryptor past the 64-byte init packet.
  cltDec.update(Buffer.from(ZERO_64))

  const relayEncKey = Buffer.from(relayInit.subarray(SKIP_LEN, SKIP_LEN + PREKEY_LEN))
  const relayEncIv = Buffer.from(relayInit.subarray(SKIP_LEN + PREKEY_LEN, SKIP_LEN + PREKEY_LEN + IV_LEN))
  const relayDecPrekeyIv = Buffer.from(relayInit.subarray(SKIP_LEN, SKIP_LEN + PREKEY_LEN + IV_LEN)).reverse()
  const tgEnc = new AesCtr(relayEncKey, relayEncIv)
  const tgDec = new AesCtr(Buffer.from(relayDecPrekeyIv.subarray(0, 32)), Buffer.from(relayDecPrekeyIv.subarray(32)))
  tgEnc.update(Buffer.from(ZERO_64))
  return new CryptoCtx(cltDec, cltEnc, tgEnc, tgDec)
}

// ---------------------------------------------------------------------------
// MsgSplitter — split the TCP stream into MTProto packets → one WS frame each
// ---------------------------------------------------------------------------

/**
 * Splits relay-side ciphertext into transport packets using the already
 * decrypted plaintext for framing (mirrors upstream `MsgSplitter`; buffered
 * across chunk boundaries so packets split across TCP segments survive).
 *
 * The plaintext comes from the bridge (`cltDec`) — the splitter itself no
 * longer runs a duplicate AES-CTR stream.
 */
export class MsgSplitter {
  private proto: number
  private cipherBuf: Buffer = Buffer.alloc(0)
  private plainBuf: Buffer = Buffer.alloc(0)
  private disabled = false

  constructor(protoInt: number) {
    this.proto = protoInt
  }

  split(chunk: Buffer, plain: Buffer): Buffer[] {
    if (chunk.length === 0) return []
    if (this.disabled) return [chunk]
    // CTR preserves length — a mismatch means caller error; fall back to
    // passthrough rather than corrupting frame boundaries.
    if (plain.length !== chunk.length) {
      this.disabled = true
      return [chunk]
    }
    this.cipherBuf = Buffer.concat([this.cipherBuf, chunk])
    this.plainBuf = Buffer.concat([this.plainBuf, plain])
    const parts: Buffer[] = []
    let offset = 0
    const total = this.cipherBuf.length
    for (;;) {
      const packetLen = this.nextPacketLen(offset, total - offset)
      if (packetLen === null) break
      if (packetLen <= 0) {
        parts.push(offset === 0 ? this.cipherBuf : Buffer.from(this.cipherBuf.subarray(offset)))
        offset = total
        this.disabled = true
        break
      }
      if (offset === 0 && packetLen === total) {
        parts.push(this.cipherBuf)
      } else {
        parts.push(Buffer.from(this.cipherBuf.subarray(offset, offset + packetLen)))
      }
      offset += packetLen
    }
    if (offset > 0) {
      this.cipherBuf = Buffer.from(this.cipherBuf.subarray(offset))
      this.plainBuf = Buffer.from(this.plainBuf.subarray(offset))
    }
    return parts
  }

  flush(): Buffer[] {
    if (this.cipherBuf.length === 0) return []
    const tail = Buffer.from(this.cipherBuf)
    this.cipherBuf = Buffer.alloc(0)
    this.plainBuf = Buffer.alloc(0)
    return [tail]
  }

  private nextPacketLen(offset: number, avail: number): number | null {
    if (avail <= 0) return null
    if (this.proto === PROTO_ABRIDGED_INT) return this.nextAbridgedLen(offset, avail)
    if (this.proto === PROTO_INTERMEDIATE_INT || this.proto === PROTO_PADDED_INTERMEDIATE_INT) {
      return this.nextIntermediateLen(offset, avail)
    }
    return 0
  }

  private nextAbridgedLen(offset: number, avail: number): number | null {
    const first = this.plainBuf[offset]
    let payloadLen: number
    let headerLen: number
    if (first === 0x7f || first === 0xff) {
      if (avail < 4) return null
      payloadLen = this.plainBuf.readUIntLE(offset + 1, 3) * 4
      headerLen = 4
    } else {
      payloadLen = (first & 0x7f) * 4
      headerLen = 1
    }
    if (payloadLen <= 0) return 0
    const packetLen = headerLen + payloadLen
    if (avail < packetLen) return null
    return packetLen
  }

  private nextIntermediateLen(offset: number, avail: number): number | null {
    if (avail < 4) return null
    const payloadLen = this.plainBuf.readUInt32LE(offset) & 0x7fffffff
    if (payloadLen <= 0) return 0
    const packetLen = 4 + payloadLen
    if (avail < packetLen) return null
    return packetLen
  }
}

// ---------------------------------------------------------------------------
// Raw TLS WebSocket client (mirrors proxy/raw_websocket.py)
// ---------------------------------------------------------------------------

export class WsHandshakeError extends Error {
  constructor(
    public readonly statusCode: number,
    public readonly statusLine: string,
    public readonly headers: Record<string, string> = {},
    public readonly location?: string
  ) {
    super(`HTTP ${statusCode}: ${statusLine}`)
    this.name = 'WsHandshakeError'
  }

  get isRedirect(): boolean {
    return this.statusCode === 301 || this.statusCode === 302 || this.statusCode === 303 || this.statusCode === 307 || this.statusCode === 308
  }
}

export class WsConnectTimeout extends Error {
  constructor(msg = 'WS connect timed out') {
    super(msg)
    this.name = 'WsConnectTimeout'
  }
}

/**
 * Endpoint error that the native client must receive, not just EOF
 * (mirrors upstream `_MTProtoTransportError` in `cf_h2.py` v1.11.1).
 * Without delivering the `-code`, Telegram stalls instead of retrying
 * and media loading never resumes.
 */
export class MtprotoTransportError extends Error {
  constructor(
    public readonly code: number,
    public readonly source: string
  ) {
    super(`${code} (${source})`)
    this.name = 'MtprotoTransportError'
  }
}

/** HTTP statuses that map to MTProto transport errors (upstream: 403/404/429/444). Pure. */
const TRANSPORT_HTTP_STATUSES = new Set([403, 404, 429, 444])

export function isTransportHttpStatus(status: number): boolean {
  return TRANSPORT_HTTP_STATUSES.has(status)
}

/** Extract `-status` from a WS handshake failure, or null. Pure. */
export function transportCodeFromHandshake(e: unknown): number | null {
  if (e instanceof WsHandshakeError && TRANSPORT_HTTP_STATUSES.has(e.statusCode)) {
    return -e.statusCode
  }
  return null
}

/**
 * Frame a raw MTProto body for the native client (mirrors `_encode_reply`).
 * Abridged: 1- or 4-byte length prefix; intermediate/padded: 4-byte LE
 * length + body (+ random 0-3 pad bytes for `padded-intermediate`). Pure.
 */
export function encodeReply(body: Buffer, protoTag: Buffer): Buffer {
  if (body.length === 0 || body.length % 4 !== 0) {
    throw new Error(`invalid MTProto response length: ${body.length}`)
  }
  if (protoTag.equals(PROTO_TAG_ABRIDGED)) {
    const words = body.length / 4
    if (words < 0x7f) return Buffer.concat([Buffer.from([words]), body])
    const head = Buffer.alloc(4)
    head[0] = 0x7f
    head.writeUIntLE(words, 1, 3)
    return Buffer.concat([head, body])
  }
  if (!protoTag.equals(PROTO_TAG_INTERMEDIATE) && !protoTag.equals(PROTO_TAG_SECURE)) {
    throw new Error('unknown proto tag for reply framing')
  }
  const padding = protoTag.equals(PROTO_TAG_SECURE) ? crypto.randomBytes(crypto.randomInt(0, 4)) : Buffer.alloc(0)
  const head = Buffer.alloc(4)
  head.writeUInt32LE(body.length + padding.length, 0)
  return Buffer.concat([head, body, padding])
}

/** Encode a transport error (`-403/-404/...`) for the native client. Pure. */
export function encodeTransportError(code: number, protoTag: Buffer): Buffer {
  if (!Number.isInteger(code) || code >= 0) throw new Error(`transport error code must be negative, got ${code}`)
  const body = Buffer.alloc(4)
  body.writeInt32LE(code, 0)
  return encodeReply(body, protoTag)
}

/** WS masking (mirrors `_xor_mask`): 32-bit fast path for large frames. Pure. */
export function xorMask(data: Buffer, mask: Buffer): Buffer {
  const n = data.length
  if (n === 0) return Buffer.alloc(0)
  const out = Buffer.allocUnsafe(n)
  if (n >= 512 && mask.length >= 4) {
    const maskWord = mask.readUInt32LE(0)
    const end = n & ~3
    let i = 0
    for (; i < end; i += 4) {
      out.writeUInt32LE((data.readUInt32LE(i) ^ maskWord) >>> 0, i)
    }
    for (; i < n; i++) out[i] = data[i] ^ mask[i & 3]
    return out
  }
  for (let i = 0; i < n; i++) out[i] = data[i] ^ mask[i & 3]
  return out
}

export function buildWsFrame(opcode: number, data: Buffer, mask: boolean): Buffer {
  const len = data.length
  const first = 0x80 | opcode
  let header: Buffer
  if (len < 126) header = Buffer.from([first, (mask ? 0x80 : 0) | len])
  else if (len < 65536) {
    header = Buffer.alloc(4)
    header[0] = first
    header[1] = (mask ? 0x80 : 0) | 126
    header.writeUInt16BE(len, 2)
  } else {
    header = Buffer.alloc(10)
    header[0] = first
    header[1] = (mask ? 0x80 : 0) | 127
    header.writeBigUInt64BE(BigInt(len), 2)
  }
  if (!mask) return Buffer.concat([header, data])
  const maskKey = crypto.randomBytes(4)
  return Buffer.concat([header, maskKey, xorMask(data, maskKey)])
}

interface PendingRead {
  n: number
  resolve: (data: Buffer) => void
  reject: (e: Error) => void
  timer: NodeJS.Timeout
}

/**
 * Minimal WebSocket (binary) client speaking to Telegram DCs and CF relays.
 */
export class RawWebSocket {
  static readonly OP_CONT = 0x0
  static readonly OP_BINARY = 0x2
  static readonly OP_CLOSE = 0x8
  static readonly OP_PING = 0x9
  static readonly OP_PONG = 0xa

  private buf: Buffer = Buffer.alloc(0)
  private waiters: PendingRead[] = []
  private frag: Buffer[] = []
  private fragLen = 0
  closed = false

  private constructor(private readonly socket: net.Socket, extra: Buffer) {
    if (extra.length > 0) this.buf = Buffer.from(extra)
    socket.on('data', (d: Buffer) => {
      this.buf = Buffer.concat([this.buf, d])
      this.pump()
      if (this.waiters.length === 0) socket.pause()
    })
    socket.once('close', () => this.failAll(new Error('socket closed')))
    socket.on('error', () => this.destroy())
    if (extra.length === 0) socket.resume()
  }

  static async connect(
    host: string,
    domain: string,
    timeoutMs = WS_CONNECT_TIMEOUT_MS,
    wsPath = TG_PROXY_WS_PATH,
    sni?: string,
    highWaterMark?: number,
    secure = true,
    signal?: AbortSignal
  ): Promise<RawWebSocket> {
    const deadline = performance.now() + timeoutMs
    const remaining = (): number => deadline - performance.now()
    const plain = await connectTcp(host, secure ? 443 : 80, Math.min(remaining(), 10000), highWaterMark, signal)
    let socket = plain
    try {
      if (secure) {
        // Fronting verifies the chain with a certificate for Telegram's host.
        socket = tls.connect({
          socket: plain,
          servername: sni ?? domain,
          rejectUnauthorized: true,
          ...(sni !== undefined ? { checkServerIdentity: () => undefined } : {})
        })
        await waitForSocketConnect(socket, 'secureConnect', remaining(), signal)
      }
      const wsKey = crypto.randomBytes(16).toString('base64')
      const req =
        `GET ${wsPath} HTTP/1.1\r\n` +
        `Host: ${domain}\r\n` +
        'Upgrade: websocket\r\n' +
        'Connection: Upgrade\r\n' +
        `Sec-WebSocket-Key: ${wsKey}\r\n` +
        'Sec-WebSocket-Version: 13\r\n' +
        'Sec-WebSocket-Protocol: binary\r\n' +
        '\r\n'
      const { head, extra } = await readHttpHead(socket, req, remaining(), signal)
      signal?.throwIfAborted()
      const [first = 'empty response', ...lines] = head.split(/\r?\n/).filter(Boolean)
      const statusCode = Number.parseInt(first.split(' ')[1], 10)
      if (statusCode === 101) return new RawWebSocket(socket, extra)
      const headers: Record<string, string> = {}
      for (const line of lines) {
        const sep = line.indexOf(':')
        if (sep > 0) headers[line.slice(0, sep).trim().toLowerCase()] = line.slice(sep + 1).trim()
      }
      throw new WsHandshakeError(Number.isFinite(statusCode) ? statusCode : 0, first, headers, headers.location)
    } catch (e) {
      socket.destroy()
      plain.destroy()
      throw e
    }
  }

  async sendInit(data: Buffer, signal?: AbortSignal): Promise<void> {
    const timeout = setTimeout(() => this.destroy(), WS_INIT_TIMEOUT_MS)
    timeout.unref()
    const abort = (): void => this.destroy()
    signal?.addEventListener('abort', abort, { once: true })
    try {
      signal?.throwIfAborted()
      await this.send(data)
      signal?.throwIfAborted()
    } catch (e) {
      this.destroy()
      throw e
    } finally {
      clearTimeout(timeout)
      signal?.removeEventListener('abort', abort)
    }
  }

  async send(data: Buffer): Promise<void> {
    if (this.closed) throw new Error('WebSocket closed')
    await this.writeBuf(buildWsFrame(RawWebSocket.OP_BINARY, data, true))
  }

  async sendBatch(parts: Buffer[]): Promise<void> {
    if (this.closed) throw new Error('WebSocket closed')
    await this.writeBuf(Buffer.concat(parts.map((p) => buildWsFrame(RawWebSocket.OP_BINARY, p, true))))
  }

  /** Next binary message, or null on upstream close. */
  async recv(): Promise<Buffer | null> {
    while (!this.closed || this.buf.length > 0) {
      const hdr = await this.readExactly(2)
      const fin = (hdr[0] & 0x80) !== 0
      const opcode = hdr[0] & 0x0f
      let length = hdr[1] & 0x7f
      const masked = (hdr[1] & 0x80) !== 0
      if (length === 126) length = this.readU16(await this.readExactly(2))
      else if (length === 127) {
        const big = (await this.readExactly(8)).readBigUInt64BE(0)
        if (big > BigInt(WS_MAX_MESSAGE)) throw new Error(`WS frame too large: ${big}`)
        length = Number(big)
      }
      if (length > WS_MAX_MESSAGE) throw new Error(`WS frame too large: ${length} bytes`)
      const maskKey = masked ? await this.readExactly(4) : null
      let payload = length > 0 ? await this.readExactly(length) : Buffer.alloc(0)
      if (maskKey) payload = xorMask(payload, maskKey)

      if (opcode === RawWebSocket.OP_CLOSE) {
        await this.close(payload.subarray(0, 2))
        return null
      }
      if (opcode === RawWebSocket.OP_PING) {
        try {
          await this.writeBuf(buildWsFrame(RawWebSocket.OP_PONG, payload, true))
        } catch {
          /* ignore */
        }
        continue
      }
      if (opcode === RawWebSocket.OP_PONG) continue
      if (opcode === RawWebSocket.OP_CONT || opcode === 0x1 || opcode === RawWebSocket.OP_BINARY) {
        if (fin && this.frag.length === 0) return payload
        this.frag.push(payload)
        this.fragLen += payload.length
        if (this.fragLen > WS_MAX_MESSAGE) throw new Error(`WS message too large: ${this.fragLen} bytes`)
        if (!fin) continue
        const message = Buffer.concat(this.frag)
        this.frag = []
        this.fragLen = 0
        return message
      }
      // Unknown opcode — skip.
    }
    return null
  }

  async close(payload: Buffer = Buffer.alloc(0)): Promise<void> {
    if (this.closed) return
    this.closed = true
    const timeout = setTimeout(() => this.destroy(), WS_CLOSE_TIMEOUT_MS)
    timeout.unref()
    try {
      await this.writeBuf(buildWsFrame(RawWebSocket.OP_CLOSE, payload, true))
    } catch {
      /* ignore */
    } finally {
      clearTimeout(timeout)
      this.destroy()
    }
  }

  destroy(): void {
    this.buf = Buffer.alloc(0)
    this.failAll(new Error('socket closed'))
    this.socket.destroy()
  }

  private readU16(b: Buffer): number {
    return b.readUInt16BE(0)
  }

  private writeBuf(data: Buffer): Promise<void> {
    return writeSocket(this.socket, data)
  }

  private readExactly(n: number): Promise<Buffer> {
    if (this.buf.length >= n) {
      const out = Buffer.from(this.buf.subarray(0, n))
      this.buf = Buffer.from(this.buf.subarray(n))
      return Promise.resolve(out)
    }
    if (this.closed || this.socket.destroyed) {
      return Promise.reject(new Error('socket closed'))
    }
    return new Promise<Buffer>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.waiters = this.waiters.filter((w) => w.resolve !== resolve)
        reject(new Error('socket read timed out'))
      }, 120000)
      timer.unref?.()
      this.waiters.push({ n, resolve, reject, timer })
      this.socket.resume()
    })
  }

  private pump(): void {
    while (this.waiters.length > 0) {
      const w = this.waiters[0]
      if (this.buf.length < w.n) break
      this.waiters.shift()
      clearTimeout(w.timer)
      const out = Buffer.from(this.buf.subarray(0, w.n))
      this.buf = Buffer.from(this.buf.subarray(w.n))
      w.resolve(out)
    }
  }

  private failAll(e: Error): void {
    this.closed = true
    const pending = this.waiters
    this.waiters = []
    for (const w of pending) {
      clearTimeout(w.timer)
      w.reject(e)
    }
  }
}

function waitForSocketConnect(socket: net.Socket, event: 'connect' | 'secureConnect', timeoutMs: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted()
    if (timeoutMs <= 0) throw new WsConnectTimeout()
    const timer = setTimeout(() => onError(new WsConnectTimeout()), timeoutMs)
    timer.unref()
    const onConnect = (): void => {
      cleanup()
      resolve()
    }
    const onError = (e: Error): void => {
      cleanup()
      reject(e)
    }
    const onAbort = (): void => onError(signal?.reason)
    const onClose = (): void => onError(new Error('socket closed during connect'))
    const cleanup = (): void => {
      clearTimeout(timer)
      socket.removeListener(event, onConnect)
      socket.removeListener('error', onError)
      socket.removeListener('close', onClose)
      signal?.removeEventListener('abort', onAbort)
    }
    socket.once(event, onConnect)
    socket.once('error', onError)
    socket.once('close', onClose)
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

function writeSocket(socket: net.Socket, data: Buffer | string): Promise<void> {
  return new Promise((resolve, reject) => {
    if (socket.destroyed) throw new Error('socket closed')
    const onClose = (): void => reject(new Error('socket closed'))
    socket.once('close', onClose)
    socket.write(data, (e) => {
      socket.removeListener('close', onClose)
      if (e) reject(e)
      else resolve()
    })
  })
}

function readHttpHead(socket: net.Socket, request: string, timeoutMs: number, signal?: AbortSignal): Promise<{ head: string; extra: Buffer }> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted()
    if (timeoutMs <= 0) throw new WsConnectTimeout('WS handshake timed out')
    let acc = Buffer.alloc(0)
    const timer = setTimeout(() => {
      cleanup()
      reject(new WsConnectTimeout('WS handshake timed out'))
    }, timeoutMs)
    timer.unref?.()
    const onData = (d: Buffer): void => {
      acc = Buffer.concat([acc, d])
      let idx = acc.indexOf('\r\n\r\n')
      let skip = 4
      if (idx < 0) {
        // Tolerate bare-LF servers (upstream reads line-by-line until blank).
        idx = acc.indexOf('\n\n')
        skip = 2
      }
      if (idx > 65536 || (idx < 0 && acc.length > 65536)) {
        onError(new WsHandshakeError(0, 'header too large'))
      } else if (idx >= 0) {
        cleanup()
        resolve({ head: acc.subarray(0, idx).toString('utf8'), extra: Buffer.from(acc.subarray(idx + skip)) })
      }
    }
    const onError = (e: Error): void => {
      cleanup()
      reject(e)
    }
    const onClose = (): void => onError(new WsHandshakeError(0, 'connection closed during handshake'))
    const onAbort = (): void => onError(signal?.reason)
    const cleanup = (): void => {
      clearTimeout(timer)
      socket.pause()
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      socket.removeListener('close', onClose)
      signal?.removeEventListener('abort', onAbort)
    }
    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('close', onClose)
    signal?.addEventListener('abort', onAbort, { once: true })
    socket.resume()
    socket.write(request)
  })
}

// ---------------------------------------------------------------------------
// CF-proxy domain balancer (mirrors proxy/balancer.py + proxy/config.py)
// ---------------------------------------------------------------------------

/** Obfuscated fallback domains (Caesar-shifted, decoded at runtime). */
const CFPROXY_ENC = [
  'virkgj.com',
  'vmmzovy.com',
  'mkuosckvso.com',
  'zaewayzmplad.com',
  'twdmbzcm.com',
  'awzwsldi.com',
  'clngqrflngqin.com',
  'tjacxbqtj.com',
  'bxaxtxmrw.com',
  'dmohrsgmohcrwb.com',
  'vwbmtmoi.com',
  'khgrre.com',
  'ulihssf.com',
  'tmhqsdqmfpmk.com',
  'xwuwoqbm.com',
  'orgcnunpj.com',
  'zhkuldz.com',
  'zypoljnslxa.com',
  'efabnxaowuzs.com',
  'zaftuzsftqdq.com'
]

const CF_TLD_SUFFIX = '.co.uk'

/** Decode one obfuscated CF-proxy domain entry. Pure. */
export function decodeCfDomain(s: string): string {
  if (!s.endsWith('.com')) return s
  const p = s.slice(0, -4)
  const n = [...p].filter((c) => /[A-Za-z]/.test(c)).length
  const dec = [...p]
    .map((c) => {
      if (!/[A-Za-z]/.test(c)) return c
      const base = c <= 'Z' ? 65 : 97
      return String.fromCharCode(((c.charCodeAt(0) - base - n) % 26 + 26) % 26 + base)
    })
    .join('')
  return dec + CF_TLD_SUFFIX
}

/** Built-in CF-proxy domain pool (decoded). Pure. */
export function defaultCfProxyDomains(): string[] {
  return CFPROXY_ENC.map(decodeCfDomain)
}

export class CfBalancer {
  private domains: string[] = []
  private dcToDomain = new Map<number, string>()

  updateDomainsList(list: string[]): void {
    const norm = [...new Set(list.map((d) => d.trim().toLowerCase()).filter(isValidDomain))]
    if (norm.length === 0) return
    const same = this.domains.length === norm.length && this.domains.every((d) => norm.includes(d))
    if (same) return
    this.domains = norm
    for (const dc of [1, 2, 3, 4, 5, 203]) {
      this.dcToDomain.set(dc, norm[Math.floor(Math.random() * norm.length)])
    }
  }

  updateDomainForDc(dc: number, domain: string): boolean {
    if (this.dcToDomain.get(dc) === domain) return false
    this.dcToDomain.set(dc, domain)
    return true
  }

  getDomainsForDc(dc: number): string[] {
    const current = this.dcToDomain.get(dc)
    // Fisher–Yates via shuffled() — sort(() => Math.random()-0.5) is biased
    // (mirrors random.shuffle in balancer.py).
    const rest = shuffled(this.domains).filter((d) => d !== current)
    return current ? [current, ...rest] : rest
  }

  reset(): void {
    this.domains = []
    this.dcToDomain.clear()
  }
}

export const balancer = new CfBalancer()

const CFPROXY_DOMAINS_URL = 'https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt'

/** Best-effort hourly refresh of the CF domain pool (never throws). */
async function refreshCfProxyDomains({ signal }: AbortController): Promise<void> {
  try {
    const res = await fetch(`${CFPROXY_DOMAINS_URL}?${Math.random().toString(36).slice(2)}`, {
      headers: { 'User-Agent': 'zapret-gui-tg-proxy' },
      signal: AbortSignal.any([signal, AbortSignal.timeout(10000)])
    })
    if (!res.ok) {
      await res.body?.cancel()
      return
    }
    const text = await res.text()
    if (signal.aborted) return
    const decoded = text
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'))
      .map(decodeCfDomain)
    const valid = [...new Set(decoded.filter(isValidDomain))]
    if (valid.length >= 3) balancer.updateDomainsList(valid)
  } catch {
    /* offline — keep the built-in pool */
  }
}

// ---------------------------------------------------------------------------
// Idle WS connection pool (mirrors proxy/pool.py)
// ---------------------------------------------------------------------------

interface PooledWs {
  ws: RawWebSocket
  created: number
}

const WS_POOL_CHECK_INTERVAL_MS = 5000
const REFILL_BACKOFF_INITIAL_MS = 1000
const REFILL_BACKOFF_MAX_MS = 3600 * 1000
const CF_WORKER_POOL_MAX_AGE_MS = 100 * 1000
const CF_WORKER_FAILURE_COOLDOWN_MS = 60 * 1000
const CF_WORKER_WARMUP_TIMEOUT_MS = 8000
const CF_PROXY_TIMEOUT_COOLDOWN_MS = 30 * 1000
const CF_PROXY_ATTEMPT_TIMEOUTS_MS = [3000, 3000, 5000, 5000, CF_CONNECT_TIMEOUT_MS]
/** SNI used for domain-fronting when the direct SNI is blocked (mirrors pool.py). */
const FRONTING_SNI = 'sprinthost.ru'

function createPoolController(): AbortController {
  const controller = new AbortController()
  // One signal cancels all parallel warmup dials (several per DC).
  setMaxListeners(0, controller.signal)
  return controller
}

export class WsPool {
  private controller = createPoolController()
  private idle = new Map<string, PooledWs[]>()
  private refilling = new Map<string, Promise<void>>()
  private refillFailures = new Map<string, number>()
  private refillAfter = new Map<string, number>()
  private rotationTimer: NodeJS.Timeout | null = null
  /** Mirrors `try_fronting_first`: prefer fronted handshake until a direct one works. */
  private tryFrontingFirst = false

  private key(dc: number, isMedia: boolean): string {
    return `${dc}:${isMedia ? 'm' : ''}`
  }

  get(dc: number, isMedia: boolean): RawWebSocket | null {
    const k = this.key(dc, isMedia)
    let bucket = this.idle.get(k)
    if (!bucket) {
      bucket = []
      this.idle.set(k, bucket)
    }
    const now = performance.now()
    while (bucket.length > 0) {
      const item = bucket.shift()
      if (!item) break
      if (now - item.created > WS_POOL_MAX_AGE_MS || item.ws.closed) {
        item.ws.destroy()
        continue
      }
      counters.poolHits += 1
      this.reportSuccess(dc, isMedia)
      // Keep the bucket full in the background (original schedules refill on hit).
      const target = activeDcIps[dc] ?? TG_PROXY_DC_IPS[dc]
      if (target) this.scheduleRefill(dc, isMedia, target, wsDomains(dc, isMedia))
      return item.ws
    }
    counters.poolMisses += 1
    return null
  }

  put(dc: number, isMedia: boolean, ws: RawWebSocket): void {
    const k = this.key(dc, isMedia)
    const bucket = this.idle.get(k) ?? []
    if (activePoolSize <= 0 || bucket.length >= activePoolSize || ws.closed) {
      ws.destroy()
      return
    }
    bucket.push({ ws, created: performance.now() })
    this.idle.set(k, bucket)
    this.ensureRotation()
  }

  reportSuccess(dc: number, isMedia: boolean): void {
    const k = this.key(dc, isMedia)
    this.refillFailures.delete(k)
    this.refillAfter.delete(k)
  }

  /** Fire-and-forget refill up to `poolSize` (mirrors `_refill`). */
  scheduleRefill(dc: number, isMedia: boolean, targetIp: string, domains: string[]): void {
    const k = this.key(dc, isMedia)
    if (this.refilling.has(k)) return
    if (performance.now() < (this.refillAfter.get(k) ?? 0)) return
    const bucket = this.idle.get(k)
    if (activePoolSize <= 0 || (bucket && bucket.length >= activePoolSize)) return
    const { signal } = this.controller
    const task = (async () => {
      try {
        const current = this.idle.get(k) ?? []
        const needed = Math.max(0, activePoolSize - current.length)
        if (needed <= 0) return
        let connected = 0
        // Parallel dials like upstream (`needed` tasks), each tries fronting first.
        await Promise.all(Array.from({ length: needed }, async () => {
          const ws = await this.connectOne(targetIp, domains, signal).catch(() => null)
          if (!ws) return
          if (signal.aborted || ws.closed) {
            ws.destroy()
            return
          }
          this.put(dc, isMedia, ws)
          connected += 1
        }))
        if (signal.aborted) return
        if (connected > 0) {
          this.reportSuccess(dc, isMedia)
        } else {
          const failures = (this.refillFailures.get(k) ?? 0) + 1
          this.refillFailures.set(k, failures)
          const delay = Math.min(REFILL_BACKOFF_INITIAL_MS * 2 ** Math.min(failures - 1, 12), REFILL_BACKOFF_MAX_MS)
          this.refillAfter.set(k, performance.now() + delay)
        }
      } catch {
        /* best effort */
      } finally {
        if (!signal.aborted) this.refilling.delete(k)
      }
    })()
    this.refilling.set(k, task)
  }

  /** Single WS dial with fronting fallback (mirrors `_connect_one`). */
  private async connectOne(targetIp: string, domains: string[], signal: AbortSignal): Promise<RawWebSocket | null> {
    const hwm = activeHwm > 0 ? activeHwm : undefined
    for (const domain of domains) {
      if (this.tryFrontingFirst) {
        const fronted = await this.connectFronted(targetIp, domain, hwm, signal)
        if (fronted) return fronted
      }
      try {
        const ws = await RawWebSocket.connect(targetIp, domain, WS_CONNECT_TIMEOUT_MS, TG_PROXY_WS_PATH, undefined, hwm, true, signal)
        if (!signal.aborted) this.tryFrontingFirst = false
        return ws
      } catch (e) {
        signal.throwIfAborted()
        if (e instanceof WsHandshakeError && e.isRedirect) continue
        // Timeout / reset → try fronted SNI before giving up on this domain.
        if (e instanceof WsConnectTimeout || (e instanceof Error && /closed|reset|timeout/i.test(e.message))) {
          if (this.tryFrontingFirst) return null
          const fronted = await this.connectFronted(targetIp, domain, hwm, signal)
          if (fronted) return fronted
          continue
        }
        if (e instanceof WsHandshakeError) return null
        return null
      }
    }
    return null
  }

  private async connectFronted(targetIp: string, domain: string, hwm: number | undefined, signal: AbortSignal): Promise<RawWebSocket | null> {
    try {
      const ws = await RawWebSocket.connect(targetIp, domain, WS_CONNECT_TIMEOUT_MS, TG_PROXY_WS_PATH, FRONTING_SNI, hwm, true, signal)
      if (!signal.aborted) {
        counters.fronting += 1
        this.tryFrontingFirst = true
      }
      return ws
    } catch {
      signal.throwIfAborted()
      return null
    }
  }

  /** Drop expired idle sockets periodically (mirrors `_rotate`). */
  private ensureRotation(): void {
    if (this.rotationTimer) return
    this.rotationTimer = setInterval(() => {
      try {
        const now = performance.now()
        let hasWork = false
        for (const bucket of this.idle.values()) {
          const ready: PooledWs[] = []
          for (const item of bucket.splice(0)) {
            if (now - item.created >= WS_POOL_MAX_AGE_MS || item.ws.closed) {
              item.ws.destroy()
            } else {
              ready.push(item)
            }
          }
          bucket.push(...ready)
          if (bucket.length > 0) hasWork = true
        }
        if (!hasWork && this.rotationTimer) {
          clearInterval(this.rotationTimer)
          this.rotationTimer = null
        }
      } catch {
        /* ignore */
      }
    }, WS_POOL_CHECK_INTERVAL_MS)
    this.rotationTimer.unref?.()
  }

  /** Pre-connect idle sockets for all known DCs (best effort). */
  warmup(dcRedirects: Record<number, string>): void {
    for (const [dcStr, targetIp] of Object.entries(dcRedirects)) {
      const dc = Number(dcStr)
      for (const isMedia of [false, true]) {
        this.scheduleRefill(dc, isMedia, targetIp, wsDomains(dc, isMedia))
      }
    }
  }

  async clear(): Promise<void> {
    const pending = [...this.refilling.values()]
    this.controller.abort()
    this.controller = createPoolController()
    if (this.rotationTimer) {
      clearInterval(this.rotationTimer)
      this.rotationTimer = null
    }
    for (const bucket of this.idle.values()) {
      for (const item of bucket) {
        try {
          item.ws.destroy()
        } catch {
          /* ignore */
        }
      }
    }
    this.idle.clear()
    this.refilling.clear()
    this.refillFailures.clear()
    this.refillAfter.clear()
    this.tryFrontingFirst = false
    await Promise.all(pending)
  }
}

export const wsPool = new WsPool()

interface PooledWorkerWs {
  ws: RawWebSocket
  created: number
  domain: string
}

/**
 * Pooled Cloudflare-Worker upstreams (mirrors `_CfWorkerPool`).
 * Workers relay to `dst` themselves, so one warm socket per DC is enough.
 */
export class CfWorkerPool {
  private controller = createPoolController()
  private idle = new Map<number, PooledWorkerWs>()
  private refilling = new Map<number, Promise<void>>()
  private refillFailures = new Map<number, number>()
  private refillAfter = new Map<number, number>()
  private exhaustedUntil = new Map<string, number>()
  private preferSecure = true
  private routes = new Map<number, { dst: string; domains: string[] }>()
  private rotationTimer: NodeJS.Timeout | null = null

  get(dc: number): { ws: RawWebSocket; domain: string } | null {
    if (activePoolSize <= 0) return null
    this.dropStale(dc)
    const item = this.idle.get(dc)
    if (item) {
      this.idle.delete(dc)
      counters.cfPoolHits += 1
      return { ws: item.ws, domain: item.domain }
    }
    counters.cfPoolMisses += 1
    return null
  }

  put(dc: number, ws: RawWebSocket, domain: string): void {
    this.dropStale(dc)
    if (activePoolSize <= 0 || ws.closed || this.idle.has(dc)) {
      ws.destroy()
      return
    }
    this.idle.set(dc, { ws, created: performance.now(), domain })
  }

  private dropStale(dc: number): void {
    const item = this.idle.get(dc)
    if (item && (item.ws.closed || performance.now() - item.created >= CF_WORKER_POOL_MAX_AGE_MS)) {
      this.idle.delete(dc)
      item.ws.destroy()
    }
  }

  availableDomains(domains: string[]): string[] {
    const now = performance.now()
    return shuffled([...new Set(domains)].filter((domain) => (this.exhaustedUntil.get(domain) ?? 0) <= now))
  }

  scheduleRefill(dc: number, fallbackDst: string, workerDomains: string[]): void {
    if (activePoolSize <= 0 || workerDomains.length === 0) return
    this.routes.set(dc, { dst: fallbackDst, domains: workerDomains })
    if (!this.rotationTimer) {
      this.rotationTimer = setInterval(() => {
        for (const [dc, { dst, domains }] of this.routes) this.scheduleRefill(dc, dst, domains)
      }, WS_POOL_CHECK_INTERVAL_MS)
      this.rotationTimer.unref()
    }
    this.dropStale(dc)
    const now = performance.now()
    if (this.refilling.has(dc) || this.idle.has(dc) || now < (this.refillAfter.get(dc) ?? 0)) return
    if (this.deferIfExhausted(dc, workerDomains, now)) return
    const { signal } = this.controller
    const task = (async () => {
      try {
        const conn = await this.connectOne(workerDomains, fallbackDst, dc, signal, undefined, CF_WORKER_WARMUP_TIMEOUT_MS)
        if (signal.aborted) {
          conn?.ws.destroy()
          return
        }
        if (conn) {
          this.put(dc, conn.ws, conn.domain)
          this.refillFailures.delete(dc)
          this.refillAfter.delete(dc)
        } else {
          const now = performance.now()
          if (this.deferIfExhausted(dc, workerDomains, now)) return
          const failures = (this.refillFailures.get(dc) ?? 0) + 1
          this.refillFailures.set(dc, failures)
          const delay = Math.min(REFILL_BACKOFF_INITIAL_MS * 2 ** Math.min(failures - 1, 12), REFILL_BACKOFF_MAX_MS)
          this.refillAfter.set(dc, now + delay)
        }
      } catch {
        /* best effort */
      } finally {
        if (!signal.aborted) this.refilling.delete(dc)
      }
    })()
    this.refilling.set(dc, task)
  }

  private deferIfExhausted(dc: number, domains: string[], now: number): boolean {
    const next = Math.min(...domains.map((domain) => this.exhaustedUntil.get(domain) ?? now))
    if (next <= now) return false
    this.refillAfter.set(dc, next)
    return true
  }

  async connectOne(
    workerDomains: string[], fallbackDst: string, dc: number, signal?: AbortSignal,
    reportError?: (error: unknown) => void, timeoutMs = CF_CONNECT_TIMEOUT_MS
  ): Promise<{ ws: RawWebSocket; domain: string } | null> {
    const path = buildCfWorkerPath(fallbackDst, dc)
    const modes = activeNoSecure ? [false] : [this.preferSecure, !this.preferSecure]
    for (const workerDomain of this.availableDomains(workerDomains)) {
      // Another DC's attempt may have exhausted this domain since the list was built.
      if ((this.exhaustedUntil.get(workerDomain) ?? 0) > performance.now()) continue
      for (const [index, secure] of modes.entries()) {
        try {
          const ws = await RawWebSocket.connect(workerDomain, workerDomain, timeoutMs, path, undefined, activeHwm, secure, signal)
          if (!signal?.aborted) this.preferSecure = secure
          return { ws, domain: workerDomain }
        } catch (e) {
          signal?.throwIfAborted()
          if (e instanceof WsConnectTimeout && index + 1 < modes.length) continue
          this.reportFailure(workerDomain, e)
          reportError?.(e)
          break
        }
      }
    }
    return null
  }

  private reportFailure(domain: string, error: unknown): void {
    const now = performance.now()
    if ((this.exhaustedUntil.get(domain) ?? 0) > now) return
    if (error instanceof WsHandshakeError && error.statusCode === 429) {
      const dayMs = 24 * 60 * 60 * 1000
      this.exhaustedUntil.set(domain, now + dayMs - Date.now() % dayMs)
    } else if (error instanceof WsHandshakeError ? error.statusCode >= 500 : error instanceof WsConnectTimeout || (error instanceof Error && 'code' in error)) {
      this.exhaustedUntil.set(domain, now + CF_WORKER_FAILURE_COOLDOWN_MS)
    } else {
      return
    }
    const seconds = Math.ceil((this.exhaustedUntil.get(domain)! - now) / 1000)
    warn('tg-proxy', `CF worker ${censorDomains(domain)} paused for ${seconds}s: ${censorDomains(String(error))}`)
  }

  async clear(): Promise<void> {
    const pending = [...this.refilling.values()]
    this.controller.abort()
    this.controller = createPoolController()
    if (this.rotationTimer) clearInterval(this.rotationTimer)
    this.rotationTimer = null
    for (const item of this.idle.values()) item.ws.destroy()
    this.idle.clear()
    this.refilling.clear()
    this.refillFailures.clear()
    this.refillAfter.clear()
    this.exhaustedUntil.clear()
    this.routes.clear()
    this.preferSecure = true
    await Promise.all(pending)
  }
}

export const cfWorkerPool = new CfWorkerPool()

// ---------------------------------------------------------------------------
// FakeTLS (`ee`-secrets) — mirrors proxy/fake_tls.py
//
// With a masking domain configured, Telegram clients derive an `ee`-secret
// and open with a camouflaged TLS ClientHello. We verify its HMAC +
// timestamp, answer with a fake ServerHello, then speak obfuscated2 inside
// TLS application-data records. Probes with a wrong secret (or plain HTTP)
// are relayed to the masking domain / answered with a 301 redirect, so the
// listener is indistinguishable from the real site.
// ---------------------------------------------------------------------------

const TLS_RECORD_HANDSHAKE = 0x16
const TLS_RECORD_CCS = 0x14
const TLS_RECORD_APPDATA = 0x17
const TLS_APPDATA_MAX = 16384
const FAKE_TLS_TS_TOLERANCE_S = 120
const FAKE_TLS_REPLAY_WINDOW_MS = (2 * FAKE_TLS_TS_TOLERANCE_S + 1) * 1000
const FAKE_TLS_REPLAY_CACHE_SIZE = 65536

// Only authenticated hellos enter the cache. Keep it across proxy restarts.
const seenClientHellos = new Map<string, number>()

function rememberClientHello(clientRandom: Buffer): boolean {
  const now = performance.now()
  for (const [key, expiry] of seenClientHellos) {
    if (expiry > now) break
    seenClientHellos.delete(key)
  }
  const key = clientRandom.toString('hex')
  if (seenClientHellos.has(key)) return false
  if (seenClientHellos.size >= FAKE_TLS_REPLAY_CACHE_SIZE) {
    seenClientHellos.delete(seenClientHellos.keys().next().value!)
  }
  seenClientHellos.set(key, now + FAKE_TLS_REPLAY_WINDOW_MS)
  return true
}

const FAKE_TLS_CCS_FRAME = Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])

/** ServerHello template (offsets mirror `_SH_*_OFF` in fake_tls.py). */
const FAKE_TLS_SERVER_HELLO_HEX =
  '160303007a' + // record: handshake, TLS1.2, 122 bytes
  '02000076' + // hello: server_hello, 118 bytes
  '0303' + // server version TLS1.2
  '00'.repeat(32) + // server_random (filled in)
  '20' + // session id length 32
  '00'.repeat(32) + // session id (echoed)
  '1301' + // cipher TLS_AES_128_GCM_SHA256
  '00' + // compression null
  '002e' + // extensions length 46
  '00330024001d0020' + // key_share (x25519) header
  '00'.repeat(32) + // ephemeral pubkey (random)
  '002b00020304' // supported_versions (TLS1.3)

export interface FakeTlsHello {
  clientRandom: Buffer
  sessionId: Buffer
  timestamp: number
}

/**
 * Verify a camouflaged ClientHello: HMAC-SHA256(secret, zeroed-random hello)
 * must match the first 28 random bytes, and the xor-embedded timestamp must
 * be within tolerance. Returns null for foreign probes. Pure.
 */
export function verifyClientHello(data: Buffer, secret: Buffer): FakeTlsHello | null {
  if (data.length < 43 || data[0] !== TLS_RECORD_HANDSHAKE || data[5] !== 0x01) return null
  const clientRandom = Buffer.from(data.subarray(11, 11 + 32))
  const zeroed = Buffer.from(data)
  zeroed.fill(0, 11, 11 + 32)
  const expected = crypto.createHmac('sha256', secret).update(zeroed).digest()
  const a = expected.subarray(0, 28)
  const b = clientRandom.subarray(0, 28)
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null
  const tsXor = Buffer.alloc(4)
  for (let i = 0; i < 4; i++) tsXor[i] = clientRandom[28 + i] ^ expected[28 + i]
  const timestamp = tsXor.readUInt32LE(0)
  if (Math.abs(Date.now() / 1000 - timestamp) > FAKE_TLS_TS_TOLERANCE_S) return null
  let sessionId = Buffer.alloc(32, 0)
  if (data.length >= 44 + 32 && data[43] === 0x20) {
    sessionId = Buffer.from(data.subarray(44, 44 + 32))
  }
  return { clientRandom, sessionId, timestamp }
}

/** Forge the fake ServerHello + CCS + junk appdata blob. Pure (random). */
export function buildServerHello(secret: Buffer, clientRandom: Buffer, sessionId: Buffer): Buffer {
  const sh = Buffer.from(FAKE_TLS_SERVER_HELLO_HEX, 'hex')
  sessionId.copy(sh, 44, 0, 32)
  crypto.randomBytes(32).copy(sh, 89, 0, 32)
  const blobLen = 1900 + Math.floor(Math.random() * 201)
  const appRecord = Buffer.concat([
    Buffer.from([TLS_RECORD_APPDATA, 0x03, 0x03]),
    Buffer.alloc(2),
    crypto.randomBytes(blobLen)
  ])
  appRecord.writeUInt16BE(blobLen, 3)
  const response = Buffer.concat([sh, FAKE_TLS_CCS_FRAME, appRecord])
  const serverRandom = crypto.createHmac('sha256', secret).update(Buffer.concat([clientRandom, response])).digest()
  serverRandom.copy(sh, 11, 0, 32)
  return Buffer.concat([sh, FAKE_TLS_CCS_FRAME, appRecord])
}

/** Split payload into TLS application-data records (≤16KB each). Pure. */
export function wrapTlsRecords(data: Buffer): Buffer {
  const parts: Buffer[] = []
  for (let offset = 0; offset < data.length; offset += TLS_APPDATA_MAX) {
    const chunk = data.subarray(offset, offset + TLS_APPDATA_MAX)
    const head = Buffer.from([TLS_RECORD_APPDATA, 0x03, 0x03, 0, 0])
    head.writeUInt16BE(chunk.length, 3)
    parts.push(head, Buffer.from(chunk))
  }
  return Buffer.concat(parts)
}

/**
 * Totally-ordered byte reader over a socket (buffered, pause-aware).
 * Unlike `readTcpExactly`, it never detaches: safe for the record loop.
 */
class SocketReader {
  private buf: Buffer = Buffer.alloc(0)
  private waiters: Array<{ n: number; resolve: (d: Buffer) => void; reject: (e: Error) => void }> = []
  private failed: Error | null = null

  constructor(private readonly socket: net.Socket) {
    socket.on('data', (d: Buffer) => {
      this.buf = Buffer.concat([this.buf, d])
      this.pump()
      if (this.waiters.length === 0) socket.pause()
    })
    socket.once('end', () => this.fail(new Error('socket ended')))
    socket.once('close', () => this.fail(new Error('socket closed')))
    socket.once('error', (e: Error) => this.fail(e))
  }

  readExactly(n: number): Promise<Buffer> {
    if (this.buf.length >= n) {
      const out = Buffer.from(this.buf.subarray(0, n))
      this.buf = Buffer.from(this.buf.subarray(n))
      return Promise.resolve(out)
    }
    if (this.failed) return Promise.reject(this.failed)
    return new Promise<Buffer>((resolve, reject) => {
      this.waiters.push({ n, resolve, reject })
      this.socket.resume()
    })
  }

  private pump(): void {
    while (this.waiters.length > 0) {
      const w = this.waiters[0]
      if (this.buf.length < w.n) break
      this.waiters.shift()
      const out = Buffer.from(this.buf.subarray(0, w.n))
      this.buf = Buffer.from(this.buf.subarray(w.n))
      w.resolve(out)
    }
  }

  private fail(e: Error): void {
    if (this.failed) return
    this.failed = e
    const pending = this.waiters
    this.waiters = []
    for (const w of pending) w.reject(e)
  }
}

/**
 * TLS-record session over a plain socket (mirrors `FakeTlsStream`).
 * Presents the same surface the bridge pumps need (`on`/`once`/
 * `removeListener`/`write`/`destroy`/`destroyed`/`resume`/`pause`), emitting
 * decrypted application-data payloads as `data`.
 */
export class FakeTlsSession {
  private readonly reader: SocketReader
  private readonly listeners = new Map<string, Set<(...args: any[]) => void>>()
  /** Leftover decrypted bytes from an over-sized record (mirrors FakeTlsStream._read_buf). */
  private pending = Buffer.alloc(0)
  private paused = false
  private resumeRecords?: () => void
  destroyed = false

  constructor(private readonly socket: net.Socket) {
    this.reader = new SocketReader(socket)
    socket.once('close', () => {
      this.destroyed = true
      this.resumeRecords?.()
      this.emitLocal('close')
    })
    socket.once('error', (e: Error) => this.emitLocal('error', e))
    socket.once('end', () => this.emitLocal('end'))
    socket.on('drain', () => this.emitLocal('drain'))
  }

  /** Start the record-read loop (call once, after the handshake). */
  start(): void {
    void this.recordLoop().catch(() => undefined)
  }

  /**
   * Read exactly n decrypted bytes (handshake phase, before `start()`).
   * Overall timeout → throws. Over-read bytes are buffered in `pending`
   * and redelivered first by the record loop (like _read_buf upstream) —
   * otherwise pipelined client bytes after the 64-byte init are lost.
   */
  async readExactly(n: number, timeoutMs: number): Promise<Buffer> {
    const deadline = Date.now() + timeoutMs
    let acc = Buffer.from(this.pending)
    this.pending = Buffer.alloc(0)
    while (acc.length < n) {
      const left = deadline - Date.now()
      if (left <= 0) throw new Error('fake-tls read timed out')
      const payload = await this.readRecordPayload(left)
      if (payload === null) throw new Error('fake-tls unexpected record')
      acc = Buffer.concat([acc, payload])
    }
    if (acc.length > n) {
      this.pending = Buffer.from(acc.subarray(n))
      acc = Buffer.from(acc.subarray(0, n))
    }
    return acc
  }

  /** Next application-data payload, or null on close/unexpected record. */
  private async readRecordPayload(timeoutMs: number): Promise<Buffer | null> {
    const rec = await this.withTimeout(this.readRecord(), timeoutMs)
    return rec
  }

  private async readRecord(): Promise<Buffer | null> {
    for (;;) {
      const hdr = await this.reader.readExactly(5)
      const rtype = hdr[0]
      const recLen = hdr.readUInt16BE(3)
      if (rtype === TLS_RECORD_CCS) {
        if (recLen > 0) await this.reader.readExactly(recLen)
        continue
      }
      if (rtype !== TLS_RECORD_APPDATA) return null
      if (recLen === 0) continue
      return this.reader.readExactly(recLen)
    }
  }

  private withTimeout<T>(p: Promise<T>, timeoutMs: number): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('fake-tls read timed out')), Math.max(1, timeoutMs))
      timer.unref?.()
      p.then(
        (v) => {
          clearTimeout(timer)
          resolve(v)
        },
        (e: unknown) => {
          clearTimeout(timer)
          reject(e instanceof Error ? e : new Error(String(e)))
        }
      )
    })
  }

  private async recordLoop(): Promise<void> {
    try {
      // Flush handshake over-read first so pipelined bytes survive the
      // transition from readExactly() to streaming mode.
      if (this.pending.length > 0) {
        const head = this.pending
        this.pending = Buffer.alloc(0)
        this.emitLocal('data', head)
      }
      for (;;) {
        if (this.paused && !this.destroyed) {
          await new Promise<void>((resolve) => { this.resumeRecords = resolve })
        }
        if (this.destroyed) break
        const payload = await this.readRecord()
        if (payload === null) break
        if (payload.length > 0) this.emitLocal('data', payload)
      }
    } catch {
      /* socket closed — terminate */
    } finally {
      this.destroy()
    }
  }

  write(data: Buffer): boolean {
    try {
      return this.socket.write(wrapTlsRecords(Buffer.from(data)))
    } catch {
      return false
    }
  }

  destroy(): void {
    this.destroyed = true
    try {
      this.socket.destroy()
    } catch {
      /* ignore */
    }
  }

  resume(): net.Socket {
    this.paused = false
    this.resumeRecords?.()
    this.resumeRecords = undefined
    return this.socket
  }

  pause(): net.Socket {
    this.paused = true
    return this.socket
  }

  on(event: string, listener: (...args: any[]) => void): this {
    this.addLocal(event, listener)
    return this
  }

  once(event: string, listener: (...args: any[]) => void): this {
    const wrapper = (...args: unknown[]): void => {
      this.removeListener(event, wrapper)
      listener(...args)
    }
    this.addLocal(event, wrapper)
    return this
  }

  removeListener(event: string, listener: (...args: any[]) => void): this {
    this.listeners.get(event)?.delete(listener)
    return this
  }

  private addLocal(event: string, listener: (...args: any[]) => void): void {
    let set = this.listeners.get(event)
    if (!set) {
      set = new Set()
      this.listeners.set(event, set)
    }
    set.add(listener)
  }

  private emitLocal(event: string, ...args: unknown[]): void {
    const set = this.listeners.get(event)
    if (!set) return
    for (const fn of [...set]) {
      try {
        fn(...args)
      } catch {
        /* listener must never break the loop */
      }
    }
  }
}

/**
 * Relay a wrong-secret probe to the real masking domain (`:443`),
 * prefixing the already-read ClientHello (mirrors `proxy_to_masking_domain`).
 */
export async function proxyToMaskingDomain(client: net.Socket, initialData: Buffer, domain: string, label: string, setup?: ClientSetup): Promise<void> {
  counters.masked += 1
  let upstream: net.Socket
  try {
    upstream = await connectTcp(domain, 443, TCP_FALLBACK_TIMEOUT_MS, 0, setup?.signal)
  } catch (e) {
    setup?.signal.throwIfAborted()
    warn('tg-proxy', `[${label}] masking: cannot connect to masking domain:443: ${e instanceof Error ? e.message : String(e)}`.slice(0, 300))
    return
  }
  info('tg-proxy', `[${label}] masking relay to :443`)
  try {
    setup?.ready()
    if (initialData.length > 0) {
      upstream.write(Buffer.from(initialData))
    }
    const relays = Promise.race([forwardTcp(client, upstream), forwardTcp(upstream, client)])
    client.resume()
    await relays
  } finally {
    try {
      upstream.destroy()
    } catch {
      /* ignore */
    }
    client.destroy()
  }
}

// ---------------------------------------------------------------------------
// Server state + lifecycle
// ---------------------------------------------------------------------------

export interface TgProxyStartOptions {
  port: number
  host?: string
  /** 32-hex secret. */
  secret: string
  cfProxyEnabled?: boolean
  /** Custom WS target table (merged over built-ins). */
  dcIps?: Record<number, string>
  /** Pre-warmed WS sockets per DC (0 = no pooling). */
  poolSize?: number
  /** Socket buffer hint in bytes (highWaterMark for outbound sockets). */
  highWaterMark?: number
  /** User CF-proxy domains (override the auto pool when non-empty). */
  cfDomains?: string[]
  /** Cloudflare Worker domains for the worker fallback. */
  workerDomains?: string[]
  /** FakeTLS masking domain ('' = disabled). */
  fakeTlsDomain?: string
  /** Route everything to test DCs. */
  forceTestDc?: boolean
  /** Accept a PROXY protocol v1 header. */
  proxyProtocol?: boolean
  /** Use plain port 80 for CF-proxy / CF-worker upstreams (`--no-secure`). */
  noSecure?: boolean
  /** Skip direct DC dials, use fallbacks only (bare `--dc-ip` upstream). */
  noDirect?: boolean
}

/**
 * Build start options from persisted settings (single mapping used by
 * IPC handlers, tray actions and autostart). Pure.
 */
export function tgStartOptsFromSettings(s: {
  port: number
  secret: string
  cfProxyEnabled: boolean
  host: string
  dcIps: string[]
  poolSize: number
  bufferKb: number
  cfDomains: string[]
  workerDomains: string[]
  fakeTlsDomain: string
  forceTestDc: boolean
  proxyProtocol: boolean
  noSecure?: boolean
  noDirect?: boolean
}): TgProxyStartOptions {
  let custom: Record<number, string> = {}
  for (const entry of normalizeDcIpEntries(s.dcIps)) {
    const sep = entry.indexOf(':')
    custom[Number(entry.slice(0, sep))] = entry.slice(sep + 1)
  }
  return {
    port: s.port,
    host: s.host,
    secret: s.secret,
    cfProxyEnabled: s.cfProxyEnabled,
    dcIps: custom,
    poolSize: s.poolSize,
    highWaterMark: s.bufferKb * 1024,
    cfDomains: [...s.cfDomains],
    workerDomains: [...s.workerDomains],
    fakeTlsDomain: s.fakeTlsDomain,
    forceTestDc: s.forceTestDc,
    proxyProtocol: s.proxyProtocol,
    noSecure: s.noSecure === true,
    noDirect: s.noDirect === true
  }
}

interface Counters {
  total: number
  active: number
  ws: number
  tcpFallback: number
  cf: number
  bad: number
  masked: number
  wsErrors: number
  bytesUp: number
  bytesDown: number
  /** Pool hits/misses + fronted handshakes (mirrors stats.py). */
  poolHits: number
  poolMisses: number
  cfPoolHits: number
  cfPoolMisses: number
  fronting: number
}

function freshCounters(): Counters {
  return {
    total: 0,
    active: 0,
    ws: 0,
    tcpFallback: 0,
    cf: 0,
    bad: 0,
    masked: 0,
    wsErrors: 0,
    bytesUp: 0,
    bytesDown: 0,
    poolHits: 0,
    poolMisses: 0,
    cfPoolHits: 0,
    cfPoolMisses: 0,
    fronting: 0
  }
}

let server: net.Server | null = null
let running = false
let listenHost: string = TG_PROXY_DEFAULT_HOST
let listenPort: number = TG_PROXY_DEFAULT_PORT
let startedAt: string | null = null
let lastError: string | null = null
let activeSecret = ''
let cfEnabled = true
let activeDcIps: Record<number, string> = {}
let activePoolSize = WS_POOL_SIZE
let activeHwm = 0
let activeWorkerDomains: string[] = []
let activeFakeTlsDomain = ''
let activeForceTestDc = false
let activeProxyProtocol = false
let activeNoSecure = false
let activeNoDirect = false
let cfRefreshTimer: NodeJS.Timeout | null = null
let cfRefreshController: AbortController | null = null
let lifecycle: Promise<unknown> = Promise.resolve()
const counters: Counters = freshCounters()
const clients = new Map<net.Socket, { controller: AbortController; task: Promise<void> }>()
const wsBlacklist = new Set<string>()
const dcFailUntil = new Map<string, number>()
const ipFailUntil = new Map<string, number>()
const cfTimeoutUntil = new Map<string, number>()
let cfTlsScore = 0

interface ClientSetup {
  signal: AbortSignal
  ready(): void
}

export function isTgProxyRunning(): boolean {
  return running && server !== null
}

/**
 * Read exactly n bytes from a TCP socket (timeout → throws).
 *
 * The socket is left PAUSED: the caller dials upstream (WS/TCP connect takes
 * hundreds of ms) before attaching its own `data` listener, and a socket
 * left in flowing mode with no listener silently DROPS arriving data in
 * Node.js (unlike asyncio, which buffers explicitly). Without this pause,
 * Telegram Desktop's first request — pipelined right after the init packet —
 * is lost and both sides idle until timeout (`^0.0B v0.0B` sessions).
 * Callers must `resume()` (bridge entry points) or destroy the socket.
 */
export function readTcpExactly(socket: net.Socket, n: number, timeoutMs: number): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let acc = Buffer.alloc(0)
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error('client init timed out'))
    }, timeoutMs)
    timer.unref?.()
    const onData = (d: Buffer): void => {
      acc = Buffer.concat([acc, d])
      if (acc.length >= n) {
        cleanup()
        const out = Buffer.from(acc.subarray(0, n))
        const rest = Buffer.from(acc.subarray(n))
        if (rest.length > 0) socket.unshift(rest)
        resolve(out)
      }
    }
    const onError = (e: Error): void => {
      cleanup()
      reject(e)
    }
    const onClose = (): void => {
      cleanup()
      reject(new Error('client disconnected'))
    }
    const cleanup = (): void => {
      clearTimeout(timer)
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      socket.removeListener('close', onClose)
      // See above: never leave a listener-less socket flowing.
      try {
        socket.pause()
      } catch {
        /* ignore */
      }
    }
    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('close', onClose)
    // An explicit pause() is sticky: attaching a new 'data' listener does NOT
    // auto-resume (verified with loopback repro). Resume here so buffered
    // (unshifted) bytes plus new arrivals are delivered; cleanup pauses again.
    try {
      socket.resume()
    } catch {
      /* ignore */
    }
  })
}

/**
 * Read one `\\n`-terminated line (PROXY protocol header), returning the line
 * plus any bytes already read past it (re-queued via `unshift`).
 * The socket is left PAUSED like in {@link readTcpExactly}.
 */
export function readTcpLine(socket: net.Socket, timeoutMs: number, maxLen = 512): Promise<{ line: string; rest: Buffer }> {
  return new Promise((resolve, reject) => {
    let acc = Buffer.alloc(0)
    const timer = setTimeout(() => {
      cleanup()
      reject(new Error('proxy protocol header timed out'))
    }, timeoutMs)
    timer.unref?.()
    const onData = (d: Buffer): void => {
      acc = Buffer.concat([acc, d])
      const idx = acc.indexOf('\n')
      if (idx >= 0) {
        cleanup()
        const line = acc.subarray(0, idx).toString('ascii')
        const rest = Buffer.from(acc.subarray(idx + 1))
        if (rest.length > 0) socket.unshift(rest)
        resolve({ line, rest })
      } else if (acc.length > maxLen) {
        cleanup()
        reject(new Error('proxy protocol header too long'))
      }
    }
    const onError = (e: Error): void => {
      cleanup()
      reject(e)
    }
    const onClose = (): void => {
      cleanup()
      reject(new Error('client disconnected'))
    }
    const cleanup = (): void => {
      clearTimeout(timer)
      socket.removeListener('data', onData)
      socket.removeListener('error', onError)
      socket.removeListener('close', onClose)
      try {
        socket.pause()
      } catch {
        /* ignore */
      }
    }
    socket.on('data', onData)
    socket.once('error', onError)
    socket.once('close', onClose)
    // See readTcpExactly: explicit pause() is sticky, resume for this read.
    try {
      socket.resume()
    } catch {
      /* ignore */
    }
  })
}

/**
 * Minimal socket surface used by the bridge pumps — satisfied by both
 * `net.Socket` (plain MTProto) and {@link FakeTlsSession} (`ee`-secrets).
 */
export interface BridgeSocket {
  on(event: string, listener: (...args: any[]) => void): unknown
  once(event: string, listener: (...args: any[]) => void): unknown
  removeListener(event: string, listener: (...args: any[]) => void): unknown
  write(data: Buffer): boolean
  destroy(): unknown
  resume(): unknown
  pause(): unknown
  readonly destroyed: boolean
}

/** TCP(client) → WS(telegram) with re-encryption + packet splitting. */
function pumpTcpToWs(client: BridgeSocket, ws: RawWebSocket, ctx: CryptoCtx, splitter: MsgSplitter | null): Promise<string | null> {
  return new Promise((resolve) => {
    let pending = Promise.resolve()
    const finish = (reason: string | null): void => {
      client.removeListener('data', onData)
      client.removeListener('end', onEnd)
      client.removeListener('error', onError)
      client.removeListener('close', onClose)
      resolve(reason)
    }
    const onData = (chunk: Buffer): void => {
      counters.bytesUp += chunk.length
      let plain: Buffer
      let out: Buffer
      try {
        plain = ctx.cltDec.update(chunk)
        out = ctx.tgEnc.update(plain)
      } catch (e) {
        finish(`crypto: ${String(e)}`)
        return
      }
      const parts = splitter ? splitter.split(out, plain) : [out]
      if (parts.length === 0) return
      client.pause()
      pending = parts.length > 1 ? ws.sendBatch(parts) : ws.send(parts[0])
      void pending.then(
        () => { if (!client.destroyed) client.resume() },
        (e: unknown) => finish(`upstream: ${String(e)}`)
      )
    }
    const onEnd = (): void => {
      client.removeListener('data', onData)
      const tail = splitter?.flush()[0]
      void pending.then(() => tail ? ws.send(tail) : undefined).then(
        () => finish(null),
        (e: unknown) => finish(`upstream: ${String(e)}`)
      )
    }
    const onError = (e: Error): void => finish(`client: ${e.message}`)
    const onClose = (): void => finish('client: closed')
    client.on('data', onData)
    client.once('end', onEnd)
    client.once('error', onError)
    client.once('close', onClose)
  })
}

/** WS(telegram) → TCP(client) with re-encryption. */
async function pumpWsToTcp(client: BridgeSocket, ws: RawWebSocket, ctx: CryptoCtx): Promise<string | null> {
  try {
    for (;;) {
      const data = await ws.recv()
      if (data === null) return 'upstream: ws_close'
      counters.bytesDown += data.length
      let out: Buffer
      try {
        out = ctx.cltEnc.update(Buffer.from(ctx.tgDec.update(Buffer.from(data))))
      } catch (e) {
        return `crypto: ${e instanceof Error ? e.message : String(e)}`
      }
      let ok = true
      try {
        ok = client.destroyed ? false : client.write(out)
      } catch {
        return 'client: write failed'
      }
      if (!ok) {
        // A destroyed client never emits 'drain' — resolve on close/error
        // too, otherwise this pump (and its upstream socket) leaks forever.
        if (client.destroyed) return 'client: closed'
        await new Promise<void>((resolve) => {
          const done = (): void => {
            client.removeListener('drain', done)
            client.removeListener('close', done)
            client.removeListener('error', done)
            resolve()
          }
          client.once('drain', done)
          client.once('close', done)
          client.once('error', done)
        })
      }
      if (client.destroyed) return 'client: closed'
    }
  } catch (e) {
    return `upstream: ${e instanceof Error ? e.message : String(e)}`
  }
}

/** Bidirectional bridge with session summary logging. */
async function bridgeWs(
  io: BridgeSocket,
  ws: RawWebSocket,
  ctx: CryptoCtx,
  splitter: MsgSplitter | null,
  label: string,
  dc: number,
  isMedia: boolean,
  signal: AbortSignal
): Promise<void> {
  const dcTag = `DC${dc}${isMedia ? 'm' : ''}`
  const up0 = counters.bytesUp
  const down0 = counters.bytesDown
  const t0 = performance.now()
  // Listeners attach synchronously inside the pumps (same tick), so resuming
  // here cannot lose data — buffered bytes are redelivered on resume.
  const abort = (): void => ws.destroy()
  signal.addEventListener('abort', abort, { once: true })
  let pumps: Promise<string | null>[] = []
  try {
    signal.throwIfAborted()
    pumps = [pumpTcpToWs(io, ws, ctx, splitter), pumpWsToTcp(io, ws, ctx)]
    io.resume()
    if (io instanceof FakeTlsSession) io.start()
    const reason = (await Promise.race(pumps)) ?? 'normal'
    const elapsed = ((performance.now() - t0) / 1000).toFixed(1)
    info('tg-proxy', `[${label}] ${dcTag} WS session closed (${reason}): ^${humanBytes(counters.bytesUp - up0)} v${humanBytes(counters.bytesDown - down0)} in ${elapsed}s`)
    await ws.close()
  } finally {
    ws.destroy()
    io.destroy()
    signal.removeEventListener('abort', abort)
    await Promise.all(pumps)
  }
}

function forwardTcp(src: BridgeSocket, dst: BridgeSocket, transform = (chunk: Buffer) => chunk): Promise<void> {
  return new Promise((resolve) => {
    const onDrain = (): void => { src.resume() }
    const done = (): void => {
      src.removeListener('data', onData)
      src.removeListener('close', done)
      src.removeListener('error', done)
      dst.removeListener('drain', onDrain)
      resolve()
    }
    const onData = (chunk: Buffer): void => {
      try {
        if (dst.destroyed) done()
        else if (!dst.write(transform(chunk))) {
          src.pause()
          dst.once('drain', onDrain)
        }
      } catch {
        done()
      }
    }
    src.on('data', onData)
    src.once('close', done)
    src.once('error', done)
  })
}

/** Bidirectional TCP↔TCP bridge with re-encryption (direct fallback). */
async function bridgeTcp(io: BridgeSocket, remote: net.Socket, ctx: CryptoCtx): Promise<void> {
  const up = forwardTcp(io, remote, (chunk) => {
    counters.bytesUp += chunk.length
    return ctx.tgEnc.update(ctx.cltDec.update(chunk))
  })
  const down = forwardTcp(remote, io, (chunk) => {
    counters.bytesDown += chunk.length
    return ctx.cltEnc.update(ctx.tgDec.update(chunk))
  })
  io.resume()
  if (io instanceof FakeTlsSession) io.start()
  await Promise.race([up, down])
  remote.destroy()
  io.destroy()
  await Promise.all([up, down])
}

async function connectTcp(host: string, port: number, timeoutMs: number, highWaterMark = 0, signal?: AbortSignal): Promise<net.Socket> {
  signal?.throwIfAborted()
  if (timeoutMs <= 0) throw new WsConnectTimeout()
  // The Duplex water marks are forwarded by net.Socket at runtime.
  const options = Number.isFinite(highWaterMark) && highWaterMark > 0
    ? { readableHighWaterMark: highWaterMark, writableHighWaterMark: highWaterMark } as net.SocketConstructorOpts
    : undefined
  const socket = new net.Socket(options)
  socket.setNoDelay(true)
  socket.on('error', () => socket.destroy())
  try {
    socket.connect({ host, port })
    await waitForSocketConnect(socket, 'connect', timeoutMs, signal)
    signal?.throwIfAborted()
    return socket
  } catch (e) {
    socket.destroy()
    throw e
  }
}

/**
 * Deliver an MTProto transport error (`-403/-404/...`) to the native
 * client so it retries instead of stalling (WS analogue of upstream
 * `bridge_h2` reporting `channel.transport_error`). Best effort, never
 * throws. Transport errors intentionally skip all cooldowns/blacklists —
 * like upstream `lane.failed_until` staying `0`.
 */
async function sendTransportErrorToNative(
  io: BridgeSocket,
  ctx: CryptoCtx,
  protoTag: Buffer,
  code: number,
  label: string
): Promise<void> {
  let enc: Buffer
  try {
    enc = ctx.cltEnc.update(encodeTransportError(code, protoTag))
  } catch (e) {
    warn('tg-proxy', `[${label}] cannot frame transport error ${code}: ${e instanceof Error ? e.message : String(e)}`.slice(0, 200))
    return
  }
  counters.bytesDown += enc.length
  warn('tg-proxy', `[${label}] reporting MTProto transport error=${code} to client`)
  try {
    const wrote = io.write(enc)
    if (wrote !== false || io.destroyed) return
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        cleanup()
        resolve()
      }, 800)
      timer.unref?.()
      const done = (): void => {
        cleanup()
        resolve()
      }
      const cleanup = (): void => {
        clearTimeout(timer)
        try {
          io.removeListener('drain', done)
        } catch {
          /* ignore */
        }
        try {
          io.removeListener('close', done)
        } catch {
          /* ignore */
        }
        try {
          io.removeListener('error', done)
        } catch {
          /* ignore */
        }
      }
      try {
        io.once('drain', done)
        io.once('close', done)
        io.once('error', done)
      } catch {
        cleanup()
        resolve()
      }
    })
  } catch {
    /* best effort */
  }
}

async function cfProxyFallback(io: BridgeSocket, relayInit: Buffer, ctx: CryptoCtx, splitter: MsgSplitter | null, label: string, dc: number, isMedia: boolean, setup: ClientSetup, transport?: { code: number | null }): Promise<boolean> {
  const mediaTag = isMedia ? ' media' : ''
  const domains = balancer.getDomainsForDc(dc)
  const retrySingleDomain = !activeNoSecure && domains.length === 1
  if (retrySingleDomain) domains.push(domains[0])
  const tlsFirst = cfTlsScore >= 0
  let timeouts = 0
  for (const [index, base] of domains.entries()) {
    const alternate = timeouts % 2 !== 0 || (retrySingleDomain && index === 1 && timeouts === 0)
    const secure = !activeNoSecure && (tlsFirst !== alternate)
    // Share cooldown across DCs, but keep TLS and plain HTTP independent.
    const key = `${base}:${secure}`
    const retryAt = cfTimeoutUntil.get(key)
    if (retryAt !== undefined) {
      if (performance.now() < retryAt) continue
      cfTimeoutUntil.set(key, Infinity)
    }
    const domain = `kws${dc}.${base}`
    let ws: RawWebSocket
    try {
      ws = await RawWebSocket.connect(domain, domain, CF_PROXY_ATTEMPT_TIMEOUTS_MS[timeouts], TG_PROXY_WS_PATH, undefined, activeHwm, secure, setup.signal)
    } catch (e) {
      setup.signal.throwIfAborted()
      if (e instanceof WsConnectTimeout) {
        const now = performance.now()
        for (const [oldKey, until] of cfTimeoutUntil) {
          if (until + CF_PROXY_TIMEOUT_COOLDOWN_MS <= now) cfTimeoutUntil.delete(oldKey)
        }
        if (retryAt !== undefined || !cfTimeoutUntil.has(key)) cfTimeoutUntil.set(key, now + CF_PROXY_TIMEOUT_COOLDOWN_MS)
        warn('tg-proxy', `[${label}] DC${dc}${mediaTag} CF proxy timed out (${secure ? 'TLS' : 'HTTP'})`)
        if (++timeouts >= CF_PROXY_ATTEMPT_TIMEOUTS_MS.length) break
        continue
      }
      cfTimeoutUntil.delete(key)
      const tcode = transportCodeFromHandshake(e)
      if (tcode !== null) {
        if (transport) transport.code = tcode
        counters.wsErrors += 1
        warn('tg-proxy', `[${label}] DC${dc}${mediaTag} CF proxy transport error=${tcode} (no cooldown)`.slice(0, 300))
      } else {
        warn('tg-proxy', censorDomains(`[${label}] DC${dc}${mediaTag} CF proxy failed: ${String(e)}`).slice(0, 300))
      }
      if (retrySingleDomain) break
      continue
    } finally {
      if (retryAt !== undefined && cfTimeoutUntil.get(key) === Infinity) cfTimeoutUntil.set(key, retryAt)
    }
    cfTimeoutUntil.delete(key)
    cfTlsScore += secure ? 1 : -1
    if (balancer.updateDomainForDc(dc, base)) info('tg-proxy', `[${label}] Switched active CF domain`)
    info('tg-proxy', `[${label}] DC${dc}${mediaTag} -> CF proxy (${secure ? 'TLS' : 'HTTP'})`)
    counters.cf += 1
    await runWsSession(io, ws, relayInit, ctx, splitter, label, dc, isMedia, setup)
    return true
  }
  return false
}

/**
 * Cloudflare Worker fallback (`--cfproxy-worker-domain`): the worker relays
 * to `dst` itself, so we open WS straight to the worker with
 * `/apiws?dst=<ip>&dc=<n>` (mirrors `_cfproxy_worker_fallback`, no splitting).
 */
async function cfWorkerFallback(
  io: BridgeSocket,
  relayInit: Buffer,
  ctx: CryptoCtx,
  label: string,
  dc: number,
  isMedia: boolean,
  fallbackDst: string,
  setup: ClientSetup,
  isTestDc: boolean,
  transport?: { code: number | null }
): Promise<boolean> {
  const mediaTag = isMedia ? ' media' : ''
  if (activeWorkerDomains.length === 0) return false
  // Pooled worker socket first (test DCs never use the pool, like upstream).
  const pooled = isTestDc ? null : cfWorkerPool.get(dc)
  if (!isTestDc) cfWorkerPool.scheduleRefill(dc, fallbackDst, activeWorkerDomains)
  if (pooled) {
    info('tg-proxy', `[${label}] DC${dc}${mediaTag} -> CF worker pool hit for ${fallbackDst}`)
    counters.cf += 1
    await runWsSession(io, pooled.ws, relayInit, ctx, null, label, dc, isMedia, setup)
    return true
  }
  const conn = await cfWorkerPool.connectOne(activeWorkerDomains, fallbackDst, dc, setup.signal, (e) => {
    const tcode = transportCodeFromHandshake(e)
    if (tcode !== null) {
      if (transport) transport.code = tcode
      counters.wsErrors += 1
    }
    warn('tg-proxy', censorDomains(`[${label}] DC${dc}${mediaTag} CF worker failed: ${String(e)}`).slice(0, 300))
  })
  if (!conn) return false
  info('tg-proxy', `[${label}] DC${dc}${mediaTag} -> CF worker for ${fallbackDst}`)
  counters.cf += 1
  await runWsSession(io, conn.ws, relayInit, ctx, null, label, dc, isMedia, setup)
  return true
}

async function runWsSession(
  io: BridgeSocket, ws: RawWebSocket, relayInit: Buffer, ctx: CryptoCtx, splitter: MsgSplitter | null,
  label: string, dc: number, isMedia: boolean, setup: ClientSetup
): Promise<void> {
  try {
    await ws.sendInit(relayInit, setup.signal)
    setup.ready()
    await bridgeWs(io, ws, ctx, splitter, label, dc, isMedia, setup.signal)
  } finally {
    ws.destroy()
  }
}

async function tcpFallback(io: BridgeSocket, relayInit: Buffer, ctx: CryptoCtx, label: string, dc: number, isMedia: boolean, dst: string, setup: ClientSetup): Promise<boolean> {
  const mediaTag = isMedia ? ' media' : ''
  info('tg-proxy', `[${label}] DC${dc}${mediaTag} -> TCP fallback to ${dst}:443`)
  let remote: net.Socket | undefined
  const initSignal = AbortSignal.any([setup.signal, AbortSignal.timeout(TCP_FALLBACK_TIMEOUT_MS)])
  const abort = (): void => { remote?.destroy() }
  try {
    remote = await connectTcp(dst, 443, TCP_FALLBACK_TIMEOUT_MS, activeHwm, initSignal)
    initSignal.addEventListener('abort', abort, { once: true })
    initSignal.throwIfAborted()
    await writeSocket(remote, relayInit)
    initSignal.removeEventListener('abort', abort)
    setup.ready()
    counters.tcpFallback += 1
    await bridgeTcp(io, remote, ctx)
    return true
  } catch (e) {
    setup.signal.throwIfAborted()
    warn('tg-proxy', `[${label}] TCP fallback to ${dst}:443 failed: ${e instanceof Error ? e.message : String(e)}`.slice(0, 300))
    return false
  } finally {
    initSignal.removeEventListener('abort', abort)
    remote?.destroy()
  }
}

/** Fallback chain: CF-worker → CF-proxy → direct TCP (mirrors `do_fallback`). */
async function doFallback(
  io: BridgeSocket,
  relayInit: Buffer,
  ctx: CryptoCtx,
  splitter: MsgSplitter | null,
  label: string,
  dc: number,
  isTestDc: boolean,
  isMedia: boolean,
  setup: ClientSetup,
  transport?: { code: number | null }
): Promise<boolean> {
  setup.signal.throwIfAborted()
  const ipTable = isTestDc ? TG_PROXY_DC_TEST_IPS : TG_PROXY_DC_FALLBACK_IPS
  const dst = ipTable[dc]
  if (activeWorkerDomains.length > 0 && dst) {
    if (await cfWorkerFallback(io, relayInit, ctx, label, dc, isMedia, dst, setup, isTestDc, transport)) return true
  }
  if (cfEnabled && !isTestDc) {
    if (await cfProxyFallback(io, relayInit, ctx, splitter, label, dc, isMedia, setup, transport)) return true
  }
  if (dst) {
    if (await tcpFallback(io, relayInit, ctx, label, dc, isMedia, dst, setup)) return true
  }
  return false
}

async function handleClient(client: net.Socket, secret: Buffer, controller: AbortController): Promise<void> {
  counters.total += 1
  counters.active += 1
  let label = `${client.remoteAddress ?? '?'}:${client.remotePort ?? '?'}`
  client.setNoDelay(true)
  const { signal } = controller
  const disconnected = (): void => controller.abort()
  const bufferUntilReady = (): void => { /* retain any pipelined bytes in the socket */ }
  const releaseSetup = (): void => {
    client.removeListener('end', disconnected)
    client.removeListener('readable', bufferUntilReady)
  }
  const beginSetup = (): void => {
    client.once('end', disconnected)
    client.on('readable', bufferUntilReady)
  }
  const setup: ClientSetup = {
    signal,
    ready() {
      signal.throwIfAborted()
      releaseSetup()
    }
  }
  client.once('close', disconnected)
  client.on('error', disconnected)
  try {
    if (activeProxyProtocol) {
      // Behind nginx/haproxy: consume the `PROXY TCP4/6 ...` line first.
      // Upstream always calls readline() here, so a direct client that
      // omits the header either corrupts its 64-byte init (binary contains
      // 0x0A) or hangs until timeout (no 0x0A in 64 random bytes, ~78%).
      // We peek at the first 6 bytes instead: only a real `PROXY ` prefix
      // enters the line reader, everything else is pushed back untouched.
      try {
        const prefix = await readTcpExactly(client, 6, CLIENT_INIT_TIMEOUT_MS).catch(() => null)
        if (!prefix) return
        if (prefix.toString('ascii') === 'PROXY ') {
          client.unshift(prefix)
          const { line } = await readTcpLine(client, CLIENT_INIT_TIMEOUT_MS).catch(() => ({ line: '', rest: Buffer.alloc(0) }))
          const parsed = parseProxyV1Line(line)
          if (parsed) {
            label = parsed
            info('tg-proxy', `[${label}] PROXY protocol header accepted`)
          }
          // PROXY UNKNOWN etc: header consumed, handshake follows (rest
          // already re-queued inside readTcpLine).
        } else {
          client.unshift(prefix)
        }
      } catch {
        return
      }
    }

    let handshake: Buffer | null = null
    // IO surface for the bridges: plain socket, or a FakeTLS record session.
    let io: BridgeSocket = client
    if (activeFakeTlsDomain !== '') {
      const first = await readTcpExactly(client, 1, CLIENT_INIT_TIMEOUT_MS).catch(() => null)
      if (!first) return
      if (first[0] === TLS_RECORD_HANDSHAKE) {
        const rest = await readTcpExactly(client, 4, CLIENT_INIT_TIMEOUT_MS).catch(() => null)
        if (!rest) return
        const recLen = rest.readUInt16BE(2)
        const body = await readTcpExactly(client, recLen, CLIENT_INIT_TIMEOUT_MS).catch(() => null)
        if (!body) return
        const hello = Buffer.concat([first, rest, body])
        const verified = verifyClientHello(hello, secret)
        if (!verified || !rememberClientHello(verified.clientRandom)) {
          beginSetup()
          await proxyToMaskingDomain(client, hello, activeFakeTlsDomain, label, setup)
          return
        }
        info('tg-proxy', `[${label}] FakeTLS handshake accepted`)
        await writeSocket(client, buildServerHello(secret, verified.clientRandom, verified.sessionId))
        const session = new FakeTlsSession(client)
        handshake = await session.readExactly(HANDSHAKE_LEN, CLIENT_INIT_TIMEOUT_MS).catch(() => null)
        if (!handshake) return
        io = session
      } else {
        // Plain HTTP against a masking listener → redirect to the real site.
        try {
          await writeSocket(client,
            `HTTP/1.1 301 Moved Permanently\r\nLocation: https://${activeFakeTlsDomain}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`
          )
        } catch {
          /* ignore */
        }
        return
      }
    } else {
      handshake = await readTcpExactly(client, HANDSHAKE_LEN, CLIENT_INIT_TIMEOUT_MS).catch(() => null)
      if (!handshake) return
    }
    const parsed = tryHandshake(handshake, secret)
    if (!parsed) {
      counters.bad += 1
      warn('tg-proxy', `[${label}] bad handshake (wrong secret or proto)`)
      await new Promise<void>((resolve) => {
        const timeout = setTimeout(done, 5000)
        timeout.unref()
        function done(): void {
          clearTimeout(timeout)
          client.removeListener('end', done)
          client.removeListener('close', done)
          resolve()
        }
        client.once('end', done)
        client.once('close', done)
        client.resume()
      })
      return
    }
    beginSetup()
    let dc = parsed.dcId
    const isTestDc = activeForceTestDc || dc >= 10000
    if (dc >= 10000) {
      info('tg-proxy', `[${label}] test DC${dc} -> DC${dc - 10000}`)
      dc -= 10000
    }
    const protoInt =
      parsed.protoTag.equals(PROTO_TAG_ABRIDGED)
        ? PROTO_ABRIDGED_INT
        : parsed.protoTag.equals(PROTO_TAG_INTERMEDIATE)
          ? PROTO_INTERMEDIATE_INT
          : PROTO_PADDED_INTERMEDIATE_INT
    const dcIdx = parsed.isMedia ? -dc : dc
    const relayInit = generateRelayInit(parsed.protoTag, dcIdx)
    const ctx = buildCryptoCtx(parsed.prekeyIv, secret, relayInit)
    const mediaTag = parsed.isMedia ? ' media' : ''
    const dcKey = `${dc}${isTestDc ? 't' : ''}${parsed.isMedia ? 'm' : ''}`
    // Custom `--dc-ip` targets override the built-ins (warmup included).
    // `noDirect` (upstream bare `--dc-ip`) disables direct dials entirely:
    // sessions go straight to the CF-worker / CF-proxy / TCP fallbacks.
    const target = activeNoDirect ? undefined : (activeDcIps[dc] ?? TG_PROXY_DC_IPS[dc])
    const wsPath = isTestDc ? TG_PROXY_WS_PATH_TEST : TG_PROXY_WS_PATH
    const now = performance.now()
    let ws: RawWebSocket | null = null
    let directTransportCode: number | null = null

    // Unknown DC, blacklisted WS or a cooling-down IP → straight to fallback.
    if (target === undefined) {
      info('tg-proxy', `[${label}] DC${dc}${activeNoDirect ? ' direct disabled' : ' not in config'} -> fallback`)
    } else if (wsBlacklist.has(dcKey)) {
      info('tg-proxy', `[${label}] DC${dc}${mediaTag} WS blacklisted -> fallback`)
    } else if (!isTestDc && now < (ipFailUntil.get(target) ?? 0) && cfEnabled) {
      ws = wsPool.get(dc, parsed.isMedia)
      if (ws) info('tg-proxy', `[${label}] DC${dc}${mediaTag} WS IP cooling down, pool hit -> using WS`)
      else info('tg-proxy', `[${label}] DC${dc}${mediaTag} WS IP cooling down -> fallback`)
    } else if (!isTestDc) {
      ws = wsPool.get(dc, parsed.isMedia)
      if (ws) info('tg-proxy', `[${label}] DC${dc}${mediaTag} -> pool hit via ${target}`)
    }

    if (target !== undefined && !wsBlacklist.has(dcKey) && ws === null && (isTestDc || now >= (ipFailUntil.get(target) ?? 0) || !cfEnabled)) {
      const domains = wsDomains(dc, parsed.isMedia)
      const timeout = now < (dcFailUntil.get(dcKey) ?? 0) ? WS_FAIL_TIMEOUT_MS : WS_CONNECT_TIMEOUT_MS
      let failedRedirect = false
      let timedOut = false
      let allRedirects = true
      let sawNonTransportFailure = false
      if (!isTestDc) {
        for (const domain of domains) {
          info('tg-proxy', `[${label}] DC${dc}${mediaTag} -> wss://${domain}${wsPath} via ${target}`)
          try {
            ws = await RawWebSocket.connect(target, domain, timeout, wsPath, undefined, activeHwm, true, signal)
            allRedirects = false
            break
          } catch (e) {
            signal.throwIfAborted()
            const tcode = transportCodeFromHandshake(e)
            if (tcode !== null) {
              directTransportCode = tcode
              counters.wsErrors += 1
              warn('tg-proxy', `[${label}] DC${dc}${mediaTag} WS transport error=${tcode} (no cooldown)`.slice(0, 300))
              continue
            }
            if (e instanceof WsHandshakeError && e.isRedirect) {
              counters.wsErrors += 1
              failedRedirect = true
              warn('tg-proxy', `[${label}] DC${dc}${mediaTag} got ${e.statusCode} from relay -> ${e.location ?? '?'}`.slice(0, 300))
              continue
            }
            if (e instanceof WsConnectTimeout) {
              counters.wsErrors += 1
              timedOut = true
              sawNonTransportFailure = true
              warn('tg-proxy', `[${label}] DC${dc}${mediaTag} WS connect timed out via ${target}`)
              break
            }
            counters.wsErrors += 1
            sawNonTransportFailure = true
            allRedirects = false
            warn('tg-proxy', `[${label}] DC${dc}${mediaTag} WS connect failed: ${e instanceof Error ? e.message : String(e)}`.slice(0, 300))
          }
        }
      } else {
        // Test DCs have no WS relays — go to TCP fallback below.
        ws = null
      }
      if (ws === null && !isTestDc) {
        const transportOnly = directTransportCode !== null && !sawNonTransportFailure && !timedOut && !failedRedirect
        if (transportOnly) {
          // Mirror upstream: transport errors never cool down the route —
          // the `-code` below lets the client retry instead of stalling.
          info('tg-proxy', `[${label}] DC${dc}${mediaTag} WS transport-only failure, no cooldown`)
        } else if (timedOut && target) {
          ipFailUntil.set(target, now + IP_FAIL_COOLDOWN_MS)
          info('tg-proxy', `[${label}] DC${dc}${mediaTag} WS to ${target} timed out, cooldown 3600s`)
        } else if (failedRedirect && allRedirects) {
          wsBlacklist.add(dcKey)
          warn('tg-proxy', `[${label}] DC${dc}${mediaTag} blacklisted for WS (all redirects)`)
        } else if (sawNonTransportFailure || failedRedirect) {
          dcFailUntil.set(dcKey, now + DC_FAIL_COOLDOWN_MS)
          info('tg-proxy', `[${label}] DC${dc}${mediaTag} WS failed, cooldown 60s`)
        }
      }
      if (ws !== null && target) ipFailUntil.delete(target)
      if (ws !== null) wsPool.reportSuccess(dc, parsed.isMedia)
    }

    if (ws === null) {
      let splitter: MsgSplitter | null = null
      try {
        splitter = new MsgSplitter(protoInt)
      } catch {
        splitter = null
      }
      const fallbackTransport: { code: number | null } = { code: null }
      const ok = await doFallback(io, relayInit, ctx, splitter, label, dc, isTestDc, parsed.isMedia, setup, fallbackTransport)
      if (!ok) {
        // WS analogue of upstream v1.11.1: deliver the endpoint `-code`
        // so media loading continues instead of stalling on EOF.
        const reportCode = fallbackTransport.code ?? directTransportCode
        if (reportCode !== null) {
          await sendTransportErrorToNative(io, ctx, parsed.protoTag, reportCode, label)
          return
        }
        warn('tg-proxy', `[${label}] DC${dc}${mediaTag} no fallback available`)
        return
      }
      info('tg-proxy', `[${label}] DC${dc}${mediaTag} fallback closed`)
      return
    }

    counters.ws += 1
    wsPool.reportSuccess(dc, parsed.isMedia)
    if (target && !signal.aborted) wsPool.scheduleRefill(dc, parsed.isMedia, target, wsDomains(dc, parsed.isMedia))
    let splitter: MsgSplitter | null = null
    try {
      splitter = new MsgSplitter(protoInt)
    } catch {
      splitter = null
    }
    await runWsSession(io, ws, relayInit, ctx, splitter, label, dc, parsed.isMedia, setup)
  } catch (e) {
    if (!signal.aborted) err('tg-proxy', `[${label}] unexpected: ${e instanceof Error ? e.message : String(e)}`.slice(0, 500))
  } finally {
    counters.active = Math.max(0, counters.active - 1)
    releaseSetup()
    client.destroy()
  }
}

// ---------------------------------------------------------------------------
// Public lifecycle API (used by ipc-handlers / index.ts)
// ---------------------------------------------------------------------------

/**
 * Start the proxy listener. Resolves when the socket is bound.
 * @throws on invalid secret or when the port cannot be bound.
 */
export function startTgProxy(opts: TgProxyStartOptions): Promise<{ host: string; port: number }> {
  return queueLifecycle(() => startProxy(opts))
}

function queueLifecycle<T>(operation: () => Promise<T>): Promise<T> {
  const result = lifecycle.then(operation)
  lifecycle = result.catch(() => undefined)
  return result
}

async function startProxy(opts: TgProxyStartOptions): Promise<{ host: string; port: number }> {
  const host = (opts.host ?? TG_PROXY_DEFAULT_HOST).trim() || TG_PROXY_DEFAULT_HOST
  const port = normalizeTgPort(opts.port)
  const secretHex = opts.secret.trim().toLowerCase()
  if (!isValidTgSecret(secretHex)) throw new Error('Invalid TG proxy secret — must be 32 hex characters')
  if (isTgProxyRunning()) {
    if (listenPort === port && listenHost === host) return { host, port }
    await stopProxy()
  }
  const secret = Buffer.from(secretHex, 'hex')
  cfEnabled = opts.cfProxyEnabled !== false
  activeDcIps = { ...(opts.dcIps ?? {}) }
  activePoolSize = opts.poolSize === undefined ? WS_POOL_SIZE : Math.max(0, Math.min(32, Math.floor(opts.poolSize)))
  activeHwm = opts.highWaterMark !== undefined && opts.highWaterMark > 0 ? Math.floor(opts.highWaterMark) : 0
  activeWorkerDomains = normalizeDomainEntries(opts.workerDomains).map((domain) => domain.toLowerCase())
  activeFakeTlsDomain = (opts.fakeTlsDomain ?? '').trim().toLowerCase()
  activeForceTestDc = opts.forceTestDc === true
  activeProxyProtocol = opts.proxyProtocol === true
  activeNoSecure = opts.noSecure === true
  activeNoDirect = opts.noDirect === true
  Object.assign(counters, freshCounters())
  wsBlacklist.clear()
  dcFailUntil.clear()
  ipFailUntil.clear()
  cfTimeoutUntil.clear()
  cfTlsScore = 0
  balancer.reset()

  const userCfDomains = [...(opts.cfDomains ?? [])]
  balancer.updateDomainsList(userCfDomains.length > 0 ? userCfDomains : defaultCfProxyDomains())

  const srv = net.createServer((client) => {
    if (server !== srv) {
      client.destroy()
      return
    }
    const controller = new AbortController()
    const task = handleClient(client, secret, controller)
      .catch((e: unknown) => { err('tg-proxy', `client handler failed: ${String(e)}`.slice(0, 300)) })
      .finally(() => clients.delete(client))
    clients.set(client, { controller, task })
  })
  srv.on('error', (e: Error) => {
    lastError = e.message.slice(0, 300)
    err('tg-proxy', `listener error: ${lastError}`)
  })
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject)
    srv.listen(port, host, () => {
      srv.removeListener('error', reject)
      resolve()
    })
  }).catch((e: unknown) => {
    lastError = e instanceof Error ? e.message : String(e)
    throw new Error(`Cannot listen on ${host}:${port} — ${lastError}`.slice(0, 300))
  })

  server = srv
  running = true
  listenHost = host
  listenPort = (srv.address() as net.AddressInfo | null)?.port ?? port
  startedAt = new Date().toISOString()
  lastError = null
  activeSecret = secretHex
  if (cfEnabled && userCfDomains.length === 0) {
    const controller = new AbortController()
    cfRefreshController = controller
    void refreshCfProxyDomains(controller)
    cfRefreshTimer = setInterval(() => { void refreshCfProxyDomains(controller) }, 3600 * 1000)
    cfRefreshTimer.unref()
  }
  const linkHost = getLinkHost(listenHost)
  info('tg-proxy', `Listening on ${listenHost}:${listenPort} (secret ${secretHex.slice(0, 6)}…). Connect: ${buildTgLink(linkHost, listenPort, secretHex, activeFakeTlsDomain)}`)
  info(
    'tg-proxy',
    `Target DCs: ${activeNoDirect ? 'none (fallbacks only)' : Object.entries({ ...TG_PROXY_DC_IPS, ...activeDcIps }).map(([dc, ip]) => `DC${dc}:${ip}`).join(', ')}. ` +
      `CF fallback: ${cfEnabled ? 'on' : 'off'}${activeNoSecure ? ' (plain :80)' : ''}${activeFakeTlsDomain !== '' ? `, FakeTLS: ${activeFakeTlsDomain}` : ''}` +
      `${activeForceTestDc ? ', force-test-dc' : ''}${activeProxyProtocol ? ', proxy-protocol' : ''}${activeNoDirect ? ', no-direct' : ''}`
  )
  // Pre-warm idle WS sockets in the background (best effort, never blocks).
  try {
    const targets = { ...TG_PROXY_DC_IPS, ...activeDcIps }
    // With `noDirect` there is nothing to pre-warm for direct dials; worker
    // pool warmup (fallback dsts) still applies.
    if (!activeNoDirect) wsPool.warmup(targets)
    if (activeWorkerDomains.length > 0 && !activeForceTestDc) {
      for (const [dc, dst] of Object.entries(TG_PROXY_DC_FALLBACK_IPS)) {
        if (activeNoDirect || !targets[Number(dc)]) cfWorkerPool.scheduleRefill(Number(dc), dst, activeWorkerDomains)
      }
    }
  } catch {
    /* ignore */
  }
  return { host: listenHost, port: listenPort }
}

/** Stop the listener and drop all sessions (never throws). */
export function stopTgProxy(): Promise<void> {
  return queueLifecycle(stopProxy)
}

async function stopProxy(): Promise<void> {
  const srv = server
  server = null
  running = false
  startedAt = null
  const closed = new Promise<void>((resolve) => {
    if (srv) srv.close(() => resolve())
    else resolve()
  })
  if (cfRefreshTimer) {
    clearInterval(cfRefreshTimer)
    cfRefreshTimer = null
  }
  cfRefreshController?.abort()
  cfRefreshController = null
  const sessions = [...clients]
  for (const [socket, { controller }] of sessions) {
    controller.abort()
    socket.destroy()
  }
  await Promise.all([closed, wsPool.clear(), cfWorkerPool.clear(), ...sessions.map(([, { task }]) => task)])
  Object.assign(counters, freshCounters())
  if (srv) info('tg-proxy', 'Proxy stopped.')
}

/** Snapshot for the renderer/tray. Never throws. */
export function getTgProxyStatus(): { status: TgProxyStatus; stats: TgProxyStats } {
  const stats = getTgProxyStats()
  let status: TgProxyStatus = 'stopped'
  if (running && server !== null) status = 'running'
  else if (lastError) status = 'error'
  return { status, stats }
}

export function getTgProxyStats(): TgProxyStats {
  return {
    running: running && server !== null,
    host: listenHost,
    port: listenPort,
    connectionsTotal: counters.total,
    connectionsActive: counters.active,
    connectionsWs: counters.ws,
    connectionsTcpFallback: counters.tcpFallback,
    connectionsCf: counters.cf,
    connectionsBad: counters.bad,
    connectionsMasked: counters.masked,
    wsErrors: counters.wsErrors,
    bytesUp: counters.bytesUp,
    bytesDown: counters.bytesDown,
    startedAt,
    lastError,
    poolHits: counters.poolHits,
    poolMisses: counters.poolMisses,
    cfPoolHits: counters.cfPoolHits,
    cfPoolMisses: counters.cfPoolMisses,
    connectionsFronting: counters.fronting
  }
}

/** Active secret (for the `tg://proxy` link). Empty when never started. */
export function getTgProxySecret(): string {
  return activeSecret
}
