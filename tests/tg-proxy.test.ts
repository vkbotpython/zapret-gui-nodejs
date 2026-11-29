/** Unit tests for the built-in Telegram MTProto→WS proxy (pure helpers + lifecycle). */
import { afterEach, describe, it, expect, vi } from 'vitest'
import crypto from 'node:crypto'
import net from 'node:net'
import {
  AesCtr,
  CfWorkerPool,
  FakeTlsSession,
  MsgSplitter,
  RawWebSocket,
  buildCfWorkerPath,
  buildCryptoCtx,
  buildServerHello,
  buildTgLink,
  buildWsFrame,
  decodeCfDomain,
  defaultCfProxyDomains,
  encodeReply,
  encodeTransportError,
  generateRelayInit,
  generateTgSecret,
  getTgProxyStats,
  getTgProxyStatus,
  isTgProxyRunning,
  isTransportHttpStatus,
  isValidDomain,
  isValidTgSecret,
  MtprotoTransportError,
  normalizeDcIpEntries,
  normalizeDomainEntries,
  normalizeOptionalDomain,
  normalizeTgHost,
  normalizeTgPort,
  parseDcIpList,
  parseDomainList,
  parseProxyV1Line,
  readTcpExactly,
  readTcpLine,
  shuffled,
  startTgProxy,
  stopTgProxy,
  tgStartOptsFromSettings,
  transportCodeFromHandshake,
  tryHandshake,
  verifyClientHello,
  wrapTlsRecords,
  wsDomains,
  WsConnectTimeout,
  WsHandshakeError,
  xorMask
} from '../src/main/tg-proxy'
import { getTrayLabels, tgProxyActionsState, tgStatusLabel, trayTooltip } from '../src/main/tray'
import { TG_PROXY_DC_FALLBACK_IPS } from '../src/shared/constants'

describe('normalizeTgPort', () => {
  it('accepts valid ports', () => {
    expect(normalizeTgPort(1443)).toBe(1443)
    expect(normalizeTgPort('8080')).toBe(8080)
    expect(normalizeTgPort(1)).toBe(1)
    expect(normalizeTgPort(65535)).toBe(65535)
  })

  it('falls back to 1443 for garbage', () => {
    expect(normalizeTgPort(0)).toBe(1443)
    expect(normalizeTgPort(70000)).toBe(1443)
    expect(normalizeTgPort('abc')).toBe(1443)
    expect(normalizeTgPort(undefined)).toBe(1443)
    expect(normalizeTgPort(-5)).toBe(1443)
  })
})

describe('tg secret helpers', () => {
  it('generates valid 32-hex secrets', () => {
    const s = generateTgSecret()
    expect(s).toMatch(/^[0-9a-f]{32}$/)
    expect(isValidTgSecret(s)).toBe(true)
    expect(isValidTgSecret('  ' + s.toUpperCase() + '  ')).toBe(true)
  })

  it('rejects malformed secrets', () => {
    expect(isValidTgSecret('')).toBe(false)
    expect(isValidTgSecret('zz'.repeat(16))).toBe(false)
    expect(isValidTgSecret('abcd')).toBe(false)
  })

  it('builds tg://proxy links', () => {
    expect(buildTgLink('127.0.0.1', 1443, 'a'.repeat(32))).toBe(
      `tg://proxy?server=127.0.0.1&port=1443&secret=dd${'a'.repeat(32)}`
    )
  })
})

describe('wsDomains', () => {
  it('orders plain relays first for normal DCs', () => {
    expect(wsDomains(2, false)).toEqual(['kws2.web.telegram.org', 'kws2-1.web.telegram.org'])
  })

  it('orders -1 first for media DCs', () => {
    expect(wsDomains(4, true)).toEqual(['kws4-1.web.telegram.org', 'kws4.web.telegram.org'])
  })

  it('maps DC203 onto DC2 relays', () => {
    expect(wsDomains(203, false)).toEqual(['kws2.web.telegram.org', 'kws2-1.web.telegram.org'])
  })
})

describe('parseDcIpList', () => {
  it('parses DC:IP entries', () => {
    expect(parseDcIpList(['2:149.154.167.220', '4:149.154.167.220'])).toEqual({
      2: '149.154.167.220',
      4: '149.154.167.220'
    })
  })

  it('throws on malformed entries', () => {
    expect(() => parseDcIpList(['nope'])).toThrow()
    expect(() => parseDcIpList(['2:not-an-ip'])).toThrow()
  })
})

describe('CF domain pool', () => {
  it('decodes the built-in obfuscated list', () => {
    const domains = defaultCfProxyDomains()
    expect(domains.length).toBe(20)
    for (const d of domains) {
      expect(d.endsWith('.co.uk')).toBe(true)
    }
    expect(new Set(domains).size).toBe(domains.length)
  })

  it('passes plain domains through', () => {
    expect(decodeCfDomain('example.org')).toBe('example.org')
  })
})

describe('AesCtr', () => {
  it('round-trips and keeps keystream position across updates', () => {
    const key = crypto.randomBytes(32)
    const iv = crypto.randomBytes(16)
    const msg = crypto.randomBytes(100)
    const enc = new AesCtr(key, iv)
    const c1 = enc.update(msg.subarray(0, 40))
    const c2 = enc.update(msg.subarray(40))
    const dec = new AesCtr(key, iv)
    expect(Buffer.concat([dec.update(c1), dec.update(c2)])).toEqual(msg)
  })
})

/**
 * Craft a client obfuscated init packet like Telegram Desktop does
 * (obfuscated2): the first 56 bytes stay plaintext-random, the key is
 * sha256(packet[8:40] + secret), and only the 8-byte tail carries the
 * encrypted proto tag + DC index.
 */
function craftClientHandshake(secret: Buffer, dcIdx: number, tag: Buffer): { packet: Buffer; prekeyIv: Buffer } {
  const rnd = crypto.randomBytes(64)
  const prekey = Buffer.from(rnd.subarray(SKIP_OFF, SKIP_OFF + PREKEY_OFF))
  const iv = Buffer.from(rnd.subarray(SKIP_OFF + PREKEY_OFF, SKIP_OFF + PREKEY_OFF + IV_OFF))
  const key = crypto.createHash('sha256').update(Buffer.concat([prekey, secret])).digest()
  const enc = new AesCtr(key, iv)
  const encryptedFull = enc.update(Buffer.from(rnd))
  const tailPlain = Buffer.concat([Buffer.from(tag), Buffer.alloc(2), crypto.randomBytes(2)])
  tailPlain.writeInt16LE(dcIdx, 4)
  const out = Buffer.from(rnd)
  for (let i = 0; i < 8; i++) {
    out[56 + i] = tailPlain[i] ^ (encryptedFull[56 + i] ^ rnd[56 + i])
  }
  return { packet: out, prekeyIv: Buffer.concat([prekey, iv]) }
}

const SKIP_OFF = 8
const PREKEY_OFF = 32
const IV_OFF = 16

describe('tryHandshake', () => {
  it('extracts DC id and media flag', () => {
    const secret = crypto.randomBytes(16)
    const tag = Buffer.from([0xef, 0xef, 0xef, 0xef])
    const { packet, prekeyIv } = craftClientHandshake(secret, -4, tag)
    const parsed = tryHandshake(packet, secret)
    expect(parsed).not.toBeNull()
    expect(parsed?.dcId).toBe(4)
    expect(parsed?.isMedia).toBe(true)
    expect(parsed?.protoTag).toEqual(tag)
    expect(parsed?.prekeyIv).toEqual(prekeyIv)
  })

  it('rejects wrong secrets and unknown tags', () => {
    const secret = crypto.randomBytes(16)
    const { packet } = craftClientHandshake(secret, 2, Buffer.from([0xee, 0xee, 0xee, 0xee]))
    expect(tryHandshake(packet, crypto.randomBytes(16))).toBeNull()
    expect(tryHandshake(Buffer.alloc(64, 1), secret)).toBeNull()
    expect(tryHandshake(Buffer.alloc(10), secret)).toBeNull()
  })
})

describe('generateRelayInit + buildCryptoCtx', () => {
  it('produces a verifiable upstream init and crypto context', () => {
    const tag = Buffer.from([0xdd, 0xdd, 0xdd, 0xdd])
    const relay = generateRelayInit(tag, 2)
    expect(relay.length).toBe(64)
    // Decrypt with the raw relay key (no keystream fast-forward: the init
    // itself is encrypted from position 0). Tail must carry proto + DC.
    const dec = new AesCtr(relay.subarray(8, 40), relay.subarray(40, 56))
    const plain = dec.update(Buffer.from(relay))
    expect(plain.subarray(56, 60)).toEqual(tag)
    expect(plain.readInt16LE(60)).toBe(2)
    // Context derives without throwing.
    const secret = crypto.randomBytes(16)
    const { prekeyIv } = craftClientHandshake(secret, 2, Buffer.from([0xef, 0xef, 0xef, 0xef]))
    expect(() => buildCryptoCtx(prekeyIv, secret, relay)).not.toThrow()
  })
})

describe('MsgSplitter (no duplicate AES — plain comes from the bridge)', () => {
  function relayCipher(relay: Buffer): AesCtr {
    const c = new AesCtr(relay.subarray(8, 40), relay.subarray(40, 56))
    c.update(Buffer.alloc(64, 0))
    return c
  }

  function frameAbridged(payload: Buffer): Buffer {
    const words = payload.length / 4
    if (words < 0x7f) return Buffer.concat([Buffer.from([words]), payload])
    const head = Buffer.alloc(4)
    head[0] = 0x7f
    head.writeUIntLE(words, 1, 3)
    return Buffer.concat([head, payload])
  }

  function frameIntermediate(payload: Buffer): Buffer {
    const head = Buffer.alloc(4)
    head.writeUInt32LE(payload.length, 0)
    return Buffer.concat([head, payload])
  }

  function splitStream(proto: number, packets: Buffer[], chunkSizes?: number[]): { stream: Buffer; parts: Buffer[]; splitter: MsgSplitter } {
    const relay = generateRelayInit(Buffer.from([0xef, 0xef, 0xef, 0xef]), 2)
    const splitter = new MsgSplitter(proto)
    const cipher = relayCipher(relay)
    const plain = Buffer.concat(packets)
    const stream = cipher.update(plain)
    let chunks: Buffer[] = [stream]
    if (chunkSizes) {
      chunks = []
      let off = 0
      for (const size of chunkSizes) {
        chunks.push(stream.subarray(off, off + size))
        off += size
      }
      if (off < stream.length) chunks.push(stream.subarray(off))
    }
    const parts: Buffer[] = []
    let off = 0
    for (const chunk of chunks) {
      parts.push(...splitter.split(Buffer.from(chunk), plain.subarray(off, off + chunk.length)))
      off += chunk.length
    }
    return { stream, parts, splitter }
  }

  it('splits abridged packets, even across chunk boundaries', () => {
    const relay = generateRelayInit(Buffer.from([0xef, 0xef, 0xef, 0xef]), 2)
    const cipher = relayCipher(relay)
    // Abridged packet: length byte 0x02 → 8 payload bytes.
    const plain = Buffer.concat([Buffer.from([0x02]), crypto.randomBytes(8)])
    const wire = cipher.update(plain)
    expect(wire.length).toBe(9)
    const s1 = new MsgSplitter(0xefefefef)
    expect(s1.split(wire, plain)).toEqual([wire])
    // Same packet delivered in two TCP chunks.
    const cipher2 = relayCipher(relay)
    void cipher2
    const s2 = new MsgSplitter(0xefefefef)
    expect(s2.split(wire.subarray(0, 5), plain.subarray(0, 5))).toEqual([])
    expect(s2.split(wire.subarray(5), plain.subarray(5))).toEqual([wire])
  })

  it('splits intermediate packets with a 4-byte length prefix', () => {
    const relay = generateRelayInit(Buffer.from([0xee, 0xee, 0xee, 0xee]), 2)
    const cipher = relayCipher(relay)
    const plain = Buffer.concat([Buffer.from([0x08, 0x00, 0x00, 0x00]), crypto.randomBytes(8)])
    const wire = cipher.update(plain)
    const s = new MsgSplitter(0xeeeeeeee)
    expect(s.split(wire, plain)).toEqual([wire])
  })

  it('flushes incomplete tails', () => {
    const s = new MsgSplitter(0xefefefef)
    const tail = Buffer.from([1, 2, 3])
    // 0x01 claims a 4-byte payload but only 3 bytes arrive → buffered.
    expect(s.split(tail, tail)).toEqual([])
    expect(s.flush()).toEqual([tail])
  })

  it('returns nothing for empty chunks and disables on zero-length packets', () => {
    const s = new MsgSplitter(0xeeeeeeee)
    expect(s.split(Buffer.alloc(0), Buffer.alloc(0))).toEqual([])
    const plain = Buffer.concat([Buffer.from([0, 0, 0, 0]), Buffer.from('tail')])
    const relay = generateRelayInit(Buffer.from([0xee, 0xee, 0xee, 0xee]), 2)
    const wire = relayCipher(relay).update(plain)
    expect(s.split(wire, plain)).toEqual([wire])
    expect(s.split(Buffer.from('raw'), Buffer.from('raw'))).toEqual([Buffer.from('raw')])
  })

  it('splits multi-packet streams and preserves framing across arbitrary chunking', () => {
    const packets = [frameAbridged(crypto.randomBytes(4)), frameAbridged(crypto.randomBytes(16)), frameAbridged(crypto.randomBytes(40))]
    const { stream, parts } = splitStream(0xefefefef, packets)
    expect(parts.length).toBe(3)
    expect(Buffer.concat(parts)).toEqual(stream)
    expect(parts.map((p) => p.length)).toEqual([5, 17, 41])

    const ipackets = Array.from({ length: 8 }, (_, i) => frameIntermediate(Buffer.alloc(16, i)))
    const chunked = splitStream(0xeeeeeeee, ipackets, [7, 3, 50, 11])
    expect(Buffer.concat(chunked.parts)).toEqual(chunked.stream)
    expect(chunked.parts.length).toBe(8)
  })

  it('keeps extended/quick-ack headers split across TCP segments', () => {
    for (const [proto, frame] of [
      [0xefefefef, frameAbridged],
      [0xeeeeeeee, frameIntermediate],
      [0xdddddddd, frameIntermediate]
    ] as Array<[number, (p: Buffer) => Buffer]>) {
      for (const size of [16, 512, 65536]) {
        const packet = Buffer.from(frame(crypto.randomBytes(size)))
        if (proto === 0xefefefef) packet[0] |= 0x80
        else packet[3] |= 0x80
        const second = frame(crypto.randomBytes(8))
        for (const headerSplit of [1, 2, 3]) {
          const { stream, parts } = splitStream(proto, [packet, second], [headerSplit, 1, 11, size - 8])
          expect(parts).toEqual([stream.subarray(0, packet.length), stream.subarray(packet.length)])
        }
      }
    }
  })

  it('round-trips re-encryption: decrypted parts decode back to packets', () => {
    for (const [proto, frame] of [
      [0xefefefef, frameAbridged],
      [0xeeeeeeee, frameIntermediate],
      [0xdddddddd, frameIntermediate]
    ] as Array<[number, (p: Buffer) => Buffer]>) {
      const packets = [frame(Buffer.alloc(8, 0x61)), frame(Buffer.alloc(16, 0x62)), frame(crypto.randomBytes(1024)), frame(crypto.randomBytes(32))]
      const relay = generateRelayInit(Buffer.from([0xee, 0xee, 0xee, 0xee]), 2)
      const enc = relayCipher(relay)
      const dec = relayCipher(relay)
      const plain = Buffer.concat(packets)
      const wire = enc.update(plain)
      const splitter = new MsgSplitter(proto)
      const parts = splitter.split(wire, plain)
      expect(parts.length).toBe(packets.length)
      expect(parts.map((p) => dec.update(Buffer.from(p)))).toEqual(packets)
      // Incomplete tail stays buffered until flush (upstream WsReencryptTest).
      const tailPlain = frame(crypto.randomBytes(32)).subarray(0, 7)
      const tailWire = relayCipher(relay).update(tailPlain)
      void tailWire
      const s2Relay = generateRelayInit(Buffer.from([0xee, 0xee, 0xee, 0xee]), 2)
      const s2Enc = relayCipher(s2Relay)
      const fullPlain = Buffer.concat([...packets, tailPlain])
      const fullWire = s2Enc.update(fullPlain)
      const s2 = new MsgSplitter(proto)
      const headEnd = fullWire.length - tailWire.length
      const headParts = s2.split(fullWire.subarray(0, headEnd), fullPlain.subarray(0, headEnd))
      expect(headParts.length).toBe(packets.length)
      expect(s2.split(fullWire.subarray(headEnd), fullPlain.subarray(headEnd))).toEqual([])
      expect(s2.flush()).toEqual([fullWire.subarray(headEnd)])
    }
  })
})

describe('xorMask / buildWsFrame (raw_websocket parity)', () => {
  it('matches byte-wise XOR at fast-path and frame boundaries', () => {
    for (const length of [0, 1, 2, 3, 4, 5, 125, 126, 127, 255, 511, 512, 513, 514, 515, 16384, 65535, 65536, 65537]) {
      const data = Buffer.from(Array.from({ length }, (_, i) => i & 0xff))
      for (const mask of [Buffer.alloc(4, 0), Buffer.alloc(4, 0xff), Buffer.from([0x01, 0x7f, 0x80, 0xff])]) {
        const expected = Buffer.from(data.map((value, index) => value ^ mask[index % 4]))
        expect(xorMask(Buffer.from(data), mask)).toEqual(expected)
      }
    }
  })

  it('round-trips and handles empty payloads', () => {
    const data = Buffer.from(Array.from({ length: 768 }, (_, i) => i & 0xff))
    const mask = Buffer.from([0x01, 0x02, 0x03, 0x04])
    expect(xorMask(xorMask(data, mask), mask)).toEqual(data)
    expect(xorMask(Buffer.alloc(0), mask)).toEqual(Buffer.alloc(0))
  })

  it('encodes masked frames across all length encodings', () => {
    const mask = Buffer.from([0x01, 0x7f, 0x80, 0xff])
    const origRandomBytes = crypto.randomBytes
    try {
      ;(crypto as unknown as { randomBytes: (n: number) => Buffer }).randomBytes = (() => Buffer.from(mask)) as typeof crypto.randomBytes
      for (const length of [1, 125, 126, 511, 512, 513, 65535, 65536]) {
        const payload = Buffer.from(Array.from({ length }, (_, i) => i & 0xff))
        const frame = buildWsFrame(0x2, payload, true)
        let header: Buffer
        if (length < 126) header = Buffer.from([0x82, 0x80 | length])
        else if (length < 65536) header = Buffer.concat([Buffer.from([0x82, 0xfe]), Buffer.from([(length >> 8) & 0xff, length & 0xff])])
        else header = Buffer.concat([Buffer.from([0x82, 0xff]), Buffer.alloc(8)])
        if (length >= 65536) header.writeBigUInt64BE(BigInt(length), 2)
        const masked = Buffer.from(payload.map((value, index) => value ^ mask[index % 4]))
        expect(frame).toEqual(Buffer.concat([header, mask, masked]))
      }
    } finally {
      ;(crypto as unknown as { randomBytes: (n: number) => Buffer }).randomBytes = origRandomBytes
    }
  })
})

describe('MTProto transport errors (v1.11.1 404-analogue for WS)', () => {
  const ABRIDGED = Buffer.from([0xef, 0xef, 0xef, 0xef])
  const INTERMEDIATE = Buffer.from([0xee, 0xee, 0xee, 0xee])
  const PADDED = Buffer.from([0xdd, 0xdd, 0xdd, 0xdd])

  it('classifies only 403/404/429/444 as transport statuses', () => {
    for (const s of [403, 404, 429, 444]) expect(isTransportHttpStatus(s)).toBe(true)
    for (const s of [200, 101, 301, 302, 500, 503]) expect(isTransportHttpStatus(s)).toBe(false)
    expect(new MtprotoTransportError(-404, 'HTTP 404').code).toBe(-404)
  })

  it('extracts -code from handshake failures', () => {
    expect(transportCodeFromHandshake(new WsHandshakeError(404, 'HTTP/1.1 404 Not Found'))).toBe(-404)
    expect(transportCodeFromHandshake(new WsHandshakeError(429, 'x'))).toBe(-429)
    expect(transportCodeFromHandshake(new WsHandshakeError(302, 'x', {}, 'https://x'))).toBeNull()
    expect(transportCodeFromHandshake(new WsHandshakeError(503, 'x'))).toBeNull()
    expect(transportCodeFromHandshake(new Error('boom'))).toBeNull()
  })

  it('frames -404 per proto tag like _encode_reply', () => {
    const err = Buffer.alloc(4)
    err.writeInt32LE(-404, 0)
    // Abridged: 1-byte prefix (words=1) + 4-byte body.
    expect(encodeTransportError(-404, ABRIDGED)).toEqual(Buffer.concat([Buffer.from([0x01]), err]))
    // Intermediate: 4-byte LE length + body, no padding.
    const inter = encodeTransportError(-404, INTERMEDIATE)
    expect(inter.length).toBe(8)
    expect(inter.readUInt32LE(0)).toBe(4)
    expect(inter.subarray(4)).toEqual(err)
    // Padded-intermediate: length covers random 0-3 pad bytes.
    for (let i = 0; i < 8; i++) {
      const padded = encodeTransportError(-404, PADDED)
      const len = padded.readUInt32LE(0)
      expect(len).toBeGreaterThanOrEqual(4)
      expect(len).toBeLessThanOrEqual(7)
      expect(padded.length).toBe(4 + len)
      expect(padded.subarray(4, 8)).toEqual(err)
    }
    expect(() => encodeTransportError(404, ABRIDGED)).toThrow()
    expect(() => encodeReply(Buffer.alloc(0), ABRIDGED)).toThrow()
  })

  it('round-trips error bodies through encodeReply framing', () => {
    for (const tag of [ABRIDGED, INTERMEDIATE]) {
      for (const code of [-403, -404, -429, -444]) {
        const framed = encodeTransportError(code, tag)
        const body = tag.equals(ABRIDGED) ? framed.subarray(1) : framed.subarray(4)
        expect(body.readInt32LE(0)).toBe(code)
      }
    }
  })
})

describe('readTcpExactly pipelining (dial-gap regression)', () => {
  it('keeps client bytes that arrive while upstream is being dialed', async () => {
    // Telegram Desktop pipelines its first request right after the 64-byte
    // init. The server reads the init, then spends ~300ms dialing upstream
    // with no `data` listener attached. A socket left flowing there DROPS
    // arriving bytes in Node.js → both sides idle forever (^0.0B v0.0B).
    // readTcpExactly must leave the socket paused so nothing is lost.
    const srv = net.createServer()
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
    const port = (srv.address() as net.AddressInfo).port
    const serverSide = new Promise<Buffer>((resolve, reject) => {
      srv.once('connection', (sock) => {
        readTcpExactly(sock, 64, 5000).then((init) => {
          expect(init.length).toBe(64)
          // Simulate the WS-dial gap: no `data` listener for 300ms.
          setTimeout(() => {
            sock.resume()
            const chunks: Buffer[] = []
            sock.on('data', (d: Buffer) => chunks.push(d))
            setTimeout(() => {
              sock.destroy()
              srv.close()
              resolve(Buffer.concat(chunks))
            }, 500)
          }, 300)
        }).catch(reject)
      })
    })
    const payload = crypto.randomBytes(200)
    const c = net.connect({ host: '127.0.0.1', port })
    await new Promise<void>((r) => c.once('connect', r))
    c.write(crypto.randomBytes(64))
    // Lands mid-gap (after the init read resolved, before resume).
    await new Promise((r) => setTimeout(r, 100))
    c.write(payload)
    const got = await serverSide
    c.destroy()
    expect(got).toEqual(payload)
  }, 15000)
})

/** Ask the OS for a free port (port 0 is remapped to 1443 by normalize). */
async function getFreePort(): Promise<number> {
  const s = net.createServer()
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  const port = (s.address() as net.AddressInfo).port
  await new Promise<void>((r) => s.close(() => r()))
  return port
}

describe('tg-proxy lifecycle (localhost, no upstream)', () => {
  it('starts on an ephemeral port, counts bad handshakes, stops cleanly', async () => {
    const secret = generateTgSecret()
    expect(isTgProxyRunning()).toBe(false)
    const bound = await startTgProxy({ port: await getFreePort(), secret, cfProxyEnabled: false })
    expect(isTgProxyRunning()).toBe(true)
    expect(bound.port).toBeGreaterThan(0)
    expect(getTgProxyStatus().status).toBe('running')

    const badBefore = getTgProxyStats().connectionsBad
    await new Promise<void>((resolve, reject) => {
      const s = net.connect({ host: '127.0.0.1', port: bound.port }, () => {
        s.write(Buffer.alloc(64, 7))
      })
      s.on('error', reject)
      setTimeout(() => {
        s.destroy()
        resolve()
      }, 800)
    })
    // Give the handler a moment to process the bad init packet.
    await new Promise((r) => setTimeout(r, 800))
    expect(getTgProxyStats().connectionsBad).toBeGreaterThanOrEqual(badBefore + 1)

    await stopTgProxy()
    expect(isTgProxyRunning()).toBe(false)
    expect(getTgProxyStatus().status).toBe('stopped')
    await stopTgProxy()
  }, 20000)

  it('rejects invalid secrets and busy ports', async () => {
    await expect(startTgProxy({ port: 1443, secret: 'short' })).rejects.toThrow()
    const secret = generateTgSecret()
    const first = await startTgProxy({ port: await getFreePort(), secret, cfProxyEnabled: false })
    // Same host+port → idempotent.
    await expect(startTgProxy({ port: first.port, secret, cfProxyEnabled: false })).resolves.toEqual({
      host: '127.0.0.1',
      port: first.port
    })
    await stopTgProxy()
  }, 20000)

  it('starts with noSecure + noDirect (v1.10.3 parity) and stops cleanly', async () => {
    const secret = generateTgSecret()
    const bound = await startTgProxy({
      port: await getFreePort(),
      secret,
      cfProxyEnabled: true,
      noSecure: true,
      noDirect: true
    })
    expect(isTgProxyRunning()).toBe(true)
    expect(bound.port).toBeGreaterThan(0)
    await stopTgProxy()
    expect(isTgProxyRunning()).toBe(false)
  }, 20000)
})

describe('new `--host/--dc-ip/--pool-size` validators', () => {
  it('normalizes listen hosts', () => {
    expect(normalizeTgHost('127.0.0.1', 'x')).toBe('127.0.0.1')
    expect(normalizeTgHost('0.0.0.0', 'x')).toBe('0.0.0.0')
    expect(normalizeTgHost('', 'fb')).toBe('fb')
    expect(normalizeTgHost('a b', 'fb')).toBe('fb')
    expect(normalizeTgHost(undefined, 'fb')).toBe('fb')
  })

  it('validates domains', () => {
    expect(isValidDomain('example.com')).toBe(true)
    expect(isValidDomain('a.b.co.uk')).toBe(true)
    expect(isValidDomain('nope')).toBe(false)
    expect(isValidDomain('-bad.com')).toBe(false)
    expect(isValidDomain('')).toBe(false)
  })

  it('splits free-form domain lists', () => {
    expect(parseDomainList('a.com, b.com;c.com d.com\ne.com')).toEqual(['a.com', 'b.com', 'c.com', 'd.com', 'e.com'])
    expect(parseDomainList(['A.com', 'a.com'])).toEqual(['A.com'])
    expect(parseDomainList(undefined)).toEqual([])
  })

  it('keeps only valid DC:IP entries', () => {
    expect(normalizeDcIpEntries(['2:1.2.3.4', 'junk', '2:5.6.7.8'])).toEqual(['2:5.6.7.8'])
    expect(normalizeDcIpEntries('4:9.9.9.9')).toEqual(['4:9.9.9.9'])
    expect(normalizeDcIpEntries(undefined)).toEqual([])
  })

  it('keeps only valid domains', () => {
    expect(normalizeDomainEntries(['ok.com', 'bad..com'])).toEqual(['ok.com'])
    expect(normalizeOptionalDomain('  Example.COM ')).toBe('example.com')
    expect(normalizeOptionalDomain('')).toBe('')
    expect(normalizeOptionalDomain('nope')).toBe('')
  })
})

describe('PROXY protocol + worker path + ee links', () => {
  it('parses PROXY v1 headers', () => {
    expect(parseProxyV1Line('PROXY TCP4 1.2.3.4 5.6.7.8 1234 443')).toBe('1.2.3.4:1234')
    expect(parseProxyV1Line('PROXY TCP6 ::1 ::2 1 2\r')).toBe('::1:1')
    expect(parseProxyV1Line('GET / HTTP/1.1')).toBeNull()
    expect(parseProxyV1Line('PROXY UNKNOWN')).toBeNull()
    expect(parseProxyV1Line('PROXY UDP4 1.1.1.1 2.2.2.2 1 2')).toBeNull()
  })

  it('builds worker paths and ee links', () => {
    expect(buildCfWorkerPath('1.2.3.4', 2)).toBe('/apiws?dst=1.2.3.4&dc=2')
    const secret = 'a'.repeat(32)
    expect(buildTgLink('127.0.0.1', 1443, secret)).toBe(`tg://proxy?server=127.0.0.1&port=1443&secret=dd${secret}`)
    expect(buildTgLink('127.0.0.1', 1443, secret, 'example.com')).toBe(
      `tg://proxy?server=127.0.0.1&port=1443&secret=ee${secret}${Buffer.from('example.com', 'ascii').toString('hex')}`
    )
  })

  it('shuffles without losing elements', () => {
    const src = [1, 2, 3, 4, 5]
    const out = shuffled(src)
    expect([...out].sort()).toEqual(src)
    expect(out).not.toBe(src)
  })

  it('maps settings to start options', () => {
    const opts = tgStartOptsFromSettings({
      port: 1443,
      secret: 'b'.repeat(32),
      cfProxyEnabled: true,
      host: '127.0.0.1',
      dcIps: ['2:9.9.9.9', 'junk'],
      poolSize: 2,
      bufferKb: 128,
      cfDomains: ['a.com'],
      workerDomains: ['w.com'],
      fakeTlsDomain: 'example.com',
      forceTestDc: true,
      proxyProtocol: true,
      noSecure: true,
      noDirect: true
    })
    expect(opts.dcIps).toEqual({ 2: '9.9.9.9' })
    expect(opts.poolSize).toBe(2)
    expect(opts.highWaterMark).toBe(128 * 1024)
    expect(opts.fakeTlsDomain).toBe('example.com')
    expect(opts.forceTestDc).toBe(true)
    expect(opts.proxyProtocol).toBe(true)
    expect(opts.noSecure).toBe(true)
    expect(opts.noDirect).toBe(true)
  })

  it('defaults noSecure/noDirect to false when absent', () => {
    const opts = tgStartOptsFromSettings({
      port: 1443,
      secret: 'b'.repeat(32),
      cfProxyEnabled: true,
      host: '127.0.0.1',
      dcIps: [],
      poolSize: 4,
      bufferKb: 256,
      cfDomains: [],
      workerDomains: [],
      fakeTlsDomain: '',
      forceTestDc: false,
      proxyProtocol: false
    })
    expect(opts.noSecure).toBe(false)
    expect(opts.noDirect).toBe(false)
  })

  it('reads PROXY lines with re-queued rest', async () => {
    const srv = net.createServer()
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
    const port = (srv.address() as net.AddressInfo).port
    const serverSide = new Promise<{ line: string; rest: Buffer }>((resolve, reject) => {
      srv.once('connection', (sock) => {
        readTcpLine(sock, 3000).then((v) => {
          sock.destroy()
          srv.close()
          resolve(v)
        }).catch(reject)
      })
    })
    const c = net.connect({ host: '127.0.0.1', port })
    await new Promise<void>((r) => c.once('connect', r))
    c.write('PROXY TCP4 1.2.3.4 5.6.7.8 1234 443\r\nEXTRA')
    const { line, rest } = await serverSide
    c.destroy()
    expect(parseProxyV1Line(line)).toBe('1.2.3.4:1234')
    expect(rest).toEqual(Buffer.from('EXTRA'))
  }, 15000)
})

/** Forge a camouflaged ClientHello like an `ee`-secret Telegram client. */
function craftClientHello(secret: Buffer): { hello: Buffer; random: Buffer; sessionId: Buffer } {
  const hello = Buffer.concat([Buffer.from([0x16, 0x03, 0x01, 0x00, 0x80]), crypto.randomBytes(128)])
  hello[5] = 0x01
  const random = crypto.randomBytes(32)
  const sessionId = crypto.randomBytes(32)
  // Assemble the final bytes first (session id included), then MAC over the
  // random-zeroed image — exactly like a real client does.
  random.copy(hello, 11, 0, 32)
  hello[43] = 0x20
  sessionId.copy(hello, 44, 0, 32)
  const zeroed = Buffer.from(hello)
  zeroed.fill(0, 11, 43)
  const mac = crypto.createHmac('sha256', secret).update(zeroed).digest()
  mac.copy(random, 0, 0, 28)
  const ts = Buffer.alloc(4)
  ts.writeUInt32LE(Math.floor(Date.now() / 1000), 0)
  for (let i = 0; i < 4; i++) random[28 + i] = ts[i] ^ mac[28 + i]
  random.copy(hello, 11, 0, 32)
  return { hello, random, sessionId }
}

describe('FakeTLS', () => {
  it('verifies forged hellos and rejects tampered/expired ones', () => {
    const secret = crypto.randomBytes(16)
    const { hello, random, sessionId } = craftClientHello(secret)
    const ok = verifyClientHello(hello, secret)
    expect(ok).not.toBeNull()
    expect(ok?.clientRandom).toEqual(random)
    expect(ok?.sessionId).toEqual(sessionId)
    expect(verifyClientHello(hello, crypto.randomBytes(16))).toBeNull()
    const tampered = Buffer.from(hello)
    tampered[20] ^= 0xff
    expect(verifyClientHello(tampered, secret)).toBeNull()
    expect(verifyClientHello(Buffer.alloc(10), secret)).toBeNull()
  })

  it('builds a well-formed ServerHello', () => {
    const secret = crypto.randomBytes(16)
    const { random, sessionId } = craftClientHello(secret)
    const sh = buildServerHello(secret, random, sessionId)
    expect(sh[0]).toBe(0x16)
    expect(sh.subarray(44, 76)).toEqual(sessionId)
    // CCS frame + one appdata record follow the 127-byte hello.
    expect(sh[127]).toBe(0x14)
    expect(sh[133]).toBe(0x17)
  })

  it('round-trips application-data records over loopback', async () => {
    const srv = net.createServer()
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
    const port = (srv.address() as net.AddressInfo).port
    // Server: parse raw TLS records, collect appdata payloads, skip CCS.
    const serverSide = new Promise<Buffer>((resolve, reject) => {
      srv.once('connection', (sock) => {
        const acc: Buffer[] = []
        let buf = Buffer.alloc(0)
        sock.on('data', (d: Buffer) => {
          buf = Buffer.concat([buf, d])
          for (;;) {
            if (buf.length < 5) return
            const rtype = buf[0]
            const len = buf.readUInt16BE(3)
            if (buf.length < 5 + len) return
            const body = Buffer.from(buf.subarray(5, 5 + len))
            buf = Buffer.from(buf.subarray(5 + len))
            if (rtype === 0x17) acc.push(body)
            if (acc.length === 2) {
              sock.destroy()
              srv.close()
              resolve(Buffer.concat(acc))
              return
            }
          }
        })
        sock.once('error', reject)
      })
    })
    const sock = net.connect({ host: '127.0.0.1', port })
    await new Promise<void>((r) => sock.once('connect', r))
    const session = new FakeTlsSession(sock)
    const payload = crypto.randomBytes(100)
    expect(session.write(payload)).toBe(true)
    expect(session.write(Buffer.from('hi'))).toBe(true)
    const got = await serverSide
    session.destroy()
    expect(got.subarray(0, 100)).toEqual(payload)
    expect(got.subarray(100).toString()).toBe('hi')
  }, 15000)

  it('reads records through FakeTlsSession.readExactly', async () => {
    const srv = net.createServer()
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r))
    const port = (srv.address() as net.AddressInfo).port
    const payload = crypto.randomBytes(200)
    const serverSide = new Promise<void>((resolve, reject) => {
      srv.once('connection', (sock) => {
        // Interleave a CCS frame between two appdata records.
        sock.write(Buffer.concat([wrapTlsRecords(payload.subarray(0, 50)), Buffer.from([0x14, 0x03, 0x03, 0x00, 0x01, 0x01]), wrapTlsRecords(payload.subarray(50))]))
        sock.once('error', reject)
        setTimeout(() => {
          sock.destroy()
          srv.close()
          resolve()
        }, 300)
      })
    })
    const sock = net.connect({ host: '127.0.0.1', port })
    await new Promise<void>((r) => sock.once('connect', r))
    const session = new FakeTlsSession(sock)
    const got = await session.readExactly(200, 5000)
    session.destroy()
    await serverSide
    expect(got).toEqual(payload)
  }, 15000)
})

describe('tg-ws-proxy v1.12.0 regressions', () => {
  const sockets = new Set<net.Socket>()
  let upstream: net.Server | undefined

  afterEach(async () => {
    await stopTgProxy()
    for (const socket of sockets) socket.destroy()
    sockets.clear()
    if (upstream) await new Promise<void>((resolve) => upstream!.close(() => resolve()))
    upstream = undefined
    vi.restoreAllMocks()
  })

  async function routeToLoopback(host: string, onConnection: (socket: net.Socket) => void): Promise<void> {
    const server = net.createServer((socket) => {
      sockets.add(socket)
      socket.on('error', () => undefined)
      onConnection(socket)
    })
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', resolve)
    })
    upstream = server
    const { port } = server.address() as net.AddressInfo
    const originalConnect = net.Socket.prototype.connect
    vi.spyOn(net.Socket.prototype, 'connect').mockImplementation(function (this: net.Socket, ...args: unknown[]) {
      const options = args[0] as net.TcpSocketConnectOpts | undefined
      if (options?.host === host) return Reflect.apply(originalConnect, this, [{ host: '127.0.0.1', port }])
      return Reflect.apply(originalConnect, this, args)
    })
  }

  function connectClient(port: number): net.Socket {
    const socket = net.connect({ host: '127.0.0.1', port })
    sockets.add(socket)
    socket.on('error', () => undefined)
    return socket
  }

  it('closes stalled WebSocket upgrades when the deadline expires', async () => {
    let upstreamClosed = false
    const host = 'stalled.example.com'
    await routeToLoopback(host, (socket) => {
      socket.once('close', () => { upstreamClosed = true })
      socket.resume()
    })
    await expect(RawWebSocket.connect(host, host, 200, undefined, undefined, undefined, false)).rejects.toThrow(WsConnectTimeout)
    await vi.waitFor(() => expect(upstreamClosed).toBe(true))
  })

  it('cancels setup on disconnect and closes upstreams before reusing the listen port', async () => {
    const receivedUpgrade = vi.fn()
    const closedUpstream = vi.fn()
    await routeToLoopback('kws203.relay.example.com', (socket) => {
      socket.once('data', receivedUpgrade)
      socket.once('close', closedUpstream)
    })
    const secret = generateTgSecret()
    const port = await getFreePort()
    const options = { port, secret, noDirect: true, noSecure: true, poolSize: 0, cfDomains: ['relay.example.com'] }
    await startTgProxy(options)
    const { packet } = craftClientHandshake(Buffer.from(secret, 'hex'), 203, Buffer.alloc(4, 0xee))
    const first = connectClient(port)
    first.write(packet)
    await vi.waitFor(() => expect(receivedUpgrade).toHaveBeenCalledTimes(1))
    first.end()
    await vi.waitFor(() => expect(closedUpstream).toHaveBeenCalledTimes(1))

    const second = connectClient(port)
    second.write(packet)
    await vi.waitFor(() => expect(receivedUpgrade).toHaveBeenCalledTimes(2))
    const stopping = stopTgProxy()
    const restarting = startTgProxy(options)
    await stopping
    await expect(restarting).resolves.toEqual({ host: '127.0.0.1', port })
    await vi.waitFor(() => expect(closedUpstream).toHaveBeenCalledTimes(2))
    expect(getTgProxyStats()).toMatchObject({ running: true, connectionsTotal: 0, connectionsActive: 0 })
  })

  it('cancels in-flight Worker pool warmup on stop', async () => {
    const domain = 'worker.example.com'
    let warmedSocket: net.Socket | undefined
    await routeToLoopback(domain, (socket) => {
      warmedSocket = socket
      socket.resume()
    })
    await startTgProxy({
      port: await getFreePort(), secret: generateTgSecret(), noDirect: true,
      poolSize: 1, cfProxyEnabled: false, workerDomains: [domain]
    })
    await vi.waitFor(() => expect(warmedSocket).toBeDefined())
    await stopTgProxy()
    await vi.waitFor(() => expect([...sockets].every((socket) => socket.destroyed)).toBe(true))
  })

  it.each(['plain MTProto', 'FakeTLS'])('retries a TLS timeout over HTTP and bridges pipelined %s until WS closes', async (mode) => {
    const host = 'kws203.relay.example.com'
    let relay: net.Socket | undefined
    let bytesReceived = 0
    await routeToLoopback(host, (socket) => {
      relay = socket
      socket.once('data', () => {
        socket.write('HTTP/1.1 101 Switching Protocols\r\n\r\n')
        socket.on('data', (chunk: Buffer) => { bytesReceived += chunk.length })
      })
    })
    const connect = vi.spyOn(RawWebSocket, 'connect').mockRejectedValueOnce(new WsConnectTimeout())
    const secret = generateTgSecret()
    const port = await getFreePort()
    const fakeTlsDomain = mode === 'FakeTLS' ? 'mask.example.com' : ''
    await startTgProxy({ port, secret, noDirect: true, poolSize: 0, cfDomains: ['relay.example.com'], fakeTlsDomain })
    const secretBytes = Buffer.from(secret, 'hex')
    const { packet, prekeyIv } = craftClientHandshake(secretBytes, 203, Buffer.alloc(4, 0xee))
    const key = crypto.createHash('sha256').update(prekeyIv.subarray(0, 32)).update(secretBytes).digest()
    const clientCipher = new AesCtr(key, prekeyIv.subarray(32))
    clientCipher.update(Buffer.alloc(64))
    const payload = Buffer.from([4, 0, 0, 0, 1, 2, 3, 4])
    const initAndPayload = Buffer.concat([packet, clientCipher.update(payload)])
    const client = connectClient(port)
    client.resume()
    client.write(fakeTlsDomain ? Buffer.concat([craftClientHello(secretBytes).hello, wrapTlsRecords(initAndPayload)]) : initAndPayload)
    // Two masked frames: the 64-byte relay init and one complete MTProto packet.
    await vi.waitFor(() => expect(bytesReceived).toBe(6 + 64 + 6 + payload.length))
    expect(connect.mock.calls.map((call) => [call[0], call[6]])).toEqual([[host, true], [host, false]])
    expect(getTgProxyStats().connectionsActive).toBe(1)
    relay!.end()
    await vi.waitFor(() => {
      expect(client.destroyed).toBe(true)
      expect(getTgProxyStats().connectionsActive).toBe(0)
    })
  })

  it('switches Worker transport on timeout and shares a Worker rate limit across DCs until restart', async () => {
    const pool = new CfWorkerPool()
    const domain = 'worker.example.com'
    const connect = vi.spyOn(RawWebSocket, 'connect')
      .mockRejectedValueOnce(new WsConnectTimeout())
      .mockRejectedValue(new WsHandshakeError(429, 'Too Many Requests'))
    // The running settings determine whether the Worker may try TLS.
    await startTgProxy({ port: await getFreePort(), secret: generateTgSecret(), noDirect: true, poolSize: 0, cfProxyEnabled: false })
    expect(await pool.connectOne([domain], '127.0.0.1', 2)).toBeNull()
    expect(connect.mock.calls.map((call) => call[6])).toEqual([true, false])
    expect(pool.availableDomains([domain])).toEqual([])
    expect(await pool.connectOne([domain], '127.0.0.1', 4)).toBeNull()
    expect(connect).toHaveBeenCalledTimes(2)
    pool.clear()
    expect(pool.availableDomains([domain])).toEqual([domain])
  })

  it('relays a replayed authenticated FakeTLS ClientHello to the masking host after restart', async () => {
    const mask = 'mask.example.com'
    let forwarded: Buffer | undefined
    const secret = generateTgSecret()
    const { hello, sessionId } = craftClientHello(Buffer.from(secret, 'hex'))
    await routeToLoopback(mask, (socket) => {
      void readTcpExactly(socket, hello.length, 1000).then((bytes) => {
        forwarded = bytes
        socket.write('mask response')
      }, () => undefined)
    })
    const port = await getFreePort()
    const options = { port, secret, noDirect: true, poolSize: 0, cfProxyEnabled: false, fakeTlsDomain: mask }
    await startTgProxy(options)
    const first = connectClient(port)
    first.write(hello)
    const reply = await readTcpExactly(first, 76, 1000)
    expect(reply[0]).toBe(0x16)
    expect(reply.subarray(44)).toEqual(sessionId)
    expect(forwarded).toBeUndefined()

    await stopTgProxy()
    await startTgProxy(options)
    const second = connectClient(port)
    second.write(hello)
    expect(await readTcpExactly(second, 13, 1000)).toEqual(Buffer.from('mask response'))
    expect(forwarded).toEqual(hello)
  })
})

describe('tg-proxy TCP fallback session lifetime (regression)', () => {
  it('keeps the fallback session alive until the client disconnects', async () => {
    // Fake "Telegram" TCP endpoint on :443 (the hardcoded fallback port):
    // accepts the 64-byte relay init, then just holds the connection open.
    const upstream = net.createServer()
    const held: net.Socket[] = []
    let relayInitSeen: Buffer | null = null
    upstream.on('connection', (s) => {
      held.push(s)
      let acc = Buffer.alloc(0)
      s.on('data', (d: Buffer) => {
        acc = Buffer.concat([acc, d])
        if (acc.length >= 64 && !relayInitSeen) relayInitSeen = acc.subarray(0, 64)
      })
      s.on('error', () => undefined)
    })
    try {
      await new Promise<void>((resolve, reject) => {
        upstream.once('error', reject)
        upstream.listen(443, '127.0.0.1', () => resolve())
      })
    } catch {
      // Cannot bind :443 here (permissions/busy) — nothing to fall back to.
      return
    }
    // DC203 has no direct target (straight to fallback, like in the wild)
    // and CF is disabled, so the chain must reach our fake TCP endpoint.
    const prevFallback203 = TG_PROXY_DC_FALLBACK_IPS[203]
    TG_PROXY_DC_FALLBACK_IPS[203] = '127.0.0.1'
    const secret = generateTgSecret()
    const probe = net.createServer()
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r))
    const proxyPort = (probe.address() as net.AddressInfo).port
    await new Promise<void>((r) => probe.close(() => r()))
    try {
      const bound = await startTgProxy({ port: proxyPort, secret, cfProxyEnabled: false })
      const sock = net.connect({ host: '127.0.0.1', port: bound.port })
      await new Promise<void>((resolve, reject) => {
        sock.once('connect', () => resolve())
        sock.once('error', reject)
      })
      sock.on('error', () => undefined)
      // Valid obfuscation init (only the tail is encrypted — see helper above).
      const { packet } = craftClientHandshake(Buffer.from(secret, 'hex'), 203, Buffer.from([0xee, 0xee, 0xee, 0xee]))
      sock.write(packet)
      // The fallback must keep the session alive: before the fix
      // `handleClient` returned right after spawning the background bridge
      // and its `finally` destroyed the still-live client socket.
      let active = 0
      const start = Date.now()
      while (Date.now() - start < 4000) {
        active = getTgProxyStats().connectionsActive
        if (active >= 1 && relayInitSeen) break
        await new Promise((r) => setTimeout(r, 100))
      }
      expect((relayInitSeen as Buffer | null)?.length).toBe(64)
      expect(sock.destroyed).toBe(false)
      expect(active).toBeGreaterThanOrEqual(1)
      sock.destroy()
      // …and terminate cleanly afterwards (no hanging pumps).
      const deadline = Date.now() + 5000
      while (getTgProxyStats().connectionsActive > 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 100))
      }
      expect(getTgProxyStats().connectionsActive).toBe(0)
    } finally {
      TG_PROXY_DC_FALLBACK_IPS[203] = prevFallback203
      for (const s of held) {
        try {
          s.destroy()
        } catch {
          /* ignore */
        }
      }
      await new Promise<void>((r) => upstream.close(() => r()))
      await stopTgProxy()
    }
  }, 30000)
})

describe('tray tg-proxy helpers', () => {  it('enables Start only when stopped', () => {
    expect(tgProxyActionsState('stopped')).toEqual({ start: true, stop: false, restart: false })
    expect(tgProxyActionsState('running')).toEqual({ start: false, stop: true, restart: true })
    expect(tgProxyActionsState('error')).toEqual({ start: false, stop: true, restart: true })
  })

  it('translates tg status words', () => {
    const ru = getTrayLabels('ru', 'running')
    expect(tgStatusLabel(ru, 'running')).toBe('Запущен')
    expect(tgStatusLabel(ru, 'error')).toBe('Ошибка')
    const en = getTrayLabels('en', 'running')
    expect(en.tgProxy).toBe('TG proxy')
  })

  it('appends TG state to the tooltip', () => {
    expect(trayTooltip('Running', null)).toBe('Zapret GUI — Running')
    expect(trayTooltip('Running', 'general')).toBe('Zapret GUI — Running · general')
    expect(trayTooltip('Running', 'general', 'Running')).toBe('Zapret GUI — Running · general | TG: Running')
    expect(trayTooltip('Running', null, 'Stopped')).toBe('Zapret GUI — Running | TG: Stopped')
  })
})
