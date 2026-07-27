// rfc 1035 wire format. hand written scanner, no regex: a dns response is
// remote input and message compression makes it easy to get lost in

export const TYPE: Record<string, number> = {
  A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16,
  AAAA: 28, SRV: 33, DS: 43, RRSIG: 46, NSEC: 47, DNSKEY: 48,
  NSEC3: 50, CAA: 257
}

export const TYPE_NAME: Record<number, string> = Object.fromEntries(
  Object.entries(TYPE).map(([k, v]) => [v, k])
)

export type RecordType = keyof typeof TYPE | number

export class DnsError extends Error {
  constructor (message: string, readonly code: DnsCode) {
    super(message)
    this.name = 'DnsError'
  }
}

export type DnsCode =
  | 'MALFORMED'
  | 'TRUNCATED'
  | 'NAME_TOO_LONG'
  | 'COMPRESSION_LOOP'
  | 'SERVER_FAILURE'
  | 'NXDOMAIN'
  | 'HTTP_ERROR'
  | 'BOGUS'
  | 'INSECURE'
  | 'NO_TRUST_ANCHOR'

export interface Question {
  name: string
  type: number
  class: number
}

export interface ResourceRecord {
  name: string
  type: number
  class: number
  ttl: number
  /** the record body, exactly as it appeared */
  data: Uint8Array
  /** where the body started, needed to re-serialise for signing */
  parsed?: unknown
}

export interface Message {
  id: number
  flags: number
  questions: Question[]
  answers: ResourceRecord[]
  authorities: ResourceRecord[]
  additionals: ResourceRecord[]
}

const MAX_NAME = 255
const MAX_LABEL = 63

export class Reader {
  offset = 0
  constructor (readonly buf: Uint8Array) {}

  get view (): DataView {
    return new DataView(this.buf.buffer, this.buf.byteOffset, this.buf.byteLength)
  }

  u8 (): number {
    if (this.offset + 1 > this.buf.length) throw new DnsError('read past the end', 'TRUNCATED')
    return this.buf[this.offset++]
  }

  u16 (): number {
    if (this.offset + 2 > this.buf.length) throw new DnsError('read past the end', 'TRUNCATED')
    const v = this.view.getUint16(this.offset)
    this.offset += 2
    return v
  }

  u32 (): number {
    if (this.offset + 4 > this.buf.length) throw new DnsError('read past the end', 'TRUNCATED')
    const v = this.view.getUint32(this.offset)
    this.offset += 4
    return v
  }

  bytes (n: number): Uint8Array {
    if (this.offset + n > this.buf.length) throw new DnsError('read past the end', 'TRUNCATED')
    const out = this.buf.subarray(this.offset, this.offset + n)
    this.offset += n
    return out
  }

  /**
   * a name, following compression pointers.
   *
   * a pointer can point anywhere, including at itself, so every jump is
   * counted. without that a crafted response loops forever
   */
  name (): string {
    const labels: string[] = []
    let at = this.offset
    let jumps = 0
    let jumped = false
    let length = 0

    for (;;) {
      if (at >= this.buf.length) throw new DnsError('name runs past the end', 'TRUNCATED')
      const len = this.buf[at]

      if (len === 0) {
        at++
        if (!jumped) this.offset = at
        break
      }

      // the top two bits set means the rest is a pointer
      if ((len & 0xc0) === 0xc0) {
        if (at + 2 > this.buf.length) throw new DnsError('pointer runs past the end', 'TRUNCATED')
        const target = ((len & 0x3f) << 8) | this.buf[at + 1]
        if (!jumped) {
          this.offset = at + 2
          jumped = true
        }
        if (++jumps > 64) throw new DnsError('name compression loops', 'COMPRESSION_LOOP')
        if (target >= this.buf.length) throw new DnsError('pointer out of range', 'MALFORMED')
        at = target
        continue
      }

      if (len > MAX_LABEL) throw new DnsError(`label is ${len} bytes`, 'MALFORMED')
      at++
      if (at + len > this.buf.length) throw new DnsError('label runs past the end', 'TRUNCATED')

      length += len + 1
      if (length > MAX_NAME) throw new DnsError('name is over 255 bytes', 'NAME_TOO_LONG')

      labels.push(decodeLabel(this.buf.subarray(at, at + len)))
      at += len
    }

    return labels.length === 0 ? '.' : labels.join('.') + '.'
  }
}

// a label is bytes, not text. anything unusual is escaped the way dig shows it
function decodeLabel (b: Uint8Array): string {
  let out = ''
  for (const c of b) {
    if (c === 0x2e) out += '\\.'
    else if (c === 0x5c) out += '\\\\'
    else if (c < 0x21 || c > 0x7e) out += '\\' + String(c).padStart(3, '0')
    else out += String.fromCharCode(c)
  }
  return out
}

export function encodeName (name: string): Uint8Array {
  if (name === '.' || name === '') return new Uint8Array([0])
  const clean = name.endsWith('.') ? name.slice(0, -1) : name
  const parts = clean.split('.')
  const out: number[] = []

  for (const part of parts) {
    const bytes = new TextEncoder().encode(part)
    if (bytes.length === 0) throw new DnsError(`${JSON.stringify(name)} has an empty label`, 'MALFORMED')
    if (bytes.length > MAX_LABEL) throw new DnsError(`${JSON.stringify(name)} has a label over 63 bytes`, 'MALFORMED')
    out.push(bytes.length, ...bytes)
  }
  out.push(0)
  if (out.length > MAX_NAME) throw new DnsError(`${JSON.stringify(name)} is over 255 bytes`, 'NAME_TOO_LONG')
  return new Uint8Array(out)
}

/** a query, with the DO bit set so the server sends signatures */
export function encodeQuery (name: string, type: number, opts: { dnssec?: boolean, id?: number } = {}): Uint8Array {
  const qname = encodeName(name)
  const dnssec = opts.dnssec !== false
  // header + question + an opt record when we want dnssec
  const optLen = dnssec ? 11 : 0
  const out = new Uint8Array(12 + qname.length + 4 + optLen)
  const view = new DataView(out.buffer)

  view.setUint16(0, opts.id ?? 0)
  view.setUint16(2, 0x0100) // recursion desired
  view.setUint16(4, 1) // one question
  if (dnssec) view.setUint16(10, 1) // one additional

  out.set(qname, 12)
  view.setUint16(12 + qname.length, type)
  view.setUint16(12 + qname.length + 2, 1) // IN

  if (dnssec) {
    const at = 12 + qname.length + 4
    out[at] = 0 // root name
    view.setUint16(at + 1, 41) // OPT
    view.setUint16(at + 3, 4096) // udp payload size
    out[at + 5] = 0 // extended rcode
    out[at + 6] = 0 // edns version
    view.setUint16(at + 7, 0x8000) // DO bit, send me signatures
    view.setUint16(at + 9, 0) // no options
  }

  return out
}

export function decode (buf: Uint8Array): Message {
  const r = new Reader(buf)
  if (buf.length < 12) throw new DnsError('shorter than a dns header', 'TRUNCATED')

  const id = r.u16()
  const flags = r.u16()
  const counts = [r.u16(), r.u16(), r.u16(), r.u16()]

  const questions: Question[] = []
  for (let i = 0; i < counts[0]; i++) {
    questions.push({ name: r.name(), type: r.u16(), class: r.u16() })
  }

  const section = (n: number): ResourceRecord[] => {
    const out: ResourceRecord[] = []
    for (let i = 0; i < n; i++) out.push(readRecord(r))
    return out
  }

  return {
    id,
    flags,
    questions,
    answers: section(counts[1]),
    authorities: section(counts[2]),
    additionals: section(counts[3])
  }
}

function readRecord (r: Reader): ResourceRecord {
  const name = r.name()
  const type = r.u16()
  const cls = r.u16()
  const ttl = r.u32()
  const length = r.u16()
  const data = r.bytes(length)
  return { name, type, class: cls, ttl, data }
}

export const RCODE: Record<number, string> = {
  0: 'NOERROR', 1: 'FORMERR', 2: 'SERVFAIL', 3: 'NXDOMAIN', 4: 'NOTIMP', 5: 'REFUSED'
}

export function rcodeOf (flags: number): number {
  return flags & 0x0f
}

/** the AD bit, set when the upstream resolver says it validated */
export function authenticated (flags: number): boolean {
  return (flags & 0x0020) !== 0
}

// ---- record bodies we actually read ----

export function readA (data: Uint8Array): string {
  if (data.length !== 4) throw new DnsError('an A record is 4 bytes', 'MALFORMED')
  return `${data[0]}.${data[1]}.${data[2]}.${data[3]}`
}

export function readAAAA (data: Uint8Array): string {
  if (data.length !== 16) throw new DnsError('an AAAA record is 16 bytes', 'MALFORMED')
  const parts: string[] = []
  for (let i = 0; i < 16; i += 2) parts.push(((data[i] << 8) | data[i + 1]).toString(16))
  return compressV6(parts)
}

// rfc 5952: the longest run of zero groups collapses to ::
function compressV6 (parts: string[]): string {
  let bestAt = -1
  let bestLen = 0
  let at = -1
  let len = 0

  for (let i = 0; i <= parts.length; i++) {
    if (i < parts.length && parts[i] === '0') {
      if (at === -1) at = i
      len++
    } else {
      if (len > bestLen) {
        bestLen = len
        bestAt = at
      }
      at = -1
      len = 0
    }
  }

  if (bestLen < 2) return parts.join(':')
  return parts.slice(0, bestAt).join(':') + '::' + parts.slice(bestAt + bestLen).join(':')
}

export function readTxt (data: Uint8Array): string[] {
  const out: string[] = []
  let at = 0
  while (at < data.length) {
    const len = data[at++]
    if (at + len > data.length) throw new DnsError('a TXT chunk runs past the record', 'MALFORMED')
    out.push(new TextDecoder().decode(data.subarray(at, at + len)))
    at += len
  }
  return out
}

export function readMx (data: Uint8Array, full: Uint8Array, at: number): { priority: number, exchange: string } {
  const r = new Reader(full)
  r.offset = at
  return { priority: r.u16(), exchange: r.name() }
}
