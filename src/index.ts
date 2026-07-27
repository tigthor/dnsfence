import {
  encodeQuery, decode, rcodeOf, authenticated, TYPE, TYPE_NAME, RCODE,
  readA, readAAAA, readTxt, DnsError,
  type Message, type ResourceRecord
} from './wire.js'
import { readDnskey, readRrsig, verifyRrsig, type Dnskey } from './dnssec.js'

export * from './wire.js'
export * from './dnssec.js'

export interface ResolveOptions {
  /** a doh endpoint. cloudflare by default */
  url?: string
  /** ask for signatures. default true */
  dnssec?: boolean
  /**
   * check the signatures ourselves rather than trusting the resolver's AD
   * bit. default true, which is the entire reason this package exists
   */
  validate?: boolean
  fetch?: typeof fetch
  signal?: AbortSignal
  timeoutMs?: number
  now?: () => number
}

export type Security =
  /** signatures present and checked here */
  | 'secure'
  /** the zone is not signed, so there was nothing to check */
  | 'insecure'
  /** signatures present but they did not verify */
  | 'bogus'
  /** we did not look */
  | 'unchecked'

export interface Answer {
  name: string
  type: string
  ttl: number
  data: string | string[]
}

export interface Result {
  question: { name: string, type: string }
  answers: Answer[]
  security: Security
  /** why, when the security is not secure */
  reason?: string
  /** what the upstream resolver claimed, for comparison */
  resolverSaidAuthenticated: boolean
  rcode: string
  raw: Message
}

const DEFAULT_URL = 'https://cloudflare-dns.com/dns-query'

/**
 * resolve a name over https and check the signatures.
 *
 * every other javascript resolver takes the resolver's word for it. the AD
 * bit is a claim made by whoever answered, and on a hostile network that is
 * exactly the party you cannot trust
 */
export async function resolve (
  name: string,
  type: keyof typeof TYPE | number = 'A',
  opts: ResolveOptions = {}
): Promise<Result> {
  const typeNum = typeof type === 'number' ? type : TYPE[type]
  if (typeNum === undefined) throw new DnsError(`unknown record type ${String(type)}`, 'MALFORMED')

  const wantDnssec = opts.dnssec !== false
  const message = await query(encodeQuery(name, typeNum, { dnssec: wantDnssec }), opts)
  const decoded = decode(message)

  const rcode = rcodeOf(decoded.flags)
  const result: Result = {
    question: { name, type: TYPE_NAME[typeNum] ?? String(typeNum) },
    answers: [],
    security: 'unchecked',
    resolverSaidAuthenticated: authenticated(decoded.flags),
    rcode: RCODE[rcode] ?? String(rcode),
    raw: decoded
  }

  if (rcode === 3) throw new DnsError(`${name} does not exist`, 'NXDOMAIN')
  if (rcode !== 0) throw new DnsError(`resolver answered ${result.rcode} for ${name}`, 'SERVER_FAILURE')

  const wanted = decoded.answers.filter((rr) => rr.type === typeNum)
  result.answers = wanted.map((rr) => present(rr, message))

  if (!wantDnssec || opts.validate === false) return result

  const check = await validate(decoded, wanted, typeNum, message, opts)
  result.security = check.security
  result.reason = check.reason
  return result
}

async function validate (
  decoded: Message,
  rrset: ResourceRecord[],
  typeNum: number,
  message: Uint8Array,
  opts: ResolveOptions
): Promise<{ security: Security, reason?: string }> {
  const sigs = decoded.answers.filter((rr) => rr.type === TYPE.RRSIG)
  if (sigs.length === 0) {
    return { security: 'insecure', reason: 'the answer carried no signature, the zone is probably unsigned' }
  }
  if (rrset.length === 0) {
    return { security: 'insecure', reason: 'nothing to validate' }
  }

  // the keys for the zone that signed this
  const parsedSigs = sigs.map((rr) => readRrsig(rr.data, message, offsetOf(message, rr)))
  const covering = parsedSigs.filter((s) => s.typeCovered === typeNum)
  if (covering.length === 0) {
    return { security: 'bogus', reason: 'no signature covers this record type' }
  }

  const signer = covering[0].signerName
  const keys = await fetchKeys(signer, opts)
  if (keys.length === 0) {
    return { security: 'bogus', reason: `no DNSKEY published for ${signer}` }
  }

  const reasons: string[] = []
  for (const sig of covering) {
    const out = await verifyRrsig(sig, rrset, keys, opts.now?.() ?? Date.now())
    if (out.ok) return { security: 'secure' }
    if (out.reason) reasons.push(out.reason)
  }

  return { security: 'bogus', reason: reasons.join('; ') || 'no signature verified' }
}

async function fetchKeys (zone: string, opts: ResolveOptions): Promise<Dnskey[]> {
  const message = await query(encodeQuery(zone, TYPE.DNSKEY, { dnssec: true }), opts)
  const decoded = decode(message)
  return decoded.answers.filter((rr) => rr.type === TYPE.DNSKEY).map((rr) => readDnskey(rr.data))
}

// the record body position, so an rrsig can read its signer name
function offsetOf (message: Uint8Array, rr: ResourceRecord): number {
  const at = indexOfBytes(message, rr.data)
  if (at === -1) throw new DnsError('could not locate the record body', 'MALFORMED')
  return at
}

function indexOfBytes (haystack: Uint8Array, needle: Uint8Array): number {
  if (needle.length === 0) return -1
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let k = 0; k < needle.length; k++) {
      if (haystack[i + k] !== needle[k]) continue outer
    }
    return i
  }
  return -1
}

function present (rr: ResourceRecord, message: Uint8Array): Answer {
  const type = TYPE_NAME[rr.type] ?? String(rr.type)
  let data: string | string[]

  switch (rr.type) {
    case TYPE.A: data = readA(rr.data); break
    case TYPE.AAAA: data = readAAAA(rr.data); break
    case TYPE.TXT: data = readTxt(rr.data); break
    default: data = hex(rr.data)
  }

  void message
  return { name: rr.name, type, ttl: rr.ttl, data }
}

function hex (b: Uint8Array): string {
  let s = ''
  for (const c of b) s += c.toString(16).padStart(2, '0')
  return s
}

async function query (body: Uint8Array, opts: ResolveOptions): Promise<Uint8Array> {
  const url = opts.url ?? DEFAULT_URL
  const send = opts.fetch ?? globalThis.fetch
  if (typeof send !== 'function') {
    throw new DnsError('no fetch available, pass one in opts.fetch', 'HTTP_ERROR')
  }

  const controller = new AbortController()
  const timer = opts.timeoutMs ? setTimeout(() => controller.abort(), opts.timeoutMs) : null
  const signal = opts.signal ?? controller.signal

  try {
    const res = await send(url, {
      method: 'POST',
      headers: { 'content-type': 'application/dns-message', accept: 'application/dns-message' },
      body: body as BodyInit,
      signal
    })
    if (!res.ok) throw new DnsError(`${url} answered ${res.status}`, 'HTTP_ERROR')
    return new Uint8Array(await res.arrayBuffer())
  } finally {
    if (timer) clearTimeout(timer)
  }
}

/** just the addresses, throwing when the answer does not validate */
export async function resolveSecure (
  name: string,
  type: keyof typeof TYPE | number = 'A',
  opts: ResolveOptions = {}
): Promise<Answer[]> {
  const out = await resolve(name, type, opts)
  if (out.security === 'bogus') {
    throw new DnsError(`${name} failed dnssec validation: ${out.reason ?? ''}`, 'BOGUS')
  }
  if (out.security === 'insecure') {
    throw new DnsError(`${name} is not signed, so it cannot be validated`, 'INSECURE')
  }
  return out.answers
}
