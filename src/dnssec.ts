import { DnsError, Reader, encodeName, type ResourceRecord } from './wire.js'

/**
 * rrsig validation.
 *
 * nothing on npm checks these. `dns-packet` parses the wire format and stops
 * there, so every javascript resolver trusts whatever the upstream said. the
 * whole point of dnssec is not having to
 */

export const ALGORITHM: Record<number, string> = {
  5: 'RSASHA1',
  7: 'RSASHA1-NSEC3-SHA1',
  8: 'RSASHA256',
  10: 'RSASHA512',
  13: 'ECDSAP256SHA256',
  14: 'ECDSAP384SHA384',
  15: 'ED25519',
  16: 'ED448'
}

/** what webcrypto will actually verify. sha-1 is deliberately absent */
const SUPPORTED = new Set([8, 10, 13, 14, 15])

export interface Dnskey {
  flags: number
  protocol: number
  algorithm: number
  publicKey: Uint8Array
  /** true when this key signs other keys rather than zone data */
  isKeySigningKey: boolean
  keyTag: number
}

export interface Rrsig {
  typeCovered: number
  algorithm: number
  labels: number
  originalTtl: number
  expiration: number
  inception: number
  keyTag: number
  signerName: string
  signature: Uint8Array
  /** everything before the signature, needed verbatim for verification */
  header: Uint8Array
}

export function readDnskey (data: Uint8Array): Dnskey {
  if (data.length < 4) throw new DnsError('a DNSKEY is at least 4 bytes', 'MALFORMED')
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const flags = view.getUint16(0)
  return {
    flags,
    protocol: data[2],
    algorithm: data[3],
    publicKey: data.subarray(4),
    // bit 0 of the flags is the secure entry point
    isKeySigningKey: (flags & 0x0001) !== 0,
    keyTag: keyTag(data)
  }
}

export function readRrsig (data: Uint8Array, message: Uint8Array, at: number): Rrsig {
  if (data.length < 18) throw new DnsError('an RRSIG is at least 18 bytes', 'MALFORMED')
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength)

  const r = new Reader(message)
  r.offset = at + 18
  const signerName = r.name()
  const nameLength = r.offset - (at + 18)

  return {
    typeCovered: view.getUint16(0),
    algorithm: data[2],
    labels: data[3],
    originalTtl: view.getUint32(4),
    expiration: view.getUint32(8),
    inception: view.getUint32(12),
    keyTag: view.getUint16(16),
    signerName,
    signature: data.subarray(18 + nameLength),
    header: data.subarray(0, 18 + nameLength)
  }
}

/**
 * rfc 4034 appendix b. the tag is a checksum, not an identifier, so two keys
 * can share one and every candidate has to be tried
 */
export function keyTag (data: Uint8Array): number {
  let acc = 0
  for (let i = 0; i < data.length; i++) {
    acc += i & 1 ? data[i] : data[i] << 8
  }
  acc += (acc >> 16) & 0xffff
  return acc & 0xffff
}

/**
 * the exact bytes an rrsig covers: the signature header, then every record in
 * the set in canonical order with the owner name lowercased and the original
 * ttl put back. getting this wrong is why hand rolled validators fail
 */
export function signedData (sig: Rrsig, rrset: ResourceRecord[]): Uint8Array {
  const parts: Uint8Array[] = [sig.header]

  const encoded = rrset.map((rr) => {
    const name = encodeName(rr.name.toLowerCase())
    const out = new Uint8Array(name.length + 10 + rr.data.length)
    out.set(name, 0)
    const view = new DataView(out.buffer)
    view.setUint16(name.length, rr.type)
    view.setUint16(name.length + 2, rr.class)
    // the ttl in the packet has been decremented, the signature covers the
    // original one from the rrsig
    view.setUint32(name.length + 4, sig.originalTtl)
    view.setUint16(name.length + 8, rr.data.length)
    out.set(rr.data, name.length + 10)
    return out
  })

  // canonical order is a plain byte sort of the encoded records
  encoded.sort(compareBytes)
  parts.push(...encoded)

  let total = 0
  for (const p of parts) total += p.length
  const out = new Uint8Array(total)
  let offset = 0
  for (const p of parts) {
    out.set(p, offset)
    offset += p.length
  }
  return out
}

function compareBytes (a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length)
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] - b[i]
  }
  return a.length - b.length
}

/** import a dnskey into webcrypto in whichever shape the algorithm needs */
async function importKey (key: Dnskey): Promise<{ cryptoKey: CryptoKey, params: EcdsaParams | AlgorithmIdentifier }> {
  switch (key.algorithm) {
    case 13:
    case 14: {
      const curve = key.algorithm === 13 ? 'P-256' : 'P-384'
      const size = key.algorithm === 13 ? 32 : 48
      if (key.publicKey.length !== size * 2) {
        throw new DnsError(`${curve} key should be ${size * 2} bytes, got ${key.publicKey.length}`, 'BOGUS')
      }
      // dnssec stores the raw coordinates, webcrypto wants the 0x04 prefix
      const point = new Uint8Array(1 + key.publicKey.length)
      point[0] = 0x04
      point.set(key.publicKey, 1)
      return {
        cryptoKey: await crypto.subtle.importKey('raw', point as BufferSource, { name: 'ECDSA', namedCurve: curve }, false, ['verify']),
        params: { name: 'ECDSA', hash: key.algorithm === 13 ? 'SHA-256' : 'SHA-384' }
      }
    }

    case 15: {
      if (key.publicKey.length !== 32) throw new DnsError('an ed25519 key is 32 bytes', 'BOGUS')
      return {
        cryptoKey: await crypto.subtle.importKey('raw', key.publicKey as BufferSource, { name: 'Ed25519' }, false, ['verify']),
        params: { name: 'Ed25519' }
      }
    }

    case 8:
    case 10: {
      const { modulus, exponent } = rsaParts(key.publicKey)
      const hash = key.algorithm === 8 ? 'SHA-256' : 'SHA-512'
      return {
        cryptoKey: await crypto.subtle.importKey(
          'jwk',
          { kty: 'RSA', n: b64url(modulus), e: b64url(exponent), ext: true },
          { name: 'RSASSA-PKCS1-v1_5', hash },
          false,
          ['verify']
        ),
        params: { name: 'RSASSA-PKCS1-v1_5' }
      }
    }

    default:
      throw new DnsError(
        `algorithm ${key.algorithm} (${ALGORITHM[key.algorithm] ?? 'unknown'}) is not supported`,
        'INSECURE'
      )
  }
}

/** rfc 3110: a one byte length, or a zero then a two byte length */
function rsaParts (key: Uint8Array): { exponent: Uint8Array, modulus: Uint8Array } {
  if (key.length < 3) throw new DnsError('rsa key is too short', 'BOGUS')
  let at = 0
  let expLen = key[at++]
  if (expLen === 0) {
    expLen = (key[at] << 8) | key[at + 1]
    at += 2
  }
  if (expLen === 0 || at + expLen > key.length) throw new DnsError('rsa exponent is malformed', 'BOGUS')
  return { exponent: key.subarray(at, at + expLen), modulus: key.subarray(at + expLen) }
}

function b64url (b: Uint8Array): string {
  let s = ''
  for (const c of b) s += String.fromCharCode(c)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export interface VerifyResult {
  ok: boolean
  reason?: string
  keyTag?: number
}

/**
 * check one rrsig over one rrset with the keys offered for that zone.
 *
 * the validity window is checked before the signature, because an expired
 * signature is not worth the cpu
 */
export async function verifyRrsig (
  sig: Rrsig,
  rrset: ResourceRecord[],
  keys: Dnskey[],
  now: number = Date.now()
): Promise<VerifyResult> {
  const seconds = Math.floor(now / 1000)
  if (seconds > sig.expiration) {
    return { ok: false, reason: `signature expired at ${new Date(sig.expiration * 1000).toISOString()}` }
  }
  if (seconds < sig.inception) {
    return { ok: false, reason: `signature is not valid until ${new Date(sig.inception * 1000).toISOString()}` }
  }
  if (!SUPPORTED.has(sig.algorithm)) {
    return { ok: false, reason: `algorithm ${sig.algorithm} (${ALGORITHM[sig.algorithm] ?? 'unknown'}) is not supported` }
  }

  const data = signedData(sig, rrset)

  // the key tag is a checksum, so more than one key can match it
  const candidates = keys.filter((k) => k.keyTag === sig.keyTag && k.algorithm === sig.algorithm)
  if (candidates.length === 0) {
    return { ok: false, reason: `no key with tag ${sig.keyTag} for algorithm ${sig.algorithm}` }
  }

  for (const key of candidates) {
    try {
      const { cryptoKey, params } = await importKey(key)
      const signature = sig.algorithm === 13 || sig.algorithm === 14 ? sig.signature : sig.signature
      const ok = await crypto.subtle.verify(params as AlgorithmIdentifier, cryptoKey, signature as BufferSource, data as BufferSource)
      if (ok) return { ok: true, keyTag: key.keyTag }
    } catch {
      // a key we cannot import is not a validation failure on its own
    }
  }

  return { ok: false, reason: 'no key verified the signature' }
}

/** rfc 4509 ds digest: the owner name then the dnskey body */
export async function dsDigest (
  ownerName: string,
  dnskeyData: Uint8Array,
  digestType: number
): Promise<Uint8Array> {
  const name = encodeName(ownerName.toLowerCase())
  const input = new Uint8Array(name.length + dnskeyData.length)
  input.set(name, 0)
  input.set(dnskeyData, name.length)

  const algorithm = digestType === 2 ? 'SHA-256' : digestType === 4 ? 'SHA-384' : null
  if (!algorithm) {
    // sha-1 digests are still published but are not worth trusting
    throw new DnsError(`ds digest type ${digestType} is not supported`, 'INSECURE')
  }
  return new Uint8Array(await crypto.subtle.digest(algorithm, input as BufferSource))
}
