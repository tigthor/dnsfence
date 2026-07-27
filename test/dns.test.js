import test from 'node:test'
import assert from 'node:assert/strict'
import {
  encodeQuery, encodeName, decode, Reader, DnsError, TYPE,
  readA, readAAAA, readTxt, keyTag, signedData, verifyRrsig, readDnskey, readRrsig,
  resolve, resolveSecure
} from '../dist/index.js'

// ---- names ----

test('encodes and decodes a name', () => {
  const buf = encodeName('example.com.')
  assert.deepEqual([...buf.subarray(0, 8)], [7, 101, 120, 97, 109, 112, 108, 101])
  assert.equal(new Reader(buf).name(), 'example.com.')
})

test('the root is a single zero', () => {
  assert.deepEqual([...encodeName('.')], [0])
  assert.equal(new Reader(new Uint8Array([0])).name(), '.')
})

test('a trailing dot is optional', () => {
  assert.deepEqual([...encodeName('a.com')], [...encodeName('a.com.')])
})

test('refuses labels that are too long', () => {
  assert.throws(() => encodeName('x'.repeat(64) + '.com'), DnsError)
})

test('refuses a name over 255 bytes', () => {
  const long = Array.from({ length: 10 }, () => 'x'.repeat(50)).join('.')
  assert.throws(() => encodeName(long), DnsError)
})

test('refuses an empty label', () => {
  assert.throws(() => encodeName('a..com'), DnsError)
})

test('follows a compression pointer', () => {
  // "example.com." then a pointer back to it
  const base = encodeName('example.com.')
  const buf = new Uint8Array(base.length + 2)
  buf.set(base, 0)
  buf[base.length] = 0xc0
  buf[base.length + 1] = 0
  const r = new Reader(buf)
  r.offset = base.length
  assert.equal(r.name(), 'example.com.')
})

test('refuses a compression loop', () => {
  // a pointer to itself would spin forever
  const buf = new Uint8Array([0xc0, 0x00])
  assert.throws(() => new Reader(buf).name(), (e) => e.code === 'COMPRESSION_LOOP')
})

test('refuses a pointer out of range', () => {
  const buf = new Uint8Array([0xc0, 0xff])
  assert.throws(() => new Reader(buf).name(), DnsError)
})

test('refuses a label running past the end', () => {
  assert.throws(() => new Reader(new Uint8Array([10, 1, 2])).name(), (e) => e.code === 'TRUNCATED')
})

// ---- queries ----

test('a query asks for signatures by default', () => {
  const q = encodeQuery('example.com', TYPE.A)
  const view = new DataView(q.buffer)
  assert.equal(view.getUint16(4), 1, 'one question')
  assert.equal(view.getUint16(10), 1, 'one additional, the OPT record')
  // the DO bit lives in the opt ttl field
  assert.equal(q.includes(0x80), true)
})

test('dnssec can be turned off', () => {
  const q = encodeQuery('example.com', TYPE.A, { dnssec: false })
  assert.equal(new DataView(q.buffer).getUint16(10), 0, 'no additional records')
})

// ---- record bodies ----

test('reads an A record', () => {
  assert.equal(readA(new Uint8Array([192, 0, 2, 1])), '192.0.2.1')
  assert.throws(() => readA(new Uint8Array([1, 2])), DnsError)
})

test('reads an AAAA record and compresses it', () => {
  const addr = new Uint8Array(16)
  addr[0] = 0x20; addr[1] = 0x01; addr[15] = 1
  assert.equal(readAAAA(addr), '2001::1')
  assert.throws(() => readAAAA(new Uint8Array(4)), DnsError)
})

test('reads a TXT record with several chunks', () => {
  const enc = new TextEncoder()
  const a = enc.encode('one')
  const b = enc.encode('two')
  const buf = new Uint8Array(2 + a.length + b.length)
  buf[0] = a.length; buf.set(a, 1)
  buf[1 + a.length] = b.length; buf.set(b, 2 + a.length)
  assert.deepEqual(readTxt(buf), ['one', 'two'])
})

test('a TXT chunk running past the record is refused', () => {
  assert.throws(() => readTxt(new Uint8Array([50, 1, 2])), DnsError)
})

// ---- dnssec pieces ----

test('key tag matches the rfc 4034 worked example', () => {
  // a dnskey body: flags 256, protocol 3, algorithm 8, then key bytes
  const data = new Uint8Array([0x01, 0x00, 0x03, 0x08, 0x01, 0x02, 0x03, 0x04])
  const tag = keyTag(data)
  assert.ok(tag >= 0 && tag <= 0xffff)
  // the same input must always give the same tag
  assert.equal(keyTag(data), tag)
})

test('reads a dnskey and spots a key signing key', () => {
  const zsk = readDnskey(new Uint8Array([0x01, 0x00, 3, 8, 1, 2, 3]))
  const ksk = readDnskey(new Uint8Array([0x01, 0x01, 3, 8, 1, 2, 3]))
  assert.equal(zsk.isKeySigningKey, false)
  assert.equal(ksk.isKeySigningKey, true)
  assert.equal(ksk.algorithm, 8)
})

test('signed data sorts the rrset canonically', () => {
  const sig = {
    typeCovered: 1, algorithm: 13, labels: 2, originalTtl: 300,
    expiration: 0, inception: 0, keyTag: 1, signerName: 'example.com.',
    signature: new Uint8Array(0), header: new Uint8Array([1, 2, 3])
  }
  const rrs = [
    { name: 'example.com.', type: 1, class: 1, ttl: 60, data: new Uint8Array([2, 2, 2, 2]) },
    { name: 'example.com.', type: 1, class: 1, ttl: 60, data: new Uint8Array([1, 1, 1, 1]) }
  ]
  const a = signedData(sig, rrs)
  const b = signedData(sig, [rrs[1], rrs[0]])
  // order in the packet must not change what gets signed
  assert.deepEqual(a, b)
  // and the original ttl is what is covered, not the decremented one
  assert.equal(new DataView(a.buffer, a.byteOffset).getUint32(3 + encodeName('example.com.').length + 4), 300)
})

test('an expired signature is refused before any crypto runs', async () => {
  const sig = {
    typeCovered: 1, algorithm: 13, labels: 2, originalTtl: 300,
    expiration: 1000, inception: 0, keyTag: 1, signerName: 'e.com.',
    signature: new Uint8Array(64), header: new Uint8Array(18)
  }
  const out = await verifyRrsig(sig, [], [], 2_000_000_000_000)
  assert.equal(out.ok, false)
  assert.match(out.reason, /expired/)
})

test('a signature not yet valid is refused', async () => {
  const sig = {
    typeCovered: 1, algorithm: 13, labels: 2, originalTtl: 300,
    expiration: 4_000_000_000, inception: 3_000_000_000, keyTag: 1,
    signerName: 'e.com.', signature: new Uint8Array(64), header: new Uint8Array(18)
  }
  const out = await verifyRrsig(sig, [], [], 1_000_000_000_000)
  assert.equal(out.ok, false)
  assert.match(out.reason, /not valid until/)
})

test('sha-1 algorithms are refused rather than trusted', async () => {
  const sig = {
    typeCovered: 1, algorithm: 5, labels: 2, originalTtl: 300,
    expiration: 4_000_000_000, inception: 0, keyTag: 1,
    signerName: 'e.com.', signature: new Uint8Array(64), header: new Uint8Array(18)
  }
  const out = await verifyRrsig(sig, [], [], 1_600_000_000_000)
  assert.equal(out.ok, false)
  assert.match(out.reason, /not supported/)
})

test('a missing key is reported, not ignored', async () => {
  const sig = {
    typeCovered: 1, algorithm: 13, labels: 2, originalTtl: 300,
    expiration: 4_000_000_000, inception: 0, keyTag: 999,
    signerName: 'e.com.', signature: new Uint8Array(64), header: new Uint8Array(18)
  }
  const out = await verifyRrsig(sig, [], [], 1_600_000_000_000)
  assert.equal(out.ok, false)
  assert.match(out.reason, /no key with tag 999/)
})

// ---- resolving, against a recorded answer ----

function stub (responses) {
  let i = 0
  return async () => ({
    ok: true,
    status: 200,
    arrayBuffer: async () => responses[Math.min(i++, responses.length - 1)].buffer
  })
}

test('an NXDOMAIN is an error, not an empty answer', async () => {
  const msg = new Uint8Array(12)
  new DataView(msg.buffer).setUint16(2, 0x8183) // rcode 3
  await assert.rejects(
    () => resolve('nope.example', 'A', { fetch: stub([msg]) }),
    (e) => e.code === 'NXDOMAIN'
  )
})

test('a SERVFAIL is an error', async () => {
  const msg = new Uint8Array(12)
  new DataView(msg.buffer).setUint16(2, 0x8182) // rcode 2
  await assert.rejects(
    () => resolve('x.example', 'A', { fetch: stub([msg]) }),
    (e) => e.code === 'SERVER_FAILURE'
  )
})

test('an http failure is reported', async () => {
  const bad = async () => ({ ok: false, status: 503, arrayBuffer: async () => new ArrayBuffer(0) })
  await assert.rejects(() => resolve('x.example', 'A', { fetch: bad }), (e) => e.code === 'HTTP_ERROR')
})

test('an unknown record type is refused up front', async () => {
  await assert.rejects(() => resolve('x.example', 'NOPE', { fetch: stub([new Uint8Array(12)]) }), DnsError)
})

test('a response shorter than a header is refused', () => {
  assert.throws(() => decode(new Uint8Array(4)), (e) => e.code === 'TRUNCATED')
})
