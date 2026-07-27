// talks to a real doh resolver. off by default so ci is not at the mercy of
// the network. run with DNSFENCE_LIVE=1
import test from 'node:test'
import assert from 'node:assert/strict'
import { resolve, resolveSecure, encodeQuery, decode, TYPE, DnsError } from '../dist/index.js'

const opts = process.env.DNSFENCE_LIVE ? {} : { skip: 'set DNSFENCE_LIVE=1 to run' }
const NET = { timeoutMs: 10000 }

test('validates a signed zone', opts, async () => {
  const r = await resolve('cloudflare.com', 'A', NET)
  assert.equal(r.security, 'secure', r.reason)
  assert.ok(r.answers.length > 0)
  assert.match(r.answers[0].data, /^\d+\.\d+\.\d+\.\d+$/)
})

test('reports an unsigned zone as insecure rather than pretending', opts, async () => {
  const r = await resolve('github.com', 'A', NET)
  assert.equal(r.security, 'insecure')
  assert.match(r.reason, /no signature/)
})

test('resolveSecure refuses an unsigned zone', opts, async () => {
  await assert.rejects(() => resolveSecure('github.com', 'A', NET), (e) => e.code === 'INSECURE')
})

test('resolveSecure returns answers for a signed zone', opts, async () => {
  const answers = await resolveSecure('cloudflare.com', 'A', NET)
  assert.ok(answers.length > 0)
})

/**
 * the test that proves the validation is real.
 *
 * a real signed answer is fetched, checked, then one byte of the signature is
 * flipped and it is replayed through a stub. if the result is still "secure"
 * then nothing was ever being verified
 */
test('a tampered signature turns the answer bogus', opts, async () => {
  const captured = []
  const recorder = async (url, init) => {
    const res = await fetch(url, init)
    const buf = new Uint8Array(await res.arrayBuffer())
    captured.push(buf)
    return { ok: res.ok, status: res.status, arrayBuffer: async () => buf.buffer }
  }

  const good = await resolve('cloudflare.com', 'A', { ...NET, fetch: recorder })
  assert.equal(good.security, 'secure', good.reason)
  assert.ok(captured.length >= 2, 'should have fetched the answer and the keys')

  // find the rrsig in the answer and corrupt its last byte, which is inside
  // the signature rather than the header
  const answer = Uint8Array.from(captured[0])
  const decoded = decode(answer)
  const sig = decoded.answers.find((rr) => rr.type === TYPE.RRSIG)
  assert.ok(sig, 'the answer should carry an rrsig')

  const at = indexOf(answer, sig.data)
  assert.notEqual(at, -1)
  answer[at + sig.data.length - 1] ^= 0xff

  let i = 0
  const replay = async () => {
    const buf = i++ === 0 ? answer : captured[1]
    return { ok: true, status: 200, arrayBuffer: async () => buf.buffer }
  }

  const bad = await resolve('cloudflare.com', 'A', { ...NET, fetch: replay })
  assert.equal(bad.security, 'bogus', 'a flipped signature byte must not validate')
})

function indexOf (haystack, needle) {
  outer: for (let i = 0; i + needle.length <= haystack.length; i++) {
    for (let k = 0; k < needle.length; k++) if (haystack[i + k] !== needle[k]) continue outer
    return i
  }
  return -1
}

test('works against a second resolver', opts, async () => {
  const r = await resolve('cloudflare.com', 'A', { ...NET, url: 'https://dns.google/dns-query' })
  assert.equal(r.security, 'secure', r.reason)
})

test('reads AAAA and TXT too', opts, async () => {
  const v6 = await resolve('cloudflare.com', 'AAAA', NET)
  assert.ok(v6.answers[0].data.includes(':'))

  const txt = await resolve('cloudflare.com', 'TXT', NET)
  assert.ok(Array.isArray(txt.answers[0].data))
})
