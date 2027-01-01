// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createHash } from 'node:crypto'
import { engine, open } from './reader.mjs'

const root = process.argv[2]
const run = await engine(await readFile(root + '/reader.wasm'))
const rawCatalog = await readFile(root + '/catalog.json')
const catalog = JSON.parse(rawCatalog)
const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const shell = await readFile(root + '/reader.html', 'utf8')
assert.ok(shell.includes('<meta name="catalog-sha256" content="' + digest(rawCatalog) + '">'))
const calls = new Set()
function mount(item, limits) {
  return open({ pin: item.pin, limits, run, load: async key => {
    calls.add(key)
    return readFile(root + '/' + item.path + '/' + (key === 'root' ? 'directory' : 'objects/' + key))
  } })
}

assert.equal(catalog.length, 1)
const [current] = catalog
assert.equal(current.reader.theme, true)
const book = await mount(current)
assert.equal(calls.size, 1)
const bounded = await mount(current, { hits: 10 })
await assert.rejects(bounded.query('coverage', { take: 11 }), /limit/)
await assert.rejects(book.lookup('walk/01#missing'), /Missing entry/)
await assert.rejects(book.query('unknown'), /Missing page/)
await assert.rejects(book.query('walk/01', { offset: '18446744073709551616' }), /decimal/)
await assert.rejects(mount({ ...current, pin: '0'.repeat(64) }), /digest/)
const damaged = await readFile(root + '/' + current.path + '/directory')
const version = damaged.indexOf('isotrip-format-spec-1')
assert.ok(version > 0)
damaged[version] = 0x58
await assert.rejects(open({ run, pin: digest(damaged), load: () => damaged }), /version/)
const controller = new AbortController()
const search = book.search({ kind: 'requirement', text: 'count' }, { role: 'Normative', signal: controller.signal })
assert.ok((await search.next()).value.total > 0)
controller.abort()
await assert.rejects(search.next(), { name: 'AbortError' })

for (const [page, offset, rule, length] of [
  ['walk/01', '17', 'P5-5', 125], ['walk/02', '125', 'P1-68', 128],
  ['walk/03', '640', 'P1-30', 651], ['walk/04', '640', 'P1-30', 651]
]) {
  const id = 'docs/v2/' + rule.split('-')[0] + '.md#' + rule
  const field = (await book.query(page, { kind: 'field', offset, target: id })).entries.find(e => e.start === offset)
  assert.ok(field)
  assert.equal((await book.asset(field.source)).length, length)
  assert.ok((await book.lookup(id)).links.some(e => e.relation === '~governed-by' && e.target === field.id))
}
const job = await book.lookup('cases/P10#P10/snapshot-publication/locator.json#0/whole')
const input = job.links.find(e => e.relation === 'input')
assert.ok(job.links.some(e => e.relation === 'base' && e.target !== input.target))
assert.ok(job.body.includes(digest(await book.asset(input.target.slice('assets#'.length)))))
const expectations = new Set()
for (const i of [0,1]) {
  const entry = await book.lookup('cases/P1#P1/locator-last-index.json#' + i)
  const value = entry.links.find(e => e.relation === 'expectation')
  expectations.add(digest(await book.asset(value.target.slice('assets#'.length))))
}
assert.equal(expectations.size, 2)
const pair = await book.query(book.pages.find(p => p.id.startsWith('profiles/')).id)
assert.equal(pair.total, 2)
for (const p of pair.entries) assert.ok(p.links.some(l => l.relation === 'check'))
console.log('Verified examples, case evidence, comparisons, limits, cancellation and damaged inputs')

if (process.argv.includes('--full')) {
  for (const [item, reader] of [[current, book]]) {
    const folder = root + '/' + item.path + '/objects/'
    async function objectSize(hash) {
      const data = await readFile(folder + hash)
      assert.equal(digest(data), hash)
      return String(data.length)
    }
    let assets = 0
    let entries = 0
    for (const page of reader.pages) {
      const { total } = await reader.query(page.id, { take: 1 })
      assert.equal(String(total), page.body, page.id)
      entries += total
      await objectSize(page.parent)
      if (page.id === 'assets') {
        for (let skip = 0; skip < total; skip += 512) {
          const batch = await reader.query(page.id, { take: 512, skip })
          for (const asset of batch.entries) {
            assert.equal(await objectSize(asset.body), asset.end, asset.label)
            assets++
          }
        }
      }
    }
    console.log(item.path + ' · ' + reader.pages.length + ' pages · ' + entries + ' entries · ' + assets + ' assets')
  }
  const assignments = await book.lookup("coverage#assignment")
  for (const [key, expected] of [
    ['documents-Normative', 13], ['documents-Profile', 7], ['requirement', 874],
    ['check', 54], ['fixture', 124], ['description', 2204], ['case', 5034],
    ['corpus-file', 6532], ['witness',12119], ['discrepancy', 66]
  ]) {
    const count = await book.lookup('coverage#' + key)
    assert.equal(count.body, String(expected), key)
  }
  assert.ok(Number(assignments.body) > 0)
  assert.ok((await book.query('docs/v2/P11.md', { kind: 'obligation' })).total > 0)
  assert.ok((await book.query('docs/v2/PF-rollset.md', { kind: 'obligation' })).total > 0)
}
const ref = ({path, pin}) => ({pin, load: key => readFile(root + '/' + path + '/' + (key === 'root' ? 'directory' : 'objects/' + key))})
const annotated = await open({...ref(current), run, index:ref(current.index), collections:current.collections.map(ref)})
assert.equal(annotated.edition.id, 'https://gtsformat.org/standard/')
assert.equal(annotated.pages.filter(p=>p.role==='Comparison').length,21)
assert.ok((await annotated.exact('P5-5')).total)
const notes = await Array.fromAsync(annotated.claims('study/study.md#findings'))
assert.equal(notes.length,2)
const stale = await open({...ref(current),run,collections:[{...ref(current.collections[0]),pin:'0'.repeat(64)}]})
await assert.rejects(Array.fromAsync(stale.claims('study/study.md#findings')))
console.log('Verified index and supplementary observations')
