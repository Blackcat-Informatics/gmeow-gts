// SPDX-FileCopyrightText: 2026 Blackcat Informatics® Inc.
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

// Bind the complete catalog to the upstream entry page before signing.
import { createHash } from 'node:crypto'
import { readFileSync, writeFileSync, copyFileSync } from 'node:fs'
import { join } from 'node:path'

const [web, out] = process.argv.slice(2)
const read = path => readFileSync(path, 'utf8').trim()
const pin = path => read(join(out, path, 'root.sha256'))
const reader = JSON.parse(read('publication/reader.json'))
const catalog = JSON.stringify([{
  path: 'data', pin: pin('data'), index: { path: 'index', pin: pin('index') },
  collections: [{ path: 'notes', pin: pin('notes') }], reader
}]) + '\n'
writeFileSync(join(out, 'catalog.json'), catalog)
const digest = createHash('sha256').update(catalog).digest('hex')
const shell = readFileSync(join(web, 'index.html'), 'utf8')
if (!shell.includes('</head>')) throw Error('Missing reader head')
const meta = '<meta name="catalog-sha256" content="' + digest + '">\n' +
  '<link rel="canonical" href="https://gtsformat.org/standard/">\n'
writeFileSync(join(out, 'reader.html'), shell.replace('</head>', meta + '</head>'))
for (const line of read('publication/reader.sha256').split('\n')) {
  const file = line.slice(66)
  if (file !== 'index.html') copyFileSync(join(web, file), join(out, file))
}
