import { expect, test } from 'vitest'
import { readAskResponse } from './Settings'

test('rejects failed saves and missing runtime status', async () => {
  await expect(readAskResponse({ ok: false, status: 403 })).rejects.toThrow('403')
  await expect(readAskResponse({ ok: true, json: async () => ({ ok: true }) })).rejects.toThrow()
})

test('preserves the error on a saved but inactive preference', async () => {
  const ask = { running: false, error: 'bind failed' }
  expect(await readAskResponse({ ok: true, json: async () => ({ ask }) })).toEqual(ask)
})
