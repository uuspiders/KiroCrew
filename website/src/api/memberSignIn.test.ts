import { describe, it, expect } from 'vitest'
import { isMemberSignedOut } from './client'

function response(status: number, headers: Record<string, string> = {}): Response {
  return new Response('{}', { status, headers })
}

describe('isMemberSignedOut', () => {
  it('reads the member listener signed-out refusal', () => {
    expect(isMemberSignedOut(response(401, { 'X-Member-Sign-In': '1' }))).toBe(true)
  })

  it('ignores any other refusal', () => {
    expect(isMemberSignedOut(response(401))).toBe(false)
    expect(isMemberSignedOut(response(403, { 'X-Member-Sign-In': '1' }))).toBe(false)
    expect(isMemberSignedOut(response(200, { 'X-Member-Sign-In': '1' }))).toBe(false)
  })
})
