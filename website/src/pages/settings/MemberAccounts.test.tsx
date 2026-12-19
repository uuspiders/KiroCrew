import { describe, it, expect, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { api, ApiError } from '../../api/client'
import type { MemberAccount, MemberJoinLink, MembersStatus } from '../../api/sharedCrewMembers'
import { openJoinLinks } from '../../api/sharedCrewMembers'
import { personSource, type PeopleRow } from '../../api/sharedCrewUi'
import { identityLabel } from '../chat-sidebar/SidebarIdentityRow'
import { MemberAccounts, memberErrorText } from './MemberAccounts'

vi.mock('../../api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('../../api/client')>()
  return {
    ...actual,
    api: {
      sharedCrewMembers: vi.fn(),
      sharedCrewMembersCreateLink: vi.fn(),
      sharedCrewMembersRevokeLink: vi.fn(),
      sharedCrewMemberDisable: vi.fn(),
      sharedCrewMemberEnable: vi.fn(),
      sharedCrewMemberResetPassword: vi.fn(),
      sharedCrewMemberDelete: vi.fn(),
      sharedCrewAccess: vi.fn(),
      sharedCrewAckFirstShare: vi.fn(),
    },
  }
})
const copy = vi.hoisted(() => vi.fn<(text: string) => Promise<boolean>>())
vi.mock('../../utils/clipboard', () => ({ copyToClipboard: copy }))

const read = vi.mocked(api.sharedCrewMembers)
const createLink = vi.mocked(api.sharedCrewMembersCreateLink)
const revokeLink = vi.mocked(api.sharedCrewMembersRevokeLink)
const disable = vi.mocked(api.sharedCrewMemberDisable)
const resetPassword = vi.mocked(api.sharedCrewMemberResetPassword)
const deleteMember = vi.mocked(api.sharedCrewMemberDelete)
const accessRead = vi.mocked(api.sharedCrewAccess)

function member(over: Partial<MemberAccount> = {}): MemberAccount {
  return {
    id: 'm1', username: 'dana', display_name: 'Dana Lee', status: 'active',
    created_at: 1_700_000_000, last_login_at: 1_700_000_100, sessions: 1, principal_id: 'p_m1', ...over,
  }
}

function link(over: Partial<MemberJoinLink> = {}): MemberJoinLink {
  return { id: 'l1', display_name: 'Eve', created_at: 1_700_000_000, expires_at: 1_700_086_400, state: 'open', member_id: '', ...over }
}

function status(over: Partial<MembersStatus> = {}): MembersStatus {
  return {
    state: 'active', reason: '', port: 5478, public_origin: 'https://crew.example.com',
    url: 'https://crew.example.com', members: [], invites: [], ...over,
  }
}

function mount(qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })) {
  return render(<QueryClientProvider client={qc}><MemberAccounts /></QueryClientProvider>)
}

beforeEach(() => {
  vi.resetAllMocks()
  accessRead.mockResolvedValue(null)
  copy.mockResolvedValue(true)
})

describe('MemberAccounts', () => {
  it('keeps an invitation draft when the status refresh fails', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    read.mockResolvedValueOnce(status()).mockRejectedValueOnce(new Error('offline'))
    mount(qc)
    const input = await screen.findByTestId('members-name')
    fireEvent.change(input, { target: { value: 'Dana' } })
    await qc.invalidateQueries()
    expect(await screen.findByTestId('members-read-error')).toBeInTheDocument()
    expect(screen.getByTestId('members-name')).toHaveValue('Dana')
  })

  it('renders nothing for a viewer who is not the owner', async () => {
    read.mockResolvedValue(null)
    const { container } = mount()
    await waitFor(() => expect(read).toHaveBeenCalled())
    expect(container.querySelector('[data-testid="members-section"]')).toBeNull()
  })

  it('renders nothing while the listener is off', async () => {
    read.mockResolvedValue(status({ state: 'off', reason: 'not_configured', url: '' }))
    const { container } = mount()
    await waitFor(() => expect(read).toHaveBeenCalled())
    expect(container.querySelector('[data-testid="members-section"]')).toBeNull()
  })

  it('says why the listener is not running and offers no link form', async () => {
    read.mockResolvedValue(status({ state: 'unavailable', reason: 'bind_failed', url: '' }))
    mount()
    expect(await screen.findByTestId('members-reason')).toBeTruthy()
    expect(screen.queryByTestId('members-form')).toBeNull()
  })

  it('makes a join link, shows it once and copies it', async () => {
    read.mockResolvedValue(status())
    createLink.mockResolvedValue({ invite: link({ id: 'l9', display_name: 'Eve' }), url: 'https://crew.example.com/join?token=l9.s3cret', expires_at: 1_700_086_400 })
    mount()
    fireEvent.change(await screen.findByTestId('members-name'), { target: { value: ' Eve ' } })
    fireEvent.click(screen.getByTestId('members-make-link'))
    expect((await screen.findByTestId('members-created-link')).textContent).toBe('https://crew.example.com/join?token=l9.s3cret')
    expect(createLink).toHaveBeenCalledWith('Eve', 24)
    fireEvent.click(screen.getByTestId('members-copy-link'))
    await waitFor(() => expect(copy).toHaveBeenCalledWith('https://crew.example.com/join?token=l9.s3cret'))
  })

  it('lists open links only and revokes one after a confirm', async () => {
    read.mockResolvedValue(status({ invites: [link(), link({ id: 'l2', state: 'used', member_id: 'm1' })] }))
    revokeLink.mockResolvedValue({ revoked: true })
    mount()
    await screen.findByTestId('member-link-l1')
    expect(screen.queryByTestId('member-link-l2')).toBeNull()
    fireEvent.click(screen.getByTestId('member-link-revoke'))
    fireEvent.click(screen.getByTestId('member-link-revoke-confirm'))
    await waitFor(() => expect(revokeLink).toHaveBeenCalledWith('l1'))
  })

  it('disables a member and deletes one only after a confirm', async () => {
    read.mockResolvedValue(status({ members: [member()] }))
    disable.mockResolvedValue({ ok: true, closed_connections: 1 })
    deleteMember.mockResolvedValue({ ok: true, closed_connections: 0 })
    mount()
    fireEvent.click(await screen.findByTestId('member-toggle'))
    await waitFor(() => expect(disable).toHaveBeenCalledWith('m1'))
    fireEvent.click(screen.getByTestId('member-delete'))
    expect(deleteMember).not.toHaveBeenCalled()
    fireEvent.click(screen.getByTestId('member-delete-confirm'))
    await waitFor(() => expect(deleteMember).toHaveBeenCalledWith('m1'))
  })

  it('shows a disabled member with Enable', async () => {
    read.mockResolvedValue(status({ members: [member({ status: 'disabled' })] }))
    mount()
    expect((await screen.findByTestId('member-toggle')).textContent).toContain('Enable')
    expect(screen.getByTestId('member-m1').getAttribute('data-status')).toBe('disabled')
  })

  it('names the password rule the server refused', async () => {
    read.mockResolvedValue(status({ members: [member()] }))
    resetPassword.mockRejectedValue(new ApiError(400, 'password_too_short', JSON.stringify({ code: 'password_too_short' })))
    mount()
    fireEvent.click(await screen.findByTestId('member-reset'))
    fireEvent.change(screen.getByTestId('member-password-input'), { target: { value: 'short' } })
    fireEvent.click(screen.getByTestId('member-password-save'))
    expect((await screen.findByTestId('member-password-error')).textContent).toContain(memberErrorText('password_too_short'))
    expect(resetPassword).toHaveBeenCalledWith('m1', 'short')
  })
})

describe('member helpers', () => {
  it('keeps only open join links', () => {
    expect(openJoinLinks([link(), link({ id: 'x', state: 'expired' })]).map(l => l.id)).toEqual(['l1'])
  })

  it('reads a member account row as the account source', () => {
    const row = { principal: { id: 'p', kind: 'human', display: { name: 'Dana', login: 'dana', captured_at: null } }, sources: ['observed'], provenance: 'member_account' } as unknown as PeopleRow
    expect(personSource(row)).toBe('member')
  })

  it('labels a member viewer by the account path', () => {
    expect(identityLabel('Dana', 'member')).toContain('Dana')
    expect(identityLabel('Dana', 'member')).not.toBe('Dana')
  })
})
