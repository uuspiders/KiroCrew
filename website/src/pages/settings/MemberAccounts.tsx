/** Settings > People: member accounts, for the owner.
 *
 *  Teammates reach this Crew through a reverse proxy in front of the member port
 *  and sign in with a username and password they chose from a one-time join link.
 *  The section shows where members open the Crew, makes a join link (shown once),
 *  lists open links with Revoke, and lists members with Disable or Enable, a
 *  password reset and Delete. Disabling, deleting or resetting a password signs
 *  the member out at once. Hidden when the gateway has no member routes or the
 *  viewer is not the owner (the status read answers `null`). */
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, KeyRound, Trash2, UserPlus } from 'lucide-react'
import { api } from '../../api/client'
import { inviteErrorCode } from '../../api/sharedCrewInvites'
import {
  JOIN_LINK_HOURS,
  membersStatusKey,
  openJoinLinks,
  type MemberAccount,
  type MemberJoinLink,
  type MemberLinkCreated,
  type MembersStatus,
} from '../../api/sharedCrewMembers'
import { SettingsCard, SettingsSection } from '../../components/settings'
import { Badge, Btn, Input } from '../../components/ui'
import ErrorNotice from '../../components/ErrorNotice'
import SimpleSelect from '../../components/SimpleSelect'
import TruncatedText from '../../components/TruncatedText'
import { sharedCrewKeys } from '../../hooks/sharedCrew/sharedCrewSocket'
import { useGuardedMutation } from '../../hooks/sharedCrew/useGuardedMutation'
import { fmtDateTime } from '../../i18n/format'
import { i18nT } from '../../i18n/t'
import { copyToClipboard } from '../../utils/clipboard'
import { sharedCrewAccessKey, useFirstShareGate } from './TailscaleInvites'

/** The owner's member status. `null` when this gateway has no member routes or
 *  the viewer is not the owner; re-read while a join link is still open. */
export function useMembersStatus() {
  return useQuery({
    queryKey: membersStatusKey,
    queryFn: () => api.sharedCrewMembers(),
    retry: false,
    refetchInterval: q => openJoinLinks((q.state.data as MembersStatus | null | undefined)?.invites ?? []).length ? 30_000 : false,
  })
}

/** One sentence per refusal code the member routes answer. */
export function memberErrorText(code: string): string {
  switch (code) {
    case 'password_too_short': return i18nT('sharedCrew.member_err_password_short')
    case 'password_too_long': return i18nT('sharedCrew.member_err_password_long')
    case 'password_weak': return i18nT('sharedCrew.member_err_password_weak')
    case 'members_not_active': return i18nT('sharedCrew.member_err_not_active')
    case 'invite_limit':
    case 'member_limit': return i18nT('sharedCrew.member_err_limit')
    case 'owner_only': return i18nT('sharedCrew.invite_err_owner')
    default: return i18nT('sharedCrew.invite_err_generic')
  }
}

function reasonText(reason: string): string {
  switch (reason) {
    case 'port_in_use': return i18nT('sharedCrew.member_reason_port_in_use')
    case 'bind_failed': return i18nT('sharedCrew.member_reason_bind_failed')
    case 'governed': return i18nT('sharedCrew.member_reason_governed')
    default: return i18nT('sharedCrew.ssm_reason_unknown')
  }
}

function hoursLabel(hours: number): string {
  switch (hours) {
    case 1: return i18nT('sharedCrew.member_valid_1h')
    case 72: return i18nT('sharedCrew.member_valid_3d')
    case 168: return i18nT('sharedCrew.member_valid_7d')
    default: return i18nT('sharedCrew.member_valid_1d')
  }
}

function errorCode(err: unknown): string {
  return inviteErrorCode(err) || 'error'
}

function StatusLine({ status }: { status: MembersStatus }) {
  if (status.state === 'active') {
    return (
      <div className="flex items-center gap-2 min-w-0 flex-wrap" data-testid="members-status">
        <Badge variant="ok">{i18nT('sharedCrew.setup_status_available')}</Badge>
        <TruncatedText full={status.url} className="text-[13px] text-muted max-w-full" />
      </div>
    )
  }
  return (
    <div className="flex items-center gap-2 min-w-0 flex-wrap" data-testid="members-status">
      <Badge variant="warn">{i18nT('sharedCrew.setup_status_not_set_up')}</Badge>
      {/* No hand-off: the name being typed for a join link would be left behind. */}
      <ErrorNotice variant="inline" message={reasonText(status.reason)} testId="members-reason" />
    </div>
  )
}

function CopyLink({ url }: { url: string }) {
  const [copied, setCopied] = useState<boolean | null>(null)
  const copy = async () => {
    let ok = false
    try { ok = await copyToClipboard(url) } catch { ok = false }
    setCopied(ok)
    if (ok) setTimeout(() => setCopied(null), 2000)
  }
  return (
    <div className="flex flex-col gap-1 min-w-0">
      <Btn type="button" onClick={() => { void copy() }} data-testid="members-copy-link">
        {copied ? <Check size={14} className="lucide-inline" aria-hidden /> : <Copy size={14} className="lucide-inline" aria-hidden />}
        {' '}{copied ? i18nT('sharedCrew.invite_copied') : i18nT('sharedCrew.member_copy_link')}
      </Btn>
      {/* No hand-off: the link is shown once, and leaving would lose it. */}
      {copied === false && <ErrorNotice variant="inline" message={i18nT('sharedCrew.direct_link_copy_failed')} testId="members-copy-error" />}
    </div>
  )
}

function MakeLinkForm() {
  const qc = useQueryClient()
  const { confirmShare, firstShareDialog, shareError } = useFirstShareGate('member')
  const [name, setName] = useState('')
  const [hours, setHours] = useState<number>(24)
  // Every link made while the page is open stays shown: a link is not shown again.
  const [created, setCreated] = useState<MemberLinkCreated[]>([])
  const create = useMutation({
    mutationFn: () => api.sharedCrewMembersCreateLink(name.trim(), hours),
    onSuccess: made => {
      setCreated(list => [made, ...list])
      setName('')
      void qc.invalidateQueries({ queryKey: membersStatusKey })
      void qc.invalidateQueries({ queryKey: sharedCrewAccessKey })
    },
  })
  const submission = useGuardedMutation(create.mutateAsync, confirmShare)
  return (
    <div className="flex flex-col gap-3 min-w-0">
      <form
        className="flex flex-wrap items-end gap-3 min-w-0"
        data-testid="members-form"
        onSubmit={e => { e.preventDefault(); if (!submission.isPending) void submission.run() }}
      >
        {firstShareDialog}
        <div className="flex flex-col gap-1 min-w-0 flex-1">
          <label htmlFor="member-link-name" className="text-[13px] text-text-strong">{i18nT('sharedCrew.member_name_label')}</label>
          <Input id="member-link-name" maxLength={64} value={name} disabled={submission.isPending} onChange={e => setName(e.target.value)} data-testid="members-name" />
        </div>
        <div className="flex flex-col gap-1">
          <span className="text-[13px] text-text-strong">{i18nT('sharedCrew.member_valid_label')}</span>
          <SimpleSelect
            options={JOIN_LINK_HOURS.map(String)}
            optionLabels={JOIN_LINK_HOURS.map(hoursLabel)}
            value={String(hours)}
            onChange={v => setHours(Number(v))}
            disabled={submission.isPending}
            aria-label={i18nT('sharedCrew.member_valid_label')}
          />
        </div>
        <Btn type="submit" primary disabled={submission.isPending || !name.trim()} data-testid="members-make-link">
          <UserPlus size={14} className="lucide-inline" aria-hidden /> {i18nT('sharedCrew.member_make_link')}
        </Btn>
      </form>
      {/* No hand-off: the name being typed and any link shown once here would be left behind. */}
      {shareError && <ErrorNotice variant="inline" message={memberErrorText(shareError)} testId="members-share-error" />}
      {/* No hand-off: the name being typed and any link shown once here would be left behind. */}
      {create.isError && <ErrorNotice variant="inline" message={memberErrorText(errorCode(create.error))} testId="members-make-error" />}
      {created.map(made => (
        <div key={made.invite.id} className="flex flex-col gap-2 min-w-0" data-testid="members-created">
          <span className="text-[12px] text-muted">
            {made.invite.display_name ? `${made.invite.display_name} · ` : ''}{i18nT('sharedCrew.member_link_once')}
          </span>
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <code className="text-[12px] break-all min-w-0 flex-1" data-testid="members-created-link">{made.url}</code>
            <CopyLink url={made.url} />
          </div>
        </div>
      ))}
    </div>
  )
}

function useMemberChange<T>(fn: (arg: T) => Promise<unknown>) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: membersStatusKey })
      void qc.invalidateQueries({ queryKey: sharedCrewKeys.people })
    },
  })
}

function JoinLinkRow({ link }: { link: MemberJoinLink }) {
  const [confirming, setConfirming] = useState(false)
  const revoke = useMemberChange((id: string) => api.sharedCrewMembersRevokeLink(id))
  const name = link.display_name || i18nT('sharedCrew.invite_link_row')
  return (
    <li className="flex flex-wrap items-center gap-3 py-2 min-w-0" data-testid={`member-link-${link.id}`}>
      <div className="flex flex-col gap-0.5 min-w-0 flex-1 opacity-60">
        <TruncatedText full={name} className="text-sm font-medium text-text-strong max-w-full" />
        <span className="text-[12px] text-muted">{i18nT('sharedCrew.member_link_expires', { when: fmtDateTime(link.expires_at * 1000) })}</span>
      </div>
      <div className="flex flex-wrap gap-2">
        {confirming ? (
          <>
            <Btn type="button" danger onClick={() => revoke.mutate(link.id)} disabled={revoke.isPending} data-testid="member-link-revoke-confirm">
              {i18nT('sharedCrew.invite_revoke_confirm')}
            </Btn>
            <Btn type="button" onClick={() => setConfirming(false)}>{i18nT('sharedCrew.invite_cancel')}</Btn>
          </>
        ) : (
          <Btn type="button" danger onClick={() => setConfirming(true)} data-testid="member-link-revoke">
            <Trash2 size={14} className="lucide-inline" aria-hidden /> {i18nT('sharedCrew.invite_revoke')}
          </Btn>
        )}
      </div>
      {/* No hand-off: the People page around this row may hold unsaved input. */}
      {revoke.isError && <ErrorNotice variant="inline" message={memberErrorText(errorCode(revoke.error))} testId="member-link-revoke-error" />}
    </li>
  )
}

function ResetPasswordForm({ member, onDone }: { member: MemberAccount; onDone: () => void }) {
  const [password, setPassword] = useState('')
  const reset = useMemberChange((value: string) => api.sharedCrewMemberResetPassword(member.id, value))
  return (
    <form
      className="flex flex-wrap items-center gap-2 w-full min-w-0"
      data-testid="member-password-form"
      onSubmit={e => { e.preventDefault(); if (!reset.isPending) reset.mutate(password, { onSuccess: onDone }) }}
    >
      <Input
        type="password"
        autoComplete="new-password"
        value={password}
        onChange={e => setPassword(e.target.value)}
        disabled={reset.isPending}
        aria-label={i18nT('sharedCrew.member_new_password')}
        placeholder={i18nT('sharedCrew.member_new_password')}
        className="flex-1 min-w-0"
        data-testid="member-password-input"
      />
      <Btn type="submit" primary disabled={reset.isPending || !password} data-testid="member-password-save">{i18nT('sharedCrew.member_set_password')}</Btn>
      <Btn type="button" onClick={onDone} disabled={reset.isPending}>{i18nT('sharedCrew.invite_cancel')}</Btn>
      {/* No hand-off: the form holds the new password being typed. */}
      {reset.isError && <ErrorNotice variant="inline" message={memberErrorText(errorCode(reset.error))} testId="member-password-error" />}
    </form>
  )
}

function MemberRow({ member }: { member: MemberAccount }) {
  const [mode, setMode] = useState<'idle' | 'password' | 'delete'>('idle')
  const toggle = useMemberChange((id: string) => member.status === 'active' ? api.sharedCrewMemberDisable(id) : api.sharedCrewMemberEnable(id))
  const remove = useMemberChange((id: string) => api.sharedCrewMemberDelete(id))
  const name = member.display_name || member.username
  const failed = toggle.isError ? toggle.error : remove.isError ? remove.error : null
  return (
    <li className="flex flex-wrap items-center gap-3 py-2 min-w-0" data-testid={`member-${member.id}`} data-status={member.status}>
      <div className="flex flex-col gap-0.5 min-w-0 flex-1">
        <div className="flex items-center gap-2 min-w-0 flex-wrap">
          <TruncatedText full={name} className="text-sm font-medium text-text-strong max-w-full" />
          {member.status === 'disabled' && <Badge variant="muted">{i18nT('sharedCrew.member_disabled')}</Badge>}
        </div>
        <span className="text-[12px] text-muted truncate">
          {member.username}
          {member.last_login_at > 0 ? <span aria-hidden>{'\u00A0·\u00A0'}</span> : null}
          {member.last_login_at > 0 ? i18nT('sharedCrew.member_last_login', { when: fmtDateTime(member.last_login_at * 1000) }) : null}
        </span>
      </div>
      {mode === 'idle' && (
        <div className="flex flex-wrap gap-2">
          <Btn type="button" onClick={() => toggle.mutate(member.id)} disabled={toggle.isPending} data-testid="member-toggle">
            {member.status === 'active' ? i18nT('sharedCrew.member_disable') : i18nT('sharedCrew.member_enable')}
          </Btn>
          <Btn type="button" onClick={() => setMode('password')} aria-label={i18nT('sharedCrew.member_reset_password_for', { name })} data-testid="member-reset">
            <KeyRound size={14} aria-hidden />
          </Btn>
          <Btn type="button" danger onClick={() => setMode('delete')} aria-label={i18nT('sharedCrew.member_delete_for', { name })} data-testid="member-delete">
            <Trash2 size={14} aria-hidden />
          </Btn>
        </div>
      )}
      {mode === 'delete' && (
        <div className="flex flex-col gap-2 w-full min-w-0">
          <p className="text-[12px] text-muted m-0">{i18nT('sharedCrew.member_delete_body', { name })}</p>
          <div className="flex flex-wrap gap-2">
            <Btn type="button" danger onClick={() => remove.mutate(member.id)} disabled={remove.isPending} data-testid="member-delete-confirm">
              {i18nT('sharedCrew.member_delete')}
            </Btn>
            <Btn type="button" onClick={() => setMode('idle')} disabled={remove.isPending}>{i18nT('sharedCrew.invite_cancel')}</Btn>
          </div>
        </div>
      )}
      {mode === 'password' && <ResetPasswordForm member={member} onDone={() => setMode('idle')} />}
      {/* No hand-off: the People page around this row may hold unsaved input. */}
      {failed && <ErrorNotice variant="inline" message={memberErrorText(errorCode(failed))} testId="member-change-error" />}
    </li>
  )
}

/** The member accounts section. Renders nothing without the owner's status read. */
export function MemberAccounts() {
  const status = useMembersStatus()
  const data = status.data
  const notice = status.isError && (
    <div>
      <ErrorNotice message={memberErrorText(errorCode(status.error))} testId="members-read-error" />
      <Btn onClick={() => { void status.refetch() }}>{i18nT('components.mobileConnect.try_again')}</Btn>
    </div>
  )
  if (!data || data.state === 'off') {
    if (!notice || data !== undefined) return null
    return (
      <SettingsSection title={i18nT('sharedCrew.member_title')}>
        <SettingsCard>{notice}</SettingsCard>
      </SettingsSection>
    )
  }
  const links = openJoinLinks(data.invites)
  return (
    <SettingsSection title={i18nT('sharedCrew.member_title')}>
      <SettingsCard>
        <div className="flex flex-col gap-4 min-w-0" data-testid="members-section">
          {notice}
          <StatusLine status={data} />
          {data.state === 'active' && <MakeLinkForm />}
          {links.length > 0 && (
            <ul className="flex flex-col divide-y divide-border" aria-label={i18nT('sharedCrew.member_links_title')} data-testid="members-links">
              {links.map(link => <JoinLinkRow key={link.id} link={link} />)}
            </ul>
          )}
          {data.members.length === 0 ? (
            <p className="text-[13px] text-muted m-0" data-testid="members-empty">{i18nT('sharedCrew.member_empty')}</p>
          ) : (
            <ul className="flex flex-col divide-y divide-border" aria-label={i18nT('sharedCrew.member_title')} data-testid="members-list">
              {data.members.map(member => <MemberRow key={member.id} member={member} />)}
            </ul>
          )}
        </div>
      </SettingsCard>
    </SettingsSection>
  )
}
