/** Member accounts (`/api/shared-crew/members`).
 *
 *  Owner-only. Teammates reach this Crew through a reverse proxy in front of the
 *  member port and sign in with a username and password they chose from a
 *  one-time join link. The link is the credential to make an account, so the
 *  gateway returns it once, when the link is made. */
export type MembersState = 'active' | 'off' | 'unavailable'

export interface MemberAccount {
  id: string
  username: string
  display_name: string
  status: 'active' | 'disabled'
  created_at: number
  last_login_at: number
  /** Sessions the member holds now. */
  sessions: number
  /** The id the member's People row carries. */
  principal_id: string
}

export interface MemberJoinLink {
  id: string
  display_name: string
  created_at: number
  expires_at: number
  state: 'open' | 'used' | 'expired'
  member_id: string
}

export interface MembersStatus {
  state: MembersState
  /** Why the listener is not active; empty while it is. */
  reason: string
  port: number
  public_origin: string
  /** Where members open the Crew. Empty unless `state` is `active`. */
  url: string
  members: MemberAccount[]
  invites: MemberJoinLink[]
}

export interface MemberLinkCreated {
  invite: MemberJoinLink
  /** The join link. Shown once. */
  url: string
  expires_at: number
}

export interface MemberEnded {
  ok: boolean
  /** Open dashboard connections the change closed. */
  closed_connections?: number
}

export const membersStatusKey = ['shared-crew', 'members'] as const

/** Validity choices for a join link, in hours. The server accepts 1 to 720. */
export const JOIN_LINK_HOURS = [1, 24, 72, 168] as const

/** Join links still waiting to be used. */
export function openJoinLinks(invites: readonly MemberJoinLink[]): MemberJoinLink[] {
  return invites.filter(invite => invite.state === 'open')
}
