import React, { useState, useRef } from 'react'
import {
  User as UserIcon,
  Copy,
  ChevronRight,
  Camera,
  Quote,
  Calendar,
  Check,
  ArrowLeft,
  MoreVertical,
  Palette,
  Settings,
} from 'lucide-react'
import { BrandMark } from '../../components/ui/BrandMark'
import { VerifiedBadge } from '../../components/ui/VerifiedBadge'
import { Dialog } from '../../components/ui/Dialog'
import { Button } from '../../components/ui/Button'
import { TextField } from '../../components/ui/TextField'
import type { User } from '../../types/models'
import type { NavRoute } from '../../components/layout/NavigationRail'

interface ProfileViewProps {
  user: User
  onUpdateProfile: (updates: Partial<User>) => Promise<void>
  onUpdateAvatar: (file: File) => Promise<void>
  onNavigate: (route: NavRoute) => void
  onToast: (msg: string) => void
}

export const ProfileView: React.FC<ProfileViewProps> = ({
  user,
  onUpdateProfile,
  onUpdateAvatar,
  onNavigate,
  onToast,
}) => {
  const [copied, setCopied] = useState(false)
  const [editModalOpen, setEditModalOpen] = useState(() => {
    if (typeof window !== 'undefined') {
      return new URLSearchParams(window.location.search).has('edit')
    }
    return false
  })
  const [bioModalOpen, setBioModalOpen] = useState(false)
  const [birthdayModalOpen, setBirthdayModalOpen] = useState(false)
  const [draftName, setDraftName] = useState(user.displayName || user.username)
  const [draftTagline, setDraftTagline] = useState(user.tagline || '')
  const [draftBirthday, setDraftBirthday] = useState(user.birthday || '')
  const [saving, setSaving] = useState(false)
  const [failedAvatarUrl, setFailedAvatarUrl] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const handleCopyUsername = async () => {
    try {
      await navigator.clipboard.writeText(user.username.startsWith('@') ? user.username : `@${user.username}`)
      setCopied(true)
      onToast('Username copied to clipboard')
      setTimeout(() => setCopied(false), 2000)
    } catch {
      onToast(`@${user.username}`)
    }
  }

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    if (!file) return
    try {
      setSaving(true)
      await onUpdateAvatar(file)
      onToast('Profile photo updated successfully')
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to update photo')
    } finally {
      setSaving(false)
    }
  }

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!draftName.trim()) {
      onToast('Display name cannot be empty')
      return
    }
    try {
      setSaving(true)
      await onUpdateProfile({
        displayName: draftName.trim(),
        tagline: draftTagline.trim(),
        birthday: draftBirthday.trim(),
      })
      setEditModalOpen(false)
      setBioModalOpen(false)
      setBirthdayModalOpen(false)
      onToast('Profile updated successfully')
    } catch (err) {
      onToast(err instanceof Error ? err.message : 'Failed to update profile')
    } finally {
      setSaving(false)
    }
  }

  const formatBirthday = (b?: string) => {
    if (!b) return 'Not set'
    if (b.includes('Jan') || b.includes('Feb') || b.includes('Mar') || b.includes('Apr') || b.includes('May') || b.includes('Jun') || b.includes('Jul') || b.includes('Aug') || b.includes('Sep') || b.includes('Oct') || b.includes('Nov') || b.includes('Dec')) {
      return b
    }
    const d = new Date(b)
    if (!isNaN(d.getTime())) {
      return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
    }
    return b
  }

  const displayAvatar = user.avatarUrl

  return (
    <div className="profile-view-container relative flex-1 h-full overflow-y-auto bg-transparent text-[#F5EFEB] select-none p-4 md:p-8 pb-24 md:pb-8">
      <div className="relative z-10 max-w-[800px] w-full mx-auto flex flex-col gap-6">
        {/* Mobile Top App Bar */}
        <div className="md:hidden flex items-center justify-between pb-3 pt-1 w-full">
          <button
            type="button"
            onClick={() => onNavigate('chats')}
            className="p-2 -ml-2 rounded-xl text-[#8E867E] hover:text-[#F5EFEB] transition-colors"
            aria-label="Back to chats"
          >
            <ArrowLeft size={20} />
          </button>
          <div className="flex items-center gap-2">
            <BrandMark size={20} showWordmark={true} />
          </div>
          <button
            type="button"
            onClick={() => onNavigate('settings')}
            className="p-2 -mr-2 rounded-xl text-[#8E867E] hover:text-[#F5EFEB] transition-colors"
            aria-label="Profile options"
          >
            <MoreVertical size={18} />
          </button>
        </div>

        {/* Page Title & Subtitle (Desktop Only Matching UI/desktop-profile.png) */}
        <div className="hidden md:flex flex-col gap-1 text-left">
          <h1 className="text-2xl md:text-3xl font-sans font-bold tracking-tight text-[#F5EFEB]">Profile</h1>
          <p className="text-xs md:text-sm text-[#8E867E]">Manage your account and profile</p>
        </div>

        {/* Mobile Centered Profile Hero (Matching UI/mobile-profile.png) */}
        <div className="md:hidden flex flex-col items-center justify-center pt-2 pb-1 gap-2 text-center w-full">
          <div className="relative w-28 h-28 aspect-square">
            <div className="w-full h-full rounded-full overflow-hidden border-2 border-[rgba(200,184,154,0.4)] bg-[#1C171C] flex items-center justify-center shadow-md">
              {displayAvatar && failedAvatarUrl !== displayAvatar ? (
                <img
                  src={displayAvatar}
                  alt={user.displayName || user.username}
                  className="w-full h-full object-cover aspect-square block"
                  onError={() => setFailedAvatarUrl(displayAvatar || null)}
                />
              ) : (
                <span className="text-3xl font-sans font-bold text-[#DEC9B2]">
                  {((user.displayName || user.username || 'U').slice(0, 1) || 'U').toUpperCase()}
                </span>
              )}
            </div>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={saving}
              className="absolute bottom-0 right-0 p-2 rounded-full bg-[rgba(34,26,34,0.9)] border border-[rgba(200,184,154,0.45)] text-[#DEC9B2] hover:bg-[#C8B89A] hover:text-[#141014] transition-all shadow-md z-10"
              title="Change Photo"
              aria-label="Upload new profile picture"
            >
              <Camera size={15} />
            </button>
          </div>

          <div className="flex items-center gap-2 mt-2">
            <span className="text-2xl font-sans font-bold text-[#F5EFEB]">
              {user.displayName || user.username || 'Rythnx'}
            </span>
            <VerifiedBadge size={19} />
          </div>

          <div className="flex items-center gap-1.5 -mt-0.5">
            <span className="w-2 h-2 rounded-full bg-[#34C759] shadow-[0_0_8px_#34C759]" />
            <span className="text-xs font-medium text-[#DEC9B2]">Online</span>
          </div>
        </div>

        {/* Desktop Profile Hero Card (Matching UI/desktop-profile.png) */}
        <div className="hidden md:block relative overflow-hidden rounded-[28px] bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] p-6 md:p-8 backdrop-blur-xl shadow-lg w-full">
          <div className="flex flex-row items-center gap-6">
            {/* Avatar Circle with Camera Overlay Pill Button */}
            <div className="relative w-24 h-24 sm:w-28 sm:h-28 aspect-square shrink-0">
              <div className="w-full h-full rounded-full overflow-hidden border-2 border-[rgba(200,184,154,0.4)] bg-[#1C171C] flex items-center justify-center shadow-md shrink-0">
                {displayAvatar && failedAvatarUrl !== displayAvatar ? (
                  <img
                    src={displayAvatar}
                    alt={user.displayName || user.username}
                    className="w-full h-full object-cover aspect-square block"
                    onError={() => setFailedAvatarUrl(displayAvatar || null)}
                  />
                ) : (
                  <span className="text-3xl font-sans font-bold text-[#DEC9B2]">
                    {((user.displayName || user.username || 'U').slice(0, 1) || 'U').toUpperCase()}
                  </span>
                )}
              </div>
              <button
                type="button"
                onClick={() => fileInputRef.current?.click()}
                disabled={saving}
                className="absolute bottom-0 right-0 p-2 rounded-full bg-[rgba(34,26,34,0.9)] border border-[rgba(200,184,154,0.45)] text-[#DEC9B2] hover:bg-[#C8B89A] hover:text-[#141014] transition-all shadow-md z-10"
                title="Change Photo"
                aria-label="Upload new profile picture"
              >
                <Camera size={15} />
              </button>
              <input
                ref={fileInputRef}
                type="file"
                accept="image/*"
                className="hidden"
                style={{ display: 'none' }}
                onChange={handleFileChange}
              />
            </div>

            {/* Profile Info */}
            <div className="flex flex-col items-start text-left gap-1 min-w-0">
              <div className="flex items-center gap-2">
                <span className="text-xl sm:text-2xl font-sans font-bold text-[#F5EFEB] truncate">
                  {user.displayName || user.username || 'Rythnx'}
                </span>
                <VerifiedBadge size={18} />
              </div>

              <div className="text-sm text-[#8E867E] font-mono truncate">
                @{user.username ? user.username.replace(/^@/, '') : 'rythnx'}
              </div>

              <div className="flex items-center gap-1.5 mt-1.5">
                <span className="w-2 h-2 rounded-full bg-[#34C759] shadow-[0_0_8px_#34C759]" />
                <span className="text-xs font-medium text-[#DEC9B2]">Online</span>
              </div>
            </div>
          </div>
        </div>

        {/* Mobile 3 Quick Action Cards Matching UI/mobile-profile.png: [Edit Profile] [Appearance] [Settings] */}
        <div className="md:hidden grid grid-cols-3 gap-3 w-full">
          <button
            type="button"
            onClick={() => {
              setDraftName(user.displayName || user.username)
              setDraftTagline(user.tagline || '')
              setDraftBirthday(user.birthday || '')
              setEditModalOpen(true)
            }}
            className="flex flex-col items-center justify-center p-3.5 rounded-2xl bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] hover:bg-[rgba(200,184,154,0.1)] transition-all shadow-md group"
          >
            <UserIcon size={20} className="text-[#DEC9B2] mb-1.5 group-hover:scale-105 transition-transform" />
            <span className="text-xs font-medium text-[#F5EFEB]">Edit Profile</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('settings')}
            className="flex flex-col items-center justify-center p-3.5 rounded-2xl bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] hover:bg-[rgba(200,184,154,0.1)] transition-all shadow-md group"
          >
            <Palette size={20} className="text-[#DEC9B2] mb-1.5 group-hover:scale-105 transition-transform" />
            <span className="text-xs font-medium text-[#F5EFEB]">Appearance</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('settings')}
            className="flex flex-col items-center justify-center p-3.5 rounded-2xl bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] hover:bg-[rgba(200,184,154,0.1)] transition-all shadow-md group"
          >
            <Settings size={20} className="text-[#DEC9B2] mb-1.5 group-hover:scale-105 transition-transform" />
            <span className="text-xs font-medium text-[#F5EFEB]">Settings</span>
          </button>
        </div>

        {/* Lower Details Card Matching VEZA Profile in Dark Chocolate UI */}
        <div className="flex flex-col rounded-[28px] bg-[rgba(26,19,26,0.72)] border border-[rgba(200,184,154,0.18)] divide-y divide-[rgba(200,184,154,0.08)] overflow-hidden backdrop-blur-xl shadow-lg">
          {/* Row 1: Edit Profile (Desktop only, since mobile has button above) */}
          <button
            type="button"
            onClick={() => {
              setDraftName(user.displayName || user.username)
              setDraftTagline(user.tagline || '')
              setDraftBirthday(user.birthday || '')
              setEditModalOpen(true)
            }}
            className="hidden md:flex items-center justify-between p-4.5 sm:p-5 hover:bg-[rgba(200,184,154,0.06)] transition-colors text-left group"
          >
            <div className="flex items-center gap-4 min-w-0">
              <div className="w-10 h-10 rounded-2xl bg-[rgba(200,184,154,0.10)] border border-[rgba(200,184,154,0.22)] flex items-center justify-center text-[#DEC9B2] shrink-0">
                <UserIcon size={19} />
              </div>
              <div className="flex flex-col min-w-0">
                <span className="text-base font-semibold text-[#F5EFEB]">Edit Profile</span>
                <span className="text-xs text-[#8E867E] truncate">Change your profile photo, name and bio</span>
              </div>
            </div>
            <ChevronRight size={18} className="text-[#8E867E] group-hover:text-[#F5EFEB] shrink-0 ml-2 transition-colors" />
          </button>

          {/* Row 2: Username with Copy button */}
          <div className="flex items-center justify-between p-4.5 sm:p-5 hover:bg-[rgba(200,184,154,0.06)] transition-colors">
            <div className="flex items-center gap-4 min-w-0">
              <div className="w-10 h-10 rounded-2xl bg-[rgba(200,184,154,0.10)] border border-[rgba(200,184,154,0.22)] flex items-center justify-center text-[#DEC9B2] shrink-0">
                <span className="text-base font-bold font-mono">@</span>
              </div>
              <div className="flex flex-col min-w-0">
                <span className="text-base font-semibold text-[#F5EFEB]">Username</span>
                <span className="text-xs text-[#8E867E]">Your unique username</span>
              </div>
            </div>
            <button
              type="button"
              onClick={handleCopyUsername}
              className="flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs font-mono text-[#DEC9B2] bg-[rgba(200,184,154,0.08)] hover:bg-[rgba(200,184,164,0.16)] transition-colors shrink-0"
              title="Copy username"
            >
              <span>@{user.username.replace(/^@/, '')}</span>
              {copied ? <Check size={14} className="text-[#34C759]" /> : <Copy size={14} />}
            </button>
          </div>

          {/* Row 3: Bio */}
          <button
            type="button"
            onClick={() => {
              setDraftTagline(user.tagline || '')
              setBioModalOpen(true)
            }}
            className="flex items-center justify-between p-4.5 sm:p-5 hover:bg-[rgba(200,184,154,0.06)] transition-colors text-left group"
          >
            <div className="flex items-center gap-4 min-w-0">
              <div className="w-10 h-10 rounded-2xl bg-[rgba(200,184,154,0.10)] border border-[rgba(200,184,154,0.22)] flex items-center justify-center text-[#DEC9B2] shrink-0">
                <Quote size={18} />
              </div>
              <div className="flex flex-col min-w-0">
                <span className="text-base font-semibold text-[#F5EFEB]">Bio</span>
                <span className="text-xs text-[#8E867E] truncate">
                  {user.tagline || 'No bio added'}
                </span>
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0 ml-2">
              {!user.tagline && <span className="text-xs text-[#8E867E]">Add bio...</span>}
              <ChevronRight size={18} className="text-[#8E867E] group-hover:text-[#F5EFEB] transition-colors" />
            </div>
          </button>

          {/* Row 4: Birthday */}
          <button
            type="button"
            onClick={() => {
              setDraftBirthday(user.birthday || '')
              setBirthdayModalOpen(true)
            }}
            className="flex items-center justify-between p-4.5 sm:p-5 hover:bg-[rgba(200,184,154,0.06)] transition-colors text-left group"
          >
            <div className="flex items-center gap-4 min-w-0">
              <div className="w-10 h-10 rounded-2xl bg-[rgba(200,184,154,0.10)] border border-[rgba(200,184,154,0.22)] flex items-center justify-center text-[#DEC9B2] shrink-0">
                <Calendar size={18} />
              </div>
              <div className="flex flex-col min-w-0">
                <span className="text-base font-semibold text-[#F5EFEB]">Birthday</span>
                <span className="text-xs text-[#8E867E]">
                  {formatBirthday(user.birthday)}
                </span>
              </div>
            </div>
            <div className="flex items-center gap-1.5 shrink-0 ml-2">
              {!user.birthday && <span className="text-xs text-[#8E867E]">Not set</span>}
              <ChevronRight size={18} className="text-[#8E867E] group-hover:text-[#F5EFEB] transition-colors" />
            </div>
          </button>
        </div>
      </div>

      {/* Edit Profile Full Modal */}
      <Dialog
        isOpen={editModalOpen}
        onClose={() => setEditModalOpen(false)}
        title="Edit Profile"
      >
        <form onSubmit={handleSaveProfile} className="flex flex-col gap-4">
          <TextField
            label="Display Name"
            value={draftName}
            onChange={(e) => setDraftName(e.target.value)}
            placeholder="Your name on VEZA"
            required
            autoFocus
          />

          <TextField
            label="Bio"
            value={draftTagline}
            onChange={(e) => setDraftTagline(e.target.value)}
            placeholder="A short description about you"
          />

          <TextField
            label="Birthday"
            type="date"
            value={draftBirthday}
            onChange={(e) => setDraftBirthday(e.target.value)}
          />

          <div className="flex justify-end gap-3 pt-3">
            <Button
              type="button"
              variant="secondary"
              onClick={() => setEditModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? 'Saving...' : 'Save Changes'}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Edit Bio Quick Modal */}
      <Dialog
        isOpen={bioModalOpen}
        onClose={() => setBioModalOpen(false)}
        title="Edit Bio"
      >
        <form onSubmit={handleSaveProfile} className="flex flex-col gap-4">
          <TextField
            label="Bio"
            value={draftTagline}
            onChange={(e) => setDraftTagline(e.target.value)}
            placeholder="A short description about you"
            autoFocus
          />
          <div className="flex justify-end gap-3 pt-3">
            <Button
              type="button"
              variant="secondary"
              onClick={() => setBioModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? 'Saving...' : 'Save'}
            </Button>
          </div>
        </form>
      </Dialog>

      {/* Edit Birthday Quick Modal */}
      <Dialog
        isOpen={birthdayModalOpen}
        onClose={() => setBirthdayModalOpen(false)}
        title="Edit Birthday"
      >
        <form onSubmit={handleSaveProfile} className="flex flex-col gap-4">
          <TextField
            label="Birthday"
            type="date"
            value={draftBirthday}
            onChange={(e) => setDraftBirthday(e.target.value)}
            autoFocus
          />
          <div className="flex justify-end gap-3 pt-3">
            <Button
              type="button"
              variant="secondary"
              onClick={() => setBirthdayModalOpen(false)}
            >
              Cancel
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? 'Saving...' : 'Save'}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  )
}

export default ProfileView
