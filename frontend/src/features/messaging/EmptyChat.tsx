import React from 'react'
import { Shield } from 'lucide-react'
import { BrandMark } from '../../components/ui/BrandMark'

export interface WelcomeToVezaProps {
  onNewChat?: () => void
  onOpenSettings?: () => void
}

export const WelcomeToVeza: React.FC<WelcomeToVezaProps> = () => {
  return (
    <div className="relative w-full h-full flex flex-col items-center justify-center p-6 md:p-12 bg-transparent select-none">
      <div className="relative z-10 flex flex-col items-center text-center max-w-md w-full gap-3">
        {/* VEZA metallic chevron mark matching screenshot */}
        <div className="w-20 h-20 flex items-center justify-center relative mb-1">
          <div className="absolute inset-0 bg-[#C8B89A]/15 rounded-full blur-2xl" />
          <BrandMark size={60} showWordmark={false} />
        </div>

        {/* Heading & Subtitle matching VEZA Dark Chat Interface reference */}
        <div className="flex flex-col gap-1.5 items-center">
          <h2 className="text-3xl sm:text-4xl font-bold tracking-tight text-[#F5EFEB]">
            Welcome to VEZA
          </h2>
          <p className="text-sm sm:text-base text-[#8E867E] font-normal">
            Select a chat to start messaging
          </p>
        </div>
      </div>
    </div>
  )
}

export interface EmptyChatProps {
  name?: string
}

export function EmptyChat({ name }: EmptyChatProps) {
  return (
    <div className="empty-chat-placeholder">
      <div className="empty-chat-icon-wrap">
        <Shield size={24} />
      </div>
      <h2>A quieter place to talk.</h2>
      <p>
        {name
          ? `Send a message to begin a private, one-to-one conversation with ${name}.`
          : 'Search for a username or contact using the search bar to start talking.'}
      </p>
    </div>
  )
}

export function EncryptionNotice() {
  return (
    <div className="encryption-note-pill preview-note-pill">
      <Shield size={13} className="note-icon" />
      <span>End-to-end encrypted · A quieter place to talk</span>
    </div>
  )
}

export interface DayMarkerProps {
  label?: string
}

export function DayMarker({ label = 'Today' }: DayMarkerProps) {
  return (
    <div className="day-marker-wrap">
      <span className="day-marker-badge">{label}</span>
    </div>
  )
}
