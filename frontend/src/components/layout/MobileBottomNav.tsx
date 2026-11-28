import React from 'react'
import { MessageCircle, Shield, Settings, User, Compass } from 'lucide-react'
import type { NavRoute } from './NavigationRail'

interface MobileBottomNavProps {
  route: NavRoute
  unreadTotal?: number
  onRouteChange: (next: NavRoute) => void
}

export const MobileBottomNav: React.FC<MobileBottomNavProps> = ({
  route,
  unreadTotal = 0,
  onRouteChange,
}) => {
  return (
    <nav
      className="mobile-bottom-nav md:hidden fixed bottom-0 left-0 right-0 z-40 w-full h-[64px] bg-[rgba(16,13,16,0.92)] backdrop-blur-2xl border-t border-[rgba(200,184,154,0.14)] flex items-center justify-around px-2 select-none"
      style={{ paddingBottom: 'env(safe-area-inset-bottom, 0px)' }}
      aria-label="Mobile Navigation"
    >
      {/* 1. Chats */}
      <button
        type="button"
        onClick={() => onRouteChange('chats')}
        className={`flex-1 flex flex-col items-center justify-center py-1.5 transition-colors ${
          route === 'chats' ? 'text-[#F5EFEB]' : 'text-[#8E867E] hover:text-[#C4BCB3]'
        }`}
        aria-current={route === 'chats' ? 'page' : undefined}
      >
        <div className="relative flex items-center justify-center">
          <MessageCircle size={22} strokeWidth={route === 'chats' ? 2.2 : 1.75} />
          {unreadTotal > 0 && (
            <span className="absolute -top-1 -right-2 min-w-[16px] h-[16px] px-1 rounded-full bg-[#DEC9B2] text-[#141311] text-[9px] font-bold flex items-center justify-center">
              {unreadTotal}
            </span>
          )}
        </div>
        <span className="text-[11px] font-medium tracking-tight mt-1">Chats</span>
      </button>

      {/* 2. Discover */}
      <button
        type="button"
        onClick={() => onRouteChange('discover')}
        className={`flex-1 flex flex-col items-center justify-center py-1.5 transition-colors ${
          route === 'discover' ? 'text-[#F5EFEB]' : 'text-[#8E867E] hover:text-[#C4BCB3]'
        }`}
        aria-current={route === 'discover' ? 'page' : undefined}
      >
        <Compass size={22} strokeWidth={route === 'discover' ? 2.2 : 1.75} />
        <span className="text-[11px] font-medium tracking-tight mt-1">Discover</span>
      </button>

      {/* 3. Trust */}
      <button
        type="button"
        onClick={() => onRouteChange('trust')}
        className={`flex-1 flex flex-col items-center justify-center py-1.5 transition-colors ${
          route === 'trust' ? 'text-[#F5EFEB]' : 'text-[#8E867E] hover:text-[#C4BCB3]'
        }`}
        aria-current={route === 'trust' ? 'page' : undefined}
      >
        <Shield size={22} strokeWidth={route === 'trust' ? 2.2 : 1.75} />
        <span className="text-[11px] font-medium tracking-tight mt-1">Trust</span>
      </button>

      {/* 3. Settings */}
      <button
        type="button"
        onClick={() => onRouteChange('settings')}
        className={`flex-1 flex flex-col items-center justify-center py-1.5 transition-colors ${
          route === 'settings' ? 'text-[#F5EFEB]' : 'text-[#8E867E] hover:text-[#C4BCB3]'
        }`}
        aria-current={route === 'settings' ? 'page' : undefined}
      >
        <Settings size={22} strokeWidth={route === 'settings' ? 2.2 : 1.75} />
        <span className="text-[11px] font-medium tracking-tight mt-1">Settings</span>
      </button>

      {/* 4. Profile */}
      <button
        type="button"
        onClick={() => onRouteChange('profile')}
        className={`flex-1 flex flex-col items-center justify-center py-1.5 transition-colors ${
          route === 'profile' ? 'text-[#F5EFEB]' : 'text-[#8E867E] hover:text-[#C4BCB3]'
        }`}
        aria-current={route === 'profile' ? 'page' : undefined}
      >
        <User size={22} strokeWidth={route === 'profile' ? 2.2 : 1.75} />
        <span className="text-[11px] font-medium tracking-tight mt-1">Profile</span>
      </button>
    </nav>
  )
}
