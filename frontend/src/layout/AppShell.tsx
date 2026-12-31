import * as Menu from '@radix-ui/react-dropdown-menu'
import { ChevronDown, LogOut, Menu as MenuIcon, Moon, Sun, X } from 'lucide-react'
import { useState } from 'react'
import { NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom'
import { ROLE_LABEL } from '@/auth/permissions'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { cn } from '@/lib/cn'
import { NAV } from './nav'
import { useTheme } from '@/lib/useTheme'

function OrganizationSwitcher() {
  const { isStaff, organizations, selectedId, select, selectedName } = useOrganization()
  if (!isStaff) {
    return selectedName ? (
      <p className="text-sm" aria-label="Organization">
        <span className="text-muted">Organization </span>
        <strong>{selectedName}</strong>
      </p>
    ) : null
  }
  if (organizations.length === 0) return null
  return (
    <div className="flex items-center gap-2">
      <label htmlFor="org-switch" className="text-sm text-muted">
        Organization
      </label>
      <select
        id="org-switch"
        value={selectedId ?? ''}
        onChange={(e) => select(e.target.value || null)}
        className="min-h-9 rounded-md border border-border bg-surface px-2 text-sm"
      >
        <option value="">All organizations</option>
        {organizations.map((o) => (
          <option key={o.id} value={o.id}>
            {o.name}
          </option>
        ))}
      </select>
    </div>
  )
}

function UserMenu() {
  const { user, signOut } = useAuth()
  const navigate = useNavigate()
  if (!user) return null
  return (
    <Menu.Root>
      <Menu.Trigger className="flex min-h-9 items-center gap-2 rounded-md border border-border bg-surface px-3 text-sm">
        <span className="max-w-40 truncate">{user.email}</span>
        <ChevronDown size={14} aria-hidden />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Content
          align="end"
          className="z-50 min-w-48 rounded-md border border-border bg-surface p-1 shadow-lg"
        >
          <div className="px-3 py-2 text-xs text-muted">
            Signed in as {ROLE_LABEL[user.role] ?? user.role}
          </div>
          <Menu.Item
            className="cursor-pointer rounded px-3 py-2 text-sm outline-none data-[highlighted]:bg-surface-2"
            onSelect={() => navigate('/account')}
          >
            Account and security
          </Menu.Item>
          <Menu.Item
            className="flex cursor-pointer items-center gap-2 rounded px-3 py-2 text-sm outline-none data-[highlighted]:bg-surface-2"
            onSelect={() => void signOut()}
          >
            <LogOut size={14} aria-hidden /> Sign out
          </Menu.Item>
        </Menu.Content>
      </Menu.Portal>
    </Menu.Root>
  )
}

// These pages ask staff to choose an organization first. Doing so must not undo what they chose
// there before, such as a file.
const ASKS_FOR_ONE = ['/import', '/collectors']

/** Changes when the page must start again because it is now about another organization. */
function usePageKey(): number {
  const { selectedId } = useOrganization()
  const { pathname } = useLocation()
  const [page, setPage] = useState({ organization: selectedId, key: 0 })
  if (page.organization !== selectedId) {
    const answered = page.organization === null && ASKS_FOR_ONE.includes(pathname)
    setPage({ organization: selectedId, key: answered ? page.key : page.key + 1 })
  }
  return page.key
}

export function AppShell() {
  const { can } = useAuth()
  const pageKey = usePageKey()
  const { theme, toggle } = useTheme()
  const [open, setOpen] = useState(false)
  const items = NAV.filter((item) => can(item.permission))

  const links = (
    <nav aria-label="Main" className="flex flex-col gap-1">
      {items.map(({ to, label, icon: Icon, end }) => (
        <NavLink
          key={to}
          to={to}
          end={end}
          onClick={() => setOpen(false)}
          className={({ isActive }) =>
            cn(
              'flex items-center gap-3 rounded-md px-3 py-2 text-sm text-[var(--sidebar-text)] hover:bg-[var(--sidebar-active)]',
              isActive && 'bg-[var(--sidebar-active)] font-medium text-white',
            )
          }
        >
          <Icon size={16} aria-hidden />
          {label}
        </NavLink>
      ))}
    </nav>
  )

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[15rem_1fr]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:fixed focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-surface focus:p-2"
      >
        Skip to content
      </a>
      <aside className="hidden bg-[var(--sidebar)] p-4 lg:block">
        <div className="mb-6 flex items-center gap-2 px-2 text-white">
          <img src="/favicon.svg" alt="" width={24} height={24} />
          <span className="font-semibold tracking-wide">TRUSTGRID</span>
        </div>
        {links}
      </aside>

      {open && (
        <div
          className="fixed inset-0 z-40 lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Menu"
        >
          <button
            type="button"
            aria-label="Close menu"
            className="absolute inset-0 bg-black/50"
            onClick={() => setOpen(false)}
          />
          <div className="relative h-full w-64 bg-[var(--sidebar)] p-4">
            <button
              type="button"
              aria-label="Close menu"
              className="absolute right-3 top-3 text-white"
              onClick={() => setOpen(false)}
            >
              <X size={18} aria-hidden />
            </button>
            <div className="mb-6 px-2 font-semibold tracking-wide text-white">TRUSTGRID</div>
            {links}
          </div>
        </div>
      )}

      <div className="flex min-w-0 flex-col">
        <header className="flex flex-wrap items-center justify-between gap-3 border-b border-border bg-surface px-4 py-2.5">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open menu"
              className="rounded-md p-2 hover:bg-surface-2 lg:hidden"
              onClick={() => setOpen(true)}
            >
              <MenuIcon size={18} aria-hidden />
            </button>
            <OrganizationSwitcher />
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggle}
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              className="rounded-md border border-border bg-surface p-2 hover:bg-surface-2"
            >
              {theme === 'dark' ? <Sun size={16} aria-hidden /> : <Moon size={16} aria-hidden />}
            </button>
            <UserMenu />
          </div>
        </header>
        <main id="main" className="mx-auto w-full max-w-7xl flex-1 px-4 py-6">
          {/* A new organization starts the page again: what was typed, ticked or answered
              belongs to the last one. */}
          <Outlet key={pageKey} />
        </main>
      </div>
    </div>
  )
}
