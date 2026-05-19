'use client'

import { useEffect, useState, useCallback } from 'react'
import { useTheme } from 'next-themes'
import { Sun, Moon, Clock } from 'lucide-react'
import { cn } from '@/lib/utils'

type ThemeOption = 'light' | 'dark' | 'auto'

function getAutoTheme(): 'light' | 'dark' {
  const hour = new Date().getHours()
  return hour >= 7 && hour < 19 ? 'light' : 'dark'
}

export function ThemeToggle() {
  const { setTheme } = useTheme()
  const [mounted, setMounted] = useState(false)
  const [mode, setMode] = useState<ThemeOption>('auto')

  useEffect(() => {
    setMounted(true)
    const stored = localStorage.getItem('securescan_theme_mode')
    if (stored === 'light' || stored === 'dark' || stored === 'auto') {
      setMode(stored)
      if (stored === 'auto') {
        setTheme(getAutoTheme())
      } else {
        setTheme(stored)
      }
    } else {
      // default: auto (tageszeit)
      setMode('auto')
      setTheme(getAutoTheme())
      localStorage.setItem('securescan_theme_mode', 'auto')
    }
  }, [setTheme])

  // Auto-mode: update theme every minute
  useEffect(() => {
    if (mode !== 'auto') return
    const interval = setInterval(() => {
      setTheme(getAutoTheme())
    }, 60_000)
    return () => clearInterval(interval)
  }, [mode, setTheme])

  const cycle = useCallback(() => {
    const order: ThemeOption[] = ['auto', 'light', 'dark']
    const next = order[(order.indexOf(mode) + 1) % order.length]
    setMode(next)
    localStorage.setItem('securescan_theme_mode', next)
    if (next === 'auto') {
      setTheme(getAutoTheme())
    } else {
      setTheme(next)
    }
  }, [mode, setTheme])

  if (!mounted) {
    return <div className="w-9 h-9" />
  }

  const Icon = mode === 'auto' ? Clock : mode === 'light' ? Sun : Moon
  const label = mode === 'auto' ? 'Tageszeit' : mode === 'light' ? 'Hell' : 'Dunkel'

  return (
    <button
      onClick={cycle}
      className={cn(
        'flex items-center gap-1.5 px-2.5 py-2 rounded-md text-sm transition-colors',
        'text-muted-foreground hover:text-foreground hover:bg-accent',
      )}
      title={`Theme: ${label}`}
      aria-label={`Theme wechseln (aktuell: ${label})`}
    >
      <Icon className="w-4 h-4" />
      <span className="hidden sm:inline text-xs">{label}</span>
    </button>
  )
}
