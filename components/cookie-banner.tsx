'use client'

import { useState, useEffect, useCallback } from 'react'
import Link from 'next/link'
import { Cookie, X } from 'lucide-react'
import { Button } from '@/components/ui/button'

const CONSENT_KEY = 'securescan_cookie_consent'
type ConsentValue = 'all' | 'essential' | null

declare global {
  interface Window {
    gtag?: (...args: unknown[]) => void
  }
}

function getConsent(): ConsentValue {
  if (typeof window === 'undefined') return null
  const v = localStorage.getItem(CONSENT_KEY)
  if (v === 'all' || v === 'essential') return v
  return null
}

export function applyGtagConsent(consent: ConsentValue) {
  if (typeof window === 'undefined' || !window.gtag) return
  if (consent === 'all') {
    window.gtag('consent', 'update', {
      analytics_storage: 'granted',
    })
  } else {
    window.gtag('consent', 'update', {
      analytics_storage: 'denied',
    })
  }
}

export function CookieBanner() {
  const [visible, setVisible] = useState(false)

  useEffect(() => {
    const consent = getConsent()
    if (!consent) {
      setVisible(true)
    } else {
      applyGtagConsent(consent)
    }
  }, [])

  const accept = useCallback((choice: 'all' | 'essential') => {
    localStorage.setItem(CONSENT_KEY, choice)
    applyGtagConsent(choice)
    setVisible(false)
  }, [])

  if (!visible) return null

  return (
    <div className="fixed bottom-0 inset-x-0 z-50 p-4 sm:p-6 pointer-events-none">
      <div className="mx-auto max-w-[580px] pointer-events-auto rounded-xl border border-border bg-card/95 backdrop-blur-lg shadow-lg p-5">
        <div className="flex items-start gap-3">
          <Cookie className="w-5 h-5 text-primary shrink-0 mt-0.5" />
          <div className="flex-1 min-w-0">
            <p className="text-sm font-semibold mb-1">Cookie-Einstellungen</p>
            <p className="text-xs text-muted-foreground leading-relaxed">
              Wir verwenden Cookies, um Ihnen die bestmoegliche Erfahrung zu bieten. Analyse-Cookies
              (Google Analytics) helfen uns, die Nutzung der Seite zu verstehen.
              Mehr dazu in unserer{' '}
              <Link href="/datenschutz" className="underline underline-offset-2 hover:text-foreground transition-colors">
                Datenschutzerklaerung
              </Link>.
            </p>
            <div className="mt-3 flex flex-wrap gap-2">
              <Button
                size="sm"
                onClick={() => accept('all')}
                className="h-8 text-xs"
              >
                Alle akzeptieren
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => accept('essential')}
                className="h-8 text-xs"
              >
                Nur essenzielle
              </Button>
            </div>
          </div>
          <button
            onClick={() => accept('essential')}
            className="text-muted-foreground hover:text-foreground transition-colors p-1 rounded"
            aria-label="Schliessen"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  )
}
