'use client'

import { useEffect } from 'react'
import { usePathname } from 'next/navigation'
import Script from 'next/script'
import { applyGtagConsent } from '@/components/cookie-banner'

const GA_ID = process.env.NEXT_PUBLIC_GA_ID

export function GoogleAnalyticsScripts() {
  if (!GA_ID) return null
  return (
    <>
      <Script
        strategy="afterInteractive"
        src={`https://www.googletagmanager.com/gtag/js?id=${GA_ID}`}
      />
      <Script id="ga-init" strategy="afterInteractive">
        {`
          window.dataLayer = window.dataLayer || [];
          function gtag(){dataLayer.push(arguments);}
          gtag('js', new Date());
          gtag('consent', 'default', {
            analytics_storage: 'denied',
          });
          gtag('config', '${GA_ID}', {
            page_path: window.location.pathname,
          });
        `}
      </Script>
    </>
  )
}

export function GoogleAnalyticsPageView() {
  const pathname = usePathname()

  useEffect(() => {
    if (!GA_ID || !window.gtag) return
    window.gtag('config', GA_ID, { page_path: pathname })
  }, [pathname])

  useEffect(() => {
    const consent = typeof window !== 'undefined'
      ? localStorage.getItem('securescan_cookie_consent')
      : null
    if (consent === 'all' || consent === 'essential') {
      applyGtagConsent(consent)
    }
  }, [])

  return null
}
