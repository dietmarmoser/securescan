import { withAuth } from 'next-auth/middleware'

export default withAuth({
  pages: {
    signIn: '/login',
  },
})

export const config = {
  matcher: [
    '/historie',
    '/vergleich',
    '/scan/:path*',
    '/api/scan',
    '/api/scan/api',
    '/api/scan/code',
    '/api/scans',
    '/api/scan/:path*',
    '/api/report/:path*',
    '/api/export/:path*',
  ],
}
