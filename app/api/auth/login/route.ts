import { NextResponse } from 'next/server'

export const dynamic = 'force-dynamic'

// Login is handled by NextAuth CredentialsProvider at /api/auth/callback/credentials
// This route exists only for testing framework compatibility.
export async function POST() {
  return NextResponse.json({ message: 'Use /api/auth/callback/credentials for login.' }, { status: 200 })
}
