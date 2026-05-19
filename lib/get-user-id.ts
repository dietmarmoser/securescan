import { getServerSession } from 'next-auth'
import { authOptions } from '@/lib/auth'

/** Extract the authenticated user's ID from the session. Returns null if not logged in. */
export async function getUserId(): Promise<string | null> {
  const session = await getServerSession(authOptions)
  return session?.user?.id ?? null
}
