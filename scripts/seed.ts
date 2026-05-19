import { PrismaClient } from '@prisma/client'
import bcrypt from 'bcryptjs'

const prisma = new PrismaClient()

async function main() {
  const hashedPassword = await bcrypt.hash('johndoe123', 12)

  await prisma.user.upsert({
    where: { email: 'john@doe.com' },
    update: {},
    create: {
      email: 'john@doe.com',
      name: 'Admin',
      hashedPassword,
      role: 'admin',
    },
  })

  // Test account for automated testing
  const testPassword = await bcrypt.hash('password123', 12)
  await prisma.user.upsert({
    where: { email: 'test@email.com' },
    update: {},
    create: {
      email: 'test@email.com',
      name: 'Test User',
      hashedPassword: testPassword,
      role: 'user',
    },
  })

  console.log('Seed complete')
}

main()
  .catch((e) => {
    console.error(e)
    process.exit(1)
  })
  .finally(() => prisma.$disconnect())
