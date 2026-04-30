import crypto from 'node:crypto'
import { promisify } from 'node:util'
import dotenv from 'dotenv'
import mysql from 'mysql2/promise'

dotenv.config()

const scryptAsync = promisify(crypto.scrypt)

function requireEnv(name) {
  const value = process.env[name]
  if (!value) throw new Error(`Missing required env var: ${name}`)
  return value
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex')
  const derivedKey = await scryptAsync(password, salt, 64)
  return `scrypt:${salt}:${derivedKey.toString('hex')}`
}

function getDatabaseConfig() {
  if (process.env.DATABASE_URL) {
    return {
      uri: process.env.DATABASE_URL,
      waitForConnections: true,
      connectionLimit: Number(process.env.MYSQL_CONNECTION_LIMIT ?? 10),
    }
  }

  return {
    host: requireEnv('MYSQL_HOST'),
    port: Number(process.env.MYSQL_PORT ?? 3306),
    user: requireEnv('MYSQL_USER'),
    password: requireEnv('MYSQL_PASSWORD'),
    database: requireEnv('MYSQL_DATABASE'),
    waitForConnections: true,
    connectionLimit: Number(process.env.MYSQL_CONNECTION_LIMIT ?? 10),
  }
}

async function main() {
  const seedEmail = (process.env.ADMIN_EMAIL || process.env.ADMIN_USERNAME || '').trim().toLowerCase()
  const seedPassword = process.env.ADMIN_PASSWORD || ''
  const seedName = process.env.ADMIN_NAME || 'Admin'

  if (!seedEmail) {
    throw new Error('Missing required env var: ADMIN_EMAIL (or ADMIN_USERNAME)')
  }

  if (!seedPassword) {
    throw new Error('Missing required env var: ADMIN_PASSWORD')
  }

  const pool = mysql.createPool(getDatabaseConfig())

  try {
    await pool.execute(`
      CREATE TABLE IF NOT EXISTS admin_users (
        id INT UNSIGNED NOT NULL AUTO_INCREMENT,
        email VARCHAR(190) NOT NULL,
        name VARCHAR(160) NULL,
        password_hash VARCHAR(255) NOT NULL,
        created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (id),
        UNIQUE KEY admin_users_email_unique (email)
      ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    `)

    const passwordHash = await hashPassword(seedPassword)
    const [existing] = await pool.execute('SELECT id FROM admin_users WHERE email = ? LIMIT 1', [seedEmail])

    if (existing.length) {
      await pool.execute('UPDATE admin_users SET name = ?, password_hash = ? WHERE email = ?', [seedName, passwordHash, seedEmail])
      console.log(`Updated admin user: ${seedEmail}`)
    } else {
      await pool.execute('INSERT INTO admin_users (email, name, password_hash) VALUES (?, ?, ?)', [seedEmail, seedName, passwordHash])
      console.log(`Seeded admin user: ${seedEmail}`)
    }
  } finally {
    await pool.end()
  }
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})