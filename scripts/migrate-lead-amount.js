import dotenv from 'dotenv'
import mysql from 'mysql2/promise'

dotenv.config()

function getDatabaseConfig() {
  if (process.env.DATABASE_URL) {
    return {
      uri: process.env.DATABASE_URL,
      waitForConnections: true,
      connectionLimit: Number(process.env.MYSQL_CONNECTION_LIMIT ?? 10),
    }
  }

  return {
    host: process.env.MYSQL_HOST,
    port: Number(process.env.MYSQL_PORT ?? 3306),
    user: process.env.MYSQL_USER,
    password: process.env.MYSQL_PASSWORD,
    database: process.env.MYSQL_DATABASE,
    waitForConnections: true,
    connectionLimit: Number(process.env.MYSQL_CONNECTION_LIMIT ?? 10),
  }
}

async function hasColumn(pool, tableName, columnName) {
  const [columns] = await pool.execute(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = ?
       AND COLUMN_NAME = ?
     LIMIT 1`,
    [tableName, columnName],
  )

  return columns.length > 0
}

async function main() {
  const pool = mysql.createPool(getDatabaseConfig())

  try {
    if (!(await hasColumn(pool, 'leads', 'amount'))) {
      await pool.execute('ALTER TABLE leads ADD COLUMN amount DECIMAL(12,2) NULL AFTER status')
      console.log('Added leads.amount column')
    } else {
      console.log('leads.amount column already exists')
    }
  } finally {
    await pool.end()
  }
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})