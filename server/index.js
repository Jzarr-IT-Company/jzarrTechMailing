import crypto from 'node:crypto'
import { promisify } from 'node:util'
import express from 'express'
import jwt from 'jsonwebtoken'
import mysql from 'mysql2/promise'
import nodemailer from 'nodemailer'
import PDFDocument from 'pdfkit'
import dotenv from 'dotenv'

dotenv.config()

const app = express()
const scryptAsync = promisify(crypto.scrypt)
const leadStatuses = new Set(['new', 'progress', 'closed', 'delivered'])
const reportModes = new Set(['daily', 'weekly', 'monthly', 'quarterly', 'yearly'])
const userRoles = new Set(['admin', 'manager', 'agent'])

function normalizeLeadStatus(status) {
  const normalizedStatus = String(status ?? '').trim().toLowerCase()

  if (normalizedStatus === 'contacted' || normalizedStatus === 'qualified') return 'progress'
  if (leadStatuses.has(normalizedStatus)) return normalizedStatus
  return 'new'
}

function normalizeProjectAmount(value) {
  const normalizedValue = String(value ?? '').replace(/[$,]/g, '').trim()
  if (!normalizedValue) return ''

  const numericValue = Number(normalizedValue)
  if (!Number.isFinite(numericValue) || numericValue < 0) return ''

  return numericValue.toFixed(2)
}

function formatCurrency(value) {
  const amount = Number(value ?? 0)

  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  }).format(Number.isFinite(amount) ? amount : 0)
}

function formatReportDate(value) {
  if (!value) return 'Unknown'

  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
  }).format(new Date(value))
}

function formatReportDateTime(value) {
  if (!value) return 'Unknown'

  return new Intl.DateTimeFormat('en-US', {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date(value))
}

function getReportModeLabel(mode) {
  if (mode === 'quarterly') return 'Quarterly'
  return String(mode).replace(/^\w/, (letter) => letter.toUpperCase())
}

function getReportRange(mode) {
  const now = new Date()
  const start = new Date(now)
  const end = new Date(now)

  end.setHours(23, 59, 59, 999)

  if (mode === 'daily') {
    start.setHours(0, 0, 0, 0)
  } else if (mode === 'weekly') {
    start.setDate(start.getDate() - 6)
    start.setHours(0, 0, 0, 0)
  } else if (mode === 'monthly') {
    start.setDate(1)
    start.setHours(0, 0, 0, 0)
  } else if (mode === 'quarterly') {
    start.setMonth(start.getMonth() - 2, 1)
    start.setHours(0, 0, 0, 0)
  } else if (mode === 'yearly') {
    start.setMonth(0, 1)
    start.setHours(0, 0, 0, 0)
  }

  return { start, end }
}

function getReportScopeWhere(admin) {
  if (admin?.role === 'agent') {
    return { clause: ' AND assigned_agent_id = ?', params: [admin.id] }
  }

  return { clause: '', params: [] }
}
const adminCookieName = 'jzarrtech_admin'
const adminCookieMaxAgeMs = 1000 * 60 * 60 * 12

const allowedOrigins = (process.env.CORS_ORIGIN ?? '')
  .split(',')
  .map((value) => value.trim())
  .filter(Boolean)

app.use((req, res, next) => {
  const origin = req.headers.origin
  if (!origin) return next()

  const isLocal =
    origin.startsWith('http://localhost:') ||
    origin.startsWith('http://127.0.0.1:') ||
    origin.startsWith('https://localhost:')

  const allow = allowedOrigins.length ? allowedOrigins.includes(origin) : isLocal

  if (allow) {
    res.setHeader('Access-Control-Allow-Origin', origin)
    res.setHeader('Vary', 'Origin')
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type')
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,PUT,DELETE,OPTIONS')
    res.setHeader('Access-Control-Allow-Credentials', 'true')

    if (req.method === 'OPTIONS') return res.status(204).end()
  }

  return next()
})

app.use(express.json({ limit: '32kb' }))

function requireEnv(name) {
  const value = process.env[name]
  if (!value) throw new Error(`Missing required env var: ${name}`)
  return value
}

function toBool(value, fallback = false) {
  if (value == null) return fallback
  return String(value).toLowerCase() === 'true'
}

function isValidEmail(value) {
  // Not RFC-perfect, but prevents obvious bad input.
  return typeof value === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)
}

function sanitizeText(value, fallback = '') {
  return typeof value === 'string' ? value.trim() : fallback
}

function normalizeRole(value, fallback = 'manager') {
  const role = String(value ?? '').trim().toLowerCase()
  return userRoles.has(role) ? role : fallback
}

function sanitizeUserPayload(body) {
  return {
    name: sanitizeText(body?.name),
    email: sanitizeText(body?.email).toLowerCase(),
    password: typeof body?.password === 'string' ? body.password : '',
  }
}

function canAccessLead(admin, lead) {
  if (!admin || !lead) return false
  if (admin.role === 'admin' || admin.role === 'manager') return true
  if (admin.role === 'agent') return Number(lead.assignedAgentId) === Number(admin.id)
  return false
}

function normalizeLeadPayload(body) {
  const lead = {
    formId: sanitizeText(body?.formId, 'contact') || 'contact',
    name: sanitizeText(body?.name),
    email: sanitizeText(body?.email),
    whatsapp: sanitizeText(body?.whatsapp),
    occupation: sanitizeText(body?.occupation),
    service: sanitizeText(body?.service),
    timeline: sanitizeText(body?.timeline),
    subject: sanitizeText(body?.subject),
    message: sanitizeText(body?.message),
    status: normalizeLeadStatus(sanitizeText(body?.status, 'new') || 'new'),
    amount: normalizeProjectAmount(body?.amount),
    adminNote: sanitizeText(body?.adminNote),
  }
  return lead
}

function validateLeadPayload(lead) {
  if (!lead.name) return 'Name is required.'
  if (!isValidEmail(lead.email)) return 'Valid email is required.'
  if (!lead.message) return 'Message is required.'
  if (!leadStatuses.has(lead.status)) return 'Invalid lead status.'
  if (lead.status === 'closed' && !lead.amount) return 'Project amount is required when status is closed.'
  return null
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

function timingSafeEqualText(left, right) {
  const leftBuffer = Buffer.from(String(left))
  const rightBuffer = Buffer.from(String(right))

  if (leftBuffer.length !== rightBuffer.length) return false
  return crypto.timingSafeEqual(leftBuffer, rightBuffer)
}

const pool = mysql.createPool(getDatabaseConfig())

function parseCookies(header = '') {
  return Object.fromEntries(
    header
      .split(';')
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const separatorIndex = part.indexOf('=')
        const key = separatorIndex >= 0 ? part.slice(0, separatorIndex) : part
        const value = separatorIndex >= 0 ? part.slice(separatorIndex + 1) : ''
        return [decodeURIComponent(key), decodeURIComponent(value)]
      }),
  )
}

function getAdminCookieOptions() {
  const isProduction = (process.env.NODE_ENV ?? 'development') === 'production'
  const sameSite = process.env.ADMIN_COOKIE_SAMESITE ?? (isProduction ? 'none' : 'lax')
  const secure = toBool(process.env.ADMIN_COOKIE_SECURE, isProduction || sameSite === 'none')

  return {
    httpOnly: true,
    secure,
    sameSite,
    maxAge: adminCookieMaxAgeMs,
    path: '/',
  }
}

function setAdminCookie(res, token) {
  res.cookie(adminCookieName, token, getAdminCookieOptions())
}

function clearAdminCookie(res) {
  res.clearCookie(adminCookieName, {
    ...getAdminCookieOptions(),
    maxAge: undefined,
  })
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex')
  const derivedKey = await scryptAsync(password, salt, 64)
  return `scrypt:${salt}:${derivedKey.toString('hex')}`
}

async function verifyPassword(password, storedHash) {
  const [algorithm, salt, key] = String(storedHash ?? '').split(':')
  if (algorithm !== 'scrypt' || !salt || !key) return false

  const derivedKey = await scryptAsync(password, salt, 64)
  const storedBuffer = Buffer.from(key, 'hex')

  if (storedBuffer.length !== derivedKey.length) return false
  return crypto.timingSafeEqual(storedBuffer, derivedKey)
}

function createAdminToken(admin) {
  const secret = requireEnv('ADMIN_SESSION_SECRET')
  return jwt.sign(
    {
      sub: String(admin.id),
      email: admin.email,
      role: admin.role,
      parentManagerId: admin.parentManagerId ?? null,
    },
    secret,
    { expiresIn: '12h' },
  )
}

function verifyAdminToken(token) {
  try {
    if (!token) return null
    return jwt.verify(token, requireEnv('ADMIN_SESSION_SECRET'))
  } catch {
    return null
  }
}

async function requireAdmin(req, res, next) {
  try {
    const cookies = parseCookies(req.headers.cookie ?? '')
    const token = cookies[adminCookieName]
    const session = verifyAdminToken(token)

    if (!session) {
      return res.status(401).json({ ok: false, error: 'Admin login required.' })
    }

    const [admins] = await pool.execute(
      'SELECT id, email, name, role, parent_manager_id AS parentManagerId FROM admin_users WHERE id = ? LIMIT 1',
      [session.sub],
    )

    if (!admins.length) {
      return res.status(401).json({ ok: false, error: 'Admin login required.' })
    }

    req.admin = { ...admins[0], role: normalizeRole(admins[0].role) }
    return next()
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Admin auth is not configured.' })
  }
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.admin || !allowedRoles.includes(req.admin.role)) {
      return res.status(403).json({ ok: false, error: 'You do not have permission for this action.' })
    }

    return next()
  }
}

async function createLead(lead) {
  await pool.execute(
    `INSERT INTO leads
      (id, form_id, name, email, whatsapp, occupation, service, timeline, subject, message, status, amount, assigned_manager_id, assigned_agent_id, admin_note, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      lead.id,
      lead.formId,
      lead.name,
      lead.email,
      lead.whatsapp || null,
      lead.occupation || null,
      lead.service || null,
      lead.timeline || null,
      lead.subject || null,
      lead.message,
      lead.status ?? 'new',
      lead.amount || null,
      lead.assignedManagerId || null,
      lead.assignedAgentId || null,
      lead.adminNote || null,
      new Date(lead.createdAt),
      new Date(lead.updatedAt ?? lead.createdAt),
    ],
  )

  return lead
}

async function readLeadNoteLogs(leadId) {
  const [rows] = await pool.execute(
    `SELECT
      id,
      lead_id AS leadId,
      admin_email AS adminEmail,
      admin_name AS adminName,
      note_text AS noteText,
      created_at AS createdAt
     FROM lead_note_logs
     WHERE lead_id = ?
     ORDER BY created_at ASC, id ASC`,
    [leadId],
  )

  return rows
}

async function appendLeadNoteLog(leadId, admin, noteText) {
  const cleanNote = sanitizeText(noteText)

  if (!cleanNote) {
    throw new Error('Note text is required.')
  }

  const createdAt = new Date()

  await pool.execute(
    `INSERT INTO lead_note_logs (lead_id, admin_email, admin_name, note_text, created_at)
     VALUES (?, ?, ?, ?, ?)`,
    [leadId, admin?.email ?? null, admin?.name ?? null, cleanNote, createdAt],
  )

  await pool.execute('UPDATE leads SET admin_note = ?, updated_at = ? WHERE id = ?', [cleanNote, createdAt, leadId])

  return { noteText: cleanNote, createdAt }
}

async function readLeads() {
  const [rows] = await pool.execute(
    `SELECT
      id,
      form_id AS formId,
      name,
      email,
      whatsapp,
      occupation,
      service,
      timeline,
      subject,
      message,
      status,
      amount,
      assigned_manager_id AS assignedManagerId,
      assigned_agent_id AS assignedAgentId,
      admin_note AS adminNote,
      created_at AS createdAt,
      updated_at AS updatedAt
     FROM leads
     ORDER BY created_at DESC
     LIMIT 500`,
  )

  return rows.map((lead) => ({ ...lead, status: normalizeLeadStatus(lead.status) }))
}

async function readAccessibleLeads(admin) {
  if (admin.role !== 'agent') return readLeads()

  const [rows] = await pool.execute(
    `SELECT
      id,
      form_id AS formId,
      name,
      email,
      whatsapp,
      occupation,
      service,
      timeline,
      subject,
      message,
      status,
      amount,
      assigned_manager_id AS assignedManagerId,
      assigned_agent_id AS assignedAgentId,
      admin_note AS adminNote,
      created_at AS createdAt,
      updated_at AS updatedAt
     FROM leads
     WHERE assigned_agent_id = ?
     ORDER BY created_at DESC
     LIMIT 500`,
    [admin.id],
  )

  return rows.map((lead) => ({ ...lead, status: normalizeLeadStatus(lead.status) }))
}

async function readReportLeads(mode, admin) {
  const { start, end } = getReportRange(mode)
  const scope = getReportScopeWhere(admin)
  const [rows] = await pool.execute(
    `SELECT
      id,
      name,
      email,
      service,
      status,
      amount,
      created_at AS createdAt
     FROM leads
     WHERE created_at >= ? AND created_at <= ?${scope.clause}
     ORDER BY created_at ASC`,
    [start, end, ...scope.params],
  )

  return {
    start,
    end,
    leads: rows.map((lead) => ({ ...lead, status: normalizeLeadStatus(lead.status) })),
  }
}

function calculateReportSummary(leads) {
  const totalLeads = leads.length
  const closedLeads = leads.filter((lead) => normalizeLeadStatus(lead.status) === 'closed').length
  const deliveredLeads = leads.filter((lead) => normalizeLeadStatus(lead.status) === 'delivered').length
  const totalSale = leads.reduce((sum, lead) => {
    const amount = Number(lead.amount ?? 0)
    return Number.isFinite(amount) ? sum + amount : sum
  }, 0)

  return {
    totalLeads,
    closedLeads,
    deliveredLeads,
    closedPercentage: totalLeads ? (closedLeads / totalLeads) * 100 : 0,
    deliveredPercentage: totalLeads ? (deliveredLeads / totalLeads) * 100 : 0,
    totalSale,
  }
}

function drawReportTable(doc, leads) {
  const marginLeft = 46
  const tableWidth = doc.page.width - marginLeft * 2
  const columns = [
    { title: 'Day', width: 118 },
    { title: 'Client Name / Lead', width: tableWidth - 118 - 122 },
    { title: 'Lead Status', width: 122 },
  ]
  const rowHeight = 30

  function ensureSpace(height) {
    if (doc.y + height > doc.page.height - 54) {
      doc.addPage()
    }
  }

  function drawHeader() {
    ensureSpace(rowHeight)
    const rowY = doc.y
    let x = marginLeft
    doc
      .rect(marginLeft, rowY, tableWidth, rowHeight)
      .fill('#2437b6')
      .fillColor('#ffffff')
      .font('Helvetica-Bold')
      .fontSize(9)

    for (const column of columns) {
      doc.text(column.title, x + 8, rowY + 10, { width: column.width - 16 })
      x += column.width
    }

    doc.y = rowY + rowHeight
  }

  drawHeader()

  if (!leads.length) {
    ensureSpace(rowHeight)
    doc
      .rect(marginLeft, doc.y, tableWidth, rowHeight)
      .fill('#f7f9ff')
      .fillColor('#263057')
      .font('Helvetica')
      .fontSize(9)
      .text('No leads found for this report period.', marginLeft + 8, doc.y + 10, {
        width: tableWidth - 16,
      })
    doc.y += rowHeight
    return
  }

  leads.forEach((lead, index) => {
    ensureSpace(rowHeight)
    const rowY = doc.y
    const fill = index % 2 === 0 ? '#ffffff' : '#f8faff'
    const status = getReportModeLabel(normalizeLeadStatus(lead.status))
    const clientLabel = `${lead.name}${lead.service ? ` - ${lead.service}` : ''}`

    doc.rect(marginLeft, rowY, tableWidth, rowHeight).fill(fill)
    doc.strokeColor('#e6ebfb').lineWidth(0.5).rect(marginLeft, rowY, tableWidth, rowHeight).stroke()

    let x = marginLeft
    doc.fillColor('#263057').font('Helvetica').fontSize(9)
    doc.text(formatReportDate(lead.createdAt), x + 8, rowY + 9, { width: columns[0].width - 16 })
    x += columns[0].width
    doc.text(clientLabel, x + 8, rowY + 9, { width: columns[1].width - 16, ellipsis: true })
    x += columns[1].width
    doc.font('Helvetica-Bold').text(status, x + 8, rowY + 9, { width: columns[2].width - 16 })
    doc.y = rowY + rowHeight
  })
}

function generateLeadReportPdf({ mode, department, range, leads, admin }) {
  const summary = calculateReportSummary(leads)
  const modeLabel = getReportModeLabel(mode)
  const reportName = `Lead Report - ${modeLabel}`
  const doc = new PDFDocument({ size: 'A4', margin: 46 })
  const chunks = []
  const pdfReady = new Promise((resolve) => {
    doc.on('end', () => resolve(Buffer.concat(chunks)))
  })

  doc.on('data', (chunk) => chunks.push(chunk))

  doc
    .rect(0, 0, doc.page.width, 116)
    .fill('#f7f9ff')
    .fillColor('#171f43')
    .font('Helvetica-Bold')
    .fontSize(22)
    .text('JzarrIT company', 46, 36)
    .fontSize(13)
    .fillColor('#4d66ff')
    .text(reportName, 46, 66)
    .font('Helvetica')
    .fontSize(9)
    .fillColor('#7f879f')
    .text(`Generated: ${formatReportDateTime(new Date())}`, 370, 38, { width: 178, align: 'right' })
    .text(`Generated by: ${admin?.email ?? 'Admin'}`, 370, 54, { width: 178, align: 'right' })

  doc.y = 140
  doc
    .font('Helvetica-Bold')
    .fontSize(10)
    .fillColor('#171f43')
    .text(`Department Name: ${department}`, 46)
    .moveDown(0.3)
    .font('Helvetica')
    .fillColor('#263057')
    .text(`Mode Type: ${modeLabel}`)
    .text(`Report Period: ${formatReportDate(range.start)} to ${formatReportDate(range.end)}`)

  doc.moveDown(1.2)

  const cardTop = doc.y
  const cardGap = 10
  const cardWidth = (doc.page.width - 92 - cardGap * 2) / 3
  const cards = [
    ['Total Leads Overall', String(summary.totalLeads)],
    ['Total Closed Leads', String(summary.closedLeads)],
    ['Total Delivered Leads', String(summary.deliveredLeads)],
    ['Closed Leads %', `${summary.closedPercentage.toFixed(1)}%`],
    ['Delivered Leads %', `${summary.deliveredPercentage.toFixed(1)}%`],
    ['Total Sale', formatCurrency(summary.totalSale)],
  ]

  cards.forEach((card, index) => {
    const row = Math.floor(index / 3)
    const col = index % 3
    const x = 46 + col * (cardWidth + cardGap)
    const y = cardTop + row * 64

    doc
      .roundedRect(x, y, cardWidth, 52, 6)
      .fill('#ffffff')
      .strokeColor('#e6ebfb')
      .lineWidth(1)
      .roundedRect(x, y, cardWidth, 52, 6)
      .stroke()
      .font('Helvetica')
      .fontSize(8)
      .fillColor('#7f879f')
      .text(card[0], x + 10, y + 10, { width: cardWidth - 20 })
      .font('Helvetica-Bold')
      .fontSize(15)
      .fillColor('#171f43')
      .text(card[1], x + 10, y + 27, { width: cardWidth - 20 })
  })

  doc.y = cardTop + 130
  doc
    .font('Helvetica-Bold')
    .fontSize(12)
    .fillColor('#171f43')
    .text('Lead Detail Table')
    .moveDown(0.6)

  drawReportTable(doc, leads)

  doc
    .font('Helvetica')
    .fontSize(8)
    .fillColor('#7f879f')
    .text('This report is generated from the JzarrTech admin dashboard lead database.', 46, doc.page.height - 38, {
      width: doc.page.width - 92,
      align: 'center',
    })

  doc.end()
  return pdfReady
}

async function readLeadById(id) {
  const [rows] = await pool.execute(
    `SELECT
      id,
      form_id AS formId,
      name,
      email,
      whatsapp,
      occupation,
      service,
      timeline,
      subject,
      message,
      status,
      amount,
      assigned_manager_id AS assignedManagerId,
      assigned_agent_id AS assignedAgentId,
      admin_note AS adminNote,
      created_at AS createdAt,
      updated_at AS updatedAt
     FROM leads
     WHERE id = ?
     LIMIT 1`,
    [id],
  )

  const lead = rows[0] ?? null

  if (!lead) return null

  const noteLogs = await readLeadNoteLogs(id)
  return { ...lead, status: normalizeLeadStatus(lead.status), noteLogs }
}

async function updateLead(id, updates) {
  const allowedFields = {
    formId: 'form_id',
    name: 'name',
    email: 'email',
    whatsapp: 'whatsapp',
    occupation: 'occupation',
    service: 'service',
    timeline: 'timeline',
    subject: 'subject',
    message: 'message',
    status: 'status',
    amount: 'amount',
    assignedManagerId: 'assigned_manager_id',
    assignedAgentId: 'assigned_agent_id',
  }
  const assignments = []
  const values = []

  for (const [key, column] of Object.entries(allowedFields)) {
    if (Object.hasOwn(updates, key)) {
      assignments.push(`${column} = ?`)
      values.push(updates[key] || null)
    }
  }

  if (!assignments.length) return readLeadById(id)

  assignments.push('updated_at = ?')
  values.push(new Date())
  values.push(id)

  const [result] = await pool.execute(
    `UPDATE leads SET ${assignments.join(', ')} WHERE id = ?`,
    values,
  )

  if (!result.affectedRows) return null
  return readLeadById(id)
}

async function deleteLead(id) {
  const [result] = await pool.execute('DELETE FROM leads WHERE id = ?', [id])
  return result.affectedRows > 0
}

async function initDatabase() {
  await pool.execute(`
    CREATE TABLE IF NOT EXISTS admin_users (
      id INT UNSIGNED NOT NULL AUTO_INCREMENT,
      email VARCHAR(190) NOT NULL,
      name VARCHAR(160) NULL,
      role VARCHAR(40) NOT NULL DEFAULT 'manager',
      parent_manager_id INT UNSIGNED NULL,
      password_hash VARCHAR(255) NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (id),
      UNIQUE KEY admin_users_email_unique (email)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `)

  await ensureColumn('admin_users', 'email', 'VARCHAR(190) NULL')
  await ensureColumn('admin_users', 'name', 'VARCHAR(160) NULL')
  await ensureColumn('admin_users', 'role', "VARCHAR(40) NOT NULL DEFAULT 'manager'")
  await ensureColumn('admin_users', 'parent_manager_id', 'INT UNSIGNED NULL')
  if (await hasColumn('admin_users', 'username')) {
    await pool.execute('UPDATE admin_users SET email = username WHERE email IS NULL')
    await pool.execute('ALTER TABLE admin_users MODIFY username VARCHAR(120) NULL')
  }
  await ensureAdminEmailIndex()

  await pool.execute(`
    CREATE TABLE IF NOT EXISTS leads (
      id CHAR(36) NOT NULL,
      form_id VARCHAR(80) NOT NULL DEFAULT 'contact',
      name VARCHAR(160) NOT NULL,
      email VARCHAR(190) NOT NULL,
      whatsapp VARCHAR(40) NULL,
      occupation VARCHAR(160) NULL,
      service VARCHAR(190) NULL,
      timeline VARCHAR(120) NULL,
      subject VARCHAR(190) NULL,
      message TEXT NOT NULL,
      status VARCHAR(40) NOT NULL DEFAULT 'new',
      assigned_manager_id INT UNSIGNED NULL,
      assigned_agent_id INT UNSIGNED NULL,
      admin_note TEXT NULL,
      created_at DATETIME NOT NULL,
      updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (id),
      KEY leads_created_at_index (created_at),
      KEY leads_email_index (email)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `)

  await pool.execute(`
    CREATE TABLE IF NOT EXISTS lead_note_logs (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
      lead_id CHAR(36) NOT NULL,
      admin_email VARCHAR(190) NULL,
      admin_name VARCHAR(160) NULL,
      note_text TEXT NOT NULL,
      created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      PRIMARY KEY (id),
      KEY lead_note_logs_lead_id_index (lead_id),
      KEY lead_note_logs_created_at_index (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `)

  await ensureColumn('leads', 'status', "VARCHAR(40) NOT NULL DEFAULT 'new'")
  await ensureColumn('leads', 'amount', 'DECIMAL(12,2) NULL')
  await ensureColumn('leads', 'assigned_manager_id', 'INT UNSIGNED NULL')
  await ensureColumn('leads', 'assigned_agent_id', 'INT UNSIGNED NULL')
  await ensureColumn('leads', 'admin_note', 'TEXT NULL')
  await ensureColumn('leads', 'updated_at', 'DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP')

  await pool.execute(
    `INSERT INTO lead_note_logs (lead_id, admin_email, admin_name, note_text, created_at)
     SELECT l.id, NULL, NULL, l.admin_note, l.updated_at
     FROM leads l
     WHERE l.admin_note IS NOT NULL AND l.admin_note <> ''
       AND NOT EXISTS (
         SELECT 1
         FROM lead_note_logs existing
         WHERE existing.lead_id = l.id
       )`,
  )

  const [admins] = await pool.execute('SELECT id FROM admin_users LIMIT 1')

  const seedEmail = process.env.ADMIN_EMAIL || process.env.ADMIN_USERNAME

  if (!admins.length && seedEmail && process.env.ADMIN_PASSWORD) {
    await pool.execute(
      'INSERT INTO admin_users (email, name, role, password_hash) VALUES (?, ?, ?, ?)',
      [seedEmail.trim().toLowerCase(), process.env.ADMIN_NAME || 'Admin', 'admin', await hashPassword(process.env.ADMIN_PASSWORD)],
    )
    console.log('Seeded initial admin user from admin env credentials')
  } else if (seedEmail) {
    await pool.execute('UPDATE admin_users SET role = ? WHERE email = ?', ['admin', seedEmail.trim().toLowerCase()])
  }
}

async function ensureColumn(tableName, columnName, columnDefinition) {
  if (await hasColumn(tableName, columnName)) return
  await pool.execute(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${columnDefinition}`)
}

async function hasColumn(tableName, columnName) {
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

async function ensureAdminEmailIndex() {
  const [indexes] = await pool.execute(
    `SELECT INDEX_NAME
     FROM INFORMATION_SCHEMA.STATISTICS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = 'admin_users'
       AND INDEX_NAME = 'admin_users_email_unique'
     LIMIT 1`,
  )

  if (indexes.length) return
  await pool.execute('ALTER TABLE admin_users ADD UNIQUE KEY admin_users_email_unique (email)')
}

let cachedTransporter = null
function getTransporter() {
  if (cachedTransporter) return cachedTransporter

  const transport = (process.env.MAIL_TRANSPORT ?? 'smtp').toLowerCase()

  if (transport === 'console') {
    cachedTransporter = nodemailer.createTransport({ jsonTransport: true })
    return cachedTransporter
  }

  const smtpHost = requireEnv('SMTP_HOST')
  const smtpPort = Number(process.env.SMTP_PORT ?? 587)
  const smtpSecure = toBool(process.env.SMTP_SECURE, smtpPort === 465)
  const smtpUser = requireEnv('SMTP_USER')
  const smtpPass = requireEnv('SMTP_PASS')

  cachedTransporter = nodemailer.createTransport({
    host: smtpHost,
    port: smtpPort,
    secure: smtpSecure,
    auth: { user: smtpUser, pass: smtpPass },
    // Make failures faster/clearer.
    connectionTimeout: 15_000,
    greetingTimeout: 15_000,
    socketTimeout: 20_000,
  })

  return cachedTransporter
}

// Basic in-memory rate limit (per IP). Good enough for small sites; replace with Redis if needed.
const RATE_LIMIT_WINDOW_MS = 60 * 60 * 1000
const RATE_LIMIT_MAX = 20
const rateBuckets = new Map()

function getClientIp(req) {
  const forwardedFor = req.headers['x-forwarded-for']
  if (typeof forwardedFor === 'string' && forwardedFor.length) {
    return forwardedFor.split(',')[0].trim()
  }
  return req.socket?.remoteAddress ?? 'unknown'
}

function rateLimit(req, res, next) {
  const ip = getClientIp(req)
  const now = Date.now()
  const bucket = rateBuckets.get(ip) ?? { start: now, count: 0 }

  if (now - bucket.start > RATE_LIMIT_WINDOW_MS) {
    bucket.start = now
    bucket.count = 0
  }

  bucket.count += 1
  rateBuckets.set(ip, bucket)

  if (bucket.count > RATE_LIMIT_MAX) {
    return res.status(429).json({ ok: false, error: 'Too many requests. Try again later.' })
  }

  return next()
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true })
})

app.post('/api/admin/login', rateLimit, async (req, res) => {
  try {
    const { email, username, password } = req.body ?? {}
    const safeEmail = sanitizeText(email || username).toLowerCase()
    const safePassword = typeof password === 'string' ? password : ''
    const [admins] = await pool.execute(
      'SELECT id, email, name, role, password_hash AS passwordHash FROM admin_users WHERE email = ? LIMIT 1',
      [safeEmail],
    )
    const admin = admins[0]
    const validPassword = admin ? await verifyPassword(safePassword, admin.passwordHash) : false

    if (!admin || !validPassword) {
      return res.status(401).json({ ok: false, error: 'Invalid admin credentials.' })
    }

    const token = createAdminToken(admin)
    setAdminCookie(res, token)

    return res.json({
      ok: true,
      admin: { email: admin.email, name: admin.name, role: normalizeRole(admin.role) },
    })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Admin auth is not configured.' })
  }
})

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ ok: true, admin: { email: req.admin.email, name: req.admin.name, role: req.admin.role } })
})

app.post('/api/admin/logout', requireAdmin, (_req, res) => {
  clearAdminCookie(res)
  res.json({ ok: true })
})

app.get('/api/admin/users', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  const query =
    req.admin.role === 'admin'
      ? `SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt
         FROM admin_users
         ORDER BY role ASC, created_at DESC`
      : `SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt
         FROM admin_users
         WHERE role = 'agent' AND parent_manager_id = ?
         ORDER BY created_at DESC`
  const params = req.admin.role === 'admin' ? [] : [req.admin.id]
  const [users] = await pool.execute(query, params)

  res.json({ ok: true, users: users.map((user) => ({ ...user, role: normalizeRole(user.role) })) })
})

app.get('/api/admin/agents', requireAdmin, requireRole('manager'), async (req, res) => {
  const [agents] = await pool.execute(
    `SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt
     FROM admin_users
     WHERE role = 'agent' AND parent_manager_id = ?
     ORDER BY created_at DESC`,
    [req.admin.id],
  )

  res.json({ ok: true, agents })
})

app.get('/api/admin/all-agents', requireAdmin, requireRole('admin'), async (_req, res) => {
  const [agents] = await pool.execute(
    `SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt
     FROM admin_users
     WHERE role = 'agent'
     ORDER BY created_at DESC`,
  )

  res.json({ ok: true, agents })
})

app.get('/api/admin/users/:id', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  const userId = Number(req.params.id)
  const [users] = await pool.execute(
    'SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt FROM admin_users WHERE id = ? LIMIT 1',
    [userId],
  )

  const user = users[0]

  if (!user) {
    return res.status(404).json({ ok: false, error: 'User not found.' })
  }

  const targetRole = normalizeRole(user.role)
  const canAccess =
    (req.admin.role === 'admin' && targetRole === 'manager') ||
    (req.admin.role === 'manager' && targetRole === 'agent' && Number(user.parentManagerId) === Number(req.admin.id))

  if (!canAccess) {
    return res.status(403).json({ ok: false, error: 'You do not have permission to view this account.' })
  }

  let assignedLeadId = ''

  if (targetRole === 'agent') {
    const [assignedLeads] = await pool.execute(
      `SELECT id
       FROM leads
       WHERE assigned_agent_id = ?
       ORDER BY created_at DESC
       LIMIT 1`,
      [user.id],
    )

    assignedLeadId = assignedLeads[0]?.id ?? ''
  }

  return res.json({ ok: true, user: { ...user, role: targetRole }, assignedLeadId })
})

app.post('/api/admin/users', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  try {
    const payload = sanitizeUserPayload(req.body)
    const role = req.admin.role === 'admin' ? 'manager' : 'agent'
    const parentManagerId = req.admin.role === 'manager' ? req.admin.id : null

    if (!payload.name) return res.status(400).json({ ok: false, error: 'Name is required.' })
    if (!isValidEmail(payload.email)) return res.status(400).json({ ok: false, error: 'Valid email is required.' })
    if (payload.password.length < 8) {
      return res.status(400).json({ ok: false, error: 'Password must be at least 8 characters.' })
    }

    await pool.execute(
      'INSERT INTO admin_users (email, name, role, parent_manager_id, password_hash) VALUES (?, ?, ?, ?, ?)',
      [payload.email, payload.name, role, parentManagerId, await hashPassword(payload.password)],
    )

    const [users] = await pool.execute(
      'SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt FROM admin_users WHERE email = ? LIMIT 1',
      [payload.email],
    )

    return res.status(201).json({ ok: true, user: users[0] })
  } catch (err) {
    if (err?.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ ok: false, error: 'A user with this email already exists.' })
    }

    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to create manager.' })
  }
})

app.patch('/api/admin/users/:id', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  try {
    const userId = Number(req.params.id)
    const name = sanitizeText(req.body?.name)
    const email = sanitizeText(req.body?.email).toLowerCase()

    if (!name) return res.status(400).json({ ok: false, error: 'Name is required.' })
    if (!isValidEmail(email)) return res.status(400).json({ ok: false, error: 'Valid email is required.' })

    const [existing] = await pool.execute('SELECT id, role, parent_manager_id AS parentManagerId FROM admin_users WHERE id = ? LIMIT 1', [userId])

    if (!existing.length) return res.status(404).json({ ok: false, error: 'User not found.' })
    const targetRole = normalizeRole(existing[0].role)
    const canEdit =
      (req.admin.role === 'admin' && targetRole === 'manager') ||
      (req.admin.role === 'manager' && targetRole === 'agent' && Number(existing[0].parentManagerId) === Number(req.admin.id))

    if (!canEdit) {
      return res.status(403).json({ ok: false, error: 'You do not have permission to edit this account.' })
    }

    await pool.execute('UPDATE admin_users SET name = ?, email = ? WHERE id = ?', [name, email, userId])

    const [users] = await pool.execute(
      'SELECT id, email, name, role, parent_manager_id AS parentManagerId, created_at AS createdAt FROM admin_users WHERE id = ? LIMIT 1',
      [userId],
    )

    return res.json({ ok: true, user: users[0] })
  } catch (err) {
    if (err?.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ ok: false, error: 'A user with this email already exists.' })
    }

    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to update manager.' })
  }
})

app.post('/api/admin/users/:id/reset-password', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  try {
    const userId = Number(req.params.id)
    const password = typeof req.body?.password === 'string' ? req.body.password : ''

    if (password.length < 8) {
      return res.status(400).json({ ok: false, error: 'Password must be at least 8 characters.' })
    }

    const [existing] = await pool.execute('SELECT id, role, parent_manager_id AS parentManagerId FROM admin_users WHERE id = ? LIMIT 1', [userId])

    if (!existing.length) return res.status(404).json({ ok: false, error: 'User not found.' })
    const targetRole = normalizeRole(existing[0].role)
    const canReset =
      (req.admin.role === 'admin' && targetRole === 'manager') ||
      (req.admin.role === 'manager' && targetRole === 'agent' && Number(existing[0].parentManagerId) === Number(req.admin.id))

    if (!canReset) {
      return res.status(403).json({ ok: false, error: 'You do not have permission to reset this password.' })
    }

    await pool.execute('UPDATE admin_users SET password_hash = ? WHERE id = ?', [await hashPassword(password), userId])
    return res.json({ ok: true })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to reset manager password.' })
  }
})

app.delete('/api/admin/users/:id', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  try {
    const userId = Number(req.params.id)
    const [existing] = await pool.execute('SELECT id, role, parent_manager_id AS parentManagerId FROM admin_users WHERE id = ? LIMIT 1', [userId])

    if (!existing.length) return res.status(404).json({ ok: false, error: 'User not found.' })
    const targetRole = normalizeRole(existing[0].role)
    const canDelete =
      (req.admin.role === 'admin' && targetRole === 'manager') ||
      (req.admin.role === 'manager' && targetRole === 'agent' && Number(existing[0].parentManagerId) === Number(req.admin.id))

    if (!canDelete) {
      return res.status(403).json({ ok: false, error: 'You do not have permission to delete this account.' })
    }

    await pool.execute('DELETE FROM admin_users WHERE id = ?', [userId])
    return res.json({ ok: true })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to delete manager.' })
  }
})

app.post('/api/admin/me/password', requireAdmin, requireRole('admin'), async (req, res) => {
  try {
    const currentPassword = typeof req.body?.currentPassword === 'string' ? req.body.currentPassword : ''
    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword : ''

    if (newPassword.length < 8) {
      return res.status(400).json({ ok: false, error: 'New password must be at least 8 characters.' })
    }

    const [admins] = await pool.execute(
      'SELECT id, password_hash AS passwordHash FROM admin_users WHERE id = ? LIMIT 1',
      [req.admin.id],
    )
    const admin = admins[0]

    if (!admin || !(await verifyPassword(currentPassword, admin.passwordHash))) {
      return res.status(401).json({ ok: false, error: 'Current password is incorrect.' })
    }

    await pool.execute('UPDATE admin_users SET password_hash = ? WHERE id = ?', [
      await hashPassword(newPassword),
      req.admin.id,
    ])

    return res.json({ ok: true })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to reset password.' })
  }
})

app.get('/api/admin/leads', requireAdmin, async (_req, res) => {
  const leads = await readAccessibleLeads(_req.admin)
  res.json({ ok: true, leads })
})

app.get('/api/admin/reports/leads.pdf', requireAdmin, async (req, res) => {
  try {
    const mode = sanitizeText(req.query?.mode, 'daily').toLowerCase()
    const reportMode = reportModes.has(mode) ? mode : 'daily'
    const department = sanitizeText(req.query?.department, 'Sales Department') || 'Sales Department'
    const reportData = await readReportLeads(reportMode, req.admin)
    const pdfBuffer = await generateLeadReportPdf({
      mode: reportMode,
      department,
      range: { start: reportData.start, end: reportData.end },
      leads: reportData.leads,
      admin: req.admin,
    })
    const fileName = `jzarrit-${reportMode}-lead-report.pdf`

    res.setHeader('Content-Type', 'application/pdf')
    res.setHeader('Content-Disposition', `attachment; filename="${fileName}"`)
    res.setHeader('Content-Length', pdfBuffer.length)
    return res.end(pdfBuffer)
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to generate report.' })
  }
})

app.get('/api/admin/leads/:id', requireAdmin, async (req, res) => {
  const lead = await readLeadById(req.params.id)

  if (!lead) {
    return res.status(404).json({ ok: false, error: 'Lead not found.' })
  }

  if (!canAccessLead(req.admin, lead)) {
    return res.status(403).json({ ok: false, error: 'You do not have access to this lead.' })
  }

  return res.json({ ok: true, lead })
})

app.post(/^\/api\/admin\/leads\/([^/]+)\/notes$/, requireAdmin, async (req, res) => {
  try {
    const leadId = req.params[0]
    const currentLead = await readLeadById(leadId)

    if (!currentLead) {
      return res.status(404).json({ ok: false, error: 'Lead not found.' })
    }

    if (!canAccessLead(req.admin, currentLead)) {
      return res.status(403).json({ ok: false, error: 'You do not have access to this lead.' })
    }

    const noteText = sanitizeText(req.body?.noteText)

    if (!noteText) {
      return res.status(400).json({ ok: false, error: 'Note text is required.' })
    }

    await appendLeadNoteLog(leadId, req.admin, noteText)
    const lead = await readLeadById(leadId)

    return res.status(201).json({ ok: true, lead })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to save note.' })
  }
})

app.post('/api/admin/lead-notes', requireAdmin, async (req, res) => {
  try {
    const leadId = sanitizeText(req.body?.leadId)

    if (!leadId) {
      return res.status(400).json({ ok: false, error: 'Lead ID is required.' })
    }

    const currentLead = await readLeadById(leadId)

    if (!currentLead) {
      return res.status(404).json({ ok: false, error: 'Lead not found.' })
    }

    if (!canAccessLead(req.admin, currentLead)) {
      return res.status(403).json({ ok: false, error: 'You do not have access to this lead.' })
    }

    const noteText = sanitizeText(req.body?.noteText)

    if (!noteText) {
      return res.status(400).json({ ok: false, error: 'Note text is required.' })
    }

    const currentStatus = normalizeLeadStatus(currentLead.status ?? 'new')
    const nextStatus = normalizeLeadStatus(sanitizeText(req.body?.status, currentStatus) || currentStatus)
    const nextAmount = nextStatus === 'closed' ? normalizeProjectAmount(req.body?.amount ?? currentLead.amount) : ''

    if (!leadStatuses.has(nextStatus)) {
      return res.status(400).json({ ok: false, error: 'Invalid lead status.' })
    }

    if (nextStatus === 'closed' && !nextAmount) {
      return res.status(400).json({ ok: false, error: 'Project amount is required when status is closed.' })
    }

    if (nextStatus !== currentStatus && !noteText) {
      return res.status(400).json({ ok: false, error: 'Note text is required when changing status.' })
    }

    await appendLeadNoteLog(leadId, req.admin, noteText)

    await pool.execute('UPDATE leads SET status = ?, amount = ?, updated_at = ? WHERE id = ?', [nextStatus, nextAmount || null, new Date(), leadId])

    const lead = await readLeadById(leadId)

    return res.status(201).json({ ok: true, lead })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to save note.' })
  }
})

app.patch('/api/admin/leads/:id/assignment', requireAdmin, requireRole('admin', 'manager'), async (req, res) => {
  try {
    const lead = await readLeadById(req.params.id)

    if (!lead) return res.status(404).json({ ok: false, error: 'Lead not found.' })

    const requestedAgentId = req.body?.agentId ? Number(req.body.agentId) : null
    let assignedManagerId = null
    let assignedAgentId = null

    if (requestedAgentId) {
      const [agents] = await pool.execute(
        `SELECT id, role, parent_manager_id AS parentManagerId
         FROM admin_users
         WHERE id = ? AND role = 'agent'
         LIMIT 1`,
        [requestedAgentId],
      )
      const agent = agents[0]

      if (!agent) return res.status(400).json({ ok: false, error: 'Agent not found.' })
      if (req.admin.role === 'manager' && Number(agent.parentManagerId) !== Number(req.admin.id)) {
        return res.status(403).json({ ok: false, error: 'You can assign leads only to your own agents.' })
      }

      assignedAgentId = agent.id
      assignedManagerId = agent.parentManagerId
    } else if (req.admin.role === 'manager') {
      assignedManagerId = req.admin.id
    } else if (req.body?.managerId) {
      assignedManagerId = Number(req.body.managerId)
    }

    await pool.execute(
      'UPDATE leads SET assigned_manager_id = ?, assigned_agent_id = ?, updated_at = ? WHERE id = ?',
      [assignedManagerId, assignedAgentId, new Date(), req.params.id],
    )

    const updatedLead = await readLeadById(req.params.id)
    return res.json({ ok: true, lead: updatedLead })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to assign lead.' })
  }
})

app.post('/api/admin/leads', requireAdmin, async (req, res) => {
  try {
    const payload = normalizeLeadPayload(req.body)
    const validationError = validateLeadPayload(payload)

    if (validationError) {
      return res.status(400).json({ ok: false, error: validationError })
    }

    const now = new Date().toISOString()
    const lead = await createLead({
      ...payload,
      id: crypto.randomUUID(),
      createdAt: now,
      updatedAt: now,
    })

    return res.status(201).json({ ok: true, lead })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to create lead.' })
  }
})

app.patch('/api/admin/leads/:id', requireAdmin, async (req, res) => {
  try {
    const currentLead = await readLeadById(req.params.id)

    if (!currentLead) {
      return res.status(404).json({ ok: false, error: 'Lead not found.' })
    }

    if (!canAccessLead(req.admin, currentLead)) {
      return res.status(403).json({ ok: false, error: 'You do not have access to this lead.' })
    }

    const payload = normalizeLeadPayload({ ...currentLead, ...req.body })
    const validationError = validateLeadPayload(payload)

    if (validationError) {
      return res.status(400).json({ ok: false, error: validationError })
    }

    const allowedUpdateKeys = [
      'formId',
      'name',
      'email',
      'whatsapp',
      'occupation',
      'service',
      'timeline',
      'subject',
      'message',
      'status',
      'adminNote',
    ]
    const updates = {}

    for (const key of allowedUpdateKeys) {
      if (Object.hasOwn(req.body ?? {}, key)) updates[key] = payload[key]
    }

    const lead = await updateLead(req.params.id, updates)
    return res.json({ ok: true, lead })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to update lead.' })
  }
})

app.delete('/api/admin/leads/:id', requireAdmin, async (req, res) => {
  try {
    const deleted = await deleteLead(req.params.id)

    if (!deleted) {
      return res.status(404).json({ ok: false, error: 'Lead not found.' })
    }

    return res.json({ ok: true })
  } catch (err) {
    console.error(err)
    return res.status(500).json({ ok: false, error: 'Failed to delete lead.' })
  }
})

app.post('/api/contact', rateLimit, async (req, res) => {
  try {
    const {
      // Honeypot field. If filled, likely a bot.
      website,
    } = req.body ?? {}

    if (website) {
      return res.json({ ok: true })
    }

    const payload = normalizeLeadPayload(req.body)
    const validationError = validateLeadPayload(payload)

    if (validationError) {
      return res.status(400).json({ ok: false, error: validationError })
    }

    const lead = {
      ...payload,
      id: crypto.randomUUID(),
      createdAt: new Date().toISOString(),
    }

    await createLead(lead)

    const transporter = getTransporter()
    const transportMode = (process.env.MAIL_TRANSPORT ?? 'smtp').toLowerCase()

    const mailFrom =
      process.env.MAIL_FROM ?? (transportMode === 'smtp' ? requireEnv('SMTP_USER') : 'no-reply@localhost')
    const mailTo = requireEnv('MAIL_TO')

    const textLines = [
      `New lead from JZAR TECH (${lead.formId})`,
      '',
      `Name: ${lead.name}`,
      `Email: ${lead.email}`,
      lead.subject ? `Subject: ${lead.subject}` : null,
      lead.whatsapp ? `Whatsapp: ${lead.whatsapp}` : null,
      lead.occupation ? `Occupation: ${lead.occupation}` : null,
      lead.service ? `Service: ${lead.service}` : null,
      lead.timeline ? `Timeline: ${lead.timeline}` : null,
      '',
      'Message:',
      lead.message,
    ].filter(Boolean)

    const subjectLine = lead.subject
      ? `New inquiry: ${lead.subject}`
      : `New inquiry from ${lead.name}`

    const info = await transporter.sendMail({
      from: mailFrom,
      to: mailTo,
      subject: subjectLine,
      replyTo: lead.email,
      text: textLines.join('\n'),
    })

    if (transportMode === 'console') {
      console.log('MAIL_TRANSPORT=console: email payload follows')
      console.log(info?.message ?? info)
    } else {
      console.log('Email accepted by SMTP server', {
        messageId: info?.messageId,
        accepted: info?.accepted,
        rejected: info?.rejected,
        response: info?.response,
      })
    }

    return res.json({ ok: true })
  } catch (err) {
    // Avoid leaking internals to clients.
    console.error(err)
    const isDev = (process.env.NODE_ENV ?? 'development') !== 'production'
    return res.status(500).json({
      ok: false,
      error: 'Failed to send email.',
      detail: isDev ? { code: err?.code, command: err?.command, message: err?.message } : undefined,
    })
  }
})

const port = Number(process.env.PORT ?? 8787)
initDatabase()
  .then(() => {
    app.listen(port, () => {
      console.log(`SMTP mail API listening on http://localhost:${port}`)
    })
  })
  .catch((err) => {
    console.error('Failed to initialize MySQL database')
    console.error(err)
    process.exit(1)
  })
