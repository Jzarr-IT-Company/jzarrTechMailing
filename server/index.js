import 'node:crypto'
import express from 'express'
import nodemailer from 'nodemailer'
import dotenv from 'dotenv'

dotenv.config()

const app = express()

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
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS')
  }

  if (req.method === 'OPTIONS') return res.status(204).end()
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

app.post('/api/contact', rateLimit, async (req, res) => {
  try {
    const {
      name,
      email,
      whatsapp,
      occupation,
      service,
      timeline,
      message,
      subject,
      // Honeypot field. If filled, likely a bot.
      website,
      formId,
    } = req.body ?? {}

    if (website) {
      return res.json({ ok: true })
    }

    const safeName = typeof name === 'string' ? name.trim() : ''
    const safeEmail = typeof email === 'string' ? email.trim() : ''
    const safeWhatsapp = typeof whatsapp === 'string' ? whatsapp.trim() : ''
    const safeOccupation = typeof occupation === 'string' ? occupation.trim() : ''
    const safeService = typeof service === 'string' ? service.trim() : ''
    const safeTimeline = typeof timeline === 'string' ? timeline.trim() : ''
    const safeMessage = typeof message === 'string' ? message.trim() : ''
    const safeSubject = typeof subject === 'string' ? subject.trim() : ''
    const safeFormId = typeof formId === 'string' ? formId.trim() : 'contact'

    if (!safeName) return res.status(400).json({ ok: false, error: 'Name is required.' })
    if (!isValidEmail(safeEmail)) return res.status(400).json({ ok: false, error: 'Valid email is required.' })
    if (!safeMessage) return res.status(400).json({ ok: false, error: 'Message is required.' })

    const transporter = getTransporter()
    const transportMode = (process.env.MAIL_TRANSPORT ?? 'smtp').toLowerCase()

    const mailFrom =
      process.env.MAIL_FROM ?? (transportMode === 'smtp' ? requireEnv('SMTP_USER') : 'no-reply@localhost')
    const mailTo = requireEnv('MAIL_TO')

    const textLines = [
      `New lead from JZAR TECH (${safeFormId})`,
      '',
      `Name: ${safeName}`,
      `Email: ${safeEmail}`,
      safeSubject ? `Subject: ${safeSubject}` : null,
      safeWhatsapp ? `Whatsapp: ${safeWhatsapp}` : null,
      safeOccupation ? `Occupation: ${safeOccupation}` : null,
      safeService ? `Service: ${safeService}` : null,
      safeTimeline ? `Timeline: ${safeTimeline}` : null,
      '',
      'Message:',
      safeMessage,
    ].filter(Boolean)

    const subjectLine = safeSubject
      ? `New inquiry: ${safeSubject}`
      : `New inquiry from ${safeName}`

    const info = await transporter.sendMail({
      from: mailFrom,
      to: mailTo,
      subject: subjectLine,
      replyTo: safeEmail,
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
app.listen(port, () => {
  console.log(`SMTP mail API listening on http://localhost:${port}`)
})
