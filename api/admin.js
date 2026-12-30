const crypto = require('crypto')

const SESSION_SECONDS = 8 * 60 * 60
const MAX_TRIES = 5
const WINDOW_MINUTES = 15
const PAGE_SIZE = 200
const STATUSES = ['new', 'added', 'rejected']
const COOKIE_NAME = 'admin_token'

function send(res, status, data) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8')
  res.setHeader('Cache-Control', 'no-store')
  res.setHeader('X-Robots-Tag', 'noindex, nofollow')
  res.status(status).send(JSON.stringify(data))
}

function envReady() {
  return ['ADMIN_PASSWORD', 'ADMIN_SECRET', 'SUPABASE_URL', 'SUPABASE_SERVICE_KEY'].every(function (name) {
    return Boolean(process.env[name])
  })
}

function sha(value) {
  return crypto.createHash('sha256').update(String(value)).digest()
}

function passwordMatches(input) {
  return crypto.timingSafeEqual(sha(input), sha(process.env.ADMIN_PASSWORD))
}

function makeToken() {
  const payload = Buffer.from(JSON.stringify({ exp: Date.now() + SESSION_SECONDS * 1000 })).toString('base64url')
  const sig = crypto.createHmac('sha256', process.env.ADMIN_SECRET).update(payload).digest('base64url')
  return payload + '.' + sig
}

function tokenIsValid(token) {
  const parts = String(token || '').split('.')
  if (parts.length !== 2) return false
  const expected = crypto.createHmac('sha256', process.env.ADMIN_SECRET).update(parts[0]).digest()
  let given
  try {
    given = Buffer.from(parts[1], 'base64url')
  } catch (e) {
    return false
  }
  if (given.length !== expected.length) return false
  if (!crypto.timingSafeEqual(given, expected)) return false
  try {
    const data = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'))
    return typeof data.exp === 'number' && data.exp > Date.now()
  } catch (e) {
    return false
  }
}

function getCookie(req, name) {
  const parts = String(req.headers.cookie || '').split(';')
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i].trim()
    if (part.indexOf(name + '=') === 0) return part.slice(name.length + 1)
  }
  return ''
}

function setCookie(res, value, maxAge) {
  res.setHeader(
    'Set-Cookie',
    COOKIE_NAME + '=' + value + '; HttpOnly; Secure; SameSite=Strict; Path=/api/admin; Max-Age=' + maxAge
  )
}

function clientIp(req) {
  const forwarded = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()
  return forwarded || String(req.headers['x-real-ip'] || '') || 'unknown'
}

async function sbRequest(path, method, body, extraHeaders) {
  const key = process.env.SUPABASE_SERVICE_KEY
  const base = process.env.SUPABASE_URL.replace(/\/+$/, '')
  const headers = Object.assign({ apikey: key }, extraHeaders || {})
  if (key.indexOf('eyJ') === 0) headers.Authorization = 'Bearer ' + key
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  return fetch(base + '/rest/v1/' + path, {
    method: method,
    headers: headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  })
}

async function sbJson(path, method, body, extraHeaders) {
  const res = await sbRequest(path, method, body, extraHeaders)
  const text = await res.text()
  if (!res.ok) throw new Error('Supabase ' + res.status + ': ' + text.slice(0, 300))
  return text ? JSON.parse(text) : null
}

async function countRows(path) {
  const res = await sbRequest(path, 'HEAD', undefined, { Prefer: 'count=exact' })
  if (!res.ok) throw new Error('Supabase count failed with status ' + res.status)
  const range = res.headers.get('content-range') || ''
  const total = parseInt(range.split('/')[1], 10)
  return Number.isNaN(total) ? 0 : total
}

async function cleanOldAttempts() {
  try {
    const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
    await sbJson('admin_login_attempts?created_at=lt.' + encodeURIComponent(dayAgo), 'DELETE', undefined, {
      Prefer: 'return=minimal'
    })
  } catch (e) {
    console.error('Could not clean old attempts')
  }
}

async function doLogin(req, res, body) {
  const ip = clientIp(req)
  const since = new Date(Date.now() - WINDOW_MINUTES * 60 * 1000).toISOString()
  const tries = await countRows(
    'admin_login_attempts?select=id&ip=eq.' + encodeURIComponent(ip) + '&created_at=gte.' + encodeURIComponent(since)
  )
  if (tries >= MAX_TRIES) {
    return send(res, 429, { error: 'Too many wrong tries. Please wait 15 minutes.' })
  }
  const password = typeof body.password === 'string' ? body.password : ''
  if (password.length > 0 && password.length <= 200 && passwordMatches(password)) {
    setCookie(res, makeToken(), SESSION_SECONDS)
    await cleanOldAttempts()
    return send(res, 200, { ok: true })
  }
  await sbJson('admin_login_attempts', 'POST', { ip: ip }, { Prefer: 'return=minimal' })
  await cleanOldAttempts()
  await new Promise(function (resolve) {
    setTimeout(resolve, 800)
  })
  return send(res, 401, { error: 'Wrong password' })
}

function readOffset(body) {
  const offset = Number(body.offset)
  if (!Number.isInteger(offset) || offset < 0) return 0
  return Math.min(offset, 100000)
}

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST')
    return send(res, 405, { error: 'Method not allowed' })
  }
  if (String(req.headers['content-type'] || '').indexOf('application/json') !== 0) {
    return send(res, 415, { error: 'Send JSON only' })
  }
  if (!envReady()) {
    console.error('Admin environment variables are missing')
    return send(res, 500, { error: 'The server is not set up yet' })
  }

  let body = req.body
  if (typeof body === 'string') {
    try {
      body = JSON.parse(body)
    } catch (e) {
      body = {}
    }
  }
  body = body || {}
  const action = String(body.action || '')

  try {
    if (action === 'login') return await doLogin(req, res, body)

    if (action === 'logout') {
      setCookie(res, '', 0)
      return send(res, 200, { ok: true })
    }

    if (!tokenIsValid(getCookie(req, COOKIE_NAME))) {
      return send(res, 401, { error: 'Please log in' })
    }

    if (action === 'session') return send(res, 200, { ok: true })

    if (action === 'counts') {
      const newGrants = await countRows('grant_suggestions?select=id&status=eq.new')
      return send(res, 200, { newGrants: newGrants })
    }

    if (action === 'inbox_list') {
      let path = 'contact_queries?select=*&order=created_at.desc&limit=' + PAGE_SIZE + '&offset=' + readOffset(body)
      const venture = typeof body.venture === 'string' ? body.venture.trim() : ''
      if (venture && venture !== 'all') path += '&venture=eq.' + encodeURIComponent(venture)
      const rows = await sbJson(path, 'GET')
      return send(res, 200, { rows: rows || [], pageSize: PAGE_SIZE })
    }

    if (action === 'grants_list') {
      let path = 'grant_suggestions?select=*&order=created_at.desc&limit=' + PAGE_SIZE + '&offset=' + readOffset(body)
      const status = typeof body.status === 'string' ? body.status : 'all'
      if (STATUSES.indexOf(status) !== -1) path += '&status=eq.' + status
      const rows = await sbJson(path, 'GET')
      return send(res, 200, { rows: rows || [], pageSize: PAGE_SIZE })
    }

    if (action === 'grants_update') {
      const id = Number(body.id)
      if (!Number.isInteger(id) || id < 1) return send(res, 400, { error: 'Bad id' })
      const patch = {}
      if (body.status !== undefined) {
        if (STATUSES.indexOf(body.status) === -1) return send(res, 400, { error: 'Bad status' })
        patch.status = body.status
      }
      if (body.admin_note !== undefined) {
        const note = String(body.admin_note).trim().slice(0, 1000)
        patch.admin_note = note === '' ? null : note
      }
      if (Object.keys(patch).length === 0) return send(res, 400, { error: 'Nothing to change' })
      const rows = await sbJson('grant_suggestions?id=eq.' + id, 'PATCH', patch, {
        Prefer: 'return=representation'
      })
      if (!rows || rows.length === 0) return send(res, 404, { error: 'Not found' })
      return send(res, 200, { ok: true, row: rows[0] })
    }

    return send(res, 400, { error: 'Unknown action' })
  } catch (err) {
    console.error(err.message)
    return send(res, 500, { error: 'Something went wrong' })
  }
}
