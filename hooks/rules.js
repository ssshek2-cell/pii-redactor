// Detection rules and redaction. Pure functions, no mods API.
// `group` = capture group to replace (keeps labels like "password="), or 0 for the whole match.

const NOT_ID = new Set([
  'py', 'js', 'ts', 'json', 'md', 'txt', 'html', 'css', 'yml', 'yaml', 'sh', 'log', 'xml', 'csv',
  'pdf', 'docx', 'xlsx', 'pptx', 'png', 'jpg', 'gif', 'svg', 'java', 'cpp', 'toml', 'ini', 'cfg',
  'com', 'org', 'net', 'io', 'edu', 'gov', 'dev', 'app', 'ai',
  'os', 'sys', 're', 'self', 'this', 'console', 'math', 'path', 'str', 'list', 'dict',
  'np', 'pd', 'args', 'kwargs', 'request', 'response', 'window', 'document', 'process', 'module',
  'exports', 'string', 'object', 'array', 'file', 'data', 'config', 'settings', 'node', 'git',
  'eg', 'ie', 'vs', 'etc', 'no', 'st', 'dr', 'mr', 'ms',
])

const isPhone = (s) => {
  // plain decimals like scores (0.8734...) are not phones; dotted phones (415.555.0132) still are
  if (/^\d+\.\d+$/.test(s)) return false
  const digits = s.replace(/\D/g, '')
  // bare digit runs (timestamps, ids) are not phones: need a separator, +, or parens
  return digits.length >= 10 && digits.length <= 15 && /\D/.test(s)
}

const isUserId = (s) => {
  const [first, last] = s.split('.')
  return !NOT_ID.has(first) && !NOT_ID.has(last)
}

export const SECRET_TYPES = new Set(['PRIVATE_KEY', 'AWS_KEY', 'GITHUB_TOKEN', 'API_KEY', 'JWT', 'BEARER', 'SECRET'])

export const ICONS = {
  EMAIL: '✉', PHONE: '☎', USERID: '👤', NAME: '👤', EMPLOYEE_ID: '👤',
  PRIVATE_KEY: '🔑', AWS_KEY: '🔑', GITHUB_TOKEN: '🔑', API_KEY: '🔑', JWT: '🔑', BEARER: '🔑', SECRET: '🔑',
}

// Order matters: secrets first.
const RULES = [
  { label: 'PRIVATE_KEY', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----/dgs, group: 0 },
  { label: 'AWS_KEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/dg, group: 0 },
  { label: 'GITHUB_TOKEN', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b/dg, group: 0 },
  { label: 'API_KEY', re: /\b(?:sk-[A-Za-z0-9_-]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b/dg, group: 0 },
  { label: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/dg, group: 0 },
  { label: 'BEARER', re: /\bbearer\s+([A-Za-z0-9._~+/=-]{16,})/dgi, group: 1 },
  { label: 'SECRET', re: /\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)\b\s*[:=]\s*["']?([^\s"',;]{6,})/dgi, group: 1 },
  { label: 'EMAIL', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/dg, group: 0 },
  { label: 'USERID', re: /\b(?:user[_\s-]?id|userid|uid|user[_\s-]?name|username)\b\s*[:=]\s*["']?([A-Za-z0-9._@-]+)/dgi, group: 1 },
  { label: 'NAME', re: /\b(?:first|last|given|family|full|middle)[_\s-]?name\b\s*[:=]\s*["']?([A-Za-z][A-Za-z'.-]*(?:\s+[A-Za-z][A-Za-z'.-]*)?)/dgi, group: 1 },
  { label: 'EMPLOYEE_ID', re: /\b(?:employee|emp)[_\s-]?(?:number|num|no|id)\b\s*[:=]\s*["']?([A-Za-z0-9-]{4,})/dgi, group: 1 },
  { label: 'PHONE', re: /\b(?:mobile|cell|business|work|home|telephone|phone)(?:[_\s-]?(?:phone|number|no))?\b\s*[:=]\s*["']?(\+?\d{9,15})(?!\d)/dgi, group: 1 },
  { label: 'USERID', re: /(?<![\w@./\\-])[a-z]{2,}\.[a-z]{2,}(?![\w@(/\\-]|\.\w)/dg, group: 0, check: isUserId },
  { label: 'PHONE', re: /(?<![\w.])\+?\(?\d[\d\s().-]{8,16}\d(?!\w)/dg, group: 0, check: isPhone },
]

/** Returns { text, found: [{ label, value }] } with every match replaced by [REDACTED_<LABEL>]. */
export function redact(input) {
  let text = input
  const found = []
  for (const rule of RULES) {
    const re = rule.re
    re.lastIndex = 0
    let out = ''
    let last = 0
    let m
    while ((m = re.exec(text)) !== null) {
      if (m[0] === '') {
        re.lastIndex += 1
        continue
      }
      const [s, e] = m.indices[rule.group]
      const value = text.slice(s, e)
      if (rule.check && !rule.check(value)) continue
      found.push({ label: rule.label, value })
      out += text.slice(last, s) + '[REDACTED_' + rule.label + ']'
      last = e
    }
    text = out + text.slice(last)
  }
  return { text, found }
}

/** Value as shown in the preview: secrets are partly masked. */
export function show(label, value) {
  if (!SECRET_TYPES.has(label)) return value
  return value.length > 8 ? value.slice(0, 4) + '***' : '***'
}

export function summary(found) {
  const counts = new Map()
  for (const f of found) counts.set(f.label, (counts.get(f.label) ?? 0) + 1)
  return [...counts].map(([k, v]) => k + ' x' + v).join(', ')
}

// Small non-cryptographic fingerprint for the log, so raw values never get written.
export function fingerprint(value) {
  let h = 0x811c9dc5
  for (let i = 0; i < value.length; i++) {
    h ^= value.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h.toString(16).padStart(8, '0')
}
