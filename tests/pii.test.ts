import { expect, test } from 'claude-code/testing'
import { redact } from '../hooks/rules.js'

const stubs = (on, answer: string | null) => {
  on('session.start', () => ({ cwd: '/work' }))
  on('ui.render', () => ({ type: 'Text', props: {}, children: ['x'] }))
  on('env.get', () => ({ value: '/tmp/pii-test-home' }))
  on('fs.read', () => ({ value: '' }))
  on('fs.write', () => ({ value: undefined }))
  on('clock.now', () => ({ value: 0 }))
  on('prompt.submit', ($, e) => ({ text: e.text }))
  on('tool.call', ($, e) => {
    if (e.tool !== 'AskUserQuestion') return { result: 'ok' }
    if (answer === null) return { deny: 'dismissed' }
    return { result: { answers: { [e.questions[0].question]: answer } } }
  })
}

test('rules: redacts email, phone, labeled and bare user id, secrets; keeps code and timestamps', () => {
  const { text, found } = redact(
    'ask jane.doe at jd@acme.com or +1 (415) 555-0132, user_id=jdoe password=Hunter2xyz AKIAIOSFODNN7EXAMPLE ts 1700000000 see redact.py os.path.join',
  )
  expect(text).toBe(
    'ask [REDACTED_USERID] at [REDACTED_EMAIL] or [REDACTED_PHONE], user_id=[REDACTED_USERID] password=[REDACTED_SECRET] [REDACTED_AWS_KEY] ts 1700000000 see redact.py os.path.join',
  )
  expect(found.length).toBe(6)
})

test('clean prompt passes through untouched', async ($, on) => {
  stubs(on, 'Send redacted')
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  const out = await $.prompt.submit({ text: 'hello world 12345' })
  expect(out.text).toBe('hello world 12345')
})

test('confirm sends the redacted text', async ($, on) => {
  stubs(on, 'Send redacted')
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  const out = await $.prompt.submit({ text: 'mail jd@acme.com' })
  expect(out.text).toBe('mail [REDACTED_EMAIL]')
})

test('cancel drops the prompt', async ($, on) => {
  stubs(on, 'Cancel')
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  const out = await $.prompt.submit({ text: 'mail jd@acme.com' })
  expect(out.drop).toMatch(/cancelled/)
})

test('dismissing the question cancels', async ($, on) => {
  stubs(on, null)
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  const out = await $.prompt.submit({ text: 'mail jd@acme.com' })
  expect(out.drop).toMatch(/cancelled/)
})

test('headless auto-redacts instead of asking', async ($, on) => {
  stubs(on, null)
  await $.session.start({ surface: 'terminal', isInteractive: false, cwd: '/work' })
  const out = await $.prompt.submit({ text: 'mail jd@acme.com' })
  expect(out.text).toBe('mail [REDACTED_EMAIL]')
})

test('#raw bypass sends text as typed without the prefix', async ($, on) => {
  stubs(on, 'Cancel')
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' })
  const out = await $.prompt.submit({ text: '#raw mail jd@acme.com' })
  expect(out.text).toBe('mail jd@acme.com')
})
