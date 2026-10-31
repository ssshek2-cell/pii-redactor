import { redact, show, summary, fingerprint, ICONS } from './rules.js'

const BYPASS = '#raw'
const SEND = 'Send redacted'
const CANCEL = 'Cancel'

let interactive = true
// Matches awaiting a decision; drawn as a panel above the prompt while set.
let pending = null

const question = (found) =>
  '🛡  PII Redactor: ' + found.length + ' item' + (found.length === 1 ? '' : 's') + ' found\n' +
  found.map((f) => '  ' + ICONS[f.label] + ' ' + show(f.label, f.value) + '  →  [REDACTED_' + f.label + ']').join('\n') +
  '\n\nSend the redacted version to Claude?'

// Append one line per match: time, event, type, length, fingerprint. Never the raw value.
async function writeLog($, found, event) {
  try {
    const home = await $.env.get('HOME')
    const path = home + '/.claude/pii-redactor/redactions.log'
    let old = ''
    try { old = await $.fs.read(path) } catch { /* first write */ }
    const ts = new Date(await $.clock.now()).toISOString().slice(0, 19)
    const lines = found.map((f) => ts + '\tmod-' + event + '\t' + f.label + '\tlen=' + f.value.length + '\tfp=' + fingerprint(f.value))
    await $.fs.write(path, old + lines.join('\n') + '\n')
  } catch { /* logging must never block a prompt */ }
}

export function register(on) {
  on('session.start', async ($, e, next) => {
    interactive = e.isInteractive !== false
    return next(e)
  })

  on('prompt.submit', async ($, e, next) => {
    const trimmed = e.text.trimStart()
    // "#raw " prefix: send as typed, minus the prefix
    if (trimmed.startsWith(BYPASS)) return next({ ...e, text: trimmed.slice(BYPASS.length).trimStart() })

    const { text, found } = redact(e.text)
    if (found.length === 0) return next(e)

    let answer = interactive ? CANCEL : SEND // nobody to ask in claude -p: redact and go
    if (interactive) {
      pending = found
      $.ui.invalidate('ui.render')
      try {
        answer = await $.ui.ask(question(found), [SEND, CANCEL])
      } catch {
        answer = CANCEL // dismissed
      } finally {
        pending = null
        $.ui.invalidate('ui.render')
      }
    }

    if (answer !== SEND) {
      await writeLog($, found, 'cancelled')
      return { drop: 'pii-redactor: cancelled. Nothing was sent. Edit the prompt and resend.' }
    }
    await writeLog($, found, 'sent')
    return next({ ...e, text })
  }).catch(async ($, e, next) => {
    if (next.called) return next(e)
    // fail closed: a bug must not leak the prompt
    return { drop: 'pii-redactor failed (' + next.error.kind + '), so nothing was sent. Start the prompt with ' + BYPASS + ' to send as typed.' }
  })

  // Styled panel above the prompt while a decision is pending
  on('ui.render', { component: 'AbovePrompt' }, async ($, e, next) => {
    if (!pending) return next(e)
    const { Box, Text } = $.ui.resolve(e)
    const theirs = await next(e)
    const rows = pending.map((f, i) =>
      Box({
        key: 'row-' + i,
        flexDirection: 'row',
        columnGap: 1,
        children: [
          Text({ children: [ICONS[f.label] + ' ' + f.label.padEnd(12)], dimColor: true }),
          Text({ children: [show(f.label, f.value)], color: 'red' }),
          Text({ children: ['→'], dimColor: true }),
          Text({ children: ['[REDACTED_' + f.label + ']'], color: 'green' }),
        ],
      }),
    )
    const panel = Box({
      key: 'pii-panel',
      flexDirection: 'column',
      borderStyle: 'round',
      paddingX: 1,
      children: [
        Text({ children: ['🛡  PII Redactor · ' + summary(pending)], color: 'yellow', bold: true }),
        ...rows,
        Text({ children: ['Pick an option below: Send redacted or Cancel'], dimColor: true }),
      ],
    })
    return Box({ flexDirection: 'column', children: theirs ? [panel, theirs] : [panel] })
  })
}
