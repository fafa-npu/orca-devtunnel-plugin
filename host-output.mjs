// Apply the same bound to every line, even when a single write includes the newline.
export function boundedLine(previous, fragment) {
  const line = previous + fragment
  if (line.length <= 1024) {
    return line
  }
  return `${line.slice(0, 511)}\uFFFD\uFFFD${line.slice(-511)}`
}

const timeUnits = [
  'ns',
  'us',
  'µs',
  'μs',
  'ms',
  's',
  'sec',
  'secs',
  'second',
  'seconds',
  'nsec',
  'usec',
  'msec',
  'nanosecond',
  'nanoseconds',
  'microsecond',
  'microseconds',
  'millisecond',
  'milliseconds',
  'min',
  'mins',
  'minute',
  'minutes',
  'h',
  'hr',
  'hrs',
  'hour',
  'hours',
  '毫秒',
  '秒',
  '分钟',
  '小时'
]

export function redactSensitive(text) {
  return String(text ?? '')
    .replace(/orca-devtunnel:v\d+:(?:\{(?:[^{}\r\n]|\{[^{}\r\n]*\})*\}|\S+)/gi, '[REDACTED]')
    .replace(/orca:\/\/pair\?code=[\w-]+/gi, '[REDACTED]')
    .replace(/\b(X-Tunnel-Authorization)\s*[:=]\s*[^\r\n,;]+/gi, '$1: [REDACTED]')
    .replace(/\b(Authorization)\s*[:=]\s*(?:Bearer|tunnel)\s+[^\r\n,;]+/gi, '$1: [REDACTED]')
    .replace(/"(deviceToken|publicKeyB64|token)"\s*:\s*"[^"]*"/gi, '"$1":"[REDACTED]"')
    .replace(/\b[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g, '[REDACTED]')
    .replace(/\b[a-f0-9]{48}\b/gi, '[REDACTED]')
    .replace(/(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])/g, '[REDACTED]')
}

export function diagnosticFields(text) {
  // A clipped suffix could still be inside a quoted path. Keep the cut marker on the prefix.
  const cut = text.indexOf('\uFFFD')
  const prefix = redactSensitive(cut === -1 ? text : text.slice(0, cut + 1))
  const unquoted = prefix.replace(/"[^"]*(?:"|$)|'[^']*(?:'|$)|`[^`]*(?:`|$)/g, '…')
  // Classify measurements before masking paths: a slash can be part of a rate.
  const fields = unquoted.replace(/\b\d+(?=\s+(\p{L}*)(\uFFFD?))/gu, (number, unit, clipped) => {
    const name = unit.toLowerCase()
    const duration = clipped
      ? timeUnits.some((value) => value.startsWith(name))
      : timeUnits.includes(name)
    return duration ? '…' : number
  })
  return fields.replace(/\S+/g, (field) =>
    /[\\/@\uFFFD]/.test(field) && !/^HTTP\/(?:1\.[01]|[23](?:\.0)?)$/i.test(field) ? '…' : field
  )
}
