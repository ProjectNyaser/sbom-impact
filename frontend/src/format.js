export const SEVERITIES = ['critical', 'high', 'moderate', 'low', 'unknown']

const SEVERITY_ALIASES = { medium: 'moderate' }

const SEVERITY_LABELS = {
  critical: '严重',
  high: '高危',
  moderate: '中危',
  low: '低危',
  unknown: '未知',
}

export function normalizeSeverity(value) {
  const key = String(value ?? '').trim().toLowerCase()
  if (!key) return 'unknown'
  return SEVERITY_ALIASES[key] || key
}

export function severityLabel(value) {
  const key = normalizeSeverity(value)
  return SEVERITY_LABELS[key] || key
}

export function severityClass(value) {
  return `sev-${normalizeSeverity(value)}`
}

export function formatTime(iso) {
  if (!iso) return ''
  const date = new Date(iso)
  if (Number.isNaN(date.getTime())) return String(iso)
  const pad = (n) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

const STATUS_LABELS = { success: '成功', failed: '失败' }

export function statusLabel(status) {
  if (!status) return '未扫描'
  return STATUS_LABELS[status] || String(status)
}

export function statusClass(status) {
  if (status === 'success') return 'badge-success'
  if (status === 'failed') return 'badge-failed'
  return 'badge-neutral'
}
