// 桌面版（MyGO 自定义协议）页面来自 mygo 方案，API 挂在 api 方案上：
// Windows 的页面来源是 http://mygo.localhost，API 是 http://api.localhost；
// macOS / Linux 的页面来源是 mygo://localhost，API 是 api://localhost。
// 开发服务器（pnpm dev）走 Vite 代理，保持相对路径。
function apiOrigin() {
  const isDesktopPage = location.protocol === 'mygo:' || location.hostname === 'mygo.localhost'
  if (!isDesktopPage) return ''
  return location.protocol === 'http:' ? 'http://api.localhost' : 'api://localhost'
}

const BASE = `${apiOrigin()}/api/v1`

function formatDetail(detail) {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) {
    return detail
      .map((entry) => {
        if (entry && typeof entry === 'object') {
          const loc = Array.isArray(entry.loc) ? entry.loc.slice(1).join('.') : ''
          const msg = entry.msg || JSON.stringify(entry)
          return loc ? `${loc}：${msg}` : msg
        }
        return String(entry)
      })
      .join('；')
  }
  if (detail && typeof detail === 'object') return detail.msg || JSON.stringify(detail)
  return detail === undefined || detail === null ? '' : String(detail)
}

function buildUrl(path, query) {
  let url = BASE + path
  if (query) {
    const qs = new URLSearchParams()
    for (const [key, value] of Object.entries(query)) {
      if (value === undefined || value === null || value === '') continue
      qs.set(key, String(value))
    }
    const serialized = qs.toString()
    if (serialized) url += `?${serialized}`
  }
  return url
}

async function request(path, { method = 'GET', query, body } = {}) {
  const url = buildUrl(path, query)
  const options = { method, headers: { Accept: 'application/json' } }
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json'
    options.body = JSON.stringify(body)
  }

  let response
  try {
    response = await fetch(url, options)
  } catch (cause) {
    const error = new Error('无法连接后端服务，请确认后端已启动')
    error.cause = cause
    throw error
  }

  if (response.status === 204) return null

  if (!response.ok) {
    let detail = ''
    try {
      const data = await response.json()
      if (data && data.detail !== undefined) detail = formatDetail(data.detail)
    } catch {
      // 响应体不是 JSON，退回状态码提示
    }
    const error = new Error(detail || `请求失败（HTTP ${response.status}）`)
    error.status = response.status
    throw error
  }

  const text = await response.text()
  if (!text) return null
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

export function listProjects() {
  return request('/projects')
}

export function createProject(payload) {
  return request('/projects', { method: 'POST', body: payload })
}

export function deleteProject(projectId) {
  return request(`/projects/${encodeURIComponent(projectId)}`, { method: 'DELETE' })
}

export function scanProject(projectId) {
  return request(`/projects/${encodeURIComponent(projectId)}/scan`, { method: 'POST' })
}

export function listSnapshots(projectId) {
  return request(`/projects/${encodeURIComponent(projectId)}/snapshots`)
}

export function getImpactReport(filters = {}) {
  return request('/reports/impact', {
    query: {
      project_id: filters.project_id,
      severity: filters.severity,
      osv_id: filters.osv_id,
      component: filters.component,
    },
  })
}

export function getVulnDetail(osvId) {
  return request(`/reports/vulns/${encodeURIComponent(osvId)}`)
}
