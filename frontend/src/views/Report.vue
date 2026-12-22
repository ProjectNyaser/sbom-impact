<script setup>
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { getImpactReport, getVulnDetail, listProjects } from '../api.js'
import { SEVERITIES, normalizeSeverity, severityClass, severityLabel } from '../format.js'

const projects = ref([])
const projectsError = ref('')

const filters = reactive({ project_id: '', severity: '', osv_id: '', component: '' })

const summary = ref({ projects: 0, components: 0, vulnerabilities: 0, by_severity: {} })
const items = ref([])
const loading = ref(false)
const error = ref('')

const expandedId = ref('')
const details = reactive({})

let requestSeq = 0
let loadTimer = null

async function loadReport() {
  const seq = ++requestSeq
  loading.value = true
  error.value = ''
  try {
    const data = await getImpactReport({
      project_id: filters.project_id || undefined,
      severity: filters.severity || undefined,
      osv_id: filters.osv_id.trim() || undefined,
      component: filters.component.trim() || undefined,
    })
    if (seq !== requestSeq) return
    summary.value = data?.summary || { projects: 0, components: 0, vulnerabilities: 0, by_severity: {} }
    items.value = data?.items || []
  } catch (err) {
    if (seq !== requestSeq) return
    error.value = err.message || '加载影响面报告失败'
  } finally {
    if (seq === requestSeq) loading.value = false
  }
}

const severityBreakdown = computed(() => {
  const raw = summary.value.by_severity || {}
  const counts = {}
  for (const [key, value] of Object.entries(raw)) {
    const normalized = normalizeSeverity(key)
    counts[normalized] = (counts[normalized] || 0) + Number(value || 0)
  }
  const keys = SEVERITIES.filter((key) => key in counts)
  for (const key of Object.keys(counts)) {
    if (!keys.includes(key)) keys.push(key)
  }
  return keys.map((key) => ({ key, label: severityLabel(key), count: counts[key] }))
})

function scheduleLoad(delay) {
  clearTimeout(loadTimer)
  loadTimer = setTimeout(loadReport, delay)
}

function resetFilters() {
  filters.project_id = ''
  filters.severity = ''
  filters.osv_id = ''
  filters.component = ''
}

async function toggleDetail(item) {
  const osvId = item.osv_id
  if (expandedId.value === osvId) {
    expandedId.value = ''
    return
  }
  expandedId.value = osvId
  if (details[osvId]?.data) return
  details[osvId] = { loading: true, data: null, error: '' }
  try {
    const data = await getVulnDetail(osvId)
    details[osvId] = { loading: false, data, error: '' }
  } catch (err) {
    details[osvId] = { loading: false, data: null, error: err.message || '加载漏洞详情失败' }
  }
}

watch(
  () => [filters.project_id, filters.severity],
  () => {
    scheduleLoad(0)
  },
)

watch(
  () => [filters.osv_id, filters.component],
  () => {
    scheduleLoad(300)
  },
)

onMounted(async () => {
  loadReport()
  try {
    const data = await listProjects()
    projects.value = data?.items || []
  } catch (err) {
    projectsError.value = err.message || '加载项目列表失败'
  }
})

onBeforeUnmount(() => {
  clearTimeout(loadTimer)
})
</script>

<template>
  <section class="page-head">
    <div>
      <h1>影响面报告</h1>
      <p class="muted">汇总各项目最新快照中的漏洞命中，按严重级别排序；汇总数字随筛选条件变化。</p>
    </div>
  </section>

  <section class="summary-grid" aria-label="汇总">
    <div class="stat">
      <span class="stat-label">受影响项目</span>
      <span class="stat-value">{{ summary.projects }}</span>
      <span class="stat-hint">最新快照中有漏洞命中的项目</span>
    </div>
    <div class="stat">
      <span class="stat-label">受影响组件</span>
      <span class="stat-value">{{ summary.components }}</span>
      <span class="stat-hint">有漏洞命中的去重组件（项目 + 名称 + 版本）</span>
    </div>
    <div class="stat">
      <span class="stat-label">漏洞数</span>
      <span class="stat-value">{{ summary.vulnerabilities }}</span>
      <span class="stat-hint">按 OSV ID 去重</span>
    </div>
    <div class="stat stat-wide">
      <span class="stat-label">按严重级别</span>
      <div class="sev-dist">
        <span v-for="entry in severityBreakdown" :key="entry.key" class="sev-chip">
          <span class="sev" :class="`sev-${entry.key}`">{{ entry.label }}</span>
          <strong>{{ entry.count }}</strong>
        </span>
      </div>
    </div>
  </section>

  <section class="panel filters" aria-label="筛选">
    <label class="field">
      <span>项目</span>
      <select v-model="filters.project_id">
        <option value="">全部项目</option>
        <option v-for="project in projects" :key="project.id" :value="String(project.id)">
          {{ project.name }}
        </option>
      </select>
    </label>
    <label class="field">
      <span>严重级别</span>
      <select v-model="filters.severity">
        <option value="">全部级别</option>
        <option v-for="sev in SEVERITIES" :key="sev" :value="sev">{{ severityLabel(sev) }}（{{ sev }}）</option>
      </select>
    </label>
    <label class="field">
      <span>漏洞 ID</span>
      <input v-model="filters.osv_id" type="text" placeholder="精确匹配，如 GHSA-xxxx" autocomplete="off" spellcheck="false" />
    </label>
    <label class="field">
      <span>组件名</span>
      <input v-model="filters.component" type="text" placeholder="精确匹配，如 vue" autocomplete="off" spellcheck="false" />
    </label>
    <button class="btn btn-ghost filters-reset" type="button" @click="resetFilters">重置筛选</button>
  </section>

  <p v-if="projectsError" class="alert alert-error" role="alert">{{ projectsError }}</p>
  <p v-if="error" class="alert alert-error" role="alert">{{ error }}</p>

  <p v-if="loading && !items.length" class="muted">正在加载报告…</p>

  <div v-else-if="!error && !items.length" class="empty">
    <p class="empty-title">当前筛选条件下没有漏洞记录</p>
    <p class="muted">请调整筛选条件；若尚未扫描，请先在项目列表页添加项目并点击「扫描」。</p>
  </div>

  <ul v-else-if="items.length" class="vuln-list">
    <li v-for="item in items" :key="item.osv_id" class="vuln-item" :class="{ expanded: expandedId === item.osv_id }">
      <button
        class="vuln-head"
        type="button"
        :aria-expanded="expandedId === item.osv_id"
        @click="toggleDetail(item)"
      >
        <span class="sev" :class="severityClass(item.severity)">{{ severityLabel(item.severity) }}</span>
        <span class="vuln-id">{{ item.osv_id }}</span>
        <span class="vuln-summary">{{ item.summary || '（无摘要）' }}</span>
        <span class="vuln-fix" :class="{ 'vuln-fix-none': !item.fixed_version }">
          {{ item.fixed_version ? `修复版本 ${item.fixed_version}` : '暂无修复版本' }}
        </span>
        <span class="vuln-toggle" aria-hidden="true">{{ expandedId === item.osv_id ? '收起' : '详情' }}</span>
      </button>

      <div class="vuln-body">
        <div class="affected-row">
          <span class="affected-label">受影响（{{ item.affected?.length || 0 }}）</span>
          <ul class="affected-list">
            <li v-for="aff in item.affected" :key="`${aff.project_id}-${aff.component}-${aff.version}`" class="affected-item">
              <span class="affected-project">{{ aff.project_name }}</span>
              <span class="mono">{{ aff.component }}</span>
              <span class="affected-version">{{ aff.version }}</span>
            </li>
          </ul>
        </div>
        <p class="vuln-link">
          <a v-if="item.osv_url" :href="item.osv_url" target="_blank" rel="noopener noreferrer">{{ item.osv_url }}</a>
          <span v-else class="muted">暂无漏洞详情链接</span>
        </p>
      </div>

      <div v-if="expandedId === item.osv_id" class="vuln-detail">
        <p v-if="details[item.osv_id]?.loading" class="muted">正在加载漏洞详情…</p>
        <p v-else-if="details[item.osv_id]?.error" class="alert alert-error" role="alert">
          {{ details[item.osv_id].error }}
        </p>
        <template v-else-if="details[item.osv_id]?.data">
          <h4 class="detail-title">漏洞详情（全部项目最新快照）</h4>
          <dl class="detail-grid">
            <div>
              <dt>OSV ID</dt>
              <dd class="mono">{{ details[item.osv_id].data.osv_id }}</dd>
            </div>
            <div>
              <dt>严重级别</dt>
              <dd>
                <span class="sev" :class="severityClass(details[item.osv_id].data.severity)">
                  {{ severityLabel(details[item.osv_id].data.severity) }}
                </span>
              </dd>
            </div>
            <div>
              <dt>修复版本</dt>
              <dd>{{ details[item.osv_id].data.fixed_version || '暂无修复版本' }}</dd>
            </div>
            <div>
              <dt>详情链接</dt>
              <dd>
                <a
                  v-if="details[item.osv_id].data.osv_url"
                  :href="details[item.osv_id].data.osv_url"
                  target="_blank"
                  rel="noopener noreferrer"
                  >{{ details[item.osv_id].data.osv_url }}</a
                >
                <span v-else class="muted">暂无</span>
              </dd>
            </div>
            <div class="detail-full">
              <dt>摘要</dt>
              <dd>{{ details[item.osv_id].data.summary || '（无摘要）' }}</dd>
            </div>
          </dl>
          <h4 class="detail-title">受影响项目（{{ details[item.osv_id].data.affected?.length || 0 }}）</h4>
          <ul class="affected-list">
            <li
              v-for="aff in details[item.osv_id].data.affected"
              :key="`d-${aff.project_id}-${aff.component}-${aff.version}`"
              class="affected-item"
            >
              <span class="affected-project">{{ aff.project_name }}</span>
              <span class="mono">{{ aff.component }}</span>
              <span class="affected-version">{{ aff.version }}</span>
            </li>
          </ul>
        </template>
      </div>
    </li>
  </ul>
</template>
