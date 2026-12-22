<script setup>
import { onMounted, reactive, ref } from 'vue'
import { RouterLink } from 'vue-router'
import { createProject, deleteProject, listProjects, scanProject } from '../api.js'
import PathText from '../components/PathText.vue'
import { formatTime, statusClass, statusLabel } from '../format.js'

const projects = ref([])
const loading = ref(false)
const loadError = ref('')

const form = reactive({ name: '', path: '', ecosystem: 'npm' })
const submitting = ref(false)
const formError = ref('')

const scanning = reactive({})
const scanMessages = reactive({})
const confirmId = ref(null)
const deleting = reactive({})

async function load() {
  loading.value = true
  loadError.value = ''
  try {
    const data = await listProjects()
    projects.value = data?.items || []
  } catch (err) {
    loadError.value = err.message || '加载项目列表失败'
  } finally {
    loading.value = false
  }
}

async function submitForm() {
  formError.value = ''
  const path = form.path.trim()
  if (!path) {
    formError.value = '请填写本地项目路径'
    return
  }
  submitting.value = true
  try {
    await createProject({
      name: form.name.trim() || null,
      path,
      ecosystem: form.ecosystem,
    })
    form.name = ''
    form.path = ''
    await load()
  } catch (err) {
    formError.value = err.message || '添加项目失败'
  } finally {
    submitting.value = false
  }
}

function alertClass(type) {
  if (type === 'error') return 'alert-error'
  if (type === 'warn') return 'alert-warn'
  return 'alert-success'
}

async function handleScan(project) {
  if (scanning[project.id]) return
  scanning[project.id] = true
  delete scanMessages[project.id]
  try {
    const result = await scanProject(project.id)
    if (result && result.status === 'failed') {
      scanMessages[project.id] = {
        type: 'error',
        text: `扫描失败：${result.error || '未知原因'}`,
      }
    } else if (result) {
      const summary = `扫描完成：${result.component_count} 个组件，${result.vuln_count} 个漏洞命中`
      scanMessages[project.id] = result.warning
        ? { type: 'warn', text: `${summary}；${result.warning}` }
        : { type: 'success', text: summary }
    }
    await load()
  } catch (err) {
    scanMessages[project.id] = { type: 'error', text: err.message || '扫描失败' }
  } finally {
    scanning[project.id] = false
  }
}

function askDelete(project) {
  confirmId.value = project.id
  delete scanMessages[project.id]
}

function cancelDelete() {
  confirmId.value = null
}

async function confirmDelete(project) {
  if (deleting[project.id]) return
  deleting[project.id] = true
  try {
    await deleteProject(project.id)
    confirmId.value = null
    delete scanMessages[project.id]
    await load()
  } catch (err) {
    scanMessages[project.id] = { type: 'error', text: err.message || '删除项目失败' }
  } finally {
    deleting[project.id] = false
  }
}

onMounted(load)
</script>

<template>
  <section class="page-head">
    <div>
      <h1>项目</h1>
      <p class="muted">接入本地项目，扫描依赖生成 SBOM 并匹配本地漏洞库。</p>
    </div>
    <RouterLink to="/report" class="btn btn-ghost">查看影响面报告</RouterLink>
  </section>

  <section class="panel">
    <h2 class="panel-title">添加项目</h2>
    <form class="form-row" @submit.prevent="submitForm">
      <label class="field">
        <span>项目名称（可选）</span>
        <input v-model="form.name" type="text" placeholder="留空则取目录名" autocomplete="off" />
      </label>
      <label class="field field-grow">
        <span>本地路径</span>
        <input
          v-model="form.path"
          type="text"
          placeholder="例如 E:\Projects\my-app"
          autocomplete="off"
          spellcheck="false"
        />
      </label>
      <label class="field">
        <span>生态</span>
        <select v-model="form.ecosystem">
          <option value="npm">npm</option>
          <option value="pypi">pip</option>
        </select>
      </label>
      <button class="btn btn-primary form-submit" type="submit" :disabled="submitting">
        {{ submitting ? '添加中…' : '添加项目' }}
      </button>
    </form>
    <p v-if="formError" class="alert alert-error" role="alert">{{ formError }}</p>
  </section>

  <p v-if="loadError" class="alert alert-error" role="alert">{{ loadError }}</p>

  <p v-if="loading && !projects.length" class="muted">正在加载项目…</p>

  <div v-else-if="!loading && !loadError && !projects.length" class="empty">
    <p class="empty-title">还没有接入任何项目</p>
    <p class="muted">
      在上方填写本地项目路径并选择生态（npm / pip），添加后点击卡片上的「扫描」即可生成 SBOM 并匹配本地漏洞库。
    </p>
  </div>

  <div v-else class="card-grid">
    <article v-for="project in projects" :key="project.id" class="card">
      <header class="card-head">
        <h3 class="card-title">{{ project.name }}</h3>
        <span class="badge badge-eco">{{ project.ecosystem }}</span>
      </header>
      <p class="path" :title="project.path"><PathText :path="project.path" /></p>

      <dl class="meta">
        <div>
          <dt>最近扫描</dt>
          <dd>{{ project.last_scan_at ? formatTime(project.last_scan_at) : '尚未扫描' }}</dd>
        </div>
        <div>
          <dt>状态</dt>
          <dd>
            <span v-if="project.last_status" class="badge" :class="statusClass(project.last_status)">
              {{ statusLabel(project.last_status) }}
            </span>
            <span v-else class="muted">未扫描</span>
          </dd>
        </div>
        <div>
          <dt>组件数</dt>
          <dd>{{ project.component_count ?? 0 }}</dd>
        </div>
        <div>
          <dt>漏洞数</dt>
          <dd :class="{ 'text-danger': project.vuln_count > 0 }">{{ project.vuln_count ?? 0 }}</dd>
        </div>
      </dl>

      <p
        v-if="scanMessages[project.id]"
        class="alert"
        :class="alertClass(scanMessages[project.id].type)"
        role="status"
      >
        {{ scanMessages[project.id].text }}
      </p>

      <footer class="card-actions">
        <button class="btn btn-primary" type="button" :disabled="!!scanning[project.id]" @click="handleScan(project)">
          {{ scanning[project.id] ? '扫描中…' : '扫描' }}
        </button>
        <RouterLink class="btn btn-ghost" :to="`/projects/${project.id}/snapshots`">查看快照</RouterLink>
        <template v-if="confirmId === project.id">
          <button
            class="btn btn-danger"
            type="button"
            :disabled="!!deleting[project.id]"
            @click="confirmDelete(project)"
          >
            {{ deleting[project.id] ? '删除中…' : '确认删除' }}
          </button>
          <button class="btn btn-ghost" type="button" :disabled="!!deleting[project.id]" @click="cancelDelete">
            取消
          </button>
        </template>
        <button v-else class="btn btn-ghost btn-danger-text" type="button" @click="askDelete(project)">删除</button>
      </footer>
      <p v-if="confirmId === project.id" class="confirm-hint">删除后该项目的全部快照与漏洞命中会一并移除，无法恢复。</p>
    </article>
  </div>
</template>
