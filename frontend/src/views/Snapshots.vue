<script setup>
import { computed, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { listProjects, listSnapshots } from '../api.js'
import PathText from '../components/PathText.vue'
import { formatTime, statusClass, statusLabel } from '../format.js'

const route = useRoute()
const projectId = computed(() => String(route.params.id))

const project = ref(null)
const snapshots = ref([])
const loading = ref(false)
const error = ref('')
const notFound = ref(false)

async function load() {
  loading.value = true
  error.value = ''
  notFound.value = false
  try {
    const [projectsData, snapshotsData] = await Promise.all([listProjects(), listSnapshots(projectId.value)])
    const list = projectsData?.items || []
    project.value = list.find((item) => String(item.id) === projectId.value) || null
    const items = snapshotsData?.items || []
    snapshots.value = [...items].sort((a, b) => String(b.scanned_at).localeCompare(String(a.scanned_at)))
  } catch (err) {
    error.value = err.message || '加载快照失败'
    if (err.status === 404) notFound.value = true
    project.value = null
    snapshots.value = []
  } finally {
    loading.value = false
  }
}

onMounted(load)
watch(projectId, load)
</script>

<template>
  <section class="page-head">
    <div>
      <RouterLink to="/" class="back-link">返回项目列表</RouterLink>
      <h1>{{ project ? project.name : `项目 #${projectId}` }}</h1>
      <p v-if="project" class="muted snapshots-sub">
        <span class="badge badge-eco">{{ project.ecosystem }}</span>
        <span class="path-inline" :title="project.path"><PathText :path="project.path" /></span>
      </p>
    </div>
  </section>

  <p v-if="error && !notFound" class="alert alert-error" role="alert">{{ error }}</p>

  <p v-if="loading" class="muted">正在加载快照历史…</p>

  <div v-else-if="notFound" class="empty">
    <p class="empty-title">项目不存在或已被删除</p>
    <p class="muted">请返回项目列表重新选择。</p>
  </div>

  <div v-else-if="!error && !snapshots.length" class="empty">
    <p class="empty-title">该项目还没有扫描记录</p>
    <p class="muted">返回项目列表点击「扫描」即可生成第一条快照。</p>
  </div>

  <div v-else-if="snapshots.length" class="table-wrap">
    <table class="table">
      <thead>
        <tr>
          <th>扫描时间</th>
          <th>状态</th>
          <th class="num">组件数</th>
          <th class="num">漏洞数</th>
          <th>失败原因</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="snap in snapshots" :key="snap.id">
          <td class="nowrap">{{ formatTime(snap.scanned_at) }}</td>
          <td>
            <span class="badge" :class="statusClass(snap.status)">{{ statusLabel(snap.status) }}</span>
          </td>
          <td class="num">{{ snap.component_count ?? 0 }}</td>
          <td class="num" :class="{ 'text-danger': snap.vuln_count > 0 }">{{ snap.vuln_count ?? 0 }}</td>
          <td class="error-cell">{{ snap.error || '—' }}</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>
