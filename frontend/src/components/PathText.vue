<script setup>
import { computed } from 'vue'

const props = defineProps({
  path: { type: String, default: '' },
})

// Split on path separators so long paths wrap after a separator instead of mid-segment.
const segments = computed(() => props.path.match(/[^\\/]*[\\/]|[^\\/]+/g) || [])
</script>

<template>
  <span class="path-text"><span v-for="(segment, index) in segments" :key="index" class="path-seg">{{ segment }}</span></span>
</template>
