<template>
  <el-card shadow="never" class="mb-16">
    <template #header>
      <div class="toolbar">
        <span class="card-title">历史巡检报告</span>
        <el-button size="small" :loading="refreshing" @click="emit('refresh')">
          <el-icon><Refresh /></el-icon> 刷新
        </el-button>
      </div>
    </template>

    <el-table :data="reportList" v-loading="refreshing" border stripe size="small">
      <el-table-column prop="id" label="ID" width="70" align="center" />
      <el-table-column prop="report_date" label="报告日期" width="140" />
      <el-table-column prop="generated_at" label="生成时间" width="180" />
      <el-table-column prop="address_count" label="攻击地址" width="110" align="right" />
      <el-table-column prop="script_count" label="脚本数" width="100" align="right" />
      <el-table-column prop="created_by" label="生成人" width="120" />
      <el-table-column label="来源" width="90">
        <template #default="{ row }">{{ row.source === 'scheduled' ? '定时' : '手动' }}</template>
      </el-table-column>
      <el-table-column label="发送状态" width="160">
        <template #default="{ row }">
          <el-tag v-if="row.delivery_status" size="small" :type="deliveryType(row.delivery_status)">
            {{ deliveryLabel(row.delivery_status) }}
          </el-tag>
          <span v-else>-</span>
        </template>
      </el-table-column>
      <el-table-column label="操作">
        <template #default="{ row }">
          <el-button size="small" type="primary" plain @click="emit('preview', row)">预览</el-button>
          <el-button size="small" title="HTML 内容的 .doc 文件，Word/WPS 可直接打开；非真 .docx" @click="emit('export', row, 'word')">.doc</el-button>
          <el-button size="small" @click="emit('export', row, 'txt')">TXT</el-button>
          <el-button v-if="canOperate" size="small" type="danger" plain @click="emit('remove', row)">删除</el-button>
        </template>
      </el-table-column>
    </el-table>

    <el-pagination
      v-if="reportTotal > 0"
      background
      layout="prev, pager, next, total"
      :total="reportTotal"
      :page-size="reportPageSize"
      :current-page="reportPage"
      @current-change="(p) => emit('page-change', p)"
      style="margin-top:16px;justify-content:center"
    />
  </el-card>
</template>

<script setup>
import { Refresh } from '@element-plus/icons-vue'
import { computed } from 'vue'
import { useUserStore } from '@/store/user'
const canOperate = computed(() => useUserStore().hasPerm('operate'))

defineProps({
  reportList: { type: Array, default: () => [] },
  reportTotal: { type: Number, default: 0 },
  reportPage: { type: Number, default: 1 },
  reportPageSize: { type: Number, default: 10 },
  refreshing: { type: Boolean, default: false }
})

const emit = defineEmits(['refresh', 'page-change', 'preview', 'export', 'remove'])
const deliveryLabel = (s) => ({ archived: '只存档', sent: '已送达', queued: '已入队待送达', partial: '部分失败', failed: '发送失败' }[s] || s)
const deliveryType = (s) => s === 'failed' ? 'danger' : (s === 'partial' || s === 'queued') ? 'warning' : 'success'
</script>

<style scoped>
.mb-16 { margin-bottom: 16px; }
.toolbar { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
.card-title { font-weight: 600; font-size: 13px; }
</style>
