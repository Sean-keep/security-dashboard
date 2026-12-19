/**
 * ECharts 按需引入 —— 全站只有折线图（仪表盘趋势 + 系统监控火花线）。
 *
 * 以前 `import * as echarts from 'echarts'` 把全部图表类型（地图、桑基、
 * 雷达……）都打进包，单 chunk 超 1MB。这里只注册实际用到的模块：
 * LineChart + Grid + Tooltip + Canvas 渲染器。
 *
 * 新增图表类型时在这里补 import + echarts.use([...])，否则运行时报
 * "Component series.xxx not exists" —— 构建不会报错，所以改完要打开页面看。
 */
import * as echarts from 'echarts/core'
import { LineChart } from 'echarts/charts'
import { GridComponent, TooltipComponent } from 'echarts/components'
import { CanvasRenderer } from 'echarts/renderers'

echarts.use([LineChart, GridComponent, TooltipComponent, CanvasRenderer])

export default echarts
