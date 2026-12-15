// SPDX-License-Identifier: Apache-2.0
// ECharts, only the parts the UI uses (tree-shaken), loaded on demand by TimeChart.
// Tooltips render as rich text on the canvas (renderMode 'richText'): no HTML is built from data, and the series
// names are our own labels. Nothing from a log (hosts, URIs, rule messages) is ever passed to a chart.
import { BarChart } from 'echarts/charts';
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components';
import * as echarts from 'echarts/core';
import { CanvasRenderer } from 'echarts/renderers';
import type { StatsBucket, StoredAction } from './api/types';

echarts.use([BarChart, GridComponent, LegendComponent, TooltipComponent, CanvasRenderer]);

export { echarts };

export const SERIES: { key: StoredAction; name: string; color: string }[] = [
  { key: 'blocked', name: 'Blocked', color: '#d9363e' },
  { key: 'monitored', name: 'Monitored', color: '#e89a2c' },
  { key: 'counted', name: 'Counted (rate limit)', color: '#4a7bd8' },
  { key: 'logged', name: 'Logged (low score)', color: '#8a94a6' },
];

export function timeSeriesOption(buckets: StatsBucket[], bucketSeconds: number, textColor: string) {
  return {
    animation: false,
    textStyle: { color: textColor },
    grid: { left: 44, right: 16, top: 36, bottom: 28 },
    // one line that scrolls on a narrow screen: a wrapped legend would run into the plot
    legend: { type: 'scroll', top: 0, textStyle: { color: textColor }, pageTextStyle: { color: textColor } },
    tooltip: { trigger: 'axis', renderMode: 'richText', confine: true },
    xAxis: {
      type: 'time',
      axisLabel: { color: textColor, hideOverlap: true },
      minInterval: bucketSeconds * 1000,
    },
    yAxis: { type: 'value', minInterval: 1, axisLabel: { color: textColor } },
    series: SERIES.map((s) => ({
      name: s.name,
      type: 'bar',
      stack: 'events',
      barMaxWidth: 24,
      itemStyle: { color: s.color },
      data: buckets.map((b) => [b.ts * 1000, b[s.key]]),
    })),
  };
}
