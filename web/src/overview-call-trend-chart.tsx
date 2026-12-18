import type { ChartConfig } from "@/components/ui/chart";
import type { ReactNode } from "react";

import { useTranslate } from "@embra/i18n/react";
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";

export interface OverviewCallTrendDay {
  dateKey: string;
  tick: string;
  [seriesKey: string]: string | number;
}

export interface OverviewCallTrendSeries {
  service: string;
  dataKey: string;
  name: string;
  total: number;
  color: string;
}

export interface OverviewCallTrendChartProps {
  days: OverviewCallTrendDay[];
  series: OverviewCallTrendSeries[];
  config: ChartConfig;
}

export function OverviewCallTrendChart(props: OverviewCallTrendChartProps): ReactNode {
  const t = useTranslate();
  const maxDailyTotal = props.days.reduce((max, day) => {
    let sum = 0;
    for (const series of props.series) {
      const value = day[series.dataKey];
      if (typeof value === "number") sum += value;
    }
    return Math.max(max, sum);
  }, 0);
  const yAxisWidth = maxDailyTotal >= 10_000 ? 52 : maxDailyTotal >= 1_000 ? 44 : maxDailyTotal >= 100 ? 36 : 32;

  return (
    <ChartContainer config={props.config} className="overview-call-trend-chart">
      <BarChart data={props.days} margin={{ top: 12, right: 8, left: 0, bottom: 0 }}>
        <CartesianGrid vertical={false} />
        <XAxis dataKey="tick" axisLine={false} tickLine={false} tickMargin={10} minTickGap={18} />
        <YAxis allowDecimals={false} axisLine={false} tickLine={false} tickMargin={8} width={yAxisWidth} />
        <ChartTooltip
          cursor={{ fill: "color-mix(in oklab, var(--muted) 56%, transparent)" }}
          isAnimationActive={false}
          useTranslate3d
          content={
            <ChartTooltipContent
              hideZero
              valueFormatter={(value) => {
                const count = Number(value);
                return count === 1 ? t("overview.callCountOne", { count }) : t("overview.callCountMany", { count });
              }}
            />
          }
        />
        {props.series.map((series) => (
          <Bar
            key={series.service}
            dataKey={series.dataKey}
            barSize={12}
            fill={`var(--color-${series.dataKey})`}
            activeBar={{ fillOpacity: 0.78 }}
            isAnimationActive={false}
            stackId="calls"
          />
        ))}
      </BarChart>
    </ChartContainer>
  );
}
