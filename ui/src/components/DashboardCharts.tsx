import { Activity, ListTodo } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { DailyTaskMetric, DailyToolMetric } from "../types";

interface DashboardChartsProps {
  days: 7 | 30;
  toolDaily: DailyToolMetric[];
  taskDaily: DailyTaskMetric[];
  toolFrequency: { tool: string; calls: number }[];
  totalTasks: number;
  loading: boolean;
}

function formatDayLabel(timestamp: number): string {
  return new Date(timestamp * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

export default function DashboardCharts({
  days,
  toolDaily,
  taskDaily,
  toolFrequency,
  totalTasks,
  loading,
}: DashboardChartsProps) {
  const tools = toolDaily.map((bucket) => ({ ...bucket, label: formatDayLabel(bucket.ts) }));
  const tasks = taskDaily.map((bucket) => ({ ...bucket, label: formatDayLabel(bucket.ts) }));
  const hasToolActivity = toolDaily.some((bucket) => bucket.calls > 0);
  const hasTaskActivity = totalTasks > 0;

  const axisTick = { fill: "var(--subtle)", fontSize: 11 };
  const tooltipStyle = {
    background: "var(--surface-2)",
    border: "1px solid var(--border-strong)",
    borderRadius: 8,
    fontSize: 12,
    color: "var(--text)",
    boxShadow: "var(--shadow)",
  };
  const legendStyle = { fontSize: 12, paddingTop: 6 };

  return (
    <>
      <div className="two-column-grid">
        <section className="panel chart-panel">
          <div className="panel-heading">
            <div><h2>Tool call frequency</h2><p>Daily calls and error records for the selected period.</p></div>
            <span className="quiet-tag">{days} days</span>
          </div>
          {loading ? <div className="empty-inline">Loading durable history…</div> : hasToolActivity ? (
            <div className="chart-canvas">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={tools} margin={{ top: 8, right: 10, bottom: 0, left: -18 }}>
                  <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="label" tick={axisTick} tickLine={false} axisLine={false} tickMargin={8} />
                  <YAxis allowDecimals={false} tick={axisTick} tickLine={false} axisLine={false} width={40} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: "var(--border-strong)" }} />
                  <Legend wrapperStyle={legendStyle} iconType="plainline" />
                  <Line type="monotone" dataKey="calls" name="Calls" stroke="var(--accent)" strokeWidth={2} dot={false} activeDot={{ r: 4 }} />
                  <Line type="monotone" dataKey="errors" name="Errors" stroke="var(--danger)" strokeWidth={1.8} dot={false} activeDot={{ r: 4 }} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="chart-empty"><Activity size={21} /><strong>No recorded tool activity</strong><span>No tool calls were recorded during this period.</span></div>
          )}
        </section>
        <section className="panel chart-panel">
          <div className="panel-heading">
            <div><h2>Task outcomes</h2><p>Final job state by day. Interrupted tasks are included.</p></div>
            <span className="quiet-tag">{totalTasks} tasks</span>
          </div>
          {loading ? <div className="empty-inline">Loading task records…</div> : hasTaskActivity ? (
            <div className="chart-canvas">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={tasks} margin={{ top: 8, right: 10, bottom: 0, left: -18 }}>
                  <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" vertical={false} />
                  <XAxis dataKey="label" tick={axisTick} tickLine={false} axisLine={false} tickMargin={8} />
                  <YAxis allowDecimals={false} tick={axisTick} tickLine={false} axisLine={false} width={40} />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--surface-2)" }} />
                  <Legend wrapperStyle={legendStyle} iconType="circle" iconSize={8} />
                  <Bar dataKey="done" name="Done" stackId="outcome" fill="var(--success)" />
                  <Bar dataKey="failed" name="Failed" stackId="outcome" fill="var(--danger)" />
                  <Bar dataKey="killed" name="Killed" stackId="outcome" fill="var(--warning)" />
                  <Bar dataKey="interrupted" name="Interrupted" stackId="outcome" fill="var(--subtle)" />
                  <Bar dataKey="running" name="Running" stackId="outcome" fill="var(--accent)" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="chart-empty"><ListTodo size={21} /><strong>No task outcomes</strong><span>No task records fall within this date range.</span></div>
          )}
        </section>
      </div>
      <section className="panel chart-panel">
        <div className="panel-heading"><div><h2>Most-used tools</h2><p>Top ten tools recorded in the same period.</p></div></div>
        {toolFrequency.length > 0 ? (
          <div className="chart-canvas chart-canvas-tall">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={toolFrequency} layout="vertical" margin={{ top: 4, right: 18, bottom: 0, left: 10 }}>
                <CartesianGrid stroke="var(--border)" strokeDasharray="3 3" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={axisTick} tickLine={false} axisLine={false} />
                <YAxis type="category" dataKey="tool" width={150} tick={{ fill: "var(--muted)", fontSize: 11.5 }} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--surface-2)" }} />
                <Bar dataKey="calls" name="Calls" fill="var(--accent)" maxBarSize={18} radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        ) : <div className="empty-inline">No tool frequency data is available for this period.</div>}
      </section>
    </>
  );
}
