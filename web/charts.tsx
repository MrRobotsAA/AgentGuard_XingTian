import { useState } from "react";
import { tagNames } from "./common";
import { ChartNoAxesCombined, Info } from "lucide-react";

export type Point = { label: string; detail: string; calls: number; supply: number };
type Series = "calls" | "supply";
const lines = {
  calls: { color: "#079b87", label: "工具调用" },
  supply: { color: "#8870e2", label: "供应链活动" },
};
export const colors: Record<string, string> = {
  download: "#0ca58f",
  git: "#5687ec",
  install: "#9172dc",
  extract: "#f7b449",
  publish: "#ec8191",
};
export const number = (n: number) => n.toLocaleString("zh-CN");

function ceiling(value: number) {
  const rough = Math.max(1, value / 4);
  const unit = 10 ** Math.floor(Math.log10(rough));
  return (
    unit *
    ([1, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10].find((k) => k * unit >= rough && Number.isInteger(k * unit)) || 10) *
    4
  );
}

export function Trend({ points }: { points: Point[] }) {
  const [only, choose] = useState<Series | null>(null);
  const [over, hover] = useState<number | null>(null);
  const keys = (Object.keys(lines) as Series[]).filter((key) => !only || only === key);
  const high = ceiling(Math.max(...points.flatMap((p) => keys.map((k) => p[k]))));
  const x = (i: number) => (i * 1000) / (points.length - 1);
  const y = (value: number) => 200 - (200 * value) / high;
  function curve(key: Series) {
    // Horizontal tangents keep interpolated values inside each pair of observations.
    return points
      .map((p, i) => {
        const mid = (x(i - 1) + x(i)) / 2;
        return i === 0
          ? "M0 " + y(p[key])
          : "C" +
              mid +
              " " +
              y(points[i - 1][key]) +
              " " +
              mid +
              " " +
              y(p[key]) +
              " " +
              x(i) +
              " " +
              y(p[key]);
      })
      .join(" ");
  }
  const selected = over != null ? points[over] : undefined;
  return (
    <section className="dashPanel trendPanel">
      <header>
        <h2>活动趋势</h2>
        <div className="seriesKeys">
          {(Object.keys(lines) as Series[]).map((k) => (
            <button
              key={k}
              title={only === k ? "显示全部曲线" : "仅显示" + lines[k].label}
              aria-pressed={keys.includes(k)}
              onClick={() => choose(only === k ? null : k)}
            >
              <i style={{ background: lines[k].color }} />
              {lines[k].label}
            </button>
          ))}
        </div>
      </header>
      <div className="graph">
        {[0, 1, 2, 3, 4].map((n) => (
          <div key={n} className="gridline" style={{ bottom: n * 25 + "%" }}>
            <span>{number((high * n) / 4)}</span>
          </div>
        ))}
        {points.some((p) => keys.some((k) => p[k])) ? (
          <svg
            width="100%"
            height="100%"
            viewBox="0 0 1000 200"
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            <defs>
              {keys.map((k) => (
                <linearGradient key={k} id={"area" + k} x1="0" y1="0" x2="0" y2="1">
                  <stop stopColor={lines[k].color} stopOpacity=".21" />
                  <stop offset="1" stopColor={lines[k].color} stopOpacity=".015" />
                </linearGradient>
              ))}
            </defs>
            {keys.map((k) => (
              <g key={k}>
                <path d={curve(k) + " L1000 200H0Z"} fill={"url(#area" + k + ")"} />
                <path
                  d={curve(k)}
                  vectorEffect="non-scaling-stroke"
                  fill="none"
                  stroke={lines[k].color}
                  strokeWidth="2.35"
                  strokeLinejoin="round"
                />
              </g>
            ))}
          </svg>
        ) : (
          <div className="noChart">
            <ChartNoAxesCombined size={24} />
            该时段暂无活动
          </div>
        )}
        {points.map((p, i) => {
          const left = x(i) / 10 + "%";
          return (
            <div key={i} className="dayPoint" style={{ left, width: 100 / (points.length - 1) + "%" }}>
              {keys.map(
                (k) =>
                  (points.length <= 7 || over === i) && (
                    <i key={k} style={{ top: y(p[k]) / 2 + "%", borderColor: lines[k].color }} />
                  ),
              )}
              {p.label && <span>{p.label}</span>}
              <button
                type="button"
                aria-label={p.detail + "，工具调用 " + p.calls + "，供应链活动 " + p.supply}
                onMouseEnter={() => hover(i)}
                onMouseLeave={() => hover(null)}
                onFocus={() => hover(i)}
                onBlur={() => hover(null)}
                onClick={() => hover(i)}
              />
            </div>
          );
        })}
        {selected && over !== null && (
          <div className="plotCursor" style={{ left: x(over) / 10 + "%" }}>
            <div className={over >= points.length / 2 ? "toLeft" : ""}>
              <strong>{selected.detail}</strong>
              {keys.map((k) => (
                <span key={k}>
                  <i style={{ background: lines[k].color }} />
                  {lines[k].label}
                  <b>{number(selected[k])}</b>
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}

export function Distribution({
  counts,
  onFilter,
}: {
  counts: Record<string, number>;
  onFilter: (v: string) => void;
}) {
  const [over, hover] = useState("");
  const total = Object.values(counts).reduce((s, v) => s + v, 0);
  let offset = 0;
  const slices = Object.keys(tagNames).map((k) => {
    const start = offset;
    const size = total ? (100 * counts[k]) / total : 0;
    offset += size;
    return { k, start, size };
  });
  return (
    <section className="dashPanel distribution">
      <header>
        <h2>供应链活动分布</h2>
        <span
          className="dashInfo"
          title="根据工具名称和参数识别。一次调用匹配多个类别时，按首个标签计一次。点击分类查看对应记录。"
        >
          <Info size={15} />
        </span>
      </header>
      <div className="breakdown">
        <div className="wheel">
          <svg viewBox="0 0 124 124" aria-hidden="true">
            <circle
              cx="62"
              cy="62"
              r="50"
              fill="none"
              stroke={total ? "transparent" : "#edf1f3"}
              strokeWidth="16"
            />
            {slices.map(({ k, start, size }) => {
              if (!size) return null;
              const pad = size === 100 ? 0 : Math.min(size * 0.21, 0.65);
              return (
                <circle
                  key={k}
                  cx="62"
                  cy="62"
                  r="50"
                  fill="none"
                  pathLength="100"
                  strokeWidth={k === over ? 19 : 16}
                  transform="rotate(-90 62 62)"
                  stroke={colors[k]}
                  strokeDasharray={size - pad + " " + (100 - size + pad)}
                  strokeDashoffset={-start}
                  opacity={!over || over === k ? 1 : 0.32}
                  onMouseEnter={() => hover(k)}
                  onMouseLeave={() => hover("")}
                  onClick={() => onFilter(k)}
                />
              );
            })}
          </svg>
          <div>
            <strong>{number(over ? counts[over] : total)}</strong>
            <span>{over ? tagNames[over] : "活动总数"}</span>
          </div>
        </div>
        <div className="categoryLegend">
          {slices.map(({ k, size }) => (
            <button
              key={k}
              disabled={!counts[k]}
              onClick={() => onFilter(k)}
              onMouseEnter={() => hover(k)}
              onMouseLeave={() => hover("")}
              onFocus={() => hover(k)}
              onBlur={() => hover("")}
            >
              <i style={{ background: colors[k] }} />
              <span>{tagNames[k]}</span>
              <b>{number(counts[k])}</b>
              <small>{size > 0 && size < 1 ? "<1" : size.toFixed(0)}%</small>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
