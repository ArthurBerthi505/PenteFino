"use client";

import { useEffect, useRef, useState } from "react";

import { formatDate, type ScanSummary } from "@/lib/api";

const HEIGHT = 190;
const LEFT = 30;
const RIGHT = 22;
const TOP = 10;
const BOTTOM = 24;
/** Limites das notas: 90 é A, 75 é B, 60 é C, 40 é D. */
const LINES = [0, 40, 60, 75, 90, 100];
const BANDS = [
  { letter: "A", middle: 95 },
  { letter: "B", middle: 82.5 },
  { letter: "C", middle: 67.5 },
  { letter: "D", middle: 50 },
  { letter: "F", middle: 20 },
];

/** A nota ao longo das análises, da mais antiga à mais nova. Os valores também estão na tabela. */
export function ScoreChart({ scans }: { scans: ScanSummary[] }) {
  const frame = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [active, setActive] = useState<number | null>(null);

  useEffect(() => {
    const element = frame.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const points = scans
    .filter((scan) => scan.status === "done" && scan.score !== null)
    .slice()
    .reverse();
  if (points.length < 2) return null;

  const plot = Math.max(width - LEFT - RIGHT, 1);
  const step = plot / (points.length - 1);
  const x = (index: number) => LEFT + index * step;
  const y = (score: number) => TOP + ((100 - score) * (HEIGHT - TOP - BOTTOM)) / 100;
  const path = points.map((p, i) => `${i ? "L" : "M"}${x(i)},${y(p.score!)}`).join(" ");
  const shown = active === null ? null : points[active];
  const day = (iso: string) => new Date(iso).toLocaleDateString("pt-BR");

  return (
    <div ref={frame} className="w-full">
      {width > 0 && (
        <svg
          width={width}
          height={HEIGHT}
          role="group"
          aria-label="Pontuação em cada análise"
          onPointerLeave={() => setActive(null)}
        >
          {LINES.map((value) => (
            <g key={value}>
              <line x1={LEFT} x2={width - RIGHT} y1={y(value)} y2={y(value)} className="stroke-line" />
              <text x={LEFT - 6} y={y(value) + 4} textAnchor="end" className="fill-muted text-[11px]">
                {value}
              </text>
            </g>
          ))}
          {BANDS.map((band) => (
            <text
              key={band.letter}
              x={width - 4}
              y={y(band.middle) + 4}
              textAnchor="end"
              className="fill-muted text-[11px] font-semibold"
            >
              {band.letter}
            </text>
          ))}
          <text x={LEFT} y={HEIGHT - 6} className="fill-muted text-[11px]">
            {day(points[0].created_at)}
          </text>
          <text x={width - RIGHT} y={HEIGHT - 6} textAnchor="end" className="fill-muted text-[11px]">
            {day(points[points.length - 1].created_at)}
          </text>
          {shown && (
            <line x1={x(active!)} x2={x(active!)} y1={TOP} y2={y(0)} className="stroke-muted" />
          )}
          <path d={path} fill="none" strokeWidth={2} strokeLinejoin="round" className="stroke-series" />
          {points.map((point, index) => (
            <circle
              key={point.id}
              cx={x(index)}
              cy={y(point.score!)}
              r={active === index ? 5.5 : 4}
              strokeWidth={2}
              className="fill-series stroke-card"
            />
          ))}
          {points.map((point, index) => (
            <rect
              key={point.id}
              x={x(index) - step / 2}
              y={0}
              width={step}
              height={HEIGHT}
              fill="transparent"
              tabIndex={0}
              role="img"
              aria-label={`${formatDate(point.created_at)}: nota ${point.grade}, ${point.score} de 100`}
              onPointerEnter={() => setActive(index)}
              onFocus={() => setActive(index)}
              onBlur={() => setActive(null)}
            />
          ))}
          {shown && (
            <Tooltip
              x={Math.min(Math.max(x(active!) - 70, LEFT), Math.max(width - RIGHT - 140, 0))}
              y={y(shown.score!) > 70 ? y(shown.score!) - 54 : y(shown.score!) + 12}
              value={`${shown.grade} · ${shown.score} de 100${shown.partial ? " (parcial)" : ""}`}
              label={formatDate(shown.created_at)}
            />
          )}
        </svg>
      )}
    </div>
  );
}

function Tooltip(props: { x: number; y: number; value: string; label: string }) {
  return (
    <g transform={`translate(${props.x},${props.y})`} pointerEvents="none">
      <rect width={140} height={42} rx={8} className="fill-card stroke-line" />
      <text x={10} y={17} className="fill-ink text-[13px] font-semibold">
        {props.value}
      </text>
      <text x={10} y={33} className="fill-muted text-[11px]">
        {props.label}
      </text>
    </g>
  );
}
