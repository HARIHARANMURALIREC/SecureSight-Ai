import { scoreColor } from "../lib/utils";

export function ScoreRing({ score, size = 160, label = "/ 100" }: { score: number | null; size?: number; label?: string }) {
  const value = score ?? 0;
  const stroke = 10;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const offset = c - (value / 100) * c;
  const color = scoreColor(score);
  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="rgba(255,255,255,0.08)" strokeWidth={stroke} fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={color}
          strokeWidth={stroke}
          fill="none"
          strokeLinecap="round"
          strokeDasharray={c}
          strokeDashoffset={offset}
        />
      </svg>
      <div className="absolute text-center">
        <div className="font-display text-4xl font-semibold" style={{ color }}>
          {score == null ? "—" : Math.round(value)}
        </div>
        <div className="text-xs text-slate-400">{label}</div>
      </div>
    </div>
  );
}
