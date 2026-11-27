import { PolarAngleAxis, RadialBar, RadialBarChart } from 'recharts';

function scoreColor(score) {
  if (score === null || score === undefined) return '#475569';
  if (score >= 80) return '#22c55e';
  if (score >= 60) return '#eab308';
  return '#ef4444';
}

export function ScoreGauge({ score }) {
  const value = typeof score === 'number' ? score : 0;
  const color = scoreColor(score);
  return (
    <div className="relative flex h-[180px] w-[180px] items-center justify-center">
      <RadialBarChart
        width={180}
        height={180}
        innerRadius="74%"
        outerRadius="100%"
        startAngle={90}
        endAngle={-270}
        data={[{ name: 'score', value }]}
      >
        <PolarAngleAxis type="number" domain={[0, 100]} tick={false} />
        <RadialBar dataKey="value" cornerRadius={8} fill={color} background={{ fill: '#1b2733' }} />
      </RadialBarChart>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-3xl font-semibold text-white">
          {typeof score === 'number' ? score : '—'}
        </span>
        <span className="mt-1 text-[11px] uppercase tracking-[0.16em] text-slate-500">
          Host score
        </span>
      </div>
    </div>
  );
}
