import { ThreatEvent } from "../types";

interface ThreatTimelineProps {
  events: ThreatEvent[];
}

export default function ThreatTimeline({ events }: ThreatTimelineProps) {
  if (!events) return null;

  return (
    <div className="p-4 rounded-xl shadow bg-white">
      <h2 className="text-xl font-bold mb-3">🕒 Threat Timeline</h2>

      <div className="space-y-3">
          {events.map((e: ThreatEvent, i: number) => (
          <div key={i} className="border-l-4 border-blue-500 pl-3">
            <p className="text-sm text-gray-500">{e.date} {e.time}</p>
            <p className="font-semibold">{e.title}</p>
            <p className="text-sm">{e.details}</p>
          </div>
        ))}
      </div>
    </div>
  );
}
