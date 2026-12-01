import { Technique } from "../types";

interface MitreMappingProps {
  techniques: Technique[];
}

export default function MitreMapping({ techniques }: MitreMappingProps) {
  if (!techniques) return null;

  return (
    <div className="p-4 rounded-xl shadow bg-white">
      <h2 className="text-xl font-bold mb-3">🎯 MITRE ATT&CK Mapping</h2>

      <table className="w-full text-sm">
        <thead>
          <tr className="border-b">
            <th className="text-left p-2">Technique ID</th>
            <th className="text-left p-2">Name</th>
          </tr>
        </thead>

        <tbody>
            {techniques.map((t: Technique, i: number) => (
            <tr key={i} className="border-t">
              <td className="font-mono p-2">{t.id}</td>
              <td className="p-2">{t.name}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
