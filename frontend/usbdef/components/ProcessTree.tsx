import { ProcessNode } from "../types";

interface NodeProps {
  node: ProcessNode;
}

function Node({ node }: NodeProps) {
  return (
    <li className="ml-4">
      <p className="font-mono text-sm">{node.name}</p>

      {node.children && node.children.length > 0 && (
        <ul>
            {node.children.map((c: ProcessNode, i: number) => (
            <Node key={i} node={c} />
          ))}
        </ul>
      )}
    </li>
  );
}

interface ProcessTreeProps {
  tree: ProcessNode | null;
}

export default function ProcessTree({ tree }: ProcessTreeProps) {
  if (!tree) return null;

  return (
    <div className="p-4 rounded-xl shadow bg-white">
      <h2 className="text-xl font-bold mb-3">🌳 Process Tree</h2>
      <ul>
        <Node node={tree} />
      </ul>
    </div>
  );
}
