// A seal grown from a hash: the same history always leaves the same mark, any other history a different one.

const RINGS = [
  { inner: 15, outer: 23, parts: 16 },
  { inner: 25, outer: 33, parts: 24 },
  { inner: 35, outer: 45, parts: 32 },
] as const;

function wedge(inner: number, outer: number, from: number, to: number): string {
  const at = (r: number, turn: number) => {
    const angle = turn * Math.PI * 2 - Math.PI / 2;
    return `${(50 + r * Math.cos(angle)).toFixed(2)} ${(50 + r * Math.sin(angle)).toFixed(2)}`;
  };
  return `M${at(outer, from)}A${outer} ${outer} 0 0 1 ${at(outer, to)}L${at(inner, to)}A${inner} ${inner} 0 0 0 ${at(inner, from)}Z`;
}

/** One wedge per set bit, neighbours joined, so the seal looks cut rather than dotted. */
export function sealPaths(hash: string): string[] {
  const bits = [...hash].flatMap((digit) => {
    const value = Number.parseInt(digit, 16);
    return [8, 4, 2, 1].map((bit) => (value & bit) !== 0);
  });
  let at = 0;
  return RINGS.flatMap(({ inner, outer, parts }) => {
    const ring = bits.slice(at, at + parts);
    at += parts;
    const paths: string[] = [];
    for (let i = 0; i < parts; i += 1) {
      if (!ring[i]) continue;
      let end = i + 1;
      while (end < parts && ring[end]) end += 1;
      paths.push(wedge(inner, outer, (i + 0.12) / parts, (end - 0.12) / parts));
      i = end;
    }
    return paths;
  });
}

export function Seal({
  hash,
  state,
  size = 168,
}: {
  hash: string | null;
  state: "plain" | "intact" | "broken";
  size?: number;
}) {
  return (
    <svg className={`seal seal-${state}`} width={size} height={size} viewBox="0 0 100 100" aria-hidden="true">
      <circle cx="50" cy="50" r="49" className="seal-edge" />
      {hash && sealPaths(hash).map((path) => <path key={path} d={path} className="seal-cut" />)}
      <path d="M43 57V44h3v3h2.500v-3h3v3H54v-3h3v13h-5v-3.500a2 2 0 0 0-4 0V57z" className="seal-gate" />
      {state === "broken" && <path d="M58 -2L46 30L57 44L40 62L52 78L41 102" className="seal-crack" />}
    </svg>
  );
}
