// Traffic as moving dots: more of them for more data, travelling the way the data travels.
import { useEffect, useRef } from "react";
import type { Point } from "../api/types.ts";
import { VIEW } from "./geometry.ts";

export interface DotLine {
  id: string;
  points: Point[];
  out: number;
  in: number;
  flagged: boolean;
}

/** One dot for a trickle, up to six for a flood. */
export function dotCount(bitsPerSecond: number): number {
  return bitsPerSecond <= 0 ? 0 : Math.min(6, Math.max(1, Math.round(Math.log10(bitsPerSecond) - 2)));
}

const POINTS_PER_SECOND = 17;

export function Dots({ lines }: { lines: DotLine[] }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const latest = useRef(lines);
  useEffect(() => {
    latest.current = lines;
  }, [lines]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const context = canvas?.getContext("2d");
    if (!canvas || !context) return;
    const style = getComputedStyle(canvas);
    const [calm, alarm] = [style.getPropertyValue("--dot"), style.getPropertyValue("--alarm")];
    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    let scale = 1;
    let frame = 0;
    let last = 0;

    const draw = (time: number) => {
      frame = requestAnimationFrame(draw);
      // Thirty pictures a second are plenty for slow dots and halve the work.
      if (time - last < 30) return;
      last = time;
      context.setTransform(1, 0, 0, 1, 0, 0);
      context.clearRect(0, 0, canvas.width, canvas.height);
      context.setTransform(scale, 0, 0, scale, -VIEW.x * scale, -VIEW.y * scale);
      for (const line of latest.current) {
        const steps = line.points.length - 1;
        if (steps < 2) continue;
        context.fillStyle = line.flagged ? alarm : calm;
        const radius = line.flagged ? 3.6 : 2.4;
        const travelled = (time / 1000) * POINTS_PER_SECOND * (line.flagged ? 1.7 : 1);
        for (const [count, forward] of [
          [dotCount(line.out), true],
          [dotCount(line.in), false],
        ] as const) {
          for (let k = 0; k < count; k += 1) {
            const at = (travelled + (k * steps) / count + (forward ? 0 : steps / 7)) % steps;
            const [i, part] = [Math.floor(at), at % 1];
            const [a, b] = forward
              ? [line.points[i], line.points[i + 1]]
              : [line.points[steps - i], line.points[steps - i - 1]];
            if (!a || !b) continue;
            context.beginPath();
            context.arc(a.x + (b.x - a.x) * part, a.y + (b.y - a.y) * part, radius, 0, Math.PI * 2);
            context.fill();
          }
        }
      }
    };

    const fit = () => {
      const ratio = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(canvas.clientWidth * ratio);
      canvas.height = Math.round(canvas.clientHeight * ratio);
      scale = canvas.width / VIEW.width;
    };
    const restart = () => {
      cancelAnimationFrame(frame);
      if (still.matches) context.clearRect(0, 0, canvas.width, canvas.height);
      else frame = requestAnimationFrame(draw);
    };
    const observer = new ResizeObserver(fit);
    observer.observe(canvas);
    still.addEventListener("change", restart);
    fit();
    restart();
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      still.removeEventListener("change", restart);
    };
  }, []);

  return (
    <div className="plan-dots" aria-hidden="true">
      <canvas ref={canvasRef} />
    </div>
  );
}
