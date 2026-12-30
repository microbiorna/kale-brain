import { type RefObject, useCallback, useEffect, useState } from "react";

/** The width of an element, kept up to date. */
export function useWidth(ref: RefObject<HTMLElement | null>): number {
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new ResizeObserver(() => setWidth(element.clientWidth));
    observer.observe(element);
    setWidth(element.clientWidth);
    return () => observer.disconnect();
  }, [ref]);
  return width;
}

/** A setting this browser remembers. Falls back to plain state where storage is not allowed. */
export function useRemembered<T>(key: string, initial: T, valid: (value: unknown) => value is T) {
  const [value, setValue] = useState<T>(() => {
    try {
      const stored: unknown = JSON.parse(window.localStorage.getItem(`kale.${key}`) ?? "null");
      return valid(stored) ? stored : initial;
    } catch {
      return initial;
    }
  });
  const remember = useCallback(
    (next: T) => {
      setValue(next);
      try {
        window.localStorage.setItem(`kale.${key}`, JSON.stringify(next));
      } catch {
        // Private windows may refuse. The setting then lasts until the page is closed.
      }
    },
    [key],
  );
  return [value, remember] as const;
}
