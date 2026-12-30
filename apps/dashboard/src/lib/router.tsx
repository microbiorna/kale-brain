// The address bar is the only place that knows which view is open.
import { type AnchorHTMLAttributes, type MouseEvent, useMemo, useSyncExternalStore } from "react";

export type Route =
  | { view: "watch"; device: string | null; incident: string | null }
  | { view: "incidents"; id: string | null }
  | { view: "devices"; id: string | null }
  | { view: "vault"; id: string | null }
  | { view: "ledger" };

export function parseRoute(href: string): Route {
  const url = new URL(href, "http://kale.invalid");
  const [section, id] = url.pathname.split("/").filter(Boolean).map(decodeURIComponent);
  if (section === "incidents" || section === "devices" || section === "vault") return { view: section, id: id ?? null };
  if (section === "ledger") return { view: "ledger" };
  return { view: "watch", device: url.searchParams.get("device"), incident: url.searchParams.get("incident") };
}

export function hrefOf(route: Route): string {
  if (route.view === "watch") {
    const query = new URLSearchParams();
    if (route.device) query.set("device", route.device);
    if (route.incident) query.set("incident", route.incident);
    return query.size ? `/?${query}` : "/";
  }
  if (route.view === "ledger") return "/ledger";
  return route.id ? `/${route.view}/${encodeURIComponent(route.id)}` : `/${route.view}`;
}

const listeners = new Set<() => void>();
const notify = () => {
  for (const listener of listeners) listener();
};

function subscribe(listener: () => void): () => void {
  if (listeners.size === 0) window.addEventListener("popstate", notify);
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) window.removeEventListener("popstate", notify);
  };
}

export function navigate(route: Route, replace = false): void {
  const href = hrefOf(route);
  if (href === window.location.pathname + window.location.search) return;
  if (replace) window.history.replaceState(null, "", href);
  else window.history.pushState(null, "", href);
  notify();
}

export function useRoute(): Route {
  const href = useSyncExternalStore(subscribe, () => window.location.pathname + window.location.search);
  return useMemo(() => parseRoute(href), [href]);
}

interface LinkProps extends Omit<AnchorHTMLAttributes<HTMLAnchorElement>, "href"> {
  to: Route;
}

export function Link({ to, onClick, children, ...rest }: LinkProps) {
  const follow = (event: MouseEvent<HTMLAnchorElement>) => {
    onClick?.(event);
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey) return;
    event.preventDefault();
    navigate(to);
  };
  return (
    <a {...rest} href={hrefOf(to)} onClick={follow}>
      {children}
    </a>
  );
}
