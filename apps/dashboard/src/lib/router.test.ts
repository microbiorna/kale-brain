import { describe, expect, test } from "bun:test";
import { hrefOf, parseRoute, type Route } from "./router.tsx";

describe("routes", () => {
  test.each<[string, Route]>([
    ["/", { view: "watch", device: null, incident: null }],
    ["/?device=cam-living", { view: "watch", device: "cam-living", incident: null }],
    ["/?device=tv&incident=KB-000002", { view: "watch", device: "tv", incident: "KB-000002" }],
    ["/incidents", { view: "incidents", id: null }],
    ["/incidents/KB-000001", { view: "incidents", id: "KB-000001" }],
    ["/devices/mac-a0b1c24b4112", { view: "devices", id: "mac-a0b1c24b4112" }],
    ["/vault/5d460a9da1756382", { view: "vault", id: "5d460a9da1756382" }],
    ["/ledger", { view: "ledger" }],
  ])("%s", (href, route) => {
    expect(parseRoute(href)).toEqual(route);
    expect(hrefOf(route)).toBe(href);
  });

  test("odd names survive the address bar, unknown addresses lead home", () => {
    const route: Route = { view: "devices", id: "ışık/üst kat?#1" };
    expect(parseRoute(hrefOf(route))).toEqual(route);
    expect(parseRoute("/nowhere/at/all")).toEqual({ view: "watch", device: null, incident: null });
  });
});
