import { afterEach, expect, it, vi } from "vitest";
import { api, setSourceId } from "../api";
import { buildQuickReport } from "../components/QuickReport";

afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); setSourceId(null); });

it("передаёт в выгрузку тот же срез обнаружений и область источников, что и в предпросмотр", async () => {
  const source = "00000000-0000-0000-0000-000000000001";
  const selected = "00000000-0000-0000-0000-000000000002";
  const params = { start: "2026-11-23T07:00:00Z", end: "2026-11-30T07:00:00Z", snapshot: { [selected]: 7 }, ksc_group: "Пример", category: "links" };
  const fetch = vi.fn(async (path: string, _opts: RequestInit) =>
    Response.json({ id: "example-job", status: path === "/api/v1/reports" ? "queued" : "done" }));
  vi.stubGlobal("fetch", fetch); vi.useFakeTimers();
  setSourceId(source);
  await api.events.detections({ period: "week" }, selected);
  expect(new Headers(fetch.mock.calls[0][1].headers).get("X-Source-Id")).toBe(selected);
  await api.quick.preview("quick_detections", params, false, [selected]);
  const ready = buildQuickReport("quick_detections", params, [selected], () => {});
  await vi.advanceTimersByTimeAsync(1000);
  expect(await ready).toBe("example-job");
  for (const [_, opts] of fetch.mock.calls.slice(1, 3)) {
    expect(JSON.parse(String(opts.body))).toMatchObject({ kind: "quick_detections", params, source_ids: [selected] });
  }
  expect(fetch.mock.calls[3][0]).toBe("/api/v1/reports/example-job");
});
