import { expect, it } from "vitest";
import { parseCats } from "./LogsAdmin";

it("сохраняет сроки по категориям с пробелами и разными разделителями", () => {
  expect(parseCats("auth = 14, ksc=30; admin=1 worker=3650")).toEqual({ auth: 14, ksc: 30, admin: 1, worker: 3650 });
  expect(parseCats(" ")).toEqual({});
});

it.each(["ksc", "ksc=", "ksc=1=2", "ksc=0", "ksc=3651", "ksc=1.5", "auth=7"])(
  "не допускает частичного сохранения сроков при ошибке в %s",
  (pair) => expect(() => parseCats("auth=14, " + pair)).toThrow(),
);
