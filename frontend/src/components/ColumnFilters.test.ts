import { describe, expect, it } from "vitest";
import { localDateBound } from "../util";
import { columnFilterValues } from "./ColumnFilters";

describe("table column URL filters", () => {
  it("omits impossible date and numeric bounds without losing zero or other filters", () => {
    const url = new URLSearchParams("created_from=2026-02-31&created_to=2026-03-01&qty_min=0&qty_max=2.5&person=example");
    const columns = [["created_from", "Создано", "date", "created_to"], ["qty_min", "Количество", "number", "qty_max"]] as const;
    expect(columnFilterValues(url, columns, "person")).toEqual({ created_to: "2026-03-01", qty_min: "0", person: "example" });
    expect(localDateBound("2026-02-31")).toBeUndefined();
    expect(localDateBound("2024-02-29", true)).toEqual(new Date("2024-03-01T00:00:00").toISOString());
  });
});
