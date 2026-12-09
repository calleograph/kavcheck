import { renderToStaticMarkup } from "react-dom/server";
import { expect, test } from "vitest";
import { StaticTable, sortLocalRows } from "./TableSort";

test("sorts dates, counts and build versions in their own order, with missing values last", () => {
  const sorted = (values: (string | number | null)[], desc = false) => sortLocalRows(values, (value) => value, desc);
  expect(sorted(["03.01.2026", "18.12.2025", "—"], true)).toEqual(["03.01.2026", "18.12.2025", "—"]);
  expect(sorted(["1.10.0", "1.2.0", "—"])).toEqual(["1.2.0", "1.10.0", "—"]);
  expect(sorted(["10", "1 000", "2", null])).toEqual(["2", "10", "1 000", null]);
  expect(sorted([null, "1,5", "12,0", "-2"], true)).toEqual(["12,0", "1,5", "-2", null]);
});

test("static tables add controls to data headers and keep the action heading intact", () => {
  const rendered = renderToStaticMarkup(
    <StaticTable className="table"><thead><tr><th title="Возраст учётной записи">Возраст</th><th>Действия</th></tr></thead>
      <tbody>{[2, 1].map((n) => <tr key={n}><td data-sort={n}>{n} дня</td><td><button>Открыть</button></td></tr>)}</tbody>
    </StaticTable>,
  );
  expect(rendered).toContain('tabindex="0"');
  expect(rendered).toContain("Возраст учётной записи");
  expect(rendered).toContain("<th>Действия</th>");
});
