import { describe, expect, it } from "vitest";
import { maskSecrets, vulnId, vulnIds } from "./util";

describe("maskSecrets", () => {
  it("скрывает пароли, токены и заголовки авторизации в технических текстах", () => {
    expect(maskSecrets("password=Sup3rSecret&user=bob")).toBe("password=••••&user=bob");
    expect(maskSecrets("Authorization: Bearer abc.def.ghi")).toBe("Authorization: Bearer ••••");
    expect(maskSecrets("ftp://admin:hunter2@192.0.2.5/")).toBe("ftp://admin:••••@192.0.2.5/");
    expect(maskSecrets('{"api_key": "k-123"}')).toContain("••••");
    expect(maskSecrets("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----")).not.toContain("MIIE");
  });
  it("не трогает обычный баннер и пустые значения", () => {
    expect(maskSecrets("SSH-2.0-OpenSSH_9.6")).toBe("SSH-2.0-OpenSSH_9.6");
    expect(maskSecrets("HTTP/1.1 200 OK\r\nServer: Apache/2.4.49")).toBe("HTTP/1.1 200 OK\r\nServer: Apache/2.4.49");
    expect(maskSecrets("")).toBe("");
  });
});

describe("vulnIds", () => {
  it("выбирает идентификаторы из вставленного текста без повторов", () => {
    expect(vulnIds("Закрыть: CVE-2024-3094, cve-2024-3094; БДУ:2024-01234 (CVE‑2021‑44228).\nDSA-5649-1")).toEqual(["CVE-2024-3094", "BDU:2024-01234", "CVE-2021-44228", "DSA-5649-1"]);
    expect(vulnIds("chrome 124, отчёт за 2024-12")).toEqual([]);
  });
  it("принимает номера без «CVE-», но не даты и не части других номеров", () => {
    expect(vulnIds("2026-14274 , 2026-142748")).toEqual(["CVE-2026-14274", "CVE-2026-142748"]);
    expect(vulnIds("до 2026-12-15, BDU:2026-01234, тел. 1-2026-14274")).toEqual(["BDU:2026-01234"]);
    expect([vulnId(" 2026-14274 "), vulnId("CVE-2026-14274"), vulnId("2026-12"), vulnId("chrome")]).toEqual(["CVE-2026-14274", "CVE-2026-14274", "", ""]);
  });
});
