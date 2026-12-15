import { describe, expect, it } from "vitest";
import { parseCsv } from "./data";

describe("NYX export CSV parsing", () => {
  it("preserves commas, escaped quotes, and embedded newlines in quoted cells", () => {
    const records = parseCsv(
      'type,description,evidence\r\n' +
        'ALERT,"Outbound traffic, unusual","{""note"": ""first line\nsecond line""}"\r\n',
    );

    expect(records).toEqual([
      {
        type: "ALERT",
        description: "Outbound traffic, unusual",
        evidence: '{"note": "first line\nsecond line"}',
      },
    ]);
  });

  it("returns no records when an export contains only its header", () => {
    expect(parseCsv("flow_id,packet_count\n")).toEqual([]);
  });
});
