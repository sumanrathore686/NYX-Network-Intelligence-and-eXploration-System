import type {
  AlertRow,
  CaptureExports,
  CaptureSummary,
  FinalFlowPrediction,
  FlowCsvRow,
  IntelligenceEvent,
  PredictionOutcome,
} from "./types";

async function fetchJson<T>(name: string): Promise<T> {
  const response = await fetch(`/${name}`, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`${name} could not be loaded (HTTP ${response.status}).`);
  }
  return response.json() as Promise<T>;
}

async function fetchCsv<T>(name: string): Promise<T[]> {
  const response = await fetch(`/${name}`, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`${name} could not be loaded (HTTP ${response.status}).`);
  }
  return parseCsv(await response.text()) as T[];
}

export function parseCsv(csv: string): Array<Record<string, string>> {
  const rows: string[][] = [];
  let row: string[] = [];
  let value = "";
  let quoted = false;

  for (let index = 0; index < csv.length; index += 1) {
    const character = csv[index];
    if (quoted) {
      if (character === '"' && csv[index + 1] === '"') {
        value += '"';
        index += 1;
      } else if (character === '"') {
        quoted = false;
      } else {
        value += character;
      }
    } else if (character === '"') {
      quoted = true;
    } else if (character === ",") {
      row.push(value);
      value = "";
    } else if (character === "\n") {
      row.push(value.replace(/\r$/, ""));
      if (row.some((cell) => cell.length > 0)) rows.push(row);
      row = [];
      value = "";
    } else {
      value += character;
    }
  }

  if (value.length > 0 || row.length > 0) {
    row.push(value.replace(/\r$/, ""));
    if (row.some((cell) => cell.length > 0)) rows.push(row);
  }

  const [headers, ...records] = rows;
  if (!headers) return [];
  return records.map((record) =>
    Object.fromEntries(headers.map((header, index) => [header, record[index] ?? ""])),
  );
}

export async function loadCaptureExports(): Promise<CaptureExports> {
  const [summary, flows, finalPredictions, outcomes, intelligence, alerts] =
    await Promise.all([
      fetchJson<CaptureSummary>("summary.json"),
      fetchCsv<FlowCsvRow>("flows.csv"),
      fetchJson<FinalFlowPrediction[]>("final_flow_predictions.json"),
      fetchJson<PredictionOutcome[]>("prediction_outcomes.json"),
      fetchJson<IntelligenceEvent[]>("intelligence.json"),
      fetchCsv<AlertRow>("alerts.csv"),
    ]);

  return {
    summary,
    flows,
    finalPredictions,
    outcomes,
    intelligence,
    alerts,
  };
}
