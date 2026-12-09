import type {
  CampaignItem,
  DecoysStatusResponse,
  DeviceItem,
  EnrichedSession,
  EventItem,
  Ps03Metrics,
} from "./types";

export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL ?? "/api";

async function fetchJson<T>(path: string): Promise<T> {
  const res = await fetch(`${API_BASE_URL}${path}`);
  if (!res.ok) {
    throw new Error(`API ${path} failed with ${res.status}`);
  }
  return (await res.json()) as T;
}

export function fetchEnrichedSessions(limit = 50): Promise<EnrichedSession[]> {
  return fetchJson<EnrichedSession[]>(`/sessions/enriched?limit=${limit}`);
}

export function fetchSessionEvents(
  sessionId: string,
  limit = 200
): Promise<{ items: EventItem[]; total: number }> {
  return fetchJson<{ items: EventItem[]; total: number }>(
    `/sessions/${encodeURIComponent(sessionId)}/events?limit=${limit}`
  );
}

export function fetchRecentEvents(
  limit = 40
): Promise<{ items: EventItem[]; total: number }> {
  return fetchJson<{ items: EventItem[]; total: number }>(
    `/events/recent?limit=${limit}`
  );
}

export function fetchCampaigns(
  limit = 50
): Promise<{ items: CampaignItem[]; total: number }> {
  return fetchJson<{ items: CampaignItem[]; total: number }>(
    `/campaigns?limit=${limit}`
  );
}

export function fetchPs03Metrics(): Promise<Ps03Metrics> {
  return fetchJson<Ps03Metrics>("/metrics/ps03");
}

export function fetchDevices(): Promise<DeviceItem[]> {
  return fetchJson<DeviceItem[]>("/devices");
}

export function fetchDecoysStatus(): Promise<DecoysStatusResponse> {
  return fetchJson<DecoysStatusResponse>("/decoys/status");
}

export function formatNs(tsNs: number): string {
  if (!tsNs) return "—";
  const ms = Math.floor(tsNs / 1_000_000);
  return new Date(ms).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

