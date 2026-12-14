import axios, { AxiosError } from "axios";

export const api = axios.create({ baseURL: import.meta.env.VITE_API_BASE_URL ?? "", timeout: 30000 });

let tokenProvider: (() => Promise<string | null>) | null = null;
export function setTokenProvider(fn: (() => Promise<string | null>) | null) {
  tokenProvider = fn;
}

api.interceptors.request.use(async (config) => {
  const token = tokenProvider ? await tokenProvider() : null;
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

export interface ApiErrorShape { code: string; message: string; correlation_id?: string; details?: unknown }

export function errorMessage(err: unknown): string {
  const e = err as AxiosError<{ error?: ApiErrorShape }>;
  const body = e?.response?.data?.error;
  if (body) return `${body.message}${body.correlation_id ? ` (ref ${body.correlation_id.slice(0, 8)})` : ""}`;
  if (e?.code === "ERR_NETWORK") return "Cannot reach the CodeGuardian API.";
  return e?.message ?? "Unexpected error";
}

export async function openReport(reportId: string, format: "html" | "pdf" | "json") {
  const res = await api.get(`/api/v1/reports/${reportId}`, { params: { format }, responseType: "blob" });
  const url = URL.createObjectURL(res.data as Blob);
  if (format === "pdf") {
    const a = document.createElement("a");
    a.href = url;
    a.download = `${reportId}.pdf`;
    a.click();
  } else {
    window.open(url, "_blank", "noopener");
  }
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
