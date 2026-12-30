/** Chamadas à API: sempre com o cabeçalho anti-CSRF e erros com os detalhes por campo. */
export class ApiError extends Error {
  status: number;
  code: string;
  details: Record<string, string> | null;
  constructor(status: number, code: string, message: string, details: Record<string, string> | null) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export async function api<T = unknown>(path: string, { method = 'GET', body }: { method?: string; body?: unknown } = {}): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method,
      credentials: 'same-origin',
      headers: { 'X-Requested-With': 'fetch', ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}) },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(0, 'network', 'Sem conexão com o servidor.', null);
  }
  if (res.status === 204) return undefined as T;
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(res.status, data?.error?.code ?? 'error', data?.error?.message ?? `Erro ${res.status}`, data?.error?.details ?? null);
  return data as T;
}

export type User = { id: number; email: string; name: string; twoFactor: boolean; recoveryLeft: number; createdAt: string };
export type Config = { appName: string; mailMode: string; outbox: boolean };
export type Device = { id: string; device: string; ip: string; createdAt: string; lastSeenAt: string; current: boolean };
export type Event = { at: string; kind: string; ip: string | null; device: string | null };
export type Mail = { id: number; purpose: string; to: string; subject: string; text: string | null; status: string; createdAt: string };
