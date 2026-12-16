// Tiny API client. The JWT lives in sessionStorage: it survives a page refresh
// but is dropped when the tab closes (less exposure than localStorage).
const API = import.meta.env.VITE_API_URL || "http://localhost:8000";
const TOKEN_KEY = "vulnscan_token";

export const getToken = () => sessionStorage.getItem(TOKEN_KEY);
export const clearToken = () => sessionStorage.removeItem(TOKEN_KEY);

export class AuthError extends Error {}

async function request(path, { method = "GET", body } = {}) {
  const headers = { "Content-Type": "application/json" };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  let res;
  try {
    res = await fetch(`${API}${path}`, { method, headers, body: body && JSON.stringify(body) });
  } catch {
    throw new Error(`Cannot reach the API at ${API}. Is uvicorn running?`);
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== "/auth/login") {
    clearToken();
    throw new AuthError(data.detail || "Session expired, please log in again.");
  }
  if (!res.ok) {
    const detail = Array.isArray(data.detail) ? data.detail.map((d) => d.msg).join(", ") : data.detail;
    throw new Error(detail || `Request failed (${res.status})`);
  }
  return data;
}

export async function login(username, password) {
  const data = await request("/auth/login", { method: "POST", body: { username, password } });
  sessionStorage.setItem(TOKEN_KEY, data.access_token);
}

export const runScan = (url) => request("/scan", { method: "POST", body: { url } });
export const listScans = () => request("/scans");
export const getReport = (id) => request(`/scans/${id}`);
