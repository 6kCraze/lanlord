export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status; // 0 when the server could not be reached
  }
}

async function request(method, path, body) {
  const options = { method, headers: {} };
  if (body !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  let response;
  try {
    response = await fetch(path, options);
  } catch {
    throw new ApiError("Lanlord is not responding. Check that it is still running in your terminal.", 0);
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new ApiError(data.error || `Request failed (${response.status})`, response.status);
  }
  return data;
}

const device = (id) => `/api/devices/${encodeURIComponent(id)}`;

export const api = {
  status: () => request("GET", "/api/status"),
  overview: () => request("GET", "/api/overview"),
  scans: () => request("GET", "/api/scans"),
  changes: () => request("GET", "/api/changes"),
  device: (id) => request("GET", device(id)),
  updateDevice: (id, patch) => request("PATCH", device(id), patch),
  startScan: (target) => request("POST", "/api/scans", { target }),
  cancelScan: () => request("DELETE", "/api/scans/current"),
  reportURL: (id, format) => `/api/scans/${encodeURIComponent(id)}/report.${format}`,
};
