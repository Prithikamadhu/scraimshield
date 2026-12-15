export const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL !== undefined
    ? import.meta.env.VITE_API_BASE_URL.replace(/\/+$/, "")
    : import.meta.env.DEV
    ? "http://127.0.0.1:8000"
    : "";

function backendUnreachableMessage() {
  const target = API_BASE_URL || "the ScamShield server";
  return `Unable to reach the ScamShield backend at ${target}. Please verify FastAPI is running.`;
}

async function parseJsonResponse(response) {
  const contentType = (response.headers.get("content-type") || "").toLowerCase();
  if (!contentType.includes("application/json")) {
    if (!API_BASE_URL) {
      throw new Error(
        "Backend API is not connected to this hosted site yet. Deploy the FastAPI backend (Render or Cloud Run), set VITE_API_BASE_URL in frontend/.env.production, and redeploy Firebase Hosting (or test locally at http://localhost:5173)."
      );
    }
    throw new Error(
      `Unexpected non-JSON response from server (HTTP ${response.status}).`
    );
  }

  let data;
  try {
    data = await response.json();
  } catch {
    throw new Error(`Unexpected response from server (HTTP ${response.status}).`);
  }

  if (!response.ok) {
    const detail = data?.detail || `Request failed with status ${response.status}.`;
    throw new Error(detail);
  }

  return data;
}

export async function checkBackendHealth() {
  const response = await fetch(`${API_BASE_URL}/health`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  return parseJsonResponse(response);
}

export async function fetchModelInfo() {
  const response = await fetch(`${API_BASE_URL}/api/model-info`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  return parseJsonResponse(response);
}

export async function analyzeMessageApi(message) {
  let response;
  try {
    response = await fetch(`${API_BASE_URL}/analyze`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ message }),
    });
  } catch {
    throw new Error(backendUnreachableMessage());
  }

  return parseJsonResponse(response);
}

export async function analyzeUrlApi(url) {
  let response;
  try {
    response = await fetch(`${API_BASE_URL}/api/analyze-url`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify({ url }),
    });
  } catch {
    throw new Error(backendUnreachableMessage());
  }

  return parseJsonResponse(response);
}

export async function analyzeImageApi(file) {
  const formData = new FormData();
  formData.append("file", file);

  let response;
  try {
    response = await fetch(`${API_BASE_URL}/api/analyze-image`, {
      method: "POST",
      headers: {
        Accept: "application/json",
      },
      body: formData,
    });
  } catch {
    throw new Error(backendUnreachableMessage());
  }

  return parseJsonResponse(response);
}

export async function fetchHistoryApi(limit = 25, scanType = "") {
  const params = new URLSearchParams({ limit: String(limit) });
  if (scanType) {
    params.set("scan_type", scanType);
  }
  const response = await fetch(`${API_BASE_URL}/api/history?${params.toString()}`, {
    method: "GET",
    headers: { Accept: "application/json" },
  });
  return parseJsonResponse(response);
}

export async function deleteHistoryItemApi(scanId) {
  const response = await fetch(`${API_BASE_URL}/api/history/${scanId}`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
  });
  return parseJsonResponse(response);
}

export async function clearHistoryApi() {
  const response = await fetch(`${API_BASE_URL}/api/history`, {
    method: "DELETE",
    headers: { Accept: "application/json" },
  });
  return parseJsonResponse(response);
}
