// Friendly API & Guardrail Error Wrapper
async function safeFetch(url, options = {}) {
  const body = options?.body;
  let bodyBytes = 0;
  if (typeof body === 'string') {
    bodyBytes = new Blob([body]).size;
  } else if (typeof FormData !== 'undefined' && body instanceof FormData) {
    for (const val of body.values()) {
      bodyBytes += (val && typeof val === 'object' && typeof val.size === 'number') ? val.size : new Blob([String(val)]).size;
    }
  } else if (body && typeof body === 'object' && typeof body.size === 'number') {
    bodyBytes = body.size;
  }
  if (bodyBytes > 5.5 * 1024 * 1024) {
    throw new Error('This file exceeds the 6 MB upload limit and cannot be accepted. Please upload a smaller file.');
  }
  let res;
  try {
    res = await fetch(url, options);
  } catch (err) {
    if (typeof navigator !== 'undefined' && !navigator.onLine) {
      throw new Error('No internet connection. Please check your network and retry.');
    }
    if (err && err.name === 'AbortError') {
      throw new Error('Request timed out before the server responded. Try a smaller file or shorter prompt.');
    }
    if (bodyBytes > 4 * 1024 * 1024 || (typeof FormData !== 'undefined' && body instanceof FormData)) {
      throw new Error('This file exceeds the 6 MB upload limit and cannot be accepted. Please upload a smaller file.');
    }
    throw new Error('Unable to connect right now. Please check your internet connection and try again.');
  }

  const ct = (res.headers.get('content-type') || '').toLowerCase();
  if (!res.ok) {
    let raw = '';
    try { raw = await res.clone().text(); } catch (_) {}
    if (raw.trim().startsWith('<!doctype') || raw.trim().startsWith('<html') || ct.includes('text/html')) {
      throw new Error(`API gateway returned HTML instead of JSON (HTTP ${res.status}). Check API routing or CloudFront edge configuration.`);
    }
    let parsed = null;
    try { parsed = JSON.parse(raw); } catch (_) {}
    if (res.status === 413) {
      throw new Error((parsed && parsed.message) || 'Payload too large (HTTP 413): File or text exceeds the 6 MB / 60,000-character safety limit.');
    }
    if (res.status === 429) {
      throw new Error('Rate limit reached (HTTP 429): Too many rapid requests (5 RPS / 10 burst limit). Please wait a few seconds and retry.');
    }
    if (res.status === 502 || res.status === 504) {
      throw new Error(`Gateway timeout / temporary backend error (HTTP ${res.status}): Processing exceeded the 29s API Gateway limit. Try a smaller document or retry.`);
    }
    if (parsed) {
      const rd = parsed.rejection_details;
      if (rd && (rd.title || rd.reason)) {
        throw new Error(`${rd.title || 'Blocked by Guardrail'}: ${rd.reason || parsed.message || ''}`.trim());
      }
      throw new Error(parsed.detail || parsed.message || `Request failed (HTTP ${res.status})`);
    }
    throw new Error(`Server returned HTTP ${res.status}: ${(raw || 'Empty response').slice(0, 180)}`);
  }

  if (ct.includes('text/html') && !String(url).includes('view-document') && !String(url).includes('/view')) {
    throw new Error(`Unexpected HTML response (HTTP ${res.status}) instead of JSON. Check API endpoint routing.`);
  }
  return res;
}

const API_BASE = (import.meta.env.VITE_API_BASE || '').replace(/\/+$/, '')

function urlFor(path) {
  return API_BASE ? `${API_BASE}${path}` : path
}

export function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => {
      const result = String(reader.result || '')
      resolve(result.includes(',') ? result.split(',', 2)[1] : result)
    }
    reader.onerror = () => reject(new Error(`Failed to read ${file.name}`))
    reader.readAsDataURL(file)
  })
}

export async function prepareAttachedDocument(file, versionLabel) {
  if (file && file.size > 5.5 * 1024 * 1024) {
    throw new Error('This file exceeds the 6 MB upload limit and cannot be accepted. Please upload a smaller file.')
  }
  const inlineLimit = 2.2 * 1024 * 1024
  if (file.size <= inlineLimit) {
    const b64 = await fileToBase64(file)
    return {
      name: file.name,
      version_label: versionLabel,
      content_base64: b64,
    }
  }
  const presignRes = await safeFetch(urlFor('/api/get-upload-url'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      file_name: file.name,
      content_type: file.type || 'application/octet-stream',
    }),
  })
  if (!presignRes.ok) {
    throw new Error(`Upload URL error (${presignRes.status})`)
  }
  const { upload_url, s3_key } = await presignRes.json()
  const putRes = await safeFetch(upload_url, {
    method: 'PUT',
    headers: { 'Content-Type': file.type || 'application/octet-stream' },
    body: file,
  })
  if (!putRes.ok) {
    throw new Error(`S3 upload failed (${putRes.status})`)
  }
  return {
    name: file.name,
    version_label: versionLabel,
    s3_key,
  }
}

export async function sendEchoCompare({ message, history, documents }) {
  const res = await safeFetch(urlFor('/api/compare'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      message: message || '',
      history: history || [],
      documents: documents || [],
    }),
  })
  if (!res.ok) {
    const detail = await res.text().catch(() => '')
    throw new Error(detail || `Server responded ${res.status}`)
  }
  return res.json()
}

export async function fetchDocumentPreview(s3Key, fileName, versionLabel = 'SOURCE') {
  const params = new URLSearchParams({
    s3_key: s3Key,
    file_name: fileName || '',
    version_label: versionLabel,
  })
  const res = await safeFetch(urlFor(`/api/view-document?${params.toString()}`))
  if (!res.ok) {
    throw new Error(`Unable to load preview (${res.status})`)
  }
  return res.json()
}

