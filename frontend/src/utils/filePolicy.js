// Auto-synced from backend/services/file_validation.py AGENT_FILE_POLICY
export const AGENT_NAME = 'ECHO'
export const ALLOWED_EXTS = ['.csv', '.docx', '.htm', '.html', '.json', '.md', '.pdf', '.txt', '.xlsx', '.xml', '.zip']
export const ACCEPT_ATTR = ALLOWED_EXTS.join(',')

export function isSupportedFile(file) {
  if (!file || !file.name) return false
  const name = String(file.name).trim().toLowerCase()
  const dot = name.lastIndexOf('.')
  if (dot <= 0) return false
  const ext = name.slice(dot)
  return ALLOWED_EXTS.includes(ext)
}

function showUnsupportedToast(message) {
  if (typeof document === 'undefined') return
  const existing = document.getElementById('agent-file-policy-toast')
  if (existing) existing.remove()
  const el = document.createElement('div')
  el.id = 'agent-file-policy-toast'
  el.setAttribute('role', 'alert')
  el.textContent = message
  Object.assign(el.style, {
    position: 'fixed',
    top: '18px',
    left: '50%',
    transform: 'translateX(-50%)',
    zIndex: '99999',
    maxWidth: '560px',
    padding: '12px 18px',
    borderRadius: '12px',
    background: 'rgba(15, 23, 42, 0.96)',
    border: '1px solid rgba(248, 113, 113, 0.55)',
    color: '#fecaca',
    fontSize: '13px',
    fontWeight: '600',
    lineHeight: '1.45',
    boxShadow: '0 10px 30px rgba(0,0,0,0.45)',
    fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
  })
  document.body.appendChild(el)
  setTimeout(() => {
    if (el.parentNode) el.remove()
  }, 5500)
}

export function guardSingleFile(file) {
  if (!file) return null
  if (isSupportedFile(file)) return file
  showUnsupportedToast(
    `Unsupported file "${file.name}". ${AGENT_NAME} only accepts: ${ALLOWED_EXTS.join(', ')}`
  )
  return null
}

export function guardFileList(fileList) {
  const arr = Array.from(fileList || []).filter(Boolean)
  const valid = []
  const rejected = []
  for (const f of arr) {
    if (isSupportedFile(f)) valid.push(f)
    else rejected.push(f.name)
  }
  if (rejected.length > 0) {
    const sample = rejected.slice(0, 3).join(', ') + (rejected.length > 3 ? ` (+${rejected.length - 3} more)` : '')
    showUnsupportedToast(
      `Unsupported file(s) blocked: ${sample}. ${AGENT_NAME} only accepts: ${ALLOWED_EXTS.join(', ')}`
    )
  }
  return valid
}
