import React, { Component, useEffect, useMemo, useRef, useState } from 'react'
import EchoSidebar from './components/EchoSidebar'
import EchoResultCard from './components/EchoResultCard'
import DocumentViewer from './components/DocumentViewer'
import BulkComparisonWorkspace from './components/BulkComparisonWorkspace'
import { prepareAttachedDocument, sendEchoCompare } from './services/api'

const STORAGE_KEY = 'echo_sessions_v1'
const GREETING_RE = /^\s*(?:hi+|hello+|helo+|hey+|hola+|namaste|ji+|yo+|sup|thanks?|thank\s+you|ok(?:ay)?|cool|nice|great)\s*[!?.👋🙏]*\s*$/i

function formatTimestamp(ts) {
  if (!ts) return 'TODAY'
  const d = new Date(ts)
  if (isNaN(d.getTime())) return String(ts)
  const now = new Date()
  const diffDays = Math.floor((now - d) / 86400000)
  if (diffDays === 0) {
    return `TODAY · ${d.getHours().toString().padStart(2, '0')}:${d.getMinutes().toString().padStart(2, '0')}`
  } else if (diffDays === 1) {
    return 'YESTERDAY'
  }
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' }).toUpperCase()
}

class ErrorBoundary extends Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false }
  }
  static getDerivedStateFromError() {
    return { hasError: true }
  }
  render() {
    if (this.state.hasError) {
      return (
        <div className="errScreen">
          <h2>ECHO recovered from an unexpected display error.</h2>
          <button type="button" onClick={() => window.location.reload()}>Reload ECHO</button>
        </div>
      )
    }
    return this.props.children
  }
}

function cleanFileTitle(name) {
  return String(name || 'Document')
    .replace(/\.[^/.]+$/, '').replace(/^\d+[_-]+/, '')
    .replace(/[-_]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}


function _stripGreetingPrefix(raw, aiResponse) {
  const _isBlocked = Boolean(
    aiResponse && (
      aiResponse.rejected ||
      aiResponse.rejection_details ||
      aiResponse.guardrail_status === 'BLOCKED' ||
      aiResponse.guardrail_details?.blocked ||
      aiResponse.guardrails?.status === 'BLOCKED' ||
      aiResponse.guardrail_details?.guardrails?.status === 'BLOCKED'
    )
  )
  if (_isBlocked) {
    const g = aiResponse.guardrails || aiResponse.guardrail_details?.guardrails || {}
    const actionTitle = g.action === 'BLOCKED_PROMPT_INJECTION'
      ? 'Prompt Injection'
      : g.action === 'BLOCKED_SENSITIVE_CREDENTIALS'
        ? 'Sensitive Credentials'
        : g.action === 'BLOCKED_UNWANTED_CONTENT'
          ? 'Unsafe Request'
          : ''
    const rawAction = String(
      aiResponse.rejection_details?.title ||
      actionTitle ||
      g.triggered_rule ||
      aiResponse.guardrail_details?.reason ||
      g.action ||
      'Security Policy'
    )
      .replace(/^BLOCKED_/i, '')
      .replace(/\([^)]*\)/g, ' ')
      .replace(/\[[^\]]*\]/g, ' ')
      .replace(/[_-]+/g, ' ')
      .replace(/^(?:Security(?:\s*&\s*Credential)?|AI Safety)\s+Guardrail\s+Block:\s*/i, '')
      .replace(/[()\[\]:;,.!?/]+/g, ' ')
      .trim()
    const dangling = new Set(['a', 'an', 'the', 'of', 'for', 'with', 'and', 'or', 'in', 'on', 'to', 'by', 'at', 'from', 'as', 'is'])
    const words = rawAction.split(/\s+/).filter(Boolean).slice(0, 3)
    while (words.length > 1 && dangling.has(words[words.length - 1].toLowerCase())) words.pop()
    const cleanT = words.map(w => w.charAt(0).toUpperCase() + w.slice(1).toLowerCase()).join(' ') || 'Request'
    const out = /blocked/i.test(cleanT) ? cleanT : `${cleanT} Blocked`
    return out.split(/\s+/).slice(0, 4).join(' ')
  }
  const full = String(raw || '')
    .replace(/\s*[—–]+\s*$/g, '')
    .replace(/\s+(?:for|to|from)\s+(?:valued\s+customer|customer|client|[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\s*$/i, '')
    .trim()
  if (!full) return ''
  if (full.length > 60000) return 'Payload Too Large'
  if (/(.)\1{9,}/.test(full) || (full.length > 45 && !/\s/.test(full))) return 'Invalid Input'

  const subjMatch = full.match(/(?:^|\n)\s*(?:subject|title|topic|re)\s*:\s*([^\n]{4,60})/i)
  if (subjMatch && subjMatch[1] && !/^(?:dear|hello|hi|hey)\b/i.test(subjMatch[1].trim())) {
    return subjMatch[1]
      .trim()
      .replace(/\s+(?:for|to|from)\s+(?:valued\s+customer|customer|client|[A-Z][a-z]+(?:\s+[A-Z][a-z]+)?)\s*$/i, '')
      .replace(/[,:;.!?-]+$/, '')
      .split(/\s+/)
      .slice(0, 4)
      .join(' ')
  }

  let cleaned = full.replace(/\s+/g, ' ')
  for (let i = 0; i < 4; i++) {
    const prev = cleaned
    cleaned = cleaned
      .replace(/^(?:dear|hello|hi|hey|good\s+(?:morning|afternoon|evening)|greetings|to\s+whom\s+it\s+may\s+concern)\b[^\n,.!?]*[,:.!?\n]*\s*/i, '')
      .replace(/^(?:(?:we|i)\s+hope\b[^.!?\n]*[.!?\n]*\s*)/i, '')
      .replace(/^(?:i\s+am\s+writing\s+to\s+[^.!?\n]*|please\s+find\s+(?:attached|below)\s+|thank\s+you\s+for\s+[^.!?\n]*[.!?\n]*\s*)/i, '')
      .replace(/^(?:can\s+you|please|kindly|could\s+you|would\s+you|i\s+want\s+to|i\s+need\s+to|help\s+me|make\s+this|make|rewrite|turn)\s+/i, '')
      .replace(/^(?:this|the|my|our|it|in|a|an)\s+/i, '')
      .trim()
    if (cleaned === prev) break
  }

  if (/^(?:dear|hello|hi|hey)\b/i.test(cleaned) || /hope\s+you(?:'re|\s+are)\s+doing\s+well/i.test(cleaned)) return ''

  const stop = new Set(['a', 'an', 'the', 'this', 'that', 'for', 'of', 'with', 'and', 'or', 'in', 'on', 'to', 'as', 'is', 'it', 'by', 'at', 'from'])
  const noParens = cleaned.replace(/\([^)]*\)/g, ' ').replace(/\[[^\]]*\]/g, ' ')
  const rawWords = noParens.replace(/[,:;.!?()\[\]]+/g, ' ').trim().split(/\s+/).filter(Boolean)
  const meaningful = rawWords.filter(w => !stop.has(w.toLowerCase()))
  const pick = (meaningful.length >= 2 ? meaningful : rawWords).slice(0, 4)
  while (pick.length > 1 && stop.has(pick[pick.length - 1].toLowerCase())) pick.pop()
  return pick.map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ')
}

function _extractAiSemanticTitle(aiResponse) {
  if (!aiResponse || typeof aiResponse !== 'object') return ''
  if (
    aiResponse.rejected ||
    aiResponse.rejection_details ||
    aiResponse.guardrail_status === 'BLOCKED' ||
    aiResponse.guardrail_details?.blocked ||
    aiResponse.guardrails?.status === 'BLOCKED' ||
    aiResponse.guardrail_details?.guardrails?.status === 'BLOCKED'
  ) {
    return _stripGreetingPrefix('', aiResponse)
  }
  const titleFields = [
    aiResponse.redesigned_document?.title,
    aiResponse.basic?.title,
    aiResponse.omnichannel_payload?.campaign_name,
    Array.isArray(aiResponse.channels?.email?.subject_lines) ? aiResponse.channels.email.subject_lines[0] : aiResponse.channels?.email?.subject_lines,
    aiResponse.comparison_title,
    aiResponse.review_title,
    aiResponse.statement_title,
    aiResponse.migration_title,
    aiResponse.model_title,
    aiResponse.document_title,
    aiResponse.metadata?.title,
    aiResponse.dublin_core?.title,
    aiResponse.primary_category,
    aiResponse.primary_topic,
    Array.isArray(aiResponse.taxonomy) ? aiResponse.taxonomy[0]?.name : '',
    aiResponse.title,
  ]
  const prosePattern = /^(?:(?:the|this)\s+(?:document|file|text|notice|statement|message|content|draft|report)\s+(?:contains|has|shows|includes|lacks|is|presents|exhibits|reveals|requires)|there\s+are|several|multiple|overall|the\s+provided)/i
  for (const raw of titleFields) {
    if (typeof raw !== 'string' || !raw.trim()) continue
    const firstClause = raw.split(/[.!?\n—–]/)[0].trim()
    if (prosePattern.test(firstClause) || firstClause.split(/\s+/).length > 9) continue
    const clean = _stripGreetingPrefix(firstClause)
    if (clean && !prosePattern.test(clean) && clean.split(/\s+/).length >= 2) {
      return clean.split(/\s+/).slice(0, 4).join(' ')
    }
  }
  return ''
}


function deriveTitle(rawPrompt, docs) {
  if (typeof aiRes !== "undefined" && aiRes && (aiRes.rejected || aiRes.rejection_details || aiRes.guardrail_status === "BLOCKED" || aiRes.guardrail_details?.blocked || aiRes.guardrails?.status === "BLOCKED")) return _stripGreetingPrefix("", aiRes)
  rawPrompt = _stripGreetingPrefix(rawPrompt)
  const t = String(rawPrompt || '').trim()
  if (!t || GREETING_RE.test(t)) return 'New conversation'
  const stripped = t
    .replace(/^(?:can\s+you\s+please|could\s+you\s+please|please\s+can\s+you|kindly|please|help\s+me|check|review|compare|analyze)\s+/i, '')
    .trim()
  const chosen = stripped || t
  return chosen.length > 48 ? `${chosen.slice(0, 45).trim()}...` : chosen
}

function deriveDocVersion(fileName, idx, total, priorDoc) {
  const m = String(fileName || '').match(/\b(?:v(?:er(?:sion)?)?|rev(?:ision)?)[._-]?(\d+(?:\.\d+)?)\b/i)
  if (m) return `v${m[1]}`
  if (total === 1 && priorDoc) return 'Doc 2'
  const num = (typeof idx === 'number' && !isNaN(idx)) ? idx + 1 : 1
  return `Doc ${num}`
}

function getSmartPreview(messages) {
  if (!Array.isArray(messages) || messages.length === 0) return 'No messages yet'
  const lastAi = [...messages].reverse().find(m => m.role === 'assistant')
  if (lastAi?.structured) {
    return (
      lastAi.structured.impact_headline ||
      lastAi.structured.summary ||
      lastAi.structured.comparison_title ||
      'Document comparison ready'
    )
  }
  if (lastAi?.content && !GREETING_RE.test(lastAi.content)) {
    return lastAi.content.slice(0, 120)
  }
  const firstUserDoc = messages.find(m => Array.isArray(m.docs) && m.docs.length > 0)
  if (firstUserDoc) {
    return firstUserDoc.docs.map(d => d.name).join(' vs ')
  }
  const nonGreeting = messages.find(m => m.role === 'user' && m.content && !GREETING_RE.test(m.content))
  return nonGreeting ? nonGreeting.content.slice(0, 120) : 'Document comparison conversation'
}

function formatInlineBold(text) {
  const parts = String(text || '').split(/(\*\*[^*]+\*\*)/g)
  return parts.map((part, idx) =>
    part.startsWith('**') && part.endsWith('**') ? (
      <strong key={idx}>{part.slice(2, -2)}</strong>
    ) : (
      part
    )
  )
}

function formatSize(bytes) {
  if (!bytes) return ''
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${Math.round(bytes / 1024)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

function loadSessions() {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]')
    if (!Array.isArray(raw)) return []
    return raw
      .filter(s => s && s.id && Array.isArray(s.messages) && s.messages.length > 0)
      .map(s => {
        const _hasValidSavedTitle = s.title && !/^(?:new conversation|taxonomy consultation|untitled|dear\b|hello\b|hi\b|hey\b)/i.test(String(s.title).trim())
        if (!s.titleLocked && !_hasValidSavedTitle) {
          const lastComp = [...s.messages].reverse().find(m => m.structured?.comparison_title)
          if (lastComp?.structured?.comparison_title) {
            return { ...s, title: lastComp.structured.comparison_title }
          }
          const firstUser = s.messages.find(m => m.role === 'user')
          if (firstUser) {
            const better = deriveTitle(firstUser.content, firstUser.docs)
            if (better !== 'New conversation' && better !== s.title) {
              return { ...s, title: better }
            }
          }
        }
        return s
      })
      .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0))
  } catch {
    return []
  }
}

function persistSessions(list) {
  try {
    const clean = (list || [])
      .filter(s => Array.isArray(s.messages) && s.messages.length > 0)
      .map(s => ({
        ...s,
        messages: s.messages.map(m => ({
          ...m,
          docs: Array.isArray(m.docs)
            ? m.docs.map(({ blobUrl, viewerHtml, extractedText, ...rest }) => ({
              ...rest,
              extractedText: extractedText ? String(extractedText).slice(0, 16000) : undefined,
            }))
            : undefined,
        })),
      }))
    localStorage.setItem(STORAGE_KEY, JSON.stringify(clean.slice(0, 30)))
  } catch {
    // ignore quota limits
  }
}

export default function App() {
  const [sessions, setSessions] = useState(() => loadSessions())
  const [currentId, setCurrentId] = useState(null)
  const [draftMessages, setDraftMessages] = useState([])
  const [draftTitle, setDraftTitle] = useState('New conversation')
  const [view, setView] = useState('home')
  const [homeInput, setHomeInput] = useState('')
  const [chatInput, setChatInput] = useState('')
  const [attachedFiles, setAttachedFiles] = useState([])
  const fileDropRef = useRef(null)

  useEffect(() => {
    const extractFiles = (dt) => {
      if (!dt) return []
      if (dt.files && dt.files.length > 0) return Array.from(dt.files)
      if (dt.items) {
        return Array.from(dt.items).filter(it => it.kind === 'file').map(it => it.getAsFile()).filter(Boolean)
      }
      return []
    }
    const onDragOver = (e) => {
      if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes('Files')) e.preventDefault()
    }
    const onDrop = (e) => {
      const files = extractFiles(e.dataTransfer)
      if (files.length > 0) {
        e.preventDefault()
        fileDropRef.current?.(files)
      }
    }
    const onPaste = (e) => {
      const files = extractFiles(e.clipboardData)
      if (files.length > 0) {
        e.preventDefault()
        fileDropRef.current?.(files)
      }
    }
    window.addEventListener('dragover', onDragOver)
    window.addEventListener('drop', onDrop)
    window.addEventListener('paste', onPaste)
    return () => {
      window.removeEventListener('dragover', onDragOver)
      window.removeEventListener('drop', onDrop)
      window.removeEventListener('paste', onPaste)
    }
  }, [])
  const [isLoading, setIsLoading] = useState(false)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [editingTitle, setEditingTitle] = useState(false)
  const [titleDraft, setTitleDraft] = useState('')
  const [viewerDocs, setViewerDocs] = useState(null)
  const [viewerIdx, setViewerIdx] = useState(0)
  const [showBulkModal, setShowBulkModal] = useState(false)
  const [fileLimitWarning, setFileLimitWarning] = useState('')
  const [copiedMsgId, setCopiedMsgId] = useState(null)
  const [editingMsgId, setEditingMsgId] = useState(null)
  const [editingText, setEditingText] = useState('')
  const [editingSize, setEditingSize] = useState(null)

  function handleCopyUserText(msgId, text) {
    const clean = String(text || '').trim()
    if (!clean) return
    navigator.clipboard?.writeText(clean).catch(() => {})
    setCopiedMsgId(msgId)
    setTimeout(() => setCopiedMsgId(prev => (prev === msgId ? null : prev)), 1500)
  }

  function handleStartEditUserText(msgId, text, e) {
    const clean = String(text || '').trim()
    if (!clean) return
    const grp = e?.currentTarget?.closest('.userMsgGroup')
    const textEl = grp?.querySelector('.userText')
    const tRect = textEl?.getBoundingClientRect()
    setEditingSize(tRect ? { innerWidth: tRect.width, height: tRect.height } : null)
    setEditingMsgId(msgId)
    setEditingText(clean)
  }

  function handleSaveEditUserText(msgIdx, newText) {
    const clean = String(newText || '').trim()
    if (!clean || isLoading) return
    const truncated = activeMessages.slice(0, msgIdx)
    setEditingMsgId(null)
    setEditingText('')
    setEditingSize(null)
    if (currentSession) {
      setSessions(prev => prev.map(s => {
        if (s.id !== currentSession.id) return s
        const nextTitle = (msgIdx === 0 && !s.titleLocked) ? deriveTitle(clean, null) : s.title
        return { ...s, title: nextTitle, messages: truncated }
      }))
    } else {
      if (msgIdx === 0) setDraftTitle(deriveTitle(clean, null))
      setDraftMessages(truncated)
    }
    handleSend(clean, [], truncated)
  }

  const homeFileRef = useRef(null)
  const chatFileRef = useRef(null)
  const messagesRef = useRef(null)
  const lastAiRef = useRef(null)
  const chatInputRef = useRef(null)

  const currentSession = useMemo(
    () => sessions.find(s => s.id === currentId) || null,
    [sessions, currentId]
  )
  const activeMessages = currentSession ? currentSession.messages : draftMessages
  const activeTitle = currentSession ? currentSession.title : draftTitle
  useEffect(() => {
    persistSessions(sessions)
  }, [sessions])

  useEffect(() => {
    if (view !== 'chat') return
    if (lastAiRef.current) {
      lastAiRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' })
    } else if (messagesRef.current) {
      messagesRef.current.scrollTop = messagesRef.current.scrollHeight
    }
  }, [activeMessages.length, view, currentId])

  useEffect(() => {
    const onEsc = e => {
      if (e.key === 'Escape') setDrawerOpen(false)
    }
    window.addEventListener('keydown', onEsc)
    return () => window.removeEventListener('keydown', onEsc)
  }, [])

  function handleSelectFiles(fileList) {
    const picked = Array.from(fileList || []).filter(Boolean)
    if (!picked.length) return
    setAttachedFiles(prev => {
      if (prev.length + picked.length > 25) {
        setFileLimitWarning('Maximum file limit reached: You can upload up to 25 documents in a single comparison session.')
        setTimeout(() => setFileLimitWarning(''), 6000)
        return [...prev, ...picked].slice(0, 25)
      }
      setFileLimitWarning('')
      return [...prev, ...picked]
    })
  }
  fileDropRef.current = handleSelectFiles

  function removeAttachedFile(index) {
    setAttachedFiles(prev => prev.filter((_, idx) => idx !== index))
  }

  function goHome() {
    setDrawerOpen(false)
    setViewerDocs(null)
    setCurrentId(null)
    setDraftMessages([])
    setDraftTitle('New conversation')
    setAttachedFiles([])
    setView('home')
  }

  function openNewChat() {
    setCurrentId(null)
    setDraftMessages([])
    setDraftTitle('New conversation')
    setAttachedFiles([])
    setViewerDocs(null)
    setView('chat')
    setTimeout(() => chatInputRef.current?.focus(), 80)
  }

  function loadSession(session) {
    setCurrentId(session.id)
    setAttachedFiles([])
    setViewerDocs(null)
    setView('chat')
  }

  function commitInlineTitle() {
    const trimmed = titleDraft.trim()
    setEditingTitle(false)
    if (!trimmed) return
    if (currentId) {
      setSessions(prev =>
        prev.map(s => (s.id === currentId ? { ...s, title: trimmed, titleLocked: true } : s))
      )
    } else {
      setDraftTitle(trimmed)
    }
  }

  function renameSession(id, newTitle) {
    setSessions(prev =>
      prev.map(s => (s.id === id ? { ...s, title: newTitle, titleLocked: true } : s))
    )
  }

  function deleteSession(id) {
    const idx = sessions.findIndex(s => s.id === id)
    const remaining = sessions.filter(s => s.id !== id)
    setSessions(remaining)
    if (currentId === id) {
      if (remaining.length > 0) {
        const nextSess = remaining[idx >= 0 && idx < remaining.length ? idx : remaining.length - 1]
        loadSession(nextSess)
      } else {
        setCurrentId(null)
        setDraftMessages([])
        setDraftTitle('New conversation')
        setAttachedFiles([])
        setViewerDocs(null)
        setView('chat')
      }
    }
  }

  function openDocumentsInViewer(docs, startIndex = 0) {
    if (!docs || !docs.length) return
    setViewerDocs(docs)
    setViewerIdx(startIndex)
  }

  async function handleSend(rawText, filesToSend, baseMessagesOverride = null) {
    let text = String(rawText || '').trim()
    let files = Array.isArray(filesToSend) ? filesToSend : attachedFiles
    if (/^(?:retry|try\s+again|resend|re-?run)[\s!.,?]*$/i.test(text) && files.length === 0 && window.__lastAgentSubmit) {
      text = window.__lastAgentSubmit.text || text
      files = window.__lastAgentSubmit.files || []
    } else if (text || files.length > 0) {
      window.__lastAgentSubmit = { text, files }
    }
    if (!text && files.length === 0) return
    if (isLoading) return

    setHomeInput('')
    setChatInput('')
    setAttachedFiles([])
    setView('chat')
    setIsLoading(true)

    const isHomeStart = view === 'home' || !currentId
    const baseMessages = baseMessagesOverride !== null ? baseMessagesOverride : ((!isHomeStart && currentSession) ? currentSession.messages : [])
    const priorFile1Doc = [...baseMessages]
      .reverse()
      .flatMap(m => m.docs || [])
      .find(d => d && (d.extractedText || d.s3Key))

    const sessionId = (!isHomeStart && currentId) ? currentId : `echo_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`
    if (isHomeStart) {
      setCurrentId(sessionId)
    }

    const localDocMeta = files.map((f, idx) => ({
      name: f.name,
      size: formatSize(f.size),
      versionLabel: deriveDocVersion(f.name, idx, files.length, priorFile1Doc),
      blobUrl: URL.createObjectURL(f),
    }))

    const userMsg = {
      id: `u_${Date.now()}`,
      role: 'user',
      content: text,
      docs: localDocMeta,
    }

    const nextMessages = [...baseMessages, userMsg]
    const initialTitle =
      (!isHomeStart && currentSession?.titleLocked)
        ? currentSession.title
        : baseMessages.length === 0
          ? deriveTitle(text, localDocMeta)
          : currentSession?.title || draftTitle

    setSessions(prev => {
      const existing = prev.find(s => s.id === sessionId)
      const updated = existing
        ? { ...existing, title: initialTitle, updatedAt: Date.now(), messages: nextMessages }
        : {
          id: sessionId,
          title: initialTitle,
          titleLocked: false,
          updatedAt: Date.now(),
          messages: nextMessages,
        }
      return [updated, ...prev.filter(s => s.id !== sessionId)]
    })

    try {
      const preparedDocs = await Promise.all(
        files.map((f, idx) =>
          prepareAttachedDocument(f, deriveDocVersion(f.name, idx, files.length, priorFile1Doc))
        )
      )

      let apiDocuments = preparedDocs
      if (preparedDocs.length === 1 && priorFile1Doc) {
        apiDocuments = [
          {
            name: priorFile1Doc.name,
            version_label: priorFile1Doc.versionLabel || 'Doc 1',
            extracted_text: priorFile1Doc.extractedText,
            s3_key: priorFile1Doc.s3Key,
          },
          preparedDocs[0],
        ]
      } else if (preparedDocs.length === 0 && /\b(retry|try again|re-?compare|re-?analyze|redo|more specific|be more specific|more detail|deeper)\b/i.test(text)) {
        const lastMultiUser = [...baseMessages].reverse().find(m => m.role === 'user' && Array.isArray(m.docs) && m.docs.some(d => d.extractedText || d.s3Key))
        if (lastMultiUser) {
          apiDocuments = lastMultiUser.docs
            .filter(d => d.extractedText || d.s3Key)
            .map(d => ({
              name: d.name,
              version_label: d.versionLabel || 'Doc',
              extracted_text: d.extractedText || '',
              s3_key: d.s3Key || '',
            }))
        } else if (priorFile1Doc && text.length > 20) {
          apiDocuments = [
            {
              name: priorFile1Doc.name,
              version_label: priorFile1Doc.versionLabel || 'Doc 1',
              extracted_text: priorFile1Doc.extractedText,
              s3_key: priorFile1Doc.s3Key,
            },
          ]
        }
      } else if (preparedDocs.length === 0 && priorFile1Doc && text.length > 20) {
        apiDocuments = [
          {
            name: priorFile1Doc.name,
            version_label: priorFile1Doc.versionLabel || 'Doc 1',
            extracted_text: priorFile1Doc.extractedText,
            s3_key: priorFile1Doc.s3Key,
          },
        ]
      }

      const historyPayload = baseMessages.slice(-8).map(m => ({
        role: m.role,
        content:
          m.role === 'assistant'
            ? (m.structured
                ? JSON.stringify({
                    title: m.structured.comparison_title,
                    summary: m.structured.summary,
                    verdict: m.structured.executive_verdict,
                    impact_headline: m.structured.impact_headline,
                    changes: (m.structured.changes || []).slice(0, 10).map(c => ({
                      severity: c.severity,
                      type: c.change_type,
                      title: c.title,
                      impact: c.business_impact,
                    })),
                  }).slice(0, 2400)
                : m.content || '')
            : m.docs?.length
              ? `${m.content ? m.content + '\n' : ''}[Attached: ${m.docs.map(d => `${d.versionLabel || 'DOC'} ${d.name}`).join(', ')}]`
              : m.content || '',
      }))

      const [res] = await Promise.all([
        sendEchoCompare({
          message: text,
          history: historyPayload,
          documents: apiDocuments,
        }),
        new Promise(res => setTimeout(res, 900))
      ])

      const matchedViewerDocs =
        preparedDocs.length === 1 && priorFile1Doc && Array.isArray(res.viewer_documents) && res.viewer_documents.length > 1
          ? [res.viewer_documents[res.viewer_documents.length - 1]]
          : res.viewer_documents

      const resolvedViewerDocs = Array.isArray(matchedViewerDocs) && matchedViewerDocs.length > 0
        ? matchedViewerDocs.map((vd, idx) => ({
          name: vd.name,
          size: localDocMeta[idx]?.size || '',
          versionLabel: vd.version_label || localDocMeta[idx]?.versionLabel || deriveDocVersion(vd.name, idx, matchedViewerDocs.length, priorFile1Doc),
          blobUrl: localDocMeta[idx]?.blobUrl,
          viewerHtml: vd.viewer_html,
          extractedText: vd.extracted_text,
          s3Key: preparedDocs[idx]?.s3_key,
        }))
        : localDocMeta

      const aiMsg = {
        id: `a_${Date.now()}`,
        role: 'assistant',
        content: res.type === 'chat' ? res.message : res.impact_headline || res.summary || 'Comparison complete',
        structured: (res.type === 'comparison' || res.rejected || res.rejection_details || res.guardrail_status === 'BLOCKED' || res.guardrail_details?.blocked || res.guardrails?.status === 'BLOCKED') ? res : null,
      }

      setSessions(prev => {
        const target = prev.find(s => s.id === sessionId)
        if (!target) return prev
        const updatedMsgs = target.messages.map(m =>
          m.id === userMsg.id && resolvedViewerDocs.length > 0
            ? { ...m, docs: resolvedViewerDocs }
            : m
        )
        const finalMsgs = [...updatedMsgs, aiMsg]
        const postTitle = target.titleLocked
          ? target.title
          : _extractAiSemanticTitle(res) ||
          (target.title === 'New conversation' ? deriveTitle(text, resolvedViewerDocs) : target.title)
        const updated = {
          ...target,
          title: postTitle,
          updatedAt: Date.now(),
          messages: finalMsgs,
        }
        return [updated, ...prev.filter(s => s.id !== sessionId)]
      })
    } catch (err) {
      const errMsg = {
        id: `a_${Date.now()}`,
        role: 'assistant',
        content: `Unable to complete comparison right now: ${err.message || 'Network error'}`,
      }
      setSessions(prev => {
        const target = prev.find(s => s.id === sessionId)
        if (!target) return prev
        const updated = {
          ...target,
          updatedAt: Date.now(),
          messages: [...target.messages, errMsg],
        }
        return [updated, ...prev.filter(s => s.id !== sessionId)]
      })
    } finally {
      setIsLoading(false)
    }
  }

  const lastAiIndex = (() => {
    for (let i = activeMessages.length - 1; i >= 0; i--) {
      if (activeMessages[i].role === 'assistant') return i
    }
    return -1
  })()

  return (
    <ErrorBoundary>
      <div className="app">
        <div className="aurora" />
        <div className="grid" />

        {view === 'home' ? (
          <section id="home" className="homePage">
            <header>
              <div className="word" onClick={goHome} style={{ cursor: 'pointer' }}>ECHO</div>
              <button className="enter" type="button" onClick={openNewChat}>
                ENTER WORKSPACE ↗
              </button>
            </header>

            <main className="home">
              <div className="eyebrow">DOCUMENT COMPARATOR</div>
              <h1>
                See the change.<br />
                <span>Know the impact.</span>
              </h1>
              <p className="sub">
                Upload documents — or paste clauses below — to uncover changed deadlines, amounts, obligations, and why every difference matters.
              </p>

              <div className="promptGlow">
                <form
                  className="prompt"
                  onSubmit={e => {
                    e.preventDefault()
                    handleSend(homeInput, attachedFiles)
                  }}
                >
                  <input
                    ref={homeFileRef}
                    className="fileInput"
                    type="file"
                    multiple
                    onChange={e => {
                      handleSelectFiles(e.target.files)
                      e.target.value = ''
                    }}
                  />
                  <button
                    className="startAttach"
                    type="button"
                    aria-label="Attach Documents"
                    title="Attach Documents for comparison"
                    onClick={() => homeFileRef.current?.click()}
                  >
                    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                      <path d="m21.4 11.6-8.9 8.9a6 6 0 0 1-8.5-8.5l9.3-9.3a4 4 0 0 1 5.7 5.7l-9.3 9.3a2 2 0 0 1-2.8-2.8l8.6-8.6" />
                    </svg>
                  </button>
                  <button
                    className="bulkPinBtn"
                    type="button"
                    aria-label="Bulk Document Comparison"
                    title="Bulk Document Comparison Workspace (Upload multiple files, folders, or directory location)"
                    onClick={() => setShowBulkModal(true)}
                  >
                    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2.2">
                      <path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5" />
                    </svg>
                  </button>
                  <input
                    value={homeInput}
                    onChange={e => setHomeInput(e.target.value)}
                    placeholder="Ask ECHO or compare documents..."
                    aria-label="Start conversation"
                  />
                  <button className="send" type="submit" aria-label="Send">
                    <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                      <path d="M5 12h13" />
                      <path d="m13 7 5 5-5 5" />
                    </svg>
                  </button>
                </form>
              </div>

              {fileLimitWarning && (
                <div style={{ display: 'flex', justifyContent: 'center', width: '100%', margin: '10px auto 0' }}>
                  <div className="fileLimitAlert">
                    <span>⚠️</span>
                    <span>{fileLimitWarning}</span>
                  </div>
                </div>
              )}

              {attachedFiles.length > 0 && (
                <div style={{ display: 'flex', justifyContent: 'center', width: '100%', margin: '12px auto 0' }}>
                  <div className="attachedRow">
                    {attachedFiles.map((f, idx) => (
                      <span key={`${f.name}-${idx}`} className="attachChip">
                        <span className="attachVer">{deriveDocVersion(f.name, idx, attachedFiles.length, null)}</span>
                        <span className="attachName">{f.name}</span>
                        <button
                          type="button"
                          className="attachRemove"
                          aria-label={`Remove ${f.name}`}
                          onClick={() => removeAttachedFile(idx)}
                        >
                          ×
                        </button>
                      </span>
                    ))}
                    <button
                      type="button"
                      className="attachAddV2"
                      onClick={() => homeFileRef.current?.click()}
                    >
                      + Add Document
                    </button>
                  </div>
                </div>
              )}

              <div className="recentHead">
                <span>RECENT CONVERSATIONS</span>
              </div>

              <div className="cards">
                {sessions.length === 0 ? (
                  <div className="card emptyCard">
                    <small>READY TO COMPARE</small>
                    <b>No previous conversations yet</b>
                    <p>Attach documents or paste clauses above to analyze what changed and why it matters.</p>
                  </div>
                ) : (
                  sessions.slice(0, 3).map(sess => (
                    <button
                      key={sess.id}
                      type="button"
                      className="card"
                      onClick={() => loadSession(sess)}
                    >
                      <small>{formatTimestamp(sess.updatedAt || sess.createdAt)}</small>
                      <b>{sess.title || 'New conversation'}</b>
                      <p>{getSmartPreview(sess.messages)}</p>
                    </button>
                  ))
                )}
                {sessions.length > 3 && (
                  <button
                    type="button"
                    className="seeMoreOnly"
                    onClick={() => { setDrawerOpen(window.innerWidth <= 768); setView('chat'); }}
                  >
                    SEE MORE <span>+</span>
                  </button>
                )}
              </div>
            </main>
          </section>
        ) : (
          <section className={`chatPage${drawerOpen ? ' drawerOpen' : ''}`}>
            <div className={`scrim${drawerOpen ? ' show' : ''}`} onClick={() => setDrawerOpen(false)} />

            <div className={`layout${viewerDocs ? ' withViewer' : ''}`}>
              <EchoSidebar
                sessions={sessions}
                currentSessionId={currentId}
                onNew={openNewChat}
                onLoad={loadSession}
                onClose={() => setDrawerOpen(false)}
                isOpen={drawerOpen}
                onRename={renameSession}
                onDelete={deleteSession}
              />

              <main className="chat">
                <div className="chatHead">
                  <div className="headLeft">
                    {editingTitle ? (
                      <input
                        autoFocus
                        className="titleInput"
                        value={titleDraft}
                        maxLength={60}
                        onChange={e => setTitleDraft(e.target.value)}
                        onBlur={commitInlineTitle}
                        onKeyDown={e => {
                          if (e.key === 'Enter') commitInlineTitle()
                          if (e.key === 'Escape') setEditingTitle(false)
                        }}
                      />
                    ) : (
                      <button
                        type="button"
                        id="title"
                        className="titleEditable"
                        title="Click to rename conversation"
                        onClick={() => {
                          setTitleDraft(activeTitle)
                          setEditingTitle(true)
                        }}
                      >
                        {activeTitle}
                      </button>
                    )}
                    <small>DOCUMENT COMPARATOR · SEMANTIC IMPACT REVIEW</small>
                  </div>

                  <div className="mobileActions">
                    <button
                      className="mobileMenu"
                      type="button"
                      aria-label="Open recent conversations"
                      aria-expanded={drawerOpen}
                      onClick={() => setDrawerOpen(o => !o)}
                    >
                      <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                        <path d="M5 7h14M5 12h14M5 17h14" />
                      </svg>
                      <span className="recentTxt">RECENT</span>
                    </button>
                    <button
                      className="ghost"
                      type="button"
                      onClick={goHome}
                    >
                      <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                        <path d="m3 10 9-7 9 7" />
                        <path d="M5 9v11h14V9" />
                        <path d="M9 20v-6h6v6" />
                      </svg>
                      <span style={{ marginLeft: '7px' }}>HOME</span>
                    </button>
                  </div>
                </div>

                <div className="messages" ref={messagesRef} aria-live="polite">
                  {activeMessages.length === 0 && !isLoading && (
                    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', textAlign: 'center', color: '#849bb4', maxWidth: '520px', margin: '0 auto', padding: '24px' }}>
                      <div style={{ display: 'inline-flex', padding: '13px', borderRadius: '14px', background: 'rgba(7, 140, 255, 0.1)', border: '1px solid rgba(7, 140, 255, 0.25)', color: '#38bdf8', marginBottom: '14px' }}>
                        <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
                          <rect x="3" y="3" width="7" height="18" rx="1.5" />
                          <rect x="14" y="3" width="7" height="18" rx="1.5" />
                        </svg>
                      </div>
                      <b style={{ display: 'block', color: '#fff', fontSize: '18px' }}>Start a new version comparison with ECHO</b>
                      <p style={{ fontSize: '14.5px', lineHeight: '1.65', marginTop: '10px', marginBottom: 0 }}>
                        Attach two or more document versions — or paste clauses below — to detect added, removed, and modified terms along with semantic business impact.
                      </p>
                    </div>
                  )}

                  {activeMessages.map((msg, idx) => {
                    const isLastAi = msg.role === 'assistant' && idx === lastAiIndex
                    const isRejection = msg.structured?.rejected || msg.structured?.rejection_details || (typeof msg.content === 'string' && msg.content.includes('File Not Accepted')) || (typeof msg.structured?.message === 'string' && msg.structured.message.includes('File Not Accepted'))
                    if (msg.role === 'user') {
                      const msgKey = msg.id || idx
                      const hasUserText = Boolean(msg.content && String(msg.content).trim())
                      const isEditing = editingMsgId === msgKey
                      return (
                        <div key={msgKey} className="userMsgGroup">
                          <div className="bubble user">
                            {Array.isArray(msg.docs) && msg.docs.length > 0 && (
                              <div className="userDocs">
                                {msg.docs.map((doc, dIdx) => (
                                  <div key={`${doc.name}-${dIdx}`} className="docPill">
                                    <span className="docVerTag">{doc.versionLabel || `Doc ${dIdx + 1}`}</span>
                                    <span className="docPillName">{doc.name}</span>
                                    {doc.size && <span className="docPillSize">{doc.size}</span>}
                                    <button
                                  type="button"
                                  className="docOpenBtn"
                                  onClick={() => openDocumentsInViewer(msg.docs, dIdx)}
                                >
                                  Open ↗
                                </button>
                              </div>
                            ))}
                          </div>
                        )}

                            {isEditing ? (
                              <div
                                className="userInlineWrap"
                                style={editingSize ? { minWidth: `${editingSize.innerWidth}px`, minHeight: `${editingSize.height}px` } : undefined}
                              >
                                <div className="userInlineMirror" aria-hidden="true">{editingText + '\u200b'}</div>
                                <textarea
                                  className="userInlineTextarea"
                                  value={editingText}
                                  onFocus={e => {
                                    const len = e.currentTarget.value.length
                                    e.currentTarget.setSelectionRange(len, len)
                                  }}
                                  onChange={e => setEditingText(e.target.value)}
                                  onKeyDown={e => {
                                    if (e.key === 'Enter' && !e.shiftKey) {
                                      e.preventDefault()
                                      handleSaveEditUserText(idx, editingText)
                                    } else if (e.key === 'Escape') {
                                      setEditingMsgId(null)
                                      setEditingText('')
                                      setEditingSize(null)
                                    }
                                  }}
                                  autoFocus
                                />
                              </div>
                            ) : (
                              hasUserText && <div className="userText">{msg.content}</div>
                            )}
                          </div>
                          {hasUserText && (
                            <div className="userMsgActions">
                              {isEditing ? (
                                <>
                                  <button
                                    type="button"
                                    className="userInlineCancelBtn"
                                    onClick={() => {
                                      setEditingMsgId(null)
                                      setEditingText('')
                                      setEditingSize(null)
                                    }}
                                  >
                                    Cancel
                                  </button>
                                  <button
                                    type="button"
                                    className="userInlineSaveBtn"
                                    disabled={!editingText.trim()}
                                    onClick={() => handleSaveEditUserText(idx, editingText)}
                                  >
                                    Send
                                  </button>
                                </>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    className={`userMsgActionBtn${copiedMsgId === msgKey ? ' copied' : ''}`}
                                    onClick={() => handleCopyUserText(msgKey, msg.content)}
                                    title={copiedMsgId === msgKey ? 'Copied' : 'Copy'}
                                    aria-label="Copy"
                                  >
                                    {copiedMsgId === msgKey ? (
                                      <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <polyline points="20 6 9 17 4 12" />
                                      </svg>
                                    ) : (
                                      <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                        <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                                        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                                      </svg>
                                    )}
                                  </button>
                                  <button
                                    type="button"
                                    className="userMsgActionBtn"
                                    onClick={e => handleStartEditUserText(msgKey, msg.content, e)}
                                    title="Edit"
                                    aria-label="Edit"
                                  >
                                    <svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                                      <path d="M12 20h9" />
                                      <path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" />
                                    </svg>
                                  </button>
                                </>
                              )}
                            </div>
                          )}
                        </div>
                      )
                    }
                    return (
                      <div
                        key={msg.id || idx}
                        ref={isLastAi ? lastAiRef : null}
                        className={`bubble ${isRejection ? 'ai rejectionBubble' : 'ai'}`}
                      >
                        {msg.structured ? (
                          <EchoResultCard data={msg.structured} guardrails={msg.structured?.guardrails || msg.guardrails} />
                        ) : (
                          <div className="chatProse">
                            {String(msg.content || '')
                              .split('\n\n')
                              .filter(Boolean)
                              .map((para, pIdx) => (
                                <p key={pIdx}>{formatInlineBold(para)}</p>
                              ))}
                          </div>
                        )}
                      </div>
                    )
                  })}

                  {isLoading && (
                    <div className="thinking">
                      <span className="thinkName">ECHO</span>
                      <span className="bars">
                        <i /><i /><i /><i />
                      </span>
                    </div>
                  )}
                </div>

                <div className="composerArea">
                  {fileLimitWarning && (
                    <div style={{ display: 'flex', justifyContent: 'center', width: '100%', margin: '0 auto 8px' }}>
                      <div className="fileLimitAlert">
                        <span>⚠️</span>
                        <span>{fileLimitWarning}</span>
                      </div>
                    </div>
                  )}

                  {attachedFiles.length > 0 && (
                    <div style={{ display: 'flex', justifyContent: 'center', width: '100%', margin: '0 auto 10px' }}>
                      <div className="attachedRow composerAttached">
                        {attachedFiles.map((f, idx) => (
                          <span key={`${f.name}-${idx}`} className="attachChip">
                            <span className="attachVer">{deriveDocVersion(f.name, idx, attachedFiles.length, null)}</span>
                            <span className="attachName">{f.name}</span>
                            <button
                              type="button"
                              className="attachRemove"
                              aria-label={`Remove ${f.name}`}
                              onClick={() => removeAttachedFile(idx)}
                            >
                              ×
                            </button>
                          </span>
                        ))}
                        <button
                          type="button"
                          className="attachAddV2"
                          onClick={() => chatFileRef.current?.click()}
                        >
                          + Add Document
                        </button>
                      </div>
                    </div>
                  )}

                  <div className="composer">
                    <form
                      onSubmit={e => {
                        e.preventDefault()
                        handleSend(chatInput, attachedFiles)
                      }}
                    >
                      <input
                        ref={chatFileRef}
                        className="fileInput"
                        type="file"
                        multiple
                        onChange={e => {
                          handleSelectFiles(e.target.files)
                          e.target.value = ''
                        }}
                      />
                      <button
                        className="plus"
                        type="button"
                        aria-label="Attach Documents"
                        title="Attach Documents"
                        onClick={() => chatFileRef.current?.click()}
                      >
                        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                          <path d="m21.4 11.6-8.9 8.9a6 6 0 0 1-8.5-8.5l9.3-9.3a4 4 0 0 1 5.7 5.7l-9.3 9.3a2 2 0 0 1-2.8-2.8l8.6-8.6" />
                        </svg>
                      </button>
                      <button
                        className="bulkPinBtn"
                        type="button"
                        aria-label="Bulk Document Comparison"
                        title="Bulk Document Comparison Workspace (Upload multiple files, folders, or directory location)"
                        onClick={() => setShowBulkModal(true)}
                      >
                        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2.2">
                          <path d="M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5" />
                        </svg>
                      </button>
                      <input
                        ref={chatInputRef}
                        value={chatInput}
                        onChange={e => setChatInput(e.target.value)}
                        placeholder="Ask ECHO or compare documents..."
                        maxLength={4000}
                        autoComplete="off"
                        aria-label="Message"
                      />
                      <button className="chatSend" type="submit" disabled={isLoading} aria-label="Send">
                        <svg className="icon" viewBox="0 0 24 24" aria-hidden="true">
                          <path d="M5 12h13" />
                          <path d="m13 7 5 5-5 5" />
                        </svg>
                      </button>
                    </form>
                  </div>

                  <div className="fine">ECHO · SEMANTIC DOCUMENT COMPARATOR · BEDROCK AI</div>
                </div>
              </main>

              {viewerDocs && (
                <DocumentViewer
                  docs={viewerDocs}
                  activeIndex={viewerIdx}
                  onSelectIndex={setViewerIdx}
                  onClose={() => setViewerDocs(null)}
                />
              )}
            </div>
          </section>
        )}

        {/* BULK DOCUMENT COMPARISON MODAL WORKSPACE */}
        {showBulkModal && (
          <div className="srtModalBackdrop" onClick={() => setShowBulkModal(false)}>
            <div className="srtModalCard bulkModalCard" onClick={e => e.stopPropagation()}>
              <BulkComparisonWorkspace
                onClose={() => setShowBulkModal(false)}
                onRunComparison={({ files, title, instruction }) => {
                  if (title) setDraftTitle(title)
                  handleSend(instruction || 'Run bulk comparison across staged documents', files)
                }}
              />
            </div>
          </div>
        )}
      </div>
    </ErrorBoundary>
  )
}

