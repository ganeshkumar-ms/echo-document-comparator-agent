import React from 'react'

function _safeExtractSummary(data) {
  if (!data) return ''
  if (typeof data === 'string') return data
  if (typeof data !== 'object') return String(data)
  const candidates = [
    data.message,
    data.summary,
    data.coach_summary,
    data.executive_summary,
    data.model_readiness?.summary,
    data.migration_readiness?.summary,
    data.adaptation_readiness?.summary,
    data.publication_readiness?.summary,
    data.rejection_details?.reason,
  ]
  for (const c of candidates) {
    if (typeof c === 'string' && c.trim()) return c.trim()
  }
  return ''
}

export class ResultErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, errorMsg: '' }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, errorMsg: error?.message || 'Unexpected rendering error' }
  }

  componentDidCatch(error, info) {
    console.error('[ResultErrorBoundary]', error, info)
  }

  render() {
    if (this.state.hasError) {
      const fallbackText = _safeExtractSummary(this.props.data)
      return (
        <div
          style={{
            border: '1px solid rgba(56, 189, 248, 0.35)',
            background: 'rgba(15, 23, 42, 0.9)',
            borderRadius: '14px',
            padding: '16px 18px',
            color: '#e2e8f0',
            display: 'flex',
            flexDirection: 'column',
            gap: '10px',
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
            <strong style={{ color: '#7dd3fc', fontSize: '13.5px' }}>
              Response Rendered in Safe Fallback Mode
            </strong>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, errorMsg: '' })}
              style={{
                background: 'rgba(56, 189, 248, 0.16)',
                color: '#bae6fd',
                border: '1px solid rgba(56, 189, 248, 0.4)',
                borderRadius: '8px',
                padding: '4px 10px',
                fontSize: '11.5px',
                cursor: 'pointer',
              }}
            >
              Retry Card
            </button>
          </div>
          {fallbackText ? (
            <div style={{ fontSize: '13px', lineHeight: 1.6, whiteSpace: 'pre-wrap' }}>{fallbackText}</div>
          ) : (
            <div style={{ fontSize: '12.5px', color: '#94a3b8' }}>
              A structured section could not be displayed ({this.state.errorMsg}). Your session is intact — you can continue chatting or upload another file.
            </div>
          )}
        </div>
      )
    }
    return this.props.children
  }
}

export class AppErrorBoundary extends React.Component {
  constructor(props) {
    super(props)
    this.state = { hasError: false, errorMsg: '' }
  }

  static getDerivedStateFromError(error) {
    return { hasError: true, errorMsg: error?.message || 'Unexpected application error' }
  }

  componentDidCatch(error, info) {
    console.error('[AppErrorBoundary]', error, info)
  }

  render() {
    if (this.state.hasError) {
      return (
        <div
          style={{
            minHeight: '100vh',
            background: '#020b16',
            color: '#e2e8f0',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            padding: '24px',
            fontFamily: 'system-ui, -apple-system, Segoe UI, sans-serif',
          }}
        >
          <div
            style={{
              maxWidth: '520px',
              width: '100%',
              background: 'rgba(15, 23, 42, 0.92)',
              border: '1px solid rgba(56, 189, 248, 0.35)',
              borderRadius: '16px',
              padding: '24px',
              display: 'flex',
              flexDirection: 'column',
              gap: '14px',
            }}
          >
            <h2 style={{ margin: 0, fontSize: '18px', color: '#f8fafc' }}>
              Recovered From Display Error
            </h2>
            <p style={{ margin: 0, fontSize: '13.5px', lineHeight: 1.6, color: '#cbd5e1' }}>
              Something unexpected occurred while rendering this view ({this.state.errorMsg}). Your workspace was protected from crashing.
            </p>
            <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap' }}>
              <button
                type="button"
                onClick={() => this.setState({ hasError: false, errorMsg: '' })}
                style={{
                  background: '#0ea5e9',
                  color: '#020b16',
                  border: 'none',
                  borderRadius: '8px',
                  padding: '8px 14px',
                  fontWeight: 700,
                  fontSize: '13px',
                  cursor: 'pointer',
                }}
              >
                Retry View
              </button>
              <button
                type="button"
                onClick={() => window.location.reload()}
                style={{
                  background: 'rgba(148, 163, 184, 0.16)',
                  color: '#e2e8f0',
                  border: '1px solid rgba(148, 163, 184, 0.35)',
                  borderRadius: '8px',
                  padding: '8px 14px',
                  fontWeight: 600,
                  fontSize: '13px',
                  cursor: 'pointer',
                }}
              >
                Reload Page
              </button>
            </div>
          </div>
        </div>
      )
    }
    return this.props.children
  }
}

export default AppErrorBoundary
