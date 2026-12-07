import base64
import json
import os
import re
import uuid
import boto3
from botocore.config import Config
from urllib.parse import unquote

from services import document_service, echo_service, file_validation, viewer_service

REGION = os.environ.get('AWS_DEFAULT_REGION', 'us-east-1')
S3_BUCKET = os.environ.get('ECHO_DOCS_BUCKET') or os.environ.get('S3_BUCKET_NAME') or ''

s3_client = boto3.client(
    's3',
    region_name=REGION,
    endpoint_url=f'https://s3.{REGION}.amazonaws.com',
    config=Config(signature_version='s3v4', s3={'addressing_style': 'virtual'}),
)

CORS_HEADERS = {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': '*',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
}


import uuid as _uuid

_CURRENT_TRACE_ID = ''


def _init_request_trace(event: dict, context) -> str:
    global _CURRENT_TRACE_ID
    from datetime import datetime, timezone
    hdrs = {str(k).lower(): str(v) for k, v in ((event or {}).get('headers') or {}).items()}
    incoming = (hdrs.get('x-trace-id') or '').strip()
    aws_id = str(getattr(context, 'aws_request_id', '') or '').strip().replace('-', '')
    suffix = (aws_id[:6] if aws_id else _uuid.uuid4().hex[:6]).upper()
    _CURRENT_TRACE_ID = incoming or f"ECH-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{suffix}"
    return _CURRENT_TRACE_ID


def _json_response(status_code: int, payload: dict) -> dict:
    body_obj = dict(payload) if isinstance(payload, dict) else payload
    trace_id = (body_obj.get('trace_id') if isinstance(body_obj, dict) else None) or _CURRENT_TRACE_ID or _uuid.uuid4().hex[:12].upper()
    if isinstance(body_obj, dict) and not body_obj.get('trace_id'):
        body_obj['trace_id'] = trace_id
    print(f"[TRACE] trace_id={trace_id} status={status_code}")
    return {
        'statusCode': status_code,
        'headers': {
            **CORS_HEADERS,
            'Access-Control-Expose-Headers': 'X-Trace-Id',
            'X-Trace-Id': str(trace_id),
            'Content-Type': 'application/json',
        },
        'body': json.dumps(body_obj),
    }


def _read_s3_bytes(key: str) -> bytes:
    if not S3_BUCKET or not key:
        raise ValueError('S3 storage is not configured')
    obj = s3_client.get_object(Bucket=S3_BUCKET, Key=key)
    return obj['Body'].read()


class FileRejectedError(Exception):
    def __init__(self, rejection: dict):
        self.rejection = rejection
        super().__init__(rejection.get('message', 'File not accepted'))


import hashlib

def _resolve_documents(body: dict) -> list:
    items = list(body.get('documents') or [])
    if not items and (body.get('file_name') or 'file_content_base64' in body or body.get('s3_key')):
        items.append({
            'name': body.get('file_name') or 'document.txt',
            'content_base64': body.get('file_content_base64'),
            's3_key': body.get('s3_key'),
            'version_label': 'Doc 1',
        })

    if len(items) > 25:
        msg = (
            f"File Not Accepted — Upload Limit Exceeded\n\n"
            f"• Limit: Maximum 25 documents per comparison session\n"
            f"• Uploaded: {len(items)} documents selected\n"
            f"• Reason for Rejection: The comparison session allows up to 25 documents simultaneously to guarantee high-accuracy multi-document analysis.\n"
            f"• How to Fix & Re-upload: Please select up to 25 documents to compare at a time."
        )
        raise FileRejectedError({
            'rejected': True,
            'reason_code': 'FILE_COUNT_LIMIT_EXCEEDED',
            'title': 'Document Count Limit Exceeded',
            'filename': f'{len(items)} documents selected',
            'detected_type': 'Batch collection',
            'size_bytes': 0,
            'reason': f'Maximum limit is 25 documents per comparison session. You selected {len(items)} files.',
            'reason_label': 'Upload Limit Exceeded',
            'technical_detail': f'Session received {len(items)} documents. Maximum supported limit is 25 files.',
            'how_to_fix': 'Please select up to 25 documents to compare at a time.',
            'message': msg,
        })

    resolved = []
    # Support bulk collections of up to 25 documents in a single comparison session
    for idx, doc in enumerate(items[:25]):
        if not isinstance(doc, dict):
            continue
        name = doc.get('name') or f'document_{idx + 1}.txt'
        ver = doc.get('version_label')
        if not ver or ver in ('File 1', 'File 2', '2 file', 'Document 1', 'Document 2'):
            m_v = re.search(r'\b(?:v(?:er(?:sion)?)?|rev(?:ision)?)[._-]?(\d+(?:\.\d+)?)\b', name, re.I)
            if m_v:
                ver = f"v{m_v.group(1)}"
            else:
                ver = f"Doc {idx + 1}"

        text = ''
        file_size = 0
        sha_hash = ''
        if doc.get('extracted_text'):
            text = str(doc['extracted_text'])[:45000]
            sha_hash = hashlib.sha256(text.encode('utf-8', errors='ignore')).hexdigest()
            file_size = len(text)
        else:
            raw_bytes = b''
            has_upload = ('content_base64' in doc) or bool(doc.get('s3_key'))
            if doc.get('content_base64'):
                payload = str(doc['content_base64']).split(',', 1)[-1]
                raw_bytes = base64.b64decode(payload)
            elif doc.get('s3_key'):
                raw_bytes = _read_s3_bytes(doc['s3_key'])
            if not has_upload and not raw_bytes:
                continue
            file_size = len(raw_bytes)
            sha_hash = hashlib.sha256(raw_bytes).hexdigest()
            pre_rej = file_validation.validate_file_pre_extract(name, raw_bytes)
            if pre_rej:
                raise FileRejectedError(pre_rej)
            text = document_service.extract_document_text(raw_bytes, name)
            post_rej = file_validation.validate_file_post_extract(name, raw_bytes, text)
            if post_rej:
                raise FileRejectedError(post_rej)
        resolved.append({
            'name': name,
            'version_label': ver,
            'text': text,
            'file_size': file_size,
            'sha256': sha_hash,
            'word_count': len(re.findall(r'\b\w+\b', text)),
            'viewer_html': viewer_service.build_viewer_html(name, text, ver),
        })
    return resolved


try:
    from services.enterprise_security import enforce_payload_and_ip_guard, install_bedrock_guardrail_hook
    install_bedrock_guardrail_hook()
except Exception:
    enforce_payload_and_ip_guard = None


def lambda_handler(event, context):
    _init_request_trace(event, context)
    method = (
        event.get('requestContext', {}).get('http', {}).get('method')
        or event.get('httpMethod')
        or 'GET'
    ).upper()

    raw_path = (
        event.get('requestContext', {}).get('http', {}).get('path')
        or event.get('rawPath')
        or event.get('path')
        or '/'
    )

    if method == 'OPTIONS':
        return {'statusCode': 200, 'headers': CORS_HEADERS, 'body': ''}

    if method == 'POST' and enforce_payload_and_ip_guard is not None:
        _src_ip = (event.get('requestContext') or {}).get('http', {}).get('sourceIp') or 'unknown'
        _raw_len = len(event.get('body') or '')
        _hdrs = {str(k).lower(): str(v).lower() for k, v in (event.get('headers') or {}).items()}
        _raw_body = event.get('body') or ''
        _is_file_req = (
            'multipart/form-data' in _hdrs.get('content-type', '')
            or bool(event.get('isBase64Encoded'))
            or any(k in _raw_body for k in ('"file_content_base64"', '"file_content_b64"', '"image_b64"', '"file_b64"', '"files"', '"documents"', '"content_base64"', '"extracted_text"', '"s3_key"', '"data:image/', '"content_b64"', '"file_name"', '"file"'))
        )
        _max_chars = 25_000_000 if _is_file_req else 60_000
        _ip_guard_rej = enforce_payload_and_ip_guard(_src_ip, _raw_len, max_chars=_max_chars)
        if _ip_guard_rej:
            return _json_response(_ip_guard_rej.get('status_code', 429), {
                'type': 'chat',
                'rejected': True,
                'message': _ip_guard_rej['message'],
                'guardrails': {'status': 'BLOCKED', 'triggered_rule': _ip_guard_rej['reason']},
            })

    if method == 'GET' and raw_path in ('/api/health', '/health'):
        return _json_response(200, {'status': 'healthy', 'service': 'ECHO DOCUMENT COMPARATOR'})

    if method == 'GET' and raw_path == '/api/view-document':
        qs = event.get('queryStringParameters') or {}
        s3_key = unquote(qs.get('s3_key', ''))
        file_name = qs.get('file_name') or (s3_key.split('/')[-1] if s3_key else 'document.txt')
        version_label = qs.get('version_label') or 'DOCUMENT SOURCE'
        try:
            raw = _read_s3_bytes(s3_key)
            text = document_service.extract_document_text(raw, file_name)
            return _json_response(200, {
                'file_name': file_name,
                'extracted_text': text,
                'viewer_html': viewer_service.build_viewer_html(file_name, text, version_label),
            })
        except Exception as exc:
            return _json_response(400, {'detail': str(exc)})

    body = {}
    raw_body = event.get('body') or ''
    if raw_body:
        if event.get('isBase64Encoded'):
            raw_body = base64.b64decode(raw_body).decode('utf-8', errors='replace')
        try:
            body = json.loads(raw_body)
        except Exception:
            body = {}

    if method == 'POST' and raw_path == '/api/get-upload-url':
        if not S3_BUCKET:
            return _json_response(500, {'detail': 'Upload bucket not configured'})
        file_name = body.get('file_name') or 'document.txt'
        content_type = body.get('content_type') or 'application/octet-stream'
        safe_name = re.sub(r'[^A-Za-z0-9._-]', '_', file_name)
        key = f'uploads/{uuid.uuid4().hex}_{safe_name}'
        upload_url = s3_client.generate_presigned_url(
            'put_object',
            Params={'Bucket': S3_BUCKET, 'Key': key, 'ContentType': content_type},
            ExpiresIn=300,
        )
        return _json_response(200, {'upload_url': upload_url, 's3_key': key, 'file_name': safe_name})

    if method == 'POST' and raw_path in ('/api/compare', '/api/chat', '/api/analyze', '/api/message'):
        try:
            try:
                resolved_docs = _resolve_documents(body)
            except FileRejectedError as rej_exc:
                rej = rej_exc.rejection
                return _json_response(200, {
                    'type': 'chat',
                    'message': rej.get('message') or rej.get('reason') or 'File rejected',
                    'rejected': True,
                    'rejection_details': rej,
                })
            result = echo_service.compare_or_chat(
                user_message=body.get('message') or '',
                history=body.get('history') or [],
                documents=resolved_docs,
            )
            if resolved_docs:
                result['viewer_documents'] = [
                    {
                        'name': d['name'],
                        'version_label': d['version_label'],
                        'extracted_text': d['text'][:15000],
                        'viewer_html': d['viewer_html'],
                    }
                    for d in resolved_docs
                ]
                result['file_name'] = resolved_docs[-1]['name']
                result['extracted_text'] = resolved_docs[-1]['text'][:15000]
                result['viewer_html'] = resolved_docs[-1]['viewer_html']
            return _json_response(200, result)
        except Exception as exc:
            return _json_response(500, {'detail': str(exc)})

    return _json_response(404, {'detail': f'Route not found: {method} {raw_path}'})
