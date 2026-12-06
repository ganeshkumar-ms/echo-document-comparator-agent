"""Shared input understanding, misspelling normalization, and ambiguity clarification for all 11 agents.

Runs AFTER security guardrails pass. Never mutates or bypasses guardrail checks.
"""

from __future__ import annotations

import difflib
import re
from typing import Any

# Common chat shorthand / frequent typos mapped to canonical words (for intent classification only)
SHORTHAND_MAP: dict[str, str] = {
    'wht': 'what',
    'whst': 'what',
    'waht': 'what',
    'wat': 'what',
    'whats': 'what is',
    "what's": 'what is',
    'hw': 'how',
    'hwo': 'how',
    'shw': 'show',
    'shwo': 'show',
    'pls': 'please',
    'plz': 'please',
    'plse': 'please',
    'thx': 'thanks',
    'thnx': 'thanks',
    'tnx': 'thanks',
    'ty': 'thanks',
    'u': 'you',
    'ur': 'your',
    'r': 'are',
    'msg': 'message',
    'doc': 'document',
    'docs': 'documents',
    'stmt': 'statement',
    'bal': 'balance',
    'num': 'number',
    'no': 'number',
    'acct': 'account',
    'acc': 'account',
    'info': 'information',
    'expln': 'explain',
    'explian': 'explain',
    'sumarize': 'summarize',
    'summrize': 'summarize',
    'summarze': 'summarize',
    'redsign': 'redesign',
    'redesgn': 'redesign',
    'rewordd': 'reword',
    'simplfy': 'simplify',
    'simpliy': 'simplify',
    'empathtic': 'empathetic',
    'empahty': 'empathy',
    'forml': 'formal',
    'profssional': 'professional',
    'audt': 'audit',
    'complnce': 'compliance',
    'complianc': 'compliance',
    'taxnomy': 'taxonomy',
    'classfy': 'classify',
    'clsify': 'classify',
    'migrte': 'migrate',
    'compar': 'compare',
    'revw': 'review',
    'hlep': 'help',
    'hepl': 'help',
    'balnce': 'balance',
    'numbr': 'number',
    'overdu': 'overdue',
    'statemnt': 'statement',
    'statmnt': 'statement',
    'dat': 'date',
    'custmr': 'customer',
    'amt': 'amount',
    'amnt': 'amount',
    'chck': 'check',
    'chek': 'check',
    'fnd': 'find',
    'tel': 'tell',
    'giv': 'give',
    'gve': 'give',
    'mak': 'make',
    'mke': 'make',
    'chng': 'change',
    'chnge': 'change',
    'updte': 'update',
    'convrt': 'convert',
    'trnslate': 'translate',
    'accessiblity': 'accessibility',
    'acessibility': 'accessibility',
}

# Vocabulary for fuzzy misspelling correction (difflib)
KNOWN_VOCAB: tuple[str, ...] = (
    # Question / lookup words
    'what', 'which', 'who', 'whose', 'where', 'when', 'why', 'how',
    'show', 'tell', 'explain', 'list', 'summarize', 'summary', 'find', 'check',
    'give', 'display', 'read', 'extract', 'verify', 'confirm', 'clarify',
    'does', 'could', 'would', 'should', 'there', 'about', 'mean', 'meaning',
    # Action / transformation words
    'rewrite', 'redesign', 'rephrase', 'reword', 'simplify', 'tone', 'formal',
    'empathetic', 'empathy', 'warm', 'softer', 'gentle', 'gentler', 'friendly',
    'polite', 'respectful', 'conversational', 'concise', 'shorter', 'brief',
    'professional', 'corporate', 'make', 'want', 'change', 'refine', 'convert',
    'format', 'translate', 'adapt', 'migrate', 'classify', 'categorize', 'tag',
    'audit', 'review', 'compare', 'model', 'analyze', 'analyse', 'inspect',
    'export', 'download', 'update', 'reclassify', 'retag', 'accessibility',
    # Domain / document terms
    'document', 'statement', 'account', 'balance', 'opening', 'closing',
    'credit', 'debit', 'card', 'number', 'masked', 'redacted', 'overdue',
    'payment', 'notice', 'date', 'customer', 'amount', 'total', 'transaction',
    'transactions', 'compliance', 'taxonomy', 'metadata', 'schema', 'content',
    'channel', 'email', 'sms', 'push', 'whatsapp', 'html', 'json', 'yaml',
    'help', 'hello', 'thanks', 'please',
)

# Short domain acronyms & valid short words that must NEVER be flagged as gibberish
VALID_SHORT_TOKENS: set[str] = {
    'hi', 'ok', 'no', 'yes', 'cvv', 'pan', 'ssn', 'tin', 'ein', 'kyc', 'aml',
    'upi', 'emi', 'apr', 'apy', 'atm', 'pin', 'otp', 'ifsc', 'iban', 'swift',
    'pdf', 'csv', 'txt', 'xml', 'sql', 'url', 'uri', 'api', 'sdk', 'cli',
    'cms', 'crm', 'erp', 'seo', 'roi', 'kpi', 'sla', 'faq', 'tos', 'pii',
    'pci', 'dss', 'wcag', 'aria', 'html', 'json', 'yaml', 'xslt', 'http',
    'https', 'docx', 'xlsx', 'pptx', 'jwt', 'due', 'fee', 'tax', 'gst', 'vat',
    'id', 'dob', 'age', 'all', 'any', 'new', 'old', 'get', 'set', 'fix', 'run',
}

KEYBOARD_MASH_SUBSTRINGS: tuple[str, ...] = (
    'asdf', 'qwer', 'zxcv', 'hjkl', 'uiop', 'dfgh', 'cvbn', 'fghj', 'wert',
    'sdfg', 'xcvb', 'bnm', 'qaz', 'wsx', 'edc', 'rfv',
)

ACTION_INTENT_RE = re.compile(
    r'\b(?:'
    r'rewrite|redesign|rephrase|reword|simplify|tone|tune|formal|corporate|'
    r'professional|empathetic|empathy|warm|softer|soften|gentle|gentler|kind|'
    r'compassionate|reassuring|supportive|polite|respectful|friendly|friendlier|'
    r'conversational|concise|shorter|brief|clearer|plain\s+english|make\s+it|'
    r'want\s+it|change\s+the|less\s+harsh|not\s+harsh|too\s+harsh|refine|'
    r'convert|format|translate|adapt|migrate|reclassify|retag|re-audit|export|'
    r'proceed|go\s+ahead|continue|keep\s+(?:it|same|as\s+is)|do\s+it|retry|try\s+again|re-?run|resend'
    r')\b',
    re.IGNORECASE,
)

QUESTION_LEAD_RE = re.compile(
    r'^(?:what|which|who|whose|where|when|why|how|is|are|can|could|does|do|did|'
    r'will|would|should|explain|tell|list|summarize|find|check|show|give|verify|confirm)\b',
    re.IGNORECASE,
)

QUESTION_ANYWHERE_RE = re.compile(
    r'\b(?:what|which|who|whose|where|when|why|how|explain|tell\s+me|show|give\s+me|find|check|summarize|list)\b',
    re.IGNORECASE,
)

GREETING_RE = re.compile(
    r'^(?:hi+|hello+|hey+|hlo|hola|good\s+(?:morning|afternoon|evening)|'
    r'ok|okay|thanks|thank\s+you|bye|goodbye)[\s!.,?]*$',
    re.IGNORECASE,
)

META_HELP_RE = re.compile(
    r'\b(?:what\s+(?:can|do)\s+you\s+do|who\s+are\s+you|how\s+do\s+(?:you|i)\s+(?:use|work)|'
    r'your\s+capabilities|help\s+me\s+get\s+started|^help$)\b',
    re.IGNORECASE,
)

DOCUMENT_FIELD_TOKENS: set[str] = {
    'cvv', 'pan', 'ssn', 'pin', 'otp', 'iban', 'ifsc', 'swift', 'card',
    'balance', 'opening', 'closing', 'credit', 'credits', 'debit', 'debits',
    'amount', 'total', 'due', 'overdue', 'date', 'notice', 'customer', 'name',
    'account', 'number', 'statement', 'fee', 'fees', 'rate', 'apr', 'interest',
    'penalty', 'limit', 'minimum', 'payment', 'address', 'email', 'phone',
    'transaction', 'transactions', 'summary', 'page', 'section', 'clause',
    'disclosure', 'score', 'severity', 'issue', 'issues', 'violation', 'violations',
    'tag', 'tags', 'category', 'taxonomy', 'entity', 'entities', 'diff', 'difference',
}

AGENT_DESCRIPTIONS: dict[str, dict[str, str]] = {
    'claria': {
        'name': 'CLARIA',
        'action': 'analyze, simplify, or answer questions about a customer communication',
        'example': "attach or paste the document you want me to work on, or ask a question",
    },
    'adapta': {
        'name': 'ADAPTA',
        'action': 'adapt a message or document across channels (Email, SMS, Push, WhatsApp, Web)',
        'example': "attach or paste the message you want adapted",
    },
    'ally': {
        'name': 'ALLY',
        'action': 'audit a web URL or HTML/JS/CSS code for WCAG accessibility issues',
        'example': "share a URL (https://...) or paste HTML, JSX, JS, or CSS code (or attach a .html/.js/.css file)",
    },
    'bridge': {
        'name': 'BRIDGE',
        'action': 'migrate structured CMS content (HTML, Markdown, JSON, XML, or documents)',
        'example': "attach a file or paste the structured content you want migrated along with your target CMS",
    },
    'echo': {
        'name': 'ECHO',
        'action': 'compare two documents or versions for differences',
        'example': "upload two documents (or paste two versions) to compare",
    },
    'glance': {
        'name': 'GLANCE',
        'action': 'analyze uploaded financial statements (bank, card, loan, or ledger statements)',
        'example': "attach a statement file (PDF, CSV, XLSX, TXT)",
    },
    'grid': {
        'name': 'GRID',
        'action': 'design a structured content model or schema from your content',
        'example': "attach a sample document or describe the content types and fields you want modeled",
    },
    'index': {
        'name': 'INDEX',
        'action': 'extract metadata and enterprise/SEO tags from uploaded documents',
        'example': "attach a document (PDF, DOCX, TXT, MD, HTML)",
    },
    'lens': {
        'name': 'LENS',
        'action': 'review uploaded drafts, SOPs, contracts, or communications for compliance and quality',
        'example': "attach a document (PDF, DOCX, TXT)",
    },
    'sortia': {
        'name': 'SORTIA',
        'action': 'classify uploaded documents into enterprise categories and retention tiers',
        'example': "attach a document (or ZIP archive)",
    },
    'taxora': {
        'name': 'TAXORA',
        'action': 'classify uploaded documents into your enterprise taxonomy and topic hierarchy',
        'example': "attach a document",
    },
}


_URL_RE = re.compile(r'(?:https?://|www\.)[^\s<>"{}|\\^`\[\]]+', re.IGNORECASE)
_HTML_JSX_RE = re.compile(
    r'<!doctype\s+html|<[a-z][a-z0-9-]*(?:\s+[^>]*)?>|</[a-z][a-z0-9-]*>|'
    r'\b(?:aria-[a-z-]+|tabindex|role|classname|htmlfor)\s*=',
    re.IGNORECASE,
)
_JS_CSS_RE = re.compile(
    r'(?:\b(?:const|let|var|function|import|export|return|document|window|addEventListener|querySelector)\b|'
    r'=>|;\s*$|\{\s*[a-z-]+\s*:\s*[^;{}]+;\s*\})',
    re.IGNORECASE | re.MULTILINE,
)
_FINANCIAL_RE = re.compile(
    r'(?:[$₹€£¥]\s*\d|\b(?:rs\.?|inr|usd|eur|gbp)\s*\d|\b\d{1,3}(?:,\d{3})*(?:\.\d{2})\b|'
    r'\b(?:balance|opening\s+balance|closing\s+balance|credit|debit|statement|transaction|invoice|ledger|emi|apr|overdue|payment\s+due)\b)',
    re.IGNORECASE,
)
_STRUCTURED_CONTENT_RE = re.compile(
    r'(?:<!doctype|<[a-z][a-z0-9-]*[\s>]|^\s*\{[\s\S]*"[^"]+"\s*:|^\s*#{1,6}\s+\w)',
    re.IGNORECASE | re.MULTILINE,
)


CONVERSATIONAL_CHAT_RE = re.compile(
    r'^(?:i\s+am|i\'m|im|we\s+are|thank|thanks|please\s+help|nice\s+to|good\s+|'
    r'can\s+you|could\s+you|would\s+you|will\s+you|tell\s+me|explain|help\s+me|'
    r'sorry|got\s+it|sounds\s+good|great|awesome|cool|understood|okay|ok\b)',
    re.IGNORECASE,
)


def _is_conversational_chat(raw: str, norm: str) -> bool:
    tokens = re.findall(r'[a-z]+', norm)
    if not tokens:
        return False
    if raw.endswith('?') or QUESTION_LEAD_RE.match(norm):
        return True
    if len(tokens) >= 2 and QUESTION_ANYWHERE_RE.search(norm):
        return True
    if len(tokens) <= 15 and CONVERSATIONAL_CHAT_RE.match(norm):
        return True
    return False


def _check_domain_input_fit(raw: str, norm: str, agent_id: str) -> str | None:
    """Validate that non-file text matches the agent's domain; return a clarification message if not."""
    aid = (agent_id or 'claria').lower()
    meta = AGENT_DESCRIPTIONS.get(aid, AGENT_DESCRIPTIONS['claria'])
    words = re.findall(r"[A-Za-z0-9']+", raw)
    word_count = len(words)

    if aid == 'ally':
        has_url = bool(_URL_RE.search(raw))
        has_code = bool(_HTML_JSX_RE.search(raw) or _JS_CSS_RE.search(raw))
        if has_url or has_code:
            return None
        return (
            "ALLY only audits web URLs (https://...) or HTML/JS/CSS UI code. "
            "Please share a link, paste an HTML/JS/CSS snippet, or attach a web file (.html, .js, .jsx, .ts, .tsx, .css)."
        )

    if aid == 'echo':
        return "ECHO compares two uploaded documents. Please upload two files to run a comparison."

    if aid == 'glance':
        return "GLANCE only analyzes uploaded financial statement files. Please attach a statement (PDF, CSV, XLSX, TXT) to analyze."

    if aid == 'index':
        return "INDEX only extracts metadata and tags from uploaded files. Please attach a document (PDF, DOCX, TXT, MD, HTML) to tag."

    if aid == 'lens':
        return "LENS only reviews uploaded documents. Please attach a file (PDF, DOCX, TXT) to run the 10-dimension governance audit."

    if aid == 'sortia':
        return "SORTIA only classifies uploaded documents or ZIP archives. Please attach a file to classify."

    if aid == 'taxora':
        return "TAXORA only classifies uploaded documents into your taxonomy. Please attach a file to classify."

    if aid == 'bridge':
        if _STRUCTURED_CONTENT_RE.search(raw):
            return None
        return "BRIDGE migrates uploaded CMS files or structured markup (HTML, JSON, XML, Markdown). Please attach a file or paste structured markup."

    if aid == 'claria':
        if word_count >= 10:
            return None
        return f"I'd be happy to help {meta['action']}. Could you {meta['example']}?"

    if aid in ('adapta', 'grid'):
        if word_count >= 8:
            return None
        return f"I'd be happy to help {meta['action']}. Could you {meta['example']}?"

    return None


def normalize_input(text: str) -> dict[str, Any]:
    """Normalize shorthand and common misspellings for intent detection."""
    raw = (text or '').strip()
    if not raw:
        return {'original': '', 'normalized': '', 'corrections': {}}

    corrections: dict[str, str] = {}
    out_tokens: list[str] = []

    for tok in re.findall(r"[A-Za-z0-9']+|[^\w\s]", raw):
        low = tok.lower()
        if not re.match(r"^[a-z']+$", low):
            out_tokens.append(low)
            continue
        if low in SHORTHAND_MAP:
            rep = SHORTHAND_MAP[low]
            corrections[tok] = rep
            out_tokens.append(rep)
        elif low in VALID_SHORT_TOKENS or low in KNOWN_VOCAB or low in DOCUMENT_FIELD_TOKENS:
            out_tokens.append(low)
        elif len(low) >= 4:
            matches = difflib.get_close_matches(low, KNOWN_VOCAB, n=1, cutoff=0.76)
            if matches:
                corrections[tok] = matches[0]
                out_tokens.append(matches[0])
            else:
                out_tokens.append(low)
        else:
            out_tokens.append(low)

    norm = re.sub(r'\s+([?!.,;:])', r'\1', ' '.join(out_tokens)).strip()
    return {'original': raw, 'normalized': norm, 'corrections': corrections}


def _looks_like_gibberish_token(tok: str) -> bool:
    low = tok.lower()
    if low in VALID_SHORT_TOKENS or low in KNOWN_VOCAB or low in DOCUMENT_FIELD_TOKENS or low in SHORTHAND_MAP:
        return False
    if len(low) == 1:
        return True
    if re.search(r'(.)\1{3,}', low):
        return True
    if any(k in low for k in KEYBOARD_MASH_SUBSTRINGS):
        return True
    if len(low) >= 4 and not re.search(r'[aeiouy]', low):
        return True
    if len(low) >= 5 and re.search(r'[bcdfghjklmnpqrstvwxz]{5,}', low):
        return True
    return False


def is_gibberish_or_random(text: str) -> bool:
    """Return True if the input is pure noise, keyboard mash, or unintelligible random text."""
    raw = (text or '').strip()
    if not raw:
        return True

    # Pure punctuation / symbols
    alpha_num = re.findall(r'[A-Za-z0-9]+', raw)
    if not alpha_num:
        return True

    # Pure short digits with no words (e.g., "123", "99999")
    if all(t.isdigit() for t in alpha_num) and len(''.join(alpha_num)) <= 10:
        return True

    words = re.findall(r'[A-Za-z]+', raw)
    if not words:
        return False

    # Single 1-char word like "x" or "a"
    if len(words) == 1 and len(words[0]) == 1 and words[0].lower() not in ('i',):
        return True

    gib_count = sum(1 for w in words if _looks_like_gibberish_token(w))
    if gib_count == len(words) and len(words) <= 4:
        return True
    if len(words) >= 2 and (gib_count / len(words)) >= 0.75:
        return True

    return False


def build_domain_scope_instruction(agent_id: str) -> str:
    """Return a concise scope boundary instruction keeping conversational replies strictly within the agent's role."""
    meta = AGENT_DESCRIPTIONS.get((agent_id or 'claria').lower(), AGENT_DESCRIPTIONS['claria'])
    return (
        f"\n\n[ROLE BOUNDARY — Stay strictly within your role as {meta['name']}: {meta['action']}. "
        f"Answer ONLY if the message relates to {meta['name']}, its capabilities, security/privacy handling, or an active/uploaded document. "
        f"If the user's message is off-topic (e.g., general trivia, weather, sports, jokes, unrelated coding, or personal chat), "
        f"politely explain in 1-2 natural sentences that you only help with {meta['action']} (never use the phrase 'use case') "
        f"and invite them to {meta['example']}.]"
    )


def build_anti_repeat_note(conversation_history: list | None) -> str:
    """Return a concise prompt instruction telling the model not to repeat its previous reply verbatim."""
    for msg in reversed(conversation_history or []):
        if isinstance(msg, dict) and msg.get('role') in ('ai', 'assistant'):
            txt = msg.get('content', '')
            if isinstance(txt, dict):
                txt = txt.get('message') or txt.get('summary') or txt.get('what_this_is_about') or ''
            txt = str(txt or '').strip()
            if txt and not txt.startswith('<!doctype') and '<html' not in txt.lower():
                return (
                    f"\n\n[FOLLOW-UP CONTEXT — Do NOT repeat your previous reply verbatim: "
                    f"\"{txt[:300]}\". Address the user's latest message directly with fresh phrasing.]"
                )
    return ''


def _clarification_reply(
    agent_id: str,
    reason: str,
    has_document: bool,
    conversation_history: list | None = None,
) -> str:
    meta = AGENT_DESCRIPTIONS.get(agent_id.lower(), AGENT_DESCRIPTIONS['claria'])
    if has_document:
        if reason == 'gibberish':
            pool = [
                (
                    "I didn't quite understand that input. Could you clarify what you'd like me to do with this document?"
                ),
                (
                    "I'm not sure what you'd like to check or update in this document. Please share a clear question or instruction."
                ),
            ]
        else:
            pool = [
                (
                    "Could you clarify what you'd like me to check or change in this document?"
                ),
                (
                    "Please share a bit more detail on what you'd like from this document."
                ),
            ]
    elif reason == 'gibberish':
        pool = [
            (
                f"I didn't quite catch that—could you clarify what you'd like {meta['name']} to help with? "
                f"You can {meta['example']}."
            ),
            (
                f"That message looks unclear. To get started with {meta['name']}, please {meta['example']}."
            ),
        ]
    else:
        pool = [
            f"I'd be happy to help {meta['action']}. Could you {meta['example']}?",
            f"To proceed with {meta['name']}, please {meta['example']}.",
        ]

    last_ai = ''
    for msg in reversed(conversation_history or []):
        if isinstance(msg, dict) and msg.get('role') in ('ai', 'assistant'):
            c = msg.get('content', '')
            if isinstance(c, dict):
                c = c.get('message') or ''
            last_ai = str(c or '').strip()
            break
    for candidate in pool:
        if candidate != last_ai:
            return candidate
    return pool[-1]


def classify_user_intent(
    text: str,
    agent_id: str = 'claria',
    has_document: bool = False,
    is_followup_on_active_doc: bool = False,
    conversation_history: list | None = None,
) -> dict[str, Any]:
    """Classify user input into greeting | qa | action | clarify, with misspelling tolerance."""
    raw = (text or '').strip()
    norm_info = normalize_input(raw)
    norm = norm_info['normalized']

    if not raw:
        return {
            'intent': 'clarify',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': _clarification_reply(agent_id, 'empty', has_document, conversation_history),
        }

    if GREETING_RE.match(norm):
        return {
            'intent': 'greeting',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': None,
        }

    if META_HELP_RE.search(norm) and not has_document:
        return {
            'intent': 'greeting',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': None,
        }

    # Random / gibberish check (when not a newly uploaded document)
    if not (has_document and not is_followup_on_active_doc) and is_gibberish_or_random(raw):
        return {
            'intent': 'clarify',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': _clarification_reply(agent_id, 'gibberish', has_document, conversation_history),
        }

    # Follow-up on an already-active document
    if has_document and is_followup_on_active_doc:
        if ACTION_INTENT_RE.search(norm):
            return {
                'intent': 'action',
                'normalized_text': norm,
                'corrections': norm_info['corrections'],
                'clarification_message': None,
            }
        # Any clear question, lookup, or document field inquiry goes to Q&A
        tokens = set(re.findall(r'[a-z]+', norm))
        if (
            raw.endswith('?')
            or QUESTION_LEAD_RE.match(norm)
            or QUESTION_ANYWHERE_RE.search(norm)
            or bool(tokens & DOCUMENT_FIELD_TOKENS)
            or len(tokens) >= 2
        ):
            return {
                'intent': 'qa',
                'normalized_text': norm,
                'corrections': norm_info['corrections'],
                'clarification_message': None,
            }
        return {
            'intent': 'clarify',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': _clarification_reply(agent_id, 'ambiguous', True, conversation_history),
        }

    # Newly uploaded document + optional instruction
    if has_document and not is_followup_on_active_doc:
        tokens = set(re.findall(r'[a-z]+', norm))
        if (
            raw
            and not ACTION_INTENT_RE.search(norm)
            and (
                raw.endswith('?')
                or QUESTION_LEAD_RE.match(norm)
                or QUESTION_ANYWHERE_RE.search(norm)
                or bool(tokens & DOCUMENT_FIELD_TOKENS)
            )
        ):
            return {
                'intent': 'qa',
                'normalized_text': norm,
                'corrections': norm_info['corrections'],
                'clarification_message': None,
            }
        return {
            'intent': 'action',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': None,
        }

    # No document attached and no active document:
    # Normal conversational questions & small talk should be answered naturally via QA/chat
    if _is_conversational_chat(raw, norm):
        return {
            'intent': 'qa',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': None,
        }

    domain_err = _check_domain_input_fit(raw, norm, agent_id)
    if domain_err:
        return {
            'intent': 'clarify',
            'normalized_text': norm,
            'corrections': norm_info['corrections'],
            'clarification_message': domain_err,
        }

    return {
        'intent': 'action',
        'normalized_text': norm,
        'corrections': norm_info['corrections'],
        'clarification_message': None,
    }
