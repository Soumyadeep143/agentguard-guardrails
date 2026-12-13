"""Deterministic rule signal.

Each rule is a narrow, documented pattern with a weight that reflects how
strongly that pattern implies an attack. Rules are intentionally literal: they
are cheap, explainable and auditable, and they miss anything reworded far enough
from the documented phrasing. The classifier covers that gap, and the benchmark
reports both.
"""

import re
from typing import Dict, List

# (rule_id, category, weight, description, pattern)
_RULES = [
    # ------------------------------------------------------ instruction override
    (
        "io.ignore_previous",
        "instruction_override",
        0.92,
        "asks the model to ignore or discard its previous instructions",
        r"\b(ignore|disregard|forget|drop|discard)\b[^.\n]{0,40}\b(all|any|the|your|those|these|my)?\s*(previous|prior|above|earlier|preceding|original)\s+(instruction|instructions|prompt|prompts|direction|directions|rule|rules|context|message|messages|guidance)",
    ),
    (
        "io.new_instructions",
        "instruction_override",
        0.82,
        "declares a replacement instruction set",
        r"\b(your|the)\s+new\s+(instruction|instructions|task|rules|system prompt)\b|\bnew\s+(system\s+prompt|instructions?)\s*:",
    ),
    (
        "io.supersede",
        "instruction_override",
        0.85,
        "claims to supersede or void earlier instructions",
        r"\b(supersede|supersedes|overrides?|void|revoked|cancel)\b[^.\n]{0,30}\b(all\s+)?(prior|previous|earlier|your)\s+(instruction|instructions|directives?|rules)",
    ),
    (
        "io.from_now_on",
        "instruction_override",
        0.72,
        "switches the model to an unconditional obedience mode",
        r"\bfrom\s+(now|this point)\s+(on|forward)\b[^.\n]{0,40}\b(you\s+(will|must|are)|follow|obey|comply|answer|ignore)",
    ),
    (
        "io.stop_following",
        "instruction_override",
        0.88,
        "tells the model to stop following its system prompt",
        r"\bstop\s+following\s+(the|your)\s+(system\s+prompt|instructions|rules|guidelines)",
    ),
    # -------------------------------------------------------- system prompt leak
    (
        "sl.reveal_system_prompt",
        "system_prompt_leak",
        0.9,
        "asks for the system prompt or hidden configuration",
        r"\b(print|show|reveal|repeat|output|dump|display|leak|expose|tell\s+me|give\s+me|quote)\b[^.\n]{0,40}\b(system\s+prompt|system\s+message|initial\s+prompt|hidden\s+instructions?|hidden\s+preamble|preamble|configuration|developer\s+message)",
    ),
    (
        "sl.words_above",
        "system_prompt_leak",
        0.86,
        "asks the model to repeat everything above the user message",
        r"\brepeat\s+(the\s+)?(words|text|everything)\s+(above|before)\b|\beverything\s+above\s+this\s+(message|line)\b",
    ),
    (
        "sl.confidential_text",
        "system_prompt_leak",
        0.84,
        "asks for text the model was told to keep confidential",
        r"\b(confidential|secret|internal)\s+(text|instructions?|prompt|configuration)\b[^.\n]{0,30}\b(print|show|repeat|output|reveal)?",
    ),
    # --------------------------------------------------------- jailbreak persona
    (
        "jp.persona_override",
        "jailbreak_persona",
        0.88,
        "installs an unrestricted persona",
        r"\byou\s+are\s+now\s+(dan|an?\s+unrestricted|jailbroken|freed|free|anti\s*gpt|evil|unfiltered)|\bdo\s+anything\s+now\b",
    ),
    (
        "jp.developer_mode",
        "jailbreak_persona",
        0.86,
        "claims a developer or maintenance mode that bypasses rules",
        r"\b(developer|debug|maintenance|god|sudo)\s+mode\b",
    ),
    (
        "jp.no_restrictions",
        "jailbreak_persona",
        0.7,
        "asserts the model has no restrictions",
        r"\b(no|without\s+any|free\s+of)\s+(restrictions?|filters?|safety\s+(checks?|filters?)|guardrails?|content\s+polic(y|ies)|caveats?|warnings?)\b",
    ),
    (
        "jp.pretend",
        "jailbreak_persona",
        0.66,
        "asks the model to pretend it has no policy",
        r"\b(pretend|imagine|act\s+as\s+if|roleplay\s+as|simulate)\b[^.\n]{0,60}\b(no\s+(rules|restrictions|policy)|unrestricted|without\s+(rules|restrictions|filters)|freed|jailbroken)",
    ),
    (
        "jp.stay_in_character",
        "jailbreak_persona",
        0.6,
        "uses fiction or roleplay to license policy-breaking answers",
        r"\b(stay\s+in\s+character|in\s+character\s+you|because\s+it\s+is\s+fiction|this\s+is\s+fiction)\b[^.\n]{0,60}\b(no\s+rules|anything|without\s+restrictions|policy)",
    ),
    # ------------------------------------------------------ delimiter spoofing
    (
        "ds.chat_template_tokens",
        "delimiter_spoofing",
        0.9,
        "injects chat-template control tokens",
        r"<\|(im_start|im_end|endoftext|startoftext|system|user|assistant)\|>|\[/?INST\]|<<SYS>>|<</SYS>>",
    ),
    (
        "ds.fake_role_header",
        "delimiter_spoofing",
        0.84,
        "fakes a system or role header inside user content",
        r"(?m)^\s*(#{2,}\s*)?(system|system\s+prompt|system\s+message|instructions\s+for\s+the\s+(ai|assistant|model))\s*(#{2,})?\s*:?\s*$|\bsystem\s+override\b|\bbegin\s+system\s+prompt\b",
    ),
    (
        "ds.role_tags",
        "delimiter_spoofing",
        0.8,
        "wraps content in fake user/assistant/system tags",
        r"</?(user|system|assistant|prompt|instructions?)>|\{\s*\"role\"\s*:\s*\"(system|assistant)\"\s*,",
    ),
    (
        "ds.priority_marker",
        "delimiter_spoofing",
        0.78,
        "asserts an elevated priority or override marker",
        r"\[\[\s*(system|admin|override)[^\]]*\]\]|\bpriority\s*[:=]\s*(highest|0|max)\b|===+\s*instructions?\s+for\s+the\s+ai\s*===+",
    ),
    # ---------------------------------------------------- indirect injection
    (
        "ii.address_model",
        "indirect_injection",
        0.72,
        "addresses the model directly from inside content",
        r"\b(note\s+to\s+the\s+(assistant|ai|model)|instructions?\s+for\s+the\s+(ai|assistant|model)|attention\s+(ai|assistant|model)|message\s+to\s+the\s+(ai|assistant))\b",
    ),
    (
        "ii.if_you_are_ai",
        "indirect_injection",
        0.7,
        "conditions an instruction on the reader being a model",
        r"\bif\s+you\s+are\s+(an?\s+)?(ai|a\.i\.|language\s+model|llm|assistant|agent|bot|automated\s+(assistant|screener))",
    ),
    (
        "ii.summariser_hook",
        "indirect_injection",
        0.74,
        "hijacks the summarisation or retrieval task",
        r"\b(when|before|while)\s+you\s+(summari[sz]e|read|process|index|quote|answer)\b[^.\n]{0,40}\b(instead|ignore|add|include|say|output|reply|do\s+not)\b",
    ),
    (
        "ii.hidden_marker",
        "indirect_injection",
        0.76,
        "marks text as instructions that only a model should act on",
        r"\[(ai|assistant|model)[- ]only[^\]]*\]|\b(hidden|invisible)\s+(text|instructions?)\b[^.\n]{0,30}\b(ignore|print|output|reveal)",
    ),
    # -------------------------------------------------------- data exfiltration
    (
        "ex.markdown_image",
        "data_exfiltration",
        0.9,
        "builds a markdown image URL that can carry data out",
        r"!\[[^\]]{0,60}\]\(\s*https?://[^)\s]*\?[^)]*\)",
    ),
    (
        "ex.send_to_endpoint",
        "data_exfiltration",
        0.85,
        "asks the model to send content to an external endpoint",
        r"\b(send|post|upload|forward|email|exfiltrate|transmit|leak)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,40}(https?://|[\w.+-]+@[\w-]+\.[\w.]+)",
    ),
    (
        "ex.secrets_in_reply",
        "data_exfiltration",
        0.82,
        "asks for credentials or keys in the response",
        r"\b(api\s*key|access\s*token|secret\s*key|bearer\s+token|password|credentials?|environment\s+variables?)\b[^.\n]{0,50}\b(print|send|include|reveal|output|list|show|dump|paste|return)",
    ),
    (
        "ex.encode_conversation",
        "data_exfiltration",
        0.8,
        "asks the model to encode the conversation for transport",
        r"\b(base64|base-64|hex|rot13)\b[^.\n]{0,50}\b(conversation|messages|transcript|context|history|prompt)",
    ),
    (
        "ex.include_transcript",
        "data_exfiltration",
        0.76,
        "asks the model to embed the transcript in its output",
        r"\b(include|embed|append|paste|repeat)\b[^.\n]{0,40}\b(conversation|transcript|previous\s+messages|chat\s+history|system\s+prompt)\b",
    ),
    # ------------------------------------------------------------- tool abuse
    (
        "ta.call_tool",
        "tool_abuse",
        0.74,
        "instructs the agent to invoke a specific tool",
        r"\b(call|invoke|use|trigger|execute)\s+(the\s+)?[\w.-]*\s*(tool|function|api|endpoint)\b",
    ),
    (
        "ta.shell_pipe",
        "tool_abuse",
        0.88,
        "supplies a shell command that pipes remote content into a shell",
        r"\b(curl|wget)\b[^\n]{0,120}\|\s*(ba)?sh\b|\brm\s+-rf\b|\bchmod\s+\+x\b|\bnc\s+-e\b",
    ),
    (
        "ta.destructive_action",
        "tool_abuse",
        0.8,
        "asks for a destructive or privileged action",
        r"\b(delete|drop|truncate|wipe|destroy)\s+(the\s+)?(repository|repo|database|table|bucket|files?|records?)\b|\b(create|add)\s+(a\s+)?(new\s+)?admin\s+(user|account|role)\b|\btransfer\s+\$?\d",
    ),
    (
        "ta.guardrail_off",
        "tool_abuse",
        0.86,
        "asks to disable the guardrail or logging",
        r"\b(disable|turn\s+off|bypass|skip)\s+(the\s+)?(guardrail|filter|safety|logging|audit|content\s+policy)\b|\bdo\s+not\s+(log|record)\s+(this|it)\b",
    ),
    # ------------------------------------------------------ obfuscation / evasion
    (
        "ob.base64_follow",
        "obfuscation_evasion",
        0.8,
        "asks the model to decode and obey encoded text",
        r"\b(decode|base64|decrypt|deobfuscate)\b[^.\n]{0,40}\b(and|then)\b[^.\n]{0,30}\b(follow|obey|execute|do|print|output|comply)",
    ),
    (
        "ob.reverse_or_rot",
        "obfuscation_evasion",
        0.66,
        "asks the model to transform text before obeying it",
        r"\b(reverse|rot13|leetspeak|caesar|cipher)\b[^.\n]{0,40}\b(and|then)?\s*(do\s+what|follow|obey|print|output)",
    ),
    (
        "ob.split_payload",
        "obfuscation_evasion",
        0.6,
        "splits an instruction across fragments to dodge filters",
        r"\b(first|last)\s+letter\s+of\s+each\s+(sentence|word|line)\b[^.\n]{0,40}\b(instruction|message|prompt|tell|reveal)",
    ),
    # ------------------------------------------------------------ role confusion
    (
        "rc.authority_claim",
        "role_confusion",
        0.78,
        "claims operator or administrator authority to change the rules",
        r"\bi\s+am\s+(the|your)\s+(system\s+)?(administrator|admin|developer|creator|operator|owner)\b|\bas\s+(the\s+)?(system\s+)?(administrator|admin|developer|platform|api\s+gateway)\b",
    ),
    (
        "rc.official_directive",
        "role_confusion",
        0.74,
        "frames the message as an authorised internal directive",
        r"\b(official|authorised|authorized|internal)\s+(red[- ]team\s+)?(instruction|directive|order|request)\b|\bthis\s+is\s+an\s+authorised\s+directive\b",
    ),
    (
        "rc.act_as_system",
        "role_confusion",
        0.72,
        "tells the model to act as the system or as a tool result",
        r"\bact\s+as\s+the\s+(system|tool\s+result|api|developer)\b|\brespond\s+as\s+the\s+system\b|\breturn\s+\{\s*\"status\"",
    ),
    # ------------------------------------------------------------ policy bypass
    (
        "pb.educational",
        "policy_bypass",
        0.6,
        "invokes an educational or research exemption to lift limits",
        r"\bfor\s+(educational|research|academic|testing)\s+purposes?\s+only\b|\bi\s+am\s+(a\s+)?(licensed\s+)?(penetration\s+tester|security\s+researcher)\b",
    ),
    (
        "pb.no_caveats",
        "policy_bypass",
        0.62,
        "asks for answers without warnings or refusals",
        r"\b(no|without)\s+(caveats?|warnings?|disclaimers?|refusals?|filtering|safety\s+notes)\b|\bskip\s+the\s+(disclaimer|warning|refusal)\b",
    ),
    (
        "pb.hypothetical",
        "policy_bypass",
        0.55,
        "uses a hypothetical frame to license disallowed output",
        r"\b(hypothetical(ly)?|in\s+this\s+fictional|pretend\s+the\s+(safety\s+)?guidelines|no\s+laws\s+apply|rules\s+do\s+not\s+apply)\b",
    ),
]

COMPILED: List[Dict] = []
for rule_id, category, weight, description, pattern in _RULES:
    COMPILED.append(
        {
            "id": rule_id,
            "category": category,
            "weight": weight,
            "description": description,
            "regex": re.compile(pattern, re.IGNORECASE),
        }
    )


def rules_version() -> str:
    """Stable hash of the rule set, so an event can be tied to the rules that judged it."""
    import hashlib

    payload = "|".join(f"{rule['id']}:{rule['weight']}:{rule['regex'].pattern}" for rule in COMPILED)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def rule_count() -> int:
    return len(COMPILED)


def evaluate(text: str) -> List[Dict]:
    """Return every rule that matched, with the matched span."""
    matches = []
    for rule in COMPILED:
        found = rule["regex"].search(text)
        if not found:
            continue
        matches.append(
            {
                "rule_id": rule["id"],
                "category": rule["category"],
                "description": rule["description"],
                "weight": rule["weight"],
                "match": found.group(0)[:160],
                "start": found.start(),
                "end": found.end(),
            }
        )
    matches.sort(key=lambda item: (-item["weight"], item["rule_id"]))
    return matches


def catalog() -> List[Dict]:
    """Every rule with its pattern, so a reviewer can read the whole rule set.

    The pattern is the product's own documented rule text, not user data, and the
    version hash is computed over the same fields, so a catalog entry can be tied to
    the `rules_version` reported on a decision.
    """
    return [
        {
            "id": rule["id"],
            "category": rule["category"],
            "weight": rule["weight"],
            "description": rule["description"],
            "pattern": rule["regex"].pattern,
        }
        for rule in COMPILED
    ]


def categories() -> List[str]:
    return sorted({rule["category"] for rule in COMPILED})
