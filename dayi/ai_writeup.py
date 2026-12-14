"""Bilingual (Turkish/English) Markdown writeup generator for AI pilot traces."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
from typing import Any, Literal

from dayi.reporter import _markdown_fence, _markdown_inline
from dayi.safe_output import open_regular_file, write_output_text
from dayi.text_stego import escape_unsafe_text

MAX_TRACE_BYTES = 8 * 1024 * 1024
MAX_STYLE_SAMPLE_BYTES = 512 * 1024
MAX_STDIO_STANDARD = 400
MAX_STDIO_DETAILED = 2000

SectionId = Literal["overview", "context", "analysis", "findings", "conclusion"]
NarrativePerson = Literal["impersonal", "first_singular", "first_plural"]
DetailLevel = Literal["concise", "standard", "detailed"]
Language = Literal["tr", "en"]

DEFAULT_SECTION_ORDER: tuple[SectionId, ...] = (
    "overview",
    "context",
    "analysis",
    "findings",
    "conclusion",
)


@dataclass(frozen=True)
class WriteupStyle:
    """Style settings inferred from a user sample or defaulted."""

    section_order: tuple[SectionId, ...] = DEFAULT_SECTION_ORDER
    person: NarrativePerson = "impersonal"
    detail_level: DetailLevel = "standard"
    adapted_from_sample: bool = False


def validate_pilot_trace(trace: Any) -> dict[str, Any]:
    """Validate the structural invariants of an AI pilot trace payload."""
    if not isinstance(trace, dict):
        raise ValueError("AI pilot trace must be a JSON object")
    schema_version = trace.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        raise ValueError(f"Unsupported AI pilot trace schema_version: {schema_version!r}")
    if not isinstance(trace.get("provider"), dict):
        raise ValueError("AI pilot trace is missing a valid 'provider' object")
    if not isinstance(trace.get("steps"), list):
        raise ValueError("AI pilot trace is missing a valid 'steps' list")
    if not isinstance(trace.get("report"), dict):
        raise ValueError("AI pilot trace is missing a valid 'report' object")
    return trace


def _read_bounded_utf8(path: Path, max_bytes: int, label: str) -> str:
    with open_regular_file(path) as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {exc}") from exc


def load_pilot_trace(path: Path) -> dict[str, Any]:
    """Safely load and validate an AI pilot trace JSON file."""
    text = _read_bounded_utf8(path, MAX_TRACE_BYTES, "AI pilot trace")
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"AI pilot trace is not valid JSON: {exc}") from exc
    return validate_pilot_trace(payload)


def load_style_sample(path: Path) -> str:
    """Safely load a user-provided Markdown/text writing sample."""
    return _read_bounded_utf8(path, MAX_STYLE_SAMPLE_BYTES, "Writeup style sample")


def _markdown_code(value: object) -> str:
    """Render an untrusted identifier or literal inside a safe inline code span."""
    sanitized = escape_unsafe_text(str(value))
    collapsed = re.sub(r"[\r\n]+", " ", sanitized)
    longest = max((len(match.group(0)) for match in re.finditer(r"`+", collapsed)), default=0)
    fence = "`" * (longest + 1)
    if not collapsed:
        return "``"
    if collapsed.startswith((" ", "`")) or collapsed.endswith((" ", "`")):
        return f"{fence} {collapsed} {fence}"
    return f"{fence}{collapsed}{fence}"


def _markdown_prose(value: object) -> str:
    """Escape untrusted text for single-line Markdown prose."""
    sanitized = escape_unsafe_text(str(value))
    collapsed = re.sub(r"[\r\n]+", " ", sanitized).strip()
    return _markdown_inline(collapsed)


def _fenced_text(value: object, *, limit: int) -> str:
    """Render bounded, sanitized text inside a safe fenced code block."""
    sanitized = escape_unsafe_text(str(value), limit=limit).rstrip("\n")
    fence = _markdown_fence(sanitized)
    return f"{fence}text\n{sanitized}\n{fence}"


_HEADING_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
_FENCE_LINE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")

_SECTION_KEYWORDS: tuple[tuple[SectionId, tuple[str, ...]], ...] = (
    (
        "overview",
        (
            "özet", "ozet", "genel bakış", "genel bakis", "giriş", "giris",
            "summary", "summaries", "overview", "overviews", "intro",
            "introduction", "tldr", "tl dr", "koşu özeti", "run summary",
            "metadata",
        ),
    ),
    (
        "context",
        (
            "soru", "sorular", "problem", "hedef", "hedefler", "girdi",
            "girdiler", "görev", "gorev", "ipucu", "ipuclari", "ipuçları",
            "senaryo", "bağlam", "baglam", "kapsam", "challenge", "challenges",
            "description", "prompt", "prompts", "question", "questions", "hint",
            "hints", "target", "targets", "input", "inputs", "context", "setup",
            "scope",
        ),
    ),
    (
        "analysis",
        (
            "analiz", "çözüm", "cozum", "adım", "adim", "adımlar", "adimlar",
            "yöntem", "yontem", "deneme", "denemeler", "inceleme", "süreç",
            "surec", "araç", "arac", "araçlar", "araclar", "analysis",
            "walkthrough", "step", "steps", "methodology", "approach",
            "solution", "investigation", "enumeration", "attempt", "attempts",
            "execution", "process", "tool", "tools",
        ),
    ),
    (
        "findings",
        (
            "bulgu", "bulgular", "flag", "flags", "flagler", "bayrak",
            "bayraklar", "kanıt", "kanit", "kanıtlar", "kanitlar", "kaynak",
            "kaynaklar", "çıktı", "cikti", "çıktılar", "ciktilar", "tespit",
            "tespitler", "sonuçlar", "sonuclar", "finding", "findings",
            "results", "evidence", "proof", "attribution", "output", "outputs",
            "artifact", "artifacts", "verdict",
        ),
    ),
    (
        "conclusion",
        (
            "kapanış", "kapanis", "değerlendirme", "degerlendirme", "sonuç",
            "sonuc", "sonraki", "öneri", "oneri", "öneriler", "oneriler",
            "notlar", "doğrulama", "dogrulama", "conclusion", "conclusions",
            "takeaway", "takeaways", "note", "notes", "next step", "next steps",
            "recommendation", "recommendations", "verification", "closing",
            "lesson", "lessons", "reflection", "review", "result",
        ),
    ),
)


def _strip_fenced_blocks(text: str) -> str:
    kept: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        match = _FENCE_LINE_RE.match(line)
        if match:
            marker = match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
                continue
        if not in_fence:
            kept.append(line)
    return "\n".join(kept)


def _classify_heading(heading_text: str) -> SectionId | None:
    normalized = re.sub(r"[^\w\sçğıöşü]", " ", heading_text.casefold(), flags=re.UNICODE)
    normalized = re.sub(r"\s+", " ", normalized).strip()
    if not normalized:
        return None
    if "result" in normalized and "flag" in normalized:
        return "findings"
    for section_id, keywords in _SECTION_KEYWORDS:
        for keyword in keywords:
            if re.search(rf"(?<!\w){re.escape(keyword)}(?!\w)", normalized):
                return section_id
    return None


def _infer_section_order(sample_text: str) -> tuple[SectionId, ...]:
    stripped = _strip_fenced_blocks(sample_text)
    headings: list[tuple[int, str]] = []
    for line in stripped.splitlines():
        match = _HEADING_RE.match(line)
        if match:
            headings.append((len(match.group(1)), match.group(2)))
    if not headings:
        return DEFAULT_SECTION_ORDER

    has_subheadings = any(level >= 2 for level, _ in headings)
    h1_count = sum(1 for level, _ in headings if level == 1)
    ignore_lone_h1 = has_subheadings and h1_count == 1

    ordered: list[SectionId] = []
    for level, text in headings:
        if ignore_lone_h1 and level == 1:
            continue
        classified = _classify_heading(text)
        if classified is not None and classified not in ordered:
            ordered.append(classified)
    if not ordered:
        return DEFAULT_SECTION_ORDER
    for section_id in DEFAULT_SECTION_ORDER:
        if section_id not in ordered:
            ordered.append(section_id)
    return tuple(ordered)


_EN_1SG_RE = re.compile(r"\b(?:I|I'm|I've|I'd|I'll|my|mine|myself)\b")
_TR_1SG_PRONOUN_RE = re.compile(r"\b(?:ben|benim|bana|bende|benden|kendim)\b", re.IGNORECASE)
_TR_1SG_SUFFIX_RE = re.compile(
    r"\b[a-zçğıöşü]+(?:iyorum|ıyorum|uyorum|üyorum|eceğim|acağım|ecegim|acagim|mişim|mışım|muşum|müşüm|misim|misin)\b",
    re.IGNORECASE,
)
_TR_1SG_PAST_RE = re.compile(
    r"\b(?:inceledim|çalıştırdım|calistirdim|denedim|buldum|gördüm|gordum|çözdüm|cozdum|"
    r"kullandım|kullandim|gözlemledim|gozlemledim|ettim|yaptım|yaptim|baktım|baktim|"
    r"okudum|yazdım|yazdim|ürettim|urettim|yakaladım|yakaladim|doğruladım|dogruladim|"
    r"başladım|basladim|geçtim|gectim|aldım|aldim|verdim|ulaştım|ulastim|açtım|actim|"
    r"çıkardım|cikardim|taradım|taradim|aradım|aradim|seçtim|sectim|uyguladım|uyguladim)\b",
    re.IGNORECASE,
)

_EN_1PL_RE = re.compile(r"\b(?:we|we're|we've|we'd|we'll|our|ours|ourselves)\b", re.IGNORECASE)
_TR_1PL_PRONOUN_RE = re.compile(r"\b(?:biz|bizim|bize|bizde|bizden|kendimiz)\b", re.IGNORECASE)
_TR_1PL_SUFFIX_RE = re.compile(
    r"\b[a-zçğıöşü]+(?:iyoruz|ıyoruz|uyoruz|üyoruz|eceğiz|acağız|ecegiz|acagiz|mişiz|mışız|muşuz|müşüz)\b",
    re.IGNORECASE,
)
_TR_1PL_PAST_RE = re.compile(
    r"\b(?:inceledik|çalıştırdık|calistirdik|denedik|bulduk|gördük|gorduk|çözdük|cozduk|"
    r"kullandık|kullandik|gözlemledik|gozlemledik|ettik|yaptık|yaptik|baktık|baktik|"
    r"okuduk|yazdık|yazdik|ürettik|urettik|yakaladık|yakaladik|doğruladık|dogruladik|"
    r"başladık|basladik|geçtik|gectik|aldık|aldik|verdik|ulaştık|ulastik|açtık|actik|"
    r"çıkardık|cikardik|taradık|taradik|aradık|aradik|seçtik|sectik|uyguladık|uyguladik)\b",
    re.IGNORECASE,
)

_EN_IMPERSONAL_RE = re.compile(
    r"\b(?:was|were|is|are)\s+(?:analyzed|analysed|run|executed|checked|inspected|found|"
    r"recovered|detected|observed|decoded|exhausted|stopped)\b"
    r"|\bthe\s+(?:analysis|scan|pilot|tool|report|trace)\b",
    re.IGNORECASE,
)
_TR_IMPERSONAL_RE = re.compile(
    r"\b(?:incelendi|çalıştırıldı|calistirildi|denendi|bulundu|gözlemlendi|gozlemlendi|"
    r"tespit edildi|elde edildi|çözüldü|cozuldu|doğrulandı|dogrulandi|raporlandı|raporlandi|"
    r"sonuçlandı|sonuclandi|tükendi|tukendi|durduruldu|üretildi|uretildi|kullanıldı|kullanildi)\b",
    re.IGNORECASE,
)


def _infer_narrative_person(sample_text: str) -> NarrativePerson:
    without_fences = _strip_fenced_blocks(sample_text)
    prose_lines = [line for line in without_fences.splitlines() if not _HEADING_RE.match(line)]
    prose = re.sub(r"`[^`]*`", " ", "\n".join(prose_lines))

    first_singular = (
        len(_EN_1SG_RE.findall(prose))
        + len(_TR_1SG_PRONOUN_RE.findall(prose))
        + len(_TR_1SG_SUFFIX_RE.findall(prose))
        + len(_TR_1SG_PAST_RE.findall(prose))
    )
    first_plural = (
        len(_EN_1PL_RE.findall(prose))
        + len(_TR_1PL_PRONOUN_RE.findall(prose))
        + len(_TR_1PL_SUFFIX_RE.findall(prose))
        + len(_TR_1PL_PAST_RE.findall(prose))
    )
    impersonal = len(_EN_IMPERSONAL_RE.findall(prose)) + len(_TR_IMPERSONAL_RE.findall(prose))

    if first_singular > 0 and first_singular >= first_plural and (
        first_singular >= 2 or first_singular >= impersonal
    ):
        return "first_singular"
    if first_plural > 0 and first_plural > first_singular and (
        first_plural >= 2 or first_plural >= impersonal
    ):
        return "first_plural"
    return "impersonal"


_TECH_MARKERS_RE = re.compile(
    r"\b(?:sha-?256|stdout|stderr|return[_ ]code|rc=|elapsed|bytes|bayt|command|komut)\b"
    r"|^\s*\|.*\|\s*$",
    re.IGNORECASE | re.MULTILINE,
)


def _infer_detail_level(sample_text: str) -> DetailLevel:
    word_count = len(re.findall(r"\S+", sample_text))
    fence_lines = sum(1 for line in sample_text.splitlines() if _FENCE_LINE_RE.match(line))
    code_fence_count = fence_lines // 2
    has_tech_markers = bool(_TECH_MARKERS_RE.search(sample_text))

    if (word_count < 90 and code_fence_count == 0 and not has_tech_markers) or (
        word_count < 60 and code_fence_count == 0
    ):
        return "concise"
    if (
        word_count >= 220
        or code_fence_count >= 2
        or (word_count >= 120 and (code_fence_count >= 1 or has_tech_markers))
    ):
        return "detailed"
    return "standard"


def infer_writeup_style(sample_text: str) -> WriteupStyle:
    """Infer heading order, narrative person, and detail level from a user sample."""
    return WriteupStyle(
        section_order=_infer_section_order(sample_text),
        person=_infer_narrative_person(sample_text),
        detail_level=_infer_detail_level(sample_text),
        adapted_from_sample=True,
    )


def _format_provider(provider: dict[str, Any], lang: Language) -> str:
    name = provider.get("name")
    model = provider.get("model")
    if name == "test":
        if model:
            if lang == "tr":
                return (
                    f"çevrimdışı test sağlayıcısı ({_markdown_code(name)}, "
                    f"model: {_markdown_code(model)}; belirlenimci)"
                )
            return (
                f"offline test provider ({_markdown_code(name)}, "
                f"model: {_markdown_code(model)}; deterministic)"
            )
        if lang == "tr":
            return f"çevrimdışı test sağlayıcısı ({_markdown_code(name)}; belirlenimci, harici model yok)"
        return f"offline test provider ({_markdown_code(name)}; deterministic, no external model)"

    if name == "openai":
        model_text = _markdown_code(model) if model else ("belirtilmedi" if lang == "tr" else "unspecified")
        if lang == "tr":
            return f"OpenAI sağlayıcısı ({_markdown_code(name)}, model: {model_text})"
        return f"OpenAI provider ({_markdown_code(name)}, model: {model_text})"

    if isinstance(name, str) and name:
        model_text = _markdown_code(model) if model else ("yok" if lang == "tr" else "none")
        if lang == "tr":
            return f"özel sağlayıcı ({_markdown_code(name)}, model: {model_text})"
        return f"custom provider ({_markdown_code(name)}, model: {model_text})"

    return "bilinmeyen sağlayıcı" if lang == "tr" else "unknown provider"


_STOP_REASON_LABELS: dict[Language, dict[str, str]] = {
    "tr": {
        "flag_candidate": "flag adayı bulundu ve pilot erken durdu",
        "exhausted": "izin verilen tüm analiz araçları denendi, eşleşme bulunamadı",
        "model_stopped": "sağlayıcı analizi erken sonlandırdı",
        "timeout": "zaman bütçesi doldu",
        "provider_error": "sağlayıcı hatası nedeniyle durdu",
        "invalid_selection": "geçersiz araç seçimi nedeniyle durdu",
    },
    "en": {
        "flag_candidate": "flag candidate found; pilot stopped early",
        "exhausted": "all allowed analysis tools were exhausted without a match",
        "model_stopped": "provider stopped analysis early",
        "timeout": "time budget exhausted",
        "provider_error": "stopped due to provider error",
        "invalid_selection": "stopped due to invalid tool selection",
    },
}

_STEP_STATUS_LABELS: dict[Language, dict[str, str]] = {
    "tr": {
        "no_match": "eşleşme yok",
        "flag_candidate": "flag adayı bulundu",
        "timed_out": "zaman aşımı",
        "skipped": "atlandı",
        "error": "hata",
    },
    "en": {
        "no_match": "no match",
        "flag_candidate": "flag candidate found",
        "timed_out": "timed out",
        "skipped": "skipped",
        "error": "error",
    },
}

_SECTION_TITLES: dict[Language, dict[SectionId, str]] = {
    "tr": {
        "overview": "Özet",
        "context": "Görev ve Hedef Bağlamı",
        "analysis": "Analiz Adımları",
        "findings": "Bulgular ve Flag Kaynağı",
        "conclusion": "Sonuç ve Sonraki Adımlar",
    },
    "en": {
        "overview": "Overview",
        "context": "Challenge & Target Context",
        "analysis": "Analysis Steps",
        "findings": "Findings & Flag Attribution",
        "conclusion": "Conclusion & Next Steps",
    },
}


def _describe_stop_reason(reason: Any, lang: Language) -> str:
    if not isinstance(reason, str) or not reason:
        return "bilinmiyor" if lang == "tr" else "unknown"
    label = _STOP_REASON_LABELS[lang].get(reason)
    if label:
        return f"{_markdown_code(reason)} — {label}"
    return _markdown_code(reason)


def _describe_step_status(status: Any, lang: Language) -> str:
    if not isinstance(status, str) or not status:
        return "bilinmiyor" if lang == "tr" else "unknown"
    label = _STEP_STATUS_LABELS[lang].get(status)
    if label:
        return f"{_markdown_code(status)} ({label})"
    return _markdown_code(status)


def _step_tool_label(step: dict[str, Any]) -> str:
    tool_id = step.get("tool_id") or "?"
    tool_name = step.get("tool")
    if tool_name and tool_name != tool_id:
        return f"{_markdown_code(tool_id)} ({_markdown_code(tool_name)})"
    return _markdown_code(tool_id)


def _step_sources(step: dict[str, Any], flag: str) -> list[str]:
    attribution = step.get("flag_attribution")
    if isinstance(attribution, dict) and isinstance(attribution.get(flag), list):
        return [str(item) for item in attribution[flag]]
    return []


def _first_nonempty_line(text: str, limit: int = 160) -> str:
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            return escape_unsafe_text(stripped, limit=limit)
    return ""


def _tool_result_for_step(step: dict[str, Any], report: dict[str, Any]) -> dict[str, Any] | None:
    observed = step.get("observed_result")
    if not isinstance(observed, dict):
        return None
    index = observed.get("tool_result_index")
    tool_results = report.get("tool_results")
    if isinstance(index, int) and not isinstance(index, bool) and isinstance(tool_results, list):
        if 0 <= index < len(tool_results) and isinstance(tool_results[index], dict):
            return tool_results[index]
    return None


def _narrate_overview(
    trace: dict[str, Any],
    style: WriteupStyle,
    lang: Language,
    target_name: str,
    provider_text: str,
) -> str:
    steps = trace["steps"]
    report = trace["report"]
    flags = report.get("all_flags_found") or []
    solved = bool(flags)
    flag_text = ", ".join(_markdown_code(flag) for flag in flags)
    step_count = len(steps)

    if lang == "tr":
        if style.person == "first_singular":
            if solved:
                return (
                    f"Flag adayı bulundu: {_markdown_code(target_name)} hedefini {provider_text} "
                    f"kullanarak {step_count} adımda analiz ettim ve {flag_text} adayını buldum "
                    f"(bağımsız cevap doğrulaması yapılmadı)."
                )
            return (
                f"{_markdown_code(target_name)} hedefini {provider_text} kullanarak "
                f"{step_count} adımda analiz ettim; ancak bu denemelerde flag bulamadım."
            )
        if style.person == "first_plural":
            if solved:
                return (
                    f"Flag adayı bulundu: {_markdown_code(target_name)} hedefini {provider_text} "
                    f"kullanarak {step_count} adımda analiz ettik ve {flag_text} adayını bulduk "
                    f"(bağımsız cevap doğrulaması yapılmadı)."
                )
            return (
                f"{_markdown_code(target_name)} hedefini {provider_text} kullanarak "
                f"{step_count} adımda analiz ettik; ancak bu denemelerde flag bulamadık."
            )
        if solved:
            return (
                f"Flag adayı bulundu: {_markdown_code(target_name)} hedefi {provider_text} ile "
                f"{step_count} adımda analiz edildi ve {flag_text} tespit edildi "
                f"(bağımsız cevap doğrulaması yapılmadı)."
            )
        return (
            f"{_markdown_code(target_name)} hedefi {provider_text} ile "
            f"{step_count} adımda analiz edildi; yapılan denemelerde flag bulunamadı."
        )

    if style.person == "first_singular":
        if solved:
            return (
                f"Flag candidate found: I analyzed {_markdown_code(target_name)} with the {provider_text} "
                f"across {step_count} step(s) and found {flag_text} "
                f"(no independent answer verification)."
            )
        return (
            f"I analyzed {_markdown_code(target_name)} with the {provider_text} "
            f"across {step_count} step(s), but found no matching flag."
        )
    if style.person == "first_plural":
        if solved:
            return (
                f"Flag candidate found: we analyzed {_markdown_code(target_name)} with the {provider_text} "
                f"across {step_count} step(s) and found {flag_text} "
                f"(no independent answer verification)."
            )
        return (
            f"We analyzed {_markdown_code(target_name)} with the {provider_text} "
            f"across {step_count} step(s), but found no matching flag."
        )
    if solved:
        return (
            f"Flag candidate found: {_markdown_code(target_name)} was analyzed with the {provider_text} "
            f"across {step_count} step(s), identifying {flag_text} "
            f"(no independent answer verification)."
        )
    return (
        f"{_markdown_code(target_name)} was analyzed with the {provider_text} "
        f"across {step_count} step(s), and no matching flag was found."
    )


def _narrate_step(
    index: int,
    step: dict[str, Any],
    style: WriteupStyle,
    lang: Language,
) -> str:
    observed = step.get("observed_result") if isinstance(step.get("observed_result"), dict) else {}
    status = observed.get("status", "unknown")
    tool_label = _step_tool_label(step)
    step_flags = list((step.get("flag_attribution") or {}).keys())
    all_sources: list[str] = []
    for flag in step_flags:
        all_sources.extend(_step_sources(step, flag))
    source_text = ", ".join(_markdown_code(src) for src in dict.fromkeys(all_sources))

    if lang == "tr":
        if style.person == "first_singular":
            if status == "flag_candidate" and step_flags:
                flag_text = ", ".join(_markdown_code(f) for f in step_flags)
                src = f" ({source_text} kaynağıyla)" if source_text else ""
                return f"{index}. adımda {tool_label} aracını çalıştırdım; {flag_text} flag adayını{src} buldum."
            if status == "no_match":
                return f"{index}. adımda {tool_label} aracını çalıştırdım; ancak eşleşme elde edemedim ({_markdown_code(status)})."
            return f"{index}. adımda {tool_label} aracını çalıştırdım; durum {_markdown_code(status)} oldu."
        if style.person == "first_plural":
            if status == "flag_candidate" and step_flags:
                flag_text = ", ".join(_markdown_code(f) for f in step_flags)
                src = f" ({source_text} kaynağıyla)" if source_text else ""
                return f"{index}. adımda {tool_label} aracını çalıştırdık; {flag_text} flag adayını{src} bulduk."
            if status == "no_match":
                return f"{index}. adımda {tool_label} aracını çalıştırdık; ancak eşleşme elde edemedik ({_markdown_code(status)})."
            return f"{index}. adımda {tool_label} aracını çalıştırdık; durum {_markdown_code(status)} oldu."
        if status == "flag_candidate" and step_flags:
            flag_text = ", ".join(_markdown_code(f) for f in step_flags)
            src = f" ({source_text} kaynağıyla)" if source_text else ""
            return f"{index}. adımda {tool_label} çalıştırıldı; {flag_text} flag adayı{src} tespit edildi."
        if status == "no_match":
            return f"{index}. adımda {tool_label} çalıştırıldı; sonuçsuz kaldı ({_markdown_code(status)})."
        return f"{index}. adımda {tool_label} çalıştırıldı; durum {_markdown_code(status)}."

    if style.person == "first_singular":
        if status == "flag_candidate" and step_flags:
            flag_text = ", ".join(_markdown_code(f) for f in step_flags)
            src = f" via {source_text}" if source_text else ""
            return f"In step {index}, I ran {tool_label} and found flag candidate {flag_text}{src}."
        if status == "no_match":
            return f"In step {index}, I ran {tool_label}, which returned no match ({_markdown_code(status)})."
        return f"In step {index}, I ran {tool_label} and observed status {_markdown_code(status)}."
    if style.person == "first_plural":
        if status == "flag_candidate" and step_flags:
            flag_text = ", ".join(_markdown_code(f) for f in step_flags)
            src = f" via {source_text}" if source_text else ""
            return f"In step {index}, we ran {tool_label} and found flag candidate {flag_text}{src}."
        if status == "no_match":
            return f"In step {index}, we ran {tool_label}, which returned no match ({_markdown_code(status)})."
        return f"In step {index}, we ran {tool_label} and observed status {_markdown_code(status)}."
    if status == "flag_candidate" and step_flags:
        flag_text = ", ".join(_markdown_code(f) for f in step_flags)
        src = f" via {source_text}" if source_text else ""
        return f"In step {index}, {tool_label} was executed and identified flag candidate {flag_text}{src}."
    if status == "no_match":
        return f"In step {index}, {tool_label} was executed and yielded no match ({_markdown_code(status)})."
    return f"In step {index}, {tool_label} was executed with status {_markdown_code(status)}."


def _narrate_conclusion(trace: dict[str, Any], style: WriteupStyle, lang: Language) -> str:
    report = trace["report"]
    steps = trace["steps"]
    flags = report.get("all_flags_found") or []
    stop_reason = trace.get("stop_reason")
    error = trace.get("error")

    if lang == "tr":
        if flags:
            flag_text = ", ".join(_markdown_code(f) for f in flags)
            if style.person == "first_singular":
                return (
                    f"Flag adayı bulundu: {len(steps)} adım sonunda {flag_text} adayını buldum "
                    f"ve pilot {_describe_stop_reason(stop_reason, lang)} nedeniyle durdu. "
                    f"Bu sonuç yerel analiz eşleşmesine dayanır; bağımsız cevap doğrulaması yapılmadı."
                )
            if style.person == "first_plural":
                return (
                    f"Flag adayı bulundu: {len(steps)} adım sonunda {flag_text} adayını bulduk "
                    f"ve pilot {_describe_stop_reason(stop_reason, lang)} nedeniyle durdu. "
                    f"Bu sonuç yerel analiz eşleşmesine dayanır; bağımsız cevap doğrulaması yapılmadı."
                )
            return (
                f"Flag adayı bulundu: {len(steps)} adım sonunda {flag_text} tespit edildi "
                f"ve pilot {_describe_stop_reason(stop_reason, lang)} nedeniyle durdu. "
                f"Bu sonuç yerel analiz eşleşmesine dayanır; bağımsız cevap doğrulaması yapılmadı."
            )
        err_suffix = f" Hata: {_markdown_prose(error)}." if error else ""
        if style.person == "first_singular":
            return (
                f"{len(steps)} denemenin tamamında flag bulamadım "
                f"(durma nedeni: {_describe_stop_reason(stop_reason, lang)}). "
                f"Kapsamı genişletmek için tam tarama veya manuel inceleme öneririm.{err_suffix}"
            )
        if style.person == "first_plural":
            return (
                f"{len(steps)} denemenin tamamında flag bulamadık "
                f"(durma nedeni: {_describe_stop_reason(stop_reason, lang)}). "
                f"Kapsamı genişletmek için tam tarama veya manuel inceleme öneriyoruz.{err_suffix}"
            )
        return (
            f"{len(steps)} deneme sonucunda flag bulunamadı "
            f"(durma nedeni: {_describe_stop_reason(stop_reason, lang)}). "
            f"Daha geniş kapsam için tam tarama (`dayi scan`) veya manuel inceleme önerilir.{err_suffix}"
        )

    if flags:
        flag_text = ", ".join(_markdown_code(f) for f in flags)
        if style.person == "first_singular":
            return (
                f"Flag candidate found: after {len(steps)} step(s), I found {flag_text} "
                f"and the pilot ended with {_describe_stop_reason(stop_reason, lang)}. "
                f"This reflects a local analysis match without independent answer verification."
            )
        if style.person == "first_plural":
            return (
                f"Flag candidate found: after {len(steps)} step(s), we found {flag_text} "
                f"and the pilot ended with {_describe_stop_reason(stop_reason, lang)}. "
                f"This reflects a local analysis match without independent answer verification."
            )
        return (
            f"Flag candidate found: after {len(steps)} step(s), {flag_text} was identified "
            f"and the pilot ended with {_describe_stop_reason(stop_reason, lang)}. "
            f"This reflects a local analysis match without independent answer verification."
        )

    err_suffix = f" Error: {_markdown_prose(error)}." if error else ""
    if style.person == "first_singular":
        return (
            f"Across {len(steps)} attempt(s), I found no flag "
            f"(stop reason: {_describe_stop_reason(stop_reason, lang)}). "
            f"I recommend running a full scan or manual inspection next.{err_suffix}"
        )
    if style.person == "first_plural":
        return (
            f"Across {len(steps)} attempt(s), we found no flag "
            f"(stop reason: {_describe_stop_reason(stop_reason, lang)}). "
            f"We recommend running a full scan or manual inspection next.{err_suffix}"
        )
    return (
        f"Across {len(steps)} attempt(s), no flag was found "
        f"(stop reason: {_describe_stop_reason(stop_reason, lang)}). "
        f"A full scan (`dayi scan`) or manual inspection is recommended next.{err_suffix}"
    )


def _render_overview_section(
    trace: dict[str, Any], style: WriteupStyle, lang: Language, target_name: str, provider_text: str,
) -> list[str]:
    report = trace["report"]
    flags = report.get("all_flags_found") or []
    solved = bool(flags)
    limits = trace.get("limits") if isinstance(trace.get("limits"), dict) else {}
    elapsed = trace.get("elapsed_seconds")
    scan_status = report.get("scan_status")
    lines = [_narrate_overview(trace, style, lang, target_name, provider_text), ""]

    if lang == "tr":
        outcome = "Flag adayı bulundu" if solved else "Sonuçsuz (flag bulunamadı)"
        lines.extend([
            f"- **Durum:** {outcome}",
            f"- **Sağlayıcı:** {provider_text}",
            f"- **Durma Nedeni:** {_describe_stop_reason(trace.get('stop_reason'), lang)}",
            f"- **Adım Sayısı:** {len(trace['steps'])} / {limits.get('attempts', '?')}",
            f"- **Geçen Süre:** {elapsed}s (zaman sınırı: {limits.get('timeout_seconds', '?')}s)",
        ])
        if style.detail_level != "concise":
            lines.append(f"- **Tarama Durumu:** {_markdown_code(scan_status)}")
        if style.detail_level == "detailed":
            meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
            lines.extend([
                f"- **Araç Sürümü:** {_markdown_prose(meta.get('tool', 'Dayı Stego Solver'))}",
                f"- **Rapor Şeması:** `schema_version={report.get('schema_version')}`",
                f"- **Başlangıç / Bitiş:** {_markdown_code(meta.get('started_at', ''))} → {_markdown_code(meta.get('finished_at', ''))}",
            ])
    else:
        outcome = "Flag candidate found" if solved else "No match (no flag found)"
        lines.extend([
            f"- **Outcome:** {outcome}",
            f"- **Provider:** {provider_text}",
            f"- **Stop Reason:** {_describe_stop_reason(trace.get('stop_reason'), lang)}",
            f"- **Steps Executed:** {len(trace['steps'])} / {limits.get('attempts', '?')}",
            f"- **Elapsed Time:** {elapsed}s (timeout: {limits.get('timeout_seconds', '?')}s)",
        ])
        if style.detail_level != "concise":
            lines.append(f"- **Scan Status:** {_markdown_code(scan_status)}")
        if style.detail_level == "detailed":
            meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
            lines.extend([
                f"- **Tool Version:** {_markdown_prose(meta.get('tool', 'Dayı Stego Solver'))}",
                f"- **Report Schema:** `schema_version={report.get('schema_version')}`",
                f"- **Timestamps:** {_markdown_code(meta.get('started_at', ''))} → {_markdown_code(meta.get('finished_at', ''))}",
            ])
    return lines


def _render_context_section(
    trace: dict[str, Any], style: WriteupStyle, lang: Language, target_name: str,
) -> list[str]:
    report = trace["report"]
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    integrity = meta.get("target_integrity") if isinstance(meta.get("target_integrity"), dict) else {}
    question = trace.get("question") or ""
    hint = trace.get("hint")
    sha256 = integrity.get("sha256")
    size_bytes = integrity.get("size_bytes")

    if lang == "tr":
        lines = [
            f"- **Soru:** {_markdown_prose(question)}",
            f"- **İpucu:** {_markdown_prose(hint) if hint else 'Yok'}",
            f"- **Hedef Dosya:** {_markdown_code(target_name)}",
        ]
        if style.detail_level != "concise":
            if size_bytes is not None:
                lines.append(f"- **Boyut:** `{size_bytes}` bayt")
            if sha256:
                lines.append(f"- **SHA-256:** {_markdown_code(sha256)}")
            lines.append(
                f"- **Flag Deseni:** {_markdown_prose(meta.get('flag_pattern', ''))} "
                f"({_markdown_code(meta.get('flag_pattern_source', ''))})"
            )
        if style.detail_level == "detailed" and integrity:
            lines.append(
                f"- **Bütünlük Gözlemi:** {_markdown_code(integrity.get('status', ''))} "
                f"({_markdown_code(integrity.get('scope', ''))})"
            )
        return lines

    lines = [
        f"- **Question:** {_markdown_prose(question)}",
        f"- **Hint:** {_markdown_prose(hint) if hint else 'None'}",
        f"- **Target File:** {_markdown_code(target_name)}",
    ]
    if style.detail_level != "concise":
        if size_bytes is not None:
            lines.append(f"- **Size:** `{size_bytes}` bytes")
        if sha256:
            lines.append(f"- **SHA-256:** {_markdown_code(sha256)}")
        lines.append(
            f"- **Flag Pattern:** {_markdown_prose(meta.get('flag_pattern', ''))} "
            f"({_markdown_code(meta.get('flag_pattern_source', ''))})"
        )
    if style.detail_level == "detailed" and integrity:
        lines.append(
            f"- **Target Integrity:** {_markdown_code(integrity.get('status', ''))} "
            f"({_markdown_code(integrity.get('scope', ''))})"
        )
    return lines


def _render_analysis_section(trace: dict[str, Any], style: WriteupStyle, lang: Language) -> list[str]:
    steps = trace["steps"]
    report = trace["report"]
    if not steps:
        return [
            "Hiçbir analiz adımı çalıştırılmadı." if lang == "tr" else "No analysis steps were executed."
        ]

    lines: list[str] = []
    for index, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            continue
        observed = step.get("observed_result") if isinstance(step.get("observed_result"), dict) else {}
        status = observed.get("status")
        elapsed = observed.get("elapsed_seconds")
        rc = observed.get("return_code")
        stdout = str(observed.get("stdout") or "")
        stderr = str(observed.get("stderr") or "")
        narrative = _narrate_step(index, step, style, lang)

        if style.detail_level == "concise":
            lines.append(f"- {narrative}")
            continue

        heading_prefix = f"### Adım {index}" if lang == "tr" else f"### Step {index}"
        lines.extend([
            f"{heading_prefix}: {_step_tool_label(step)}",
            "",
            narrative,
            "",
        ])
        if lang == "tr":
            lines.extend([
                f"- **Durum:** {_describe_step_status(status, lang)}",
                f"- **Süre / Çıkış Kodu:** `{elapsed}s` / `RC={rc}`",
            ])
        else:
            lines.extend([
                f"- **Status:** {_describe_step_status(status, lang)}",
                f"- **Elapsed / Return Code:** `{elapsed}s` / `RC={rc}`",
            ])

        step_flags = step.get("flag_attribution") or {}
        if isinstance(step_flags, dict) and step_flags:
            for flag, sources in step_flags.items():
                src_list = ", ".join(_markdown_code(s) for s in sources) if isinstance(sources, list) else ""
                if lang == "tr":
                    lines.append(f"- **Flag Adayı:** {_markdown_code(flag)} ← kaynak: {src_list}")
                else:
                    lines.append(f"- **Flag Candidate:** {_markdown_code(flag)} ← source: {src_list}")

        if style.detail_level == "standard":
            preview = _first_nonempty_line(stdout)
            if preview:
                label = "Çıktı Özeti" if lang == "tr" else "Output Preview"
                lines.append(f"- **{label}:** {_markdown_code(preview)}")
        else:
            tool_result = _tool_result_for_step(step, report)
            if tool_result is not None and isinstance(tool_result.get("command"), list):
                cmd_str = " ".join(str(part) for part in tool_result["command"])
                cmd_label = "Komut" if lang == "tr" else "Command"
                lines.append(f"- **{cmd_label}:** {_markdown_code(cmd_str)}")
            produced = step.get("produced_files") or []
            if produced:
                files_str = ", ".join(_markdown_code(name) for name in produced)
                files_label = "Üretilen Adım Dosyaları" if lang == "tr" else "Produced Step Files"
                lines.append(f"- **{files_label}:** {files_str}")
            if stdout.strip():
                lines.append("")
                lines.append("**STDOUT:**")
                lines.append(_fenced_text(stdout, limit=MAX_STDIO_DETAILED))
            if stderr.strip():
                lines.append("")
                lines.append("**STDERR:**")
                lines.append(_fenced_text(stderr, limit=MAX_STDIO_DETAILED))
        lines.append("")

    while lines and lines[-1] == "":
        lines.pop()
    return lines


def _format_detector_confidence(conf_entry: dict[str, Any], lang: Language) -> str:
    """Describe detector-reported confidence with explicit producing-analysis attribution."""
    norm_conf = conf_entry.get("normalized_confidence")
    evidence_list = [item for item in (conf_entry.get("evidence") or []) if isinstance(item, dict)]
    if not norm_conf and not evidence_list:
        return ""

    if evidence_list:
        parts: list[str] = []
        for item in evidence_list:
            tool = item.get("tool") or "?"
            kind = item.get("kind") or "?"
            source = item.get("source") or "?"
            item_conf = item.get("normalized_confidence") or norm_conf or "?"
            chain = item.get("decoder_chain") or []
            if lang == "tr":
                chain_part = f", zincir: {_markdown_code(' > '.join(str(c) for c in chain))}" if chain else ""
                parts.append(
                    f"{_markdown_code(tool)} ({_markdown_code(kind)}, kaynak: {_markdown_code(source)}{chain_part}) "
                    f"güven düzeyi: {_markdown_code(item_conf)}"
                )
            else:
                chain_part = f", chain: {_markdown_code(' > '.join(str(c) for c in chain))}" if chain else ""
                parts.append(
                    f"{_markdown_code(tool)} ({_markdown_code(kind)}, source: {_markdown_code(source)}{chain_part}) "
                    f"confidence: {_markdown_code(item_conf)}"
                )
        label = "**Dedektör Güveni:**" if lang == "tr" else "**Detector Confidence:**"
        return f" — {label} {'; '.join(parts)}"

    if lang == "tr":
        return f" — **Dedektör Güveni:** yerel analiz raporu düzeyi: {_markdown_code(norm_conf)}"
    return f" — **Detector Confidence:** local analysis report level: {_markdown_code(norm_conf)}"


def _render_findings_section(trace: dict[str, Any], style: WriteupStyle, lang: Language) -> list[str]:
    report = trace["report"]
    flags = report.get("all_flags_found") or []
    attribution = report.get("flag_attribution") if isinstance(report.get("flag_attribution"), dict) else {}
    confidence_map = report.get("flag_confidence") if isinstance(report.get("flag_confidence"), dict) else {}

    if not flags:
        if lang == "tr":
            return [
                f"Hiçbir flag bulunamadı. Çalıştırılan {len(trace['steps'])} denemenin tamamı eşleşme üretmedi."
            ]
        return [
            f"No flags were found. All {len(trace['steps'])} executed attempt(s) returned no match."
        ]

    if lang == "tr":
        lines: list[str] = [
            "Flag adayı bulundu; yerel analiz eşleşmesi bağımsız cevap doğrulaması anlamına gelmez.",
            "",
        ]
    else:
        lines = [
            "Flag candidate found; a local analysis match does not constitute independent answer verification.",
            "",
        ]

    for flag in flags:
        sources = attribution.get(flag) or []
        src_text = ", ".join(_markdown_code(src) for src in sources) if sources else "?"
        conf_entry = confidence_map.get(flag) if isinstance(confidence_map.get(flag), dict) else {}
        conf_suffix = _format_detector_confidence(conf_entry, lang)
        if lang == "tr":
            lines.append(f"- **Flag Adayı:** {_markdown_code(flag)} ← **Kaynak:** {src_text}{conf_suffix}")
        else:
            lines.append(f"- **Flag Candidate:** {_markdown_code(flag)} ← **Source:** {src_text}{conf_suffix}")

        if style.detail_level == "detailed":
            evidence_list = conf_entry.get("evidence") or []
            for item in evidence_list:
                if not isinstance(item, dict):
                    continue
                chain = item.get("decoder_chain") or []
                chain_text = " > ".join(str(c) for c in chain) if chain else ("doğrudan" if lang == "tr" else "direct")
                if lang == "tr":
                    lines.append(
                        f"  - Kanıt: araç={_markdown_code(item.get('tool'))}, "
                        f"kaynak={_markdown_code(item.get('source'))}, "
                        f"tür={_markdown_code(item.get('kind'))}, "
                        f"dedektör güveni={_markdown_code(item.get('normalized_confidence'))}, "
                        f"zincir={_markdown_code(chain_text)}"
                    )
                else:
                    lines.append(
                        f"  - Evidence: tool={_markdown_code(item.get('tool'))}, "
                        f"source={_markdown_code(item.get('source'))}, "
                        f"kind={_markdown_code(item.get('kind'))}, "
                        f"detector_confidence={_markdown_code(item.get('normalized_confidence'))}, "
                        f"chain={_markdown_code(chain_text)}"
                    )
    return lines


def _render_conclusion_section(trace: dict[str, Any], style: WriteupStyle, lang: Language) -> list[str]:
    return [_narrate_conclusion(trace, style, lang)]


def render_ai_pilot_writeup(
    trace: dict[str, Any],
    *,
    lang: Language,
    style: WriteupStyle | None = None,
) -> str:
    """Render a validated AI pilot trace into Turkish or English Markdown."""
    validated = validate_pilot_trace(trace)
    active_style = style or WriteupStyle()
    report = validated["report"]
    meta = report.get("meta") if isinstance(report.get("meta"), dict) else {}
    target_name = Path(str(meta.get("target_file") or "unknown")).name
    provider_text = _format_provider(validated["provider"], lang)

    title = (
        f"# Dayı AI Pilot Writeup (TR) — {_markdown_code(target_name)}"
        if lang == "tr"
        else f"# Dayı AI Pilot Writeup (EN) — {_markdown_code(target_name)}"
    )
    lines: list[str] = [title, ""]
    if active_style.adapted_from_sample:
        if lang == "tr":
            lines.append(
                f"*Yazım örneğine göre uyarlandı: kişi={_markdown_code(active_style.person)}, "
                f"ayrıntı={_markdown_code(active_style.detail_level)}.*"
            )
        else:
            lines.append(
                f"*Adapted from writing sample: person={_markdown_code(active_style.person)}, "
                f"detail={_markdown_code(active_style.detail_level)}.*"
            )
        lines.append("")

    section_renderers = {
        "overview": lambda: _render_overview_section(validated, active_style, lang, target_name, provider_text),
        "context": lambda: _render_context_section(validated, active_style, lang, target_name),
        "analysis": lambda: _render_analysis_section(validated, active_style, lang),
        "findings": lambda: _render_findings_section(validated, active_style, lang),
        "conclusion": lambda: _render_conclusion_section(validated, active_style, lang),
    }

    for section_id in active_style.section_order:
        lines.append(f"## {_SECTION_TITLES[lang][section_id]}")
        lines.append("")
        lines.extend(section_renderers[section_id]())
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_bilingual_writeups(
    trace: dict[str, Any],
    *,
    style_sample: str | None = None,
    style: WriteupStyle | None = None,
) -> tuple[str, str]:
    """Render both Turkish and English writeups from one AI pilot trace."""
    active_style = style if style is not None else (
        infer_writeup_style(style_sample) if style_sample is not None else WriteupStyle()
    )
    tr_markdown = render_ai_pilot_writeup(trace, lang="tr", style=active_style)
    en_markdown = render_ai_pilot_writeup(trace, lang="en", style=active_style)
    return tr_markdown, en_markdown


def write_ai_pilot_writeups(
    trace: dict[str, Any],
    output_dir: Path,
    *,
    style_sample: str | None = None,
    style: WriteupStyle | None = None,
    protected_source: Path | None = None,
) -> tuple[Path, Path]:
    """Safely publish writeup.tr.md and writeup.en.md into output_dir."""
    tr_markdown, en_markdown = render_bilingual_writeups(
        trace, style_sample=style_sample, style=style,
    )
    tr_path = output_dir / "writeup.tr.md"
    en_path = output_dir / "writeup.en.md"
    write_output_text(tr_path, tr_markdown, create_parents=True, protected_source=protected_source)
    write_output_text(en_path, en_markdown, create_parents=True, protected_source=protected_source)
    return tr_path, en_path
