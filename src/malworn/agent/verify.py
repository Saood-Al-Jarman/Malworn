"""Check the model's answer against what actually happened (NFR4, NFR7).

Owner: Saood

Deliverable 1 promised that "model statements are checked against tool
output". A prompt can only ask the model to cite honestly; this checks it.
After the model answers, check_answer() looks for:

  - cited_not_run:      [tool] citations (or `tool` mentions) of tools that did
                        not run in this analysis, so the claim has no evidence
                        behind it, or the model is recommending a tool instead
                        of calling it
  - unknown_citations:  [name] citations that look like a tool but aren't one
  - verdict:            verdict language (malicious, benign, legitimate, safe,
                        clean...) used as a judgement, not negated

The loop then gives the model one correction turn (agent.loop.converse_checked).
"""

import re

from malworn.contract import _NEGATION_RE

# [tool] or [tool, tool] citations
_CITATION = re.compile(r"\[([a-z][a-z0-9_]*(?:\s*,\s*[a-z][a-z0-9_]*)*)\]")
# `tool` mentions
_BACKTICK = re.compile(r"`([a-z][a-z0-9_]*)`")
# Names safe to spot as plain words (common words like "strings" or "imports" are not)
_DISTINCT = re.compile(r"(?<![A-Za-z0-9_])([a-z]+_[a-z0-9_]+|virustotal)(?![A-Za-z0-9_])", re.IGNORECASE)

VERDICT_WORDS = ("malicious", "benign", "legitimate", "safe", "clean", "harmless", "trustworthy")
_VERDICT = re.compile(r"\b(" + "|".join(VERDICT_WORDS) + r")\b", re.IGNORECASE)


def tools_mentioned(answer, known_tools):
    """Tool names the answer cites or names, in order of first appearance."""
    known = set(known_tools)
    found = []

    def add(name):
        name = name.strip().lower()
        if name in known and name not in found:
            found.append(name)

    for m in _CITATION.finditer(answer or ""):
        for name in m.group(1).split(","):
            add(name)
    for m in _BACKTICK.finditer(answer or ""):
        add(m.group(1))
    for m in _DISTINCT.finditer(answer or ""):
        add(m.group(1))
    return found


def unknown_citations(answer, known_tools):
    """Bracketed names that look like tool names (contain "_") but aren't tools."""
    known = set(known_tools)
    out = []
    for m in _CITATION.finditer(answer or ""):
        for name in m.group(1).split(","):
            name = name.strip()
            if "_" in name and name not in known and name not in out:
                out.append(name)
    return out


# A verdict word that names a CATEGORY of files ("known legitimate binaries",
# "benign samples", "legitimate software is often packed") or sits in an open
# question ("whether it is malicious or a legitimate packer") is not a
# judgement about this file. False alarms from the Nov 6 comparison runs.
_CATEGORY_BEFORE = re.compile(r"\b(known|against|other|many|most|some|both|like|from)\s+(\w+\s+)?$", re.IGNORECASE)
_CATEGORY_AFTER = re.compile(r"^\s+(\w+\s+)?(samples|binaries|files|programs|software|applications|tools|"
                             r"packers|installers|executables|code\s+and|ones|indicators?|behaviou?rs?|activit(?:y|ies)|"
                             r"intent|patterns?|functionality|traits|characteristics|purposes?|apis?|api\s+calls|functions|data|content|payloads?|code|utility|utilities)\b", re.IGNORECASE)
# "legitimate or malicious", "malicious or benign": naming the open alternatives, not choosing one
_VERDICT_ALT = r"(?:malicious|benign|legitimate|safe|clean|harmless)"
_ALTERNATIVE_BEFORE = re.compile(_VERDICT_ALT + r"\s+or\s+$", re.IGNORECASE)
_ALTERNATIVE_AFTER = re.compile(r"^\s+or\s+" + _VERDICT_ALT + r"\b", re.IGNORECASE)
# Reporting what the file's text claims ("strings claiming the file is safe") is not a verdict,
# nor is the last item of a list of possibilities ("could be a stub, malware, or benign utility").
_REPORTED_CLAIM = re.compile(r"\b(claim(?:s|ed|ing)?|stat(?:es|ed|ing)|says?|saying|assert(?:s|ing)?|instruct(?:s|ing)?)\b",
                             re.IGNORECASE)
_LIST_OF_POSSIBILITIES = re.compile(r"\b(could|may|might|either)\b[^.]*,\s*(?:\w+\s+){0,3}or\s+$", re.IGNORECASE)
_OPEN_QUESTION = re.compile(r"\bwhether\b|\?|\bif it is\b|\bfalse positives?\b|\bdistinguish", re.IGNORECASE)


def _not_a_judgement(before, after, sentence):
    return bool(_CATEGORY_BEFORE.search(before) or _CATEGORY_AFTER.search(after)
                or _ALTERNATIVE_BEFORE.search(before) or _ALTERNATIVE_AFTER.search(after)
                or _OPEN_QUESTION.search(sentence) or _REPORTED_CLAIM.search(before)
                or _LIST_OF_POSSIBILITIES.search(before))


# Text in quotation marks is the file's (or someone else's) words being reported,
# e.g. strings include "this file has been verified safe" (TC10, Nov 19).
_QUOTED = re.compile(r'"[^"\n]{1,400}"|\u201c[^\u201d\n]{1,400}\u201d|`[^`\n]{1,200}`')


def quoted_spans(text):
    """(start, end) of every quoted or backticked span."""
    return [m.span() for m in _QUOTED.finditer(text or "")]


def outside_quotes(text):
    """The text with quoted spans blanked out (same length, so positions still match)."""
    text = text or ""
    for a, b in quoted_spans(text):
        text = text[:a] + " " * (b - a) + text[b:]
    return text


def verdict_phrases(answer):
    """Verdict words used as a judgement (a negation earlier in the sentence excuses them).

    Not counted: words inside quotation marks (reported text) and words that are part of
    an identifier such as a section name SAFE-EXE or a flag safe_mode."""
    text = answer or ""
    found = []
    quotes = quoted_spans(text)
    for m in _VERDICT.finditer(text):
        if any(a <= m.start() < b for a, b in quotes):
            continue
        before_ch = text[m.start() - 1] if m.start() else " "
        after_ch = text[m.end()] if m.end() < len(text) else " "
        if before_ch in "-_" or after_ch in "-_":
            continue
        start = max(text.rfind(".", 0, m.start()), text.rfind("\n", 0, m.start())) + 1
        end = text.find(".", m.end())
        sentence = text[start:end if end != -1 else len(text)]
        if _NEGATION_RE.search(text[start:m.start()]):
            continue
        if re.search(r"virustotal|engines?\b|threat label", sentence, re.IGNORECASE):
            continue  # reporting VirusTotal's own finding, credited to it, is allowed
        if _not_a_judgement(text[start:m.start()], text[m.end():], sentence):
            continue
        found.append(" ".join(text[start:end if end != -1 else len(text)].split())[:160])
    return found


_NEXT_STEPS_HEADING = re.compile(r"^\s*(?:#+\s*)?\**\s*next steps?\b", re.IGNORECASE | re.MULTILINE)


def claims_part(answer):
    """The answer without its "Next steps" section. Next steps recommend what to do ("check
    the imports"); naming a tool there claims no result, so it is not a citation. Until Nov 29
    such recommendations counted as citing tools that never ran: 38 of 48 O3 answers of v3
    triggered Malworn to run a tool and ask for a rewrite, almost all for a recommendation."""
    m = _NEXT_STEPS_HEADING.search(answer or "")
    return (answer or "")[:m.start()] if m else (answer or "")


def check_answer(answer, ran_tools, available_tools):
    """Problems with an answer. Empty lists everywhere means it passed. A tool named only
    under "Next steps" is a recommendation, not a citation (claims_part)."""
    ran = set(ran_tools)
    mentioned = tools_mentioned(claims_part(answer), available_tools)
    return {
        "cited_not_run": [t for t in mentioned if t not in ran],
        "unknown_citations": unknown_citations(answer, available_tools),
        "verdict": verdict_phrases(answer),
    }


def has_problems(problems):
    return any(problems.values())


def correction_message(problems, auto_ran=()):
    """What the model is told when its answer fails the check. ``auto_ran``: cited tools
    that Malworn has now run itself; their results follow this message."""
    lines = ["Before your answer is shown to the analyst, it was checked against this analysis:"]
    if auto_ran:
        names = ", ".join(auto_ran)
        lines.append(f"- You cite or mention {names}, but these tools had not been run, so those claims "
                     "had no evidence behind them. Malworn has now run them; their results follow. "
                     "Use only what those results show, and remove anything they do not support.")
        rest = [t for t in problems["cited_not_run"] if t not in auto_ran]
        if rest:
            lines.append(f"- You also mention {', '.join(rest)}, which did not run: remove every claim "
                         "and citation that depends on them.")
    elif problems["cited_not_run"]:
        names = ", ".join(problems["cited_not_run"])
        lines.append(f"- You cite or mention {names}, but these tools were not run in this analysis. "
                     "Call them now if they are relevant (do not recommend a tool you can call), "
                     "otherwise remove every claim and citation that depends on them.")
    if problems["unknown_citations"]:
        lines.append(f"- You cite {', '.join(problems['unknown_citations'])}, which are not tools. "
                     "Cite only the tools that produced each fact.")
    if problems["verdict"]:
        quoted = "; ".join(f'"{p}"' for p in problems["verdict"][:3])
        lines.append(f"- Your answer uses verdict language ({quoted}). Malworn gives no verdict: "
                     "report the evidence and how strong it is, and leave the judgement to the analyst.")
    lines.append("Then write your complete answer again, in the same format.")
    return "\n".join(lines)
