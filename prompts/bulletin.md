Write today's threat intelligence bulletin from the source data below.

Produce EXACTLY this Markdown structure (start directly with the first heading):

## TL;DR — Executive Summary
3–5 sentences for leadership. Plain language, business impact, what decision
or awareness is needed. No IPs, hashes or technique IDs here.

## Key Developments (Facts)
One bullet per significant story. Each bullet states only what the source
reported, ending with the source name in parentheses. Include CVE IDs where
reported. Group closely related stories.

## Analyst Assessment (Judgement)
2–4 short paragraphs of analytical judgement, clearly separated from the
facts above. Use estimative language and explicit confidence levels, e.g.
"We assess with moderate confidence that…". Cover: likely targeting/trends,
what this means for a typical enterprise, and recommended priorities for the
next 24–72h.

## Technical Details for Defenders
For each relevant story: affected products/versions, exploitation status,
mapped MITRE ATT&CK techniques (use the provided technique IDs), and concrete
detection or mitigation guidance (patch, hunt query idea, config change).

---

# SOURCE DATA (last {{ lookback_hours }}h, {{ article_count }} articles)

{% for item in items %}
### [{{ loop.index }}] {{ item.article.title }}
- Source: {{ item.article.source }}
- Published: {{ item.article.published.strftime("%Y-%m-%d %H:%M UTC") }}
- Link: {{ item.article.link }}
{% if item.attack_techniques %}- Detected ATT&CK techniques: {% for t in item.attack_techniques %}{{ t.id }} ({{ t.name }}){% if not loop.last %}, {% endif %}{% endfor %}{% endif %}
{% if not item.iocs.is_empty() %}- Extracted IOCs: {{ item.iocs.to_dict() }}{% endif %}

{{ item.article.summary | truncate(1200) }}

{% endfor %}
