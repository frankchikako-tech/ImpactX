"""Design-system template tags.

Icons are inline SVG (no icon font, no third-party requests, CSP-safe).
Markup is a fixed internal allowlist; template authors can only pick a name.
"""

from __future__ import annotations

from django import template
from django.utils.html import format_html
from django.utils.safestring import SafeString, mark_safe

register = template.Library()

# 24x24 stroke icons, drawn for ImpactX.
_ICONS: dict[str, str] = {
    "arrow-right": '<path d="M5 12h14M13 6l6 6-6 6"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "check-circle": '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.8 2.8L16.5 9.5"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    "draft": '<path d="M4 20h4L19 9a2.8 2.8 0 0 0-4-4L4 16v4z"/><path d="M13.5 6.5l4 4"/>',
    "shield": '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.3-7.5 9.5-4.3-1.2-7.5-4.9-7.5-9.5V6L12 3z"/>'
    '<path d="M9 12l2 2 4-4"/>',
    "lock": '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 0 1 8 0v3"/>',
    "users": '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.6-3.6 3.2-5.5 6.5-5.5s5.9 1.9 6.5 5.5"/>'
    '<path d="M16 4.7a3.5 3.5 0 0 1 0 6.6M18 14.8c2 .7 3.2 2.4 3.5 5.2"/>',
    "file": '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5z"/>'
    '<path d="M14 3v5h5M9 13h6M9 17h4"/>',
    "alert": '<path d="M12 3.5L2.5 20h19L12 3.5z"/><path d="M12 10v4.5M12 17.5v.01"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>',
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "close": '<path d="M6 6l12 12M18 6L6 18"/>',
    "scale": '<path d="M12 4v16M7 20h10M5 7h14"/><path d="M5 7l-3 6a3 3 0 0 0 6 0L5 7zM19 7l-3 6a3 3 0 0 0 6 0l-3-6z"/>',
    "compass": '<circle cx="12" cy="12" r="9"/><path d="M15.5 8.5l-2 5-5 2 2-5 5-2z"/>',
    "eye-off": '<path d="M3 3l18 18M10.6 5.1A9.7 9.7 0 0 1 12 5c5 0 8.5 4.5 9.5 7a13 13 0 0 1-2.6 3.6'
    'M6.4 6.4C4.4 7.8 3 9.9 2.5 12c1 2.5 4.5 7 9.5 7 1.6 0 3-.4 4.3-1.1"/>'
    '<path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
    "sparkle": '<path d="M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3z"/>'
    '<path d="M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16z"/>',
    "rocket": '<path d="M14.5 4.5c2.5-1 4.6-1.2 5.5-1 .2.9 0 3-1 5.5-1.2 3-4 5.6-7 7.2L8.8 13.5'
    'C10.4 10.5 12 7.6 14.5 4.5z"/><path d="M8.8 13.5L6 13l2-4h4M10.5 15.2l.5 2.8 4-2v-4"/>'
    '<circle cx="15.5" cy="8.5" r="1.3"/><path d="M5.5 16.5c-1 .5-1.8 2.2-2 4 1.8-.2 3.5-1 4-2"/>',
    "store": '<path d="M4 9.5V20h16V9.5M3 9.5L5 4h14l2 5.5c0 1.4-1.2 2.5-2.6 2.5S16 10.9 16 9.5'
    'c0 1.4-1.2 2.5-2.6 2.5h-2.8C9.2 12 8 10.9 8 9.5 8 10.9 6.9 12 5.5 12S3 10.9 3 9.5z"/>'
    '<path d="M10 20v-4.5h4V20"/>',
    "heart": '<path d="M12 20s-7.5-4.4-8.6-9.6C2.7 7 5 4.5 7.8 4.5c1.8 0 3.2 1 4.2 2.5 1-1.5 2.4-2.5'
    ' 4.2-2.5 2.8 0 5.1 2.5 4.4 5.9C19.5 15.6 12 20 12 20z"/>',
}


@register.simple_tag
def icon(name: str, label: str = "") -> SafeString:
    """Render an icon. Decorative by default; pass `label` for meaningful icons."""
    body = _ICONS[name]  # KeyError on unknown names surfaces template mistakes in tests
    a11y = format_html('role="img" aria-label="{}"', label) if label else 'aria-hidden="true"'
    # `body` is a module-level constant, never user input.
    return format_html(
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" '
        'stroke-linecap="round" stroke-linejoin="round" focusable="false" {}>{}</svg>',
        mark_safe(a11y),  # noqa: S308
        mark_safe(body),  # noqa: S308
    )
