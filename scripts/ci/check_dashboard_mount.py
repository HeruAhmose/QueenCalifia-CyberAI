"""Pure mounted dashboard contract. Does not call route handlers."""

REQUIRED_DASHBOARD_ROUTES = frozenset({
    ('GET', '/api/chat/memories'),
    ('GET', '/api/forecast/portfolio/list'),
    ('GET', '/api/identity/approved-context/reviewable'),
    ('GET', '/api/identity/memory/pending'),
    ('GET', '/api/identity/missions'),
    ('GET', '/api/identity/missions/<int:mid>'),
    ('GET', '/api/identity/ollama/health'),
    ('GET', '/api/identity/ollama/models'),
    ('GET', '/api/identity/provider-status'),
    ('GET', '/api/identity/reflections/pending'),
    ('GET', '/api/identity/rules/approved'),
    ('GET', '/api/identity/rules/pending'),
    ('GET', '/api/identity/self-notes/pending'),
    ('GET', '/api/identity/state'),
    ('GET', '/api/market/fred/<series_id>'),
    ('GET', '/api/market/nasdaq/<path:dataset>'),
    ('GET', '/api/market/snapshot'),
    ('GET', '/api/market/sources'),
    ('GET', '/api/training/capabilities-catalog'),
    ('GET', '/api/training/readiness'),
    ('GET', '/api/training/specialists'),
    ('POST', '/api/chat/'),
    ('POST', '/api/forecast/admin/promote-signal'),
    ('POST', '/api/forecast/portfolio/analyze'),
    ('POST', '/api/forecast/portfolio/create'),
    ('POST', '/api/forecast/portfolio/risk'),
    ('POST', '/api/forecast/quant/run'),
    ('POST', '/api/forecast/run'),
    ('POST', '/api/identity/approved-context/<review_id>/revoke'),
    ('POST', '/api/identity/approved-context/review'),
    ('POST', '/api/identity/learning/cycle/run'),
    ('POST', '/api/identity/memory/<int:pid>/approve'),
    ('POST', '/api/identity/memory/<int:pid>/reject'),
    ('POST', '/api/identity/missions'),
    ('POST', '/api/identity/missions/<int:mid>/findings'),
    ('POST', '/api/identity/missions/<int:mid>/remediation/apply'),
    ('POST', '/api/identity/missions/<int:mid>/remediation/generate'),
    ('POST', '/api/identity/ollama/pull'),
    ('POST', '/api/identity/provider-status'),
    ('POST', '/api/identity/reflections/<int:rid>/approve'),
    ('POST', '/api/identity/reflections/<int:rid>/reject'),
    ('POST', '/api/identity/rules/<int:rid>/approve'),
    ('POST', '/api/identity/rules/<int:rid>/reject'),
    ('POST', '/api/identity/self-notes/<int:nid>/approve'),
    ('POST', '/api/identity/self-notes/<int:nid>/reject'),
})

def assert_dashboard_mount(app):
    state = app.config.get("qc_mount_debug")
    if not isinstance(state, dict) or state.get("errors") != []:
        raise AssertionError("dashboard blueprint mount failed")
    actual = {(method, rule.rule) for rule in app.url_map.iter_rules() for method in (rule.methods or ())}
    missing = REQUIRED_DASHBOARD_ROUTES - actual
    if missing:
        raise AssertionError("dashboard route/method contract incomplete: " + repr(sorted(missing)))
    return len(REQUIRED_DASHBOARD_ROUTES)
