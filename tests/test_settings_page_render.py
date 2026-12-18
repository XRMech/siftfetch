"""Opt-in render and keyboard check of the settings page in a real off-screen browser.

Skipped unless Playwright is installed (the ``browser`` extra plus ``playwright install chromium``) and
SIFTFETCH_BROWSER_TESTS=1. Screenshots at 320 and 1280 CSS px, light and dark, and 200% zoom go to
SIFTFETCH_UI_EVIDENCE when set, otherwise to the test's temporary folder; view them before calling UI work done.
"""
import json
import os
from pathlib import Path

import pytest

pytest.importorskip('playwright.sync_api')
if os.environ.get('SIFTFETCH_BROWSER_TESTS') != '1':
    pytest.skip('set SIFTFETCH_BROWSER_TESTS=1 to run the real-browser page check', allow_module_level=True)

from playwright.sync_api import expect, sync_playwright  # noqa: E402

from siftfetch import cli, egress_policy as ep, management, settings_model, settings_ui  # noqa: E402

PAGE = Path(__file__).resolve().parents[1] / 'src' / 'siftfetch' / 'settings_page'
SCREENS = ('overview', 'protections', 'checks', 'remove')
VIEWS = ((320, 'light', 1), (320, 'dark', 1), (1280, 'light', 1), (1280, 'dark', 1), (640, 'light', 2))


@pytest.fixture
def server(tmp_path, monkeypatch):
    home = tmp_path / 'home'
    home.mkdir()
    monkeypatch.setattr(Path, 'home', lambda: home)
    monkeypatch.delenv('CLAUDE_CONFIG_DIR', raising=False)
    monkeypatch.delenv('CODEX_HOME', raising=False)
    monkeypatch.setattr(ep, '_cached', None)
    monkeypatch.setattr(management, 'temporary_interpreter', lambda: False)
    monkeypatch.setattr(settings_ui, 'PAGE_DIR', PAGE)
    session = settings_model.Session(home, open_editor=lambda path: None, which=lambda name: None)
    cli.initialize()
    ep._cached = None
    srv = settings_ui.start(session=session, poll=0.05)
    yield srv
    srv.close()
    assert srv.wait(5)


@pytest.fixture
def evidence(tmp_path):
    folder = Path(os.environ.get('SIFTFETCH_UI_EVIDENCE') or tmp_path / 'evidence')
    folder.mkdir(parents=True, exist_ok=True)
    return folder


@pytest.fixture
def browser():
    with sync_playwright() as playwright:
        # Edge-only installations can run the same checks without downloading another browser.
        channel = "msedge" if os.environ.get("SIFTFETCH_TEST_EDGE") == "1" else None
        chromium = playwright.chromium.launch(channel=channel)
        yield chromium
        chromium.close()


def open_page(browser, server, width, scheme, scale):
    context = browser.new_context(viewport={'width': width, 'height': 900}, device_scale_factor=scale,
                                  color_scheme=scheme, reduced_motion='reduce')
    page = context.new_page()
    errors = []
    page.on('pageerror', lambda exc: errors.append(str(exc)))
    page.goto(server.url)
    expect(page.locator('#main')).to_have_attribute('aria-busy', 'false')
    return page, errors


def test_research_controls_are_scoped_to_the_waiting_tab(browser, server, evidence, monkeypatch):
    from siftfetch import collaboration
    monkeypatch.setenv("SIFTFETCH_RESEARCH_KEY", "cd" * 32)
    site = "site:publisher.example"
    ticket = collaboration.reserve_window(site)
    collaboration.window(site, ticket, "waiting")
    for width, scheme in ((320, "dark"), (1280, "light")):
        page, errors = open_page(browser, server, width, scheme, 1)
        page.get_by_role("button", name="Checks", exact=True).click()
        focus = page.get_by_role("button", name="Show Edge tab")
        expect(focus).to_be_visible()
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        page.screenshot(path=str(evidence / f"research-{width}.png"), full_page=True)
        focus.focus()
        page.keyboard.press("Enter")
        expect(page.locator("#research-status")).to_have_text("Request queued for Edge.")
        assert collaboration.window(site, ticket, "poll") == "focus"
        assert not errors
        page.context.close()


def test_should_render_every_screen_at_each_width_and_theme(browser, server, evidence):
    for width, scheme, scale in VIEWS:
        page, errors = open_page(browser, server, width, scheme, scale)
        assert '#s=' not in page.url
        for screen in SCREENS:
            page.get_by_role('button', name={'overview': 'Overview', 'protections': 'Protections', 'checks': 'Checks',
                                             'remove': 'Remove'}[screen], exact=True).click()
            expect(page.locator(f'#h-{screen}')).to_be_focused()
            assert page.evaluate('document.documentElement.scrollWidth - window.innerWidth') <= 0
            page.screenshot(path=str(evidence / f'{screen}-{width}-{scheme}-x{scale}.png'), full_page=True)
            (evidence / f'{screen}-{width}-{scheme}-x{scale}.aria.yml').write_text(
                page.locator('body').aria_snapshot(), encoding='utf-8')
        assert errors == []
        page.context.close()


def test_should_raise_a_protection_by_keyboard_through_review(browser, server, evidence):
    page, errors = open_page(browser, server, 1280, 'light', 1)
    page.get_by_role('button', name='Protections', exact=True).focus()
    page.keyboard.press('Enter')
    switch = page.get_by_role('switch', name="Guard lock: stop agents editing SiftFetch's protection settings")
    expect(switch).not_to_be_checked()
    for _ in range(80):
        page.keyboard.press('Tab')
        if page.evaluate('document.activeElement.id') == 'ctl-T11':
            break
    expect(switch).to_be_focused()
    page.keyboard.press('Space')
    dialog = page.get_by_role('dialog', name='Review changes')
    expect(dialog).to_be_visible()
    expect(switch).not_to_be_checked()
    page.screenshot(path=str(evidence / 'keyboard-review.png'))
    dialog.get_by_role('button', name='Apply').focus()
    page.keyboard.press('Enter')
    expect(page.get_by_role('dialog', name='Result')).to_contain_text('confirmed in your settings file')
    page.keyboard.press('Escape')
    expect(switch).to_be_focused()
    expect(switch).to_be_checked()
    assert json.loads(json.dumps(errors)) == []


def test_should_open_the_owner_step_when_a_protection_is_turned_off(browser, server):
    page, _ = open_page(browser, server, 320, 'dark', 1)
    page.get_by_role('button', name='Protections', exact=True).click()
    switch = page.get_by_role('switch', name='Use signed-in logins only while you are present')
    switch.focus()
    page.keyboard.press('Space')
    # No native confirmer is injected, so this lowering is refused and surfaced in Review changes;
    # the owner step (with the policy key) is reached through "How to change it yourself".
    review = page.get_by_role('dialog', name='Review changes')
    expect(review).to_be_visible()
    expect(switch).to_be_checked()
    review.get_by_role('button', name='How to change it yourself').click()
    owner = page.get_by_role('dialog')
    expect(owner).to_contain_text('cookies_attended_only')
    expect(switch).to_be_checked()
    page.keyboard.press('Escape')
    expect(switch).to_be_focused()


def test_should_show_a_field_error_and_keep_the_typed_site(browser, server):
    page, _ = open_page(browser, server, 320, 'light', 1)
    page.get_by_role('button', name='Protections', exact=True).click()
    field = page.get_by_role('textbox', name='Site to block')
    field.fill('http://bad.example/path')
    field.press('Enter')
    expect(page.locator('#error-T7')).to_be_visible()
    expect(field).to_have_value('http://bad.example/path')
    expect(field).to_have_attribute('aria-invalid', 'true')
