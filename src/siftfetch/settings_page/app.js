/* SiftFetch settings window.
 *
 * Rules this file keeps (tests/test_settings_page.py checks them):
 * - Every text from the server is untrusted and enters the page through textContent or
 *   a text node. No HTML parsing calls, no eval, no inline style.
 * - The session token arrives in the URL fragment, is removed from the address bar at
 *   once, lives only in memory and goes out only as the X-SiftFetch-Session header.
 * - Nothing is written on a single click: every change is planned, reviewed, then applied.
 *   A weakening or removal is applied only after a system confirmation window that the
 *   server raises itself; this page can neither show, answer nor skip it.
 * - Page strings live in TEXT and ERROR_TEXT so a translation does not touch markup.
 *   ERROR_TEXT mirrors settings_model.ERRORS; a test fails when the two differ.
 */
'use strict';

(function () {
  const TEXT = Object.freeze({
    pageTitle: 'SiftFetch settings',
    navLabel: 'Settings sections',
    navOverview: 'Overview',
    navProtections: 'Protections',
    navChecks: 'Checks',
    researchTitle: 'Research activity',
    settingsChecks: 'Protection checks',
    researchOff: 'Sharing is off. Start settings and your agents with the same SIFTFETCH_RESEARCH_KEY to coordinate public reads.',
    researchEmpty: 'No recent public reads in this group.',
    researchBusy: 'Reading research activity…',
    researchError: 'Research activity is unavailable. Check your data folder and refresh.',
    researchIntro: 'Latest activity by site and process. Finish verification in Edge, then ask the original agent to resume.',
    researchFocus: 'Show Edge tab',
    researchSkip: 'Skip this site for 15 minutes',
    researchRefresh: 'Refresh activity',
    researchAccepted: 'Request queued for Edge.',
    researchWaiting: 'Verification needed in Edge',
    researchStale: 'The check changed. Refresh activity.',
    researchStates: {
      reading: 'Reading', read: 'Read complete', failed: 'Read failed', reused: 'Reused public copy',
      login: 'Sign-in required', limited: 'Wait until', opening: 'Opening Edge', waiting: 'Verification needed',
      ready: 'Edge ready in original session', declined: 'Skipped until', restricted: 'Access restricted',
      thin: 'Incomplete page', policy: 'Local browser rules blocked a request',
    },
    navRemove: 'Remove',
    navClose: 'Close',
    loading: 'Reading your settings…',
    detailsSummary: 'Details',
    detailsCode: 'Code: ',
    problemPrefix: 'Problem: ',
    whatToDoPrefix: 'What to do: ',
    neverAsks: 'SiftFetch settings never ask you to type a private value.',
    modePrefix: 'Settings source: ',
    modeStandalone: 'Settings file in your profile',
    modeSuite: 'Managed by your security suite',
    modeBlocked: 'Read-only: your security suite controls these settings',
    readOnlyNote: 'This window is read-only. Change these settings in your security suite.',
    levelPrefix: 'Protection level: ',
    levelWillApply: 'Protection level, once an app is turned on: ',
    levelUnknown: 'Unknown until your settings file can be read',
    levelReadOnly: 'Not shown: your security suite controls these settings',
    routeNone: 'Not protected yet: no app sends its web access through SiftFetch, so nothing is checked. Turn SiftFetch on for Claude Code or Codex on the Protections screen.',
    routeNoneFresh: 'Not protected yet: no app sends its web access through SiftFetch, so nothing is checked. Choose your apps in Set up below.',
    routeSome: 'SiftFetch checks the web access of: ',
    goProtections: 'Go to Protections',
    clientsTitle: 'Your agent apps',
    clientUser: 'for your user account',
    clientProject: 'for this project',
    notFound: 'not found on this computer',
    noClients: 'No agent apps found on this computer. You can still turn SiftFetch on for one; it writes the settings the app will read once you install it.',
    setupTitle: 'Set up SiftFetch',
    setupIntro: 'SiftFetch has no settings files yet. Choose what to set up; you will see every change before anything is written.',
    setupClients: 'Apps to route through SiftFetch',
    setupScope: 'Where to write the app settings',
    setupScopeUser: 'Your user account',
    setupScopeProject: 'This project only (Claude Code)',
    setupLevel: 'Protection level',
    setupReview: 'Review set-up',
    setupNoClient: 'Choose at least one app to set up.',
    setupCodexProject: 'Codex can only be set up for your user account.',
    runChecks: 'Run checks',
    checkAgain: 'Check again',
    openEditor: 'Open in editor',
    goSetup: 'Go to Set up',
    fixSettings: 'Fix your settings file',
    protectionsIntro: 'One row per protection, with its state in words. Changing a control opens a review first; nothing is written until you choose Apply. Making a protection weaker also asks you in a system confirmation window.',
    levelTitle: 'Protection level',
    levelIntro: 'Choosing a level makes weaker settings stronger and leaves settings that are already stronger as they are.',
    levelCurrent: 'Now: ',
    levelSelected: 'Selected: ',
    levelSelectedTail: '. Nothing changes until you review it.',
    reviewThis: 'Review this change',
    seeOwnerStep: 'How to change it yourself',
    protectsPrefix: 'Protects against: ',
    unavailablePrefix: 'Unavailable: ',
    turnOnFor: 'Turn on for ',
    repairFor: 'Repair ',
    repairHint: 'Choose ',
    repairHintTail: ' above.',
    projectSuffix: ' (this project)',
    turnOffFor: 'Turn off for ',
    replaceEntry: 'Replace SiftFetch’s entry',
    rewriteFile: 'Rewrite this file',
    showInFolder: 'Show this file in its folder',
    shownInFolder: 'Your file manager opened at the file.',
    makeWritable: 'Make this file writable and try again',
    restoreBackup: 'Restore the backup SiftFetch made on ',
    detailsCause: 'Cause: ',
    matchLevel: 'Make the stronger settings match too',
    matchStandard: 'Make every setting match Standard',
    projectStatePrefix: 'For this project: ',
    liveForClient: 'Checks you do yourself:',
    siteLabel: 'Site to block',
    siteHint: 'A site name such as example.com. Typing a name never shows the sites already blocked.',
    siteAdd: 'Add',
    siteEmpty: 'Type a site name first, such as example.com.',
    unblockLabel: 'Site to unblock',
    unblockHint: 'Type the exact name you blocked. The list of blocked sites is never shown.',
    unblock: 'Unblock',
    typedPrefix: 'You typed: ',
    infoTitle: 'Values and allowances (counts only)',
    infoEdit: 'Edit in your editor',
    countsExact: ' exact, ',
    countsSoft: ' soft',
    countLogins: 'Login sites: ',
    countEndpoints: 'Local endpoints: ',
    countTools: 'Trusted local MCP tools: ',
    countGrants: 'Disclosure grants: ',
    countGrantsActive: ' active, ',
    countGrantsExpired: ' expired',
    reviewTitle: 'Review changes',
    reviewIntro: 'Nothing has been written yet. This is exactly what Apply will write.',
    reviewNothing: 'Nothing will be written for this request.',
    reviewChanges: 'Changes',
    reviewFiles: 'Files that change: ',
    reviewRefused: 'Not possible from this window',
    reviewNotes: 'Before and after you apply',
    reviewWeakens: 'Weaker: ',
    confirmTitle: 'A system confirmation window will appear',
    resultNothing: 'Nothing was changed.',
    fallbackTitle: 'Make the change yourself',
    apply: 'Apply',
    applying: 'Applying…',
    cancel: 'Cancel',
    close: 'Close',
    done: 'Done',
    planning: 'Preparing the review…',
    resultTitle: 'Result',
    resultWritten: 'Written: ',
    resultRefused: 'Not written: ',
    readBackPrefix: 'Setting now: ',
    checksRanPrefix: 'Checks ran: ',
    openChecks: 'Open Checks',
    ownerTitlePrefix: 'Change it yourself: ',
    ownerIntro: 'You make this change yourself, in your own editor or terminal.',
    ownerSteps: 'Choose Open in editor, or open the file yourself. Make the change below, save the file, then choose Check again.',
    ownerFile: 'File',
    ownerKey: 'Setting',
    ownerNewText: 'What to change',
    ownerInside: 'Inside',
    ownerLook: 'Find this line',
    ownerChange: 'Change it to',
    ownerMissingJson: 'Not in the file? Then the setting has its default value: add the new line inside the outer { } (or inside the section above), with a comma after the line before it.',
    ownerMissingToml: 'Not in the file? Then the setting has its default value: add the new line above the first [section] (or under the section above).',
    ownerCommand: 'Command to run in a terminal',
    ownerOpened: 'Your editor was asked to open the file.',
    ownerNow: 'Now: ',
    copy: 'Copy',
    copied: 'Copied.',
    copyManual: 'The command is selected. Press Ctrl+C to copy it.',
    checksIntro: 'SiftFetch reads the settings files and reports what it finds. Files cannot prove that an app restarted or follows a rule; for that, use the checks you do yourself, below.',
    checksNotRun: 'Checks have not run yet in this window.',
    checksRunning: 'Running checks…',
    checksPassed: ' passed, ',
    checksFailed: ' need attention, ',
    checksNotes: ' notes',
    statusPass: 'Passed',
    statusFail: 'Needs attention',
    statusInfo: 'Note',
    checkName: 'Show which check',
    checkNames: 'Show which checks',
    checksPassedCount: ' checks passed.',
    groupGeneral: 'SiftFetch itself',
    groupClaude: 'Claude Code',
    groupClaudeProject: 'Claude Code, this project',
    groupCodex: 'Codex',
    groupOther: 'Other',
    liveTitle: 'Checks you do yourself',
    liveIntro: 'Do these after restarting the app; this window cannot see inside the apps.',
    removeIntro: 'Removing SiftFetch from an app makes protection weaker: the app can then read web pages without SiftFetch checking them. You see what removal changes first, and a system confirmation window asks you before anything is written.',
    removeLoading: 'Counting SiftFetch entries…',
    removeFound: 'Found',
    removeKept: 'Left as it is',
    removeFiles: 'Files that would change: ',
    removeButton: 'Remove SiftFetch from ',
    removeNoConfirm: 'No system confirmation window can be shown here, so removal is a step you take yourself:',
    startTitle: 'Open this window without a terminal',
    shortcutAdd: 'Add the shortcut',
    shortcutUpdate: 'Update the shortcut',
    shortcutRemove: 'Remove the shortcut',
    scopeTitle: 'Where app settings are written',
    scopeUser: 'All my projects (your user settings)',
    scopeAnd: ', and ',
    scopeProjectPrefix: 'one project: ',
    chooseProject: 'Choose a project folder',
    chooseAnother: 'Choose another folder',
    useAllProjects: 'Use all my projects',
    projectIntro: 'A folder picker from your operating system opens; this page never asks you to type a path. Codex can only be set up for your user account.',
    projectNone: 'No folder was chosen; nothing changed.',
    createMissing: 'Create the missing files',
    launchersTitle: 'SiftFetch’s launchers are missing',
    launchersNote: 'This reinstalls SiftFetch with the Python this window uses; type it in PowerShell, from any folder. Installing the package is the one step that stays in a terminal.',
    closedTitle: 'Settings closed',
    closedBody: 'The settings window has stopped. You can close this tab, and open SiftFetch settings again whenever you need it.',
    closing: 'Closing…',
    sessionPrefix: 'Settings window: ',
    announceLoaded: 'Settings loaded.',
    announceScreen: ' screen.',
    announceApplied: 'Apply finished. ',
    announceChecks: 'Checks finished. ',
  });

  // Words for every error code, used when the server sent none (no answer, a 403
  // before any body, or the page's own server-gone). The server's own words and
  // next step, fixed text from settings_model.ERRORS, are shown when present.
  // [what happened, what to do].
  const ERROR_TEXT = Object.freeze({
    'policy-unreadable': ['SiftFetch can’t read its settings file, so web access through SiftFetch is blocked until it is fixed.',
      'Choose Open in editor, fix the setting the details name, save, then choose Check again.'],
    'identifiers-missing': ['There is no protected-values file, so web access through SiftFetch is blocked.',
      'Choose Go to Set up, or Create the missing files: either adds only the files that are missing and changes none that exist.'],
    'refused-not-tightening': ['SiftFetch couldn’t confirm that this change only makes protection stronger, so nothing was written.',
      'Choose Check again. If it happens again, SiftFetch’s settings file is laid out in a way it can’t edit in place; the details name the cause.'],
    'partial-write': ['Some files were written before a failure. Backups were kept.',
      'Run checks to see what changed, and keep the backups.'],
    'write-failed': ['A file could not be written (unsafe path, link or disk error). Nothing changed.',
      'Check that the folder exists and you can save files in it, then choose Apply again.'],
    'client-changed': ['Claude Code changed its settings file while SiftFetch was writing.',
      'Close Claude Code completely, then choose Apply again.'],
    'client-malformed': ['An app’s settings file isn’t valid, so nothing was written.',
      'Repair the file or restore it from its backup, then try again.'],
    'entry-differs': ['SiftFetch’s entry in the app’s settings differs from the one this version writes (an older install, or an edit by hand).',
      'Choose Replace SiftFetch’s entry. A system confirmation window asks you first, and a backup of the file is kept.'],
    'client-layout': ['An app’s settings file is laid out in a way SiftFetch can’t edit in place.',
      'Choose Rewrite this file: your settings are kept, comments and layout in it are not; a backup is saved first.'],
    'policy-layout': ['SiftFetch’s own settings file is laid out in a way SiftFetch can’t edit in place.',
      'Choose Rewrite this file: your settings are kept, comments and layout in it are not; a backup is saved first.'],
    'reveal-unavailable': ['This window can’t open a file manager here.',
      'The problem above names the file and its folder.'],
    'reveal-failed': ['The file manager didn’t open.', 'The problem above names the file and its folder.'],
    'file-link': ['An app’s settings file is a link or junction, so SiftFetch won’t write through it.',
      'Replace the link with the file it points to, then choose Check again.'],
    'file-unreadable': ['SiftFetch can’t open an app’s settings file.',
      'Close any program that has the file open, then choose Check again.'],
    'file-not-json': ['An app’s settings file isn’t valid JSON, so the app can’t read it either.',
      'Choose Restore the backup when one is offered; otherwise correct the file, then choose Check again.'],
    'file-not-toml': ['An app’s settings file isn’t valid TOML, so the app can’t read it either.',
      'Choose Restore the backup when one is offered; otherwise correct the file, then choose Check again.'],
    'file-shape': ['Part of an app’s settings file isn’t the kind of value the app expects, so SiftFetch can’t add its entry without replacing it.',
      'Correct the part the problem names, then choose Check again.'],
    'file-read-only': ['An app’s settings file is read-only, so SiftFetch can’t change it.',
      'Clear Read-only in the file’s Properties, then choose Check again.'],
    'verify-failed': ['SiftFetch read the file back and found a setting it didn’t mean to change, so it put the file back as it was. Nothing was changed.',
      'Choose Check again. The details name the file, so you can report it.'],
    'rewrite-failed': ['SiftFetch couldn’t rewrite the file with every setting kept, so nothing was changed.',
      'Choose Check again. The details name the file, so you can report it.'],
    'inside-policy-folder': ['An app’s settings file is inside SiftFetch’s own settings folder, which SiftFetch never writes for an app.',
      'Point CLAUDE_CONFIG_DIR or CODEX_HOME somewhere else, then open SiftFetch settings again.'],
    'confirmation-declined': ['You answered No (or Cancel) in the system confirmation window, so nothing was changed.',
      'Nothing more to do. To make the change, choose it again and answer Yes.'],
    'confirmation-timeout': ['The system confirmation window got no answer within 2 minutes, so nothing was changed.',
      'Choose the change again, and answer the confirmation window when it appears.'],
    'confirmation-unavailable': ['No system confirmation window can be shown here (no desktop, or the dialog tool is missing), so nothing was changed.',
      'Make the change yourself with the steps shown.'],
    'confirmation-failed': ['The system confirmation window failed to open, so nothing was changed.',
      'Make the change yourself with the steps shown.'],
    'apply-busy': ['Another change is waiting for its system confirmation window, so this one was not applied.',
      'Answer the open confirmation window first, then choose Apply again.'],
    'picker-unavailable': ['No folder picker can be shown here.',
      'Start the window for one project instead, with the command shown.'],
    'project-refused': ['That folder can’t be used as a project here.',
      'Choose a regular folder outside SiftFetch’s settings folder.'],
    'shortcut-failed': ['The shortcut could not be written.',
      'Check that you can save files in your Start Menu or applications folder, then try again.'],
    'temporary-python': ['SiftFetch is running from a temporary Python, so it can’t set itself up in an app.',
      'Install SiftFetch with pipx or uv tool install, then open SiftFetch settings again.'],
    'config-dir-relative': ['CLAUDE_CONFIG_DIR or CODEX_HOME is set to a relative path.',
      'Make it an absolute path, then open SiftFetch settings again.'],
    'value-checks-off-by-config': ['Checks for your private values are turned off in your settings file.',
      'Turn them on under Your private values; that makes protection stronger.'],
    'value-checks-off-by-environment': ['SIFTFETCH_ENABLED=0 is set where this window started, which turns private-value checks off.',
      'Remove it from the environment that starts your apps. This window never changes it.'],
    'suite-manifest-unreadable': ['The security-suite manifest (~/.agent-security-suite/manifest.json) can’t be read, so these settings are read-only and checked web access is blocked.',
      'If you installed a security suite, repair or reinstall it. If you didn’t, rename that file in File Explorer. Then choose Check again.'],
    'suite-settings-unsupported': ['Your security suite manages these settings, and this SiftFetch version can’t read them.',
      'Update SiftFetch, then change these settings in your security suite.'],
    'editor-failed': ['The editor didn’t start.', 'Open the file shown above yourself.'],
    'session-ended': ['The session ended: the window was closed, sat idle for 15 minutes, or this tab has no valid session.',
      'Close this tab, then open SiftFetch settings again. Reloading this tab does not bring the session back.'],
    'bad-request': ['The page sent a request the settings window refuses.',
      'Close this tab, then open SiftFetch settings again.'],
    'server-gone': ['The settings window has stopped answering: it was closed, timed out, or its terminal was closed.',
      'Close this tab, then open SiftFetch settings again.'],
  });

  const ROUTES = Object.freeze({
    state: '/api/state',
    plan: '/api/plan',
    apply: '/api/apply',
    ownerStep: '/api/owner-step',
    checks: '/api/checks',
    project: '/api/project',
    reveal: '/api/reveal',
    remove: '/api/remove',
    heartbeat: '/api/heartbeat',
    research: '/api/research',
    verification: '/api/verification',
    close: '/api/close',
  });

  // The navigation is built from this one list.
  const NAV = Object.freeze([
    { id: 'overview', text: 'navOverview' },
    { id: 'protections', text: 'navProtections' },
    { id: 'checks', text: 'navChecks' },
    { id: 'remove', text: 'navRemove' },
  ]);

  // The left rule repeats the written state; the words always carry it.
  const STATE_RULE = Object.freeze({
    'on': 'rule-solid', 'files-checked': 'rule-solid', 'configured-pending': 'rule-dashed', 'partly': 'rule-dashed',
    'off': '', 'not-set-up': '', 'unavailable': 'rule-dotted', 'managed': 'rule-dotted', 'blocked': 'rule-dotted',
  });
  const STATE_TONE = Object.freeze({
    'on': 'state-ok', 'files-checked': 'state-ok', 'configured-pending': 'state-pending', 'partly': 'state-pending',
    'blocked': 'state-error',
  });
  const CHECK_GROUPS = Object.freeze({
    'general': 'groupGeneral', 'claude': 'groupClaude', 'claude project': 'groupClaudeProject', 'codex': 'groupCodex',
  });
  const CLIENT_TOGGLE = Object.freeze({ claude: 'T1', codex: 'T2' });
  const ROUTED_STATES = Object.freeze(['files-checked', 'configured-pending', 'partly']);
  const HEARTBEAT_MS = 60 * 1000;  // the server exits after 15 idle minutes; one beat a minute keeps a visible page alive
  const TOKEN_PATTERN = /^[A-Za-z0-9_-]{20,128}$/;

  const app = {
    token: null,
    state: null,
    checks: null,
    screen: 'overview',
    busy: false,
    ended: false,
    heartbeat: null,
    researchTimer: null,
    returnFocus: [],
    pending: Object.create(null),
  };

  class PageError extends Error {
    constructor(code, detail, data) {
      super(code);
      this.code = code;
      this.detail = detail || null;
      this.data = data && typeof data === 'object' ? data : null;
    }
  }

  // --- DOM helpers: text only ---------------------------------------------------------

  const byId = (id) => document.getElementById(id);

  function el(tag, props, ...kids) {
    const node = document.createElement(tag);
    if (props) {
      for (const [key, value] of Object.entries(props)) {
        if (value === null || value === undefined || value === false) continue;
        if (key === 'style' || (key !== 'on' && /^on/i.test(key))) throw new Error('refused attribute');
        if (key === 'text') node.textContent = String(value);
        else if (key === 'className') node.className = value;
        else if (key === 'on') for (const [event, fn] of Object.entries(value)) node.addEventListener(event, fn);
        else node.setAttribute(key, value === true ? '' : String(value));
      }
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }

  function clear(node) {
    node.replaceChildren();
    return node;
  }

  function str(value) {
    return typeof value === 'string' ? value : '';
  }

  function num(value) {
    return Number.isFinite(value) ? String(value) : '0';
  }

  function safeId(value) {
    return String(value).replace(/[^A-Za-z0-9-]/g, '-').slice(0, 64);
  }

  function announce(message) {
    const live = byId('live');
    live.textContent = '';
    window.setTimeout(() => { live.textContent = message; }, 60);
  }

  // Every action goes through here: a repeat while busy is ignored, the button stays
  // focusable and says it is busy, and nothing runs once the session ended.
  function guard(button, fn, busyText) {
    return async (event) => {
      if (event) event.preventDefault();
      if (app.busy || app.ended || button.getAttribute('aria-disabled') === 'true') return;
      app.busy = true;
      const label = button.textContent;
      button.setAttribute('aria-disabled', 'true');
      if (busyText) button.textContent = busyText;
      try {
        await fn();
      } catch (error) {
        if (!(error instanceof PageError)) throw error;
      } finally {
        app.busy = false;
        if (button.isConnected) {
          button.textContent = label;
          if (!app.ended) button.removeAttribute('aria-disabled');
        }
      }
    };
  }

  function makeButton(text, fn, options) {
    const opts = options || {};
    const button = el('button', {
      type: 'button', id: opts.id, className: 'button' + (opts.primary ? ' primary' : ''),
      'aria-describedby': opts.describedBy, text,
    });
    if (opts.disabled) button.setAttribute('aria-disabled', 'true');
    button.addEventListener('click', guard(button, fn, opts.busyText));
    return button;
  }

  function makeSwitch(id, labelText, checked, options) {
    const opts = options || {};
    const input = el('input', {
      type: 'checkbox', role: 'switch', id, 'aria-describedby': opts.describedBy, disabled: !!opts.disabled,
    });
    input.checked = checked;
    const label = el('label', { className: 'switch row-label', for: id }, input, el('span', { text: labelText }));
    return { label, input };
  }

  function makeRadio(name, id, labelText, value, checked, disabled) {
    const input = el('input', { type: 'radio', name, id, value: String(value), disabled: !!disabled });
    input.checked = checked;
    const label = el('label', { className: 'choice', for: id }, input, el('span', { text: labelText }));
    return { label, input };
  }

  function makeCheckbox(id, labelText, checked) {
    const input = el('input', { type: 'checkbox', id });
    input.checked = checked;
    const label = el('label', { className: 'choice', for: id }, input, el('span', { text: labelText }));
    return { label, input };
  }

  function makeTextField(id, labelText, options) {
    const opts = options || {};
    const input = el('input', {
      type: 'text', id, className: 'text-input', autocomplete: 'off',
      inputmode: opts.inputmode, spellcheck: 'false', autocapitalize: 'off',
      'aria-describedby': opts.describedBy,
    });
    const box = el('div', { className: 'field-box' }, el('label', { className: 'field-label', for: id, text: labelText }), input);
    return { box, input };
  }

  // The command is shown as wrapping text, never in a one-line field: at 320 px or
  // with wider text spacing a field would scroll most of the command out of view.
  function copyField(id, labelText, command) {
    const labelId = id + '-label';
    const code = el('code', { className: 'command', id, 'aria-labelledby': labelId, text: command });
    const button = makeButton(TEXT.copy, async () => {
      try {
        await navigator.clipboard.writeText(command);
        announce(TEXT.copied);
      } catch (error) {
        const range = document.createRange();
        range.selectNodeContents(code);
        const selection = window.getSelection();
        selection.removeAllRanges();
        selection.addRange(range);
        announce(TEXT.copyManual);
      }
    }, { id: id + '-copy', describedBy: labelId });
    return el('div', { className: 'command-box' },
      el('p', { className: 'field-label', id: labelId, text: labelText }), code, el('div', { className: 'row-actions' }, button));
  }

  // One helper renders every error, so the error path itself cannot fail to render.
  // The server's words come first: it knows the exact case (a refused site name, a
  // client named in a command). The fixed table covers a missing or empty answer.
  function errorBlock(code, detail, extraDetail) {
    const known = Object.prototype.hasOwnProperty.call(ERROR_TEXT, code) ? code : null;
    const fallback = ERROR_TEXT[known || 'bad-request'];
    const what = str(detail && detail.words) || fallback[0];
    const next = str(detail && detail.what_to_do) || fallback[1];
    const details = el('details', null, el('summary', { text: TEXT.detailsSummary }),
      el('p', { className: 'mono', text: TEXT.detailsCode + (known || str(code) || 'bad-request') }),
      // The server's cause names the exact case (the code and the file, home-relative).
      (extraDetail || str(detail && detail.cause)) ? el('p', { className: 'mono', text: TEXT.detailsCause + (extraDetail || str(detail.cause)) }) : null);
    return el('div', { className: 'notice' },
      el('p', { className: 'problem-title', text: TEXT.problemPrefix + what }),
      el('p', { text: TEXT.whatToDoPrefix + next }), details);
  }

  // --- the session and the server -----------------------------------------------------

  function takeToken() {
    const hash = window.location.hash;
    let token = null;
    if (hash.startsWith('#s=') && TOKEN_PATTERN.test(hash.slice(3))) token = hash.slice(3);
    if (hash) window.history.replaceState(null, '', window.location.pathname + window.location.search);
    return token;
  }

  async function api(method, path, body) {
    if (app.ended) throw new PageError(app.ended);
    const headers = { 'X-SiftFetch-Session': app.token };
    const init = { method, headers, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error' };
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body || {});
    }
    let response;
    try {
      response = await window.fetch(path, init);
    } catch (error) {
      endSession('server-gone');
      throw new PageError('server-gone');
    }
    let data = null;
    try {
      data = await response.json();
    } catch (error) {
      data = null;
    }
    if (response.status === 403) {
      endSession('session-ended');
      throw new PageError('session-ended');
    }
    const problem = data && typeof data === 'object' && data.error && typeof data.error === 'object' ? data.error : null;
    if (!response.ok) throw new PageError(problem && typeof problem.code === 'string' ? problem.code : 'bad-request', problem, data);
    if (!data || typeof data !== 'object' || Array.isArray(data)) throw new PageError('bad-request');
    return data;
  }

  function endSession(code) {
    if (app.ended) return;
    app.ended = code;
    window.clearInterval(app.heartbeat);
    window.clearInterval(app.researchTimer);
    for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
    for (const button of document.querySelectorAll('button')) button.setAttribute('aria-disabled', 'true');
    for (const input of document.querySelectorAll('main input')) input.disabled = true;
    const [what, next] = ERROR_TEXT[code];
    byId('session-title').textContent = TEXT.problemPrefix + what;
    byId('session-what').textContent = '';
    byId('session-next').textContent = TEXT.whatToDoPrefix + next;
    byId('session-code').textContent = TEXT.detailsCode + code;
    const notice = byId('session-notice');
    notice.hidden = false;
    byId('loading').hidden = true;
    byId('main').setAttribute('aria-busy', 'false');
    notice.setAttribute('tabindex', '-1');
    notice.focus();
    announce(TEXT.sessionPrefix + what + ' ' + next);
  }

  async function loadState() {
    app.state = await api('GET', ROUTES.state);
    renderAll();
    return app.state;
  }

  async function runChecks() {
    clear(byId('checks-list'));
    byId('checks-summary').textContent = TEXT.checksRunning;
    try {
      app.checks = await api('POST', ROUTES.checks, {});
    } catch (error) {
      byId('checks-summary').textContent = '';
      if (!app.ended) byId('checks-list').append(errorBlock(error.code, error.detail));
      throw error;
    }
    keepFocus(renderChecks);
    return app.checks;
  }

  // --- navigation ---------------------------------------------------------------------

  function renderNav() {
    const list = clear(byId('nav-list'));
    for (const item of NAV) {
      const button = el('button', { type: 'button', className: 'nav-item', id: 'nav-' + item.id, text: TEXT[item.text] });
      if (item.id === app.screen) button.setAttribute('aria-current', 'page');
      button.addEventListener('click', () => { if (!app.ended) showScreen(item.id, true); });
      list.append(el('li', null, button));
    }
    const close = el('button', { type: 'button', className: 'nav-item nav-close', id: 'nav-close', text: TEXT.navClose });
    close.addEventListener('click', guard(close, closeWindow, TEXT.closing));
    list.append(el('li', null, close));
  }

  function showScreen(id, focus) {
    app.screen = id;
    for (const screen of document.querySelectorAll('.screen')) screen.hidden = screen.id !== 'screen-' + id;
    for (const button of document.querySelectorAll('.nav-item')) {
      if (button.id === 'nav-' + id) button.setAttribute('aria-current', 'page');
      else button.removeAttribute('aria-current');
    }
    if (id === 'remove') loadRemove().catch(() => {});
      if (id === 'checks') researchActivity();
    if (focus) {
      const heading = byId('h-' + id);
      if (heading) heading.focus();
      const entry = NAV.find((item) => item.id === id);
      if (entry) announce(TEXT[entry.text] + TEXT.announceScreen);
    }
  }

  async function closeWindow() {
    try {
      await api('POST', ROUTES.close, {});
    } catch (error) {
      if (error.code !== 'server-gone') throw error;
    }
    app.ended = 'closed';
    window.clearInterval(app.heartbeat);
    for (const button of document.querySelectorAll('button')) button.setAttribute('aria-disabled', 'true');
    byId('nav').hidden = true;
    showScreen('closed', true);
    announce(TEXT.closedTitle + '. ' + TEXT.closedBody);
  }

  // --- overview -----------------------------------------------------------------------

  // A re-render replaces controls; focus goes back to the control with the same id.
  function keepFocus(render) {
    const active = document.activeElement;
    const id = active && active.id && !active.closest('dialog') ? active.id : null;
    render();
    if (id && document.activeElement !== byId(id)) {
      const again = byId(id);
      if (again && !again.closest('[hidden]')) again.focus();
    }
  }

  function renderAll() {
    keepFocus(() => {
      renderNav();
      renderOverview();
      renderProtections();
      renderLive();
      if (app.checks) renderChecks();
    });
  }

  function modeWords(state) {
    if (state.mode === 'suite') return TEXT.modeSuite;
    if (state.mode === 'blocked') return TEXT.modeBlocked;
    return TEXT.modeStandalone;
  }

  function topProblem(state) {
    if (state.blocked && typeof state.blocked === 'object') {
      const code = str(state.blocked.code);
      const match = (state.problems || []).find((p) => p && p.code === code);
      return { code, detail: state.blocked, extra: match ? str(match.detail) : '' };
    }
    const first = (state.problems || [])[0];
    if (first && typeof first === 'object') return { code: str(first.code), detail: first, extra: str(first.detail) };
    if (state.temporary_python) return { code: 'temporary-python', detail: null, extra: '' };
    return null;
  }

  // The file an editor fix opens: the protected-values or search-key file when the error names it, else the
  // settings file.
  function editorTarget(problem) {
    if (problem && /^identifiers\b/.test(problem.extra)) return 'protected-values';
    if (problem && /^search-api\b/.test(problem.extra)) return 'search-api-key';
    return 'allowances';
  }

  // The apps whose web access goes through SiftFetch: any scope set up, pending or partly set up.
  function routedApps(state) {
    const clients = state.clients && typeof state.clients === 'object' ? state.clients : {};
    return Object.keys(CLIENT_TOGGLE).filter((key) => {
      const scopes = clients[key] && typeof clients[key].scopes === 'object' ? clients[key].scopes : {};
      return Object.values(scopes).some((entry) => entry && ROUTED_STATES.includes(entry.state));
    }).map((key) => str(clients[key].name) || key);
  }

  function renderOverview() {
    const state = app.state;
    byId('never-asks').textContent = TEXT.neverAsks;
    // Lead with the true state: a level protects nothing until an app sends its web access through SiftFetch.
    const routed = state.read_only ? null : routedApps(state);
    const route = byId('route-line');
    route.hidden = routed === null;
    route.textContent = routed === null ? '' : routed.length ? TEXT.routeSome + routed.join(', ')
      : state.fresh ? TEXT.routeNoneFresh : TEXT.routeNone;
    const routeActions = clear(byId('route-actions'));
    if (routed && !routed.length && !state.fresh) {
      routeActions.append(makeButton(TEXT.goProtections, async () => { showScreen('protections', true); },
        { id: 'btn-go-protections', primary: true }));
    }
    byId('mode-line').textContent = TEXT.modePrefix + modeWords(state);
    byId('level-line').textContent = (state.level && routed && !routed.length ? TEXT.levelWillApply : TEXT.levelPrefix) +
      (state.level ? str(state.level.words) : state.read_only ? TEXT.levelReadOnly : TEXT.levelUnknown);

    const holder = clear(byId('top-problem'));
    if (state.read_only) holder.append(el('p', { className: 'status-line', text: TEXT.readOnlyNote }));
    const problem = topProblem(state);
    if (problem) {
      holder.append(errorBlock(problem.code, problem.detail, problem.extra));
      const actions = el('div', { className: 'row-actions' });
      if (problem.code === 'identifiers-missing' && state.fresh && !state.read_only) {
        actions.append(makeButton(TEXT.goSetup, async () => { byId('setup-review').focus(); }, { id: 'btn-go-setup' }));
      }
      if (problem.code === 'identifiers-missing' && state.can_initialize) {
        actions.append(makeButton(TEXT.createMissing, () => openReview({ initialize: true }, { focusIds: ['btn-create-missing'] }),
          { id: 'btn-create-missing', primary: true }));
      }
      if (problem.code === 'policy-unreadable') {
        const target = editorTarget(problem);
        actions.append(makeButton(TEXT.openEditor, () => openOwner(target, TEXT.fixSettings), { id: 'btn-problem-editor' }));
      }
      actions.append(makeButton(TEXT.checkAgain, checkAgain, { id: 'btn-problem-again' }));
      holder.append(actions);
    }

    const list = clear(byId('client-summary'));
    const clients = state.clients && typeof state.clients === 'object' ? state.clients : {};
    let detected = 0;
    for (const key of Object.keys(CLIENT_TOGGLE)) {
      const client = clients[key];
      if (!client || typeof client !== 'object') continue;
      if (client.detected) detected += 1;
      const scopes = client.scopes && typeof client.scopes === 'object' ? client.scopes : {};
      for (const scope of ['user', 'project']) {
        const entry = scopes[scope];
        if (!entry || typeof entry !== 'object') continue;
        const where = scope === 'project' ? TEXT.clientProject : TEXT.clientUser;
        const found = client.detected ? '' : ' (' + TEXT.notFound + ')';
        list.append(el('li', null, el('strong', { text: str(client.name) + ' ' + where + found + ': ' }), str(entry.words)));
      }
    }
    byId('clients-empty').hidden = detected > 0 || !!state.read_only;

    renderSetup(state, clients);
    renderScope(state);
    renderStart(state);
    const launchers = clear(byId('launchers-notice'));
    if (state.launchers && typeof state.launchers === 'object') {
      launchers.append(el('div', { className: 'notice info' },
        el('p', { className: 'row-label', text: TEXT.launchersTitle }),
        el('p', { text: str(state.launchers.words) }),
        state.launchers.command ? copyField('launchers-cmd', TEXT.ownerCommand, str(state.launchers.command)) : null,
        el('p', { className: 'row-note', text: TEXT.launchersNote })));
    }
    const actions = clear(byId('overview-actions'));
    actions.append(makeButton(TEXT.runChecks, async () => {
      showScreen('checks', true);
      await runChecks();
      announce(TEXT.announceChecks + byId('checks-summary').textContent);
    }, { id: 'btn-overview-checks', primary: !problem && !(routed && !routed.length && !state.fresh) }));
  }

  function renderSetup(state, clients) {
    const section = byId('setup');
    section.hidden = !(state.fresh && !state.read_only);
    if (section.hidden) return;
    const clientBox = clear(byId('setup-clients'));
    for (const key of Object.keys(CLIENT_TOGGLE)) {
      const client = clients[key] || {};
      const name = str(client.name) || key;
      const box = makeCheckbox('setup-client-' + key, name + (client.detected ? '' : ' (' + TEXT.notFound + ')'), !!client.detected);
      box.input.value = key;
      clientBox.append(box.label);
    }
    const scopes = Array.isArray(state.scopes) ? state.scopes : ['user'];
    byId('setup-scope-group').hidden = !scopes.includes('project');
    const scopeBox = clear(byId('setup-scopes'));
    scopeBox.append(makeRadio('setup-scope', 'setup-scope-user', TEXT.setupScopeUser, 'user', true).label);
    if (scopes.includes('project')) {
      scopeBox.append(makeRadio('setup-scope', 'setup-scope-project', TEXT.setupScopeProject, 'project', false).label);
    }
    const levelBox = clear(byId('setup-levels'));
    for (const level of Array.isArray(state.levels) ? state.levels : []) {
      if (!level || !['standard', 'lockdown'].includes(level.id)) continue;
      levelBox.append(makeRadio('setup-level', 'setup-level-' + level.id, str(level.words), level.id, level.id === 'standard').label);
    }
    const actions = clear(byId('setup-actions'));
    const review = makeButton(TEXT.setupReview, reviewSetup, { id: 'setup-review', primary: true, describedBy: 'setup-error' });
    actions.append(review);
  }

  // The project comes only from the system folder picker the server opens; the
  // page sends an action, never a path, and shows only the folder's name.
  function renderScope(state) {
    const holder = clear(byId('scope-body'));
    const section = byId('scope-section');
    section.hidden = !!state.read_only;
    if (section.hidden) return;
    const project = state.project && typeof state.project === 'object' ? str(state.project.name) : '';
    holder.append(el('p', { className: 'status-line', id: 'scope-now' },
      el('strong', { text: TEXT.levelCurrent }), project ? TEXT.scopeUser + TEXT.scopeAnd + TEXT.scopeProjectPrefix + project
        : TEXT.scopeUser),
      el('p', { className: 'row-note', text: TEXT.projectIntro }));
    const status = el('div', { id: 'scope-status' });
    const actions = el('div', { className: 'row-actions' });
    if (state.can_choose_project) {
      actions.append(makeButton(project ? TEXT.chooseAnother : TEXT.chooseProject, async () => {
        clear(status);
        let reply;
        try {
          reply = await api('POST', ROUTES.project, { action: 'choose' });
        } catch (error) {
          if (app.ended) throw error;
          status.append(errorBlock(error.code, error.detail));
          if (error.data && error.data.command) status.append(copyField('project-cmd', TEXT.ownerCommand, str(error.data.command)));
          return;
        }
        if (reply.changed === true) {
          await loadState();
          announce(TEXT.scopeProjectPrefix + str(reply.project && reply.project.name));
        } else {
          status.append(el('p', { text: TEXT.projectNone }));
          announce(TEXT.projectNone);
        }
      }, { id: 'btn-choose-project', primary: !project }));
    } else {
      status.append(errorBlock('picker-unavailable', null),
        copyField('project-cmd', TEXT.ownerCommand, str(state.project_command)));
    }
    if (project) {
      actions.append(makeButton(TEXT.useAllProjects, async () => {
        await api('POST', ROUTES.project, { action: 'clear' });
        await loadState();
        announce(TEXT.scopeUser);
      }, { id: 'btn-clear-project' }));
    }
    holder.append(actions, status);
  }

  function renderStart(state) {
    const holder = clear(byId('start-body'));
    const shortcut = state.shortcut && typeof state.shortcut === 'object' ? state.shortcut : null;
    // With no shortcut yet (a fresh machine), offering it comes first under the
    // Overview heading, so the terminal is not needed to open the window again.
    const section = byId('start-section');
    if (shortcut && shortcut.state === 'missing') byId('h-overview').after(section);
    else byId('launchers-notice').before(section);
    if (!shortcut) return;
    holder.append(el('p', { className: 'status-line', id: 'shortcut-state' }, str(shortcut.words)));
    const actions = el('div', { className: 'row-actions' });
    if (shortcut.state === 'missing' || shortcut.state === 'different') {
      actions.append(makeButton(shortcut.state === 'missing' ? TEXT.shortcutAdd : TEXT.shortcutUpdate,
        () => openReview({ shortcut: 'add' }, { focusIds: ['btn-shortcut-add'] }),
        { id: 'btn-shortcut-add', primary: shortcut.state === 'missing', describedBy: 'shortcut-state' }));
    }
    if (shortcut.state === 'present' || shortcut.state === 'different') {
      actions.append(makeButton(TEXT.shortcutRemove, () => openReview({ shortcut: 'remove' }, { focusIds: ['btn-shortcut-remove'] }),
        { id: 'btn-shortcut-remove', describedBy: 'shortcut-state' }));
    }
    holder.append(actions);
  }

  async function reviewSetup() {
    const error = byId('setup-error');
    error.hidden = true;
    const chosen = Object.keys(CLIENT_TOGGLE).filter((key) => byId('setup-client-' + key).checked);
    const scopeInput = document.querySelector('input[name="setup-scope"]:checked');
    const levelInput = document.querySelector('input[name="setup-level"]:checked');
    const scope = scopeInput ? scopeInput.value : 'user';
    let message = '';
    if (!chosen.length) message = TEXT.setupNoClient;
    else if (scope === 'project' && chosen.includes('codex')) message = TEXT.setupCodexProject;
    if (message) {
      error.textContent = TEXT.problemPrefix + message;
      error.hidden = false;
      announce(message);
      return;
    }
    const body = { clients: chosen, scope };
    if (levelInput) body.level = levelInput.value;
    await openReview({ register: body }, { focusIds: ['setup-review'] });
  }

  async function checkAgain() {
    await loadState();
    if (app.checks || app.screen === 'checks') await runChecks();
    if (app.screen === 'remove') await loadRemove();
    announce(TEXT.announceLoaded);
  }

  // --- protections --------------------------------------------------------------------

  function optionWords(row, value) {
    const found = (Array.isArray(row.options) ? row.options : []).find((o) => o && o.value === value);
    return found ? str(found.words) : '';
  }

  function stateLine(row) {
    const tone = STATE_TONE[row.state] || '';
    return el('p', { className: 'row-state ' + tone, id: 'state-' + safeId(row.id) }, el('strong', { text: str(row.words) }));
  }

  function rowFrame(row) {
    const rule = STATE_RULE[row.state] || '';
    return el('li', { className: 'row' + (rule ? ' ' + rule : ''), id: 'row-' + safeId(row.id) });
  }

  function notesFor(row) {
    return (Array.isArray(row.notes) ? row.notes : []).map((note) => el('p', { className: 'row-note', text: str(note) }));
  }

  function locked(row) {
    return row.state === 'managed' || row.state === 'blocked' || !!(app.state && app.state.read_only);
  }

  function renderLevelPicker(state) {
    const holder = clear(byId('level-picker'));
    const level = state.level;
    const current = level ? (level.id === 'lockdown' ? 'lockdown' : (level.id === 'looser' ? null : 'standard')) : null;
    const disabled = !level || state.read_only;
    const section = el('section', { className: 'group', 'aria-labelledby': 'h-level' });
    section.append(el('h3', { id: 'h-level', text: TEXT.levelTitle }),
      el('p', { className: 'row-protects', text: TEXT.levelIntro }),
      el('p', { className: 'status-line', id: 'level-now' }, el('strong', { text: TEXT.levelCurrent + (level ? str(level.words) : TEXT.levelUnknown) })));
    const fieldset = el('fieldset', { className: 'choices', 'aria-describedby': 'level-now' }, el('legend', { className: 'visually-hidden', text: TEXT.levelTitle }));
    const list = el('div', { className: 'choice-list' });
    const pending = el('div', { className: 'row-actions', id: 'level-pending' });
    for (const option of Array.isArray(state.levels) ? state.levels : []) {
      if (!option || !['standard', 'lockdown'].includes(option.id)) continue;
      const radio = makeRadio('level', 'ctl-level-' + option.id, str(option.words), option.id, option.id === current, disabled);
      radio.input.addEventListener('change', () => {
        clear(pending);
        if (option.id === current) return;
        pending.append(el('p', { className: 'pending-choice', text: TEXT.levelSelected + str(option.words) + TEXT.levelSelectedTail }),
          makeButton(TEXT.reviewThis, () => openReview({ level: option.id }, {
            focusIds: ['ctl-level-' + (current || option.id)],
          }), { id: 'btn-level-review' }));
      });
      list.append(radio.label);
    }
    fieldset.append(list);
    section.append(fieldset, pending);
    if (level && Array.isArray(level.stricter) && level.stricter.length && !state.read_only) {
      section.append(el('div', { className: 'row-actions' }, makeButton(TEXT.matchStandard,
        () => openReview({ match_level: 'standard' }, { focusIds: ['btn-level-match'] }), { id: 'btn-level-match' })));
    }
    holder.append(section);
  }

  function renderClientRow(row, li) {
    const key = row.id === 'T1' ? 'claude' : 'codex';
    const client = (app.state.clients || {})[key] || {};
    const name = str(client.name);
    const labelId = 'label-' + safeId(row.id);
    li.append(el('p', { className: 'row-label', id: labelId, text: str(row.label) }),
      el('p', { className: 'row-protects', text: TEXT.protectsPrefix + str(row.protects) }), stateLine(row));
    const project = client.scopes && client.scopes.project;
    if (project && typeof project === 'object') {
      li.append(el('p', { className: 'row-state ' + (STATE_TONE[project.state] || '') },
        TEXT.projectStatePrefix + str(project.words)));
    }
    if (row.state === 'files-checked') {
      const live = (app.state.live_checks || []).filter((line) => str(line).startsWith(name + ':'));
      if (live.length) {
        li.append(el('p', { className: 'row-note', text: TEXT.liveForClient }),
          el('ul', { className: 'plain-list row-note' }, live.map((line) => el('li', { text: str(line) }))));
      }
    }
    li.append(...notesFor(row));
    const actions = el('div', { className: 'row-actions' });
    const disabled = locked(row);
    const raise = Array.isArray(row.raise_to) && row.raise_to.includes(true);
    const scopeTail = key === 'claude' && project ? TEXT.projectSuffix : '';
    if (raise && (row.state === 'not-set-up' || row.state === 'partly')) {
      const text = (row.state === 'partly' ? TEXT.repairFor : TEXT.turnOnFor) + name + scopeTail;
      actions.append(makeButton(text, () => openReview({ toggle: row.id, value: true }, { focusIds: ['btn-' + row.id + '-on'] }),
        { id: 'btn-' + row.id + '-on', primary: true, describedBy: labelId, disabled }));
    }
    if (row.owner_step && row.state !== 'not-set-up') {
      actions.append(makeButton(TEXT.turnOffFor + name, () => openReview({ toggle: row.id, value: false },
        { focusIds: ['btn-' + row.id + '-remove'] }), { id: 'btn-' + row.id + '-remove', disabled }));
    }
    li.append(actions);
  }

  function renderChoiceRow(row, li) {
    const id = safeId(row.id);
    const disabled = locked(row);
    const fieldset = el('fieldset', { className: 'choices', 'aria-describedby': 'state-' + id },
      el('legend', { className: 'row-label', text: str(row.label) }),
      el('p', { className: 'row-protects', text: TEXT.protectsPrefix + str(row.protects) }));
    li.append(fieldset);
    const list = el('div', { className: 'choice-list' });
    const pending = el('div', { className: 'row-actions', id: 'pending-' + id });
    const raiseTo = Array.isArray(row.raise_to) ? row.raise_to : [];
    for (const option of Array.isArray(row.options) ? row.options : []) {
      if (!option || typeof option.value !== 'string') continue;
      const ctlId = 'ctl-' + id + '-' + safeId(option.value);
      const radio = makeRadio('choice-' + id, ctlId, str(option.words), option.value, option.value === row.value, disabled);
      radio.input.addEventListener('change', () => {
        clear(pending);
        if (option.value === row.value) return;
        const fallback = row.value !== null ? 'ctl-' + id + '-' + safeId(row.value) : ctlId;
        // Raises and lowerings alike go to the review; the server marks a weakening
        // and raises the system confirmation window itself on Apply.
        pending.append(el('p', { className: 'pending-choice', text: TEXT.levelSelected + str(option.words) + TEXT.levelSelectedTail }),
          makeButton(TEXT.reviewThis, () => openReview({ toggle: row.id, value: option.value }, {
            focusIds: [fallback], readBack: row.id,
          }), { id: 'btn-' + id + '-review', primary: raiseTo.includes(option.value) }));
      });
      list.append(radio.label);
    }
    fieldset.append(list);
    li.append(stateLine(row), ...notesFor(row), pending);
  }

  function renderSwitchRow(row, li) {
    const id = safeId(row.id);
    const ctlId = 'ctl-' + id;
    const on = row.value === true;
    const control = makeSwitch(ctlId, str(row.label), on, { describedBy: 'state-' + id, disabled: locked(row) });
    control.input.addEventListener('change', () => {
      // The box shows the file's value until a write is read back.
      control.input.checked = on;
      if (app.busy || app.ended) return;
      openReview({ toggle: row.id, value: !on }, { focusIds: [ctlId], readBack: row.id }).catch(() => {});
    });
    li.append(control.label, el('p', { className: 'row-protects', text: TEXT.protectsPrefix + str(row.protects) }),
      stateLine(row), ...notesFor(row));
  }

  function renderAddRow(row, li) {
    const id = safeId(row.id);
    const labelId = 'label-' + id;
    li.append(el('p', { className: 'row-label', id: labelId, text: str(row.label) }),
      el('p', { className: 'row-protects', text: TEXT.protectsPrefix + str(row.protects) }), stateLine(row), ...notesFor(row));
    const disabled = locked(row);
    const hintId = 'hint-' + id;
    const errorId = 'error-' + id;
    const field = makeTextField('fld-' + id, TEXT.siteLabel, { inputmode: 'url', describedBy: hintId + ' ' + errorId });
    field.input.disabled = disabled;
    const error = el('p', { className: 'field-error', id: errorId, hidden: true });
    const add = makeButton(TEXT.siteAdd, async () => {
      const typed = field.input.value.trim();
      error.hidden = true;
      field.input.removeAttribute('aria-invalid');
      if (!typed) {
        showFieldError(field.input, error, TEXT.siteEmpty);
        return;
      }
      await openReview({ blocked_site: typed }, {
        focusIds: ['fld-' + id], extra: [TEXT.typedPrefix + typed],
        onRefused: (refused) => {
          if (refused.length === 1 && refused[0].id === row.id && refused[0].code === 'bad-request') {
            const words = [str(refused[0].words), str(refused[0].what_to_do)].filter(Boolean).join(' ');
            showFieldError(field.input, error, words || TEXT.siteEmpty);
            return true;
          }
          return false;
        },
        onApplied: () => { field.input.value = ''; },
      });
    }, { id: 'btn-' + id + '-add', primary: true, disabled });
    field.input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); add.click(); }
    });
    li.append(el('div', { className: 'field' }, field.box, add, error),
      el('p', { className: 'row-note', id: hintId, text: TEXT.siteHint }));
    // Removal is by the typed name: the page never lists the blocked sites.
    const unblockHint = 'hint-unblock-' + id;
    const unblockError = el('p', { className: 'field-error', id: 'error-unblock-' + id, hidden: true });
    const unblockField = makeTextField('fld-unblock-' + id, TEXT.unblockLabel,
      { inputmode: 'url', describedBy: unblockHint + ' error-unblock-' + id });
    unblockField.input.disabled = disabled;
    const unblock = makeButton(TEXT.unblock, async () => {
      const typed = unblockField.input.value.trim();
      unblockError.hidden = true;
      unblockField.input.removeAttribute('aria-invalid');
      if (!typed) {
        showFieldError(unblockField.input, unblockError, TEXT.siteEmpty);
        return;
      }
      await openReview({ unblock_site: typed }, {
        focusIds: ['fld-unblock-' + id], extra: [TEXT.typedPrefix + typed],
        onRefused: (refused) => {
          if (refused.length === 1 && refused[0].id === row.id && refused[0].code === 'bad-request') {
            showFieldError(unblockField.input, unblockError, [str(refused[0].words), str(refused[0].what_to_do)].filter(Boolean).join(' '));
            return true;
          }
          return false;
        },
        onApplied: () => { unblockField.input.value = ''; },
      });
    }, { id: 'btn-unblock-' + id, disabled });
    unblockField.input.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') { event.preventDefault(); unblock.click(); }
    });
    li.append(el('div', { className: 'field' }, unblockField.box, unblock, unblockError),
      el('p', { className: 'row-note', id: unblockHint, text: TEXT.unblockHint }));
  }

  function showFieldError(input, error, message) {
    error.textContent = TEXT.problemPrefix + message;
    error.hidden = false;
    input.setAttribute('aria-invalid', 'true');
    input.focus();
    announce(message);
  }

  function renderUnavailableRow(row, li) {
    li.append(el('p', { className: 'row-label', text: str(row.label) }),
      el('p', { className: 'row-protects', text: TEXT.protectsPrefix + str(row.protects) }),
      el('p', { className: 'row-state', id: 'state-' + safeId(row.id) },
        el('strong', { text: TEXT.unavailablePrefix }), str(row.unavailable || row.words)));
  }

  const RENDER_ROW = Object.freeze({
    client: renderClientRow, choice: renderChoiceRow, switch: renderSwitchRow, add: renderAddRow,
    unavailable: renderUnavailableRow,
  });

  function renderProtections() {
    const state = app.state;
    renderLevelPicker(state);
    const holder = clear(byId('groups'));
    for (const group of Array.isArray(state.groups) ? state.groups : []) {
      if (!group || typeof group !== 'object') continue;
      const headingId = 'h-group-' + safeId(group.id);
      const fieldset = el('fieldset', { className: 'group', 'aria-labelledby': headingId },
        el('legend', null, el('h3', { id: headingId, text: str(group.title) })));
      const rows = el('ul', { className: 'rows' });
      for (const row of Array.isArray(group.rows) ? group.rows : []) {
        if (!row || typeof row !== 'object') continue;
        const render = RENDER_ROW[row.kind] || renderUnavailableRow;
        const li = rowFrame(row);
        render(row, li);
        rows.append(li);
      }
      fieldset.append(rows);
      holder.append(fieldset);
    }
    renderInfo(state);
  }

  function renderInfo(state) {
    const list = clear(byId('info-rows'));
    for (const info of Array.isArray(state.info) ? state.info : []) {
      if (!info || typeof info !== 'object') continue;
      const id = safeId(info.id);
      const li = el('li', { className: 'row', id: 'info-' + id },
        el('p', { className: 'row-label', id: 'label-info-' + id, text: str(info.label) }),
        el('p', { className: 'row-state' }, str(info.words)));
      if (info.id === 'protected-values' && info.by_kind_class && typeof info.by_kind_class === 'object') {
        const items = Object.entries(info.by_kind_class).map(([kind, counts]) => el('li', {
          text: str(kind) + ': ' + num(counts && counts.exact) + TEXT.countsExact + num(counts && counts.soft) + TEXT.countsSoft,
        }));
        li.append(el('ul', { className: 'plain-list row-note' }, items));
      }
      if (info.id === 'allowances' && info.counts && typeof info.counts === 'object') {
        const c = info.counts;
        const grants = c.disclosure_grants || {};
        li.append(el('ul', { className: 'plain-list row-note' },
          el('li', { text: TEXT.countLogins + num(c.login_sites) }),
          el('li', { text: TEXT.countEndpoints + num(c.local_endpoints) }),
          el('li', { text: TEXT.countTools + num(c.local_mcp_tools) }),
          el('li', { text: TEXT.countGrants + num(grants.active) + TEXT.countGrantsActive + num(grants.expired) + TEXT.countGrantsExpired })));
      }
      if (info.action === 'owner-step') {
        li.append(el('div', { className: 'row-actions' }, makeButton(TEXT.infoEdit, () => openOwner(info.id, str(info.label)),
          { id: 'btn-info-' + id, describedBy: 'label-info-' + id, disabled: !!state.read_only })));
      }
      list.append(li);
    }
  }

  function findRow(id) {
    for (const group of (app.state && app.state.groups) || []) {
      for (const row of group.rows || []) if (row.id === id) return row;
    }
    return null;
  }

  // --- dialogs ------------------------------------------------------------------------

  function openDialog(dialog, focusIds) {
    const active = document.activeElement;
    app.returnFocus = [...(focusIds || []), active && active.id ? active.id : null].filter(Boolean);
    if (!dialog.open) dialog.showModal();
    const title = dialog.querySelector('h2');
    if (title) title.focus();
  }

  function restoreFocus() {
    for (const id of app.returnFocus) {
      const target = byId(id);
      if (target && !target.closest('[hidden]') && !target.disabled) {
        target.focus();
        return;
      }
    }
    const heading = byId('h-' + app.screen);
    if (heading) heading.focus();
  }

  function onDialogClosed() {
    if (app.ended || document.querySelector('dialog[open]')) return;
    if (app.state) renderProtections();
    restoreFocus();
  }

  function section(title, ...kids) {
    return el('div', { className: 'dialog-section' }, el('h3', { text: title }), ...kids);
  }

  async function openReview(request, options) {
    const opts = options || {};
    const dialog = byId('review');
    let plan;
    try {
      plan = await api('POST', ROUTES.plan, request);
    } catch (error) {
      if (app.ended) throw error;
      fillReview(TEXT.reviewTitle, '', [errorBlock(error.code, error.detail)], [closeButton(dialog, TEXT.close)]);
      openDialog(dialog, opts.focusIds);
      return;
    }
    const refused = Array.isArray(plan.refused) ? plan.refused : [];
    if (refused.length && opts.onRefused && opts.onRefused(refused)) return;
    const items = Array.isArray(plan.items) ? plan.items : [];
    const notes = Array.isArray(plan.notes) ? plan.notes : [];
    const body = [];
    if (opts.extra) body.push(...opts.extra.map((line) => el('p', { text: line })));
    if (items.length) {
      body.push(section(TEXT.reviewChanges, el('ul', { className: 'plain-list' }, items.map((item) => el('li', null,
        item && item.weakens === true ? el('span', { className: 'weakens-mark', text: TEXT.reviewWeakens }) : null,
        el('span', { text: str(item && item.words) }),
        el('br'),
        el('span', { className: 'row-note', text: TEXT.reviewFiles + (Array.isArray(item && item.files) ? item.files.map(str).join('; ') : '') }))))));
    }
    if (refused.length) {
      body.push(section(TEXT.reviewRefused, ...refused.map((entry) => refusedBlock(entry, dialog))));
    }
    if (notes.length) {
      body.push(section(TEXT.reviewNotes, el('ul', { className: 'plain-list' }, notes.map((note) => el('li', { text: str(note) })))));
    }
    const confirmation = plan.confirmation && typeof plan.confirmation === 'object' && plan.plan_id ? plan.confirmation : null;
    if (confirmation) {
      body.push(el('div', { className: 'notice info', id: 'review-confirm' },
        el('p', { className: 'row-label', text: TEXT.confirmTitle }), el('p', { text: str(confirmation.words) })));
    }
    const actions = [];
    if (typeof plan.plan_id === 'string' && plan.plan_id) {
      const planId = plan.plan_id;
      const applyButton = makeButton(TEXT.apply, () => applyPlan(planId, opts), {
        id: 'btn-apply', primary: true, busyText: TEXT.applying, describedBy: confirmation ? 'review-confirm' : null,
      });
      actions.push(applyButton, closeButton(dialog, TEXT.cancel));
    } else {
      actions.push(closeButton(dialog, TEXT.close));
    }
    if (plan.offer && typeof plan.offer === 'object' && typeof plan.offer.match_level === 'string') {
      const offer = { match_level: plan.offer.match_level };
      actions.splice(actions.length - 1, 0, makeButton(TEXT.matchLevel, async () => {
        await openReview(offer, opts);
      }, { id: 'btn-offer-match' }));
    }
    fillReview(TEXT.reviewTitle, plan.plan_id ? TEXT.reviewIntro : TEXT.reviewNothing, body, actions);
    openDialog(dialog, opts.focusIds);
  }

  function refusedBlock(entry, dialog) {
    if (!entry || typeof entry !== 'object') return null;
    // A TOML layout the window can't edit in place: the same review again, with the
    // whole-file rewrite chosen. The server decides what the rewrite request may be.
    if (entry.rewrite && typeof entry.rewrite === 'object') {
      let request;
      let target = 'settings';
      if (entry.rewrite.policy_rewrite && typeof entry.rewrite.policy_rewrite === 'object') {
        // SiftFetch's own settings file: the original request again, with the rewrite chosen.
        request = { policy_rewrite: entry.rewrite.policy_rewrite };
      } else {
        const kind = entry.rewrite.remove ? 'remove' : 'replace';
        const body = entry.rewrite[kind] || {};
        target = str(body.client);
        request = { [kind]: { client: str(body.client), scope: str(body.scope), rewrite: true } };
      }
      return el('div', null, errorBlock(str(entry.code), entry),
        el('div', { className: 'row-actions' }, makeButton(TEXT.rewriteFile, async () => {
          await openReview(request, { focusIds: ['btn-rewrite-' + safeId(target)] });
        }, { id: 'btn-rewrite-' + safeId(target), primary: true })));
    }
    // A file SiftFetch can't write: show it in its folder, and for a read-only file
    // offer to make it writable (after the system confirmation) and try again.
    if (typeof entry.file_id === 'string' && entry.file_id) {
      const fileId = entry.file_id;
      const status = el('div', { className: 'row-note', role: 'status' });
      const actions = [];
      if (entry.writable === true) {
        actions.push(makeButton(TEXT.makeWritable, async () => {
          await openReview({ make_writable: { id: fileId } }, { focusIds: ['btn-writable-' + safeId(fileId)] });
        }, { id: 'btn-writable-' + safeId(fileId), primary: true }));
      }
      if (entry.can_show === true) {
        actions.push(makeButton(TEXT.showInFolder, async () => {
          clear(status);
          try {
            await api('POST', ROUTES.reveal, { id: fileId });
            status.append(el('p', { text: TEXT.shownInFolder }));
          } catch (error) {
            if (app.ended) throw error;
            status.append(errorBlock(error.code, error.detail));
          }
        }, { id: 'btn-show-' + safeId(fileId) }));
      }
      return el('div', null, errorBlock(str(entry.code), entry), el('div', { className: 'row-actions' }, ...actions), status);
    }
    if (entry.restore && typeof entry.restore === 'object' && Number.isInteger(entry.restore.file)) {
      const request = { restore: { client: str(entry.restore.client), scope: str(entry.restore.scope), file: entry.restore.file } };
      return el('div', null, errorBlock(str(entry.code), entry),
        el('div', { className: 'row-actions' }, makeButton(TEXT.restoreBackup + str(entry.restore.when), async () => {
          await openReview(request, { focusIds: ['btn-restore-' + safeId(entry.restore.client)] });
        }, { id: 'btn-restore-' + safeId(entry.restore.client), primary: true })));
    }
    if (entry.replace && typeof entry.replace === 'object') {
      const replace = { client: str(entry.replace.client), scope: str(entry.replace.scope) };
      return el('div', null, errorBlock(str(entry.code), entry),
        el('div', { className: 'row-actions' }, makeButton(TEXT.replaceEntry, async () => {
          await openReview({ replace }, { focusIds: ['btn-replace-' + safeId(replace.client)] });
        }, { id: 'btn-replace-' + safeId(replace.client), primary: true })));
    }
    if (typeof entry.command === 'string' && entry.command) {
      return el('div', null, el('p', { text: str(entry.words) }),
        copyField('refused-cmd-' + safeId(entry.id || 'x'), TEXT.ownerCommand, entry.command),
        el('p', { className: 'row-note', text: str(entry.what_to_do) }));
    }
    if (entry.owner_step && typeof entry.id === 'string') {
      const row = findRow(entry.id);
      return el('div', null, el('p', { text: str(entry.words) }),
        makeButton(TEXT.seeOwnerStep, async () => {
          dialog.close();
          await openOwner(entry.id, row ? str(row.label) : '');
        }, { id: 'btn-refused-owner-' + safeId(entry.id) }));
    }
    if (entry.code) return errorBlock(entry.code, entry);
    return el('p', { text: str(entry.words) });
  }

  function fillReview(title, intro, body, actions) {
    byId('review-title').textContent = title;
    byId('review-intro').textContent = intro;
    clear(byId('review-body')).append(...body.filter(Boolean));
    clear(byId('review-actions')).append(...actions);
  }

  function closeButton(dialog, text) {
    const button = el('button', { type: 'button', className: 'button', text });
    button.addEventListener('click', () => dialog.close());
    return button;
  }

  async function applyPlan(planId, opts) {
    const dialog = byId('review');
    let reply;
    try {
      reply = await api('POST', ROUTES.apply, { plan_id: planId });
    } catch (error) {
      if (app.ended) throw error;
      fillReview(TEXT.resultTitle, '', [errorBlock(error.code, error.detail)], [closeButton(dialog, TEXT.close)]);
      byId('review-title').focus();
      announce(TEXT.announceApplied + (ERROR_TEXT[error.code] ? ERROR_TEXT[error.code][0] : ''));
      return;
    }
    const results = Array.isArray(reply.results) ? reply.results : [];
    const anyWritten = results.some((r) => r && r.ok === true);
    if (anyWritten && opts.onApplied) opts.onApplied();
    const list = el('ul', { className: 'plain-list' }, results.map((result) => {
      if (!result || typeof result !== 'object') return null;
      if (result.ok === true) {
        return el('li', { className: 'result-ok' }, el('span', { className: 'result-mark', text: TEXT.resultWritten }), str(result.words));
      }
      // The block's first line repeats result.words, so the words are not written twice.
      return el('li', { className: 'result-refused' }, el('span', { className: 'result-mark', text: TEXT.resultRefused }),
        result.file_id ? refusedBlock(result, dialog) : errorBlock(str(result.code), result));
    }));
    const body = [list];
    if (reply.changed === false) {
      // A declined, unanswered or unavailable confirmation: say so, and offer the owner's own step.
      body.unshift(el('p', null, el('strong', { text: TEXT.resultNothing })));
      const fallback = Array.isArray(reply.fallback) ? reply.fallback : [];
      if (fallback.length) {
        body.push(section(TEXT.fallbackTitle, ...fallback.map((entry, index) => {
          if (!entry || typeof entry !== 'object') return null;
          if (typeof entry.command === 'string' && entry.command) {
            return copyField('fallback-cmd-' + index, TEXT.ownerCommand, entry.command);
          }
          if (typeof entry.id === 'string') {
            const row = findRow(entry.id);
            return makeButton(TEXT.seeOwnerStep + (row ? ': ' + str(row.label) : ''), async () => {
              dialog.close();
              await openOwner(entry.id, row ? str(row.label) : '');
            }, { id: 'btn-fallback-' + safeId(entry.id) });
          }
          return null;
        })));
      }
      fillReview(TEXT.resultTitle, '', body, [closeButton(dialog, TEXT.done)]);
      byId('review-title').focus();
      announce(TEXT.announceApplied + TEXT.resultNothing + ' ' + results.map((r) => str(r && r.words)).join(' '));
      return;
    }
    const readBack = el('div', { id: 'result-readback' });
    body.push(readBack);
    fillReview(TEXT.resultTitle, '', body, [closeButton(dialog, TEXT.done)]);
    byId('review-title').focus();
    // Read back from the files, then run checks, as the design asks.
    try {
      await loadState();
      if (app.screen === 'remove') await loadRemove();
      if (opts.readBack) {
        const row = findRow(opts.readBack);
        if (row) {
          const value = row.kind === 'choice' ? optionWords(row, row.value) : '';
          readBack.append(el('p', null, el('strong', { text: TEXT.readBackPrefix }), str(row.label) + ' — ' +
            (value ? value + '. ' : '') + str(row.words)));
        }
      }
      await runChecks();
      const summary = byId('checks-summary').textContent;
      readBack.append(el('p', { text: TEXT.checksRanPrefix + summary }));
      byId('review-actions').prepend(makeButton(TEXT.openChecks, async () => {
        dialog.close();
        showScreen('checks', true);
      }, { id: 'btn-open-checks' }));
      announce(TEXT.announceApplied + results.map((r) => str(r && r.words)).join(' ') + ' ' + TEXT.checksRanPrefix + summary);
    } catch (error) {
      if (!app.ended) readBack.append(errorBlock(error.code, error.detail));
    }
  }

  async function openOwner(toggle, label, focusIds) {
    const dialog = byId('owner');
    const isClient = toggle === 'T1' || toggle === 'T2';
    let step;
    try {
      step = await api('POST', ROUTES.ownerStep, { toggle });
    } catch (error) {
      if (app.ended) throw error;
      fillOwner(label, [errorBlock(error.code, error.detail)], [closeButton(dialog, TEXT.close)]);
      openDialog(dialog, focusIds);
      return;
    }
    const body = [];
    const status = el('div', { id: 'owner-status' });
    if (isClient) {
      body.push(copyField('owner-command', TEXT.ownerCommand, str(step.new_text)));
    } else {
      body.push(el('p', { text: TEXT.ownerSteps }));
      const list = el('dl', { className: 'kv' }, el('dt', { text: TEXT.ownerFile }), el('dd', { className: 'mono', text: str(step.file_label) }));
      const lines = ownerLines(step, findRow(toggle));
      if (lines) {
        if (lines.section) list.append(el('dt', { text: TEXT.ownerInside }), el('dd', { className: 'mono', text: lines.section }));
        list.append(el('dt', { text: TEXT.ownerLook }), el('dd', { className: 'mono', text: lines.look }),
          el('dt', { text: TEXT.ownerChange }), el('dd', { className: 'mono', text: lines.change }));
      } else {
        if (step.key) list.append(el('dt', { text: TEXT.ownerKey }), el('dd', { className: 'mono', text: str(step.key) }));
        if (step.new_text) list.append(el('dt', { text: TEXT.ownerNewText }), el('dd', { text: str(step.new_text) }));
      }
      body.push(list);
      if (lines) body.push(el('p', { className: 'row-note', text: lines.toml ? TEXT.ownerMissingToml : TEXT.ownerMissingJson }));
    }
    const notes = Array.isArray(step.notes) ? step.notes : [];
    if (notes.length) body.push(el('ul', { className: 'plain-list' }, notes.map((note) => el('li', { text: str(note) }))));
    if (step.error && typeof step.error === 'object') body.push(errorBlock(str(step.error.code), step.error));
    body.push(status);
    const actions = [];
    if (!isClient) {
      actions.push(makeButton(TEXT.openEditor, async () => {
        clear(status);
        try {
          const opened = await api('POST', ROUTES.ownerStep, { toggle, open: true });
          if (opened.error && typeof opened.error === 'object') {
            status.append(errorBlock(str(opened.error.code), opened.error));
            announce(ERROR_TEXT['editor-failed'][0]);
          } else if (opened.opened === true) {
            status.append(el('p', { text: TEXT.ownerOpened }));
            announce(TEXT.ownerOpened);
          }
        } catch (error) {
          if (!app.ended) status.append(errorBlock(error.code, error.detail));
          throw error;
        }
      }, { id: 'btn-owner-editor', primary: true }));
    }
    actions.push(makeButton(TEXT.checkAgain, async () => {
      clear(status);
      try {
        await loadState();
      } catch (error) {
        if (!app.ended) status.append(errorBlock(error.code, error.detail));
        throw error;
      }
      const row = findRow(toggle);
      const problem = topProblem(app.state);
      if (problem && app.state.blocked) status.append(errorBlock(problem.code, problem.detail, problem.extra));
      const words = row ? str(row.words) : '';
      if (words) status.append(el('p', null, el('strong', { text: TEXT.ownerNow }), words));
      announce(TEXT.ownerNow + (words || TEXT.announceLoaded));
    }, { id: 'btn-owner-again' }));
    actions.push(closeButton(dialog, TEXT.close));
    fillOwner(label, body, actions);
    openDialog(dialog, focusIds);
  }

  // The line to find and the line to write, in the file's own format, when the
  // step names one setting and a literal value; a step described in words
  // (a list to shorten) returns null and is shown as words.
  function ownerLines(step, row) {
    const key = str(step.key);
    const value = str(step.new_text);
    if (!/^[a-z_]+(\.[a-z_]+)?$/.test(key)) return null;
    try { JSON.parse(value); } catch (error) { return null; }
    const toml = /\.toml$/i.test(str(step.file_label));
    const parts = key.split('.');
    const name = parts[parts.length - 1];
    const line = (literal) => (toml ? name + ' = ' : '"' + name + '": ') + literal;
    const known = row && ['string', 'boolean', 'number'].includes(typeof row.value);
    return {
      toml,
      section: parts.length > 1 ? (toml ? '[' + parts[0] + ']' : '"' + parts[0] + '": { … }') : '',
      look: line(known ? JSON.stringify(row.value) : '…'),
      change: line(value),
    };
  }

  function fillOwner(label, body, actions) {
    byId('owner-title').textContent = TEXT.ownerTitlePrefix + (label || '');
    byId('owner-intro').textContent = TEXT.ownerIntro;
    clear(byId('owner-body')).append(...body.filter(Boolean));
    clear(byId('owner-actions')).append(...actions);
  }

  // --- checks and removal -------------------------------------------------------------

  function renderChecks() {
    const data = app.checks;
    const checks = Array.isArray(data.checks) ? data.checks : [];
    const counts = { PASS: 0, FAIL: 0, INFO: 0 };
    for (const check of checks) if (check && counts[check.status] !== undefined) counts[check.status] += 1;
    byId('checks-summary').textContent = counts.PASS + TEXT.checksPassed + counts.FAIL + TEXT.checksFailed + counts.INFO + TEXT.checksNotes;
    const holder = clear(byId('checks-list'));
    const groups = new Map();
    for (const check of checks) {
      if (!check || typeof check !== 'object') continue;
      const key = Object.prototype.hasOwnProperty.call(CHECK_GROUPS, check.group) ? check.group : 'other';
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(check);
    }
    for (const [key, items] of groups) {
      const headingId = 'h-checks-' + safeId(key);
      const section = el('section', { className: 'checks-group', 'aria-labelledby': headingId },
        el('h3', { id: headingId, text: TEXT[CHECK_GROUPS[key]] || TEXT.groupOther }));
      const client = key === 'claude' || key === 'claude project' ? 'claude' : key === 'codex' ? 'codex' : null;
      const repairable = items.some((c) => (c.status === 'FAIL' && c.what_to_do === 'Repair') || c.name === 'Claude deny anchors');
      const repairShown = repairable && client && app.state && !app.state.read_only;
      if (repairShown) {
        const buttonId = 'btn-check-repair-' + safeId(key);
        section.append(el('div', { className: 'row-actions' }, makeButton(TEXT.repairFor + TEXT[CHECK_GROUPS[key]],
          () => openReview({ toggle: CLIENT_TOGGLE[client], value: true }, { focusIds: [buttonId] }),
          { id: buttonId, primary: true })));
      }
      const list = el('ul', { className: 'rows' });
      for (const check of items) {
        if (check.status === 'PASS') continue;
        const failed = check.status === 'FAIL';
        const li = el('li', { className: 'row check' + (failed ? ' rule-dashed' : '') },
          el('p', null, el('span', { className: 'check-status' + (failed ? ' state-error' : ''),
            text: (failed ? TEXT.statusFail : TEXT.statusInfo) + ': ' }), str(check.words)));
        if (check.what_to_do) {
          const next = repairShown && check.what_to_do === 'Repair'
            ? TEXT.repairHint + TEXT.repairFor + TEXT[CHECK_GROUPS[key]] + TEXT.repairHintTail : str(check.what_to_do);
          li.append(el('p', { className: 'row-note', text: TEXT.whatToDoPrefix + next }));
        }
        li.append(el('details', null, el('summary', { text: TEXT.checkName }), el('p', { className: 'mono', text: str(check.name) })));
        list.append(li);
      }
      const passed = items.filter((c) => c.status === 'PASS');
      if (passed.length) {
        list.append(el('li', { className: 'row check rule-solid' },
          el('p', null, el('span', { className: 'check-status state-ok', text: TEXT.statusPass + ': ' }),
            passed.length + TEXT.checksPassedCount),
          el('details', null, el('summary', { text: TEXT.checkNames }),
            el('ul', { className: 'plain-list mono' }, passed.map((c) => el('li', { text: str(c.name) }))))));
      }
      section.append(list);
      holder.append(section);
    }
    renderLive();
  }

  let researchSnapshot = '';
  let readingResearch = false;
  async function researchActivity(automatic = false) {
    if (readingResearch) return;
    readingResearch = true;
    const status = byId('research-status');
    if (!automatic) status.textContent = TEXT.researchBusy;
    const list = byId('research-rows');
    try {
      const data = await api('GET', ROUTES.research);
      const snapshot = JSON.stringify(data);
      if (automatic && (snapshot === researchSnapshot || list.contains(document.activeElement))) return;
      researchSnapshot = snapshot;
      clear(list);
      const waiting = data.rows.filter(row => row.status === 'waiting');
      status.textContent = data.mode === 'off' ? TEXT.researchOff : data.mode !== 'on' ? TEXT.researchError
        : waiting.length ? TEXT.researchWaiting + ' (' + waiting.length + '). ' + TEXT.researchIntro
          : data.rows.length ? TEXT.researchIntro : TEXT.researchEmpty;
      for (const row of [...waiting, ...data.rows.filter(entry => entry.status !== 'waiting')]) {
        const label = row.site.slice(5) + ' · ' + row.agent;
        const time = ['limited', 'declined'].includes(row.status) ? row.until : row.at;
        const item = el('li', { className: row.status === 'waiting' ? 'row rule-dashed' : 'row rule-solid' },
          el('strong', { className: 'row-label', text: label }),
          el('p', { className: 'row-state', text: TEXT.researchStates[row.status] + ' · ' +
            new Date(time * 1000).toLocaleString() }));
        if (row.id && row.status === 'waiting') {
          const actions = el('div', { className: 'row-actions' });
          for (const [action, title] of [['focus', TEXT.researchFocus], ['skip', TEXT.researchSkip]]) {
            const button = makeButton(title, async () => {
              const reply = await api('POST', ROUTES.verification, { id: row.id, action });
              status.textContent = reply.accepted ? TEXT.researchAccepted : TEXT.researchStale;
            });
            button.setAttribute('aria-label', title + ' · ' + label);
            actions.append(button);
          }
          item.append(actions);
        }
        list.append(item);
      }
    } catch (error) {
      researchSnapshot = '';
      clear(list);
      status.textContent = TEXT.researchError;
    } finally {
      readingResearch = false;
    }
  }

  function renderLive() {
    clear(byId('research-actions')).append(makeButton(TEXT.researchRefresh, () => researchActivity()));
    if (app.screen === 'checks') researchActivity();
    const lines = app.checks && Array.isArray(app.checks.live) ? app.checks.live
      : app.state && Array.isArray(app.state.live_checks) ? app.state.live_checks : [];
    clear(byId('live-list')).append(...lines.map((line) => el('li', { text: str(line) })));
    if (!app.checks) byId('checks-summary').textContent = TEXT.checksNotRun;
    const actions = clear(byId('checks-actions'));
    actions.append(makeButton(TEXT.runChecks, async () => {
      await runChecks();
      announce(TEXT.announceChecks + byId('checks-summary').textContent);
    }, { id: 'btn-run-checks', primary: true }));
  }

  async function loadRemove() {
    const holder = clear(byId('remove-list'));
    if (!app.state) return;
    const scopes = Array.isArray(app.state.scopes) ? app.state.scopes : ['user'];
    const clients = app.state.clients || {};
    for (const key of Object.keys(CLIENT_TOGGLE)) {
      for (const scope of scopes) {
        if (scope !== 'user' && scope !== 'project') continue;
        if (key === 'codex' && scope === 'project') continue;
        const name = str((clients[key] || {}).name) || key;
        const headingId = 'h-remove-' + key + '-' + scope;
        const block = el('section', { className: 'client-block row', 'aria-labelledby': headingId },
          el('h3', { id: headingId, text: name + (scope === 'project' ? TEXT.projectSuffix : '') }));
        const body = el('div', null, el('p', { className: 'loading', text: TEXT.removeLoading }));
        block.append(body);
        holder.append(block);
        let data;
        try {
          data = await api('GET', ROUTES.remove + '?client=' + encodeURIComponent(key) + '&scope=' + encodeURIComponent(scope));
        } catch (error) {
          clear(body);
          // A refusal with an in-window next step (restore a backup) shows its button.
          const offer = error.detail && typeof error.detail === 'object' && (error.detail.restore || error.detail.file_id);
          if (!app.ended) body.append(offer ? refusedBlock(error.detail, byId('review')) : errorBlock(error.code, error.detail));
          continue;
        }
        const list = (value) => (Array.isArray(value) ? value : []).map((n) => el('li', { text: str(n) }));
        const notes = el('ul', { className: 'plain-list row-note' }, list(data.notes));
        if (data.can_remove !== true) {
          // Nothing of SiftFetch's is there to take out; the note says so.
          clear(body).append(notes);
          continue;
        }
        const buttonId = 'btn-remove-' + key + '-' + scope;
        const parts = [
          el('p', { className: 'row-label', text: TEXT.removeFound }), el('ul', { className: 'plain-list' }, list(data.found)),
          el('p', { className: 'row-note', text: TEXT.removeFiles + num(data.files) }),
        ];
        if (Array.isArray(data.kept) && data.kept.length) {
          parts.push(el('p', { className: 'row-label', text: TEXT.removeKept }), el('ul', { className: 'plain-list' }, list(data.kept)));
        }
        parts.push(notes);
        if (app.state.confirm_available) {
          parts.push(el('div', { className: 'row-actions' }, makeButton(TEXT.removeButton + name + (scope === 'project' ? TEXT.projectSuffix : ''),
            () => openReview({ remove: { client: key, scope } }, { focusIds: [buttonId] }), { id: buttonId, describedBy: headingId })));
        } else {
          parts.push(el('p', { text: TEXT.removeNoConfirm }), copyField('remove-cmd-' + key + '-' + scope, TEXT.ownerCommand, str(data.command)));
        }
        clear(body).append(...parts);
      }
    }
  }

  // --- start --------------------------------------------------------------------------

  function applyStaticText() {
    for (const node of document.querySelectorAll('[data-text]')) {
      const key = node.getAttribute('data-text');
      if (Object.prototype.hasOwnProperty.call(TEXT, key)) node.textContent = TEXT[key];
    }
    for (const node of document.querySelectorAll('[data-label]')) {
      const key = node.getAttribute('data-label');
      if (Object.prototype.hasOwnProperty.call(TEXT, key)) node.setAttribute('aria-label', TEXT[key]);
    }
    document.title = TEXT.pageTitle;
  }

  async function start() {
    applyStaticText();
    for (const dialog of document.querySelectorAll('dialog')) dialog.addEventListener('close', onDialogClosed);
    app.token = takeToken();
    // Opening the token address again in this tab is a same-page fragment change:
    // the token is removed from the address bar again and never replaces the session.
    window.addEventListener('hashchange', () => {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    });
    renderNav();
    if (!app.token) {
      endSession('session-ended');
      return;
    }
    try {
      await loadState();
    } catch (error) {
      if (!app.ended) {
        byId('loading').hidden = true;
        byId('main').setAttribute('aria-busy', 'false');
        byId('top-problem').append(errorBlock(error.code, error.detail));
        showScreen('overview', false);
      }
      return;
    }
    byId('loading').hidden = true;
    byId('main').setAttribute('aria-busy', 'false');
    showScreen('overview', false);
    announce(TEXT.announceLoaded);
    // Runs while the page lives; stops at endSession or Close. A failed beat ends the session.
    app.heartbeat = window.setInterval(() => {
      if (document.visibilityState === 'visible' && !app.ended) api('POST', ROUTES.heartbeat, {}).catch(() => {});
    }, HEARTBEAT_MS);
    app.researchTimer = window.setInterval(() => {
      if (!app.ended && !app.busy && app.screen === 'checks' && document.visibilityState === 'visible'
          && !byId('research-rows').contains(document.activeElement)) researchActivity(true);
    }, 10000);
  }

  document.addEventListener('DOMContentLoaded', () => { start(); });
}());
