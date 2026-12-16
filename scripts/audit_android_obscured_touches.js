#!/usr/bin/env node

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const activityPath = path.join(
  root,
  'android',
  'app',
  'src',
  'main',
  'kotlin',
  'app',
  'vocabulary',
  'cipher_vault_toolbox',
  'MainActivity.kt',
);
const manifestPath = path.join(
  root,
  'android',
  'app',
  'src',
  'main',
  'AndroidManifest.xml',
);
const source = fs.readFileSync(activityPath, 'utf8');
const manifest = fs.readFileSync(manifestPath, 'utf8');
const failures = [];

function requireInvariant(condition, message) {
  if (!condition) {
    failures.push(message);
  }
}

function requireText(text, message) {
  requireInvariant(source.includes(text), message);
}

const onCreateStart = source.indexOf('override fun onCreate(');
const postResumeStart = source.indexOf('override fun onPostResume(');
const dispatchStart = source.indexOf('override fun dispatchTouchEvent(');
const configureStart = source.indexOf('override fun configureFlutterEngine(');
const onCreateSection = source.slice(onCreateStart, postResumeStart);
const dispatchSection = source.slice(dispatchStart, configureStart);

requireInvariant(onCreateStart >= 0, 'onCreate is missing');
requireInvariant(dispatchStart > postResumeStart, 'global dispatchTouchEvent filter is missing');
requireInvariant(configureStart > dispatchStart, 'dispatchTouchEvent method boundary is missing');
requireInvariant(
  onCreateSection.indexOf('WindowManager.LayoutParams.FLAG_SECURE') <
    onCreateSection.indexOf('super.onCreate('),
  'FLAG_SECURE must be applied before Activity creation continues',
);
requireInvariant(
  onCreateSection.includes('Build.VERSION.SDK_INT >= Build.VERSION_CODES.S') &&
    onCreateSection.includes('window.setHideOverlayWindows(true)'),
  'API 31+ hide-overlay protection must remain enabled',
);
requireInvariant(
  manifest.includes('android.permission.HIDE_OVERLAY_WINDOWS'),
  'HIDE_OVERLAY_WINDOWS permission must remain declared',
);
requireText(
  'view.filterTouchesWhenObscured = true',
  'per-View fully-obscured defense in depth must remain enabled',
);

requireText(
  'event.flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED != 0',
  'fully obscured events must be rejected globally',
);
requireText(
  'Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q',
  'partial-obscuration filtering must start at API 29',
);
requireText(
  'Build.VERSION.SDK_INT < Build.VERSION_CODES.S ||\n' +
    '                    secureSecretInputPlugin.rejectsAllPartialObscuration()',
  'partial-obscuration filtering must reject every high-risk overlay while preserving standard accessibility mode',
);
requireText(
  'event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED != 0',
  'API 29/30 partially obscured events must be detected',
);
requireText(
  'if (action == MotionEvent.ACTION_DOWN)',
  'ACTION_DOWN must establish the gesture rejection state',
);
requireText(
  'action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL',
  'only whole-sequence terminal actions may clear rejection state',
);
requireText(
  'val cancelForwardedSequence = forwardedTouchSequence\n' +
    '            forwardedTouchSequence = false\n' +
    '            rejectObscuredTouchSequence = true\n' +
    '            if (cancelForwardedSequence) {\n' +
    '                cancelForwardedTouchSequence(event)',
  'a newly obscured forwarded sequence must transition fail closed and be cancelled',
);
requireText(
  'MotionEvent.ACTION_CANCEL',
  'synthetic cancellation must use ACTION_CANCEL',
);
requireText(
  'val pointerProperties = Array(event.pointerCount)',
  'synthetic cancellation must preserve every active pointer identity',
);
requireText(
  'val pointerCoordinates = Array(event.pointerCount)',
  'synthetic cancellation must preserve every active pointer payload in memory',
);
requireText(
  'event.source,\n            0 // Clear obscuration flags',
  'synthetic cancellation must clear obscuration flags before View dispatch',
);
requireText(
  'super.dispatchTouchEvent(cancellation)',
  'synthetic cancellation must reach Flutter/View state without filter re-entry',
);
requireText('cancellation.recycle()', 'synthetic MotionEvent must be recycled');
requireText(
  'private fun resetTouchSequenceSecurityState()',
  'gesture security state reset helper is missing',
);
requireInvariant(
  !/\b(?:Log\.|println\(|print\()/.test(dispatchSection),
  'touch filtering must not log coordinates or sensitive UI/event details',
);

const ACTION_DOWN = 'down';
const ACTION_MOVE = 'move';
const ACTION_POINTER_DOWN = 'pointerDown';
const ACTION_POINTER_UP = 'pointerUp';
const ACTION_UP = 'up';
const ACTION_CANCEL = 'cancel';
const FLAG_FULLY_OBSCURED = 1;
const FLAG_PARTIALLY_OBSCURED = 2;

function newState() {
  return {reject: false, forwarded: false};
}

function shouldReject(sdk, flags, highRisk = false) {
  const fullyObscured = (flags & FLAG_FULLY_OBSCURED) !== 0;
  const partiallyObscured =
    sdk >= 29 &&
    (sdk < 31 || highRisk) &&
    (flags & FLAG_PARTIALLY_OBSCURED) !== 0;
  return fullyObscured || partiallyObscured;
}

function dispatch(state, sdk, action, flags = 0, highRisk = false) {
  if (action === ACTION_DOWN) {
    state.reject = shouldReject(sdk, flags, highRisk);
    state.forwarded = !state.reject;
    return {decision: state.reject ? 'consume' : 'forward', cancelBefore: false};
  }

  let cancelBefore = false;
  if (!state.reject && shouldReject(sdk, flags, highRisk)) {
    cancelBefore = state.forwarded;
    state.forwarded = false;
    state.reject = true;
  }
  const terminal = action === ACTION_UP || action === ACTION_CANCEL;
  const decision = state.reject ? 'consume' : 'forward';
  if (terminal) {
    state.reject = false;
    state.forwarded = false;
  }
  return {decision, cancelBefore};
}

let state = newState();
let result = dispatch(state, 29, ACTION_DOWN, FLAG_PARTIALLY_OBSCURED);
requireInvariant(
  result.decision === 'consume' && !result.cancelBefore,
  'API 29 partial-obscured ACTION_DOWN must be consumed without a synthetic cancel',
);
requireInvariant(
  dispatch(state, 29, ACTION_POINTER_DOWN).decision === 'consume' && state.reject,
  'every later pointer event in a rejected API 29 sequence must be consumed',
);
requireInvariant(
  dispatch(state, 29, ACTION_POINTER_UP).decision === 'consume' && state.reject,
  'ACTION_POINTER_UP must not prematurely clear sequence rejection',
);
requireInvariant(
  dispatch(state, 29, ACTION_UP).decision === 'consume' && !state.reject,
  'terminal ACTION_UP must consume then clear sequence rejection',
);
requireInvariant(
  dispatch(state, 29, ACTION_DOWN).decision === 'forward',
  'a later clean sequence must not inherit stale rejection state',
);

state = newState();
requireInvariant(
  dispatch(state, 30, ACTION_DOWN).decision === 'forward',
  'clean API 30 ACTION_DOWN must remain usable',
);
result = dispatch(state, 30, ACTION_MOVE, FLAG_PARTIALLY_OBSCURED);
requireInvariant(
  result.decision === 'consume' && result.cancelBefore,
  'mid-gesture API 30 partial obscuration must cancel once before consuming',
);
result = dispatch(state, 30, ACTION_MOVE);
requireInvariant(
  result.decision === 'consume' && !result.cancelBefore,
  'a rejected sequence must remain consumed without duplicate cancellation',
);
dispatch(state, 30, ACTION_CANCEL);
requireInvariant(!state.reject && !state.forwarded, 'ACTION_CANCEL must reset all state');

state = newState();
requireInvariant(
  dispatch(state, 28, ACTION_DOWN, FLAG_PARTIALLY_OBSCURED).decision === 'forward',
  'the API 29 partial flag must not change pre-29 behavior',
);
dispatch(state, 28, ACTION_UP);
requireInvariant(
  dispatch(state, 28, ACTION_DOWN, FLAG_FULLY_OBSCURED).decision === 'consume',
  'fully obscured touches must fail closed before API 29',
);

state = newState();
requireInvariant(
  dispatch(state, 31, ACTION_DOWN, FLAG_PARTIALLY_OBSCURED).decision === 'forward',
  'standard API 31+ mode must preserve trusted accessibility overlays',
);
dispatch(state, 31, ACTION_UP);
requireInvariant(
  dispatch(state, 31, ACTION_DOWN, FLAG_PARTIALLY_OBSCURED, true).decision === 'consume',
  'high-risk API 31+ mode must reject partially obscured touches',
);
dispatch(state, 31, ACTION_CANCEL, 0, true);
state = newState();
requireInvariant(
  dispatch(state, 31, ACTION_DOWN).decision === 'forward',
  'clean API 31+ ACTION_DOWN must establish a forwarded sequence',
);
result = dispatch(state, 31, ACTION_MOVE, FLAG_FULLY_OBSCURED);
requireInvariant(
  result.decision === 'consume' && result.cancelBefore,
  'API 31+ fully obscured mid-gesture events must still cancel and fail closed',
);

if (failures.length > 0) {
  for (const failure of failures) {
    console.error(`Android obscured-touch audit failed: ${failure}`);
  }
  process.exit(1);
}

console.log('Android obscured-touch audit passed: source invariants and gesture model verified.');
