#!/usr/bin/env node

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const scenePath = path.join(root, 'ios', 'Runner', 'SceneDelegate.swift');
const source = fs.readFileSync(scenePath, 'utf8');
const failures = [];

function requireInvariant(condition, message) {
  if (!condition) failures.push(message);
}

function requireText(text, message) {
  requireInvariant(source.includes(text), message);
}

function section(startToken, endToken) {
  const start = source.indexOf(startToken);
  const end = source.indexOf(endToken, start + startToken.length);
  requireInvariant(start >= 0, `missing ${startToken}`);
  requireInvariant(end > start, `missing boundary after ${startToken}`);
  return start >= 0 && end > start ? source.slice(start, end) : '';
}

function requireOrder(body, tokens, message) {
  let offset = -1;
  for (const token of tokens) {
    const next = body.indexOf(token);
    if (next < 0 || next <= offset) {
      failures.push(message);
      return;
    }
    offset = next;
  }
}

const resign = section(
  'override func sceneWillResignActive',
  'override func sceneDidEnterBackground',
);
const background = section(
  'override func sceneDidEnterBackground',
  'override func sceneDidBecomeActive',
);
const active = section('override func sceneDidBecomeActive', 'deinit {');
const show = section('private func showPrivacyCover()', 'private func hidePrivacyCover()');
const hide = section(
  'private func hidePrivacyCover()',
  'private func registerCaptureObserverIfNeeded()',
);
const update = section(
  'private func updatePrivacyCoverForCaptureState()',
  '\n}',
);

requireOrder(
  resign,
  ['sceneIsActive = false', 'showPrivacyCover()', 'super.sceneWillResignActive(scene)'],
  'resign-active must mark inactive and cover before delegating',
);
requireOrder(
  background,
  ['sceneIsActive = false', 'showPrivacyCover()', 'super.sceneDidEnterBackground(scene)'],
  'background must mark inactive and cover before delegating',
);
requireOrder(
  active,
  [
    'super.sceneDidBecomeActive(scene)',
    'sceneIsActive = true',
    'registerCaptureObserverIfNeeded()',
    'updatePrivacyCoverForCaptureState()',
  ],
  'activation must evaluate capture state before the cover can be removed',
);
requireInvariant(
  !active.includes('hidePrivacyCover()'),
  'activation must not directly remove the cover',
);
requireText(
  'UIScreen.capturedDidChangeNotification',
  'screen-capture state changes must be observed',
);
requireText(
  'NotificationCenter.default.removeObserver(',
  'screen-capture observer must be removed',
);
requireText(
  'window?.screen.isCaptured == true',
  'capture state must be read from the current scene window',
);
requireInvariant(
  update.includes('if !sceneIsActive || window?.screen.isCaptured == true'),
  'inactive or captured state must keep the cover visible',
);
requireOrder(
  update,
  ['showPrivacyCover()', '} else {', 'hidePrivacyCover()'],
  'only active and uncaptured state may hide the cover',
);
requireOrder(
  show,
  [
    'accessibilityElementsHidden = true',
    'guard privacyCoverView == nil',
    'UIView(frame: window.bounds)',
    'window.addSubview(coverView)',
    'privacyCoverView = coverView',
  ],
  'cover must hide Flutter semantics before installing one full-window view',
);
for (const required of [
  'coverView.backgroundColor = UIColor.systemBackground',
  'coverView.autoresizingMask = [.flexibleWidth, .flexibleHeight]',
  'coverView.isAccessibilityElement = true',
  'coverView.accessibilityLabel = "Sensitive content hidden"',
  'coverView.accessibilityViewIsModal = true',
]) {
  requireInvariant(show.includes(required), `privacy cover missing: ${required}`);
}
requireOrder(
  hide,
  [
    'privacyCoverView?.removeFromSuperview()',
    'privacyCoverView = nil',
    'accessibilityElementsHidden = false',
  ],
  'Flutter semantics may return only after the cover is removed',
);
requireInvariant(
  !source.includes('UIApplication.shared.windows'),
  'privacy cover must remain scene-scoped',
);

// Pure event model: ordinary screenshots cannot be preempted on iOS, but task
// switching and ongoing capture must never expose the active scene.
function transition(state, event) {
  switch (event) {
    case 'resign':
    case 'background':
      return {...state, active: false, cover: true};
    case 'active': {
      const next = {...state, active: true};
      return {...next, cover: next.captured};
    }
    case 'capture-on': {
      const next = {...state, captured: true};
      return {...next, cover: true};
    }
    case 'capture-off': {
      const next = {...state, captured: false};
      return {...next, cover: !next.active};
    }
    default:
      throw new Error(`unknown event ${event}`);
  }
}

let model = {active: true, captured: false, cover: false};
for (const event of ['resign', 'active', 'capture-on', 'resign', 'active']) {
  model = transition(model, event);
  requireInvariant(
    model.cover === (!model.active || model.captured),
    `privacy-cover model violated after ${event}`,
  );
}
model = transition(model, 'capture-off');
requireInvariant(model.cover === false, 'active uncaptured scene should uncover');
model = transition(model, 'background');
model = transition(model, 'capture-off');
requireInvariant(model.cover === true, 'background scene must stay covered');

if (failures.length > 0) {
  for (const failure of failures) console.error(`iOS privacy-cover audit: ${failure}`);
  process.exit(1);
}

console.log('iOS privacy-cover audit passed: lifecycle, capture, and semantics invariants verified.');
