// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// Field guard, toolbar side: the extension badge shows what the focused field in
// each tab is (PW / NEW / USER / OTP / no badge for anything else), so it's
// visible even when the on-page label is scrolled away or turned off.
const FG_BADGE = {
  password: ['PW', '#16a34a'], 'new-password': ['NEW', '#0d9488'], username: ['USER', '#2563eb'],
  otp: ['OTP', '#d97706'], hidden: ['!', '#dc2626'], other: ['', '#6b7280'], none: ['', '#6b7280'],
};

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (msg.type !== 'fieldguard' || !sender.tab) return;
  const [text, color] = FG_BADGE[msg.kind] || FG_BADGE.none;
  const tabId = sender.tab.id;
  chrome.action.setBadgeText({ tabId, text });
  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setTitle({ tabId, title: text ? `Focused: ${msg.kind} field on ${msg.site}` : (typeof ctxIdleTitle === 'string' ? ctxIdleTitle : 'HID-HOP') });
});
