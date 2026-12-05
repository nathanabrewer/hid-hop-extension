// Copyright 2026 The HID-HOP authors
// SPDX-License-Identifier: Apache-2.0

// The pairing and link status, as the popup and the pairing page both show it.
//
// It says only what this side knows. The browser hears from the phone once,
// at pairing, when the phone types a confirmation through the dongle. After
// that it can see whether a dongle is plugged in and when it last sent
// something, and nothing about whether the phone is listening.
function hopStatusRows(s) {
  const rows = [];
  const day = t => new Date(t).toLocaleDateString();
  if (!s.paired) {
    rows.push(['off', 'Not paired with a phone.']);
  } else if (s.confirmedAt) {
    rows.push(['ok', `Paired with your phone on ${day(s.pairedAt)}. The phone confirmed it.`]);
  } else {
    rows.push(['warn', `A key arrived on ${day(s.pairedAt)}, but the phone has not confirmed the pairing here. If the phone lists this browser, it works; pair again to see it confirmed.`]);
  }
  if (s.helper === 'missing') rows.push(['warn', 'Nothing reaches the dongle: the installed helper does not relay to the phone yet.']);
  else if (s.dongle === 'ok') rows.push(['ok', 'The HID-HOP dongle is plugged into this computer.']);
  else if (s.dongle === 'busy') rows.push(['warn', "The dongle's port is in use by another program."]);
  else rows.push(['warn', 'No HID-HOP dongle is plugged into this computer.']);
  if (s.paired) {
    if (!s.lastSentAt) rows.push(['off', 'Nothing has been sent to the phone since the browser started.']);
    else {
      const sec = Math.max(0, Math.round((Date.now() - s.lastSentAt) / 1000));
      const ago = sec < 5 ? 'just now' : sec < 90 ? `${sec} seconds ago` : sec < 5400 ? `${Math.round(sec / 60)} minutes ago` : `${Math.round(sec / 3600)} hours ago`;
      rows.push(['ok', `Last message to the phone: ${ago}.`]);
    }
  }
  return rows;
}

function hopRenderStatus(list, s) {
  list.textContent = '';
  for (const [state, text] of hopStatusRows(s)) {
    const li = document.createElement('li'), dot = document.createElement('span'), t = document.createElement('span');
    dot.className = 'dot ' + state;
    t.textContent = text;
    li.append(dot, t);
    list.append(li);
  }
}
