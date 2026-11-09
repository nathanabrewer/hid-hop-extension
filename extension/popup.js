const $ = s => document.getElementById(s);
chrome.storage.local.get({ enabled: true }).then(({ enabled }) => { $('enabled').checked = enabled; });
$('enabled').onchange = () => chrome.storage.local.set({ enabled: $('enabled').checked });
chrome.runtime.sendNativeMessage('com.hidhop.cryptnox', { op: 'status' }, st => {
  if (chrome.runtime.lastError) { $('state').textContent = 'Helper not installed: run scripts/install_native_host.sh'; return; }
  $('state').textContent = !st.reader ? 'No card reader connected.' : st.card ? `${st.reader}: card on the reader.` : `${st.reader}: no card.`;
});
