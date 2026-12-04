'use strict';

// Electron's ready-to-show fires on first paint, before asynchronous
// gateway:status has necessarily populated the renderer. QA screenshots must
// never claim a settled connection status based on an arbitrary 350 ms delay.
const STATUS_RENDERED_CHECK =
  "document.documentElement.dataset.oigStatusRendered === '1'";

async function waitForQaStatusRendered(webContents, { timeoutMs = 25000, pollMs = 125 } = {}) {
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 ||
      !Number.isSafeInteger(pollMs) || pollMs < 1) {
    throw new Error('QA capture timeout/poll intervals must be positive integers.');
  }

  const deadline = Date.now() + timeoutMs;
  const timeoutMessage = 'QA capture status did not finish rendering within ' + timeoutMs + ' ms.';
  let timer;
  const timedOut = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(timeoutMessage)), timeoutMs);
  });
  const poll = async () => {
    while (true) {
      if (!webContents || webContents.isDestroyed()) {
        throw new Error('QA capture window was destroyed before status rendering.');
      }
      // Read only a renderer-owned DOM marker; no host IPC or network mutation.
      const rendered = await webContents.executeJavaScript(STATUS_RENDERED_CHECK);
      if (rendered === true) return true;
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error(timeoutMessage);
      await new Promise(resolve => setTimeout(resolve, Math.min(pollMs, remaining)));
    }
  };
  try {
    return await Promise.race([poll(), timedOut]);
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { waitForQaStatusRendered, STATUS_RENDERED_CHECK };
