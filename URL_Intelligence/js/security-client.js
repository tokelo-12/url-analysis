/**
 * Shared client helpers for URL Intelligence (P0/P1 mitigations).
 * Set window.URL_INTELLIGENCE_API before load to override backend URL.
 */
(function (global) {
  const API_BASE =
    global.URL_INTELLIGENCE_API || 'https://26be-41-0-75-181.ngrok-free.app';
  const MAX_INPUT_LENGTH = 8000;
  const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function severityDotClass(severity) {
    if (severity === 'high') return 'red';
    if (severity === 'medium') return 'yellow';
    return 'blue';
  }

  function appendIndicatorItem(listEl, text, severity, dotColor) {
    const li = document.createElement('li');
    li.className = 'indicator-item';

    const dot = document.createElement('div');
    dot.className = 'indicator-dot ' + (dotColor || severityDotClass(severity));

    const span = document.createElement('span');
    span.textContent = text;

    li.appendChild(dot);
    li.appendChild(span);
    listEl.appendChild(li);
  }

  function populateIndicatorList(listEl, items, emptyText, emptyDot, forceDotColor) {
    listEl.replaceChildren();
    const list = Array.isArray(items) ? items : [];
    if (!list.length) {
      appendIndicatorItem(listEl, emptyText, 'low', emptyDot || 'green');
      return;
    }
    for (const item of list) {
      if (!item || !item.text) continue;
      const dot = forceDotColor || null;
      appendIndicatorItem(listEl, item.text, item.severity || 'low', dot);
    }
  }

  function setExplanation(el, text) {
    el.replaceChildren();
    const raw = text || 'Analysis complete.';
    const parts = raw.split(/\*\*(.*?)\*\*/g);
    for (let i = 0; i < parts.length; i++) {
      if (i % 2 === 1) {
        const strong = document.createElement('strong');
        strong.textContent = parts[i];
        el.appendChild(strong);
      } else if (parts[i]) {
        el.appendChild(document.createTextNode(parts[i]));
      }
    }
  }

  function estimateDataUrlBytes(dataUrl) {
    const comma = dataUrl.indexOf(',');
    if (comma < 0) return dataUrl.length;
    const b64 = dataUrl.slice(comma + 1).replace(/\s/g, '');
    return Math.floor((b64.length * 3) / 4);
  }

  function validateImageDataUrl(dataUrl) {
    if (!dataUrl || typeof dataUrl !== 'string') {
      throw new Error('Invalid screenshot data.');
    }
    if (!dataUrl.startsWith('data:image/')) {
      throw new Error('Screenshot must be a PNG, JPEG, WEBP, or GIF image.');
    }
    const bytes = estimateDataUrlBytes(dataUrl);
    if (bytes > MAX_IMAGE_BYTES) {
      throw new Error('Screenshot must be 5 MB or smaller.');
    }
  }

  /**
   * @param {string} type - "url" | "text"
   * @param {string} input - message text or URL
   * @param {string|null} imageDataUrl - data:image/...;base64,... from FileReader
   */
  async function fetchAnalysis(type, input, imageDataUrl) {
    const text = (input && String(input).trim()) || '';
    const image = (imageDataUrl && String(imageDataUrl).trim()) || '';

    if (type === 'url') {
      if (!text) throw new Error('Please enter a URL to analyze.');
    } else if (!text && !image) {
      throw new Error('Please paste a message or upload a screenshot to analyze.');
    }

    if (text.length > MAX_INPUT_LENGTH) {
      throw new Error('Input is too long (max ' + MAX_INPUT_LENGTH + ' characters).');
    }
    if (image) {
      validateImageDataUrl(image);
    }

    const body = { type, input: text };
    if (image) {
      body.image_data = image;
    }

    const response = await fetch(API_BASE + '/api/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'ngrok-skip-browser-warning': 'true',
      },
      body: JSON.stringify(body),
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || 'Analysis failed (' + response.status + '). Is the backend running?');
    }
    if (!data.result) {
      throw new Error('Invalid response from analysis service.');
    }
    return data;
  }

  function renderHistoryList(listEl, scanHistory, onReplay) {
    listEl.replaceChildren();
    if (!scanHistory.length) {
      const empty = document.createElement('div');
      empty.style.cssText = 'color:var(--text-muted);font-size:0.85rem;padding:12px 0;text-align:center;';
      empty.textContent = 'No scans yet.';
      listEl.appendChild(empty);
      return;
    }

    scanHistory.forEach((entry, i) => {
      const score = entry.result.risk_score;
      let color = 'var(--accent-safe)';
      if (score >= 70) color = 'var(--accent-danger)';
      else if (score >= 40) color = 'var(--accent-warn)';

      const item = document.createElement('div');
      item.className = 'history-item';
      item.addEventListener('click', () => onReplay(i));

      const scoreSpan = document.createElement('span');
      scoreSpan.className = 'history-score';
      scoreSpan.style.color = color;
      scoreSpan.textContent = String(score);

      const urlSpan = document.createElement('span');
      urlSpan.className = 'history-url';
      const short =
        entry.input.length > 55 ? entry.input.slice(0, 52) + '\u2026' : entry.input;
      urlSpan.textContent = short;

      const timeSpan = document.createElement('span');
      timeSpan.className = 'history-time';
      timeSpan.textContent = timeAgo(entry.timestamp);

      item.appendChild(scoreSpan);
      item.appendChild(urlSpan);
      item.appendChild(timeSpan);
      listEl.appendChild(item);
    });
  }

  function timeAgo(date) {
    const diff = Math.floor((Date.now() - date) / 1000);
    if (diff < 60) return diff + 's ago';
    if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
    return Math.floor(diff / 3600) + 'h ago';
  }

  global.URLIntelligenceSecurity = {
    API_BASE,
    MAX_INPUT_LENGTH,
    MAX_IMAGE_BYTES,
    escapeHtml,
    populateIndicatorList,
    setExplanation,
    fetchAnalysis,
    validateImageDataUrl,
    renderHistoryList,
    timeAgo,
  };
})(window);
