/* QRakshak — local URL Risk Checker UI.
 * Offline-only static script: talks to the local FastAPI endpoint
 * POST /api/url/analyze and renders every returned field as plain text.
 */
(function () {
  'use strict';

  var byId = function (id) {
    return document.getElementById(id);
  };

  var form = byId('url-form');
  var input = byId('url-input');
  var submitBtn = byId('submit-btn');
  var submitLabel = byId('submit-label');
  var spinner = submitBtn.querySelector('.spinner');
  var urlError = byId('url-error');

  var results = byId('results');
  var verdictCard = byId('verdict-card');
  var badge = byId('risk-badge');
  var manualReviewChip = byId('manual-review-chip');
  var resolvedChip = byId('resolved-chip');
  var verdictTitle = byId('verdict-title');
  var verdictUrl = byId('verdict-url');
  var gauge = byId('gauge');
  var gaugeScore = byId('gauge-score');
  var verdictCopy = byId('verdict-copy');
  var resolvedBox = byId('resolved-box');
  var resolvedUrl = byId('resolved-url');
  var errorBox = byId('error-box');
  var errorMessage = byId('error-message');

  var statFinal = byId('stat-final');
  var barFinal = byId('bar-final');
  var statMl = byId('stat-ml');
  var barMl = byId('bar-ml');
  var statRule = byId('stat-rule');
  var barRule = byId('bar-rule');

  var reasonsCount = byId('reasons-count');
  var reasonsList = byId('reasons-list');
  var fieldsList = byId('fields-list');
  var copyJsonBtn = byId('copy-json');
  var rawJson = byId('raw-json');

  var FIELD_ROWS = [
    ['Email ID', 'email_id'],
    ['User ID', 'user_id'],
    ['Analyzed URL', 'url'],
    ['Resolved URL', 'resolved_url'],
    ['ML probability', 'ml_probability'],
    ['Rule score', 'rule_score'],
    ['Final risk score', 'final_score'],
    ['Risk level', 'risk_level'],
    ['Manual review', 'manual_review'],
    ['Timestamp (UTC)', 'timestamp'],
    ['Error', 'error']
  ];

  var KNOWN_KEYS = {};
  FIELD_ROWS.forEach(function (row) {
    KNOWN_KEYS[row[1]] = true;
  });
  // The reasons array has its own numbered list; don't repeat it as raw text in the table.
  KNOWN_KEYS.reasons = true;

  var RISK_STYLES = {
    HIGH: { color: '#dc2626', className: 'risk-badge risk-high', label: 'HIGH' },
    MEDIUM: { color: '#d97706', className: 'risk-badge risk-medium', label: 'MEDIUM' },
    LOW: { color: '#059669', className: 'risk-badge risk-low', label: 'LOW' },
    UNKNOWN: { color: '#94a3b8', className: 'risk-badge risk-unknown', label: 'UNKNOWN' }
  };

  var VERDICTS = {
    HIGH: {
      title: 'High phishing risk',
      copy: 'This URL shows strong phishing indicators. Do not open it, enter credentials, or make payments from it.'
    },
    MEDIUM: {
      title: 'Suspicious link — medium risk',
      copy: 'Exercise caution with this link. Verify it through an official channel before opening it or sharing any information.'
    },
    LOW: {
      title: 'No strong phishing signals — low risk',
      copy: 'Nothing in the URL string strongly suggests phishing. Stay careful with unexpected links and never share credentials.'
    },
    UNKNOWN: {
      title: 'Could not analyze this URL',
      copy: 'The URL could not be scored. Check the error below and make sure it is a complete URL including http:// or https://.'
    }
  };

  var loading = false;
  var copyResetTimer = null;
  var reduceMotion = !!(
    window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
  );

  /* ---------- Small helpers ---------- */

  function asFiniteNumber(value) {
    return typeof value === 'number' && Number.isFinite(value) ? value : null;
  }

  function clampPct(value) {
    return Math.max(0, Math.min(100, value));
  }

  function setBar(element, pct) {
    element.style.width = '0%';
    void element.offsetWidth; // restart the CSS width transition from zero
    element.style.width = clampPct(pct) + '%';
  }

  /* ---------- Form state ---------- */

  function showFieldError(message) {
    urlError.textContent = message;
    urlError.hidden = false;
    input.setAttribute('aria-invalid', 'true');
  }

  function clearFieldError() {
    urlError.textContent = '';
    urlError.hidden = true;
    input.removeAttribute('aria-invalid');
  }

  function setLoading(state) {
    loading = state;
    submitBtn.disabled = state;
    submitBtn.setAttribute('aria-busy', state ? 'true' : 'false');
    spinner.hidden = !state;
    submitLabel.textContent = state ? 'Analyzing…' : 'Check URL';
  }

  /* ---------- Field table ---------- */

  function fieldDisplay(key, value) {
    if (value === null || value === undefined) {
      return { text: 'null', tone: 'is-null' };
    }
    if (typeof value === 'boolean') {
      if (key === 'manual_review' && value) {
        return { text: 'true', tone: 'is-flag' };
      }
      return { text: String(value), tone: '' };
    }
    if (typeof value === 'number') {
      return { text: String(value), tone: '' };
    }
    if (typeof value === 'object') {
      return { text: JSON.stringify(value), tone: '' };
    }
    if (key === 'risk_level') {
      var risk = String(value).toUpperCase();
      if (risk === 'HIGH') return { text: String(value), tone: 'is-high' };
      if (risk === 'MEDIUM') return { text: String(value), tone: 'is-medium' };
      if (risk === 'LOW') return { text: String(value), tone: 'is-low' };
    }
    if (key === 'error') {
      return { text: String(value), tone: 'is-high' };
    }
    return { text: String(value), tone: '' };
  }

  function appendField(fragment, label, key, value) {
    var display = fieldDisplay(key, value);
    var dt = document.createElement('dt');
    dt.textContent = label;
    var dd = document.createElement('dd');
    dd.textContent = display.text;
    if (display.tone) {
      dd.classList.add(display.tone);
    }
    fragment.appendChild(dt);
    fragment.appendChild(dd);
  }

  function renderFields(data) {
    var fragment = document.createDocumentFragment();
    FIELD_ROWS.forEach(function (row) {
      appendField(fragment, row[0], row[1], data[row[1]]);
    });
    // Show any additional keys a future backend version might return.
    Object.keys(data).forEach(function (key) {
      if (!KNOWN_KEYS[key]) {
        appendField(fragment, key, key, data[key]);
      }
    });
    fieldsList.replaceChildren(fragment);
  }

  /* ---------- Reasons ---------- */

  function renderReasons(reasons) {
    var fragment = document.createDocumentFragment();
    var items = Array.isArray(reasons) ? reasons : [];
    if (items.length === 0) {
      var empty = document.createElement('li');
      empty.className = 'empty-note';
      empty.textContent = 'No reasons were returned for this result.';
      fragment.appendChild(empty);
    } else {
      items.forEach(function (reason) {
        var li = document.createElement('li');
        li.textContent = typeof reason === 'string' ? reason : String(reason);
        fragment.appendChild(li);
      });
    }
    reasonsList.replaceChildren(fragment);
    reasonsCount.textContent =
      items.length + (items.length === 1 ? ' reason' : ' reasons');
  }

  /* ---------- Main render ---------- */

  function renderResult(data) {
    var rawRisk = typeof data.risk_level === 'string' ? data.risk_level.toUpperCase() : '';
    var riskKey = RISK_STYLES[rawRisk] ? rawRisk : 'UNKNOWN';
    var style = RISK_STYLES[riskKey];
    var verdict = VERDICTS[riskKey];

    verdictCard.dataset.risk = riskKey;
    badge.className = style.className;
    badge.textContent = style.label;

    manualReviewChip.hidden = !data.manual_review;

    var resolved = typeof data.resolved_url === 'string' && data.resolved_url ? data.resolved_url : '';
    resolvedChip.hidden = !resolved;
    resolvedBox.hidden = !resolved;
    resolvedUrl.textContent = resolved;

    var errorText = data.error === null || data.error === undefined ? '' : String(data.error);
    errorBox.hidden = !errorText;
    errorMessage.textContent = errorText;

    verdictTitle.textContent = verdict.title;
    verdictCopy.textContent = verdict.copy;
    verdictUrl.textContent = typeof data.url === 'string' && data.url ? data.url : '—';

    var finalScore = asFiniteNumber(data.final_score);
    var mlProb = asFiniteNumber(data.ml_probability);
    var ruleScore = asFiniteNumber(data.rule_score);

    var finalPct = finalScore === null ? 0 : clampPct(finalScore * 100);
    gauge.style.setProperty('--p', finalPct + '%');
    gauge.style.setProperty('--gauge-color', style.color);
    gaugeScore.textContent = finalScore === null ? '—' : String(Math.round(finalPct));
    gauge.setAttribute(
      'aria-label',
      finalScore === null
        ? 'Final risk score unavailable'
        : 'Final risk score ' + finalScore.toFixed(4) + ' out of 1 (' + Math.round(finalPct) + ' out of 100)'
    );

    statFinal.textContent = finalScore === null ? '—' : finalScore.toFixed(4);
    statMl.textContent = mlProb === null ? '—' : mlProb.toFixed(4);
    statRule.textContent =
      ruleScore === null ? '—' : Number.isInteger(ruleScore) ? String(ruleScore) : ruleScore.toFixed(1);

    barFinal.style.background = finalScore === null ? '' : style.color;
    setBar(barFinal, finalPct);
    setBar(barMl, mlProb === null ? 0 : clampPct(mlProb * 100));
    setBar(barRule, ruleScore === null ? 0 : clampPct(ruleScore));

    renderReasons(data.reasons);
    renderFields(data);

    rawJson.textContent = JSON.stringify(data, null, 2);
  }

  /* ---------- Analyze request ---------- */

  function extractErrorDetail(data, status) {
    if (data && typeof data === 'object') {
      var detail = data.detail;
      if (typeof detail === 'string' && detail) {
        return detail;
      }
      if (Array.isArray(detail)) {
        var messages = detail
          .map(function (item) {
            return item && typeof item === 'object' && typeof item.msg === 'string' ? item.msg : '';
          })
          .filter(Boolean);
        if (messages.length) {
          return messages.join('; ');
        }
      }
    }
    return 'Request failed (HTTP ' + status + ').';
  }

  function scrollToResults() {
    var rect = results.getBoundingClientRect();
    var outOfView = rect.top < 70 || rect.top > window.innerHeight - 160;
    if (!outOfView) {
      return;
    }
    results.scrollIntoView({
      behavior: reduceMotion ? 'auto' : 'smooth',
      block: 'start'
    });
  }

  function analyze(rawUrl) {
    if (loading) {
      return;
    }
    var url = String(rawUrl || '').trim();
    if (!url) {
      showFieldError('Enter a URL to analyze (for example, https://example.com).');
      input.focus();
      return;
    }

    clearFieldError();
    setLoading(true);

    fetch('/api/url/analyze', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json'
      },
      body: JSON.stringify({ url: url })
    })
      .then(function (response) {
        return response
          .json()
          .catch(function () {
            return null;
          })
          .then(function (data) {
            if (!response.ok) {
              throw new Error(extractErrorDetail(data, response.status));
            }
            if (!data || typeof data !== 'object' || Array.isArray(data)) {
              throw new Error('The local backend returned an unexpected response.');
            }
            return data;
          });
      })
      .then(function (data) {
        results.hidden = false;
        renderResult(data);
        window.requestAnimationFrame(scrollToResults);
      })
      .catch(function (error) {
        var message = error && error.message ? error.message : 'Unexpected error';
        showFieldError('Could not analyze the URL: ' + message);
      })
      .finally(function () {
        setLoading(false);
      });
  }

  /* ---------- Copy raw JSON ---------- */

  function legacyCopy(text) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.style.position = 'fixed';
    area.style.top = '-1000px';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    var copied = false;
    try {
      copied = document.execCommand('copy');
    } catch (err) {
      copied = false;
    }
    area.remove();
    return copied;
  }

  function copyRawJson() {
    var text = rawJson.textContent || '';
    var done = function (ok) {
      copyJsonBtn.textContent = ok ? 'Copied!' : 'Copy failed';
      if (copyResetTimer) {
        window.clearTimeout(copyResetTimer);
      }
      copyResetTimer = window.setTimeout(function () {
        copyJsonBtn.textContent = 'Copy JSON';
      }, 1600);
    };

    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(
        function () {
          done(true);
        },
        function () {
          done(legacyCopy(text));
        }
      );
    } else {
      done(legacyCopy(text));
    }
  }

  /* ---------- Events ---------- */

  form.addEventListener('submit', function (event) {
    event.preventDefault();
    analyze(input.value);
  });

  input.addEventListener('input', function () {
    if (!urlError.hidden) {
      clearFieldError();
    }
  });

  Array.prototype.forEach.call(document.querySelectorAll('.chip[data-url]'), function (chip) {
    chip.addEventListener('click', function () {
      if (loading) {
        return;
      }
      input.value = chip.getAttribute('data-url') || '';
      clearFieldError();
      analyze(input.value);
    });
  });

  copyJsonBtn.addEventListener('click', copyRawJson);
})();
