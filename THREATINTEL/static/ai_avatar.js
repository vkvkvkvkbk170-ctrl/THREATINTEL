/* THREATINTEL mech avatar: reads the AI explanation aloud and animates while speaking.
   Uses the browser's built-in speechSynthesis (free, runs on the visitor's device). */
(function () {
  'use strict';
  var THEME = 'steel'; /* change to 'hazard' for the orange and black version */

  var LANGS = [
    { code: 'en', label: 'English', tags: ['en-in', 'en-us', 'en-gb', 'en'] },
    { code: 'ta', label: 'Tamil (தமிழ்)', tags: ['ta-in', 'ta'] },
    { code: 'te', label: 'Telugu (తెలుగు)', tags: ['te-in', 'te'] },
    { code: 'hi', label: 'Hindi (हिन्दी)', tags: ['hi-in', 'hi'] },
    { code: 'bn', label: 'Bengali (বাংলা)', tags: ['bn-in', 'bn-bd', 'bn'] }
  ];

  /* Fixed, pre-translated safety messages. level: mal, sus, clean, unk.
     getLevel() below picks the level from the real scan fields. */
  var TEXT = {
    en: {
      mal: 'Warning. Scanners flagged this item as malicious. Do not open or run it. Review the full report.',
      sus: 'Caution. Some scanners found suspicious signs. This may be a false alarm, so check the full report before trusting it.',
      clean: 'No scanner flagged this item. This does not prove it is completely safe, so stay careful.',
      unk: 'The scan result is shown on this page. Please review the scanner details and the full report.'
    },
    hi: {
      mal: 'चेतावनी। स्कैनरों ने इस आइटम को हानिकारक बताया है। इसे न खोलें और न चलाएँ। पूरी रिपोर्ट देखें।',
      sus: 'सावधान। कुछ स्कैनरों को संदिग्ध संकेत मिले हैं। यह गलत अलार्म भी हो सकता है, इसलिए भरोसा करने से पहले पूरी रिपोर्ट जाँचें।',
      clean: 'किसी स्कैनर ने इस आइटम को चिह्नित नहीं किया। इसका मतलब यह नहीं कि यह पूरी तरह सुरक्षित है, इसलिए सतर्क रहें।',
      unk: 'स्कैन का परिणाम इस पृष्ठ पर दिखाया गया है। कृपया स्कैनर का विवरण और पूरी रिपोर्ट देखें।'
    },
    ta: {
      mal: 'எச்சரிக்கை. ஸ்கேனர்கள் இந்த உருப்படியை தீங்கானது எனக் குறித்துள்ளன. இதைத் திறக்கவோ இயக்கவோ வேண்டாம். முழு அறிக்கையைப் பாருங்கள்.',
      sus: 'கவனம். சில ஸ்கேனர்கள் சந்தேகத்திற்குரிய அறிகுறிகளைக் கண்டுள்ளன. இது தவறான எச்சரிக்கையாகவும் இருக்கலாம்; நம்புவதற்கு முன் முழு அறிக்கையைச் சரிபாருங்கள்.',
      clean: 'எந்த ஸ்கேனரும் இந்த உருப்படியைக் குறிக்கவில்லை. இது முழுமையாகப் பாதுகாப்பானது என்று அர்த்தமல்ல, எனவே கவனமாக இருங்கள்.',
      unk: 'ஸ்கேன் முடிவு இந்தப் பக்கத்தில் காட்டப்பட்டுள்ளது. ஸ்கேனர் விவரங்களையும் முழு அறிக்கையையும் பாருங்கள்.'
    },
    te: {
      mal: 'హెచ్చరిక. స్కానర్లు ఈ అంశాన్ని హానికరమైనదిగా గుర్తించాయి. దీన్ని తెరవకండి, నడపకండి. పూర్తి నివేదికను చూడండి.',
      sus: 'జాగ్రత్త. కొన్ని స్కానర్లు అనుమానాస్పద సూచనలను గుర్తించాయి. ఇది తప్పుడు హెచ్చరిక కూడా కావచ్చు, నమ్మే ముందు పూర్తి నివేదికను పరిశీలించండి.',
      clean: 'ఏ స్కానర్ ఈ అంశాన్ని గుర్తించలేదు. ఇది పూర్తిగా సురక్షితమని దీని అర్థం కాదు, కాబట్టి జాగ్రత్తగా ఉండండి.',
      unk: 'స్కాన్ ఫలితం ఈ పేజీలో చూపబడింది. దయచేసి స్కానర్ వివరాలను, పూర్తి నివేదికను చూడండి.'
    },
    bn: {
      mal: 'সতর্কতা। স্ক্যানারগুলো এই আইটেমটিকে ক্ষতিকর হিসেবে চিহ্নিত করেছে। এটি খুলবেন না বা চালাবেন না। পুরো রিপোর্ট দেখুন।',
      sus: 'সাবধান। কয়েকটি স্ক্যানার সন্দেহজনক লক্ষণ পেয়েছে। এটি ভুল সতর্কতাও হতে পারে, তাই বিশ্বাস করার আগে পুরো রিপোর্ট দেখুন।',
      clean: 'কোনো স্ক্যানার এই আইটেমটিকে চিহ্নিত করেনি। এর অর্থ এই নয় যে এটি সম্পূর্ণ নিরাপদ, তাই সতর্ক থাকুন।',
      unk: 'স্ক্যানের ফলাফল এই পৃষ্ঠায় দেখানো হয়েছে। অনুগ্রহ করে স্ক্যানারের বিবরণ ও পুরো রিপোর্ট দেখুন।'
    }
  };

  /* ---- verdict level for the non-English messages, from the real scan fields ----
     MAL_THRESHOLD mirrors MALICIOUS_THRESHOLD in your .env (default 3).
     When the data is unclear the level is 'unk' (a neutral message), never a guess. */
  var MAL_THRESHOLD = 3;
  var lastScan = null;

  /* remember the scan data the page sends to /ai/summary and /ai/chat */
  (function hookFetch() {
    if (!window.fetch) return;
    var orig = window.fetch;
    window.fetch = function (input, init) {
      try {
        var url = typeof input === 'string' ? input : ((input && input.url) || '');
        if (/\/ai\/(summary|chat)/.test(url) && init && typeof init.body === 'string') {
          var b = JSON.parse(init.body);
          if (b && b.scan && typeof b.scan === 'object' && Object.keys(b.scan).length) lastScan = b.scan;
        }
      } catch (e) { /* never break the page */ }
      return orig.apply(this, arguments);
    };
  })();

  function num(v) { var n = parseInt(v, 10); return isNaN(n) ? 0 : n; }
  function str(v) { return Array.isArray(v) ? v.join(' ') : String(v == null ? '' : v); }

  function computeLevel(s) {
    if (!s || typeof s !== 'object') return 'unk';
    var verdict = str(s.verdict).toLowerCase();
    var mal = num(s.vt_malicious), sus = num(s.vt_suspicious), total = num(s.vt_total);
    var clam = str(s.clamav_result).toLowerCase();
    var yara = str(s.yara_matches).trim().toLowerCase();
    var sb = str(s.safe_browsing).toLowerCase();

    var negated = /\b(non|not|no)[ -]?(malicious|dangerous|unsafe|infected|harmful)/.test(verdict);
    var verdictBad = !negated && /malicious|dangerous|unsafe|infected|harmful/.test(verdict);
    var verdictSus = /suspicious|warning|caution|risky|medium/.test(verdict);
    var clamHit = (/\bfound\b|infected/.test(clam)) && !/not found|no .*found/.test(clam);
    var yaraHit = yara !== '' && !/^(none|\[\]|0|no matches?|no)$/.test(yara);
    var sbHit = /malware|phishing|social[_ ]engineering|unwanted|harmful/.test(sb) && !/\b(no|not|none|without)\b/.test(sb);

    if (verdictBad || mal >= MAL_THRESHOLD || clamHit || sbHit) return 'mal';
    if (mal >= 1 || sus >= 1 || yaraHit || verdictSus) return 'sus';
    if (total > 0) return 'clean';
    if (/clean|harmless|no detections/.test(verdict) && !/unsafe/.test(verdict)) return 'clean';
    return 'unk';
  }

  function getLevel() { return computeLevel(lastScan); }

  var SVG = '' +
  '<svg viewBox="0 0 260 300" role="img" aria-label="Animated armored robot assistant" xmlns="http://www.w3.org/2000/svg">' +
  '<defs>' +
  '<linearGradient id="ti-steel" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#8ea2b5"/><stop offset=".5" stop-color="#4c5f71"/><stop offset="1" stop-color="#232f3b"/></linearGradient>' +
  '<linearGradient id="ti-gloss" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff" stop-opacity=".5"/><stop offset=".6" stop-color="#fff" stop-opacity="0"/></linearGradient>' +
  '<pattern id="ti-haz" width="12" height="12" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="12" fill="#e9b500"/><rect x="6" width="6" height="12" fill="#161d25"/></pattern>' +
  '</defs>' +
  '<g class="ti-bot">' +
  '<g class="ti-par-sh">' +
  '<polygon class="ln" fill="url(#ti-steel)" points="8,196 58,172 92,214 74,268 18,252"/>' +
  '<polygon class="ln" fill="url(#ti-steel)" points="252,196 202,172 168,214 186,268 242,252"/>' +
  '<polygon class="ti-ov" fill="url(#ti-gloss)" points="8,196 58,172 92,214 40,226"/>' +
  '<polygon class="ti-dark" points="252,196 202,172 168,214 186,268 242,252"/>' +
  '<polygon class="ln" fill="url(#ti-haz)" points="16,206 52,188 62,204 26,224"/>' +
  '<polygon class="ln" fill="url(#ti-haz)" points="244,206 208,188 198,204 234,224"/>' +
  '<rect class="glow" x="30" y="236" width="26" height="5" rx="2"/><rect class="glow" x="204" y="236" width="26" height="5" rx="2"/>' +
  '<path class="ti-edge" d="M8 196 L58 172 L92 214 M252 196 L202 172"/>' +
  '</g>' +
  '<g class="ti-par-body">' +
  '<polygon class="ln" fill="url(#ti-steel)" points="72,214 188,214 206,296 54,296"/>' +
  '<polygon class="ti-dark" points="130,214 188,214 206,296 130,296"/>' +
  '<polygon class="st1 ln" points="92,226 168,226 176,292 84,292"/>' +
  '<path class="ln" d="M72 214 L92 226 M188 214 L168 226 M84 292 L92 226 M176 292 L168 226"/>' +
  '<circle class="ln st1" cx="130" cy="256" r="25"/>' +
  '<circle class="glow-s ti-ring" cx="130" cy="256" r="22" stroke-width="3"/>' +
  '<circle class="glow" cx="130" cy="256" r="12"/>' +
  '<circle fill="#fff" opacity=".55" cx="126" cy="252" r="4"/>' +
  '<rect class="st2 ln" x="108" y="172" width="44" height="46"/>' +
  '<path class="ln" d="M108 184 H152 M108 196 H152 M108 208 H152"/>' +
  '</g>' +
  '<g class="ti-par-head">' +
  '<g class="ti-head">' +
  '<polygon class="st2 ln" points="60,84 74,76 80,134 64,128"/>' +
  '<polygon class="st2 ln" points="200,84 186,76 180,134 196,128"/>' +
  '<polygon class="glow" points="64,92 70,90 72,112 66,110" opacity=".8"/>' +
  '<polygon class="glow" points="196,92 190,90 188,112 194,110" opacity=".8"/>' +
  '<polygon class="ln" fill="url(#ti-steel)" points="88,40 172,40 194,78 188,150 160,178 100,178 72,150 66,78"/>' +
  '<polygon class="ti-ov" fill="url(#ti-gloss)" points="88,40 130,40 130,178 100,178 72,150 66,78"/>' +
  '<polygon class="ti-dark" points="130,40 172,40 194,78 188,150 160,178 130,178"/>' +
  '<path class="ti-edge" d="M88 40 H172 L194 78"/>' +
  '<polygon class="st1 ln" points="116,16 144,16 154,40 106,40"/>' +
  '<polygon class="glow" points="124,22 136,22 140,34 120,34"/>' +
  '<polygon class="st2 ln" points="78,74 182,74 178,88 82,88"/>' +
  '<polygon class="st1 ln" points="84,88 176,88 168,118 92,118"/>' +
  '<polygon class="glow ti-eye" points="96,94 126,94 122,110 100,110"/>' +
  '<polygon class="glow ti-eye" points="134,94 164,94 160,110 138,110"/>' +
  '<path class="ln" d="M130 40 V74 M92 56 L104 74 M168 56 L156 74"/>' +
  '<g class="ti-jaw">' +
  '<polygon class="st2 ln" points="96,132 164,132 156,172 104,172"/>' +
  '<rect class="st1 ln" x="106" y="138" width="48" height="26" rx="3"/>' +
  '<rect class="glow ti-bar" x="109" y="141" width="5" height="20" rx="1"/>' +
  '<rect class="glow ti-bar" x="118" y="141" width="5" height="20" rx="1"/>' +
  '<rect class="glow ti-bar" x="127" y="141" width="5" height="20" rx="1"/>' +
  '<rect class="glow ti-bar" x="136" y="141" width="5" height="20" rx="1"/>' +
  '<rect class="glow ti-bar" x="145" y="141" width="5" height="20" rx="1"/>' +
  '</g>' +
  '<path class="ln" d="M72 110 L88 118 M188 110 L172 118 M80 140 L96 146 M180 140 L164 146"/>' +
  '<circle cx="80" cy="64" r="3" fill="#0b1117"/><circle cx="180" cy="64" r="3" fill="#0b1117"/>' +
  '<circle cx="78" cy="148" r="3" fill="#0b1117"/><circle cx="182" cy="148" r="3" fill="#0b1117"/>' +
  '</g>' +
  '</g>' +
  '</g></svg>';

  var synth = window.speechSynthesis;
  var root, sel, btnSpeak, btnStop, statusEl, captionEl;
  var lastEl = null, runId = 0;

  function status(msg) { if (statusEl) statusEl.textContent = msg || ''; }
  function norm(t) { return (t || '').toLowerCase().replace('_', '-'); }

  function findVoice(lang) {
    var voices = synth ? synth.getVoices() : [];
    var def = LANGS.filter(function (l) { return l.code === lang; })[0];
    for (var i = 0; i < def.tags.length; i++) {
      var hit = voices.filter(function (v) {
        var vl = norm(v.lang);
        return vl === def.tags[i] || (def.tags[i].length === 2 && vl.indexOf(def.tags[i]) === 0);
      })[0];
      if (hit) return hit;
    }
    return null;
  }

  function refreshLangs() {
    if (!sel) return;
    Array.prototype.forEach.call(sel.options, function (o) {
      var def = LANGS.filter(function (l) { return l.code === o.value; })[0];
      var ok = !!findVoice(o.value);
      o.disabled = !ok;
      o.textContent = def.label + (ok ? '' : ' (no voice installed)');
    });
    if (sel.options[sel.selectedIndex] && sel.options[sel.selectedIndex].disabled) {
      for (var i = 0; i < sel.options.length; i++) if (!sel.options[i].disabled) { sel.selectedIndex = i; break; }
    }
  }

  function currentText(lang) {
    if (lang !== 'en') return TEXT[lang][getLevel()];
    var el = lastEl || document.getElementById('ai-summary');
    var t = el ? el.textContent : '';
    if (!t || !t.trim()) {
      var other = document.getElementById('ai-answer');
      t = other ? other.textContent : '';
    }
    return (t || '').replace(/[*#_`>]/g, ' ').replace(/\s+/g, ' ').trim();
  }

  function chunks(text) { return text.match(/[^.!?।]+[.!?।]*/g) || [text]; }


  /* ---- lip movement: approximate visemes from the text, re-synced at each spoken word ---- */
  var VIS = {
    closed: { j: 0,   b: [.12, .12, .12, .12, .12] },
    small:  { j: 1.5, b: [.30, .45, .55, .45, .30] },
    mid:    { j: 3,   b: [.45, .80, .90, .80, .45] },
    open:   { j: 6.5, b: [.60, 1,   1,   1,   .60] },
    wide:   { j: 2,   b: [1,   1,   1,   1,   1  ] },
    round:  { j: 3.5, b: [.15, .60, 1,   .60, .15] }
  };
  var CYCLE = ['open', 'wide', 'round', 'mid'];
  var anim = { seq: [], start: 0, step: 68, on: false, raf: 0 };

  function setViseme(name) {
    var v = VIS[name] || VIS.closed;
    var jaw = root && root.querySelector('.ti-jaw');
    if (jaw) jaw.style.transform = 'translateY(' + v.j + 'px)';
    var bars = root ? root.querySelectorAll('.ti-bar') : [];
    for (var i = 0; i < bars.length; i++) bars[i].style.transform = 'scaleY(' + v.b[i] + ')';
  }

  function buildSeq(text) {
    var seq = [], cyc = 0, lastBase = false;
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i), lo = ch.toLowerCase();
      if (/\s/.test(ch)) { seq.push({ v: 'closed', c: i }); lastBase = false; }
      else if (/[.,;:!?।]/.test(ch)) { seq.push({ v: 'closed', c: i }, { v: 'closed', c: i }, { v: 'closed', c: i }); lastBase = false; }
      else if (/[a-z]/.test(lo)) {
        var v = 'small';
        if (lo === 'a') v = 'open';
        else if ('eiy'.indexOf(lo) > -1) v = 'wide';
        else if ('ouw'.indexOf(lo) > -1) v = 'round';
        else if ('bmp'.indexOf(lo) > -1) v = 'closed';
        seq.push({ v: v, c: i }); lastBase = false;
      } else if (/\p{M}/u.test(ch)) {
        if (lastBase && seq.length) seq[seq.length - 1].v = CYCLE[cyc++ % CYCLE.length];
        else seq.push({ v: CYCLE[cyc++ % CYCLE.length], c: i });
        lastBase = false;
      } else if (/\p{L}/u.test(ch)) { seq.push({ v: 'mid', c: i }); lastBase = true; }
    }
    return seq;
  }

  function mouthLoop(t) {
    if (!anim.on) return;
    var idx = Math.floor((t - anim.start) / anim.step);
    setViseme(idx >= 0 && idx < anim.seq.length ? anim.seq[idx].v : 'closed');
    anim.raf = requestAnimationFrame(mouthLoop);
  }
  function startMouth(text, lang, rate) {
    anim.seq = buildSeq(text);
    anim.step = (lang === 'en' ? 68 : 120) / (rate || 1);
    anim.start = performance.now();
    if (!anim.on) { anim.on = true; anim.raf = requestAnimationFrame(mouthLoop); }
  }
  function syncMouth(charIndex) {
    for (var i = 0; i < anim.seq.length; i++) {
      if (anim.seq[i].c >= charIndex) { anim.start = performance.now() - i * anim.step; return; }
    }
  }
  function stopMouth() {
    anim.on = false;
    if (anim.raf) cancelAnimationFrame(anim.raf);
    setViseme('closed');
  }

  /* ---- pseudo-3D: head tilts toward the pointer, layers shift for depth ---- */
  function enableTilt() {
    if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    var stage = root.querySelector('.ti-stage');
    var head = root.querySelector('.ti-par-head'), sh = root.querySelector('.ti-par-sh'), body = root.querySelector('.ti-par-body');
    function clamp(n) { return Math.max(-1, Math.min(1, n)); }
    document.addEventListener('pointermove', function (e) {
      var r = stage.getBoundingClientRect();
      var x = clamp((e.clientX - (r.left + r.width / 2)) / (window.innerWidth * 0.5));
      var y = clamp((e.clientY - (r.top + r.height / 2)) / (window.innerHeight * 0.5));
      stage.style.transform = 'perspective(700px) rotateX(' + (-y * 9).toFixed(1) + 'deg) rotateY(' + (x * 14).toFixed(1) + 'deg)';
      head.style.transform = 'translate(' + (x * 5).toFixed(1) + 'px,' + (y * 3).toFixed(1) + 'px)';
      sh.style.transform = 'translate(' + (-x * 3).toFixed(1) + 'px,' + (-y * 2).toFixed(1) + 'px)';
      body.style.transform = 'translate(' + (-x * 1.5).toFixed(1) + 'px,0)';
    }, { passive: true });
  }

  function setSpeaking(on) { root.classList.toggle('speaking', !!on); if (!on) stopMouth(); }

  function stop() {
    runId++;
    if (synth) synth.cancel();
    setSpeaking(false);
  }

  function speak() {
    if (!synth) { status('This browser cannot read text aloud.'); return; }
    stop();
    var lang = sel.value;
    var text = currentText(lang);
    if (!text) { status('Click "Explain this result" first, then press Speak.'); return; }
    var voice = findVoice(lang);
    if (!voice) { status('No voice for this language is installed on this device.'); return; }
    captionEl.textContent = lang === 'en' ? '' : text + '  [' + getLevel() + ']';
    status(lang === 'en' ? 'Reading the explanation...' : 'Reading a standard safety message in this language.');
    var my = ++runId, parts = chunks(text), i = 0;
    setSpeaking(true);
    (function next() {
      if (my !== runId) return;
      if (i >= parts.length) { setSpeaking(false); status(''); return; }
      var part = parts[i++].trim();
      var u = new SpeechSynthesisUtterance(part);
      u.voice = voice; u.lang = voice.lang; u.rate = 0.95;
      u.onstart = function () { if (my === runId) startMouth(part, lang, u.rate); };
      u.onboundary = function (e) { if (my === runId && e.name === 'word') syncMouth(e.charIndex); };
      u.onend = function () { if (my === runId) setViseme('closed'); next(); };
      u.onerror = function () { if (my === runId) { setSpeaking(false); status(''); } };
      synth.speak(u);
    })();
  }

  function mount() {
    var body = document.querySelector('#ai-panel .card-body');
    if (!body || document.getElementById('ti-avatar')) return false;
    root = document.createElement('div');
    root.id = 'ti-avatar';
    root.setAttribute('data-theme', THEME);
    root.innerHTML =
      '<div class="ti-stage">' + SVG + '</div>' +
      '<div class="ti-panel"><div class="ti-title">Sentinel AI</div>' +
      '<div class="ti-row"><label class="visually-hidden" for="ti-lang" style="position:absolute;left:-9999px">Voice language</label>' +
      '<select id="ti-lang"></select>' +
      '<button type="button" id="ti-speak">Speak</button><button type="button" id="ti-stop">Stop</button></div>' +
      '<div class="ti-status" id="ti-status" aria-live="polite"></div>' +
      '<div class="ti-caption" id="ti-caption"></div></div>';
    body.insertBefore(root, body.firstChild);
    sel = root.querySelector('#ti-lang');
    LANGS.forEach(function (l) { var o = document.createElement('option'); o.value = l.code; o.textContent = l.label; sel.appendChild(o); });
    btnSpeak = root.querySelector('#ti-speak'); btnStop = root.querySelector('#ti-stop');
    statusEl = root.querySelector('#ti-status'); captionEl = root.querySelector('#ti-caption');
    btnSpeak.addEventListener('click', speak);
    btnStop.addEventListener('click', function () { stop(); status(''); });
    sel.addEventListener('change', function () { stop(); captionEl.textContent = ''; });
    enableTilt();
    refreshLangs();
    if (synth) synth.addEventListener('voiceschanged', refreshLangs);
    ['ai-summary', 'ai-answer'].forEach(function (id) {
      var el = document.getElementById(id);
      if (!el) return;
      new MutationObserver(function () {
        lastEl = el;
        if (el.textContent.trim()) status('New explanation ready. Press Speak.');
      }).observe(el, { childList: true, characterData: true, subtree: true });
    });
    window.addEventListener('beforeunload', function () { if (synth) synth.cancel(); });
    return true;
  }

  window.TIAvatar = { setViseme: setViseme, buildSeq: buildSeq, startMouth: startMouth, stopMouth: stopMouth,
    computeLevel: computeLevel, level: getLevel };

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount);
  else mount();
})();
