// ui.ts — hybrid cryptography guide UI.
import {
	freshComponents,
	deriveSessionKey,
	openSession,
	attemptKeyRecovery,
	assess,
	bytesToHex,
	transcriptPair,
	transcriptBindingExperiment,
	type Components,
	type ComponentName,
	type Combiner,
	type BreakState,
} from './engine.ts';
import { renderCurveStatus } from './curve-status.ts';
import {
	DECISION,
	DEPLOYMENTS,
	PITFALLS,
	TIMELINE_EVENTS,
	HANDSHAKE_SIZES,
	type TimelineEvent,
} from './data.ts';

function el<K extends keyof HTMLElementTagNameMap>(
	tag: K,
	className?: string,
	html?: string,
): HTMLElementTagNameMap[K] {
	const node = document.createElement(tag);
	if (className) node.className = className;
	if (html !== undefined) node.innerHTML = html;
	return node;
}

function announce(message: string): void {
	const region = document.getElementById('a11y-announcer');
	if (!region) return;
	region.textContent = '';
	window.setTimeout(() => {
		region.textContent = message;
	}, 30);
}

// --- toast notifications ---------------------------------------------------
function ensureToastRoot(): HTMLElement {
	let root = document.getElementById('toast-root');
	if (!root) {
		root = el('div');
		root.id = 'toast-root';
		root.className = 'toast-root';
		root.setAttribute('aria-live', 'polite');
		root.setAttribute('aria-atomic', 'false');
		document.body.appendChild(root);
	}
	return root;
}

export function toast(message: string, tone: 'info' | 'ok' | 'warn' = 'info'): void {
	const root = ensureToastRoot();
	const node = el('div', `toast toast--${tone}`);
	node.textContent = message;
	root.appendChild(node);
	requestAnimationFrame(() => node.classList.add('is-shown'));
	window.setTimeout(() => {
		node.classList.remove('is-shown');
		window.setTimeout(() => node.remove(), 250);
	}, 2200);
}

// --- Challenge callout -----------------------------------------------------
// The Challenge for this topic lives in Hybrid Wire: the same question, asked about real X25519
// and ML-KEM-768 sessions. This page only links to it. The first sign is the target emoji.
function renderChallengeCallout(): HTMLElement {
	const callout = el('aside', 'challenge-callout');
	callout.setAttribute('aria-label', 'Student challenge');
	const link = el('a');
	link.href = 'https://systemslibrarian.github.io/crypto-lab-hybrid-wire/#challenge';
	link.textContent = '\u{1F3AF} Challenge \u2014 try it in Hybrid Wire \u2192';
	callout.append(link);
	return callout;
}

// --- exhibit strip ---------------------------------------------------------
interface SectionAnchor {
	id: string;
	label: string;
}

// One cell per exhibit, in page order. The targets are the exhibits' existing
// heading ids (shared links keep working) and the real-X25519 section, which
// context-ui.ts appends to <main> after the others.
const SECTIONS: SectionAnchor[] = [
	{ id: 'playground-heading', label: 'Combiner' },
	{ id: 'timeline-heading', label: 'Timeline' },
	{ id: 'handshake-heading', label: 'Wire Size' },
	{ id: 'benchmark-heading', label: 'Performance' },
	{ id: 'decision-heading', label: 'Decide' },
	{ id: 'deployments-heading', label: 'In Production' },
	{ id: 'pitfalls-heading', label: 'Practice' },
	{ id: 'real-context', label: 'Real X25519' },
];

function renderNav(): HTMLElement {
	const nav = el('nav', 'exhibit-strip');
	nav.setAttribute('aria-label', 'Exhibits');
	nav.innerHTML = `
    <ol role="list">
      ${SECTIONS.map(
				(s, i) =>
					`<li><a class="exhibit-strip-item" href="#${s.id}" data-target="${s.id}"><span class="exhibit-strip-num" aria-hidden="true">${String(i + 1).padStart(2, '0')}</span> ${s.label}</a></li>`,
			).join('')}
    </ol>
  `;
	nav.addEventListener('click', (event) => {
		const target = event.target as HTMLElement;
		const link = target.closest('a.exhibit-strip-item') as HTMLAnchorElement | null;
		if (!link) return;
		const id = link.dataset.target;
		if (!id) return;
		const node = document.getElementById(id);
		if (!node) return;
		event.preventDefault();
		// Headings already carry tabindex="-1"; the real-X25519 section gets it
		// here so keyboard focus follows the jump. The exhibit's own top, not
		// its heading, lands just under the sticky top bar (scroll-margin-top).
		if (!node.hasAttribute('tabindex')) node.setAttribute('tabindex', '-1');
		node.focus({ preventScroll: true });
		(node.closest('section') ?? node).scrollIntoView({ block: 'start', behavior: 'smooth' });
	});

	// Mark the exhibit in view with aria-current via IntersectionObserver.
	queueMicrotask(() => {
		const links = new Map<string, HTMLAnchorElement>();
		nav.querySelectorAll<HTMLAnchorElement>('a.exhibit-strip-item').forEach((a) => {
			const id = a.dataset.target;
			if (id) links.set(id, a);
		});
		const headings = SECTIONS.map((s) => document.getElementById(s.id)).filter(
			(node): node is HTMLElement => !!node,
		);
		if (headings.length === 0) return;

		const observer = new IntersectionObserver(
			(entries) => {
				entries.forEach((entry) => {
					if (entry.isIntersecting) {
						links.forEach((a) => a.removeAttribute('aria-current'));
						const a = links.get((entry.target as HTMLElement).id);
						if (a) a.setAttribute('aria-current', 'true');
					}
				});
			},
			// Wide active band so headings reliably register as the user scrolls;
			// a narrow band could skip past tall headings without ever firing.
			{ rootMargin: '-25% 0px -50% 0px', threshold: 0 },
		);
		headings.forEach((h) => observer.observe(h));
	});

	return nav;
}

// --- hero ------------------------------------------------------------------
function renderHero(): HTMLElement {
	const hero = el('header', 'cl-hero');
	hero.innerHTML = `
    <button id="theme-toggle" class="theme-toggle" type="button" aria-label="Switch theme" aria-pressed="false" hidden>
      <span class="theme-toggle__icon" aria-hidden="true">\u{1F319}</span>
    </button>
    <div class="cl-hero-main">
      <h1 class="cl-hero-title">Hybrid KEM</h1>
      <p class="cl-hero-sub">Random component-secret model · custom combiner</p>
      <p class="cl-hero-desc">
        Supply either simulated component secret and observe finite candidate
        decryption attempts. Compare transcript binding under an explicit equal-secret premise.
      </p>
    </div>
    <aside class="cl-hero-why" aria-label="Why it matters">
      <span class="cl-hero-why-label">WHY IT MATTERS</span>
      <p class="cl-hero-why-text">
        Governments and browsers are accelerating the move to post-quantum cryptography.
        <a href="https://blog.google/security/keeping-https-connections-safe-in-chrome/">Chrome recommends X25519MLKEM768</a>.
        An analyzed hybrid can hedge component risks under its exact component and combiner
        assumptions. A classical fallback depends on that component still holding.
        This custom hash experiment illustrates binding; it does not establish that security
        proof or a real KEM attack.
      </p>
    </aside>
  `;

	return hero;
}

// --- combiner playground ---------------------------------------------------
interface PlaygroundController {
	regen: () => void;
	preset: (name: string) => void;
	toggleClassical: () => void;
	togglePq: () => void;
	cycleCombiner: () => void;
	copyKey: () => void;
}

function renderPlayground(): { node: HTMLElement; controller: PlaygroundController } {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'playground-heading');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Live demo</p>
        <h2 id="playground-heading" tabindex="-1">The Combiner</h2>
        <p class="section-footnote">
          Two component shared secrets feed a combiner that derives one session key (real SHA-256
          via Web Crypto), which encrypts one record with AES-256-GCM. Each toggle supplies a
          simulated component secret to the guesser, which derives candidate keys and tries to
          decrypt the record. The verdict reports those attempts, not a real primitive break.
        </p>
      </div>
      <kbd class="kbd-hint" title="Keyboard shortcuts">
        <span>R</span> regen · <span>1–4</span> scenarios · <span>C</span> copy · <span>T</span> theme
      </kbd>
    </div>

    <figure class="combiner-diagram" aria-label="Diagram of two KEM secrets feeding into a combiner that outputs one session key">
      <svg viewBox="0 0 380 140" role="img" aria-hidden="true" focusable="false">
        <defs>
          <linearGradient id="diagFlow" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stop-color="var(--accent)"/>
            <stop offset="100%" stop-color="var(--accent-4)"/>
          </linearGradient>
        </defs>
        <g id="diag-classical-group">
          <rect x="6" y="12" width="120" height="40" rx="12" fill="none" stroke="var(--accent)" stroke-width="2" id="diag-classical-rect"/>
          <text x="66" y="32" text-anchor="middle" fill="var(--ink-strong)" font-family="var(--mono)" font-size="11">X25519</text>
          <text x="66" y="46" text-anchor="middle" fill="var(--ink-soft)" font-family="var(--mono)" font-size="9.5" id="diag-classical-state">withheld</text>
        </g>
        <g id="diag-pq-group">
          <rect x="6" y="88" width="120" height="40" rx="12" fill="none" stroke="var(--accent-3)" stroke-width="2" id="diag-pq-rect"/>
          <text x="66" y="108" text-anchor="middle" fill="var(--ink-strong)" font-family="var(--mono)" font-size="11">ML-KEM-768</text>
          <text x="66" y="122" text-anchor="middle" fill="var(--ink-soft)" font-family="var(--mono)" font-size="9.5" id="diag-pq-state">withheld</text>
        </g>
        <path d="M126 32 C 180 32, 180 70, 210 70" fill="none" stroke="url(#diagFlow)" stroke-width="2.5" id="diag-path-classical"/>
        <path d="M126 108 C 180 108, 180 70, 210 70" fill="none" stroke="url(#diagFlow)" stroke-width="2.5" id="diag-path-pq"/>
        <rect x="210" y="50" width="86" height="40" rx="12" fill="var(--mono-block-bg)"/>
        <text x="253" y="74" text-anchor="middle" fill="var(--mono-block-fg)" font-family="var(--mono)" font-size="11" id="diag-combiner-label">SHA-256</text>
        <path d="M296 70 L 352 70" fill="none" stroke="url(#diagFlow)" stroke-width="2.5"/>
        <polygon points="352,64 364,70 352,76" fill="var(--accent-4)"/>
        <text x="358" y="54" text-anchor="end" fill="var(--ink-soft)" font-family="var(--mono)" font-size="10">session key</text>
      </svg>
      <figcaption class="sr-only">
        Two component shared secrets — classical X25519 and post-quantum ML-KEM — are fed into a
        combiner, which produces one derived session key.
      </figcaption>
    </figure>

    <div class="combiner-flow">
      <div class="comp-card comp-card--classical" id="card-classical">
        <p class="comp-label">Classical · X25519</p>
        <p class="mono-inline comp-secret" id="ss-classical">—</p>
        <label class="break-toggle">
          <input type="checkbox" id="break-classical" />
          <span>Supply simulated classical secret</span>
        </label>
      </div>
      <div class="comp-card comp-card--pq" id="card-pq">
        <p class="comp-label">Post-Quantum · ML-KEM-768</p>
        <p class="mono-inline comp-secret" id="ss-pq">—</p>
        <label class="break-toggle">
          <input type="checkbox" id="break-pq" />
          <span>Supply simulated PQ secret</span>
        </label>
      </div>
    </div>

    <fieldset class="scenario-presets" aria-label="Quick scenarios">
      <legend class="scenario-presets__legend">Try a scenario</legend>
      <div class="scenario-presets__row" role="group">
        <button type="button" class="preset-button" data-scenario="both-ok" data-key="1">
          <span class="preset-button__key" aria-hidden="true">1</span> Both secrets withheld
        </button>
        <button type="button" class="preset-button" data-scenario="break-classical" data-key="2">
          <span class="preset-button__key" aria-hidden="true">2</span> Classical secret supplied
        </button>
        <button type="button" class="preset-button" data-scenario="break-pq" data-key="3">
          <span class="preset-button__key" aria-hidden="true">3</span> PQ secret supplied
        </button>
        <button type="button" class="preset-button preset-button--danger" data-scenario="break-both" data-key="4">
          <span class="preset-button__key" aria-hidden="true">4</span> Both secrets supplied
        </button>
      </div>
    </fieldset>

    <div class="combiner-bar">
      <label>Combiner:
        <select id="combiner">
          <option value="xwing" selected>Custom bound hash (X-Wing-inspired)</option>
          <option value="naive">Naive concatenation</option>
        </select>
      </label>
      <button id="regen" class="ghost-button" type="button">New session</button>
    </div>

    <div class="formula-card" id="formula-card" aria-live="polite">
      <p class="formula-label">Combiner construction</p>
      <pre class="formula-body" id="formula-body"></pre>
      <p class="panel-copy formula-note" id="formula-note"></p>
    </div>

    <details class="code-panel">
      <summary>Show the Web Crypto snippet</summary>
      <pre class="code-block" tabindex="0"><code id="code-block"></code></pre>
      <div class="code-panel__actions">
        <button type="button" class="ghost-button ghost-button--compact" id="copy-code">Copy snippet</button>
        <span class="code-panel__hint">Pure browser primitives — no dependencies.</span>
      </div>
    </details>

    <div class="attack-row">
      <p class="attack-intro panel-copy">
        Transcript-binding experiment: assume two runs have equal simulated component
        secrets and <em>different</em> public binding inputs. We supply that premise,
        derive both keys and compare them. No KEM ciphertexts are generated, and this
        does not establish a realizable re-encapsulation or key-recovery attack.
      </p>
      <button type="button" class="action-button action-button--danger" id="run-attack">
        Run transcript-binding experiment
      </button>
      <div class="attack-result" id="attack-result" hidden></div>
    </div>

    <div class="session-out panel-card" aria-live="polite">
      <div class="panel-header">
        <h3>Derived session key</h3>
        <span id="verdict-chip" class="vs-chip">—</span>
      </div>
      <div class="session-key-row">
        <p class="mono-block" id="session-key">—</p>
        <button type="button" id="copy-key" class="ghost-button ghost-button--compact" aria-label="Copy session key to clipboard">Copy</button>
      </div>

      <div class="bitgrid-wrap" role="group" aria-label="Withheld simulated input bytes, visualised as input bits">
        <p class="hero-metric-label">Simulated input bytes withheld <span class="bitgrid-count" id="bitgrid-count" aria-hidden="true"></span></p>
        <div class="bitgrid-pair">
          <div class="bitgrid-col">
            <p class="bitgrid-label"><span class="bitgrid-dot bitgrid-dot--classical"></span> X25519 model · 32 input bytes</p>
            <div class="bitgrid" id="bitgrid-classical" role="img" aria-label="Classical simulated input grid"></div>
          </div>
          <div class="bitgrid-col">
            <p class="bitgrid-label"><span class="bitgrid-dot bitgrid-dot--pq"></span> ML-KEM model · 32 input bytes</p>
            <div class="bitgrid" id="bitgrid-pq" role="img" aria-label="Post-quantum simulated input grid"></div>
          </div>
        </div>
        <div
          class="entropy-track"
          role="progressbar"
          aria-label="Withheld simulated input bytes"
          aria-valuemin="0"
          aria-valuemax="64"
          aria-valuenow="0"
          id="entropy-track"
        >
          <div class="entropy-fill" id="entropy-fill" style="width:0%"></div>
        </div>
        <p class="mono-inline mono-inline--meter" id="entropy-val">—</p>
        <p class="mono-inline mono-inline--meter" id="recovery-line" data-testid="recovery-line">—</p>
      </div>

      <p class="panel-copy" id="verdict-detail"></p>
    </div>
  `;

	const $ = (id: string) => section.querySelector('#' + id) as HTMLElement;

	const breakClassical = $('break-classical') as HTMLInputElement;
	const breakPq = $('break-pq') as HTMLInputElement;
	const combinerSel = $('combiner') as HTMLSelectElement;
	const copyBtn = $('copy-key') as HTMLButtonElement;
	const entropyTrack = $('entropy-track');
	const attackBtn = $('run-attack') as HTMLButtonElement;
	const attackResult = $('attack-result');
	const copyCodeBtn = $('copy-code') as HTMLButtonElement;

	// Render bit grids once. Each cell = one input bit, not a bit of cryptographic security.
	function buildGrid(host: HTMLElement, kind: 'classical' | 'pq') {
		const frag = document.createDocumentFragment();
		for (let i = 0; i < 256; i++) {
			const cell = document.createElement('span');
			cell.className = `bitgrid-cell bitgrid-cell--${kind}`;
			frag.appendChild(cell);
		}
		host.appendChild(frag);
	}
	buildGrid($('bitgrid-classical'), 'classical');
	buildGrid($('bitgrid-pq'), 'pq');

	let comps: Components = freshComponents();
	let lastHeadline = '';
	// Each refresh runs a real attack (async); a newer run must win the paint.
	let refreshSeq = 0;

	const SNIPPET_NAIVE = `// Naive concatenation combiner
const ssClassical = crypto.getRandomValues(new Uint8Array(32));
const ssPq        = crypto.getRandomValues(new Uint8Array(32));

const data = new Uint8Array(ssClassical.length + ssPq.length);
data.set(ssClassical, 0);
data.set(ssPq, ssClassical.length);

const sessionKey = new Uint8Array(
  await crypto.subtle.digest('SHA-256', data),
);`;

	const SNIPPET_XWING = `// X-Wing-style bound combiner
const ssClassical = crypto.getRandomValues(new Uint8Array(32));
const ssPq        = crypto.getRandomValues(new Uint8Array(32));
const ctBinding   = crypto.getRandomValues(new Uint8Array(32));
const label       = new TextEncoder().encode('crypto-lab-hybrid');

const data = new Uint8Array(
  label.length + ssPq.length + ssClassical.length + ctBinding.length,
);
let off = 0;
data.set(label, off);        off += label.length;
data.set(ssPq, off);         off += ssPq.length;
data.set(ssClassical, off);  off += ssClassical.length;
data.set(ctBinding, off);

const sessionKey = new Uint8Array(
  await crypto.subtle.digest('SHA-256', data),
);`;

	function updateFormula(combiner: Combiner): void {
		const body = $('formula-body');
		const note = $('formula-note');
		const code = $('code-block');
		const label = section.querySelector<SVGTextElement>('#diag-combiner-label');
		if (combiner === 'naive') {
			body.textContent = 'K = SHA-256( ss_classical ‖ ss_pq )';
			note.textContent =
				'Hashes the two simulated secrets and ignores the public binding input. The equal-secret experiment demonstrates that omission, not an attack against named KEMs.';
			code.textContent = SNIPPET_NAIVE;
			if (label) label.textContent = 'SHA-256 ‖';
		} else {
			body.textContent =
				'K = SHA-256( "crypto-lab-hybrid" ‖ ss_pq ‖ ss_classical ‖ ct_binding )';
			note.textContent =
				'Custom SHA-256 hash with a label and public binding input. Real X-Wing uses SHA3-256 with exact X25519 ciphertext/public-key inputs and a scheme-specific proof; this lab does not reproduce that construction.';
			code.textContent = SNIPPET_XWING;
			if (label) label.textContent = 'SHA-256 ⊕';
		}
	}

	function paintDiagram(state: BreakState): void {
		const classicalPath = section.querySelector<SVGPathElement>('#diag-path-classical');
		const pqPath = section.querySelector<SVGPathElement>('#diag-path-pq');
		const classicalRect = section.querySelector<SVGRectElement>('#diag-classical-rect');
		const pqRect = section.querySelector<SVGRectElement>('#diag-pq-rect');
		const classicalState = section.querySelector<SVGTextElement>('#diag-classical-state');
		const pqState = section.querySelector<SVGTextElement>('#diag-pq-state');

		classicalPath?.classList.toggle('is-broken', state.classicalBroken);
		pqPath?.classList.toggle('is-broken', state.pqBroken);
		classicalRect?.classList.toggle('is-broken', state.classicalBroken);
		pqRect?.classList.toggle('is-broken', state.pqBroken);
		if (classicalState) classicalState.textContent = state.classicalBroken ? 'supplied' : 'withheld';
		if (pqState) pqState.textContent = state.pqBroken ? 'supplied' : 'withheld';
	}

	// Which halves the grids show as unknown comes from the secrets the attack
	// actually had to guess. Their byte count is not a security estimate.
	function paintBitGrids(unknown: ComponentName[], withheldBytes: number): void {
		$('bitgrid-classical').classList.toggle('is-broken', !unknown.includes('classical'));
		$('bitgrid-pq').classList.toggle('is-broken', !unknown.includes('pq'));
		$('bitgrid-count').textContent = ` · ${withheldBytes} / 64 input bytes withheld`;
	}

	async function refresh(): Promise<void> {
		const seq = ++refreshSeq;
		const combiner = combinerSel.value as Combiner;
		const state: BreakState = {
			classicalBroken: breakClassical.checked,
			pqBroken: breakPq.checked,
		};

		$('ss-classical').textContent = bytesToHex(comps.classical).slice(0, 24) + '…';
		$('ss-pq').textContent = bytesToHex(comps.pq).slice(0, 24) + '…';
		$('card-classical').classList.toggle('is-broken', state.classicalBroken);
		$('card-pq').classList.toggle('is-broken', state.pqBroken);

		// Open a real session (key + AES-GCM record), then let the attacker run.
		const session = await openSession(comps, combiner);
		const recovery = await attemptKeyRecovery(session, state);
		// A later toggle already superseded this run; do not paint stale results.
		if (seq !== refreshSeq) return;

		$('session-key').textContent = bytesToHex(session.sessionKey);

		const v = assess(recovery, combiner);
		$('recovery-line').textContent = v.measurement;
		const pct = (v.withheldBytes / 64) * 100;
		const fill = $('entropy-fill');
		fill.style.width = `${pct}%`;
		fill.className = 'entropy-fill ' + (v.observedNoRecovery ? 'entropy-fill--ok' : 'entropy-fill--bad');
		$('entropy-val').textContent = `${v.withheldBytes} input bytes withheld · key-space cap ${v.keySpaceCapBits} bits`;
		entropyTrack.setAttribute('aria-valuenow', String(v.withheldBytes));
		entropyTrack.setAttribute(
			'aria-valuetext',
			`${v.withheldBytes} simulated input bytes withheld out of 64; this is not security strength`,
		);

		const chip = $('verdict-chip');
		chip.className = 'vs-chip ' + (v.observedNoRecovery ? 'vs-chip--ok' : 'vs-chip--bad');
		chip.textContent = v.headline;
		$('verdict-detail').innerHTML = v.detail;

		paintDiagram(state);
		paintBitGrids(recovery.unknownComponents, v.withheldBytes);
		updateFormula(combiner);

		const announcementKey = `${v.headline}|${v.withheldBytes}`;
		if (announcementKey !== lastHeadline) {
			announce(v.headline + '. ' + v.withheldBytes + ' simulated input bytes withheld. Finite guesses do not measure security.');
			lastHeadline = announcementKey;
		}
	}

	function applyScenario(name: string): void {
		switch (name) {
			case 'both-ok':
				breakClassical.checked = false;
				breakPq.checked = false;
				break;
			case 'break-classical':
				breakClassical.checked = true;
				breakPq.checked = false;
				break;
			case 'break-pq':
				breakClassical.checked = false;
				breakPq.checked = true;
				break;
			case 'break-both':
				breakClassical.checked = true;
				breakPq.checked = true;
				break;
		}
		void refresh();
	}

	breakClassical.addEventListener('change', () => void refresh());
	breakPq.addEventListener('change', () => void refresh());
	combinerSel.addEventListener('change', () => {
		attackResult.hidden = true;
		$('session-key').classList.remove('is-attacked', 'is-shielded');
		void refresh();
	});
	$('regen').addEventListener('click', () => {
		comps = freshComponents();
		toast('New session generated', 'info');
		void refresh();
	});

	section.querySelectorAll<HTMLButtonElement>('.preset-button').forEach((btn) => {
		btn.addEventListener('click', () => {
			const name = btn.getAttribute('data-scenario');
			if (name) applyScenario(name);
		});
	});

	attackBtn.addEventListener('click', () => void runReencapAttack());

	async function runReencapAttack(): Promise<void> {
		const combiner = combinerSel.value as Combiner;
		const sessionKey = $('session-key');
		sessionKey.classList.remove('is-attacked', 'is-shielded');
		// Re-trigger animation by forcing reflow.
		void sessionKey.offsetWidth;

		// Actually run the experiment: one shared-secret pair, two transcripts.
		const { honest, forged } = transcriptPair();
		const result = await transcriptBindingExperiment(honest, forged, combiner);
		const honestHex = bytesToHex(result.honestKey);
		const forgedHex = bytesToHex(result.forgedKey);
		const shortH = honestHex.slice(0, 20);
		const shortF = forgedHex.slice(0, 20);

		if (result.keysCollide) {
			attackResult.dataset.tone = 'bad';
			attackResult.innerHTML = `
        <strong>Keys match in this experiment.</strong>
        The naive combiner is <code>H(ss_classical ‖ ss_pq)</code>, which never
        touches the binding input. Equal secrets were supplied deliberately;
        the resulting equal keys do not demonstrate secret recovery or a KEM attack.
        <div class="attack-keys">
          <p>first transcript &nbsp;→&nbsp; <code>${shortH}…</code></p>
          <p>second transcript &nbsp;→&nbsp; <code>${shortF}…</code></p>
          <p class="attack-keys__verdict">identical ⇒ binding input ignored for this pair</p>
        </div>
      `;
			sessionKey.classList.add('is-attacked');
			toast('Naive combiner: keys collide', 'warn');
		} else {
			attackResult.dataset.tone = 'ok';
			attackResult.innerHTML = `
        <strong>Keys differ in this experiment.</strong>
        The custom bound hash includes <code>ct_binding</code> and a label.
        This chosen pair yields different keys; that observation is not an IND-CCA
        proof, real X-Wing execution, or a re-encapsulation attack control.
        <div class="attack-keys">
          <p>first transcript &nbsp;→&nbsp; <code>${shortH}…</code></p>
          <p>second transcript &nbsp;→&nbsp; <code>${shortF}…</code></p>
          <p class="attack-keys__verdict">different ⇒ changing binding input changed this output</p>
        </div>
      `;
			sessionKey.classList.add('is-shielded');
			toast('Custom bound hash: keys differ', 'ok');
		}
		attackResult.hidden = false;
		announce(
			result.keysCollide
				? 'Equal-secret transcript experiment: unbound hash produced the same key. No KEM attack is established.'
				: 'Equal-secret transcript experiment: custom bound hash produced different keys for this pair.',
		);
	}

	// Default labels captured once so rapid double-clicks cannot get the
	// button stuck on the "Copied" string. Each click cancels any pending
	// restore timer before scheduling a new one.
	const COPY_KEY_LABEL = copyBtn.textContent ?? 'Copy';
	const COPY_CODE_LABEL = copyCodeBtn.textContent ?? 'Copy snippet';
	let copyKeyTimer: number | undefined;
	let copyCodeTimer: number | undefined;

	copyCodeBtn.addEventListener('click', async () => {
		const text = $('code-block').textContent ?? '';
		try {
			await navigator.clipboard.writeText(text);
			copyCodeBtn.textContent = 'Copied';
			copyCodeBtn.classList.add('is-copied');
			toast('Snippet copied', 'ok');
			if (copyCodeTimer !== undefined) window.clearTimeout(copyCodeTimer);
			copyCodeTimer = window.setTimeout(() => {
				copyCodeBtn.textContent = COPY_CODE_LABEL;
				copyCodeBtn.classList.remove('is-copied');
				copyCodeTimer = undefined;
			}, 1400);
		} catch {
			toast('Copy failed', 'warn');
		}
	});

	async function copyKey(): Promise<void> {
		const text = $('session-key').textContent ?? '';
		try {
			await navigator.clipboard.writeText(text);
			copyBtn.textContent = 'Copied';
			copyBtn.classList.add('is-copied');
			toast('Session key copied', 'ok');
			if (copyKeyTimer !== undefined) window.clearTimeout(copyKeyTimer);
			copyKeyTimer = window.setTimeout(() => {
				copyBtn.textContent = COPY_KEY_LABEL;
				copyBtn.classList.remove('is-copied');
				copyKeyTimer = undefined;
			}, 1400);
		} catch {
			toast('Copy failed — select the text manually', 'warn');
		}
	}
	copyBtn.addEventListener('click', () => void copyKey());

	void refresh();

	const controller: PlaygroundController = {
		regen: () => {
			comps = freshComponents();
			toast('New session generated', 'info');
			void refresh();
		},
		preset: applyScenario,
		toggleClassical: () => {
			breakClassical.checked = !breakClassical.checked;
			void refresh();
		},
		togglePq: () => {
			breakPq.checked = !breakPq.checked;
			void refresh();
		},
		cycleCombiner: () => {
			combinerSel.value = combinerSel.value === 'naive' ? 'xwing' : 'naive';
			void refresh();
		},
		copyKey: () => void copyKey(),
	};

	return { node: section, controller };
}

// --- migration timeline ----------------------------------------------------
function renderTimeline(): HTMLElement {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'timeline-heading');
	const years = TIMELINE_EVENTS.map((e) => e.year);
	const minYear = Math.min(...years);
	const maxYear = Math.max(...years);
	const initialIdx = TIMELINE_EVENTS.findIndex((e) => e.year === 2025);
	const crqcYear =
		TIMELINE_EVENTS.find((e) => e.classical === 'broken')?.year ?? 2035;

	// Stable display hashes for the "recorded in 2025" cards (one CSPRNG
	// call yields both, no need to draw a second set of components).
	const displayComps = freshComponents();
	const classicalHash = bytesToHex(displayComps.classical).slice(0, 32);
	const hybridHash = bytesToHex(displayComps.pq).slice(0, 32);

	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Migration</p>
        <h2 id="timeline-heading" tabindex="-1">Published Guidance and an Illustrative Future</h2>
        <p class="section-footnote">
          Drag the year to explore a scenario. The 2024–2026 entries describe published developments;
          later dates are illustrative. All component states, including present-day states,
          are scenario assumptions, not security certifications or official migration deadlines.
        </p>
      </div>
    </div>

    <div class="timeline-card">
      <div class="timeline-track" role="presentation">
        <div class="timeline-track__line"></div>
        ${TIMELINE_EVENTS.map(
					(e, i) => `<button type="button" class="timeline-track__pip" data-index="${i}" style="left: ${
						((e.year - minYear) / (maxYear - minYear)) * 100
					}%" aria-label="Jump to ${e.year}: ${e.label}">${e.year}</button>`,
				).join('')}
      </div>
      <input
        type="range"
        id="timeline-slider"
        min="${minYear}"
        max="${maxYear}"
        step="1"
        value="${TIMELINE_EVENTS[initialIdx].year}"
        aria-label="Year"
      />
      <div class="timeline-readout">
        <div class="timeline-year" id="timeline-year">${TIMELINE_EVENTS[initialIdx].year}</div>
        <div class="timeline-states">
          <span class="state-chip" id="state-classical" data-state="safe">classical: <strong>assumed to hold</strong></span>
          <span class="state-chip" id="state-pq" data-state="safe">post-quantum: <strong>assumed to hold</strong></span>
        </div>
      </div>
      <div class="timeline-body">
        <h3 id="timeline-label">${TIMELINE_EVENTS[initialIdx].label}</h3>
        <p class="panel-copy" id="timeline-detail">${TIMELINE_EVENTS[initialIdx].detail}</p>
        <p class="timeline-implication" id="timeline-implication"></p>
      </div>

      <div class="harvest-block" role="group" aria-label="Harvest-now, decrypt-later demonstration">
        <p class="harvest-block__label">Two sessions recorded by an adversary in 2025</p>
        <div class="harvest-grid">
          <article class="harvest-card harvest-card--classical" id="harvest-classical">
            <header class="harvest-card__head">
              <span class="harvest-card__lock" aria-hidden="true">🔒</span>
              <div>
                <p class="harvest-card__year">recorded · 2025</p>
                <p class="harvest-card__title">Classical-only (X25519)</p>
              </div>
            </header>
            <p class="harvest-card__hash mono-inline">${classicalHash}…</p>
            <p class="harvest-card__status" id="harvest-classical-status">assumed unreadable</p>
            <div class="harvest-card__crack" aria-hidden="true"></div>
          </article>
          <article class="harvest-card harvest-card--hybrid" id="harvest-hybrid">
            <header class="harvest-card__head">
              <span class="harvest-card__lock" aria-hidden="true">🔒</span>
              <div>
                <p class="harvest-card__year">recorded · 2025</p>
                <p class="harvest-card__title">Hybrid X25519MLKEM768</p>
              </div>
            </header>
            <p class="harvest-card__hash mono-inline">${hybridHash}…</p>
            <p class="harvest-card__status" id="harvest-hybrid-status">assumed unreadable</p>
          </article>
        </div>
      </div>
    </div>
  `;

	const slider = section.querySelector<HTMLInputElement>('#timeline-slider')!;
	const yearEl = section.querySelector<HTMLElement>('#timeline-year')!;
	const labelEl = section.querySelector<HTMLElement>('#timeline-label')!;
	const detailEl = section.querySelector<HTMLElement>('#timeline-detail')!;
	const implEl = section.querySelector<HTMLElement>('#timeline-implication')!;
	const stateClassical = section.querySelector<HTMLElement>('#state-classical')!;
	const statePq = section.querySelector<HTMLElement>('#state-pq')!;
	const harvestClassical = section.querySelector<HTMLElement>('#harvest-classical')!;
	const harvestClassicalStatus = section.querySelector<HTMLElement>(
		'#harvest-classical-status',
	)!;
	const harvestClassicalLock = harvestClassical.querySelector<HTMLElement>(
		'.harvest-card__lock',
	)!;
	const harvestHybridStatus = section.querySelector<HTMLElement>('#harvest-hybrid-status')!;

	function currentEvent(year: number): TimelineEvent {
		let best = TIMELINE_EVENTS[0];
		for (const e of TIMELINE_EVENTS) {
			if (e.year <= year) best = e;
		}
		return best;
	}

	const stateLabels: Record<TimelineEvent['classical'], string> = {
		safe: 'assumed to hold',
		fragile: 'assumed at risk',
		broken: 'assumed broken',
	};

	function paint(year: number): void {
		const event = currentEvent(year);
		yearEl.textContent = String(year);
		labelEl.textContent = event.label;
		detailEl.textContent = event.detail;
		stateClassical.innerHTML = `classical: <strong>${stateLabels[event.classical]}</strong>`;
		statePq.innerHTML = `post-quantum: <strong>${stateLabels[event.pq]}</strong>`;
		stateClassical.dataset.state = event.classical;
		statePq.dataset.state = event.pq;

		if (event.classical === 'broken' && event.pq === 'safe') {
			implEl.textContent =
				'In this scenario, suitable hybrid or pure-PQ key establishment protects recorded sessions while ML-KEM holds. Classical-only recordings are exposed to the assumed quantum break.';
			implEl.dataset.tone = 'bad';
		} else if (event.classical === 'fragile') {
			implEl.textContent =
				'Illustrative migration window: deploy supported PQ or hybrid key establishment. A connection that falls back to classical-only does not gain post-quantum protection.';
			implEl.dataset.tone = 'warn';
		} else {
			implEl.textContent =
				'The model assumes both components hold at this date; it does not assess their current security. Hybrid adds a conditional classical hedge; pure-PQ protection relies on the PQ component. Follow current migration guidance independently of this illustration.';
			implEl.dataset.tone = 'ok';
		}

		const cracked = year >= crqcYear;
		harvestClassical.classList.toggle('is-cracked', cracked);
		harvestClassicalLock.textContent = cracked ? '🔓' : '🔒';
		harvestClassicalStatus.textContent = cracked
			? `scenario: decrypted in ${year} · assumed classical break`
			: 'assumed unreadable';
		harvestHybridStatus.textContent = cracked
			? 'assumed unreadable · ML-KEM assumed to hold'
			: 'assumed unreadable';
	}

	slider.addEventListener('input', () => paint(Number(slider.value)));

	section.querySelectorAll<HTMLButtonElement>('.timeline-track__pip').forEach((pip) => {
		pip.addEventListener('click', () => {
			const idx = Number(pip.dataset.index);
			const year = TIMELINE_EVENTS[idx].year;
			slider.value = String(year);
			paint(year);
		});
	});

	paint(TIMELINE_EVENTS[initialIdx].year);
	return section;
}

// --- handshake size --------------------------------------------------------
function renderHandshake(): HTMLElement {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'handshake-heading');
	const max = Math.max(...HANDSHAKE_SIZES.map((s) => s.bytes));
	const bars = HANDSHAKE_SIZES.map(
		(s) => `
      <li class="handshake-row">
        <div class="handshake-row__head">
          <span class="handshake-row__name">${s.name}</span>
          <span class="handshake-row__bytes mono-inline mono-inline--meter">${s.bytes.toLocaleString()} B</span>
        </div>
        <div class="handshake-bar handshake-bar--${s.tone}" aria-hidden="true">
          <span style="width: ${(s.bytes / max) * 100}%"></span>
        </div>
        <p class="panel-copy handshake-row__note">${s.note}</p>
      </li>
    `,
	).join('');

	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">On the wire</p>
        <h2 id="handshake-heading" tabindex="-1">Handshake Size, Honestly</h2>
        <p class="section-footnote">
          PQ key shares are bigger — the most visible wire-format cost. Here is what your TLS handshake
          carries in each mode, public key + ciphertext combined.
        </p>
      </div>
    </div>
    <ol class="handshake-list">${bars}</ol>
    <p class="panel-copy">
      The jump from classical to PQ is roughly 35× the bytes; the jump from PQ to hybrid is
      about 3% (64 bytes over ML-KEM-768 alone). That is the key-share cost only: it says
      nothing about total handshake latency, implementation complexity or middlebox
      interoperability, which have to be measured on the deployment itself.
    </p>

    <figure class="middlebox-figure" aria-label="Middlebox fragmentation visualization">
      <figcaption class="middlebox-figure__caption">
        <strong>Middlebox ossification:</strong> pre-PQ network gear assumed the TLS
        ClientHello fit in one packet. Larger PQ key shares can fragment and trip
        old firewalls — the lesson from Google's CECPQ2 rollout.
      </figcaption>
      <div class="middlebox-stage">
        <div class="mb-lane">
          <span class="mb-lane__tag">classical · 32 B</span>
          <div class="mb-lane__track">
            <span class="mb-icon mb-icon--client" aria-hidden="true">client</span>
            <span class="mb-icon mb-icon--firewall" aria-hidden="true">middlebox</span>
            <span class="mb-icon mb-icon--server" aria-hidden="true">server</span>
            <span class="mb-packet mb-packet--small mb-packet--pass">X25519</span>
          </div>
          <span class="mb-lane__verdict mb-lane__verdict--ok">handshake completes</span>
        </div>
        <div class="mb-lane mb-lane--pq">
          <span class="mb-lane__tag">hybrid · 1,216 B</span>
          <div class="mb-lane__track">
            <span class="mb-icon mb-icon--client" aria-hidden="true">client</span>
            <span class="mb-icon mb-icon--firewall mb-icon--firewall--strict" aria-hidden="true">middlebox</span>
            <span class="mb-icon mb-icon--server" aria-hidden="true">server</span>
            <span class="mb-packet mb-packet--big mb-packet--pass mb-packet--frag1" style="--mb-delay:0s">frag 1</span>
            <span class="mb-packet mb-packet--big mb-packet--drop mb-packet--frag2" style="--mb-delay:0.7s">frag 2</span>
            <span class="mb-packet mb-packet--big mb-packet--pass mb-packet--frag3" style="--mb-delay:1.4s">frag 3</span>
          </div>
          <span class="mb-lane__verdict mb-lane__verdict--bad">connection stalls</span>
        </div>
      </div>
    </figure>
  `;
	return section;
}

// --- performance benchmark -------------------------------------------------
function renderBenchmark(): HTMLElement {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'benchmark-heading');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Performance</p>
        <h2 id="benchmark-heading" tabindex="-1">Cost on This Device</h2>
        <p class="section-footnote">
          Real numbers, measured right now in your browser. The combiner uses
          Web Crypto SHA-256; component "secrets" are CSPRNG byte draws, since
          this lab does not ship a full ML-KEM implementation.
        </p>
      </div>
      <button type="button" class="action-button" id="run-benchmark" aria-describedby="bench-state">
        Run benchmark
      </button>
    </div>

    <p class="bench-state" id="bench-state" aria-live="polite">Click <strong>Run benchmark</strong> to time the combiner here.</p>

    <ol class="bench-grid">
      <li class="bench-tile" id="bench-fresh">
        <p class="bench-tile__label">freshComponents()</p>
        <p class="bench-tile__value mono-inline mono-inline--meter">—</p>
        <p class="bench-tile__note">3 × 32-byte CSPRNG draws (X25519, ML-KEM, ct binding)</p>
      </li>
      <li class="bench-tile" id="bench-naive">
        <p class="bench-tile__label">Naive combiner</p>
        <p class="bench-tile__value mono-inline mono-inline--meter">—</p>
        <p class="bench-tile__note">SHA-256( ss_classical ‖ ss_pq )</p>
      </li>
      <li class="bench-tile" id="bench-xwing">
        <p class="bench-tile__label">X-Wing-style combiner</p>
        <p class="bench-tile__value mono-inline mono-inline--meter">—</p>
        <p class="bench-tile__note">SHA-256( label ‖ ss_pq ‖ ss_classical ‖ ct )</p>
      </li>
      <li class="bench-tile bench-tile--headline" id="bench-total">
        <p class="bench-tile__label">Estimated input generation + combiner</p>
        <p class="bench-tile__value mono-inline mono-inline--meter">—</p>
        <p class="bench-tile__note">Sum of the separately measured averages for freshComponents and the X-Wing-style combiner</p>
      </li>
    </ol>

    <p class="panel-copy">
      These timings cover random input generation and SHA-256 on this device.
      A full handshake also includes the key exchange and network traffic. To measure
      end-to-end latency, time the actual protocol on the devices and network of interest.
    </p>
  `;

	const btn = section.querySelector<HTMLButtonElement>('#run-benchmark')!;
	const stateEl = section.querySelector<HTMLElement>('#bench-state')!;
	const set = (id: string, value: string) => {
		const v = section.querySelector<HTMLElement>('#' + id + ' .bench-tile__value');
		if (v) v.textContent = value;
	};

	function format(ms: number): string {
		if (ms < 0.001) return (ms * 1_000_000).toFixed(2) + ' ns';
		if (ms < 1) return (ms * 1000).toFixed(1) + ' µs';
		return ms.toFixed(2) + ' ms';
	}

	async function runBenchmark(): Promise<void> {
		btn.disabled = true;
		btn.textContent = 'Running…';
		for (const meter of section.querySelectorAll('.bench-tile__value')) {
			meter.textContent = '—';
		}
		stateEl.textContent = 'Warming up…';
		try {
			await new Promise((r) => requestAnimationFrame(() => r(null)));

			const WARMUP = 200;
			const N = 4000;

			for (let i = 0; i < WARMUP; i++) {
				const c = freshComponents();
				await deriveSessionKey(c, 'xwing');
			}

			stateEl.textContent = 'Timing freshComponents…';
			await new Promise((r) => requestAnimationFrame(() => r(null)));
			let t0 = performance.now();
			for (let i = 0; i < N; i++) freshComponents();
			let t1 = performance.now();
			const freshMs = (t1 - t0) / N;

			const comps = freshComponents();

			stateEl.textContent = 'Timing naive combiner…';
			await new Promise((r) => requestAnimationFrame(() => r(null)));
			t0 = performance.now();
			for (let i = 0; i < N; i++) await deriveSessionKey(comps, 'naive');
			t1 = performance.now();
			const naiveMs = (t1 - t0) / N;

			stateEl.textContent = 'Timing X-Wing-style combiner…';
			await new Promise((r) => requestAnimationFrame(() => r(null)));
			t0 = performance.now();
			for (let i = 0; i < N; i++) await deriveSessionKey(comps, 'xwing');
			t1 = performance.now();
			const xwingMs = (t1 - t0) / N;

			set('bench-fresh', format(freshMs));
			set('bench-naive', format(naiveMs));
			set('bench-xwing', format(xwingMs));
			set('bench-total', format(freshMs + xwingMs));

			stateEl.textContent = `${N.toLocaleString()} iterations per measurement · ${WARMUP} iterations of warmup.`;
			toast('Benchmark complete', 'ok');
		} catch (err) {
			console.error('benchmark failed', err);
			stateEl.textContent = 'Benchmark failed — see console for details.';
			toast('Benchmark failed', 'warn');
		} finally {
			btn.disabled = false;
			btn.textContent = 'Run again';
		}
	}

	btn.addEventListener('click', () => void runBenchmark());
	return section;
}

// --- decision guide --------------------------------------------------------
function renderDecision(): HTMLElement {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'decision-heading');
	const steps = DECISION.map(
		(d, i) => `
    <div class="decision-step">
      <div class="decision-num" aria-hidden="true">${i + 1}</div>
      <div>
        <h3><span class="sr-only">Question ${i + 1}: </span>${d.question}</h3>
        <p class="panel-copy"><span class="dec-tag dec-tag--yes">Yes</span> ${d.yes}</p>
        <p class="panel-copy"><span class="dec-tag dec-tag--no">No</span> ${d.no}</p>
      </div>
    </div>`,
	).join('');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Decide</p>
        <h2 id="decision-heading" tabindex="-1">Should You Go Hybrid?</h2>
        <p class="section-footnote">Four questions to weigh policy, interoperability and the value of a classical hedge. Protecting long-lived secrets does not require hybrid in every deployment.</p>
      </div>
    </div>
    <p class="panel-copy" id="pqc-guidance-note"><a href="https://www.ncsc.gov.uk/blogs/post-quantum-updates-to-our-tls-guidance">NCSC guidance, 15 October 2026</a> recommends both hybrid and pure-PQ TLS 1.3 configurations for general use and government OFFICIAL information. Hybrid RFC 10024 is published; the pure-PQ RFC remains pending despite available library support. This is key-establishment guidance; post-quantum authentication guidance is separate.</p>
    <div class="decision-flow">${steps}</div>
    <aside class="decision-verdict">
      <p class="decision-verdict__label">Choose within your protocol and policy</p>
      <p class="decision-verdict__value">Use a vetted, supported PQ or hybrid configuration. For TLS, use its specified named groups; X-Wing serves a different, general-purpose KEM role.</p>
    </aside>
  `;
	return section;
}

// --- deployments -----------------------------------------------------------
function renderDeployments(): HTMLElement {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'deployments-heading');
	const cards = DEPLOYMENTS.map(
		(d) => `
    <div class="panel-card">
      <h3>${d.name}</h3>
      <p class="panel-copy">${d.detail}</p>
    </div>`,
	).join('');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">In the wild</p>
        <h2 id="deployments-heading" tabindex="-1">Hybrids in Production</h2>
      </div>
    </div>
    <div class="playground-grid">${cards}</div>
  `;
	return section;
}

// --- pitfalls --------------------------------------------------------------
function renderPitfalls(): HTMLElement {
	const section = el('section', 'lab-section reveal');
	section.setAttribute('aria-labelledby', 'pitfalls-heading');
	const good = PITFALLS.filter((p) => p.good)
		.map((p) => `<li><strong>${p.title}.</strong> ${p.body}</li>`)
		.join('');
	const bad = PITFALLS.filter((p) => !p.good)
		.map((p) => `<li><strong>${p.title}.</strong> ${p.body}</li>`)
		.join('');
	section.innerHTML = `
    <div class="section-heading-row">
      <div>
        <p class="section-kicker">Practice</p>
        <h2 id="pitfalls-heading" tabindex="-1">Do and Don’t</h2>
      </div>
    </div>
    <div class="reuse-grid">
      <div class="panel-card">
        <h3>Do</h3>
        <ul class="trait-list trait-list--good">${good}</ul>
      </div>
      <div class="panel-card">
        <h3>Watch out</h3>
        <ul class="trait-list trait-list--bad">${bad}</ul>
      </div>
    </div>
  `;
	return section;
}

// The scope note and source links that sat in the old page footer. They belong
// to the exhibits, so they close <main>; main.ts appends this after the
// real-X25519 exhibit. Further reading, Related demos and the verse follow
// <main> in index.html.
export function mountScopeNote(): void {
	const note = el('div', 'lab-scope');
	note.innerHTML = `
    <p class="section-footnote">
      The combiner uses real SHA-256 over simulated 32-byte component secrets to illustrate the
      construction; production hybrids like X-Wing use ML-KEM-768, X25519, and SHA3-256 with a
      formally analysed combiner. Educational use only — use a vetted library for deployment.
    </p>
    <p class="footer-meta">
      <a href="https://github.com/systemslibrarian/crypto-lab-hybrid-guide" rel="noopener">View source on GitHub</a>
      <span class="footer-meta__sep" aria-hidden="true">·</span>
      <a href="https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/" rel="noopener">X-Wing IETF draft</a>
      <span class="footer-meta__sep" aria-hidden="true">·</span>
      <a href="https://csrc.nist.gov/pubs/fips/203/final" rel="noopener">ML-KEM (FIPS 203)</a>
    </p>
    <section id="curve-status-sources" aria-labelledby="curve-status-sources-heading">
      <h2 id="curve-status-sources-heading">Curve status sources</h2>
      <p><a href="https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md">Curve status · Dec 2026</a> — shared policy and advisory notice, source links, and the OFFICIAL ACTION / REPORTED / NOT NAMED distinction.</p>
    </section>
  `;
	document.querySelector('main')!.append(note);
}

// --- reveal-on-scroll ------------------------------------------------------
function initReveal(root: HTMLElement): void {
	if (typeof IntersectionObserver !== 'function') {
		root.querySelectorAll('.reveal').forEach((node) => node.classList.add('is-visible'));
		return;
	}
	const observer = new IntersectionObserver(
		(entries) => {
			entries.forEach((entry) => {
				if (entry.isIntersecting) {
					entry.target.classList.add('is-visible');
					observer.unobserve(entry.target);
				}
			});
		},
		{ rootMargin: '0px 0px -10% 0px', threshold: 0.05 },
	);
	root.querySelectorAll('.reveal').forEach((node) => observer.observe(node));
}

// --- keyboard shortcuts ----------------------------------------------------
function initShortcuts(controller: PlaygroundController): void {
	window.addEventListener('keydown', (event) => {
		const target = event.target as HTMLElement | null;
		if (target && /INPUT|TEXTAREA|SELECT/.test(target.tagName)) return;
		if (event.metaKey || event.ctrlKey || event.altKey) return;
		switch (event.key.toLowerCase()) {
			case '1':
				controller.preset('both-ok');
				break;
			case '2':
				controller.preset('break-classical');
				break;
			case '3':
				controller.preset('break-pq');
				break;
			case '4':
				controller.preset('break-both');
				break;
			case 'r':
				controller.regen();
				break;
			case 'c':
				controller.copyKey();
				break;
			case 'm':
				controller.cycleCombiner();
				break;
			case 't': {
				const themeBtn = document.getElementById('theme-toggle') as HTMLButtonElement | null;
				themeBtn?.click();
				break;
			}
			default:
				return;
		}
		event.preventDefault();
	});
}

export function mountApp(root: HTMLDivElement): void {
	// The lab's own content is a <main> landmark inside #app. index.html wraps
	// #app, Further reading, Related demos and the scripture footer in one
	// .page-shell column, so the footer stays a sibling of <main> and keeps its
	// implicit contentinfo role.
	const main = el('main', 'lab-main');
	const { node: playground, controller } = renderPlayground();
	main.append(
		renderHero(),
		renderChallengeCallout(),
		renderNav(),
		renderCurveStatus(),
		playground,
		renderTimeline(),
		renderHandshake(),
		renderBenchmark(),
		renderDecision(),
		renderDeployments(),
		renderPitfalls(),
	);
	root.appendChild(main);
	initReveal(main);
	initShortcuts(controller);
}
