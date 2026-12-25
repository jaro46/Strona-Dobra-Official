/* Security indicators – the "Mark selected as reviewed" checklist and copying. */
var kontrolkiI18n = window.wp && window.wp.i18n ? window.wp.i18n : {
	__: function (text) { return text; },
	_n: function (one, many, n) { return n === 1 ? one : many; },
	sprintf: function (format, value) { return String(format).replace('%d', value); }
};
(function () {
	var _n = kontrolkiI18n._n, sprintf = kontrolkiI18n.sprintf;
	// Checklist: you tick items one by one, and then mark them with one "Mark selected as reviewed" button.
	function picks(group) {
		var sel = group ? '[data-lampki-group="' + group + '"] [data-lampki-pick]' : '[data-lampki-pick]';
		return Array.prototype.slice.call(document.querySelectorAll('.lampki ' + sel));
	}
	function refresh() {
		var all = picks(''), n = 0;
		all.forEach(function (c) {
			if (c.checked) { n++; }
			var card = c.closest('.lampki-card');
			if (card) { card.classList.toggle('lampki-picked', c.checked); }
		});
		Array.prototype.forEach.call(document.querySelectorAll('[data-lampki-pick-group]'), function (g) {
			var list = picks(g.getAttribute('data-lampki-pick-group')), on = list.filter(function (c) { return c.checked; }).length;
			g.disabled = !list.length;
			g.checked = list.length > 0 && on === list.length;
			g.indeterminate = on > 0 && on < list.length;
			var row = g.closest('.lampki-group');
			if (row) { row.classList.toggle('lampki-picked', on > 0); }
		});
		var bar = document.getElementById('lampki-bulk');
		if (bar) {
			bar.hidden = n === 0;
			/* translators: %d: number of selected lights */
			bar.querySelector('.lampki-bulk-count').textContent = sprintf(_n('Selected: %d light', 'Selected: %d lights', n, 'strona-dobra-kontrolki-bezpieczenstwa'), n);
			bar.setAttribute('data-n', n);
		}
	}
	document.addEventListener('change', function (e) {
		var t = e.target;
		if (t.hasAttribute && t.hasAttribute('data-lampki-pick-group')) {
			picks(t.getAttribute('data-lampki-pick-group')).forEach(function (c) { c.checked = t.checked; });
		}
		if (t.hasAttribute && (t.hasAttribute('data-lampki-pick') || t.hasAttribute('data-lampki-pick-group'))) { refresh(); }
	});
	document.addEventListener('click', function (e) {
		if (e.target.closest && e.target.closest('[data-lampki-pick-none]')) {
			e.preventDefault();
			picks('').forEach(function (c) { c.checked = false; });
			refresh();
		}
	});
	document.addEventListener('submit', function (e) {
		if (e.target.id !== 'lampki-bulk') { return; }
		var n = parseInt(e.target.getAttribute('data-n') || '0', 10);
		/* translators: %d: number of selected lights */
		if (!n || !window.confirm(sprintf(_n('Mark %d selected light as reviewed?', 'Mark %d selected lights as reviewed?', n, 'strona-dobra-kontrolki-bezpieczenstwa'), n))) { e.preventDefault(); }
	});
	if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', refresh); } else { refresh(); }
})();
document.addEventListener('click', function (e) {
	var b = e.target.closest ? e.target.closest('[data-lampki-show]') : null;
	if (!b) { return; }
	e.preventDefault();
	var group = b.getAttribute('data-lampki-show'), d = document.getElementById('lampki-details');
	if (!d) { return; }
	d.open = true;
	Array.prototype.forEach.call(d.querySelectorAll('[data-lampki-group]'), function (c) {
		c.hidden = group !== '' && c.getAttribute('data-lampki-group') !== group;
	});
	var f = d.querySelector('.lampki-filter');
	if (f) { f.hidden = group === ''; f.querySelector('strong').textContent = b.getAttribute('data-lampki-title') || ''; }
	d.scrollIntoView({ behavior: 'smooth', block: 'start' });
});
document.addEventListener('click', function (e) {
	var b = e.target.closest ? e.target.closest('[data-lampki-copy]') : null;
	if (!b) { return; }
	e.preventDefault();
	var ta = document.getElementById(b.getAttribute('data-lampki-copy'));
	if (!ta) { return; }
	var text = ta.value, label = b.textContent;
	function done() { b.textContent = kontrolkiI18n.__('Copied ✓', 'strona-dobra-kontrolki-bezpieczenstwa'); setTimeout(function () { b.textContent = label; }, 1500); }
	function fallback() {
		var t = document.createElement('textarea');
		t.value = text; t.setAttribute('readonly', ''); t.style.position = 'fixed'; t.style.opacity = '0';
		document.body.appendChild(t); t.select();
		try { if (document.execCommand('copy')) { done(); } else { throw new Error(); } }
		catch (err) { window.alert(kontrolkiI18n.__('Could not copy. Expand “Details” and select the text manually.', 'strona-dobra-kontrolki-bezpieczenstwa')); }
		document.body.removeChild(t);
	}
	if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done, fallback); } else { fallback(); }
});

(function () {
	// Settings: clicking the monitor address selects it for copying; forms with a question before sending.
	document.addEventListener('focusin', function (e) {
		if (e.target && e.target.matches && e.target.matches('[data-kontrolki-select]')) {
			e.target.select();
		}
	});
	document.addEventListener('submit', function (e) {
		var form = e.target;
		var question = form && form.getAttribute ? form.getAttribute('data-kontrolki-confirm') : null;
		if (question && !window.confirm(question)) {
			e.preventDefault();
		}
	});
})();
