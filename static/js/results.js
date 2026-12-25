// Results page — tab switching & severity filtering

document.addEventListener('DOMContentLoaded', function () {

    var tabBtns = document.querySelectorAll('.tab-btn');
    var tabContents = document.querySelectorAll('.tab-content');
    var sevBtns = document.querySelectorAll('.sev-count[data-severity]');
    var filterPanel = document.getElementById('severity-filter-panel');
    var filterTitle = document.getElementById('severity-filter-title');
    var filterClear = document.getElementById('severity-filter-clear');
    var filterCards = document.querySelectorAll('#severity-filter-list [data-finding-severity]');
    var filterEmpty = document.getElementById('severity-filter-empty');
    var activeSeverity = null;

    var severityLabels = {
        critical: 'Critical',
        high: 'High',
        medium: 'Medium',
        low: 'Low'
    };

    function clearSeverityFilter() {
        activeSeverity = null;
        sevBtns.forEach(function (b) {
            b.classList.remove('active');
            b.setAttribute('aria-pressed', 'false');
        });
        if (filterPanel) filterPanel.hidden = true;
        filterCards.forEach(function (card) { card.hidden = true; });
        if (filterEmpty) filterEmpty.hidden = true;
    }

    function applySeverityFilter(sev) {
        if (!filterPanel) return;
        activeSeverity = sev;

        sevBtns.forEach(function (b) {
            var isActive = b.getAttribute('data-severity') === sev;
            b.classList.toggle('active', isActive);
            b.setAttribute('aria-pressed', isActive ? 'true' : 'false');
        });

        var matchCount = 0;
        filterCards.forEach(function (card) {
            var matches = card.getAttribute('data-finding-severity') === sev;
            card.hidden = !matches;
            if (matches) matchCount += 1;
        });

        var label = severityLabels[sev] || sev;
        if (filterTitle) {
            filterTitle.textContent = label + ' Findings (' + matchCount + ')';
        }
        if (filterEmpty) {
            filterEmpty.textContent = 'No ' + label + ' vulnerabilities detected.';
            filterEmpty.hidden = matchCount > 0;
        }
        filterPanel.hidden = false;
    }

    sevBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
            var sev = this.getAttribute('data-severity');
            if (activeSeverity === sev) {
                clearSeverityFilter();
            } else {
                applySeverityFilter(sev);
            }
        });
    });

    if (filterClear) {
        filterClear.addEventListener('click', clearSeverityFilter);
    }

    tabBtns.forEach(function (btn) {
        btn.addEventListener('click', function () {
            var target = this.getAttribute('data-tab');

            clearSeverityFilter();
            tabBtns.forEach(function (b) { b.classList.remove('active'); });
            tabContents.forEach(function (c) { c.classList.remove('active'); });

            this.classList.add('active');
            var content = document.getElementById('tab-' + target);
            if (content) content.classList.add('active');
        });
    });
});
