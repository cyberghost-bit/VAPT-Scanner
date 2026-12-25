// Reliable report download fallback for embedded iframes while preserving
// native HTTP downloads on mobile browsers and WebViews.
document.addEventListener('DOMContentLoaded', function () {
    function isInIframe() {
        try {
            return window.self !== window.top;
        } catch (_err) {
            return true;
        }
    }

    function showErrorBanner(message) {
        var existing = document.getElementById('download-error-banner');
        if (existing) {
            existing.textContent = message;
            return;
        }
        var el = document.createElement('div');
        el.id = 'download-error-banner';
        el.className = 'flash flash--error';
        el.setAttribute('role', 'alert');
        el.textContent = message;
        var main = document.querySelector('main') || document.body;
        main.insertBefore(el, main.firstChild);
    }

    document.addEventListener('click', function (e) {
        var link = e.target && e.target.closest ? e.target.closest('a[href^="/report/"]') : null;
        if (!link) return;
        if (!isInIframe()) return; // Native browser download handles mobile/desktop top-level tabs cleanly

        var href = link.getAttribute('href');
        if (!href) return;
        e.preventDefault();

        var filename = link.getAttribute('download') || (href.endsWith('.json') || href.endsWith('/json') ? 'VAPT_Report.json' : 'VAPT_Report.pdf');
        if (link.dataset.downloading === '1') return;
        link.dataset.downloading = '1';

        fetch(href, { credentials: 'same-origin' })
            .then(function (res) {
                if (res.redirected && res.url && res.url.indexOf('/login') !== -1) {
                    window.location.href = res.url;
                    return null;
                }
                if (!res.ok) {
                    throw new Error('HTTP ' + res.status);
                }
                var ct = res.headers.get('content-type') || '';
                if (ct.indexOf('text/html') !== -1) {
                    window.location.href = href;
                    return null;
                }
                return res.blob();
            })
            .then(function (blob) {
                if (!blob) return;
                if (!blob.size) {
                    throw new Error('Empty report file');
                }
                var url = URL.createObjectURL(blob);
                var tmp = document.createElement('a');
                tmp.href = url;
                tmp.download = filename;
                tmp.style.display = 'none';
                document.body.appendChild(tmp);
                tmp.click();
                setTimeout(function () {
                    if (tmp.parentNode) tmp.parentNode.removeChild(tmp);
                    URL.revokeObjectURL(url);
                }, 60000);
            })
            .catch(function (err) {
                showErrorBanner('Could not download report (' + (err && err.message ? err.message : 'network error') + '). Try opening the app in your mobile browser.');
            })
            .finally(function () {
                link.dataset.downloading = '0';
            });
    });
});
