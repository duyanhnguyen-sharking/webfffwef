(function () {
    try {
        localStorage.removeItem('schoolnet_theme');
        document.documentElement.removeAttribute('data-theme');
    } catch (e) { }
})();

window.schoolNetHelpers = {
    downloadBytes: function (fileName, contentType, base64Data) {
        const binary = atob(base64Data);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
        }
        const blob = new Blob([bytes], { type: contentType || 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fileName;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    },
    openNewTab: function (url) {
        window.open(url, '_blank');
    },
    registerCtrlK: function (elementId) {
        if (window.__schoolNetCtrlKBound) return;
        window.__schoolNetCtrlKBound = true;
        window.addEventListener('keydown', function (e) {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                const el = document.getElementById(elementId);
                if (el) {
                    e.preventDefault();
                    el.focus();
                    el.select();
                }
            }
        });
    }
};
