// main js for scan form

document.addEventListener('DOMContentLoaded', function () {
    const scanForm = document.getElementById('scanForm');
    const scanBtn = document.getElementById('scanBtn');
    const loadingIndicator = document.getElementById('loadingIndicator');
    const urlInput = document.getElementById('urlInput');

    if (scanForm) {
        scanForm.addEventListener('submit', function (e) {
            // TODO: add proper regex check for url format later
            if (!urlInput || !urlInput.value.trim()) {
                e.preventDefault();
                alert('Please enter a website URL to scan.');
                return;
            }

            if (scanBtn && loadingIndicator) {
                scanBtn.disabled = true;
                scanBtn.innerHTML = '<span class="spinner-border spinner-border-sm" role="status" aria-hidden="true"></span> Scanning...';
                loadingIndicator.classList.remove('d-none');
            }
        });
    }
});
