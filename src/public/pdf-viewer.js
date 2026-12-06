// Renders a PDF onto <canvas> elements with PDF.js, so "view" never makes the
// browser offer the file as a download. Served from our own origin (CSP script-src 'self').
import * as pdfjsLib from '/static/pdfjs/pdf.min.mjs';

pdfjsLib.GlobalWorkerOptions.workerSrc = '/static/pdfjs/pdf.worker.min.mjs';

const host = document.getElementById('pdf');

async function render() {
  // isEvalSupported:false — no eval()/new Function from PDF content (also blocks CVE-2024-4367 class bugs).
  const pdf = await pdfjsLib.getDocument({ url: host.dataset.src, isEvalSupported: false, withCredentials: true }).promise;
  host.textContent = '';
  for (let n = 1; n <= pdf.numPages; n += 1) {
    const pageObj = await pdf.getPage(n);
    const viewport = pageObj.getViewport({ scale: 1.5 });
    const canvas = document.createElement('canvas');
    canvas.width = viewport.width;
    canvas.height = viewport.height;
    canvas.className = 'pdf-page';
    host.appendChild(canvas);
    await pageObj.render({ canvasContext: canvas.getContext('2d'), viewport }).promise;
  }
}

render().catch(() => {
  host.textContent = 'This document could not be displayed (access may have been revoked).';
});
