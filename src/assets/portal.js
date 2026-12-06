document.addEventListener('click', function (e) {
  var b = e.target.closest('button[data-copy]');
  if (!b || !navigator.clipboard) return;
  navigator.clipboard.writeText(document.getElementById(b.dataset.copy).textContent.trim()).then(function () {
    var t = b.textContent;
    b.textContent = 'Copied';
    setTimeout(function () { b.textContent = t; }, 1500);
  });
});
