(function () {
  var h = window.location.hash.replace(/^#/, "");
  if (["evidence", "report", "reports", "index", "security", "install", "case-file"].includes(h)) {
    document.documentElement.dataset.directCase = "1";
  }
})();
