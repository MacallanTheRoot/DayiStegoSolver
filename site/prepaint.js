(function () {
  var h = window.location.hash.replace(/^#/, "");
  if (h === "evidence" || h === "report" || h === "index" || h === "install" || h === "case-file") {
    document.documentElement.dataset.directCase = "1";
  }
})();
