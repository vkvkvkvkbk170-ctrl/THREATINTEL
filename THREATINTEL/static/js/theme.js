/* Picks the background image for the current page. Runs in <head>, so there is no flash. */
(function () {
  var slug = location.pathname.replace(/^\/+|\/+$/g, "").split("/")[0] || "dashboard";
  var known = ["dashboard","file-scanner","application-scanner","url-scanner","hash-scanner","email-analyzer",
               "threat-intelligence","history","reports","settings","diagnostics","device-scanner"];
  document.documentElement.setAttribute("data-bg", known.indexOf(slug) > -1 ? slug : "default");
})();
